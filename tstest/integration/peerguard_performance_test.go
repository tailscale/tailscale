// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && linux

package integration

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/version"
)

type peerGuardFlowSample struct {
	Backend           string             `json:"backend"`
	FlowsPerDirection int                `json:"flows_per_direction"`
	Directions        int                `json:"directions"`
	Sample            int                `json:"sample"`
	PayloadBytes      int64              `json:"payload_bytes"`
	Seconds           float64            `json:"seconds"`
	GbitPerSecond     float64            `json:"gbit_s"`
	CPUSeconds        float64            `json:"daemon_cpu_seconds"`
	CPUCores          float64            `json:"daemon_cpu_cores"`
	WirePackets       uint64             `json:"wire_tx_packets"`
	CPUNsPerPacket    float64            `json:"cpu_ns_per_wire_packet"`
	CPUSecondsPerGB   float64            `json:"cpu_seconds_per_payload_gb"`
	DERPPackets       uint64             `json:"derp_tx_packets"`
	UDPRcvbufErrors   uint64             `json:"host_udp_rcvbuf_errors"`
	Profiled          bool               `json:"profiled"`
	BatchTrace        map[string]float64 `json:"batch_trace,omitempty"`
	TCPStats          map[string]uint64  `json:"tcp_stats,omitempty"`
	PeerGuardStats    map[string]uint64  `json:"peerguard_stats,omitempty"`
}

// TestPeerGuardFlowPerformance is an explicitly requested, unprofiled throughput
// experiment, not a CI timing assertion. Real daemon subprocesses carry TCP
// payloads through userspace networking to a host sink. Persistent connections
// are established and warmed outside timing; each timed transfer is acknowledged
// only after all its payload bytes are consumed at the destination.
//
// Wire counts include TCP data, ACKs, retransmissions and occasional WireGuard
// maintenance, NOT fixed-size application packets. CPU is the sum of both
// daemon processes' user+system time from /proc, excluding the test/sink/control
// processes. Its 10ms-ish tick resolution requires substantial transfers.
func TestPeerGuardFlowPerformance(t *testing.T) {
	if os.Getenv("TS_PEERGUARD_PERF") != "1" {
		t.Skip("set TS_PEERGUARD_PERF=1 to measure real daemon flows")
	}
	if version.IsRace() {
		t.Skip("race instrumentation is not a performance measurement")
	}
	t.Setenv("GOMAXPROCS", "4")
	// The local STUN fixture reports loopback. Suppress interface endpoints
	// so comparative cases cannot silently switch between lo and an ENI.
	t.Setenv("TS_DEBUG_OMIT_LOCAL_ADDRS", "true")
	traceBatches := os.Getenv("TS_PEERGUARD_PERF_TRACE_BATCHES") == "1"
	t.Setenv("TS_DEBUG_DATAPATH_BATCH_METRICS", strconv.FormatBool(traceBatches))
	samples, mib := 3, 128
	if s := os.Getenv("TS_PEERGUARD_PERF_SAMPLES"); s != "" {
		var err error
		samples, err = strconv.Atoi(s)
		if err != nil || samples < 1 {
			t.Fatal("invalid sample count")
		}
	}
	if s := os.Getenv("TS_PEERGUARD_PERF_MIB"); s != "" {
		var err error
		mib, err = strconv.Atoi(s)
		if err != nil || mib < 1 {
			t.Fatal("invalid payload MiB")
		}
	}
	clockOut, err := exec.Command("getconf", "CLK_TCK").Output()
	if err != nil {
		t.Fatal(err)
	}
	clock, err := strconv.ParseFloat(strings.TrimSpace(string(clockOut)), 64)
	if err != nil || clock <= 0 {
		t.Fatal("invalid process clock tick frequency")
	}
	modes := []string{"Device", "PeerGuard"}
	if os.Getenv("TS_PEERGUARD_RELEASE_DAEMON") != "" {
		modes = append([]string{"Release"}, modes...)
	}
	if order := os.Getenv("TS_PEERGUARD_PERF_MODE_ORDER"); order != "" {
		modes = strings.Split(order, ",")
	}
	for _, mode := range modes {
		if mode != "Release" && mode != "Device" && mode != "PeerGuard" {
			t.Fatalf("unknown performance mode %q", mode)
		}
		t.Run(mode, func(t *testing.T) {
			t.Setenv("TS_DEBUG_PEERGUARD", strconv.FormatBool(mode == "PeerGuard"))
			env := NewTestEnv(t)
			if mode == "Release" {
				env.daemon = os.Getenv("TS_PEERGUARD_RELEASE_DAEMON")
				env.cli = os.Getenv("TS_PEERGUARD_RELEASE_CLI")
				if !filepath.IsAbs(env.daemon) || !filepath.IsAbs(env.cli) {
					t.Fatal("release daemon and CLI must be absolute paths")
				}
			}
			var debugURLs []string
			start := func() (*TestNode, *Daemon, *local.Client) {
				t.Helper()
				n := NewTestNode(t, env, TUNMode(false))
				var selected atomic.Bool
				var debugAddr atomic.Pointer[string]
				n.addLogLineHook(func(line []byte) {
					if _, addr, ok := strings.Cut(string(line), "DEBUG-ADDR="); ok {
						addr = strings.TrimSpace(addr)
						debugAddr.Store(&addr)
					}
					if strings.Contains(string(line), "peerguard: WireGuard backend selected") {
						selected.Store(true)
					}
				})
				d := n.StartDaemon()
				n.AwaitListening()
				n.MustUp()
				n.AwaitRunning()
				if selected.Load() != (mode == "PeerGuard") {
					t.Fatal("incorrect daemon backend selection")
				}
				if addr := debugAddr.Load(); addr != nil {
					debugURLs = append(debugURLs, "http://"+*addr+"/debug/metrics")
				} else {
					t.Fatal("missing daemon debug address")
				}
				return n, d, &local.Client{Socket: n.sockFile, UseSocketOnly: true}
			}
			n1, d1, lc1 := start()
			defer d1.MustCleanShutdown(t)
			n2, d2, lc2 := start()
			defer d2.MustCleanShutdown(t)
			pingTimeout := 5 * time.Second
			if v := os.Getenv("TS_PEERGUARD_PERF_PING_TIMEOUT"); v != "" {
				if d, err := time.ParseDuration(v); err == nil {
					pingTimeout = d
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
			ping, err := lc1.Ping(ctx, n2.AwaitIP4(), tailcfg.PingTSMP)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			if ping.Err != "" {
				t.Fatal(ping.Err)
			}
			if err := tstest.WaitFor(10*time.Second, func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				p, err := lc1.Ping(ctx, n2.AwaitIP4(), tailcfg.PingDisco)
				if err != nil {
					return err
				}
				endpoint, parseErr := netip.ParseAddrPort(p.Endpoint)
				if parseErr != nil || !endpoint.Addr().IsLoopback() {
					return fmt.Errorf("waiting for matched loopback UDP path: %+v", p)
				}
				t.Logf("%s direct UDP: %s", mode, p.Endpoint)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go peerGuardPerfSink(ln)
			port := uint16(ln.Addr().(*net.TCPAddr).Port)
			directionsOrder, flowOrder := []int{1, 2}, []int{1, 4, 16}
			if os.Getenv("TS_PEERGUARD_PERF_REVERSE_CASES") == "1" {
				directionsOrder, flowOrder = []int{2, 1}, []int{16, 4, 1}
			}
			for _, directions := range directionsOrder {
				for _, flows := range flowOrder {
					t.Run(fmt.Sprintf("directions=%d/flows=%d", directions, flows), func(t *testing.T) {
						var conns []net.Conn
						defer func() {
							for _, c := range conns {
								c.Close()
							}
						}()
						for direction := range directions {
							lc, ip := lc1, n2.AwaitIP4()
							if direction == 1 {
								lc, ip = lc2, n1.AwaitIP4()
							}
							for range flows {
								ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
								c, err := lc.DialTCP(ctx, ip.String(), port)
								cancel()
								if err != nil {
									t.Fatal(err)
								}
								conns = append(conns, c)
							}
						}
						payload := make([]byte, 64<<10)
						for i := range payload {
							payload[i] = byte(i)
						}
						for _, c := range conns {
							if err := peerGuardPerfTransfer(c, payload, 1<<20); err != nil {
								t.Fatal(err)
							}
						}
						bytesPerFlow := (int64(mib) << 20) / int64(flows)
						for sample := range samples {
							var beforeBatches map[string]uint64
							if traceBatches {
								beforeBatches = peerGuardPerfBatchCounts(t, lc1, lc2)
							}
							beforeTCP := peerGuardPerfTCPStats(t, debugURLs)
							beforePG := peerGuardPerfCounterStats(t, debugURLs)
							beforePackets, beforeDERP := peerGuardPerfPackets(t, lc1, lc2)
							profileDir := os.Getenv("TS_PEERGUARD_PERF_PROFILE_DIR")
							if selected := os.Getenv("TS_PEERGUARD_PERF_PROFILE_CASE"); selected != "" && selected != fmt.Sprintf("d%d-f%d", directions, flows) {
								profileDir = ""
							}
							profileDone := make(chan error, 2)
							if profileDir != "" {
								if !filepath.IsAbs(profileDir) {
									t.Fatal("profile output directory must be absolute")
								}
								if err := os.MkdirAll(profileDir, 0755); err != nil {
									t.Fatal(err)
								}
								for i, lc := range []*local.Client{lc1, lc2} {
									path := filepath.Join(profileDir, fmt.Sprintf("%s-d%d-f%d-s%d-node%d.cpu", mode, directions, flows, sample+1, i+1))
									go func() {
										ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
										defer cancel()
										profile, err := lc.Pprof(ctx, "profile", 5)
										if err == nil {
											err = os.WriteFile(path, profile, 0644)
										}
										profileDone <- err
									}()
								}
							}
							beforeDrops := peerGuardPerfUDPDrops(t)
							beforeCPU := peerGuardPerfCPU(t, d1.Process.Pid, d2.Process.Pid)
							start := time.Now()
							completed := make(chan error, len(conns))
							for _, c := range conns {
								go func() { completed <- peerGuardPerfTransfer(c, payload, bytesPerFlow) }()
							}
							var transferErr error
							for range conns {
								if err := <-completed; err != nil {
									transferErr = err
								}
							}
							elapsed := time.Since(start).Seconds()
							afterCPU := peerGuardPerfCPU(t, d1.Process.Pid, d2.Process.Pid)
							afterDrops := peerGuardPerfUDPDrops(t)
							afterPackets, afterDERP := peerGuardPerfPackets(t, lc1, lc2)
							if transferErr != nil {
								t.Fatal(transferErr)
							}
							packets := afterPackets - beforePackets
							if packets == 0 {
								t.Fatal("no measured wire packets")
							}
							cpu := float64(afterCPU-beforeCPU) / clock
							bytes := bytesPerFlow * int64(len(conns))
							r := peerGuardFlowSample{Backend: mode, FlowsPerDirection: flows, Directions: directions, Sample: sample + 1,
								PayloadBytes: bytes, Seconds: elapsed, GbitPerSecond: float64(bytes) * 8 / elapsed / 1e9,
								CPUSeconds: cpu, CPUCores: cpu / elapsed, WirePackets: packets, CPUNsPerPacket: cpu * 1e9 / float64(packets),
								CPUSecondsPerGB: cpu / (float64(bytes) / 1e9), DERPPackets: afterDERP - beforeDERP,
								UDPRcvbufErrors: afterDrops - beforeDrops, Profiled: profileDir != ""}
							r.TCPStats = make(map[string]uint64)
							for metric, value := range peerGuardPerfTCPStats(t, debugURLs) {
								if old, ok := beforeTCP[metric]; ok {
									r.TCPStats[metric] = value - old
								}
							}
							r.PeerGuardStats = make(map[string]uint64)
							for metric, value := range peerGuardPerfCounterStats(t, debugURLs) {
								if old, ok := beforePG[metric]; ok {
									r.PeerGuardStats[metric] = value - old
								}
							}
							if traceBatches {
								after := peerGuardPerfBatchCounts(t, lc1, lc2)
								r.BatchTrace = make(map[string]float64)
								for _, family := range []struct{ name, packets, vectors, singles string }{
									{"tx", "magicsock_send_data", "debug_magicsock_send_vectors", "debug_magicsock_send_singletons"},
									{"tun_write", "tstun_in_from_wg", "debug_tstun_write_vectors", "debug_tstun_write_singletons"},
								} {
									vectors := after[family.vectors] - beforeBatches[family.vectors]
									if vectors > 0 {
										r.BatchTrace[family.name+"_packets_per_vector"] = float64(after[family.packets]-beforeBatches[family.packets]) / float64(vectors)
										r.BatchTrace[family.name+"_singleton_fraction"] = float64(after[family.singles]-beforeBatches[family.singles]) / float64(vectors)
									}
								}
							}
							if profileDir != "" {
								for range 2 {
									if err := <-profileDone; err != nil {
										t.Fatal(err)
									}
								}
							}
							encoded, err := json.Marshal(r)
							if err != nil {
								t.Fatal(err)
							}
							t.Logf("PEERGUARD_FLOW %s", encoded)
						}
					})
				}
			}
		})
	}
}

func peerGuardPerfTransfer(c net.Conn, payload []byte, size int64) error {
	c.SetDeadline(time.Now().Add(60 * time.Second))
	var header [8]byte
	binary.BigEndian.PutUint64(header[:], uint64(size))
	if _, err := c.Write(header[:]); err != nil {
		return err
	}
	for left := size; left > 0; {
		n, err := c.Write(payload[:min(int64(len(payload)), left)])
		left -= int64(n)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint64(header[:]) != uint64(size) {
		return fmt.Errorf("sink byte-count mismatch")
	}
	return nil
}

func peerGuardPerfSink(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			var header [8]byte
			for {
				if _, err := io.ReadFull(c, header[:]); err != nil {
					return
				}
				size := int64(binary.BigEndian.Uint64(header[:]))
				if size < 0 {
					return
				}
				n, err := io.CopyN(io.Discard, c, size)
				if err != nil {
					return
				}
				binary.BigEndian.PutUint64(header[:], uint64(n))
				if _, err := c.Write(header[:]); err != nil {
					return
				}
			}
		}()
	}
}

func peerGuardPerfCPU(t testing.TB, pids ...int) uint64 {
	t.Helper()
	var ticks uint64
	for _, pid := range pids {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			t.Fatal(err)
		}
		// comm is parenthesized and may contain spaces. The suffix starts at
		// field 3, making utime/stime (fields 14/15) indices 11/12.
		fields := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
		if len(fields) < 13 {
			t.Fatal("short /proc stat")
		}
		for _, s := range fields[11:13] {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			ticks += n
		}
	}
	return ticks
}

func peerGuardPerfPackets(t testing.TB, clients ...*local.Client) (packets, derp uint64) {
	t.Helper()
	for _, lc := range clients {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		b, err := lc.DaemonMetrics(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(strings.NewReader(string(b)))
		found := false
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) != 2 {
				continue
			}
			switch fields[0] {
			case "magicsock_send_data_ipv4", "magicsock_send_data_ipv6", "magicsock_send_data_derp":
				n, err := strconv.ParseUint(fields[1], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				packets += n
				found = true
				if fields[0] == "magicsock_send_data_derp" {
					derp += n
				}
			}
		}
		if err := scanner.Err(); err != nil {
			t.Fatal(err)
		}
		if !found {
			t.Fatalf("missing magicsock packet counters in daemon metrics:\n%s", b)
		}
	}
	return
}

func peerGuardPerfBatchCounts(t testing.TB, clients ...*local.Client) map[string]uint64 {
	t.Helper()
	counts := make(map[string]uint64)
	for _, lc := range clients {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		data, err := lc.DaemonMetrics(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			switch fields[0] {
			case "magicsock_send_data", "debug_magicsock_send_vectors", "debug_magicsock_send_singletons",
				"tstun_in_from_wg", "debug_tstun_write_vectors", "debug_tstun_write_singletons":
				n, err := strconv.ParseUint(fields[1], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				counts[fields[0]] += n
			}
		}
	}
	return counts
}

// The debug endpoint exposes gVisor TCP counters, not Linux's unrelated
// loopback/proxy TCP counters. These are summed over the two daemon endpoints.
func peerGuardPerfTCPStats(t testing.TB, urls []string) map[string]uint64 {
	t.Helper()
	return peerGuardPerfDebugCounters(t, urls, "netstack_tcp_")
}

// peerguard_* adapter counters (drops, send errors) summed over both daemons.
func peerGuardPerfCounterStats(t testing.TB, urls []string) map[string]uint64 {
	t.Helper()
	return peerGuardPerfDebugCounters(t, urls, "peerguard_")
}

func peerGuardPerfDebugCounters(t testing.TB, urls []string, prefix string) map[string]uint64 {
	t.Helper()
	counts := make(map[string]uint64)
	for _, url := range urls {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != 200 {
			t.Fatalf("debug metrics: %s", res.Status)
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			if !strings.HasPrefix(fields[0], prefix) {
				continue
			}
			value, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				continue
			}
			counts[fields[0]] += value
		}
	}
	return counts
}

// These are host-wide kernel counters, not per-peer data-loss counters. The
// measurement runs alone; report them separately rather than subtracting them
// from delivered TCP bytes or claiming they identify which socket dropped.
func peerGuardPerfUDPDrops(t testing.TB) uint64 {
	t.Helper()
	var drops uint64
	b, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "Udp:") || i+1 >= len(lines) {
			continue
		}
		keys, values := strings.Fields(line), strings.Fields(lines[i+1])
		if len(keys) != len(values) {
			continue
		}
		for j, key := range keys {
			if key == "RcvbufErrors" {
				n, err := strconv.ParseUint(values[j], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				drops += n
			}
		}
		break
	}
	b, err = os.ReadFile("/proc/net/snmp6")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "Udp6RcvbufErrors" {
			n, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			drops += n
		}
	}
	return drops
}
