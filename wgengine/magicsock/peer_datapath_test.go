// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/packet"
	"tailscale.com/net/routemanager"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/wgcfg"
)

// A bounded vector TUN boundary shared by both backend measurements. Reads and
// delivery explicitly copy just as ChannelTUN does; no kernel TUN/GRO is claimed.
// Native UDP batching/GRO/GSO still run through real magicsock sockets.
type datapathTestTUN struct {
	out    chan [][]byte
	in     chan []byte
	done   chan struct{}
	events chan tun.Event
	once   sync.Once
}

func newDatapathTestTUN() *datapathTestTUN {
	t := &datapathTestTUN{out: make(chan [][]byte, 8), in: make(chan []byte, 256), done: make(chan struct{}), events: make(chan tun.Event, 1)}
	t.events <- tun.EventUp
	return t
}
func (t *datapathTestTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	select {
	case <-t.done:
		return 0, io.EOF
	case batch := <-t.out:
		at := tun.ReadPacketSpacing
		for i, p := range batch {
			if i >= len(packets) || at+len(p)+tun.ReadPacketSpacing > len(slab) {
				return 0, errors.New("test TUN slab too small")
			}
			copy(slab[at:], p)
			packets[i] = tun.ReadPacket{Offset: at, Size: len(p)}
			at += len(p) + tun.ReadPacketSpacing
		}
		return len(batch), nil
	}
}
func (t *datapathTestTUN) Write(buffs [][]byte, offset int) (int, error) {
	for i, b := range buffs {
		select {
		case <-t.done:
			return i, io.EOF
		case t.in <- bytes.Clone(b[offset:]):
		}
	}
	return len(buffs), nil
}
func (t *datapathTestTUN) Close() error {
	t.once.Do(func() { close(t.done); close(t.events) })
	return nil
}
func (t *datapathTestTUN) Events() <-chan tun.Event { return t.events }
func (*datapathTestTUN) File() *os.File             { return nil }
func (*datapathTestTUN) MTU() (int, error)          { return 1280, nil }
func (*datapathTestTUN) Name() (string, error)      { return "peer-datapath-test", nil }
func (*datapathTestTUN) BatchSize() int             { return 128 }

type datapathTestStack struct {
	conn         *Conn
	key          key.NodePrivate
	ip           netip.Addr
	ip6          netip.Addr
	tun          *datapathTestTUN
	wrapped      *tstun.Wrapper
	dev          *device.Device
	peer         *PeerDatapath
	peerMode     bool
	forceDERP    bool
	geneve       bool
	keepalive    time.Duration
	closeBackend func()
}

func newDatapathTestStack(t testing.TB, id int) *datapathTestStack {
	t.Helper()
	bus := eventbustest.NewBus(t)
	mon, err := netmon.New(bus, logger.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mon.Close() })
	var reg usermetric.Registry
	c, err := NewConn(Options{EventBus: bus, NetMon: mon, Metrics: &reg, Logf: logger.Discard,
		HealthTracker: health.NewTracker(bus), DisablePortMapper: true, TestOnlyPacketListener: localhostListener{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	k := key.NewNode()
	if err := c.SetPrivateKey(k); err != nil {
		t.Fatal(err)
	}
	c.SetNetworkUp(true)
	raw := newDatapathTestTUN()
	wrapped := tstun.Wrap(logger.Discard, raw, &reg, bus)
	wrapped.SetFilter(filter.NewAllowAllForTest(logger.Discard))
	wrapped.Start()
	s := &datapathTestStack{conn: c, key: k, ip: netip.AddrFrom4([4]byte{100, 64, 0, byte(id)}), ip6: netip.MustParseAddr(fmt.Sprintf("fd00::%x", id)), tun: raw, wrapped: wrapped}
	return s
}

func configureDatapathTestStack(t testing.TB, s *datapathTestStack, peers []*datapathTestStack) {
	t.Helper()
	self := (&tailcfg.Node{ID: tailcfg.NodeID(s.ip.As4()[3]), Key: s.key.Public(), Addresses: []netip.Prefix{netip.PrefixFrom(s.ip, 32), netip.PrefixFrom(s.ip6, 128)}}).View()
	var nodes []tailcfg.NodeView
	for _, p := range peers {
		n := &tailcfg.Node{ID: tailcfg.NodeID(p.ip.As4()[3]), Key: p.key.Public(), IsWireGuardOnly: true,
			Addresses: []netip.Prefix{netip.PrefixFrom(p.ip, 32), netip.PrefixFrom(p.ip6, 128)}, AllowedIPs: []netip.Prefix{netip.PrefixFrom(p.ip, 32), netip.PrefixFrom(p.ip6, 128)},
			Endpoints: []netip.AddrPort{p.conn.pconn4.LocalAddr().AddrPort()}}
		if s.forceDERP {
			n.IsWireGuardOnly = false
			n.HomeDERP = 1
			n.DiscoKey = p.conn.DiscoPublicKey()
			n.Endpoints = nil
		}
		nodes = append(nodes, n.View())
	}
	s.conn.SetNetworkMap(self, nodes)
	s.wrapped.SetWGConfig(&wgcfg.Config{PrivateKey: s.key, Addresses: self.Addresses().AsSlice()})
	rm := routemanager.New(nil)
	mut := rm.Begin()
	mut.SetPrefs(routemanager.Prefs{RouteAll: true})
	for _, n := range nodes {
		mut.UpsertPeer(n)
	}
	mut.Commit()
	s.wrapped.SetPeerRoutes(s.ip, s.ip6, rm.Outbound())
	// Pin the established-path benchmark, avoiding discovery races/duplicates.
	// This is identical for all backends; discovery correctness is separate.
	s.conn.mu.Lock()
	for _, p := range peers {
		ep, ok := s.conn.peerMap.endpointForNodeKey(p.key.Public())
		if !ok {
			s.conn.mu.Unlock()
			t.Fatal("missing endpoint")
		}
		if !s.forceDERP {
			addr := epAddr{ap: p.conn.pconn4.LocalAddr().AddrPort()}
			if s.geneve {
				addr.vni.Set(7)
			}
			ep.mu.Lock()
			ep.bestAddr.epAddr = addr
			ep.trustBestAddrUntil = mono.Now().Add(time.Hour)
			ep.publishDirectPathLocked()
			ep.mu.Unlock()
			s.conn.peerMap.setNodeKeyForEpAddr(addr, p.key.Public())
		}
	}
	s.conn.mu.Unlock()
	if s.peerMode {
		var err error
		s.peer, err = NewPeerDatapath(s.conn, s.wrapped)
		if err != nil {
			t.Fatal(err)
		}
		s.closeBackend = s.peer.Close
		t.Cleanup(s.closeBackend)
		if err := s.peer.SetPrivateKey(s.key); err != nil {
			t.Fatal(err)
		}
		if err := s.peer.SetPeerConfigFunc(func(k key.NodePublic) (PeerDatapathPeerConfig, bool) {
			for _, n := range nodes {
				if n.Key() == k {
					ips, _ := rm.PeerAllowedIPs(n.ID())
					return PeerDatapathPeerConfig{Key: k, AllowedIPs: ips, PersistentKeepalive: s.keepalive}, true
				}
			}
			return PeerDatapathPeerConfig{}, false
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.peer.SetDestinationFunc(func(dst netip.Addr) (key.NodePublic, bool) {
			if pr, ok := rm.Outbound().Lookup(dst); ok {
				return pr.Key, true
			}
			return key.NodePublic{}, false
		}); err != nil {
			t.Fatal(err)
		}
		return
	}
	dev := wgcfg.NewDevice(s.wrapped, s.conn.Bind(), device.NewLogger(device.LogLevelSilent, ""))
	s.dev, s.closeBackend = dev, dev.Close
	dev.SetPrivateKey(key.NodePrivateAs[device.NoisePrivateKey](s.key))
	dev.SetPeerByIPPacketFunc(func(_, dst netip.Addr, _ []byte) (device.NoisePublicKey, bool) {
		if pr, ok := rm.Outbound().Lookup(dst); ok {
			return pr.Key.Raw32(), true
		}
		return device.NoisePublicKey{}, false
	})
	dev.SetPeerLookupFunc(wgcfg.NewPeerLookupFunc(s.conn.Bind(), logger.Discard, func(pk device.NoisePublicKey) (wgcfg.PeerConfig, bool) {
		for _, n := range nodes {
			if n.Key().Raw32() == pk {
				ips, _ := rm.PeerAllowedIPs(n.ID())
				return wgcfg.PeerConfig{AllowedIPs: ips}, true
			}
		}
		return wgcfg.PeerConfig{}, false
	}))
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.closeBackend)
}

func datapathTestPacket(size int, src, dst netip.Addr, seq uint64) []byte {
	if src.Is6() {
		payload := make([]byte, size-48)
		binary.BigEndian.PutUint64(payload, seq)
		return packet.Generate(&packet.UDP6Header{IP6Header: packet.IP6Header{Src: src, Dst: dst}, SrcPort: 1234, DstPort: 5678}, payload)
	}
	payload := make([]byte, size-28)
	binary.BigEndian.PutUint64(payload, seq)
	p := packet.Generate(&packet.UDP4Header{IP4Header: packet.IP4Header{Src: src, Dst: dst}, SrcPort: 1234, DstPort: 5678}, payload)
	// IPv4 permits a zero UDP checksum. Keep the benchmark's unique sequence
	// updates O(1) without timing unrelated inner checksum recomputation.
	binary.BigEndian.PutUint16(p[26:28], 0)
	return p
}
func injectDatapathBatch(t testing.TB, s *datapathTestStack, batch [][]byte) {
	t.Helper()
	select {
	case s.tun.out <- batch:
	case <-time.After(5 * time.Second):
		t.Fatal("TUN injection blocked")
	}
}
func receiveDatapathPacket(t testing.TB, s *datapathTestStack, size int, seq uint64) {
	t.Helper()
	select {
	case p := <-s.tun.in:
		offset := 28
		if len(p) > 0 && p[0]>>4 == 6 {
			offset = 48
		}
		if len(p) != size || len(p) < offset+8 || binary.BigEndian.Uint64(p[offset:]) != seq {
			t.Fatalf("delivery mismatch size=%d want %d, seq=%d", len(p), size, seq)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("datapath delivery timed out")
	}
}

func TestMagicDatapathLegacy(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	for _, d := range [][2]*datapathTestStack{{a, b}, {b, a}} {
		p := datapathTestPacket(1280, d[0].ip, d[1].ip, 42)
		injectDatapathBatch(t, d[0], [][]byte{p})
		receiveDatapathPacket(t, d[1], 1280, 42)
	}
}

func TestMagicDatapathPeerInterop(t *testing.T) {
	for _, modes := range [][2]bool{{true, false}, {false, true}, {true, true}} {
		t.Run(fmt.Sprintf("peer=%t-%t", modes[0], modes[1]), func(t *testing.T) {
			a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
			a.peerMode, b.peerMode = modes[0], modes[1]
			configureDatapathTestStack(t, a, []*datapathTestStack{b})
			configureDatapathTestStack(t, b, []*datapathTestStack{a})
			for _, d := range [][2]*datapathTestStack{{a, b}, {b, a}} {
				batch := make([][]byte, 16)
				for i := range batch {
					src, dst := d[0].ip, d[1].ip
					if i%2 != 0 {
						src, dst = d[0].ip6, d[1].ip6
					}
					batch[i] = datapathTestPacket(1280, src, dst, uint64(i))
				}
				injectDatapathBatch(t, d[0], batch)
				for i := range batch {
					receiveDatapathPacket(t, d[1], 1280, uint64(i))
				}
			}
		})
	}
}

// Exercise one slab shared by multiple peer groups, rather than rotating
// whole vectors between destinations as the matched benchmark does. Run both
// cold (pending plaintext) and warm (in-place encryption) session paths.
func TestMagicDatapathMixedPeerVector(t *testing.T) {
	for _, sourceMode := range []string{"Peer"} {
		for _, remotePeerMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("source=%s/remote-peer=%t", sourceMode, remotePeerMode), func(t *testing.T) {
				source := newDatapathTestStack(t, 1)
				source.peerMode = true
				remotes := make([]*datapathTestStack, 3)
				for i := range remotes {
					remotes[i] = newDatapathTestStack(t, i+2)
					remotes[i].peerMode = remotePeerMode
				}
				configureDatapathTestStack(t, source, remotes)
				for _, r := range remotes {
					configureDatapathTestStack(t, r, []*datapathTestStack{source})
				}
				for round := range 2 {
					batch := make([][]byte, 48)
					for i := range batch {
						r := remotes[i%len(remotes)]
						src, dst := source.ip, r.ip
						if i%2 != 0 {
							src, dst = source.ip6, r.ip6
						}
						batch[i] = datapathTestPacket(1280, src, dst, uint64(round*len(batch)+i))
					}
					injectDatapathBatch(t, source, batch)
					for j, r := range remotes {
						for i := j; i < len(batch); i += len(remotes) {
							receiveDatapathPacket(t, r, 1280, uint64(round*len(batch)+i))
						}
					}
				}
			})
		}
	}
}

func BenchmarkMagicDatapath(b *testing.B) {
	for _, mode := range []string{"Device", "Peer"} {
		for _, size := range []int{64, 1280} {
			for _, window := range []int{1, 16, 64} {
				for _, peers := range []int{1, 8} {
					b.Run(fmt.Sprintf("%s/bytes=%d/window=%d/peers=%d", mode, size, window, peers), func(b *testing.B) { benchmarkMagicDatapath(b, size, window, peers, mode == "Peer") })
				}
			}
		}
	}
}
func benchmarkMagicDatapath(b *testing.B, size, window, peers int, peerMode bool) {
	source := newDatapathTestStack(b, 1)
	source.peerMode = peerMode
	remotes := make([]*datapathTestStack, peers)
	for i := range remotes {
		remotes[i] = newDatapathTestStack(b, i+2)
		remotes[i].peerMode = peerMode
	}
	configureDatapathTestStack(b, source, remotes)
	for _, r := range remotes {
		configureDatapathTestStack(b, r, []*datapathTestStack{source})
	}
	// Warm every session outside timing and prove each route delivers.
	for _, r := range remotes {
		injectDatapathBatch(b, source, [][]byte{datapathTestPacket(size, source.ip, r.ip, ^uint64(0))})
		receiveDatapathPacket(b, r, size, ^uint64(0))
	}
	batches := make([][][]byte, peers)
	for i, r := range remotes {
		batches[i] = make([][]byte, window)
		for j := range batches[i] {
			batches[i][j] = datapathTestPacket(size, source.ip, r.ip, uint64(j))
		}
	}
	watchdog := time.NewTimer(45 * time.Second)
	defer watchdog.Stop()
	b.ReportAllocs()
	b.SetBytes(int64(size * window))
	b.ResetTimer()
	for i := range b.N {
		idx := i % peers
		for j, p := range batches[idx] {
			binary.BigEndian.PutUint64(p[28:], uint64(i)*uint64(window)+uint64(j))
		}
		// Fixed-N submission/drain: no unbounded saturation-until-receive loop.
		select {
		case source.tun.out <- batches[idx]:
		case <-watchdog.C:
			b.Fatal("submission watchdog")
		}
		for j := range window {
			var p []byte
			select {
			case p = <-remotes[idx].tun.in:
			case <-watchdog.C:
				b.Fatal("delivery watchdog")
			}
			if len(p) != size || binary.BigEndian.Uint64(p[28:]) != uint64(i)*uint64(window)+uint64(j) {
				b.Fatal("delivered payload/order mismatch")
			}
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(window), "ns/delivered")
	b.ReportMetric(float64(b.N)*float64(window)/b.Elapsed().Seconds(), "delivered/s")
}
