// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"tailscale.com/net/dns"
	"tailscale.com/net/tsdial"

	mdns "github.com/miekg/dns"
	"github.com/tailscale/netlink"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
)

// The server sits beyond a veth in a second private namespace, so the kernel
// local table cannot mask the overlapping profile route. UDP forces a TCP retry.
func TestHostNetworkBaseDNSBypassesProfiles(t *testing.T) {
	runHostUnderlayDNS(t, false, false)
}

func TestHostNetworkTransportDNSRepliesDuringUnknownRestore(t *testing.T) {
	runHostUnderlayDNS(t, true, false)
}

func TestHostNetworkTransportDNSRepliesWithinClaim(t *testing.T) {
	runHostUnderlayDNS(t, true, true)
}

func runHostUnderlayDNS(t *testing.T, unknown, claimed bool) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	child := exec.CommandContext(ctx, executable, "-test.run=^TestHostDNSUnderlayHelper$", "-test.timeout=15s")
	child.Env = append(os.Environ(), "TAILSCALE_DNS_HELPER=1", "HOST_DNS_FIXTURE_DIR="+dir)
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if t.Failed() {
			child.Process.Kill()
			child.Wait()
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "done"), nil, 0600); err != nil {
			child.Process.Kill()
			child.Wait()
			t.Error(err)
			return
		}
		if err := child.Wait(); err != nil {
			t.Error("DNS helper did not finish cleanly", err)
		}
	}()
	link := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "dns-underlay"}, PeerName: "dns-peer"}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}

	peer, err := netlink.LinkByName("dns-peer")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsPid(peer, child.Process.Pid); err != nil {
		t.Fatal(err)
	}
	uplink, err := netlink.LinkByName("dns-underlay")
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := netlink.ParseAddr("192.0.2.10/24")
	if err := netlink.AddrAdd(uplink, addr); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(uplink); err != nil {
		t.Fatal(err)
	}
	defer netlink.LinkDel(uplink)
	// netns may bind underlay sockets to the monitored default interface when
	// SO_MARK is unavailable in a user namespace. Make this private veth the
	// default underlay for the fixture, then restore the original default.
	originals, err := netlink.RouteListFiltered(syscall.AF_INET, &netlink.Route{Table: 254}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range originals {
		if original.Dst == nil {
			defer netlink.RouteReplace(&original)
		}
	}
	if err := netlink.RouteReplace(&netlink.Route{LinkIndex: uplink.Attrs().Index, Gw: net.ParseIP("192.0.2.53")}); err != nil {
		t.Fatal(err)
	}

	if err := tstest.WaitFor(3*time.Second, func() error { _, err := os.Stat(filepath.Join(dir, "ready")); return err }); err != nil {
		t.Fatal(err)
	}
	url, _ := startControl(t)
	netns.SetEnabled(true) // synthetic controls disable it; enable before the dialer is created.
	primary, _, _ := startServer(t, ctx, url, "base-dns-client")
	h := &hostNetwork{primary: primary}
	if err := h.installRules(); err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if unknown {
		if !netns.UseSocketMark() {
			t.Fatal("transport regression requires socket bypass marking")
		}
		if err := h.enableReplyMarks(); err != nil {
			t.Fatal(err)
		}
		var claims []netip.Prefix
		if claimed {
			claims = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}
		if err := h.underlayReplyFirewall(claims); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/proc/sys/net/ipv4/conf/all/rp_filter", "/proc/sys/net/ipv4/conf/dns-underlay/rp_filter"} {
			if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		guard := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix("0.0.0.0/0")), Type: unix.RTN_BLACKHOLE, Priority: 10}
		if err := netlink.RouteReplace(&guard); err != nil {
			t.Fatal(err)
		}
		h.routes["unknown"] = guard
		if routes, err := netlink.RouteGet(net.ParseIP("192.0.2.53")); err == nil && len(routes) > 0 {
			t.Fatal("unmarked DNS escaped unknown ownership", routes)
		}
		h.transportDNS.Store(&hostTransportDNSConfig{base: dns.OSConfig{Nameservers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}})
		resolver := &net.Resolver{PreferGo: true, Dial: h.dialTransportDNS}
		lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ips, err := resolver.LookupNetIP(lookupCtx, "ip4", "underlay.example.")
		if stats, readErr := os.ReadFile("/proc/net/netstat"); readErr == nil {
			t.Logf("kernel counters: %s", stats)
		}
		if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.42") {
			question, _ := os.ReadFile(filepath.Join(dir, "query-received"))
			t.Fatalf("marked UDP/TCP transport reply blocked by unknown ownership: %v, %v; underlay received %s", ips, err, question)
		}
		return
	}
	dev, err := tun.CreateTUN("dns-wrong-tail", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	wrong, err := netlink.LinkByName("dns-wrong-tail")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(wrong); err != nil {
		t.Fatal(err)
	}
	route := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix("192.0.2.53/32")), LinkIndex: wrong.Attrs().Index}
	if err := netlink.RouteAdd(&route); err != nil {
		t.Fatal(err)
	}
	defer netlink.RouteDel(&route)
	reply, err := h.hostDNSExchange(ctx, "192.0.2.53:53", mustDNSQuery(t, "underlay.example."), "udp")
	if err != nil {
		t.Fatal("UDP/TCP fallback did not bypass profile route", err)
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(reply); err != nil || len(answer.Answers) != 1 {
		t.Fatal("invalid underlay answer", err)
	}
}

func TestHostDNSUnderlayHelper(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" || os.Getenv("TAILSCALE_DNS_HELPER") != "1" {
		t.Skip("private DNS helper")
	}
	dir := os.Getenv("HOST_DNS_FIXTURE_DIR")
	if err := tstest.WaitFor(3*time.Second, func() error {
		link, err := netlink.LinkByName("dns-peer")
		if err != nil {
			return err
		}
		addr, _ := netlink.ParseAddr("192.0.2.53/24")
		if err := netlink.AddrAdd(link, addr); err != nil {
			return err
		}
		return netlink.LinkSetUp(link)
	}); err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", "192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp4", "192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		size, from, err := udp.ReadFrom(buf)
		if err != nil {
			done <- err
			return
		}
		var q dnsmessage.Message
		if err := q.Unpack(buf[:size]); err != nil {
			done <- err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "query-received"), []byte(from.String()), 0600); err != nil {
			done <- err
			return
		}
		q.Response, q.Truncated = true, true
		bs, _ := q.Pack()
		_, err = udp.WriteTo(bs, from)
		done <- err
	}()
	conn, err := tcp.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		t.Fatal(err)
	}
	bs := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, bs); err != nil {
		t.Fatal(err)
	}
	var q dnsmessage.Message
	if err := q.Unpack(bs); err != nil {
		t.Fatal(err)
	}
	q.Response = true
	q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}}}}
	bs, err = q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(size[:], uint16(len(bs)))
	if _, err := conn.Write(append(size[:], bs...)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(fmt.Errorf("UDP truncated reply: %w", err))
	}
	// Keep the veth namespace alive until the parent has consumed the TCP reply.
	if err := tstest.WaitFor(15*time.Second, func() error {
		_, err := os.Stat(filepath.Join(dir, "done"))
		return err
	}); err != nil {
		t.Fatal("DNS fixture was not released by its parent", err)
	}
}

// Script DNS over in-memory connections: every UDP reply is truncated, then
// TCP supplies a valid reply, a mismatched ID/question, or a short frame.
func TestHostDNSTCPValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	url, _ := startControl(t)
	primary, _, _ := startServer(t, ctx, url, "tcp-validation")
	for _, mode := range []string{"valid", "wrong-id", "wrong-question", "short", "truncated", "fallback", "truncated-fallback"} {
		t.Run(mode, func(t *testing.T) {
			d := &tsdial.Dialer{}
			defer d.Close()
			var workers sync.WaitGroup
			var udpDials atomic.Int64
			defer workers.Wait()
			d.SetSystemDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
				if network == "udp" {
					udpDials.Add(1)
				}
				client, server := net.Pipe()
				workers.Go(func() {
					defer server.Close()
					server.SetDeadline(time.Now().Add(2 * time.Second))
					var bs []byte
					if network == "tcp" {
						var size [2]byte
						if _, err := io.ReadFull(server, size[:]); err != nil {
							return
						}
						bs = make([]byte, binary.BigEndian.Uint16(size[:]))
						if _, err := io.ReadFull(server, bs); err != nil {
							return
						}
					} else {
						bs = make([]byte, 4096)
						n, err := server.Read(bs)
						if err != nil {
							return
						}
						bs = bs[:n]
					}
					var msg dnsmessage.Message
					if msg.Unpack(bs) != nil {
						return
					}
					msg.Response = true
					msg.Truncated = network == "udp"
					if network == "tcp" {
						responseMode := mode
						if mode == "fallback" && address == "192.0.2.53:53" {
							responseMode = "wrong-id"
						}
						if mode == "truncated-fallback" && address == "192.0.2.53:53" {
							responseMode = "truncated"
						}
						switch responseMode {
						case "truncated":
							msg.Truncated = true
						case "wrong-id":
							msg.ID++
						case "wrong-question":
							msg.Questions[0].Name = dnsmessage.MustNewName("other.example.")
						case "short":
							server.Write([]byte{0, 50, 1})
							return
						}
					}
					reply, err := msg.Pack()
					if err != nil {
						return
					}
					if network == "tcp" {
						size := make([]byte, 2)
						binary.BigEndian.PutUint16(size, uint16(len(reply)))
						reply = append(size, reply...)
					}
					server.Write(reply)
				})
				return client, nil
			})
			h := &hostNetwork{primary: &Server{lb: primary.lb, dialer: d}, base: dns.OSConfig{Nameservers: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")}}}
			h.network.store(mustHostNetwork(nil, primary))
			q := mustDNSQuery(t, "public.example.")
			reply, err := h.hostDNSExchange(ctx, "192.0.2.53:53", q, "udp")
			if mode == "valid" {
				if err != nil || len(reply) == 0 {
					t.Fatal("valid TCP fallback failed", err)
				}
			} else if err == nil || len(reply) != 0 {
				t.Error("invalid exchange exposed response bytes", err, len(reply))
			}
			before := udpDials.Load()
			reply, err = h.queryBaseDNS(ctx, q, "tcp")
			if got := udpDials.Load(); got != before {
				t.Errorf("TCP client caused %d upstream UDP queries", got-before)
			}
			if mode == "valid" || mode == "fallback" || mode == "truncated-fallback" {
				if err != nil || len(reply) == 0 {
					t.Fatal("valid base response rejected", err)
				}
			} else if err == nil || len(reply) != 0 {
				t.Fatal("all failed base resolvers produced an answer", err, len(reply))
			}
		})
	}
}

func TestHostDNSProfileForwardsEDNS(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{Listener: ln, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		var reply mdns.Msg
		reply.SetReply(q)
		opt := q.IsEdns0()
		if opt == nil || !opt.Do() || q.Id != 4321 || !q.CheckingDisabled {
			reply.Rcode = mdns.RcodeRefused
		} else {
			reply.SetEdns0(opt.UDPSize(), true)
			reply.Answer = []mdns.RR{&mdns.TXT{
				Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeTXT, Class: mdns.ClassINET, Ttl: 60},
				Txt: []string{"preserved"},
			}}
		}
		_ = w.WriteMsg(&reply)
	})}
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = srv.Shutdown()
		_ = ln.Close()
		<-done
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	url, control := startControl(t)
	control.SetDNSConfig(&tailcfg.DNSConfig{Resolvers: []*dnstype.Resolver{{Addr: ln.Addr().String()}}})
	primary, _, _ := startServer(t, ctx, url, "host-edns")
	h := &hostNetwork{primary: primary, opts: HostOptions{Logf: logger.Discard}}
	h.network.store(mustHostNetwork(nil, primary))
	var req mdns.Msg
	req.SetQuestion("staging.example.", mdns.TypeTXT)
	req.Id = 4321
	req.CheckingDisabled = true
	req.SetEdns0(1232, true)
	wire, err := req.Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply, err := h.dnsQuery(ctx, wire, "tcp")
	if err != nil {
		t.Fatal(err)
	}
	var answer mdns.Msg
	if err := answer.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	opt := answer.IsEdns0()
	if answer.Truncated || answer.Rcode != mdns.RcodeSuccess || len(answer.Answer) != 1 || opt == nil || !opt.Do() {
		t.Fatalf("profile returned an incomplete DNSSEC response: %s", &answer)
	}
}
