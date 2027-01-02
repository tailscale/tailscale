// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_outboundproxy && !ts_omit_dns

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/proxy"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/socks5"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/util/must"
)

type fakeDNSServer struct {
	pc       net.PacketConn
	mu       sync.Mutex
	addrs    map[string][]netip.Addr
	servfail map[string]bool
	queries  []string
}

func startFakeDNSServer(t *testing.T, addrs map[string][]netip.Addr, servfail map[string]bool) *fakeDNSServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening for fake DNS: %v", err)
	}
	f := &fakeDNSServer{
		pc:       pc,
		addrs:    addrs,
		servfail: servfail,
	}
	t.Cleanup(func() { pc.Close() })
	go f.serve()
	return f
}

func (f *fakeDNSServer) addr() string {
	return f.pc.LocalAddr().String()
}

func (f *fakeDNSServer) resetQueries() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = nil
}

func (f *fakeDNSServer) queried(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := strings.ToLower(name)
	for _, q := range f.queries {
		if q == want {
			return true
		}
	}
	return false
}

func (f *fakeDNSServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, src, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go f.respond(pkt, src)
	}
}

func (f *fakeDNSServer) respond(query []byte, src net.Addr) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return
	}
	q, err := p.Question()
	if err != nil {
		return
	}
	qname := strings.ToLower(q.Name.String())
	f.mu.Lock()
	f.queries = append(f.queries, qname)
	sf := f.servfail[qname]
	var ips []netip.Addr
	if !sf {
		for _, ip := range f.addrs[qname] {
			if (q.Type == dnsmessage.TypeA && ip.Is4()) || (q.Type == dnsmessage.TypeAAAA && ip.Is6()) {
				ips = append(ips, ip)
			}
		}
	}
	f.mu.Unlock()

	rcode := dnsmessage.RCodeNameError
	if sf {
		rcode = dnsmessage.RCodeServerFailure
	} else if len(ips) > 0 {
		rcode = dnsmessage.RCodeSuccess
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               hdr.ID,
		Response:         true,
		RecursionDesired: hdr.RecursionDesired,
		RCode:            rcode,
	})
	if err := b.StartQuestions(); err != nil {
		return
	}
	if err := b.Question(q); err != nil {
		return
	}
	if err := b.StartAnswers(); err != nil {
		return
	}
	for _, ip := range ips {
		rh := dnsmessage.ResourceHeader{
			Name:  q.Name,
			Type:  q.Type,
			Class: dnsmessage.ClassINET,
			TTL:   60,
		}
		if ip.Is4() {
			var a dnsmessage.AResource
			a.A = ip.As4()
			if err := b.AResource(rh, a); err != nil {
				return
			}
		} else {
			var aaaa dnsmessage.AAAAResource
			aaaa.AAAA = ip.As16()
			if err := b.AAAAResource(rh, aaaa); err != nil {
				return
			}
		}
	}
	resp, err := b.Finish()
	if err != nil {
		return
	}
	f.pc.WriteTo(resp, src)
}

func dialViaSOCKS5(socksAddr, targetAddr string) (string, error) {
	d, err := proxy.SOCKS5("tcp", socksAddr, nil, &net.Dialer{Timeout: 5 * time.Second})
	if err != nil {
		return "", err
	}
	conn, err := d.Dial("tcp", targetAddr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		return "", err
	}
	return string(got), nil
}

func dialViaHTTPConnect(proxyAddr, targetAddr string) (string, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr); err != nil {
		return "", err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("CONNECT returned %s", resp.Status)
	}
	got, err := io.ReadAll(br)
	if err != nil {
		return "", err
	}
	return string(got), nil
}

func TestUserspaceSOCKS5SplitDNS(t *testing.T) {
	envknob.SetNoLogsNoSupport()

	// Loopback test servers require netns to be disabled.
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })

	// Target TCP server that responds with "ok" on each connection.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backendLn.Close() })
	backendPort := backendLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.Write([]byte("ok"))
			}(c)
		}
	}()

	splitDNS := startFakeDNSServer(t, map[string][]netip.Addr{
		"app.corp.example.test.": {netip.MustParseAddr("127.0.0.1")},
	}, map[string]bool{
		"broken.corp.example.test.": true,
	})

	// Fake host resolver answers public names and intentionally has answers
	// for the failing split-DNS names so any leak to host DNS is caught.
	hostDNS := startFakeDNSServer(t, map[string][]netip.Addr{
		"public.example.":            {netip.MustParseAddr("127.0.0.1")},
		"missing.corp.example.test.": {netip.MustParseAddr("127.0.0.1")},
		"broken.corp.example.test.":  {netip.MustParseAddr("127.0.0.1")},
	}, nil)

	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{
		DERPMap:        derpMap,
		MagicDNSDomain: "tail-scale.ts.net",
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
			Domains: []string{"corp.example.test"},
			Routes: map[string][]*dnstype.Resolver{
				"corp.example.test.": {{Addr: splitDNS.addr()}},
			},
			ExtraRecords: []tailcfg.DNSRecord{
				{Name: "extra.tail-scale.ts.net", Type: "A", Value: "127.0.0.1"},
			},
		},
		Logf: t.Logf,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)

	logID, err := logid.NewPrivateID()
	if err != nil {
		t.Fatal(err)
	}

	origArgs := args
	t.Cleanup(func() { args = origArgs })
	args.statedir = t.TempDir()
	args.tunname = "userspace-networking"
	args.socksAddr = ""
	args.httpProxyAddr = ""

	sys := tsd.NewSystem()
	nm := must.Get(netmon.New(sys.Bus.Get(), t.Logf))
	t.Cleanup(func() { nm.Close() })
	sys.NetMon.Set(nm)

	lb, err := getLocalBackend(t.Context(), t.Logf, logID.Public(), sys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lb.Shutdown)

	lb.ForTest().SetDNSLookupHostResolver(&net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, hostDNS.addr())
		},
	})

	prefs := ipn.NewPrefs()
	prefs.ControlURL = control.HTTPTestServer.URL
	prefs.Hostname = "node1"
	prefs.WantRunning = true
	prefs.CorpDNS = true
	if err := lb.Start(ipn.Options{UpdatePrefs: prefs}); err != nil {
		t.Fatalf("lb.Start: %v", err)
	}
	lb.StartLoginInteractive(t.Context())

	if err := tstest.WaitFor(15*time.Second, func() error {
		if lb.State() != ipn.Running || lb.NetMap() == nil {
			return fmt.Errorf("state=%v, hasNetMap=%v", lb.State(), lb.NetMap() != nil)
		}
		return nil
	}); err != nil {
		t.Fatalf("backend did not reach Running state: %v", err)
	}

	dialer := sys.Dialer.Get()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socksLn.Close() })
	ss := &socks5.Server{
		Logf:   logger.WithPrefix(t.Logf, "socks5: "),
		Dialer: dialer.UserDial,
	}
	go ss.Serve(socksLn)
	socksAddr := socksLn.Addr().String()

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: httpProxyHandler(dialer.UserDial)}
	t.Cleanup(func() { hs.Close() })
	go hs.Serve(httpLn)
	httpProxyAddr := httpLn.Addr().String()

	t.Run("split-dns", func(t *testing.T) {
		got, err := dialViaSOCKS5(socksAddr, fmt.Sprintf("app.corp.example.test:%d", backendPort))
		if err != nil {
			t.Fatalf("SOCKS5h dial to split-DNS name failed: %v", err)
		}
		if got != "ok" {
			t.Fatalf("got %q, want %q", got, "ok")
		}

		// Search-domain short name expands into the split-DNS domain.
		got, err = dialViaSOCKS5(socksAddr, fmt.Sprintf("app:%d", backendPort))
		if err != nil {
			t.Fatalf("SOCKS5h dial to search-domain short name failed: %v", err)
		}
		if got != "ok" {
			t.Fatalf("got %q, want %q", got, "ok")
		}

		// Outbound HTTP proxy CONNECT uses the same dialer.
		got, err = dialViaHTTPConnect(httpProxyAddr, fmt.Sprintf("app.corp.example.test:%d", backendPort))
		if err != nil {
			t.Fatalf("HTTP CONNECT to split-DNS name failed: %v", err)
		}
		if got != "ok" {
			t.Fatalf("got %q, want %q", got, "ok")
		}
	})

	t.Run("magicdns-and-extra-records", func(t *testing.T) {
		got, err := dialViaSOCKS5(socksAddr, fmt.Sprintf("extra.tail-scale.ts.net:%d", backendPort))
		if err != nil {
			t.Fatalf("SOCKS5h dial to ExtraRecord name failed: %v", err)
		}
		if got != "ok" {
			t.Fatalf("got %q, want %q", got, "ok")
		}

		// MagicDNS peer name still resolves to self's tailnet IP.
		ips, err := lb.LookupIP(t.Context(), "ip4", "node1")
		if err != nil {
			t.Fatalf("LookupIP(node1): %v", err)
		}
		selfV4 := lb.NetMap().GetAddresses().At(0).Addr()
		if len(ips) != 1 || ips[0] != selfV4 {
			t.Fatalf("LookupIP(node1) = %v, want [%v]", ips, selfV4)
		}
	})

	t.Run("public-name", func(t *testing.T) {
		hostDNS.resetQueries()
		got, err := dialViaSOCKS5(socksAddr, fmt.Sprintf("public.example:%d", backendPort))
		if err != nil {
			t.Fatalf("SOCKS5h dial to public name failed: %v", err)
		}
		if got != "ok" {
			t.Fatalf("got %q, want %q", got, "ok")
		}
		if !hostDNS.queried("public.example.") {
			t.Fatal("public name did not fall back to host resolver")
		}
	})

	t.Run("failed-split-dns-no-host-leak", func(t *testing.T) {
		hostDNS.resetQueries()
		for _, name := range []string{"missing.corp.example.test", "broken.corp.example.test"} {
			if _, err := dialViaSOCKS5(socksAddr, fmt.Sprintf("%s:%d", name, backendPort)); err == nil {
				t.Fatalf("SOCKS5h dial to %s unexpectedly succeeded", name)
			}
			if hostDNS.queried(name + ".") {
				t.Fatalf("failed split-DNS lookup for %s leaked to host resolver", name)
			}
		}
	})

	t.Run("accept-dns-false", func(t *testing.T) {
		if _, err := lb.EditPrefs(&ipn.MaskedPrefs{
			Prefs:      ipn.Prefs{CorpDNS: false},
			CorpDNSSet: true,
		}); err != nil {
			t.Fatalf("EditPrefs(CorpDNS=false): %v", err)
		}
		splitDNS.resetQueries()
		if got, err := dialViaSOCKS5(socksAddr, fmt.Sprintf("app.corp.example.test:%d", backendPort)); err == nil && got == "ok" {
			t.Fatal("SOCKS5h dial to split-DNS name reached split-DNS backend despite accept-dns=false")
		}
		if splitDNS.queried("app.corp.example.test.") {
			t.Fatal("split-DNS server was queried despite accept-dns=false")
		}

		// Re-enabling accept-dns restores split-DNS resolution.
		if _, err := lb.EditPrefs(&ipn.MaskedPrefs{
			Prefs:      ipn.Prefs{CorpDNS: true},
			CorpDNSSet: true,
		}); err != nil {
			t.Fatalf("EditPrefs(CorpDNS=true): %v", err)
		}
		got, err := dialViaSOCKS5(socksAddr, fmt.Sprintf("app.corp.example.test:%d", backendPort))
		if err != nil {
			t.Fatalf("SOCKS5h dial after re-enabling accept-dns failed: %v", err)
		}
		if got != "ok" {
			t.Fatalf("got %q, want %q", got, "ok")
		}
	})
}
