// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package resolver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"tailscale.com/control/controlknobs"
	"tailscale.com/health"
	"tailscale.com/net/dns/publicdns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/eventbus/eventbustest"
)

func (rr resolverAndDelay) String() string {
	return fmt.Sprintf("%v+%v", rr.name, rr.startDelay)
}

// setTCFlagInPacket sets the TC flag in a DNS packet (for testing).
func setTCFlagInPacket(packet []byte) {
	if len(packet) < headerBytes {
		return
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	flags |= dnsFlagTruncated
	binary.BigEndian.PutUint16(packet[2:4], flags)
}

// clearTCFlagInPacket clears the TC flag in a DNS packet (for testing).
func clearTCFlagInPacket(packet []byte) {
	if len(packet) < headerBytes {
		return
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	flags &^= dnsFlagTruncated
	binary.BigEndian.PutUint16(packet[2:4], flags)
}

// verifyEDNSBufferSize verifies a request has the expected EDNS buffer size.
func verifyEDNSBufferSize(t *testing.T, request []byte, expectedSize uint16) {
	t.Helper()
	ednsSize, hasEDNS := getEDNSBufferSize(request)
	if !hasEDNS {
		t.Fatalf("request should have EDNS OPT record")
	}
	if ednsSize != expectedSize {
		t.Fatalf("request EDNS size = %d, want %d", ednsSize, expectedSize)
	}
}

// setupForwarderWithTCPRetriesDisabled returns a forwarder modifier that disables TCP retries.
func setupForwarderWithTCPRetriesDisabled() func(*forwarder) {
	return func(fwd *forwarder) {
		fwd.controlKnobs = &controlknobs.Knobs{}
		fwd.controlKnobs.DisableDNSForwarderTCPRetries.Store(true)
	}
}

func TestResolversWithDelays(t *testing.T) {
	// query
	q := func(ss ...string) (ipps []*dnstype.Resolver) {
		for _, host := range ss {
			ipps = append(ipps, &dnstype.Resolver{Addr: host})
		}
		return
	}
	// output
	o := func(ss ...string) (rr []resolverAndDelay) {
		for _, s := range ss {
			var d time.Duration
			s, durStr, hasPlus := strings.Cut(s, "+")
			if hasPlus {
				var err error
				d, err = time.ParseDuration(durStr)
				if err != nil {
					panic(fmt.Sprintf("parsing duration in %q: %v", s, err))
				}
			}
			rr = append(rr, resolverAndDelay{
				name:       &dnstype.Resolver{Addr: s},
				startDelay: d,
			})
		}
		return
	}

	tests := []struct {
		name string
		in   []*dnstype.Resolver
		want []resolverAndDelay
	}{
		{
			name: "unknown-no-delays",
			in:   q("1.2.3.4", "2.3.4.5"),
			want: o("1.2.3.4", "2.3.4.5"),
		},
		{
			name: "google-all-ipv4",
			in:   q("8.8.8.8", "8.8.4.4"),
			want: o("https://dns.google/dns-query", "8.8.8.8+0.5s", "8.8.4.4+0.7s"),
		},
		{
			name: "google-only-ipv6",
			in:   q("2001:4860:4860::8888", "2001:4860:4860::8844"),
			want: o("https://dns.google/dns-query", "2001:4860:4860::8888+0.5s", "2001:4860:4860::8844+0.7s"),
		},
		{
			name: "google-all-four",
			in:   q("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"),
			want: o("https://dns.google/dns-query", "8.8.8.8+0.5s", "8.8.4.4+0.7s", "2001:4860:4860::8888+0.5s", "2001:4860:4860::8844+0.7s"),
		},
		{
			name: "quad9-one-v4-one-v6",
			in:   q("9.9.9.9", "2620:fe::fe"),
			want: o("https://dns.quad9.net/dns-query", "9.9.9.9+0.5s", "2620:fe::fe+0.5s"),
		},
		{
			name: "nextdns-ipv6-expand",
			in:   q("2a07:a8c0::c3:a884"),
			want: o("https://dns.nextdns.io/c3a884"),
		},
		{
			name: "nextdns-doh-input",
			in:   q("https://dns.nextdns.io/c3a884"),
			want: o("https://dns.nextdns.io/c3a884"),
		},
		{
			// ID-encoded Control D addresses are legacy port-53-only
			// endpoints (see #20433); they must not be upgraded to DoH and
			// instead pass through as ordinary port-53 resolvers.
			name: "controld-ipv6-id-encoded-not-doh",
			in:   q("2606:1a40:0:6:7b5b:5949:35ad:0"),
			want: o("2606:1a40:0:6:7b5b:5949:35ad:0"),
		},
		{
			// The free anycast resolvers (freedns.controld.com/pN) do serve
			// DoH and are upgraded.
			name: "controld-free-anycast-doh",
			in:   q("2606:1a40::1"),
			want: o("https://freedns.controld.com/p1", "2606:1a40::1+0.5s"),
		},
		{
			name: "controld-doh-input",
			in:   q("https://dns.controld.com/hyq3ipr2ct"),
			want: o("https://dns.controld.com/hyq3ipr2ct"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolversWithDelays(tt.in)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v; want %v", got, tt.want)
			}
		})
	}
}

func TestGetRCode(t *testing.T) {
	tests := []struct {
		name   string
		packet []byte
		want   dns.RCode
	}{
		{
			name:   "empty",
			packet: []byte{},
			want:   dns.RCode(5),
		},
		{
			name:   "too-short",
			packet: []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			want:   dns.RCode(5),
		},
		{
			name:   "noerror",
			packet: []byte{0xC4, 0xFE, 0x81, 0xA0, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01},
			want:   dns.RCode(0),
		},
		{
			name:   "refused",
			packet: []byte{0xee, 0xa1, 0x81, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
			want:   dns.RCode(5),
		},
		{
			name:   "nxdomain",
			packet: []byte{0x34, 0xf4, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01},
			want:   dns.RCode(3),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getRCode(tt.packet)
			if got != tt.want {
				t.Errorf("got %d; want %d", got, tt.want)
			}
		})
	}
}

var testDNS = flag.Bool("test-dns", false, "run tests that require a working DNS server")

func TestGetKnownDoHClientForProvider(t *testing.T) {
	var fwd forwarder
	c, ok := fwd.getKnownDoHClientForProvider("https://dns.google/dns-query")
	if !ok {
		t.Fatal("not found")
	}
	if !*testDNS {
		t.Skip("skipping without --test-dns")
	}
	res, err := c.Head("https://dns.google/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	t.Logf("Got: %+v", res)
}

// TestControlDPremiumDoHLive exercises the real DoH dial path against Control D's
// live infrastructure for a premium resolver, to confirm end-to-end that we use
// reachable DoH endpoints (see ESC-30: we previously synthesized per-resolver
// IPv6 addresses that only speak plaintext DNS on port 53 and refuse :443).
//
// It is disabled by default and only runs when TS_TEST_CONTROLD_RESOLVER_ID is
// set to a Control D premium resolver ID (the path component of a
// https://dns.controld.com/<id> DoH URL). For example:
//
//	TS_TEST_CONTROLD_RESOLVER_ID=abc123 go test ./net/dns/resolver/ \
//	    -run TestControlDPremiumDoHLive -v
//
// To reproduce the pre-fix failure, temporarily revert DoHIPsOfBase to return
// the controlDv6Gen-synthesized addresses: on an IPv6-only network this test
// then fails with a connection error instead of a successful response.
func TestControlDPremiumDoHLive(t *testing.T) {
	id := os.Getenv("TS_TEST_CONTROLD_RESOLVER_ID")
	if id == "" {
		t.Skip("set TS_TEST_CONTROLD_RESOLVER_ID=<premium resolver id> to run")
	}

	logf := tstest.WhileTestRunningLogger(t)
	bus := eventbustest.NewBus(t)
	netMon, err := netmon.New(bus, logf)
	if err != nil {
		t.Fatal(err)
	}
	var dialer tsdial.Dialer
	dialer.SetNetMon(netMon)
	dialer.SetBus(bus)
	fwd := newForwarder(logf, netMon, nil, &dialer, health.NewTracker(bus), nil)

	urlBase := "https://dns.controld.com/" + id
	c, ok := fwd.getKnownDoHClientForProvider(urlBase)
	if !ok {
		t.Fatalf("no known DoH client for %q", urlBase)
	}
	t.Logf("dialing DoH IPs: %v", publicdns.DoHIPsOfBase(urlBase))

	// Build an A query for example.com.
	builder := dns.NewBuilder(nil, dns.Header{RecursionDesired: true})
	builder.StartQuestions()
	if err := builder.Question(dns.Question{
		Name:  dns.MustNewName("example.com."),
		Type:  dns.TypeA,
		Class: dns.ClassINET,
	}); err != nil {
		t.Fatal(err)
	}
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := fwd.sendDoH(ctx, urlBase, c, query)
	if err != nil {
		t.Fatalf("sendDoH: %v", err)
	}
	if rcode := getRCode(res.Bs); rcode != dns.RCodeSuccess {
		t.Fatalf("got rcode %v, want success", rcode)
	}

	var p dns.Parser
	if _, err := p.Start(res.Bs); err != nil {
		t.Fatalf("parsing response: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("skipping questions: %v", err)
	}
	if _, err := p.AnswerHeader(); err != nil {
		t.Fatalf("no answers returned: %v", err)
	}
	t.Logf("ControlD premium DoH query for example.com succeeded (%d bytes)", len(res.Bs))
}

func BenchmarkNameFromQuery(b *testing.B) {
	builder := dns.NewBuilder(nil, dns.Header{})
	builder.StartQuestions()
	builder.Question(dns.Question{
		Name:  dns.MustNewName("foo.example."),
		Type:  dns.TypeA,
		Class: dns.ClassINET,
	})
	msg, err := builder.Finish()
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	b.ReportAllocs()
	for range b.N {
		_, _, err := nameFromQuery(msg)
		if err != nil {
			b.Fatal(err)
		}
	}
}

type testDNSServerOptions struct {
	SkipUDP bool
	SkipTCP bool

	// HangTCP accepts TCP connections and never answers them. With SkipTCP
	// nothing listens, so the connect fails fast instead.
	HangTCP bool

	// HangUDP reads UDP queries and never answers them.
	HangUDP bool

	// ResponseDelay is how long the server waits before answering, on either
	// transport.
	ResponseDelay time.Duration
}

func runDNSServer(tb testing.TB, opts *testDNSServerOptions, response []byte, onRequest func(bool, []byte)) (port uint16) {
	if opts != nil && opts.SkipUDP && opts.SkipTCP {
		tb.Fatal("cannot skip both UDP and TCP servers")
	}

	logf := tstest.WhileTestRunningLogger(tb)

	tcpResponse := make([]byte, len(response)+2)
	binary.BigEndian.PutUint16(tcpResponse, uint16(len(response)))
	copy(tcpResponse[2:], response)

	// Repeatedly listen until we can get the same port.
	const tries = 25
	var (
		tcpLn *net.TCPListener
		udpLn *net.UDPConn
		err   error
	)
	for range tries {
		if tcpLn != nil {
			tcpLn.Close()
			tcpLn = nil
		}

		tcpLn, err = net.ListenTCP("tcp4", &net.TCPAddr{
			IP:   net.IPv4(127, 0, 0, 1),
			Port: 0, // Choose one
		})
		if err != nil {
			tb.Fatal(err)
		}
		udpLn, err = net.ListenUDP("udp4", &net.UDPAddr{
			IP:   net.IPv4(127, 0, 0, 1),
			Port: tcpLn.Addr().(*net.TCPAddr).Port,
		})
		if err == nil {
			break
		}
	}
	if tcpLn == nil || udpLn == nil {
		if tcpLn != nil {
			tcpLn.Close()
		}
		if udpLn != nil {
			udpLn.Close()
		}

		// Skip instead of being fatal to avoid flaking on extremely
		// heavily-loaded CI systems.
		tb.Skipf("failed to listen on same port for TCP/UDP after %d tries", tries)
	}

	port = uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	handleConn := func(conn net.Conn) {
		defer conn.Close()

		// Read the length header, then the buffer
		var length uint16
		if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
			logf("error reading length header: %v", err)
			return
		}
		req := make([]byte, length)
		n, err := io.ReadFull(conn, req)
		if err != nil {
			logf("error reading query: %v", err)
			return
		}
		req = req[:n]
		onRequest(true, req)

		if opts != nil && opts.ResponseDelay > 0 {
			time.Sleep(opts.ResponseDelay)
		}

		// Write response
		if _, err := conn.Write(tcpResponse); err != nil {
			logf("error writing response: %v", err)
			return
		}
	}

	var wg sync.WaitGroup

	if opts == nil || !opts.SkipTCP {
		hangTCP := opts != nil && opts.HangTCP
		var hung []net.Conn
		var hungMu sync.Mutex
		if hangTCP {
			tb.Cleanup(func() {
				hungMu.Lock()
				defer hungMu.Unlock()
				for _, c := range hung {
					c.Close()
				}
			})
		}
		wg.Go(func() {
			for {
				conn, err := tcpLn.Accept()
				if err != nil {
					return
				}
				if hangTCP {
					hungMu.Lock()
					hung = append(hung, conn)
					hungMu.Unlock()
					continue
				}
				go handleConn(conn)
			}
		})
	}

	handleUDP := func(addr netip.AddrPort, req []byte) {
		onRequest(false, req)
		if opts != nil && opts.HangUDP {
			return
		}
		if opts != nil && opts.ResponseDelay > 0 {
			time.Sleep(opts.ResponseDelay)
		}
		if _, err := udpLn.WriteToUDPAddrPort(response, addr); err != nil {
			logf("error writing response: %v", err)
		}
	}

	if opts == nil || !opts.SkipUDP {
		wg.Go(func() {
			for {
				buf := make([]byte, 65535)
				n, addr, err := udpLn.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				buf = buf[:n]
				go handleUDP(addr, buf)
			}
		})
	}

	tb.Cleanup(func() {
		tcpLn.Close()
		udpLn.Close()
		logf("waiting for listeners to finish...")
		wg.Wait()
	})
	return
}

func makeLargeResponse(tb testing.TB, domain string) (request, response []byte) {
	name := dns.MustNewName(domain)

	builder := dns.NewBuilder(nil, dns.Header{Response: true})
	builder.StartQuestions()
	builder.Question(dns.Question{
		Name:  name,
		Type:  dns.TypeA,
		Class: dns.ClassINET,
	})
	builder.StartAnswers()
	for i := range 120 {
		builder.AResource(dns.ResourceHeader{
			Name:  name,
			Class: dns.ClassINET,
			TTL:   300,
		}, dns.AResource{
			A: [4]byte{127, 0, 0, byte(i)},
		})
	}

	var err error
	response, err = builder.Finish()
	if err != nil {
		tb.Fatal(err)
	}
	if len(response) <= maxResponseBytes {
		tb.Fatalf("got len(largeResponse)=%d, want > %d", len(response), maxResponseBytes)
	}

	// Our request is a single A query for the domain in the answer, above.
	request = makeTestRequest(tb, domain, dns.TypeA, 0)

	return
}

// newTestForwarder returns a forwarder wired to a fresh event bus, netmon and
// dialer. modify, if non-nil, runs on it before it is returned.
func newTestForwarder(tb testing.TB, modify func(*forwarder)) *forwarder {
	logf := tstest.WhileTestRunningLogger(tb)
	bus := eventbustest.NewBus(tb)
	netMon, err := netmon.New(bus, logf)
	if err != nil {
		tb.Fatal(err)
	}

	var dialer tsdial.Dialer
	dialer.SetNetMon(netMon)
	dialer.SetBus(bus)

	fwd := newForwarder(logf, netMon, nil, &dialer, health.NewTracker(bus), nil)
	if modify != nil {
		modify(fwd)
	}
	return fwd
}

func runTestQuery(tb testing.TB, request []byte, modify func(*forwarder), ports ...uint16) ([]byte, error) {
	return runTestQueryWithFamily(tb, request, "udp", modify, ports...)
}

func runTestQueryWithFamily(tb testing.TB, request []byte, family string, modify func(*forwarder), ports ...uint16) ([]byte, error) {
	resolvers := make([]resolverAndDelay, len(ports))
	for i, port := range ports {
		resolvers[i].name = &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", port)}
	}
	return runTestQueryWithResolvers(tb, request, family, modify, resolvers...)
}

// runTestQueryWithResolvers is runTestQueryWithFamily for tests that need a
// resolver the port-based helpers can't express, such as one with a non-IP
// address or a startDelay.
func runTestQueryWithResolvers(tb testing.TB, request []byte, family string, modify func(*forwarder), resolvers ...resolverAndDelay) ([]byte, error) {
	fwd := newTestForwarder(tb, modify)

	rpkt := packet{
		bs:     request,
		family: family,
		addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
	}

	rchan := make(chan *Response, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	tb.Cleanup(cancel)
	err := fwd.forwardWithDestChan(ctx, rpkt, rchan, resolvers...)
	select {
	case res := <-rchan:
		return res.Bs, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// makeTestRequest returns a new DNS request for the given domain.
// If queryType is 0, it defaults to TypeA. If ednsSize > 0, it adds an EDNS OPT record.
func makeTestRequest(tb testing.TB, domain string, queryType dns.Type, ednsSize uint16) []byte {
	tb.Helper()
	if queryType == 0 {
		queryType = dns.TypeA
	}
	name := dns.MustNewName(domain)
	builder := dns.NewBuilder(nil, dns.Header{})
	builder.StartQuestions()
	builder.Question(dns.Question{
		Name:  name,
		Type:  queryType,
		Class: dns.ClassINET,
	})
	if ednsSize > 0 {
		builder.StartAdditionals()
		builder.OPTResource(dns.ResourceHeader{
			Name:  dns.MustNewName("."),
			Type:  dns.TypeOPT,
			Class: dns.Class(ednsSize),
		}, dns.OPTResource{})
	}
	request, err := builder.Finish()
	if err != nil {
		tb.Fatal(err)
	}
	return request
}

// makeTestResponse returns a new Type A response for the given domain,
// with the specified status code and zero or more addresses.
func makeTestResponse(tb testing.TB, domain string, code dns.RCode, addrs ...netip.Addr) []byte {
	tb.Helper()
	name := dns.MustNewName(domain)
	builder := dns.NewBuilder(nil, dns.Header{
		Response:      true,
		Authoritative: true,
		RCode:         code,
	})
	builder.StartQuestions()
	q := dns.Question{
		Name:  name,
		Type:  dns.TypeA,
		Class: dns.ClassINET,
	}
	builder.Question(q)
	if len(addrs) > 0 {
		builder.StartAnswers()
		for _, addr := range addrs {
			builder.AResource(dns.ResourceHeader{
				Name:  q.Name,
				Class: q.Class,
				TTL:   120,
			}, dns.AResource{
				A: addr.As4(),
			})
		}
	}
	response, err := builder.Finish()
	if err != nil {
		tb.Fatal(err)
	}
	return response
}

func mustRunTestQuery(tb testing.TB, request []byte, modify func(*forwarder), ports ...uint16) []byte {
	resp, err := runTestQuery(tb, request, modify, ports...)
	if err != nil {
		tb.Fatalf("error making request: %v", err)
	}
	return resp
}

func beVerbose(f *forwarder) {
	f.verboseFwd = true
}

// makeEDNSResponse creates a DNS response of approximately the specified size
// with TXT records and an OPT record. The response will NOT have the TC flag set
// (simulating a non-compliant server that doesn't set TC when response exceeds EDNS buffer).
// The actual size may vary significantly due to DNS packet structure constraints.
func makeEDNSResponse(tb testing.TB, domain string, targetSize int) []byte {
	tb.Helper()
	// Use makeResponseOfSize with includeOPT=true
	// Allow significant variance since DNS packet sizes are hard to predict exactly
	// Use a combination of fixed tolerance (200 bytes) and percentage (25%) for larger targets
	response := makeResponseOfSize(tb, domain, targetSize, true)
	actualSize := len(response)
	maxVariance := 200
	if targetSize > 400 {
		// For larger targets, allow 25% variance
		maxVariance = targetSize * 25 / 100
	}
	if actualSize < targetSize-maxVariance || actualSize > targetSize+maxVariance {
		tb.Fatalf("response size = %d, want approximately %d (variance: %d, allowed: ±%d)",
			actualSize, targetSize, actualSize-targetSize, maxVariance)
	}
	return response
}

func TestEDNSBufferSizeTruncation(t *testing.T) {
	const domain = "edns-test.example.com."
	const ednsBufferSize = 500 // Small EDNS buffer
	const responseSize = 800   // Response exceeds EDNS but < maxResponseBytes

	// Create a response that exceeds EDNS buffer size but doesn't have TC flag set
	response := makeEDNSResponse(t, domain, responseSize)

	// Create a request with EDNS buffer size
	request := makeTestRequest(t, domain, dns.TypeTXT, ednsBufferSize)
	verifyEDNSBufferSize(t, request, ednsBufferSize)

	// Verify response doesn't have TC flag set initially
	if truncatedFlagSet(response) {
		t.Fatal("test response should not have TC flag set initially")
	}

	// Set up test DNS server
	port := runDNSServer(t, nil, response, func(isTCP bool, gotRequest []byte) {
		verifyEDNSBufferSize(t, gotRequest, ednsBufferSize)
	})

	// Disable TCP retries to ensure we test UDP path
	resp := mustRunTestQuery(t, request, setupForwarderWithTCPRetriesDisabled(), port)

	// Verify the response has TC flag set by forwarder
	if !truncatedFlagSet(resp) {
		t.Errorf("TC flag not set in response (response size=%d, EDNS=%d)", len(resp), ednsBufferSize)
	}

	// The oversized response must have been replaced by a minimal
	// truncated one that fits the requestor's buffer and keeps the OPT RR.
	checkMinimalTruncatedResponse(t, resp, response, int(ednsBufferSize), true)
}

// checkMinimalTruncatedResponse verifies that got is the minimal truncated
// form of orig: same header (except for TC and the section counts), same
// question section, no answer or authority records, at most the OPT RR in the
// additional section (present iff wantOPT), and no larger than maxSize.
func checkMinimalTruncatedResponse(tb testing.TB, got, orig []byte, maxSize int, wantOPT bool) {
	tb.Helper()
	if len(got) > maxSize {
		tb.Errorf("truncated response is %d bytes, want <= %d", len(got), maxSize)
	}

	var gp, op dns.Parser
	gh, err := gp.Start(got)
	if err != nil {
		tb.Fatalf("parsing truncated response: %v", err)
	}
	oh, err := op.Start(orig)
	if err != nil {
		tb.Fatalf("parsing original response: %v", err)
	}
	if !gh.Truncated {
		tb.Errorf("TC flag not set in truncated response")
	}
	oh.Truncated = true
	if gh != oh {
		tb.Errorf("header = %+v, want %+v", gh, oh)
	}

	gq, err := gp.AllQuestions()
	if err != nil {
		tb.Fatalf("parsing questions of truncated response: %v", err)
	}
	oq, err := op.AllQuestions()
	if err != nil {
		tb.Fatalf("parsing questions of original response: %v", err)
	}
	if !reflect.DeepEqual(gq, oq) {
		tb.Errorf("questions = %+v, want %+v", gq, oq)
	}

	if ans, err := gp.AllAnswers(); err != nil || len(ans) != 0 {
		tb.Errorf("answers = %v (err %v), want none", ans, err)
	}
	if auth, err := gp.AllAuthorities(); err != nil || len(auth) != 0 {
		tb.Errorf("authorities = %v (err %v), want none", auth, err)
	}
	add, err := gp.AllAdditionals()
	if err != nil {
		tb.Fatalf("parsing additionals of truncated response: %v", err)
	}
	if !wantOPT {
		if len(add) != 0 {
			tb.Errorf("additionals = %v, want none", add)
		}
		return
	}
	if len(add) != 1 || add[0].Header.Type != dns.TypeOPT {
		tb.Fatalf("additionals = %v, want exactly one OPT RR", add)
	}
	// The OPT RR (UDP size, extended RCODE, version, DO bit, options) must
	// be carried over unchanged from the original response.
	if err := op.SkipAllAnswers(); err != nil {
		tb.Fatal(err)
	}
	if err := op.SkipAllAuthorities(); err != nil {
		tb.Fatal(err)
	}
	for {
		h, err := op.AdditionalHeader()
		if err != nil {
			tb.Fatalf("original response has no OPT RR: %v", err)
		}
		if h.Type != dns.TypeOPT {
			if err := op.SkipAdditional(); err != nil {
				tb.Fatal(err)
			}
			continue
		}
		body, err := op.OPTResource()
		if err != nil {
			tb.Fatal(err)
		}
		// The forwarder clamps the advertised UDP size of responses
		// it receives over UDP to maxResponseBytes (see clampEDNSSize).
		h.Class = min(h.Class, dns.Class(maxResponseBytes))
		if add[0].Header != h {
			tb.Errorf("OPT header = %+v, want %+v", add[0].Header, h)
		}
		if !reflect.DeepEqual(add[0].Body, &body) {
			tb.Errorf("OPT body = %+v, want %+v", add[0].Body, &body)
		}
		return
	}
}

// makeResponseOfSize creates a DNS response of approximately the specified size
// with TXT records. The response will NOT have the TC flag set initially.
// If includeOPT is true, an OPT record is added to the response.
func makeResponseOfSize(tb testing.TB, domain string, targetSize int, includeOPT bool) []byte {
	tb.Helper()
	name := dns.MustNewName(domain)

	// Estimate how many TXT records we need
	// Each TXT record with ~200 bytes of data adds roughly 220-230 bytes to the packet
	// (including DNS headers, name compression, etc.)
	bytesPerRecord := 220
	baseSize := 50 // Approximate base packet size (header + question)
	if includeOPT {
		baseSize += 11 // OPT record adds ~11 bytes
	}
	estimatedRecords := max((targetSize-baseSize)/bytesPerRecord, 1)

	// Start with estimated records and adjust
	txtLen := 200
	var response []byte
	var err error

	for range 10 {
		testBuilder := dns.NewBuilder(nil, dns.Header{
			Response:      true,
			Authoritative: true,
			RCode:         dns.RCodeSuccess,
		})
		testBuilder.StartQuestions()
		testBuilder.Question(dns.Question{
			Name:  name,
			Type:  dns.TypeTXT,
			Class: dns.ClassINET,
		})
		testBuilder.StartAnswers()

		for i := 0; i < estimatedRecords; i++ {
			txtValue := strings.Repeat("x", txtLen)
			testBuilder.TXTResource(dns.ResourceHeader{
				Name:  name,
				Type:  dns.TypeTXT,
				Class: dns.ClassINET,
				TTL:   300,
			}, dns.TXTResource{
				TXT: []string{txtValue},
			})
		}

		// Optionally add OPT record
		if includeOPT {
			testBuilder.StartAdditionals()
			testBuilder.OPTResource(dns.ResourceHeader{
				Name:  dns.MustNewName("."),
				Type:  dns.TypeOPT,
				Class: dns.Class(4096),
			}, dns.OPTResource{})
		}

		response, err = testBuilder.Finish()
		if err != nil {
			tb.Fatal(err)
		}

		actualSize := len(response)
		// Stop if we've reached or slightly exceeded the target
		// Allow up to 20% overshoot to avoid excessive iterations
		if actualSize >= targetSize && actualSize <= targetSize*120/100 {
			break
		}
		// If we've overshot significantly, we're done (better than undershooting)
		if actualSize > targetSize*120/100 {
			break
		}

		// Adjust for next attempt
		needed := targetSize - actualSize
		additionalRecords := (needed / bytesPerRecord) + 1
		estimatedRecords += additionalRecords
		if estimatedRecords > 200 {
			// If we need too many records, increase TXT length instead
			txtLen = 255         // Max single TXT string length
			bytesPerRecord = 280 // Adjusted estimate
			estimatedRecords = max((targetSize-baseSize)/bytesPerRecord, 1)
		}
	}

	// Ensure TC flag is NOT set initially
	clearTCFlagInPacket(response)

	return response
}

func TestCheckResponseSizeAndSetTC(t *testing.T) {
	const domain = "test.example.com."
	logf := func(format string, args ...any) {
		// Silent logger for tests
	}

	tests := []struct {
		name           string
		responseSize   int
		requestHasEDNS bool
		ednsSize       uint16
		family         string
		responseTCSet  bool // Whether response has TC flag set initially
		wantTCSet      bool // Whether TC flag should be set after function call
		skipIfNotExact bool // Skip test if we can't hit exact size (for edge cases)
	}{
		// Default UDP size (512 bytes) without EDNS
		{
			name:           "UDP_noEDNS_small_should_not_set_TC",
			responseSize:   400,
			requestHasEDNS: false,
			family:         "udp",
			wantTCSet:      false,
		},
		{
			name:           "UDP_noEDNS_512bytes_should_not_set_TC",
			responseSize:   512,
			requestHasEDNS: false,
			family:         "udp",
			wantTCSet:      false,
			skipIfNotExact: true,
		},
		{
			name:           "UDP_noEDNS_513bytes_should_set_TC",
			responseSize:   513,
			requestHasEDNS: false,
			family:         "udp",
			wantTCSet:      true,
			skipIfNotExact: true,
		},
		{
			name:           "UDP_noEDNS_large_should_set_TC",
			responseSize:   600,
			requestHasEDNS: false,
			family:         "udp",
			wantTCSet:      true,
		},

		// EDNS edge cases
		{
			name:           "UDP_EDNS_small_under_limit_should_not_set_TC",
			responseSize:   450,
			requestHasEDNS: true,
			ednsSize:       500,
			family:         "udp",
			wantTCSet:      false,
		},
		{
			name:           "UDP_EDNS_at_limit_should_not_set_TC",
			responseSize:   500,
			requestHasEDNS: true,
			ednsSize:       500,
			family:         "udp",
			wantTCSet:      false,
		},
		{
			name:           "UDP_EDNS_over_limit_should_set_TC",
			responseSize:   550,
			requestHasEDNS: true,
			ednsSize:       500,
			family:         "udp",
			wantTCSet:      true,
		},
		{
			name:           "UDP_EDNS_large_over_limit_should_set_TC",
			responseSize:   1500,
			requestHasEDNS: true,
			ednsSize:       1200,
			family:         "udp",
			wantTCSet:      true,
		},

		// Early return paths
		{
			name:         "TCP_query_should_skip",
			responseSize: 1000,
			family:       "tcp",
			wantTCSet:    false,
		},
		{
			name:         "response_too_small_should_skip",
			responseSize: headerBytes - 1,
			family:       "udp",
			wantTCSet:    false,
		},
		{
			name:         "response_exactly_headerBytes_should_not_set_TC",
			responseSize: headerBytes,
			family:       "udp",
			wantTCSet:    false,
		},
		{
			name:          "response_TC_already_set_should_skip",
			responseSize:  600,
			family:        "udp",
			responseTCSet: true,
			wantTCSet:     true, // Should remain set
		},
		{
			name:           "UDP_noEDNS_large_TC_already_set_should_skip",
			responseSize:   600,
			requestHasEDNS: false,
			family:         "udp",
			responseTCSet:  true,
			wantTCSet:      true, // Should remain set
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var response []byte

			// Create response of specified size
			if tt.responseSize < headerBytes {
				// For too-small test, create minimal invalid packet
				response = make([]byte, tt.responseSize)
				// Don't set any flags, just make it too small
			} else {
				response = makeResponseOfSize(t, domain, tt.responseSize, false)
				actualSize := len(response)

				// Only adjust expectations for UDP queries that go through size checking
				// TCP queries and other early-return cases should keep their original expectations
				if tt.family == "udp" && !tt.responseTCSet && actualSize >= headerBytes {
					// Determine the maximum allowed size based on request
					var maxSize int
					if tt.requestHasEDNS {
						maxSize = int(tt.ednsSize)
					} else {
						maxSize = 512 // default UDP size per RFC 1035
					}

					// For edge cases where exact size matters, verify we're close enough
					if tt.skipIfNotExact {
						// For 512/513 byte tests, we need to be very close
						if actualSize < tt.responseSize-10 || actualSize > tt.responseSize+10 {
							t.Skipf("skipping: could not create response close to target size %d (got %d)", tt.responseSize, actualSize)
						}
						// Function sets TC if response > maxSize, so adjust expectation based on actual size
						tt.wantTCSet = actualSize > maxSize
					} else {
						// For non-exact tests, adjust expectation based on actual response size
						// The function sets TC if actualSize > maxSize
						tt.wantTCSet = actualSize > maxSize
					}
				}
			}

			// Set TC flag initially if requested
			if tt.responseTCSet {
				setTCFlagInPacket(response)
			}

			// Create request with or without EDNS
			var ednsSize uint16
			if tt.requestHasEDNS {
				ednsSize = tt.ednsSize
			}
			request := makeTestRequest(t, domain, dns.TypeTXT, ednsSize)

			orig := bytes.Clone(response)

			// Call the function
			result := checkResponseSizeAndSetTC(response, request, tt.family, logf)

			// Responses to UDP queries that exceed the limit must be
			// replaced by a minimal truncated response; everything
			// else must be returned unchanged.
			maxSize := 512
			if tt.requestHasEDNS {
				maxSize = max(int(tt.ednsSize), 512)
			}
			wantTruncated := tt.family == "udp" && len(response) >= headerBytes && len(response) > maxSize

			// Verify TC flag state
			if len(result) >= headerBytes {
				hasTC := truncatedFlagSet(result)
				if hasTC != tt.wantTCSet {
					t.Errorf("TC flag: got %v, want %v (response size=%d)", hasTC, tt.wantTCSet, len(result))
				}
			} else if tt.responseSize >= headerBytes {
				// If we expected a valid response but got too small, that's unexpected
				t.Errorf("response too small (%d bytes) but expected valid response", len(result))
			}

			if wantTruncated {
				checkMinimalTruncatedResponse(t, result, orig, maxSize, false)
			} else if !bytes.Equal(result, orig) {
				t.Errorf("response changed although it fits:\ngot:  %x\nwant: %x", result, orig)
			}
		})
	}
}

// makeDNSKEYResponse returns a DNSSEC-style response to a DNSKEY query for
// domain: a header with RD, RA and AD set, n DNSKEY records with keyLen bytes
// of RDATA each, and (if withOPT) an OPT RR advertising udpSize with the DO bit
// set. This mirrors real-world responses for TLDs with large DNSKEY RRsets
// that exceed the common EDNS buffer size of 1232 bytes.
func makeDNSKEYResponse(tb testing.TB, domain string, n, keyLen int, withOPT bool, udpSize uint16) []byte {
	tb.Helper()
	name := dns.MustNewName(domain)
	const typeDNSKEY = dns.Type(48)
	b := dns.NewBuilder(nil, dns.Header{
		ID:                 0x1234,
		Response:           true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		AuthenticData:      true,
	})
	b.StartQuestions()
	b.Question(dns.Question{Name: name, Type: typeDNSKEY, Class: dns.ClassINET})
	b.StartAnswers()
	for i := range n {
		data := bytes.Repeat([]byte{byte(i)}, keyLen)
		if err := b.UnknownResource(dns.ResourceHeader{
			Name:  name,
			Type:  typeDNSKEY,
			Class: dns.ClassINET,
			TTL:   3600,
		}, dns.UnknownResource{Type: typeDNSKEY, Data: data}); err != nil {
			tb.Fatal(err)
		}
	}
	if withOPT {
		b.StartAdditionals()
		if err := b.OPTResource(dns.ResourceHeader{
			Name:  dns.MustNewName("."),
			Type:  dns.TypeOPT,
			Class: dns.Class(udpSize),
			TTL:   0x8000, // DO bit
		}, dns.OPTResource{}); err != nil {
			tb.Fatal(err)
		}
	}
	out, err := b.Finish()
	if err != nil {
		tb.Fatal(err)
	}
	return out
}

// TestCheckResponseSizeTruncates checks that responses to UDP queries that do
// not fit into the requestor's payload size are truncated to a minimal
// response rather than being sent in full with only the TC flag set.
func TestCheckResponseSizeTruncates(t *testing.T) {
	const domain = "example."
	logf := t.Logf
	const typeDNSKEY = dns.Type(48)

	t.Run("DNSSEC_DNSKEY_over_EDNS_1232", func(t *testing.T) {
		// Six DNSKEYs of ~200 bytes: about 1.3 KB, just over 1232.
		response := makeDNSKEYResponse(t, domain, 6, 200, true, 1232)
		if len(response) <= 1232 {
			t.Fatalf("test response is %d bytes, want > 1232", len(response))
		}
		request := makeTestRequest(t, domain, typeDNSKEY, 1232)
		got := checkResponseSizeAndSetTC(bytes.Clone(response), request, "udp", logf)
		checkMinimalTruncatedResponse(t, got, response, 1232, true)
	})

	t.Run("fits_EDNS_1232_unchanged", func(t *testing.T) {
		response := makeDNSKEYResponse(t, domain, 4, 200, true, 1232)
		if len(response) > 1232 {
			t.Fatalf("test response is %d bytes, want <= 1232", len(response))
		}
		request := makeTestRequest(t, domain, typeDNSKEY, 1232)
		got := checkResponseSizeAndSetTC(bytes.Clone(response), request, "udp", logf)
		if !bytes.Equal(got, response) {
			t.Errorf("response changed although it fits")
		}
	})

	t.Run("no_EDNS_in_request_drops_OPT", func(t *testing.T) {
		// RFC 6891, section 7: no OPT RR in the response if the
		// request had none.
		response := makeDNSKEYResponse(t, domain, 3, 200, true, 1232)
		request := makeTestRequest(t, domain, typeDNSKEY, 0)
		got := checkResponseSizeAndSetTC(bytes.Clone(response), request, "udp", logf)
		checkMinimalTruncatedResponse(t, got, response, 512, false)
	})

	t.Run("EDNS_below_512_treated_as_512", func(t *testing.T) {
		// RFC 6891, section 6.2.3: "Values lower than 512 MUST be
		// treated as equal to 512."
		response := makeDNSKEYResponse(t, domain, 2, 150, true, 1232)
		if len(response) <= 100 || len(response) > 512 {
			t.Fatalf("test response is %d bytes, want in (100, 512]", len(response))
		}
		request := makeTestRequest(t, domain, typeDNSKEY, 100)
		got := checkResponseSizeAndSetTC(bytes.Clone(response), request, "udp", logf)
		if !bytes.Equal(got, response) {
			t.Errorf("response changed although it fits into 512 bytes")
		}
	})

	t.Run("TC_already_set_but_oversized", func(t *testing.T) {
		// An upstream response that already has TC set must still be
		// cut down if it does not fit the client.
		response := makeDNSKEYResponse(t, domain, 6, 200, true, 1232)
		setTCFlagInPacket(response)
		request := makeTestRequest(t, domain, typeDNSKEY, 1232)
		got := checkResponseSizeAndSetTC(bytes.Clone(response), request, "udp", logf)
		checkMinimalTruncatedResponse(t, got, response, 1232, true)
	})

	t.Run("cut_mid_record", func(t *testing.T) {
		// A response that was cut in the middle of a record (as
		// sendUDP does for responses larger than maxResponseBytes):
		// the OPT RR is unreachable, so only header and question
		// are kept.
		full := makeDNSKEYResponse(t, domain, 8, 200, true, 1232)
		response := full[:len(full)-50]
		request := makeTestRequest(t, domain, typeDNSKEY, 1232)
		got := checkResponseSizeAndSetTC(bytes.Clone(response), request, "udp", logf)
		checkMinimalTruncatedResponse(t, got, full, 1232, false)
	})

	t.Run("unparseable_question", func(t *testing.T) {
		response := makeDNSKEYResponse(t, domain, 6, 200, true, 1232)
		// Replace everything after the header with a question name
		// that is a compression pointer to itself, plus padding so
		// that the message exceeds 512 bytes.
		response = response[:headerBytes]
		response = append(response, 0xc0, headerBytes)
		response = append(response, make([]byte, 600)...)
		request := makeTestRequest(t, domain, typeDNSKEY, 0)
		got := checkResponseSizeAndSetTC(bytes.Clone(response), request, "udp", logf)
		if len(got) != headerBytes {
			t.Fatalf("got %d bytes, want header only (%d bytes)", len(got), headerBytes)
		}
		if !truncatedFlagSet(got) {
			t.Errorf("TC flag not set")
		}
		if !bytes.Equal(got[:2], response[:2]) {
			t.Errorf("transaction ID changed")
		}
		if !bytes.Equal(got[4:headerBytes], make([]byte, 8)) {
			t.Errorf("section counts = %x, want all zero", got[4:headerBytes])
		}
	})

	t.Run("TCP_unchanged", func(t *testing.T) {
		response := makeDNSKEYResponse(t, domain, 6, 200, true, 1232)
		request := makeTestRequest(t, domain, typeDNSKEY, 1232)
		got := checkResponseSizeAndSetTC(bytes.Clone(response), request, "tcp", logf)
		if !bytes.Equal(got, response) {
			t.Errorf("TCP response changed")
		}
	})
}

func TestForwarderTCPFallback(t *testing.T) {
	const domain = "large-dns-response.tailscale.com."

	// Make a response that's very large, containing a bunch of localhost addresses.
	request, largeResponse := makeLargeResponse(t, domain)

	var sawTCPRequest atomic.Bool
	port := runDNSServer(t, nil, largeResponse, func(isTCP bool, gotRequest []byte) {
		if isTCP {
			t.Logf("saw TCP request")
			sawTCPRequest.Store(true)
		} else {
			t.Logf("saw UDP request")
		}

		if !bytes.Equal(request, gotRequest) {
			t.Errorf("invalid request\ngot: %+v\nwant: %+v", gotRequest, request)
		}
	})

	resp, err := runTestQueryWithFamily(t, request, "tcp", beVerbose, port)
	if err != nil {
		t.Fatalf("error making request: %v", err)
	}
	if !bytes.Equal(resp, largeResponse) {
		t.Errorf("invalid response\ngot: %+v\nwant: %+v", resp, largeResponse)
	}
	if !sawTCPRequest.Load() {
		t.Errorf("DNS server never saw TCP request")
	}

	// NOTE: can't assert that we see a UDP request here since we might
	// race and run the TCP query first. We test the UDP codepath in
	// TestForwarderTCPFallbackDisabled below, though.
}

// Test to ensure that if the UDP listener is unresponsive, we always make a
// TCP request even if we never get a response.
func TestForwarderTCPFallbackTimeout(t *testing.T) {
	const domain = "large-dns-response.tailscale.com."

	// Make a response that's very large, containing a bunch of localhost addresses.
	request, largeResponse := makeLargeResponse(t, domain)

	var sawTCPRequest atomic.Bool
	opts := &testDNSServerOptions{SkipUDP: true}
	port := runDNSServer(t, opts, largeResponse, func(isTCP bool, gotRequest []byte) {
		if isTCP {
			t.Logf("saw TCP request")
			sawTCPRequest.Store(true)
		} else {
			t.Error("saw unexpected UDP request")
		}

		if !bytes.Equal(request, gotRequest) {
			t.Errorf("invalid request\ngot: %+v\nwant: %+v", gotRequest, request)
		}
	})

	// The request is a UDP query without EDNS, so the large response that
	// came back over TCP must be truncated to fit into 512 bytes.
	resp := mustRunTestQuery(t, request, beVerbose, port)
	checkMinimalTruncatedResponse(t, resp, largeResponse, 512, false)
	if !sawTCPRequest.Load() {
		t.Errorf("DNS server never saw TCP request")
	}
}

func TestForwarderTCPFallbackDisabled(t *testing.T) {
	const domain = "large-dns-response.tailscale.com."

	// Make a response that's very large, containing a bunch of localhost addresses.
	request, largeResponse := makeLargeResponse(t, domain)

	var sawUDPRequest atomic.Bool
	port := runDNSServer(t, nil, largeResponse, func(isTCP bool, gotRequest []byte) {
		if isTCP {
			t.Error("saw unexpected TCP request")
		} else {
			t.Logf("saw UDP request")
			sawUDPRequest.Store(true)
		}

		if !bytes.Equal(request, gotRequest) {
			t.Errorf("invalid request\ngot: %+v\nwant: %+v", gotRequest, request)
		}
	})

	resp := mustRunTestQuery(t, request, func(fwd *forwarder) {
		fwd.verboseFwd = true
		setupForwarderWithTCPRetriesDisabled()(fwd)
	}, port)

	// The request is a UDP query without EDNS, so the client must get a
	// minimal truncated response that fits into 512 bytes, not the first
	// maxResponseBytes of the upstream response.
	checkMinimalTruncatedResponse(t, resp, largeResponse, 512, false)
	if !sawUDPRequest.Load() {
		t.Errorf("DNS server never saw UDP request")
	}
}

// Test to ensure that we propagate DNS errors
func TestForwarderTCPFallbackError(t *testing.T) {
	const domain = "error-response.tailscale.com."

	// Our response is a SERVFAIL
	response := makeTestResponse(t, domain, dns.RCodeServerFailure)

	// Our request is a single A query for the domain in the answer, above.
	request := makeTestRequest(t, domain, dns.TypeA, 0)

	var sawRequest atomic.Bool
	port := runDNSServer(t, nil, response, func(isTCP bool, gotRequest []byte) {
		sawRequest.Store(true)
		if !bytes.Equal(request, gotRequest) {
			t.Errorf("invalid request\ngot: %+v\nwant: %+v", gotRequest, request)
		}
	})

	resp, err := runTestQuery(t, request, beVerbose, port)
	if !sawRequest.Load() {
		t.Error("did not see DNS request")
	}
	if err != nil {
		t.Fatalf("wanted nil, got %v", err)
	}
	var parser dns.Parser
	respHeader, err := parser.Start(resp)
	if err != nil {
		t.Fatalf("parser.Start() failed: %v", err)
	}
	if got, want := respHeader.RCode, dns.RCodeServerFailure; got != want {
		t.Errorf("wanted %v, got %v", want, got)
	}
}

// TestForwarderIgnoresStrayDatagrams checks that a datagram that is not a
// reply to the query in flight can neither answer the query nor end it. The
// forwarder's upstream UDP socket is unconnected, so when reading a reply it
// has to sort out datagrams from other sources: a spoofed reply from another
// address carrying the query's transaction ID, a datagram from the resolver
// with the wrong transaction ID, and a datagram too short to hold a DNS
// header must all be ignored in favor of the resolver's real reply. A spoofed
// reply with no real reply behind it must never be returned to the client.
//
// See tailscale/corp#48187.
func TestForwarderIgnoresStrayDatagrams(t *testing.T) {
	const domain = "stray-datagram.example.com."

	// Use a nonzero query ID so that a real reply has to copy it from the
	// query, and so that a stray datagram can carry an ID that doesn't
	// match. The spoofed reply differs from the real one only in its
	// answer address, so returning it is detectable.
	const queryID = 0x1e5a
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	binary.BigEndian.PutUint16(request[0:2], queryID)
	realResponse := makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1"))
	spoofedResponse := makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.9"))
	binary.BigEndian.PutUint16(realResponse[0:2], queryID)
	binary.BigEndian.PutUint16(spoofedResponse[0:2], queryID)

	tests := []struct {
		name    string
		onQuery func(resolver, spoofer *net.UDPConn, dst netip.AddrPort)
		// wantNone is true when no reply should ever reach the client.
		wantNone bool
	}{
		{
			// A spoofed reply from some other source address, with
			// the transaction ID of the query, then the real reply.
			name: "wrong-source-right-txid",
			onQuery: func(resolver, spoofer *net.UDPConn, dst netip.AddrPort) {
				spoofer.WriteToUDPAddrPort(spoofedResponse, dst)
				resolver.WriteToUDPAddrPort(realResponse, dst)
			},
		},
		{
			// A datagram from the resolver with the wrong
			// transaction ID, then the real reply.
			name: "right-source-wrong-txid",
			onQuery: func(resolver, spoofer *net.UDPConn, dst netip.AddrPort) {
				badTxID := append([]byte(nil), spoofedResponse...)
				binary.BigEndian.PutUint16(badTxID[0:2], queryID+1)
				resolver.WriteToUDPAddrPort(badTxID, dst)
				resolver.WriteToUDPAddrPort(realResponse, dst)
			},
		},
		{
			// A datagram from the resolver too short to hold a DNS
			// header, then the real reply.
			name: "right-source-too-short",
			onQuery: func(resolver, spoofer *net.UDPConn, dst netip.AddrPort) {
				resolver.WriteToUDPAddrPort([]byte("not dns"), dst)
				resolver.WriteToUDPAddrPort(realResponse, dst)
			},
		},
		{
			// A spoofed reply with the right transaction ID from a
			// wrong source, and never a real reply.
			name:     "wrong-source-right-txid-no-reply",
			wantNone: true,
			onQuery: func(resolver, spoofer *net.UDPConn, dst netip.AddrPort) {
				spoofer.WriteToUDPAddrPort(spoofedResponse, dst)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The resolver the forwarder queries, and a second socket
			// standing in for a spoofer elsewhere on the network.
			resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			spoofer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer spoofer.Close()

			// On each query, aim the subtest's datagrams at the
			// forwarder's socket, whose address is the query's source.
			go func() {
				buf := make([]byte, 512)
				for {
					n, src, err := resolver.ReadFromUDPAddrPort(buf)
					if err != nil {
						return
					}
					if !bytes.Equal(buf[:n], request) {
						t.Errorf("invalid request\ngot:  %+v\nwant: %+v", buf[:n], request)
						return
					}
					tt.onQuery(resolver, spoofer, src)
				}
			}()

			logf := tstest.WhileTestRunningLogger(t)
			bus := eventbustest.NewBus(t)
			netMon, err := netmon.New(bus, logf)
			if err != nil {
				t.Fatal(err)
			}
			defer netMon.Close()

			var dialer tsdial.Dialer
			dialer.SetNetMon(netMon)
			dialer.SetBus(bus)

			fwd := newForwarder(logf, netMon, nil, &dialer, health.NewTracker(bus), nil)

			rpkt := packet{
				bs:     request,
				family: "udp",
				addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
			}
			rchan := make(chan *Response, 1)

			// When a reply is expected it should arrive promptly;
			// when none is, the query only has to outlast the
			// spoofed datagram.
			timeout := 5 * time.Second
			if tt.wantNone {
				timeout = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			resolverAddr, err := netip.ParseAddrPort(resolver.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			if err := fwd.forwardWithDestChan(ctx, rpkt, rchan,
				resolverAndDelay{name: &dnstype.Resolver{Addr: resolverAddr.String()}}); err != nil && !tt.wantNone {
				t.Fatalf("forwardWithDestChan: %v", err)
			}

			select {
			case res := <-rchan:
				if tt.wantNone {
					t.Fatalf("forwarder returned a reply anyway: %+v", res.Bs)
				}
				if !bytes.Equal(res.Bs, realResponse) {
					t.Errorf("invalid response\ngot:  %+v\nwant: %+v", res.Bs, realResponse)
				}
			case <-ctx.Done():
				if !tt.wantNone {
					t.Fatalf("timed out waiting for response: %v", ctx.Err())
				}
			}
		})
	}
}

// TestForwarderRcodeNoTCPRetry checks that an upstream REFUSED or SERVFAIL
// doesn't cost a TCP retry.
//
// REFUSED became a soft error in the fix for tailscale/tailscale#19053.
func TestForwarderRcodeNoTCPRetry(t *testing.T) {
	const domain = "rcode-no-retry.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)

	for _, rcode := range []dns.RCode{dns.RCodeRefused, dns.RCodeServerFailure} {
		t.Run(rcode.String(), func(t *testing.T) {
			response := makeTestResponse(t, domain, rcode)

			var sawTCPRequest atomic.Bool
			port := runDNSServer(t, nil, response, func(isTCP bool, gotRequest []byte) {
				if isTCP {
					sawTCPRequest.Store(true)
				}
			})

			resp, err := runTestQuery(t, request, beVerbose, port)
			if err != nil {
				t.Fatalf("runTestQuery: %v", err)
			}
			if !bytes.Equal(resp, response) {
				t.Errorf("invalid response\ngot: %+v\nwant: %+v", resp, response)
			}
			if sawTCPRequest.Load() {
				t.Error("upstream saw a TCP query; the rcode answer should not be retried")
			}
		})
	}
}

// runEchoDNSServer runs a UDP+TCP DNS server on a single loopback port that
// answers every query with response, rewritten to carry the query's
// transaction ID, the way a real upstream echoes it. Unlike runDNSServer, the
// reply always matches the query, so consecutive queries may vary their
// transaction IDs. It returns the port and counters of the queries the server
// received on each transport.
func runEchoDNSServer(tb testing.TB, response []byte) (port uint16, udpQueries, tcpQueries func() int64) {
	tb.Helper()
	logf := tstest.WhileTestRunningLogger(tb)

	var udpCount, tcpCount atomic.Int64

	// Repeatedly listen until we can get the same port for UDP and TCP.
	const tries = 25
	var (
		tcpLn *net.TCPListener
		udpLn *net.UDPConn
		err   error
	)
	for range tries {
		if tcpLn != nil {
			tcpLn.Close()
			tcpLn = nil
		}
		tcpLn, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			tb.Fatal(err)
		}
		udpLn, err = net.ListenUDP("udp4", &net.UDPAddr{
			IP:   net.IPv4(127, 0, 0, 1),
			Port: tcpLn.Addr().(*net.TCPAddr).Port,
		})
		if err == nil {
			break
		}
	}
	if tcpLn == nil || udpLn == nil {
		if tcpLn != nil {
			tcpLn.Close()
		}
		if udpLn != nil {
			udpLn.Close()
		}
		tb.Skipf("failed to listen on same port for TCP/UDP after %d tries", tries)
	}
	port = uint16(tcpLn.Addr().(*net.TCPAddr).Port)

	reply := func(req []byte) []byte {
		res := append([]byte(nil), response...)
		copy(res[0:2], req[0:2]) // echo the query's transaction ID
		return res
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			tcpCount.Add(1)
			wg.Go(func() {
				defer conn.Close()
				var length uint16
				if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
					logf("error reading length header: %v", err)
					return
				}
				req := make([]byte, length)
				if _, err := io.ReadFull(conn, req); err != nil {
					logf("error reading query: %v", err)
					return
				}
				res := reply(req)
				out := make([]byte, len(res)+2)
				binary.BigEndian.PutUint16(out, uint16(len(res)))
				copy(out[2:], res)
				if _, err := conn.Write(out); err != nil {
					logf("error writing response: %v", err)
				}
			})
		}
	})
	wg.Go(func() {
		for {
			buf := make([]byte, 65535)
			n, addr, err := udpLn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			udpCount.Add(1)
			go udpLn.WriteToUDPAddrPort(reply(buf[:n]), addr)
		}
	})

	tb.Cleanup(func() {
		tcpLn.Close()
		udpLn.Close()
		wg.Wait()
	})
	return port, udpCount.Load, tcpCount.Load
}

// TestForwarderRefusedBackoff checks that an upstream that answers REFUSED is
// not re-queried in a tight loop when the client keeps retrying the same
// question: after the first refusal, further queries within refusedCacheTTL
// are answered from the refusal cache, with the retry's transaction ID, and
// reach neither the upstream's UDP port nor its TCP port. Once the cached
// refusal expires, the upstream is asked again.
//
// See tailscale/tailscale#22162.
func TestForwarderRefusedBackoff(t *testing.T) {
	const domain = "refused-backoff.example.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	response := makeTestResponse(t, domain, dns.RCodeRefused)

	port, udpQueries, tcpQueries := runEchoDNSServer(t, response)

	// Long enough that the retry loop below finishes well inside one TTL,
	// short enough that waiting out the expiry below stays cheap.
	tstest.Replace(t, &refusedCacheTTL, time.Second)

	fwd := newTestForwarder(t, beVerbose)
	resolvers := []resolverAndDelay{{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", port)}}}

	query := func(txid uint16) []byte {
		t.Helper()
		req := append([]byte(nil), request...)
		binary.BigEndian.PutUint16(req[0:2], txid)
		rchan := make(chan *Response, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := fwd.forwardWithDestChan(ctx, packet{
			bs:     req,
			family: "udp",
			addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
		}, rchan, resolvers...); err != nil {
			t.Fatalf("forwardWithDestChan: %v", err)
		}
		select {
		case res := <-rchan:
			return res.Bs
		case <-ctx.Done():
			t.Fatalf("timed out waiting for response: %v", ctx.Err())
			return nil
		}
	}

	const queries = 100
	for i := range queries {
		// Each retry carries a new transaction ID, like a real client's.
		txid := uint16(i + 1)
		resp := query(txid)
		if got := binary.BigEndian.Uint16(resp[0:2]); got != txid {
			t.Fatalf("response %d: transaction ID = %d, want %d", i, got, txid)
		}
		if rcode := getRCode(resp); rcode != dns.RCodeRefused {
			t.Fatalf("response %d: rcode = %v, want REFUSED", i, rcode)
		}
	}

	// The loop above is a client retry storm, but only the first query may
	// reach the upstream; the rest must be answered from the refusal cache.
	if got := udpQueries(); got != 1 {
		t.Errorf("upstream saw %d UDP queries over %d client queries; want 1", got, queries)
	}
	if got := tcpQueries(); got != 0 {
		t.Errorf("upstream saw %d TCP connections over %d client queries; want 0", got, queries)
	}

	// The refusal is cached, not remembered forever: once the TTL passes,
	// the upstream is queried again (and refuses again).
	time.Sleep(refusedCacheTTL + 100*time.Millisecond)
	if resp := query(0xBEEF); getRCode(resp) != dns.RCodeRefused {
		t.Fatalf("rcode after cache expiry = %v, want REFUSED", getRCode(resp))
	}
	if got := udpQueries(); got != 2 {
		t.Errorf("upstream saw %d UDP queries after cache expiry; want 2", got)
	}
	if got := tcpQueries(); got != 0 {
		t.Errorf("upstream saw %d TCP connections after cache expiry; want 0", got)
	}
}

// TestForwarderRefusedCacheKeepsRaceWinner checks that a cached REFUSED from
// one resolver doesn't stop the other resolvers in the race from being
// queried: an upstream that keeps refusing is answered from the cache while a
// second upstream's NOERROR still reaches the client. This is the behavior
// added by the fix for tailscale/tailscale#19053, which must not regress.
func TestForwarderRefusedCacheKeepsRaceWinner(t *testing.T) {
	const domain = "refused-cache-race.example.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	refused := makeTestResponse(t, domain, dns.RCodeRefused)
	answer := makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1"))

	var refusedQueries, answeredQueries atomic.Int64
	refusingPort := runDNSServer(t, nil, refused, func(isTCP bool, gotRequest []byte) {
		refusedQueries.Add(1)
	})
	// The answering upstream is slower than the refusing one, as in the
	// split-DNS setups that hit #22162: the REFUSED always arrives first,
	// so the race's hold (not a scheduling accident) is what lets it win.
	// 350ms is an ordinary cross-region latency, well inside rcodeHoldGrace.
	answeringPort := runDNSServer(t, &testDNSServerOptions{ResponseDelay: 350 * time.Millisecond},
		answer, func(isTCP bool, gotRequest []byte) {
			answeredQueries.Add(1)
		})

	fwd := newTestForwarder(t, beVerbose)
	resolvers := []resolverAndDelay{
		{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", refusingPort)}},
		{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", answeringPort)}},
	}

	query := func() []byte {
		t.Helper()
		rchan := make(chan *Response, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := fwd.forwardWithDestChan(ctx, packet{
			bs:     request,
			family: "udp",
			addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
		}, rchan, resolvers...); err != nil {
			t.Fatalf("forwardWithDestChan: %v", err)
		}
		return (<-rchan).Bs
	}

	// Long enough that the cached refusal cannot expire mid-test.
	tstest.Replace(t, &refusedCacheTTL, 10*time.Second)

	// A first query populates the cache: the refusing upstream refuses and
	// the answering upstream wins the race.
	if resp := query(); !bytes.Equal(resp, answer) {
		t.Fatalf("invalid response\ngot:  %+v\nwant: %+v", resp, answer)
	}
	// The losing resolver's refusal is recorded by its send goroutine as it
	// finishes, which can trail the winning answer by a scheduler beat.
	// Wait for it so the queries below exercise the cache rather than the
	// race to record it.
	if err := tstest.WaitFor(5*time.Second, func() error {
		fwd.mu.Lock()
		defer fwd.mu.Unlock()
		if len(fwd.refusedAnswers) == 0 {
			return errors.New("refusal not cached yet")
		}
		return nil
	}); err != nil {
		t.Fatalf("waiting for the refusal to be cached: %v", err)
	}

	// The refusing upstream is now answered from the cache while the
	// answering upstream is still queried, and still wins.
	const queries = 5
	for range queries {
		if resp := query(); !bytes.Equal(resp, answer) {
			t.Errorf("invalid response\ngot:  %+v\nwant: %+v", resp, answer)
		}
	}

	if got := refusedQueries.Load(); got != 1 {
		t.Errorf("refusing upstream saw %d queries over %d client queries; want 1", got, queries+1)
	}
	if got := answeredQueries.Load(); got != queries+1 {
		t.Errorf("answering upstream saw %d queries over %d client queries; want %d", got, queries+1, queries+1)
	}
}

// dnsOptionCookie is the EDNS option code for DNS COOKIE (RFC 7873).
const dnsOptionCookie = 10

// refusedEchoResponse returns a REFUSED response for the query req that
// echoes the query's transaction ID, flags, question (with its original
// casing) and EDNS options, like an upstream that refuses the question but
// still honors DNS COOKIE.
func refusedEchoResponse(req []byte) ([]byte, error) {
	var msg dns.Message
	if err := msg.Unpack(req); err != nil {
		return nil, err
	}
	h := msg.Header
	h.Response = true
	h.Authoritative = true
	h.RCode = dns.RCodeRefused
	b := dns.NewBuilder(nil, h)
	b.StartQuestions()
	for _, q := range msg.Questions {
		b.Question(q)
	}
	for _, rr := range msg.Additionals {
		if opt, ok := rr.Body.(*dns.OPTResource); ok {
			b.StartAdditionals()
			b.OPTResource(rr.Header, *opt)
		}
	}
	return b.Finish()
}

// runRefusingEchoDNSServer starts a UDP DNS server that answers every query
// with refusedEchoResponse. onRequest, if non-nil, observes every query that
// reaches the upstream.
func runRefusingEchoDNSServer(tb testing.TB, onRequest func(req []byte)) (port uint16) {
	logf := tstest.WhileTestRunningLogger(tb)

	udpLn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { udpLn.Close() })

	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			buf := make([]byte, 65535)
			n, src, err := udpLn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			go func(req []byte, src netip.AddrPort) {
				if onRequest != nil {
					onRequest(req)
				}
				res, err := refusedEchoResponse(req)
				if err != nil {
					logf("building refused echo: %v", err)
					return
				}
				if _, err := udpLn.WriteToUDPAddrPort(res, src); err != nil {
					logf("writing refused echo: %v", err)
				}
			}(buf[:n], src)
		}
	})
	tb.Cleanup(func() {
		udpLn.Close()
		wg.Wait()
	})
	return uint16(udpLn.LocalAddr().(*net.UDPAddr).Port)
}

// refusedCacheTestQuery builds an A query for domain with the given
// transaction ID and recursion setting. If cookie is non-nil, the query
// carries an EDNS OPT record with that DNS COOKIE client cookie.
func refusedCacheTestQuery(tb testing.TB, domain string, txid uint16, rd bool, cookie []byte) []byte {
	tb.Helper()
	b := dns.NewBuilder(nil, dns.Header{ID: txid, RecursionDesired: rd})
	b.StartQuestions()
	b.Question(dns.Question{
		Name:  dns.MustNewName(domain),
		Type:  dns.TypeA,
		Class: dns.ClassINET,
	})
	if cookie != nil {
		b.StartAdditionals()
		b.OPTResource(dns.ResourceHeader{
			Name:  dns.MustNewName("."),
			Type:  dns.TypeOPT,
			Class: dns.ClassINET,
		}, dns.OPTResource{Options: []dns.Option{{Code: dnsOptionCookie, Data: cookie}}})
	}
	req, err := b.Finish()
	if err != nil {
		tb.Fatal(err)
	}
	return req
}

// forwardRefusedCacheQuery sends req through fwd and returns the parsed
// response message.
func forwardRefusedCacheQuery(tb testing.TB, fwd *forwarder, resolvers []resolverAndDelay, req []byte) *dns.Message {
	tb.Helper()
	rchan := make(chan *Response, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := fwd.forwardWithDestChan(ctx, packet{
		bs:     req,
		family: "udp",
		addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
	}, rchan, resolvers...); err != nil {
		tb.Fatalf("forwardWithDestChan: %v", err)
	}
	select {
	case res := <-rchan:
		var msg dns.Message
		if err := msg.Unpack(res.Bs); err != nil {
			tb.Fatalf("unpacking response: %v", err)
		}
		return &msg
	case <-ctx.Done():
		tb.Fatalf("timed out waiting for response: %v", ctx.Err())
		return nil
	}
}

// msgCookie returns the DNS COOKIE data carried by msg's EDNS options, or
// nil if it has none.
func msgCookie(msg *dns.Message) []byte {
	for _, rr := range msg.Additionals {
		if opt, ok := rr.Body.(*dns.OPTResource); ok {
			for _, o := range opt.Options {
				if o.Code == dnsOptionCookie {
					return o.Data
				}
			}
		}
	}
	return nil
}

// TestForwarderRefusedCachePerClientCookie checks that a cached REFUSED
// doesn't hand one client the DNS COOKIE (or other EDNS options) of another:
// two clients asking the same question with different cookies within one
// refusedCacheTTL each get a REFUSED carrying their own cookie, while the
// upstream is only asked once.
func TestForwarderRefusedCachePerClientCookie(t *testing.T) {
	const domain = "refused-cookie.example.com."
	tstest.Replace(t, &refusedCacheTTL, 10*time.Second)

	var queries atomic.Int64
	port := runRefusingEchoDNSServer(t, func(req []byte) { queries.Add(1) })

	fwd := newTestForwarder(t, beVerbose)
	resolvers := []resolverAndDelay{{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", port)}}}

	query := func(txid uint16, cookie []byte) *dns.Message {
		t.Helper()
		req := refusedCacheTestQuery(t, domain, txid, true, cookie)
		msg := forwardRefusedCacheQuery(t, fwd, resolvers, req)
		if msg.RCode != dns.RCodeRefused {
			t.Fatalf("transaction %d: rcode = %v, want REFUSED", txid, msg.RCode)
		}
		if msg.ID != txid {
			t.Fatalf("transaction %d: response ID = %d", txid, msg.ID)
		}
		return msg
	}

	// The first client's cookie is refused and the refusal cached.
	cookieA := []byte("COOKIEAA")
	if got := msgCookie(query(1, cookieA)); !bytes.Equal(got, cookieA) {
		t.Fatalf("first client's REFUSED carries cookie %q, want %q", got, cookieA)
	}

	// A second client asking the same question with its own cookie gets the
	// cached refusal, but with its own cookie, not the first client's.
	cookieB := []byte("COOKIEBB")
	if got := msgCookie(query(2, cookieB)); !bytes.Equal(got, cookieB) {
		t.Fatalf("second client's REFUSED carries cookie %q, want %q", got, cookieB)
	}

	if got := queries.Load(); got != 1 {
		t.Errorf("refusing upstream saw %d queries over 2 client queries; want 1", got)
	}
}

// TestForwarderRefusedCacheRDFlag checks that a cached REFUSED for a
// recursive query (RD=1) doesn't suppress the same question asked without
// recursion (RD=0), which the upstream may well answer: the RD=0 query is
// forwarded, not answered from the cache.
func TestForwarderRefusedCacheRDFlag(t *testing.T) {
	const domain = "refused-rd.example.com."
	tstest.Replace(t, &refusedCacheTTL, 10*time.Second)

	var queries atomic.Int64
	port := runRefusingEchoDNSServer(t, func(req []byte) { queries.Add(1) })

	fwd := newTestForwarder(t, beVerbose)
	resolvers := []resolverAndDelay{{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", port)}}}

	query := func(txid uint16, rd bool) *dns.Message {
		t.Helper()
		msg := forwardRefusedCacheQuery(t, fwd, resolvers, refusedCacheTestQuery(t, domain, txid, rd, nil))
		if msg.RCode != dns.RCodeRefused {
			t.Fatalf("transaction %d (rd=%v): rcode = %v, want REFUSED", txid, rd, msg.RCode)
		}
		if msg.RecursionDesired != rd {
			t.Fatalf("transaction %d (rd=%v): response rd = %v, want %v", txid, rd, msg.RecursionDesired, rd)
		}
		return msg
	}

	// A recursive query is refused; the refusal is cached.
	query(1, true)

	// The same question without recursion is a different question for the
	// refusing upstream: it must be forwarded, not suppressed by the
	// RD=1 refusal.
	query(2, false)
	if got := queries.Load(); got != 2 {
		t.Fatalf("refusing upstream saw %d queries; want 2 (the RD=0 query must be forwarded)", got)
	}

	// Another recursive query within the TTL is still answered from the
	// refusal cached for RD=1, reiterating the client's own RD flag.
	query(3, true)
	if got := queries.Load(); got != 2 {
		t.Errorf("refusing upstream saw %d queries; want 2", got)
	}
}

// TestForwarderRefusedCacheQNAMECase checks that a cached REFUSED doesn't
// replay the QNAME casing of the query that populated the cache: question
// names are case-insensitive, and the client must see its own casing.
func TestForwarderRefusedCacheQNAMECase(t *testing.T) {
	tstest.Replace(t, &refusedCacheTTL, 10*time.Second)

	var queries atomic.Int64
	port := runRefusingEchoDNSServer(t, func(req []byte) { queries.Add(1) })

	fwd := newTestForwarder(t, beVerbose)
	resolvers := []resolverAndDelay{{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", port)}}}

	query := func(txid uint16, domain string) *dns.Message {
		t.Helper()
		msg := forwardRefusedCacheQuery(t, fwd, resolvers, refusedCacheTestQuery(t, domain, txid, true, nil))
		if msg.RCode != dns.RCodeRefused {
			t.Fatalf("transaction %d (%s): rcode = %v, want REFUSED", txid, domain, msg.RCode)
		}
		if len(msg.Questions) != 1 {
			t.Fatalf("transaction %d: got %d questions, want 1", txid, len(msg.Questions))
		}
		if got := msg.Questions[0].Name.String(); got != domain {
			t.Errorf("transaction %d: response QNAME = %q, want the client's own %q", txid, got, domain)
		}
		return msg
	}

	// The first client's casing is refused and the refusal cached.
	query(1, "MiXeDcAsE.example.com.")

	// A second client writing the same name with different casing gets the
	// cached refusal, but with its own casing, not the first client's.
	query(2, "mIxEdCaSe.example.com.")

	if got := queries.Load(); got != 1 {
		t.Errorf("refusing upstream saw %d queries over 2 client queries; want 1", got)
	}
}

// TestForwarderRaceLoserNoReadError checks that the losing resolver in a race
// isn't counted in dns_query_fwd_udp_error_read when the query's teardown
// closes its socket.
func TestForwarderRaceLoserNoReadError(t *testing.T) {
	const domain = "race-loser.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	answer := makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1"))

	// The answering resolver holds its UDP answer until the silent one has
	// the query, so the losing sendUDP is past its write when the query ends.
	silentGotUDP := make(chan struct{}, 1)
	answering := runDNSServer(t, nil, answer, func(isTCP bool, gotRequest []byte) {
		if isTCP {
			return
		}
		select {
		case <-silentGotUDP:
		case <-time.After(5 * time.Second):
			t.Errorf("silent resolver never got the UDP query")
		}
	})
	// Bound on both transports but answering on neither, so its read is still
	// blocked when the other resolver's answer ends the query.
	silent := runDNSServer(t, &testDNSServerOptions{HangUDP: true, HangTCP: true},
		answer, func(isTCP bool, gotRequest []byte) {
			if !isTCP {
				silentGotUDP <- struct{}{}
			}
		})

	const queries = 20
	beforeRead := metricDNSFwdUDPErrorRead.Value()
	beforeCtxDone := metricDNSFwdUDPReadCtxDone.Value()
	for range queries {
		resp, err := runTestQuery(t, request, nil, answering, silent)
		if err != nil {
			t.Fatalf("runTestQuery: %v", err)
		}
		if !bytes.Equal(resp, answer) {
			t.Fatalf("invalid response\ngot: %+v\nwant: %+v", resp, answer)
		}
	}

	// Wait for every losing read to wake up, whichever counter it lands in,
	// before checking the counters.
	if err := tstest.WaitFor(10*time.Second, func() error {
		woke := (metricDNSFwdUDPReadCtxDone.Value() - beforeCtxDone) +
			(metricDNSFwdUDPErrorRead.Value() - beforeRead)
		if woke < queries {
			return fmt.Errorf("only %d of %d losing reads have woken up", woke, queries)
		}
		return nil
	}); err != nil {
		t.Fatalf("waiting for the losing resolvers to finish: %v", err)
	}
	if got := metricDNSFwdUDPErrorRead.Value() - beforeRead; got != 0 {
		t.Errorf("dns_query_fwd_udp_error_read advanced by %d over %d queries; want 0", got, queries)
	}
}

// TestForwarderRcodeWithHungTCP checks that the client promptly gets the
// REFUSED from an upstream that refuses over UDP and accepts TCP without ever
// answering, for both udp and tcp queries.
func TestForwarderRcodeWithHungTCP(t *testing.T) {
	const domain = "refused-hung-tcp.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	response := makeTestResponse(t, domain, dns.RCodeRefused)

	port := runDNSServer(t, &testDNSServerOptions{HangTCP: true}, response, func(isTCP bool, gotRequest []byte) {})

	// Longer than the query helper's context, so a regression that waits on
	// the hung TCP arm fails as a context error.
	modify := func(f *forwarder) {
		beVerbose(f)
		f.tcpQueryTimeout = 10 * time.Second
	}

	for _, family := range []string{"udp", "tcp"} {
		t.Run(family, func(t *testing.T) {
			// sendTCP bumps this before it dials.
			beforeTCP := metricDNSFwdTCP.Value()
			beforeCtx := metricDNSFwdErrorContext.Value()
			resp, err := runTestQueryWithFamily(t, request, family, modify, port)
			if err != nil {
				t.Fatalf("runTestQueryWithFamily: %v", err)
			}
			if !bytes.Equal(resp, response) {
				t.Errorf("invalid response\ngot: %+v\nwant: %+v", resp, response)
			}
			if got := metricDNSFwdErrorContext.Value() - beforeCtx; got != 0 {
				t.Errorf("dns_query_fwd_error_context advanced by %d; the REFUSED waited on the TCP arm", got)
			}
			// A tcp query races both transports from the start, so only the
			// udp query must never send over TCP.
			if got := metricDNSFwdTCP.Value() - beforeTCP; family == "udp" && got != 0 {
				t.Errorf("dns_query_fwd_tcp advanced by %d; an rcode answer must not be retried over TCP", got)
			}
		})
	}
}

// TestForwarderTCPRetriesDisabledDoesNotStall checks that the TCP arm reports
// errTCPRetryDisabled right away rather than holding the resolver open until
// the caller's context ends.
func TestForwarderTCPRetriesDisabledDoesNotStall(t *testing.T) {
	const domain = "no-tcp-retry.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)

	fwd := newTestForwarder(t, setupForwarderWithTCPRetriesDisabled())

	fq := &forwardQuery{
		txid:           getTxID(request),
		packet:         request,
		family:         "udp",
		closeOnCtxDone: new(closePool),
	}
	defer fq.closeOnCtxDone.Close()
	// A non-IP resolver address makes the UDP arm fail immediately, so only
	// the TCP arm can hold send open.
	rr := resolverAndDelay{name: &dnstype.Resolver{Addr: "bogus-not-an-ip"}}

	// Short, because a regression waits it out.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := fwd.send(ctx, fq, rr)
	if !errors.Is(err, errTCPRetryDisabled) {
		t.Errorf("send err = %v; want it to wrap errTCPRetryDisabled", err)
	}
	if ctx.Err() != nil {
		t.Error("send waited out the caller's context instead of reporting the disabled retry")
	}
}

// TestForwarderRcodeHoldWithOutstandingResolver checks that an upstream REFUSED
// reaches the client even though another resolver in the race never reports.
func TestForwarderRcodeHoldWithOutstandingResolver(t *testing.T) {
	const domain = "refused-with-hung-peer.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	response := makeTestResponse(t, domain, dns.RCodeRefused)

	// Shortened to keep the test fast.
	tstest.Replace(t, &rcodeHoldGrace, 300*time.Millisecond)

	refusingPort := runDNSServer(t, nil, response, func(isTCP bool, gotRequest []byte) {})
	// Bound on both transports but answering on neither, so queries to it hang
	// rather than failing fast.
	hungPort := runDNSServer(t, &testDNSServerOptions{SkipUDP: true, HangTCP: true},
		response, func(isTCP bool, gotRequest []byte) {})

	// Bumped only when a forward runs out its context.
	beforeCtx := metricDNSFwdErrorContext.Value()
	resp, err := runTestQuery(t, request, beVerbose, refusingPort, hungPort)
	if err != nil {
		t.Fatalf("runTestQuery: %v", err)
	}
	if !bytes.Equal(resp, response) {
		t.Errorf("invalid response\ngot: %+v\nwant: %+v", resp, response)
	}
	if got := metricDNSFwdErrorContext.Value() - beforeCtx; got != 0 {
		t.Errorf("dns_query_fwd_error_context advanced by %d; the held REFUSED was not released before the context ended", got)
	}
}

func TestRcodeHoldDelay(t *testing.T) {
	res := func(delays ...time.Duration) []resolverAndDelay {
		rr := make([]resolverAndDelay, len(delays))
		for i, d := range delays {
			rr[i] = resolverAndDelay{name: &dnstype.Resolver{Addr: "8.8.8.8:53"}, startDelay: d}
		}
		return rr
	}
	tests := []struct {
		name      string
		resolvers []resolverAndDelay
		elapsed   time.Duration
		want      time.Duration
	}{
		{"no delays", res(0, 0), 0, rcodeHoldGrace},
		{"no delays, late rcode", res(0, 0), 50 * time.Millisecond, rcodeHoldGrace - 50*time.Millisecond},
		{"waits out the largest delay", res(0, dohHeadStart), 0, dohHeadStart + rcodeHoldGrace},
		{"delay already elapsed", res(0, dohHeadStart), dohHeadStart, rcodeHoldGrace},
		{"grace already elapsed", res(0, dohHeadStart), dohHeadStart + rcodeHoldGrace + time.Second, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rcodeHoldDelay(tt.resolvers, tt.elapsed); got != tt.want {
				t.Errorf("rcodeHoldDelay = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestForwarderRcodeHoldWaitsForDelayedResolver checks that a fast REFUSED
// doesn't cut off a resolver still inside its startDelay.
func TestForwarderRcodeHoldWaitsForDelayedResolver(t *testing.T) {
	const domain = "refused-then-delayed.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	refused := makeTestResponse(t, domain, dns.RCodeRefused)
	answer := makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1"))

	refusingPort := runDNSServer(t, nil, refused, func(isTCP bool, gotRequest []byte) {})
	answeringPort := runDNSServer(t, nil, answer, func(isTCP bool, gotRequest []byte) {})

	resolvers := []resolverAndDelay{
		{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", refusingPort)}},
		{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", answeringPort)}, startDelay: dohHeadStart},
	}

	resp, err := runTestQueryWithResolvers(t, request, "udp", beVerbose, resolvers...)
	if err != nil {
		t.Fatalf("runTestQueryWithResolvers: %v", err)
	}
	// The answer can only exist if the hold outlasted the startDelay, so the
	// bytes are the whole check.
	if !bytes.Equal(resp, answer) {
		t.Errorf("invalid response\ngot:  %+v\nwant: %+v", resp, answer)
	}
}

// TestForwarderRcodeHoldWaitsForSlowResolver checks that a fast SERVFAIL from
// one resolver doesn't beat a slower answer from another.
func TestForwarderRcodeHoldWaitsForSlowResolver(t *testing.T) {
	const domain = "servfail-then-slow-answer.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	servfail := makeTestResponse(t, domain, dns.RCodeServerFailure)
	answer := makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1"))

	failingPort := runDNSServer(t, nil, servfail, func(isTCP bool, gotRequest []byte) {})
	// 350ms is an ordinary cross-region latency, well inside rcodeHoldGrace.
	slowPort := runDNSServer(t, &testDNSServerOptions{ResponseDelay: 350 * time.Millisecond},
		answer, func(isTCP bool, gotRequest []byte) {})

	resp, err := runTestQuery(t, request, beVerbose, failingPort, slowPort)
	if err != nil {
		t.Fatalf("runTestQuery: %v", err)
	}
	if !bytes.Equal(resp, answer) {
		t.Errorf("invalid response\ngot:  %+v\nwant: %+v", resp, answer)
	}
}

// TestForwarderHeldServfailPrefersUpstreamBytes checks that an upstream
// SERVFAIL arriving after a REFUSED reaches the client as the upstream's own
// response rather than a synthesized one.
func TestForwarderHeldServfailPrefersUpstreamBytes(t *testing.T) {
	const domain = "refused-then-servfail.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	refused := makeTestResponse(t, domain, dns.RCodeRefused)

	// RecursionAvailable is never set on a synthesized SERVFAIL, so the bytes
	// tell the two apart.
	b := dns.NewBuilder(nil, dns.Header{
		Response:           true,
		Authoritative:      true,
		RecursionAvailable: true,
		RCode:              dns.RCodeServerFailure,
	})
	b.StartQuestions()
	b.Question(dns.Question{Name: dns.MustNewName(domain), Type: dns.TypeA, Class: dns.ClassINET})
	servfail, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}

	refusingPort := runDNSServer(t, nil, refused, func(isTCP bool, gotRequest []byte) {})
	failingPort := runDNSServer(t, &testDNSServerOptions{ResponseDelay: 100 * time.Millisecond},
		servfail, func(isTCP bool, gotRequest []byte) {})

	resp, err := runTestQuery(t, request, beVerbose, refusingPort, failingPort)
	if err != nil {
		t.Fatalf("runTestQuery: %v", err)
	}
	if !bytes.Equal(resp, servfail) {
		t.Errorf("invalid response\ngot:  %+v\nwant: %+v", resp, servfail)
	}
}

// TestSendTCPReadTimeout checks that tcpQueryTimeout bounds the response read
// against an upstream that accepts the connection and never answers.
func TestSendTCPReadTimeout(t *testing.T) {
	const domain = "hung-tcp.tailscale.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)

	port := runDNSServer(t, &testDNSServerOptions{SkipUDP: true, HangTCP: true},
		makeTestResponse(t, domain, dns.RCodeSuccess), func(isTCP bool, gotRequest []byte) {})

	const shortTimeout = 250 * time.Millisecond
	fwd := newTestForwarder(t, func(f *forwarder) { f.tcpQueryTimeout = shortTimeout })

	fq := &forwardQuery{
		txid:           getTxID(request),
		packet:         request,
		family:         "udp",
		closeOnCtxDone: new(closePool),
	}
	defer fq.closeOnCtxDone.Close()
	rr := resolverAndDelay{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", port)}}

	// A caller deadline well beyond tcpQueryTimeout, so the shorter one is
	// the bound under test.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// In a goroutine because a regression hangs the read rather than
	// returning late.
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := fwd.sendTCP(ctx, fq, rr)
		done <- err
	}()
	select {
	case err := <-done:
		t.Logf("sendTCP returned after %v: %v", time.Since(start), err)
		// Either the conn deadline or the derived context's deadline may
		// fire first, so match on the interface rather than on a sentinel.
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("sendTCP err = %v; want a deadline error", err)
		}
		// The caller's deadline is still live, so tcpQueryTimeout bounded
		// the read.
		if ctx.Err() != nil {
			t.Errorf("the caller's context expired; tcpQueryTimeout (%v) was not the binding bound", shortTimeout)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("sendTCP still running after 3s; tcpQueryTimeout (%v) is not bounding the read", shortTimeout)
	}
}

// netstackUpstream is a resolver at a tailnet (CGNAT) address. In userspace
// networking mode the host stack has no route to it; only netstack does.
var netstackUpstream = netip.MustParseAddrPort("100.64.1.2:53")

// netstackDialCounts records which netstack dial hooks the forwarder used.
type netstackDialCounts struct {
	udp, tcp atomic.Int64
}

// newNetstackDialer returns a [tsdial.Dialer] configured the way userspace
// networking mode configures it: UseNetstackForIP reports true for the tailnet
// upstream, and the netstack dial hooks are the only way to reach it.
//
// These are the same hooks cmd/tailscaled installs when onlyNetstack is set
// (cmd/tailscaled/tailscaled.go, cmd/tailscaled/netstack.go) and that tsnet
// installs in tsnet.go. Both hooks here redirect to peer, a real DNS server on
// loopback standing in for the tailnet resolver, so a correctly-routed query
// gets a real answer rather than a synthetic one.
func newNetstackDialer(tb testing.TB, netMon *netmon.Monitor, bus *eventbus.Bus, peer netip.AddrPort) (*tsdial.Dialer, *netstackDialCounts) {
	tb.Helper()
	counts := new(netstackDialCounts)

	d := &tsdial.Dialer{Logf: tstest.WhileTestRunningLogger(tb)}
	d.SetNetMon(netMon)
	d.SetBus(bus)
	d.UseNetstackForIP = func(ip netip.Addr) bool {
		return ip == netstackUpstream.Addr()
	}
	d.NetstackDialUDP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		counts.udp.Add(1)
		var nd net.Dialer
		return nd.DialContext(ctx, "udp4", peer.String())
	}
	d.NetstackDialTCP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		counts.tcp.Add(1)
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp4", peer.String())
	}
	return d, counts
}

// TestForwarderNetstackUpstream checks that the forwarder reaches an upstream
// resolver that is only routable through netstack — the userspace networking
// case, where there is no tun device and so the host stack cannot reach the
// tailnet.
//
// The two subtests send the same query and differ in the transport the
// forwarder uses. Both transports must consult the dialer, so each subtest
// asserts on the netstack dial hook. The UDP subtest also bounds elapsed by
// udpRaceTimeout, since a regression that silently falls back to TCP still
// produces the right bytes, just two seconds late. The TCP subtest's upstream
// serves TCP only, so that a UDP answer can't win the race before the TCP arm
// runs.
//
// See tailscale/tailscale#20314.
func TestForwarderNetstackUpstream(t *testing.T) {
	const domain = "netstack-upstream.example.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)
	response := makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1"))

	for _, family := range []string{"tcp", "udp"} {
		t.Run(family, func(t *testing.T) {
			var opts *testDNSServerOptions
			if family == "tcp" {
				opts = &testDNSServerOptions{SkipUDP: true}
			}
			var sawUDP, sawTCP atomic.Bool
			port := runDNSServer(t, opts, response, func(isTCP bool, gotRequest []byte) {
				if isTCP {
					sawTCP.Store(true)
				} else {
					sawUDP.Store(true)
				}
				if !bytes.Equal(request, gotRequest) {
					t.Errorf("invalid request\ngot:  %+v\nwant: %+v", gotRequest, request)
				}
			})
			peer := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)

			logf := tstest.WhileTestRunningLogger(t)
			bus := eventbustest.NewBus(t)
			netMon, err := netmon.New(bus, logf)
			if err != nil {
				t.Fatal(err)
			}
			defer netMon.Close()

			dialer, dials := newNetstackDialer(t, netMon, bus, peer)
			fwd := newForwarder(logf, netMon, nil, dialer, health.NewTracker(bus), nil)
			fwd.verboseFwd = true

			rpkt := packet{
				bs:     request,
				family: family,
				addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
			}
			rchan := make(chan *Response, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			start := time.Now()
			err = fwd.forwardWithDestChan(ctx, rpkt, rchan,
				resolverAndDelay{name: &dnstype.Resolver{Addr: netstackUpstream.String()}})
			if err != nil {
				t.Fatalf("forwardWithDestChan: %v", err)
			}
			var got []byte
			select {
			case res := <-rchan:
				got = res.Bs
			case <-ctx.Done():
				t.Fatalf("timed out waiting for response: %v", ctx.Err())
			}
			elapsed := time.Since(start)
			t.Logf("query took %v; netstack dials udp=%d tcp=%d; upstream saw udp=%v tcp=%v",
				elapsed, dials.udp.Load(), dials.tcp.Load(), sawUDP.Load(), sawTCP.Load())

			if !bytes.Equal(got, response) {
				t.Errorf("invalid response\ngot:  %+v\nwant: %+v", got, response)
			}

			// The forwarder must reach the upstream over the netstack
			// dialer for the family it was asked to use. Asserting on
			// the dial hook rather than on latency alone keeps this
			// meaningful on a host that blackholes CGNAT traffic (a
			// default route) and on one that rejects it immediately.
			if family == "udp" {
				if dials.udp.Load() == 0 {
					t.Errorf("forwarder never dialed UDP via netstack: the UDP path bypassed the dialer")
				}
				if !sawUDP.Load() {
					t.Errorf("upstream never saw a UDP query")
				}
				if elapsed >= udpRaceTimeout {
					t.Errorf("query took %v (>= udpRaceTimeout %v): UDP never answered and the response came from the TCP fallback",
						elapsed, udpRaceTimeout)
				}
			} else {
				if dials.tcp.Load() == 0 {
					t.Errorf("forwarder never dialed TCP via netstack: the TCP path bypassed the dialer")
				}
				if !sawTCP.Load() {
					t.Errorf("upstream never saw a TCP query")
				}
			}
		})
	}
}

// TestForwarderNetstackUpstreamTruncated checks that an oversized response
// from an upstream reached through netstack gets the TC flag, the same as one
// from a host-stack socket.
func TestForwarderNetstackUpstreamTruncated(t *testing.T) {
	const domain = "large-netstack-upstream.example.com."
	_, largeResponse := makeLargeResponse(t, domain)

	// Advertise an EDNS buffer of maxResponseBytes, so that the TC flag can
	// only come from read truncation and not from checkResponseSizeAndSetTC
	// enforcing a smaller limit.
	request := makeTestRequest(t, domain, dns.TypeA, maxResponseBytes)

	var sawUDP, sawTCP atomic.Bool
	port := runDNSServer(t, nil, largeResponse, func(isTCP bool, gotRequest []byte) {
		if isTCP {
			sawTCP.Store(true)
		} else {
			sawUDP.Store(true)
		}
		if !bytes.Equal(request, gotRequest) {
			t.Errorf("invalid request\ngot:  %+v\nwant: %+v", gotRequest, request)
		}
	})
	peer := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)

	logf := tstest.WhileTestRunningLogger(t)
	bus := eventbustest.NewBus(t)
	netMon, err := netmon.New(bus, logf)
	if err != nil {
		t.Fatal(err)
	}
	defer netMon.Close()

	dialer, dials := newNetstackDialer(t, netMon, bus, peer)
	fwd := newForwarder(logf, netMon, nil, dialer, health.NewTracker(bus), nil)
	fwd.verboseFwd = true
	// Without this the forwarder retries over TCP and the client gets the
	// whole response, as in [TestForwarderTCPFallbackDisabled].
	setupForwarderWithTCPRetriesDisabled()(fwd)

	rpkt := packet{
		bs:     request,
		family: "udp",
		addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
	}
	rchan := make(chan *Response, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := fwd.forwardWithDestChan(ctx, rpkt, rchan,
		resolverAndDelay{name: &dnstype.Resolver{Addr: netstackUpstream.String()}}); err != nil {
		t.Fatalf("forwardWithDestChan: %v", err)
	}
	var got []byte
	select {
	case res := <-rchan:
		got = res.Bs
	case <-ctx.Done():
		t.Fatalf("timed out waiting for response: %v", ctx.Err())
	}
	t.Logf("netstack dials udp=%d tcp=%d; upstream saw udp=%v tcp=%v",
		dials.udp.Load(), dials.tcp.Load(), sawUDP.Load(), sawTCP.Load())

	want := append([]byte(nil), largeResponse[:maxResponseBytes]...)
	setTCFlagInPacket(want)
	if !bytes.Equal(got, want) {
		t.Errorf("invalid response\ngot  (%d): %+v\nwant (%d): %+v", len(got), got, len(want), want)
	}

	if dials.udp.Load() != 1 {
		t.Errorf("netstack UDP dials = %d, want 1", dials.udp.Load())
	}
	if dials.tcp.Load() != 0 {
		t.Errorf("netstack TCP dials = %d, want 0 (TCP retries are disabled)", dials.tcp.Load())
	}
}

// TestDialUDPDispatch checks that dialUDP uses netstack for an upstream
// UseNetstackForIP claims, and a host-stack socket for everything else.
func TestDialUDPDispatch(t *testing.T) {
	publicUpstream := netip.MustParseAddrPort("8.8.8.8:53")

	tests := []struct {
		name         string
		useNetstack  func(netip.Addr) bool
		noDialUDP    bool // leave NetstackDialUDP nil
		upstream     netip.AddrPort
		wantNetstack bool
		wantErr      bool
	}{
		{
			name:     "no_hooks",
			upstream: netstackUpstream,
		},
		{
			name:        "hook_declines_public_upstream",
			useNetstack: func(ip netip.Addr) bool { return ip == netstackUpstream.Addr() },
			upstream:    publicUpstream,
		},
		{
			name:         "hook_claims_tailnet_upstream",
			useNetstack:  func(ip netip.Addr) bool { return ip == netstackUpstream.Addr() },
			upstream:     netstackUpstream,
			wantNetstack: true,
		},
		{
			name:        "hook_claims_upstream_but_no_dialer",
			useNetstack: func(netip.Addr) bool { return true },
			noDialUDP:   true,
			upstream:    netstackUpstream,
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logf := tstest.WhileTestRunningLogger(t)
			bus := eventbustest.NewBus(t)
			netMon, err := netmon.New(bus, logf)
			if err != nil {
				t.Fatal(err)
			}
			defer netMon.Close()

			// A UDP server that never replies: dialUDP only connects, so
			// nothing here needs to answer.
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()

			var dialedNetstack bool
			dialer := &tsdial.Dialer{Logf: logf}
			dialer.SetNetMon(netMon)
			dialer.SetBus(bus)
			dialer.UseNetstackForIP = tt.useNetstack
			if !tt.noDialUDP {
				dialer.NetstackDialUDP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
					dialedNetstack = true
					var nd net.Dialer
					return nd.DialContext(ctx, "udp4", pc.LocalAddr().String())
				}
			}
			fwd := newForwarder(logf, netMon, nil, dialer, health.NewTracker(bus), nil)

			conn, err := fwd.dialUDP(context.Background(), tt.upstream)
			if tt.wantErr {
				if err == nil {
					conn.Close()
					t.Fatal("dialUDP succeeded; want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("dialUDP: %v", err)
			}
			defer conn.Close()

			if dialedNetstack != tt.wantNetstack {
				t.Errorf("dialed via netstack = %v, want %v", dialedNetstack, tt.wantNetstack)
			}
			if _, ok := conn.(*netstackPacketConn); ok != tt.wantNetstack {
				t.Errorf("conn is *netstackPacketConn = %v, want %v", ok, tt.wantNetstack)
			}
			// The netstack conn is already connected, so check that sendUDP's
			// addressed write still reaches it. The host path writes to a real
			// upstream, which may legitimately fail here.
			if _, err := conn.WriteToUDPAddrPort([]byte("hello"), tt.upstream); err != nil && tt.wantNetstack {
				t.Errorf("WriteToUDPAddrPort: %v", err)
			}
		})
	}
}

// Test to ensure that if we have more than one resolver, and at least one of them
// returns a successful response, we propagate it.
func TestForwarderWithManyResolvers(t *testing.T) {
	const domain = "example.com."
	request := makeTestRequest(t, domain, dns.TypeA, 0)

	tests := []struct {
		name          string
		responses     [][]byte // upstream responses
		wantResponses [][]byte // we should receive one of these from the forwarder
	}{
		{
			name: "Success",
			responses: [][]byte{ // All upstream servers returned successful, but different, response.
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1")),
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.2")),
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.3")),
			},
			wantResponses: [][]byte{ // We may forward whichever response is received first.
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1")),
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.2")),
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.3")),
			},
		},
		{
			name: "ServFail",
			responses: [][]byte{ // All upstream servers returned a SERVFAIL.
				makeTestResponse(t, domain, dns.RCodeServerFailure),
				makeTestResponse(t, domain, dns.RCodeServerFailure),
				makeTestResponse(t, domain, dns.RCodeServerFailure),
			},
			wantResponses: [][]byte{
				makeTestResponse(t, domain, dns.RCodeServerFailure),
			},
		},
		{
			name: "ServFail-and-Success",
			responses: [][]byte{ // All upstream servers fail except for one.
				makeTestResponse(t, domain, dns.RCodeServerFailure),
				makeTestResponse(t, domain, dns.RCodeServerFailure),
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1")),
				makeTestResponse(t, domain, dns.RCodeServerFailure),
			},
			wantResponses: [][]byte{ // We should forward the successful response.
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1")),
			},
		},
		{
			name: "NXDomain",
			responses: [][]byte{ // All upstream servers returned NXDOMAIN.
				makeTestResponse(t, domain, dns.RCodeNameError),
				makeTestResponse(t, domain, dns.RCodeNameError),
				makeTestResponse(t, domain, dns.RCodeNameError),
			},
			wantResponses: [][]byte{
				makeTestResponse(t, domain, dns.RCodeNameError),
			},
		},
		{
			name: "NXDomain-and-Success",
			responses: [][]byte{ // All upstream servers returned NXDOMAIN except for one.
				makeTestResponse(t, domain, dns.RCodeNameError),
				makeTestResponse(t, domain, dns.RCodeNameError),
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1")),
			},
			wantResponses: [][]byte{ // However, only SERVFAIL are considered to be errors. Therefore, we may forward any response.
				makeTestResponse(t, domain, dns.RCodeNameError),
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1")),
			},
		},
		{
			name: "AllRefused",
			responses: [][]byte{ // All upstream servers return REFUSED.
				makeTestResponse(t, domain, dns.RCodeRefused),
				makeTestResponse(t, domain, dns.RCodeRefused),
				makeTestResponse(t, domain, dns.RCodeRefused),
			},
			wantResponses: [][]byte{ // When all refuse, return REFUSED to the client.
				makeTestResponse(t, domain, dns.RCodeRefused),
			},
		},
		{
			name: "Refused-and-Success",
			responses: [][]byte{ // Some upstream servers refuse, but one succeeds.
				makeTestResponse(t, domain, dns.RCodeRefused),
				makeTestResponse(t, domain, dns.RCodeRefused),
				makeTestResponse(t, domain, dns.RCodeRefused),
				makeTestResponse(t, domain, dns.RCodeRefused),
				makeTestResponse(t, domain, dns.RCodeRefused),
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1")),
			},
			wantResponses: [][]byte{ // Refused is treated as a soft error; the Success response should win.
				makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("127.0.0.1")),
			},
		},
		{
			name: "Refused-and-ServFail",
			responses: [][]byte{ // Some servers refuse, at least one fails.
				makeTestResponse(t, domain, dns.RCodeRefused),
				makeTestResponse(t, domain, dns.RCodeServerFailure),
				makeTestResponse(t, domain, dns.RCodeRefused),
			},
			wantResponses: [][]byte{ // Any non-REFUSED failure triggers SERVFAIL regardless of arrival order.
				makeTestResponse(t, domain, dns.RCodeServerFailure),
			},
		},
		{
			name: "MixFail",
			responses: [][]byte{ // Upstream servers return different failures.
				makeTestResponse(t, domain, dns.RCodeServerFailure),
				makeTestResponse(t, domain, dns.RCodeNameError),
				makeTestResponse(t, domain, dns.RCodeRefused),
			},
			wantResponses: [][]byte{ // SERVFAIL and REFUSED are soft errors; NXDOMAIN wins.
				makeTestResponse(t, domain, dns.RCodeNameError),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ports := make([]uint16, len(tt.responses))
			for i := range tt.responses {
				ports[i] = runDNSServer(t, nil, tt.responses[i], func(isTCP bool, gotRequest []byte) {})
			}
			gotResponse, err := runTestQuery(t, request, beVerbose, ports...)
			if err != nil {
				t.Fatalf("wanted nil, got %v", err)
			}
			responseOk := slices.ContainsFunc(tt.wantResponses, func(wantResponse []byte) bool {
				return slices.Equal(gotResponse, wantResponse)
			})
			if !responseOk {
				t.Errorf("invalid response\ngot: %+v\nwant: %+v", gotResponse, tt.wantResponses[0])
			}
		})
	}
}

// mdnsResponder at minimum has an expectation that NXDOMAIN must include the
// question, otherwise it will penalize our server (#13511).
func TestNXDOMAINIncludesQuestion(t *testing.T) {
	var domain = "lb._dns-sd._udp.example.org."

	// Our response is a NXDOMAIN
	response := func() []byte {
		name := dns.MustNewName(domain)

		builder := dns.NewBuilder(nil, dns.Header{
			Response: true,
			RCode:    dns.RCodeNameError,
		})
		builder.StartQuestions()
		builder.Question(dns.Question{
			Name:  name,
			Type:  dns.TypePTR,
			Class: dns.ClassINET,
		})
		response, err := builder.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return response
	}()

	// Our request is a single PTR query for the domain in the answer, above.
	request := makeTestRequest(t, domain, dns.TypePTR, 0)

	port := runDNSServer(t, nil, response, func(isTCP bool, gotRequest []byte) {
	})

	res, err := runTestQuery(t, request, beVerbose, port)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(res, response) {
		t.Errorf("invalid response\ngot: %+v\nwant: %+v", res, response)
	}
}

func TestForwarderVerboseLogs(t *testing.T) {
	const domain = "test.tailscale.com."
	response := makeTestResponse(t, domain, dns.RCodeServerFailure)
	request := makeTestRequest(t, domain, dns.TypeA, 0)

	port := runDNSServer(t, nil, response, func(isTCP bool, gotRequest []byte) {
		if !bytes.Equal(request, gotRequest) {
			t.Errorf("invalid request\ngot: %+v\nwant: %+v", gotRequest, request)
		}
	})

	var (
		mu     sync.Mutex // protects following
		done   bool
		logBuf bytes.Buffer
	)
	fwdLogf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if done {
			return // no logging after test is done
		}

		t.Logf("[forwarder] "+format, args...)
		fmt.Fprintf(&logBuf, format+"\n", args...)
	}
	t.Cleanup(func() {
		mu.Lock()
		done = true
		mu.Unlock()
	})

	_, err := runTestQuery(t, request, func(f *forwarder) {
		f.logf = fwdLogf
		f.verboseFwd = true
	}, port)
	if err != nil {
		t.Fatal(err)
	}

	logStr := logBuf.String()
	if !strings.Contains(logStr, "forwarder.send(") {
		t.Errorf("expected forwarding log, got:\n%s", logStr)
	}
}

// TestForwarderHealthOnContextExpiry verifies that when all resolvers fail and
// the context expires before the response can be sent, the health tracker is
// set unhealthy if and only if acceptDNS is true.
func TestForwarderHealthOnContextExpiry(t *testing.T) {
	const domain = "health-test.example.com."

	tests := []struct {
		name          string
		acceptDNS     bool
		wantUnhealthy bool
	}{
		{"acceptDNS=true", true, true},
		{"acceptDNS=false", false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := makeTestRequest(t, domain, dns.TypeA, 0)
			logf := tstest.WhileTestRunningLogger(t)
			bus := eventbustest.NewBus(t)
			netMon, err := netmon.New(bus, logf)
			if err != nil {
				t.Fatal(err)
			}

			var dialer tsdial.Dialer
			dialer.SetNetMon(netMon)
			dialer.SetBus(bus)

			ht := health.NewTracker(bus)
			fwd := newForwarder(logf, netMon, nil, &dialer, ht, nil)
			fwd.acceptDNS = tt.acceptDNS

			port1 := runDNSServer(t, nil, makeTestResponse(t, domain, dns.RCodeServerFailure), func(bool, []byte) {})
			port2 := runDNSServer(t, nil, makeTestResponse(t, domain, dns.RCodeServerFailure), func(bool, []byte) {})

			resolvers := []resolverAndDelay{
				{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", port1)}},
				{name: &dnstype.Resolver{Addr: fmt.Sprintf("127.0.0.1:%d", port2)}},
			}

			rpkt := packet{
				bs:     request,
				family: "udp",
				addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
			}

			// Use an unbuffered responseChan so the send blocks, forcing the
			// ctx.Done path and the SetUnhealthy call.
			responseChan := make(chan *Response)

			ctx, cancel := context.WithCancel(context.Background())
			// Cancel after DNS servers have had time to respond and their errors
			// collected, leaving forwardWithDestChan blocked on responseChan.
			go func() {
				time.Sleep(50 * time.Millisecond)
				cancel()
			}()

			fwd.forwardWithDestChan(ctx, rpkt, responseChan, resolvers...)

			if got := ht.IsUnhealthy(dnsForwarderFailing); got != tt.wantUnhealthy {
				t.Errorf("IsUnhealthy = %v, want %v", got, tt.wantUnhealthy)
			}
		})
	}
}

// TestForwarderHealthNoUpstreamResolvers verifies that a query with no upstream
// resolver never raises dnsForwarderFailing, regardless of acceptDNS; that
// warning is reserved for resolvers we found but couldn't reach (see
// TestForwarderHealthOnContextExpiry). See tailscale/tailscale#19931.
func TestForwarderHealthNoUpstreamResolvers(t *testing.T) {
	const domain = "no-resolver.example.com."

	for _, acceptDNS := range []bool{true, false} {
		t.Run(fmt.Sprintf("acceptDNS=%v", acceptDNS), func(t *testing.T) {
			request := makeTestRequest(t, domain, dns.TypeA, 0)
			logf := tstest.WhileTestRunningLogger(t)
			bus := eventbustest.NewBus(t)
			netMon, err := netmon.New(bus, logf)
			if err != nil {
				t.Fatal(err)
			}

			var dialer tsdial.Dialer
			dialer.SetNetMon(netMon)
			dialer.SetBus(bus)

			ht := health.NewTracker(bus)
			fwd := newForwarder(logf, netMon, nil, &dialer, ht, nil)
			fwd.acceptDNS = acceptDNS
			// No routes are configured, so the forwarder has no upstream
			// resolver for the query and returns SERVFAIL.

			rpkt := packet{
				bs:     request,
				family: "udp",
				addr:   netip.MustParseAddrPort("127.0.0.1:12345"),
			}
			// Buffered so the SERVFAIL response can be sent without a reader.
			responseChan := make(chan *Response, 1)

			if err := fwd.forwardWithDestChan(context.Background(), rpkt, responseChan); err != nil {
				t.Fatalf("forwardWithDestChan: %v", err)
			}

			if ht.IsUnhealthy(dnsForwarderFailing) {
				t.Error("dnsForwarderFailing was raised for a query with no upstream resolver; want healthy")
			}
		})
	}
}

func TestResolversCustomScheme(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		domain    dnsname.FQDN
		schemes   map[string]CustomSchemeHandler
		routes    map[dnsname.FQDN][]*dnstype.Resolver
		wantAddrs []string
	}{
		{
			name:    "no-custom-scheme",
			domain:  "example.com.",
			schemes: map[string]CustomSchemeHandler{},
			routes: map[dnsname.FQDN][]*dnstype.Resolver{
				"example.com.": {
					{Addr: "192.168.1.1:53"},
					{Addr: "192.168.1.2:53"},
				},
			},
			wantAddrs: []string{"192.168.1.1:53", "192.168.1.2:53"},
		},
		{
			name:   "single-custom-scheme",
			domain: "example.com.",
			schemes: map[string]CustomSchemeHandler{
				"myscheme": func(string) (string, error) { return "1.2.3.4:53", nil },
			},
			routes: map[dnsname.FQDN][]*dnstype.Resolver{
				"example.com.": {{Addr: "myscheme:customKey"}},
			},
			wantAddrs: []string{"1.2.3.4:53"},
		},
		{
			name:   "with-other-resolvers",
			domain: "example.com.",
			schemes: map[string]CustomSchemeHandler{
				"myscheme": func(key string) (string, error) { return "1.2.3.4:53", nil },
			},
			routes: map[dnsname.FQDN][]*dnstype.Resolver{
				"example.com.": {
					{Addr: "192.168.1.1:53"},
					{Addr: "myscheme:customKey"},
					{Addr: "192.168.1.2:53"},
				},
			},
			wantAddrs: []string{"192.168.1.1:53", "1.2.3.4:53", "192.168.1.2:53"},
		},
		{
			name:   "multiple-custom-schemes",
			domain: "example.com.",
			schemes: map[string]CustomSchemeHandler{
				"schemeOne": func(string) (string, error) { return "1.2.3.4:53", nil },
				"schemeTwo": func(string) (string, error) { return "5.6.7.8:53", nil },
			},
			routes: map[dnsname.FQDN][]*dnstype.Resolver{
				"example.com.": {
					{Addr: "schemeOne:customKey"},
					{Addr: "schemeTwo:customKey"},
				},
			},
			wantAddrs: []string{"1.2.3.4:53", "5.6.7.8:53"},
		},
		{
			name:   "empty-string-means-no-resolver",
			domain: "example.com.",
			schemes: map[string]CustomSchemeHandler{
				"myscheme": func(string) (string, error) { return "", nil },
			},
			routes: map[dnsname.FQDN][]*dnstype.Resolver{
				"example.com.": {
					{Addr: "192.168.1.1:53"},
					{Addr: "myscheme:customKey"},
				},
			},
			wantAddrs: []string{"192.168.1.1:53"},
		},
		{
			name:   "error-means-no-resolver",
			domain: "example.com.",
			schemes: map[string]CustomSchemeHandler{
				"myscheme": func(string) (string, error) { return "", fmt.Errorf("handler error") },
			},
			routes: map[dnsname.FQDN][]*dnstype.Resolver{
				"example.com.": {
					{Addr: "192.168.1.1:53"},
					{Addr: "myscheme:customKey"},
				},
			},
			wantAddrs: []string{"192.168.1.1:53"},
		},
		{
			// If the best-matching route yields no resolvers after scheme
			// resolution, fall through to the next matching route.
			name:   "empty-scheme-result-falls-through-to-next-matching-route",
			domain: "example.com.",
			schemes: map[string]CustomSchemeHandler{
				"myscheme": func(string) (string, error) { return "", nil },
			},
			routes: map[dnsname.FQDN][]*dnstype.Resolver{
				"example.com.": {{Addr: "myscheme:customKey"}},
				".":            {{Addr: "192.168.1.1:53"}},
			},
			wantAddrs: []string{"192.168.1.1:53"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logf := tstest.WhileTestRunningLogger(t)
			bus := eventbustest.NewBus(t)
			netMon, err := netmon.New(bus, logf)
			if err != nil {
				t.Fatal(err)
			}
			var dialer tsdial.Dialer
			dialer.SetNetMon(netMon)
			dialer.SetBus(bus)

			fwd := newForwarder(logf, netMon, nil, &dialer, health.NewTracker(bus), nil)
			for scheme, handler := range tt.schemes {
				if err := fwd.RegisterCustomScheme(scheme, handler); err != nil {
					t.Fatal(err)
				}
			}

			fwd.setRoutes(tt.routes, false)

			got := fwd.resolvers(tt.domain)
			var gotAddrs []string
			for _, r := range got {
				gotAddrs = append(gotAddrs, r.name.Addr)
			}
			if !slices.Equal(gotAddrs, tt.wantAddrs) {
				t.Errorf("got %v, want %v", gotAddrs, tt.wantAddrs)
			}
		})
	}
}

func TestDoHMeta(t *testing.T) {
	const domain = "example.com."
	query := makeTestRequest(t, domain, dns.TypeA, 0)
	response := makeTestResponse(t, domain, dns.RCodeSuccess, netip.MustParseAddr("1.2.3.4"))
	testHdrVal := "hello from DoH"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", dohType)
		w.Header().Set("Tailscale-Test", testHdrVal)
		w.Write(response)
	}))
	defer srv.Close()

	f := &forwarder{logf: t.Logf}
	urlBase := srv.URL + "/dns-query"

	res, err := f.sendDoH(t.Context(), urlBase, srv.Client(), query)
	if err != nil {
		t.Fatalf("sendDoH: %+v", err)
	}
	if !bytes.Equal(res.Bs, response) {
		t.Errorf("response = %x, want %x", res.Bs, response)
	}
	if res.DoHMeta == nil {
		t.Fatal("DoHMeta = nil, want non-nil")
	}
	if want, got := testHdrVal, res.DoHMeta.ResponseHeader.Get("Tailscale-Test"); want != got {
		t.Errorf("DoHMeta.Header[Tailscale-Test] = %q, want %q", got, want)
	}
	if want, got := urlBase, res.DoHMeta.RequestURL.String(); want != got {
		t.Errorf("DoHMeta.RequestURL = %q, want %q", got, want)
	}
}

// TestHasConfiguredRouteFor checks that configured split routes match names
// in their domain and global routes match all names. Ambient routes do not match.
func TestHasConfiguredRouteFor(t *testing.T) {
	fwd := newTestForwarder(t, func(f *forwarder) {
		f.setRoutes(map[dnsname.FQDN][]*dnstype.Resolver{
			"corp.example.com.": {{Addr: "192.0.2.53"}},
		}, true)
	})
	if !fwd.HasConfiguredRouteFor("db.corp.example.com.") {
		t.Error("HasConfiguredRouteFor(db.corp.example.com.) = false; want true")
	}
	if fwd.HasConfiguredRouteFor("db.other.example.com.") {
		t.Error("HasConfiguredRouteFor(db.other.example.com.) = true; want false")
	}

	// A global (".") route makes every name routed.
	fwd.setRoutes(map[dnsname.FQDN][]*dnstype.Resolver{
		"corp.example.com.": {{Addr: "192.0.2.53"}},
		".":                 {{Addr: "192.0.2.1"}},
	}, true)
	if !fwd.HasConfiguredRouteFor("db.other.example.com.") {
		t.Error("HasConfiguredRouteFor(db.other.example.com.) = false with a global route; want true")
	}

	// Ambient routes are excluded from configured-route matching.
	fwd.mu.Lock()
	fwd.routes = append(fwd.routes, route{Suffix: ".", Resolvers: []resolverAndDelay{{name: &dnstype.Resolver{Addr: "169.254.169.254"}}}, ambient: true})
	fwd.mu.Unlock()
	fwd.setRoutes(map[dnsname.FQDN][]*dnstype.Resolver{}, true)
	if fwd.HasConfiguredRouteFor("db.any.example.com.") {
		t.Error("HasConfiguredRouteFor with only an ambient route = true; want false")
	}
}
