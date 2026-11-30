// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package captiveportal

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/health"
	"tailscale.com/net/dns"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/util/syspolicy/pkey"
	"tailscale.com/util/syspolicy/policytest"
)

const (
	testPortalHost = "portal.example.com."
	testPortalURL  = "http://portal.example.com/login"
)

// dnsRecord is an address or, if target is set, an alias of owner.
type dnsRecord struct {
	owner  string
	addr   string
	target string
}

// linkAnswer returns a response from a link resolver to a query for name.
func linkAnswer(t *testing.T, name string, ttl uint32, records ...dnsRecord) *resolver.Response {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for _, r := range records {
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(r.owner), Class: dnsmessage.ClassINET, TTL: ttl}
		switch ip, _ := netip.ParseAddr(r.addr); {
		case r.target != "":
			b.CNAMEResource(h, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(r.target)})
		case ip.Is4():
			b.AResource(h, dnsmessage.AResource{A: ip.As4()})
		default:
			b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: ip.As16()})
		}
	}
	bs, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return &resolver.Response{Bs: bs, LinkResolver: true}
}

// addrsOf returns records for name with the given addresses.
func addrsOf(name string, addrs ...string) []dnsRecord {
	var ret []dnsRecord
	for _, addr := range addrs {
		ret = append(ret, dnsRecord{owner: name, addr: addr})
	}
	return ret
}

// has reports whether addr is reached outside the tunnel and hasn't expired.
func (a *portalAccess) has(addr string) bool {
	a.addrsMu.Lock()
	defer a.addrsMu.Unlock()
	pa, ok := a.addrs[netip.MustParseAddr(addr)]
	return ok && time.Now().Before(pa.expiry)
}

func (a *portalAccess) isVisiting() bool {
	a.addrsMu.Lock()
	defer a.addrsMu.Unlock()
	return a.visiting
}

// fakeNetstack is a [tsd.NetstackImpl] that only records the direct egress funcs.
type fakeNetstack struct {
	tsd.NetstackImpl
	directEgress func(netip.Addr) bool
	onConn       func(netip.AddrPort) (onClose func())
}

func (ns *fakeNetstack) SetDirectEgressIPFunc(f func(netip.Addr) bool, onConn func(netip.AddrPort) (onClose func())) {
	ns.directEgress, ns.onConn = f, onConn
}

// newAccessTestEnv is newTestEnv with what portal access needs,
// and the given policy settings.
func newAccessTestEnv(t *testing.T, policy policytest.Config) (*testEnv, *fakeNetstack) {
	env := newTestEnv(t)
	env.e.maybeDetectOp.Wait() // for the detection that Init requests
	sys := env.e.sb.Sys()
	sys.Set(policy)

	osConfigurator, err := dns.NewNoopManager()
	if err != nil {
		t.Fatal(err)
	}
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(sys.Bus.Get())
	dnsManager := dns.NewManager(t.Logf, osConfigurator, env.ht, dialer, nil, nil, "", sys.Bus.Get())
	t.Cleanup(func() { dnsManager.Down() })
	sys.Set(dnsManager)
	ns := new(fakeNetstack)
	sys.Set(tsd.NetstackImpl(ns))
	return env, ns
}

// openConn simulates a connection to addr, as in "198.51.100.1:8880",
// which netstack proxies if the address is reached outside the tunnel,
// and waits for the visit state to settle. It returns a func that closes
// the connection, or nil if it wasn't proxied.
func (env *testEnv) openConn(ns *fakeNetstack, addr string) (closeConn func()) {
	dst := netip.MustParseAddrPort(addr)
	if ns.directEgress(dst.Addr()) {
		closeConn = ns.onConn(dst)
	}
	synctest.Wait()
	env.e.access.visitOp.Wait()
	return closeConn
}

// connectTo is like openConn, but closes the connection right away.
// It reports whether it was proxied.
func (env *testEnv) connectTo(ns *fakeNetstack, addr string) bool {
	closeConn := env.openConn(ns, addr)
	if closeConn != nil {
		closeConn()
	}
	return closeConn != nil
}

// accessArg returns the warning's [argPortalAccess].
func (env *testEnv) accessArg() string {
	return env.ht.CurrentState().Warnings[captivePortalWarnable.Code].Args[argPortalAccess]
}

func TestWarningText(t *testing.T) {
	const text = "This network requires you to log in using your web browser."
	for access, want := range map[string]string{
		"":                    text,
		portalAccessAvailable: text + " You can open the login page without disconnecting Tailscale.",
		portalAccessActive:    text + " While you log in, websites you open may be reached outside of Tailscale.",
	} {
		args := health.Args{argPortalURL: "http://portal.example.com/"}
		if access != "" {
			args[argPortalAccess] = access
		}
		if got := captivePortalWarnable.Text(args); got != want {
			t.Errorf("text with %s=%q is %q; want %q", argPortalAccess, access, got, want)
		}
	}
}

// TestPortalAccessArgUnset verifies that the warning doesn't claim that
// the login page can be opened when no access to it is provided.
func TestPortalAccessArgUnset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := newTestEnv(t) // no DNS manager or netstack
		env.e.maybeDetectOp.Wait()
		env.e.reportCaptivePortal(true, "http://198.51.100.1/login")
		args := env.ht.CurrentState().Warnings[captivePortalWarnable.Code].Args
		if got, ok := args[argPortalAccess]; ok {
			t.Errorf("warning's %s = %q; want unset", argPortalAccess, got)
		}
		if got, want := args[argPortalURL], "http://198.51.100.1/login"; got != want {
			t.Errorf("warning's %s = %q; want %q", argPortalURL, got, want)
		}
	})
}

func TestPortalAccessVisit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env, ns := newAccessTestEnv(t, nil)
		a := &env.e.access
		const portalIP = "198.51.100.1"

		env.e.reportCaptivePortal(true, "http://198.51.100.1:8880/login")
		if ns.directEgress == nil || !a.has(portalIP) {
			t.Fatal("the login page's address isn't reached outside the tunnel")
		}
		if got := env.accessArg(); got != portalAccessAvailable {
			t.Errorf("warning's %s = %q; want %q", argPortalAccess, got, portalAccessAvailable)
		}

		// Until the captive portal is visited, only its own host counts.
		a.observeDNSResponse(linkAnswer(t, "www.example.org.", 300, addrsOf("www.example.org.", "203.0.113.9")...))
		if a.has("203.0.113.9") || a.isVisiting() {
			t.Fatal("another name's address added before the captive portal was visited")
		}
		if env.connectTo(ns, "203.0.113.9:8880") || a.isVisiting() {
			t.Fatal("a connection to another address started a visit")
		}
		if !env.connectTo(ns, portalIP+":5000") || a.isVisiting() {
			t.Fatal("a connection to another port of the captive portal wasn't proxied, or started a visit")
		}
		// Packets alone don't count, such as those of an idle connection.
		ns.directEgress(netip.MustParseAddr(portalIP))
		synctest.Wait()
		if a.isVisiting() {
			t.Fatal("a packet to the captive portal started a visit")
		}

		if !env.connectTo(ns, portalIP+":8880") || !a.isVisiting() {
			t.Fatal("a connection to the captive portal didn't start a visit")
		}
		if got := env.accessArg(); got != portalAccessActive {
			t.Errorf("warning's %s = %q during a visit; want %q", argPortalAccess, got, portalAccessActive)
		}
		a.observeDNSResponse(linkAnswer(t, "www.example.org.", 300, addrsOf("www.example.org.", "203.0.113.9")...))
		if !a.has("203.0.113.9") {
			t.Fatal("another name's address not added during a visit")
		}

		// Another connection to the captive portal extends the visit;
		// connections to other addresses and packets don't.
		time.Sleep(portalVisitWindow - time.Second)
		env.connectTo(ns, portalIP+":8843") // any port of the captive portal
		time.Sleep(portalVisitWindow - time.Second)
		env.connectTo(ns, "203.0.113.9:443")
		ns.directEgress(netip.MustParseAddr(portalIP))
		if !a.isVisiting() {
			t.Fatal("visit ended while connections were being made to the captive portal")
		}
		env.e.reportCaptivePortal(true, "http://198.51.100.1:8880/login") // a later detection
		time.Sleep(time.Second)
		synctest.Wait()
		a.visitOp.Wait()
		if a.isVisiting() || a.has("203.0.113.9") {
			t.Fatal("visit didn't end, or kept another name's address")
		}
		if !a.has(portalIP) {
			t.Fatal("the login page's address was forgotten with the visit")
		}
		if got := env.accessArg(); got != portalAccessAvailable {
			t.Errorf("warning's %s = %q after a visit; want %q", argPortalAccess, got, portalAccessAvailable)
		}

		env.e.reportCaptivePortal(false, "")
		if ns.directEgress != nil || a.has(portalIP) {
			t.Fatal("still providing access after the captive portal is gone")
		}
	})
}

// TestPortalAccessOpenConns verifies that an address stays reached outside
// the tunnel while connections to it are open, however many there are.
func TestPortalAccessOpenConns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env, ns := newAccessTestEnv(t, nil)
		a := &env.e.access
		portalIP := netip.MustParseAddr("198.51.100.1")

		env.e.reportCaptivePortal(true, "http://198.51.100.1/login")
		close1 := env.openConn(ns, "198.51.100.1:80")
		close2 := env.openConn(ns, "198.51.100.1:80")
		if close1 == nil || close2 == nil {
			t.Fatal("connections to the login page weren't proxied")
		}
		if got, want := a.stats.conns, 2; got != want {
			t.Errorf("counted %d connections; want %d", got, want)
		}

		time.Sleep(maxPortalAddrTTL + time.Second)
		synctest.Wait()
		a.visitOp.Wait()
		if a.isVisiting() {
			t.Error("open connections extended the visit")
		}
		if !ns.directEgress(portalIP) {
			t.Fatal("address expired with two connections open")
		}
		close1()
		if !ns.directEgress(portalIP) {
			t.Fatal("address expired with one connection open")
		}
		close2()
		if ns.directEgress(portalIP) {
			t.Fatal("address didn't expire after its connections were closed")
		}
	})
}

func TestPortalAccessAlwaysOn(t *testing.T) {
	tests := []struct {
		name      string
		policy    policytest.Config
		auditErr  error
		wantStart bool // whether access is provided at all
		wantVisit bool
		wantAudit bool
	}{
		{
			name:      "off",
			wantStart: true,
			wantVisit: true,
		},
		{
			name:   "on",
			policy: policytest.Config{pkey.AlwaysOn: true},
		},
		{
			name:      "allow-captive-portal-login",
			policy:    policytest.Config{pkey.AlwaysOn: true, pkey.AlwaysOnAllowCaptivePortalLogin: true},
			wantStart: true,
			wantVisit: true,
			wantAudit: true,
		},
		{
			name:      "override-with-reason",
			policy:    policytest.Config{pkey.AlwaysOn: true, pkey.AlwaysOnOverrideWithReason: true},
			wantStart: true,
			wantVisit: true,
			wantAudit: true,
		},
		{
			name:      "audit-fails",
			policy:    policytest.Config{pkey.AlwaysOn: true, pkey.AlwaysOnAllowCaptivePortalLogin: true},
			auditErr:  errors.New("can't record"),
			wantStart: true,
			wantAudit: true,
		},
		{
			name:      "allowed-but-not-always-on",
			policy:    policytest.Config{pkey.AlwaysOnAllowCaptivePortalLogin: true},
			wantStart: true,
			wantVisit: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				env, ns := newAccessTestEnv(t, tt.policy)
				env.h.auditErr = tt.auditErr
				const portalURL = "http://198.51.100.1/login"

				env.e.reportCaptivePortal(true, portalURL)
				if got := ns.directEgress != nil; got != tt.wantStart {
					t.Fatalf("access provided = %v; want %v", got, tt.wantStart)
				}
				if !tt.wantStart {
					return
				}
				if len(env.h.audited) != 0 {
					t.Errorf("audited %q before a visit", env.h.audited)
				}
				env.connectTo(ns, "198.51.100.1:80")
				if got := env.e.access.isVisiting(); got != tt.wantVisit {
					t.Errorf("visiting = %v; want %v", got, tt.wantVisit)
				}
				switch {
				case !tt.wantAudit && len(env.h.audited) != 0:
					t.Errorf("audited %q; want nothing", env.h.audited)
				case tt.wantAudit && len(env.h.audited) != 1:
					t.Errorf("audited %q; want one record", env.h.audited)
				case tt.wantAudit && (!strings.HasPrefix(env.h.audited[0], string(tailcfg.AuditCaptivePortalLogin)+": ") || !strings.Contains(env.h.audited[0], portalURL)):
					t.Errorf("audited %q; want action %q with the portal URL", env.h.audited[0], tailcfg.AuditCaptivePortalLogin)
				}
			})
		})
	}
}

func TestPortalAccessAnswers(t *testing.T) {
	env := newTestEnv(t)
	a := &env.e.access
	a.setActive(true)
	a.portalHost = testPortalHost

	// Only the addresses of the name that was asked about are taken,
	// following its aliases.
	a.observeDNSResponse(linkAnswer(t, "Portal.Example.com.", 300,
		dnsRecord{owner: testPortalHost, target: "lb.vendor.example."},
		dnsRecord{owner: "LB.vendor.example.", addr: "203.0.113.1"},
		dnsRecord{owner: "other.example.", addr: "203.0.113.2"},
		dnsRecord{owner: "other.example.", target: "lb2.vendor.example."},
		dnsRecord{owner: "lb2.vendor.example.", addr: "203.0.113.3"},
	))
	for addr, want := range map[string]bool{"203.0.113.1": true, "203.0.113.2": false, "203.0.113.3": false} {
		if got := a.has(addr); got != want {
			t.Errorf("has(%s) = %v; want %v", addr, got, want)
		}
	}

	// An answer for another name, or not from a link resolver, is ignored.
	a.observeDNSResponse(linkAnswer(t, "www.example.org.", 300, addrsOf("www.example.org.", "203.0.113.4")...))
	res := linkAnswer(t, testPortalHost, 300, addrsOf(testPortalHost, "203.0.113.5")...)
	res.LinkResolver = false
	a.observeDNSResponse(res)
	if a.has("203.0.113.4") || a.has("203.0.113.5") {
		t.Error("added addresses from an answer that should have been ignored")
	}

	// One answer can't add more than maxPortalAddrsPerAnswer addresses.
	var many []string
	for i := range 2 * maxPortalAddrsPerAnswer {
		many = append(many, netip.AddrFrom4([4]byte{198, 18, 0, byte(i)}).String())
	}
	a.observeDNSResponse(linkAnswer(t, testPortalHost, 300, addrsOf(testPortalHost, many...)...))
	var n int
	for _, addr := range many {
		if a.has(addr) {
			n++
		}
	}
	if n != maxPortalAddrsPerAnswer {
		t.Errorf("one answer added %d addresses; want %d", n, maxPortalAddrsPerAnswer)
	}
}

func TestPortalAccessAddrs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := newTestEnv(t)
		env.h.peers = []tailcfg.NodeView{(&tailcfg.Node{
			AllowedIPs: []netip.Prefix{
				netip.MustParsePrefix("100.64.0.5/32"),
				netip.MustParsePrefix("10.0.0.0/8"),
				netip.MustParsePrefix("0.0.0.0/0"),
			},
		}).View()}
		a := &env.e.access
		a.setActive(true)
		a.portalHost = testPortalHost

		a.observeDNSResponse(linkAnswer(t, testPortalHost, 30, addrsOf(testPortalHost,
			"203.0.113.9",       // only routed by an exit node
			"192.168.1.1",       // not routed by any peer
			"2001:db8::1",       //
			"10.1.2.3",          // routed by a peer
			"100.64.0.9",        // Tailscale
			"fd7a:115c:a1e0::9", //
			"127.0.0.1",         // loopback
			"169.254.169.254",   // link-local, cloud metadata
		)...))
		for addr, want := range map[string]bool{
			"203.0.113.9":       true,
			"192.168.1.1":       true,
			"2001:db8::1":       true,
			"10.1.2.3":          false,
			"100.64.0.9":        false,
			"fd7a:115c:a1e0::9": false,
			"127.0.0.1":         false,
			"169.254.169.254":   false,
		} {
			if got := a.has(addr); got != want {
				t.Errorf("has(%s) = %v; want %v", addr, got, want)
			}
		}

		// An address expires, no sooner than minPortalAddrTTL.
		time.Sleep(minPortalAddrTTL - time.Nanosecond)
		if !a.has("203.0.113.9") {
			t.Error("address expired before minPortalAddrTTL")
		}
		time.Sleep(time.Nanosecond)
		if a.has("203.0.113.9") || a.contains(netip.MustParseAddr("203.0.113.9")) {
			t.Error("address didn't expire")
		}

		// The set is bounded.
		for i := range 2 * maxPortalAddrs {
			a.add(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), time.Hour, false)
		}
		a.addrsMu.Lock()
		n := len(a.addrs)
		a.addrsMu.Unlock()
		if n > maxPortalAddrs {
			t.Errorf("tracking %d addresses; want at most %d", n, maxPortalAddrs)
		}

		a.setActive(false)
		a.add(netip.MustParseAddr("203.0.113.9"), time.Hour, false)
		if a.has("203.0.113.9") || a.has("198.18.0.1") {
			t.Error("addresses kept or added after access ended")
		}
	})
}

func TestOnLinkPrefixes(t *testing.T) {
	st := &netmon.State{InterfaceIPs: map[string][]netip.Prefix{
		"wlan0":      {netip.MustParsePrefix("192.168.1.57/24")},
		"tailscale0": {netip.MustParsePrefix("100.64.1.2/10")},
		"lo":         {netip.MustParsePrefix("127.0.0.1/8")},
		"ppp0":       {netip.MustParsePrefix("10.9.9.9/32")},
	}}
	onLink := onLinkPrefixes(st)
	for addr, want := range map[string]bool{
		"192.168.1.1": true,
		"192.168.2.1": false,
		"100.64.1.3":  false,
		"127.0.0.2":   false,
		"10.9.9.9":    false,
	} {
		if got := containsAddr(onLink, netip.MustParseAddr(addr)); got != want {
			t.Errorf("on link (%s) = %v; want %v", addr, got, want)
		}
	}
	if len(onLinkPrefixes(nil)) != 0 {
		t.Error("on-link prefixes with no state")
	}

	// During a visit, an on-link address that isn't reached
	// outside the tunnel is noted once, to be logged.
	env := newTestEnv(t)
	a := &env.e.access
	a.setActive(true)
	a.visiting, a.onLink, a.loggedOnLink = true, onLink, make(map[netip.Addr]bool)
	gateway := netip.MustParseAddr("192.168.1.1")
	if a.contains(gateway) || !a.loggedOnLink[gateway] {
		t.Error("on-link address not noted")
	}
	if a.contains(netip.MustParseAddr("203.0.113.9")); len(a.loggedOnLink) != 1 {
		t.Error("an address that isn't on link was noted")
	}
}

func TestHasAddrFamily(t *testing.T) {
	v4Only := &netmon.State{HaveV4: true}
	if !hasAddrFamily(v4Only, netip.MustParseAddr("203.0.113.9")) {
		t.Error("IPv4 address refused on an IPv4 network")
	}
	if hasAddrFamily(v4Only, netip.MustParseAddr("2001:db8::1")) {
		t.Error("IPv6 address allowed on an IPv4-only network")
	}
}
