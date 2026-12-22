// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ios && !js

package magicsock

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/key"
)

// setPretendpoints makes Conns created during the test behave as if
// TS_DEBUG_PRETENDPOINT were set to s. The real value is read once per process.
func setPretendpoints(t *testing.T, s string) {
	addrs, names := parsePretendpoints(t.Logf, s)
	tstest.Replace(t, &pretendpoints, func() ([]netip.AddrPort, []StaticEndpointName) {
		return addrs, names
	})
}

func TestParsePretendpoints(t *testing.T) {
	ap := netip.MustParseAddrPort
	tests := []struct {
		in    string
		addrs []netip.AddrPort
		names []StaticEndpointName
	}{
		{in: ""},
		{
			in:    "192.0.2.1:1,[2001:db8::1]:2,192.0.2.3:0,192.0.2.4:4",
			addrs: []netip.AddrPort{ap("192.0.2.1:1"), ap("[2001:db8::1]:2"), ap("192.0.2.3:0")},
		},
		{
			// Invalid entries do not count towards the limit.
			in:    "bogus,,192.0.2.300:1,a.example.com:0, 192.0.2.9:9,192.0.2.1:1,192.0.2.1:1,192.0.2.2:2,192.0.2.3:3",
			addrs: []netip.AddrPort{ap("192.0.2.1:1"), ap("192.0.2.1:1"), ap("192.0.2.2:2")},
		},
		{
			in:    "a.example.com:41641,192.0.2.1:1,b.example.com:41642,192.0.2.2:2",
			addrs: []netip.AddrPort{ap("192.0.2.1:1")},
			names: []StaticEndpointName{staticNameA, staticNameB},
		},
	}
	for _, tt := range tests {
		addrs, names := parsePretendpoints(t.Logf, tt.in)
		if !slices.Equal(addrs, tt.addrs) || !slices.Equal(names, tt.names) {
			t.Errorf("parsePretendpoints(%q) = %v, %v; want %v, %v", tt.in, addrs, names, tt.addrs, tt.names)
		}
	}
}

// TestPretendpointNames checks names from TS_DEBUG_PRETENDPOINT on a node
// without a config file, where SetStaticEndpoints is never called.
func TestPretendpointNames(t *testing.T) {
	setPretendpoints(t, "a.example.com:41641")
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		r.set("a.example.com", "192.0.2.1")
		c.SetPrivateKey(key.NewNode())
		synctest.Wait()
		checkAdvertised(t, c, "192.0.2.1:41641")
		if !updateRequested(c) {
			t.Error("no endpoint update after first lookup")
		}

		// The timer picks up a changed address.
		r.set("a.example.com", "192.0.2.2")
		time.Sleep(staticLookupTimerInterval)
		synctest.Wait()
		checkAdvertised(t, c, "192.0.2.2:41641")
		if !updateRequested(c) {
			t.Error("no endpoint update after address change")
		}

		r.errs["a.example.com"] = errors.New("lookup failed")
		nextRound(c)
		checkAdvertised(t, c, "192.0.2.2:41641")
	})
}

func TestPretendpointNamesWithConfig(t *testing.T) {
	setPretendpoints(t, "a.example.com:41641")
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		r.set("a.example.com", "192.0.2.1")
		r.set("b.example.com", "192.0.2.2")
		setStaticKey(c)

		// The same host in both sources is looked up once per round.
		before := r.numCalls("a.example.com")
		setStatic(c, nil, StaticEndpointName{Host: "a.example.com", Port: 1}, staticNameB)
		checkAdvertised(t, c, "192.0.2.1:1", "192.0.2.2:41642", "192.0.2.1:41641")
		if got := r.numCalls("a.example.com") - before; got != 1 {
			t.Errorf("lookups in one round = %d, want 1", got)
		}

		// A changed and then an emptied config keep the env name.
		setStatic(c, []string{"192.0.2.100:1"}, staticNameB)
		checkAdvertised(t, c, "192.0.2.100:1", "192.0.2.2:41642", "192.0.2.1:41641")
		setStatic(c, nil)
		checkAdvertised(t, c, "192.0.2.1:41641")

		r.set("a.example.com", "192.0.2.3")
		nextRound(c)
		checkAdvertised(t, c, "192.0.2.3:41641")
	})
}

func TestPretendpointAdvertised(t *testing.T) {
	setPretendpoints(t, "192.0.2.100:1,a.example.com:41641")
	tstest.ResourceCheck(t)
	c := newTestConn(t)
	defer c.Close()
	r := newFakeStaticResolver()
	r.set("a.example.com", "192.0.2.1")
	c.SetStaticEndpointResolverForTest(r.lookup)
	c.SetPrivateKey(key.NewNode())

	check := func(want, gone string) {
		t.Helper()
		c.mu.Lock()
		for c.staticNames.running {
			c.muCond.Wait()
		}
		c.mu.Unlock()
		eps, err := c.determineEndpoints(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"192.0.2.100:1", want} {
			ep := tailcfg.Endpoint{Addr: netip.MustParseAddrPort(s), Type: tailcfg.EndpointExplicitConf}
			if !slices.Contains(eps, ep) {
				t.Errorf("endpoints %v do not contain %v", eps, ep)
			}
		}
		if slices.ContainsFunc(eps, func(ep tailcfg.Endpoint) bool { return ep.Addr.String() == gone }) {
			t.Errorf("endpoints %v still contain %v", eps, gone)
		}
	}
	check("192.0.2.1:41641", "")

	r.set("a.example.com", "192.0.2.2")
	c.RefreshStaticEndpointNames()
	check("192.0.2.2:41641", "192.0.2.1:41641")
}
