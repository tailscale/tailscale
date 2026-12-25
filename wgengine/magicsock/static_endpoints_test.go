// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

// fakeStaticResolver is a DNS resolver for static endpoint names.
type fakeStaticResolver struct {
	mu    sync.Mutex
	addrs map[string][]netip.Addr
	errs  map[string]error
	block map[string]chan struct{} // lookups of host wait for the channel
	calls map[string]int
}

func newFakeStaticResolver() *fakeStaticResolver {
	return &fakeStaticResolver{
		addrs: map[string][]netip.Addr{},
		errs:  map[string]error{},
		block: map[string]chan struct{}{},
		calls: map[string]int{},
	}
}

// lookup returns the answer set at the time of the call, even if it is
// released later.
func (r *fakeStaticResolver) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.calls[host]++
	addrs, err, block := r.addrs[host], r.errs[host], r.block[host]
	r.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return slices.Clone(addrs), err
}

func (r *fakeStaticResolver) set(host string, addrs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var as []netip.Addr
	for _, a := range addrs {
		as = append(as, netip.MustParseAddr(a))
	}
	r.addrs[host] = as
}

func (r *fakeStaticResolver) numCalls(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

// newStaticTestConn returns a Conn without sockets, usable in a synctest
// bubble. Its endpoint updates are held back so that tests can see whether one
// was requested.
func newStaticTestConn(t *testing.T) (*Conn, *fakeStaticResolver) {
	c := newConn(t.Logf)
	c.connCtx, c.connCtxCancel = context.WithCancel(context.Background())
	c.endpointsUpdateActive = true
	c.checkNetworkUpDuringTests = true
	r := newFakeStaticResolver()
	c.SetStaticEndpointResolverForTest(r.lookup)
	t.Cleanup(func() {
		c.mu.Lock()
		c.closed = true
		c.updateStaticTimerLocked()
		c.mu.Unlock()
		c.connCtxCancel()
		synctest.Wait()
	})
	return c, r
}

func setStaticKey(c *Conn) {
	c.SetPrivateKey(key.NewNode())
	synctest.Wait()
	updateRequested(c)
}

func setStatic(c *Conn, literals []string, names ...StaticEndpointName) {
	var addrs []netip.AddrPort
	for _, lit := range literals {
		addrs = append(addrs, netip.MustParseAddrPort(lit))
	}
	c.SetStaticEndpoints(views.SliceOf(addrs), views.SliceOf(names))
	synctest.Wait()
}

// updateRequested reports whether an endpoint update was requested since the
// last call.
func updateRequested(c *Conn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	requested := c.wantEndpointsUpdate != ""
	c.wantEndpointsUpdate = ""
	return requested
}

func checkAdvertised(t *testing.T, c *Conn, want ...string) {
	t.Helper()
	c.mu.Lock()
	var got []string
	for _, ep := range c.staticEndpointsLocked() {
		got = append(got, ep.String())
	}
	c.mu.Unlock()
	if !slices.Equal(got, want) {
		t.Errorf("advertised static endpoints = %v, want %v", got, want)
	}
}

// nextRound starts a round the way a network change does and waits for it.
func nextRound(c *Conn) {
	c.RefreshStaticEndpointNames()
	synctest.Wait()
}

var (
	staticNameA = StaticEndpointName{Host: "a.example.com", Port: 41641}
	staticNameB = StaticEndpointName{Host: "b.example.com", Port: 41642}
)

func TestStaticNameResults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		r.set("a.example.com", "192.0.2.2", "192.0.2.1")
		setStatic(c, []string{"192.0.2.100:1"}, staticNameA)
		checkAdvertised(t, c, "192.0.2.100:1", "192.0.2.1:41641", "192.0.2.2:41641")
		if !updateRequested(c) {
			t.Error("no endpoint update after first lookup")
		}

		// The same addresses in another order.
		r.set("a.example.com", "192.0.2.1", "192.0.2.2", "192.0.2.1")
		nextRound(c)
		if updateRequested(c) {
			t.Error("endpoint update for unchanged addresses")
		}

		// The address changes.
		r.set("a.example.com", "192.0.2.3")
		nextRound(c)
		checkAdvertised(t, c, "192.0.2.100:1", "192.0.2.3:41641")
		if !updateRequested(c) {
			t.Error("no endpoint update after address change")
		}

		// Failures and empty answers keep the last address.
		r.errs["a.example.com"] = errors.New("lookup failed")
		nextRound(c)
		delete(r.errs, "a.example.com")
		r.set("a.example.com")
		nextRound(c)
		checkAdvertised(t, c, "192.0.2.100:1", "192.0.2.3:41641")
		if updateRequested(c) {
			t.Error("endpoint update after failed lookup")
		}
		if got := r.numCalls("a.example.com"); got != 5 {
			t.Errorf("lookups = %d, want 5", got)
		}
	})
}

func TestStaticNameAddressFilter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		unusable := []string{
			"127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1",
			"169.254.1.1", "fe80::1", "255.255.255.255",
			"100.100.100.100", "100.64.0.1", "fd7a:115c:a1e0::1", "::ffff:100.64.0.1",
		}
		r.set("a.example.com", unusable...)
		setStatic(c, nil, staticNameA)
		checkAdvertised(t, c)
		if updateRequested(c) {
			t.Error("endpoint update with nothing usable")
		}

		r.set("a.example.com", append(unusable, "::ffff:192.0.2.1", "2001:db8::1", "10.0.0.1", "fd00::1")...)
		nextRound(c)
		checkAdvertised(t, c, "10.0.0.1:41641", "192.0.2.1:41641", "[2001:db8::1]:41641", "[fd00::1]:41641")

		// Literals are not filtered.
		setStatic(c, []string{"127.0.0.1:1"})
		checkAdvertised(t, c, "127.0.0.1:1")
	})
}

func TestStaticNameSlowLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		r.set("a.example.com", "192.0.2.1")
		r.set("b.example.com", "192.0.2.2")
		r.block["a.example.com"] = make(chan struct{})
		setStatic(c, nil, staticNameA, staticNameB)

		// b is used while a is still pending.
		checkAdvertised(t, c, "192.0.2.2:41642")

		time.Sleep(staticLookupTimeout)
		synctest.Wait()
		c.mu.Lock()
		running := c.staticNames.running
		c.mu.Unlock()
		if running {
			t.Error("round still running after its timeout")
		}
	})
}

func TestStaticNameReloadDuringLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		r.set("a.example.com", "192.0.2.1")
		r.set("b.example.com", "192.0.2.2")
		release := make(chan struct{})
		r.block["a.example.com"] = release
		setStatic(c, nil, staticNameA)

		// Replace a with b while the lookup of a is in flight.
		setStatic(c, nil, staticNameB)
		close(release)
		synctest.Wait()
		checkAdvertised(t, c, "192.0.2.2:41642")

		// Add a name.
		setStatic(c, nil, staticNameB, staticNameA)
		checkAdvertised(t, c, "192.0.2.2:41642", "192.0.2.1:41641")

		// Remove a name.
		updateRequested(c)
		setStatic(c, nil, staticNameA)
		checkAdvertised(t, c, "192.0.2.1:41641")
		if !updateRequested(c) {
			t.Error("no endpoint update after removing a name")
		}
	})
}

func TestStaticNameStaleResultAfterRemove(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		r.set("a.example.com", "192.0.2.1")
		release := make(chan struct{})
		r.block["a.example.com"] = release
		setStatic(c, nil, staticNameA)

		// Remove the name while its lookup is in flight, then let that
		// lookup return an address.
		setStatic(c, nil)
		close(release)
		synctest.Wait()

		// The name comes back, but it can no longer be looked up.
		r.errs["a.example.com"] = errors.New("lookup failed")
		setStatic(c, nil, staticNameA)
		if got := r.numCalls("a.example.com"); got != 2 {
			t.Errorf("lookups = %d, want 2", got)
		}
		checkAdvertised(t, c)
	})
}

func TestStaticNameTwoPorts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		r.set("a.example.com", "192.0.2.1")
		setStatic(c, nil, staticNameA, StaticEndpointName{Host: "a.example.com", Port: 41642})
		checkAdvertised(t, c, "192.0.2.1:41641", "192.0.2.1:41642")
		if got := r.numCalls("a.example.com"); got != 1 {
			t.Errorf("lookups = %d, want 1", got)
		}
	})
}

func TestStaticNameReorder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		r.set("a.example.com", "192.0.2.1")
		r.set("b.example.com", "192.0.2.2")
		setStatic(c, nil, staticNameA, staticNameB)
		updateRequested(c)

		setStatic(c, nil, staticNameB, staticNameA)
		checkAdvertised(t, c, "192.0.2.2:41642", "192.0.2.1:41641")
		if updateRequested(c) {
			t.Error("endpoint update after reordering names")
		}
	})
}

func TestStaticNameChangeDuringRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		r.set("a.example.com", "192.0.2.1")
		release := make(chan struct{})
		r.block["a.example.com"] = release
		setStatic(c, nil, staticNameA)

		// Network changes during a round cause one more round, in which
		// the new address is seen.
		r.set("a.example.com", "192.0.2.2")
		nextRound(c)
		nextRound(c)
		if got := r.numCalls("a.example.com"); got != 1 {
			t.Fatalf("lookups during a round = %d, want 1", got)
		}
		close(release)
		synctest.Wait()
		if got := r.numCalls("a.example.com"); got != 2 {
			t.Errorf("lookups = %d, want 2", got)
		}
		checkAdvertised(t, c, "192.0.2.2:41641")
	})
}

func TestStaticNameNoLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		r.set("a.example.com", "192.0.2.1")
		checkCalls := func(when string, want int) {
			t.Helper()
			synctest.Wait()
			if got := r.numCalls("a.example.com"); got != want {
				t.Errorf("%s: lookups = %d, want %d", when, got, want)
			}
		}

		setStatic(c, nil, staticNameA)
		nextRound(c)
		time.Sleep(time.Hour)
		checkCalls("no key", 0)

		setStaticKey(c)
		checkCalls("key set", 1)

		c.SetNetworkUp(false)
		nextRound(c)
		c.refreshStaticNamesNoDirectPath(mono.Now())
		time.Sleep(time.Hour)
		checkCalls("network down", 1)

		c.SetNetworkUp(true)
		checkCalls("network up", 2)

		c.SetPrivateKey(key.NodePrivate{})
		nextRound(c)
		time.Sleep(time.Hour)
		checkCalls("key zeroed", 2)
	})
}

func TestStaticNameTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		r.set("a.example.com", "192.0.2.1")
		setStatic(c, nil, staticNameA)

		for _, want := range []string{"192.0.2.2", "192.0.2.3"} {
			r.set("a.example.com", want)
			time.Sleep(staticLookupTimerInterval)
			synctest.Wait()
			checkAdvertised(t, c, want+":41641")
		}

		// The timer goes away with the last name.
		setStatic(c, []string{"192.0.2.100:1"})
		c.mu.Lock()
		timer := c.staticNames.timer
		c.mu.Unlock()
		if timer != nil {
			t.Error("timer still set with no names")
		}
	})
}

func TestStaticNameNoDirectPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newStaticTestConn(t)
		setStaticKey(c)
		var peers []*endpoint
		for range 3 {
			peers = append(peers, &endpoint{
				c:                 c,
				publicKey:         key.NewNode().Public(),
				heartbeatDisabled: true,
				endpointState:     map[netip.AddrPort]*endpointState{},
			})
		}
		// The peers have no address at all, so send fails after deciding
		// that there is no direct path.
		sendAll := func() {
			for _, de := range peers {
				if err := de.send(0, nil, 0, false); !errors.Is(err, errNoUDPOrDERP) {
					t.Fatalf("send = %v, want %v", err, errNoUDPOrDERP)
				}
			}
			synctest.Wait()
		}

		r.set("a.example.com", "192.0.2.1")
		setStatic(c, nil, staticNameA)
		r.set("a.example.com", "192.0.2.2")

		sendAll()
		time.Sleep(staticLookupMinInterval - time.Second)
		sendAll()
		if got := r.numCalls("a.example.com"); got != 1 {
			t.Errorf("lookups within the interval = %d, want 1", got)
		}

		time.Sleep(time.Second)
		sendAll()
		sendAll()
		if got := r.numCalls("a.example.com"); got != 2 {
			t.Errorf("lookups after the interval = %d, want 2", got)
		}
		checkAdvertised(t, c, "192.0.2.2:41641")
	})
}

// TestStaticNameAdvertised checks that resolved names reach the endpoints of a
// real Conn.
func TestStaticNameAdvertised(t *testing.T) {
	tstest.ResourceCheck(t)
	c := newTestConn(t)
	defer c.Close()
	r := newFakeStaticResolver()
	r.set("a.example.com", "192.0.2.1")
	c.SetStaticEndpointResolverForTest(r.lookup)
	c.SetPrivateKey(key.NewNode())
	c.SetStaticEndpoints(
		views.SliceOf([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.100:1")}),
		views.SliceOf([]StaticEndpointName{staticNameA}))

	c.mu.Lock()
	for c.staticNames.running {
		c.muCond.Wait()
	}
	c.mu.Unlock()

	eps, err := c.determineEndpoints(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.0.2.100:1", "192.0.2.1:41641"} {
		ep := tailcfg.Endpoint{Addr: netip.MustParseAddrPort(want), Type: tailcfg.EndpointExplicitConf}
		if !slices.Contains(eps, ep) {
			t.Errorf("endpoints %v do not contain %v", eps, ep)
		}
	}
}

func TestStaticNameCloseDuringLookup(t *testing.T) {
	tstest.ResourceCheck(t)
	c := newTestConn(t)
	started := make(chan struct{})
	c.SetStaticEndpointResolverForTest(func(ctx context.Context, host string) ([]netip.Addr, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	c.SetPrivateKey(key.NewNode())
	c.SetStaticEndpoints(views.Slice[netip.AddrPort]{}, views.SliceOf([]StaticEndpointName{staticNameA}))
	<-started

	start := time.Now()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// Close must cancel the lookup rather than wait out its timeout.
	if d := time.Since(start); d >= staticLookupTimeout {
		t.Errorf("Close took %v", d)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.staticNames.running || c.staticNames.timer != nil {
		t.Errorf("after Close: running = %v, timer = %v", c.staticNames.running, c.staticNames.timer)
	}
}
