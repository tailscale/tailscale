// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/tailscale/wireguard-go/device"
	memro "go4.org/mem"
	"go4.org/netipx"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/appc"
	"tailscale.com/appc/appctest"
	"tailscale.com/control/controlclient"
	"tailscale.com/control/controlknobs"
	"tailscale.com/drive"
	"tailscale.com/drive/driveimpl"
	"tailscale.com/envknob"
	"tailscale.com/feature"
	"tailscale.com/feature/buildfeatures"
	_ "tailscale.com/feature/condregister/portmapper"
	_ "tailscale.com/feature/guivisibility"
	"tailscale.com/health"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn"
	"tailscale.com/ipn/conffile"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/ipnlocal/netmapcache"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tsd"
	"tailscale.com/tstest"
	"tailscale.com/tstest/deptest"
	"tailscale.com/tstest/typewalk"
	"tailscale.com/tstime"
	"tailscale.com/types/appctype"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/types/netmap"
	"tailscale.com/types/opt"
	"tailscale.com/types/persist"
	"tailscale.com/types/views"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/mak"
	"tailscale.com/util/must"
	"tailscale.com/util/set"
	"tailscale.com/util/syspolicy"
	"tailscale.com/util/syspolicy/pkey"
	"tailscale.com/util/syspolicy/policyclient"
	"tailscale.com/util/syspolicy/policytest"
	"tailscale.com/util/syspolicy/rsop"
	"tailscale.com/util/syspolicy/setting"
	"tailscale.com/util/syspolicy/source"
	"tailscale.com/version"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/filter/filtertype"
	"tailscale.com/wgengine/wgcfg"
)

func inRemove(ip netip.Addr) bool {
	for _, pfx := range removeFromDefaultRoute {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func makeNodeKeyFromID(nodeID tailcfg.NodeID) key.NodePublic {
	raw := make([]byte, 32)
	binary.BigEndian.PutUint64(raw[24:], uint64(nodeID))
	return key.NodePublicFromRaw32(memro.B(raw))
}

func makeDiscoKeyFromID(nodeID tailcfg.NodeID) (ret key.DiscoPublic) {
	raw := make([]byte, 32)
	binary.BigEndian.PutUint64(raw[24:], uint64(nodeID))
	return key.DiscoPublicFromRaw32(memro.B(raw))
}

func TestShrinkDefaultRoute(t *testing.T) {
	tests := []struct {
		route     string
		in        []string
		out       []string
		localIPFn func(netip.Addr) bool // true if this machine's local IP address should be "in" after shrinking.
	}{
		{
			route: "0.0.0.0/0",
			in:    []string{"1.2.3.4", "25.0.0.1"},
			out: []string{
				"10.0.0.1",
				"10.255.255.255",
				"192.168.0.1",
				"192.168.255.255",
				"172.16.0.1",
				"172.31.255.255",
				"100.101.102.103",
				"224.0.0.1",
				"169.254.169.254",
				// Some random IPv6 stuff that shouldn't be in a v4
				// default route.
				"fe80::",
				"2601::1",
			},
			localIPFn: func(ip netip.Addr) bool { return !inRemove(ip) && ip.Is4() },
		},
		{
			route: "::/0",
			in:    []string{"::1", "2601::1"},
			out: []string{
				"fe80::1",
				"ff00::1",
				tsaddr.TailscaleULARange().Addr().String(),
			},
			localIPFn: func(ip netip.Addr) bool { return !inRemove(ip) && ip.Is6() },
		},
	}

	// Construct a fake local network environment to make this test hermetic.
	// localInterfaceRoutes and hostIPs would normally come from calling interfaceRoutes,
	// and localAddresses would normally come from calling interfaces.LocalAddresses.
	var b netipx.IPSetBuilder
	for _, c := range []string{"127.0.0.0/8", "192.168.9.0/24", "fe80::/32"} {
		p := netip.MustParsePrefix(c)
		b.AddPrefix(p)
	}
	localInterfaceRoutes, err := b.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	hostIPs := []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("192.168.9.39"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("fe80::437d:feff:feca:49a7"),
	}
	localAddresses := []netip.Addr{
		netip.MustParseAddr("192.168.9.39"),
	}

	for _, test := range tests {
		def := netip.MustParsePrefix(test.route)
		got, err := shrinkDefaultRoute(def, localInterfaceRoutes, hostIPs)
		if err != nil {
			t.Fatalf("shrinkDefaultRoute(%q): %v", test.route, err)
		}
		for _, ip := range test.in {
			if !got.Contains(netip.MustParseAddr(ip)) {
				t.Errorf("shrink(%q).Contains(%v) = false, want true", test.route, ip)
			}
		}
		for _, ip := range test.out {
			if got.Contains(netip.MustParseAddr(ip)) {
				t.Errorf("shrink(%q).Contains(%v) = true, want false", test.route, ip)
			}
		}
		for _, ip := range localAddresses {
			want := test.localIPFn(ip)
			if gotContains := got.Contains(ip); gotContains != want {
				t.Errorf("shrink(%q).Contains(%v) = %v, want %v", test.route, ip, gotContains, want)
			}
		}
	}
}

func TestPeerAPIBase(t *testing.T) {
	tests := []struct {
		name string
		nm   *netmap.NetworkMap
		peer *tailcfg.Node
		want string
	}{
		{
			name: "nil_netmap",
			peer: new(tailcfg.Node),
			want: "",
		},
		{
			name: "nil_peer",
			nm:   new(netmap.NetworkMap),
			want: "",
		},
		{
			name: "self_only_4_them_both",
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Addresses: []netip.Prefix{
						netip.MustParsePrefix("100.64.1.1/32"),
					},
				}).View(),
			},
			peer: &tailcfg.Node{
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.64.1.2/32"),
					netip.MustParsePrefix("fe70::2/128"),
				},
				Hostinfo: (&tailcfg.Hostinfo{
					Services: []tailcfg.Service{
						{Proto: "peerapi4", Port: 444},
						{Proto: "peerapi6", Port: 666},
					},
				}).View(),
			},
			want: "http://100.64.1.2:444",
		},
		{
			name: "self_only_6_them_both",
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Addresses: []netip.Prefix{
						netip.MustParsePrefix("fe70::1/128"),
					},
				}).View(),
			},
			peer: &tailcfg.Node{
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.64.1.2/32"),
					netip.MustParsePrefix("fe70::2/128"),
				},
				Hostinfo: (&tailcfg.Hostinfo{
					Services: []tailcfg.Service{
						{Proto: "peerapi4", Port: 444},
						{Proto: "peerapi6", Port: 666},
					},
				}).View(),
			},
			want: "http://[fe70::2]:666",
		},
		{
			name: "self_both_them_only_4",
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Addresses: []netip.Prefix{
						netip.MustParsePrefix("100.64.1.1/32"),
						netip.MustParsePrefix("fe70::1/128"),
					},
				}).View(),
			},
			peer: &tailcfg.Node{
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.64.1.2/32"),
					netip.MustParsePrefix("fe70::2/128"),
				},
				Hostinfo: (&tailcfg.Hostinfo{
					Services: []tailcfg.Service{
						{Proto: "peerapi4", Port: 444},
					},
				}).View(),
			},
			want: "http://100.64.1.2:444",
		},
		{
			name: "self_both_them_only_6",
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Addresses: []netip.Prefix{
						netip.MustParsePrefix("100.64.1.1/32"),
						netip.MustParsePrefix("fe70::1/128"),
					},
				}).View(),
			},
			peer: &tailcfg.Node{
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.64.1.2/32"),
					netip.MustParsePrefix("fe70::2/128"),
				},
				Hostinfo: (&tailcfg.Hostinfo{
					Services: []tailcfg.Service{
						{Proto: "peerapi6", Port: 666},
					},
				}).View(),
			},
			want: "http://[fe70::2]:666",
		},
		{
			name: "self_both_them_no_peerapi_service",
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Addresses: []netip.Prefix{
						netip.MustParsePrefix("100.64.1.1/32"),
						netip.MustParsePrefix("fe70::1/128"),
					},
				}).View(),
			},
			peer: &tailcfg.Node{
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.64.1.2/32"),
					netip.MustParsePrefix("fe70::2/128"),
				},
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := peerAPIBase(tt.nm, tt.peer.View())
			if got != tt.want {
				t.Errorf("got %q; want %q", got, tt.want)
			}
		})
	}
}

type panicOnUseTransport struct{}

func (panicOnUseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("unexpected HTTP request")
}

func TestBuildInfoMetric(t *testing.T) {
	if !buildfeatures.HasUserMetrics {
		t.Skip("user metrics disabled")
	}
	reg := newTestLocalBackend(t).UserMetricsRegistry()
	w := httptest.NewRecorder()
	reg.Handler(w, httptest.NewRequest("GET", "/metrics", nil))

	want := fmt.Sprintf(`# TYPE tailscaled_build_info gauge
# HELP tailscaled_build_info Build information about the running Tailscale daemon.
tailscaled_build_info{version=%q} 1
`, version.Short())
	if got := w.Body.String(); !strings.Contains(got, want) {
		t.Errorf("want build metric %q, got:\n%s", want, got)
	}
}

func newTestLocalBackend(t testing.TB) *LocalBackend {
	bus := eventbustest.NewBus(t)
	return newTestLocalBackendWithSys(t, tsd.NewSystemWithBus(bus))
}

// newTestLocalBackendWithSys creates a new LocalBackend with the given tsd.System.
// If the state store or engine are not set in sys, they will be set to a new
// in-memory store and fake userspace engine, respectively.
func newTestLocalBackendWithSys(t testing.TB, sys *tsd.System) *LocalBackend {
	var logf logger.Logf = logger.Discard
	if _, ok := sys.StateStore.GetOK(); !ok {
		sys.Set(new(mem.Store))
		t.Log("Added memory store for testing")
	}
	if _, ok := sys.Engine.GetOK(); !ok {
		eng, err := wgengine.NewFakeUserspaceEngine(logf, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
		if err != nil {
			t.Fatalf("NewFakeUserspaceEngine: %v", err)
		}
		t.Cleanup(eng.Close)
		sys.Set(eng)
		t.Log("Added fake userspace engine for testing")
	}
	if _, ok := sys.Dialer.GetOK(); !ok {
		dialer := tsdial.NewDialer(netmon.NewStatic())
		dialer.SetBus(sys.Bus.Get())
		sys.Set(dialer)
		t.Log("Added static dialer for testing")
	}
	lb, err := NewLocalBackend(logf, logid.PublicID{}, sys, 0)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(lb.Shutdown)
	return lb
}

func TestPortlistServicesUpdatesHostinfo(t *testing.T) {
	b := newTestLocalBackend(t)
	publisher := eventbus.Publish[PortlistServices](b.sys.Bus.Get().Client("portlist"))
	want := []tailcfg.Service{{Proto: tailcfg.TCP, Port: 3300}}
	publisher.Publish(PortlistServices(want))

	err := tstest.WaitFor(30*time.Second, func() error {
		b.mu.Lock()
		var got []tailcfg.Service
		if b.hostinfo != nil {
			got = slices.Clone(b.hostinfo.Services)
		}
		b.mu.Unlock()
		if diff := cmp.Diff(want, got); diff != "" {
			return fmt.Errorf("Hostinfo.Services mismatch (-want +got):\n%s", diff)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Issue 1573: don't generate a machine key if we don't want to be running.
func TestLazyMachineKeyGeneration(t *testing.T) {
	tstest.Replace(t, &panicOnMachineKeyGeneration, func() bool { return true })

	lb := newTestLocalBackend(t)
	lb.SetHTTPTestClient(&http.Client{
		Transport: panicOnUseTransport{}, // validate we don't send HTTP requests
	})

	if err := lb.Start(ipn.Options{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Give the controlclient package goroutines (if they're
	// accidentally started) extra time to schedule and run (and thus
	// hit panicOnUseTransport).
	time.Sleep(500 * time.Millisecond)
}

func TestStartResetsAlwaysOnOverrideBeforeReconcilingPrefs(t *testing.T) {
	var polc policytest.Config
	polc.Set(pkey.AlwaysOn, true)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(polc)

	b := newTestLocalBackendWithSys(t, sys)
	b.ForTest().SetControlClientGetter(func(opts controlclient.Options) (controlclient.Client, error) {
		return newClient(t, opts), nil
	})
	b.ForTest().SetPrefs(&ipn.Prefs{
		ControlURL:  "https://localhost:1/",
		WantRunning: false,
	})

	// Simulate a user disconnecting while AlwaysOn.OverrideWithReason is
	// enabled. The override prevents Always-On from immediately setting
	// WantRunning back to true.
	b.mu.Lock()
	b.overrideAlwaysOn = true
	b.mu.Unlock()

	if err := b.Start(ipn.Options{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if got := b.Prefs().WantRunning(); !got {
		t.Errorf("WantRunning = false after Start with Always-On enabled; want true")
	}

	b.mu.Lock()
	overrideAlwaysOn := b.overrideAlwaysOn
	b.mu.Unlock()
	if overrideAlwaysOn {
		t.Error("overrideAlwaysOn remains set after Start")
	}
}

func TestZeroExitNodeViaLocalAPI(t *testing.T) {
	lb := newTestLocalBackend(t)
	user := &ipnauth.TestActor{}

	// Give it an initial exit node in use.
	if _, err := lb.EditPrefsAs(&ipn.MaskedPrefs{
		ExitNodeIDSet: true,
		Prefs: ipn.Prefs{
			ExitNodeID: "foo",
		},
	}, user); err != nil {
		t.Fatalf("enabling first exit node: %v", err)
	}

	// SetUseExitNodeEnabled(false) "remembers" the prior exit node.
	if _, err := lb.SetUseExitNodeEnabled(user, false); err != nil {
		t.Fatal("expected failure")
	}

	// Zero the exit node
	pv, err := lb.EditPrefsAs(&ipn.MaskedPrefs{
		ExitNodeIDSet: true,
		Prefs: ipn.Prefs{
			ExitNodeID: "",
		},
	}, user)
	if err != nil {
		t.Fatalf("enabling first exit node: %v", err)
	}

	// We just set the internal exit node to the empty string, so InternalExitNodePrior should
	// also be zero'd
	if got, want := pv.InternalExitNodePrior(), tailcfg.StableNodeID(""); got != want {
		t.Fatalf("unexpected InternalExitNodePrior %q, want: %q", got, want)
	}
}

func TestSetUseExitNodeEnabled(t *testing.T) {
	lb := newTestLocalBackend(t)
	user := &ipnauth.TestActor{}

	// Can't turn it on if it never had an old value.
	if _, err := lb.SetUseExitNodeEnabled(user, true); err == nil {
		t.Fatal("expected success")
	}

	// But we can turn it off when it's already off.
	if _, err := lb.SetUseExitNodeEnabled(user, false); err != nil {
		t.Fatal("expected failure")
	}

	// Give it an initial exit node in use.
	if _, err := lb.EditPrefsAs(&ipn.MaskedPrefs{
		ExitNodeIDSet: true,
		Prefs: ipn.Prefs{
			ExitNodeID: "foo",
		},
	}, user); err != nil {
		t.Fatalf("enabling first exit node: %v", err)
	}

	// Now turn off that exit node.
	if prefs, err := lb.SetUseExitNodeEnabled(user, false); err != nil {
		t.Fatal("expected failure")
	} else {
		if g, w := prefs.ExitNodeID(), tailcfg.StableNodeID(""); g != w {
			t.Fatalf("unexpected exit node ID %q; want %q", g, w)
		}
		if g, w := prefs.InternalExitNodePrior(), tailcfg.StableNodeID("foo"); g != w {
			t.Fatalf("unexpected exit node prior %q; want %q", g, w)
		}
	}

	// And turn it back on.
	if prefs, err := lb.SetUseExitNodeEnabled(user, true); err != nil {
		t.Fatal("expected failure")
	} else {
		if g, w := prefs.ExitNodeID(), tailcfg.StableNodeID("foo"); g != w {
			t.Fatalf("unexpected exit node ID %q; want %q", g, w)
		}
		if g, w := prefs.InternalExitNodePrior(), tailcfg.StableNodeID("foo"); g != w {
			t.Fatalf("unexpected exit node prior %q; want %q", g, w)
		}
	}

	// Verify we block setting an Internal field.
	if _, err := lb.EditPrefsAs(&ipn.MaskedPrefs{
		InternalExitNodePriorSet: true,
	}, user); err == nil {
		t.Fatalf("unexpected success; want an error trying to set an internal field")
	}
}

func makeExitNode(id tailcfg.NodeID, opts ...peerOptFunc) tailcfg.NodeView {
	return makePeer(id, append([]peerOptFunc{withCap(26), withSuggest(), withExitRoutes()}, opts...)...)
}

func TestLoadCachedNetMap(t *testing.T) {
	t.Setenv("TS_USE_CACHED_NETMAP", "1")

	// Write a small network map into a cache, and verify we can load it.
	varRoot := t.TempDir()
	cacheDir := filepath.Join(varRoot, "profile-data", "id0", "netmap-cache")
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		t.Fatalf("Create cache directory: %v", err)
	}

	testMap := &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			Name: "example.ts.net",
			User: tailcfg.UserID(1),
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("100.2.3.4/32"),
			},
			CapMap: tailcfg.NodeCapMap{nodecap.CacheNetworkMaps: nil},
		}).View(),
		AllCaps: set.Of(nodecap.CacheNetworkMaps),
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			tailcfg.UserID(1): (&tailcfg.UserProfile{
				ID:          1,
				LoginName:   "amelie@example.com",
				DisplayName: "Amelie du Pangoline",
			}).View(),
		},
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:           601,
				StableID:     "n601FAKE",
				ComputedName: "some-peer",
				User:         tailcfg.UserID(1),
				Key:          makeNodeKeyFromID(601),
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.2.3.5/32"),
				},
			}).View(),
			(&tailcfg.Node{
				ID:           602,
				StableID:     "n602FAKE",
				ComputedName: "some-tagged-peer",
				Tags:         []string{"tag:server", "tag:test"},
				User:         tailcfg.UserID(1),
				Key:          makeNodeKeyFromID(602),
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.2.3.6/32"),
				},
			}).View(),
		},
	}
	dc := netmapcache.NewCache(netmapcache.FileStore(cacheDir))
	if err := dc.Store(t.Context(), testMap); err != nil {
		t.Fatalf("Store netmap in cache: %v", err)
	}

	// Now make a new backend and hook it up to have access to the cache created
	// above, then start it to pull in the cached netmap.
	sys := tsd.NewSystem()
	e, err := wgengine.NewFakeUserspaceEngine(logger.Discard,
		sys.Set,
		sys.HealthTracker.Get(),
		sys.UserMetricsRegistry(),
		sys.Bus.Get(),
	)
	if err != nil {
		t.Fatalf("Make userspace engine: %v", err)
	}
	t.Cleanup(e.Close)
	sys.Set(e)
	sys.Set(new(mem.Store))
	if sys.ControlKnobs().CacheNetworkMaps.Load() {
		t.Error("Control knobs unexpectedly already set")
	}

	logf := tstest.WhileTestRunningLogger(t)
	clb, err := NewLocalBackend(logf, logid.PublicID{}, sys, 0)
	if err != nil {
		t.Fatalf("Make local backend: %v", err)
	}
	t.Cleanup(clb.Shutdown)
	clb.SetVarRoot(varRoot)

	pm := must.Get(newProfileManager(new(mem.Store), logf, health.NewTracker(sys.Bus.Get())))
	pm.currentProfile = (&ipn.LoginProfile{ID: "id0"}).View()
	clb.pm = pm

	// Start up the node. We can't actually log in, because we have no
	// controlplane, but verify that we got a network map.
	if err := clb.Start(ipn.Options{}); err != nil {
		t.Fatalf("Start local backend: %v", err)
	}

	// Check that the network map the backend wound up with is the one we
	// stored, modulo uncached fields.
	nm := clb.currentNode().NetMap()
	if diff := cmp.Diff(nm, testMap,
		cmpopts.IgnoreFields(netmap.NetworkMap{}, "Cached", "PacketFilter", "PacketFilterRules"),
		cmpopts.EquateComparable(key.NodePublic{}, key.MachinePublic{}),
	); diff != "" {
		t.Error(diff)
	}

	// Check that the controlknobs got updated from the cached map.
	if !sys.ControlKnobs().CacheNetworkMaps.Load() {
		t.Error("Control knobs were not properly updated from the cache")
	}
}

func TestUpdateNetMapCache(t *testing.T) {
	t.Setenv("TS_USE_CACHED_NETMAP", "1")

	// Set up a cache directory so we can check what happens to it, in response
	// to netmap updates.
	varRoot := t.TempDir()
	cacheDir := filepath.Join(varRoot, "profile-data", "id0", "netmap-cache")

	testMap := &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			Name: "example.ts.net",
			User: tailcfg.UserID(1),
			Addresses: []netip.Prefix{
				netip.MustParsePrefix("100.2.3.4/32"),
			},
		}).View(),
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			tailcfg.UserID(1): (&tailcfg.UserProfile{
				ID:          1,
				LoginName:   "amelie@example.com",
				DisplayName: "Amelie du Pangoline",
			}).View(),
		},
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:           601,
				StableID:     "n601FAKE",
				ComputedName: "some-peer",
				User:         tailcfg.UserID(1),
				Key:          makeNodeKeyFromID(601),
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.2.3.5/32"),
				},
			}).View(),
			(&tailcfg.Node{
				ID:       602,
				StableID: "n602FAKE",
				User:     tailcfg.UserID(1),
				Key:      makeNodeKeyFromID(602),
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.3.4.6/32"),
				},
			}).View(),
		},
	}

	// Make a new backend to which we can send network maps to test that
	// netmap caching decisions are made appropriately.
	sys := tsd.NewSystem()
	e, err := wgengine.NewFakeUserspaceEngine(logger.Discard,
		sys.Set,
		sys.HealthTracker.Get(),
		sys.UserMetricsRegistry(),
		sys.Bus.Get(),
	)
	if err != nil {
		t.Fatalf("Make userspace engine: %v", err)
	}
	t.Cleanup(e.Close)
	sys.Set(e)
	sys.Set(new(mem.Store))

	logf := tstest.WhileTestRunningLogger(t)
	clb, err := NewLocalBackend(logf, logid.PublicID{}, sys, 0)
	if err != nil {
		t.Fatalf("Make local backend: %v", err)
	}
	t.Cleanup(clb.Shutdown)
	clb.SetVarRoot(varRoot)

	pm := must.Get(newProfileManager(new(mem.Store), logf, health.NewTracker(sys.Bus.Get())))
	pm.currentProfile = (&ipn.LoginProfile{ID: "id0"}).View()
	clb.pm = pm
	if err := clb.Start(ipn.Options{}); err != nil {
		t.Fatalf("Start local backend: %v", err)
	}

	wantCacheEmpty := func() {
		// The cache directory should be empty, as caching is not enabled.
		if des, err := os.ReadDir(cacheDir); err != nil {
			t.Errorf("List cache directory: %v", err)
		} else if len(des) != 0 {
			t.Errorf("Cache directory has %d items, want 0\n%+v", len(des), des)
		}
	}

	// Send the initial network map to the backend. Because the map does not
	// include the cache attribute, no cache should be written.
	clb.mu.Lock()
	clb.setNetMapLocked(testMap)
	clb.mu.Unlock()

	wantCacheEmpty()

	// Now enable the netmap caching attribute, and send another update.
	// After doing so, the cache should have real data in it.
	testMap.AllCaps = set.Of(nodecap.CacheNetworkMaps)

	clb.mu.Lock()
	clb.setNetMapLocked(testMap)
	clb.mu.Unlock()

	if des, err := os.ReadDir(cacheDir); err != nil {
		t.Errorf("List cache directory: %v", err)
	} else if len(des) == 0 {
		t.Error("Cache is unexpectedly empty")
	} else {
		t.Logf("Cache directory has %d entries (OK)", len(des))
	}

	// Apply a delta update that removes a node, and verify that this gets
	// reflected in the cache.
	clb.UpdateNetmapDelta([]netmap.NodeMutation{
		netmap.MakeNodeMutationRemove(602),
	})
	if got, err := netmapcache.NewCache(netmapcache.FileStore(cacheDir)).Load(t.Context()); err != nil {
		t.Errorf("Load cached netmap: %v", err)
	} else if i := slices.IndexFunc(got.Peers, func(n tailcfg.NodeView) bool {
		return n.ID() == 602
	}); i >= 0 {
		t.Errorf("Cache did not get updated, %d (%v) still present", got.Peers[i].ID(), got.Peers[i].StableID())
	}

	// Now disable the node attribute again, send another update, and verify
	// that the cache got cleaned up.
	testMap.AllCaps = nil

	clb.mu.Lock()
	clb.setNetMapLocked(testMap)
	clb.mu.Unlock()

	wantCacheEmpty()
}

func TestConfigureExitNode(t *testing.T) {
	controlURL := "https://localhost:1/"
	exitNode1 := makeExitNode(1, withName("node-1"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	exitNode2 := makeExitNode(2, withName("node-2"), withDERP(2), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))
	selfNode := makeExitNode(3, withName("node-3"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.3/32")))
	clientNetmap := buildNetmapWithPeers(selfNode, exitNode1, exitNode2)

	report := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 5 * time.Millisecond,
			2: 10 * time.Millisecond,
		},
		PreferredDERP: 1,
	}

	tests := []struct {
		name                   string
		prefs                  ipn.Prefs
		netMap                 *netmap.NetworkMap
		report                 *netcheck.Report
		changePrefs            *ipn.MaskedPrefs
		useExitNodeEnabled     *bool
		exitNodeIDPolicy       *tailcfg.StableNodeID
		exitNodeIPPolicy       *netip.Addr
		exitNodeAllowedIDs     []tailcfg.StableNodeID // nil if all IDs are allowed for auto exit nodes
		exitNodeAllowOverride  bool                   // whether [pkey.AllowExitNodeOverride] should be set to true
		wantChangePrefsErr     error                  // if non-nil, the error we expect from [LocalBackend.EditPrefsAs]
		wantPrefs              ipn.Prefs
		wantExitNodeToggleErr  error // if non-nil, the error we expect from [LocalBackend.SetUseExitNodeEnabled]
		wantHostinfoExitNodeID tailcfg.StableNodeID
	}{
		{
			name: "exit-node-id-via-prefs", // set exit node ID via prefs
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap: clientNetmap,
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:         ipn.Prefs{ExitNodeID: exitNode1.StableID()},
				ExitNodeIDSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode1.StableID(),
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "exit-node-ip-via-prefs", // set exit node IP via prefs (should be resolved to an ID)
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap: clientNetmap,
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:         ipn.Prefs{ExitNodeIP: exitNode1.Addresses().At(0).Addr()},
				ExitNodeIPSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode1.StableID(),
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-exit-node-via-prefs/any", // set auto exit node via prefs
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap: clientNetmap,
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:           ipn.Prefs{AutoExitNode: "any"},
				AutoExitNodeSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode1.StableID(),
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-exit-node-via-prefs/set-exit-node-id-via-prefs", // setting exit node ID explicitly should disable auto exit node
			prefs: ipn.Prefs{
				ControlURL:   controlURL,
				AutoExitNode: "any",
				ExitNodeID:   exitNode1.StableID(),
			},
			netMap: clientNetmap,
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:         ipn.Prefs{ExitNodeID: exitNode2.StableID()},
				ExitNodeIDSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode2.StableID(),
				AutoExitNode: "", // should be unset
			},
			wantHostinfoExitNodeID: exitNode2.StableID(),
		},
		{
			name: "auto-exit-node-via-prefs/any/no-report", // set auto exit node via prefs, but no report means we can't resolve the exit node ID
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap: clientNetmap,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:           ipn.Prefs{AutoExitNode: "any"},
				AutoExitNodeSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   ipn.UnresolvedExitNodeID, // cannot resolve; traffic will be dropped
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: "",
		},
		{
			name: "auto-exit-node-via-prefs/any/no-netmap", // similarly, but without a netmap (no exit node should be selected)
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:           ipn.Prefs{AutoExitNode: "any"},
				AutoExitNodeSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   ipn.UnresolvedExitNodeID, // cannot resolve; traffic will be dropped
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: "",
		},
		{
			name: "auto-exit-node-via-prefs/foo", // set auto exit node via prefs with an unknown/unsupported expression
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap: clientNetmap,
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:           ipn.Prefs{AutoExitNode: "foo"},
				AutoExitNodeSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode1.StableID(), // unknown exit node expressions should work as "any"
				AutoExitNode: "foo",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-exit-node-via-prefs/off", // toggle the exit node off after it was set to "any"
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap: clientNetmap,
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:           ipn.Prefs{AutoExitNode: "any"},
				AutoExitNodeSet: true,
			},
			useExitNodeEnabled: new(false),
			wantPrefs: ipn.Prefs{
				ControlURL:            controlURL,
				ExitNodeID:            "",
				AutoExitNode:          "",
				InternalExitNodePrior: "auto:any",
			},
			wantHostinfoExitNodeID: "",
		},
		{
			name: "auto-exit-node-via-prefs/on", // toggle the exit node on
			prefs: ipn.Prefs{
				ControlURL:            controlURL,
				InternalExitNodePrior: "auto:any",
			},
			netMap:             clientNetmap,
			report:             report,
			useExitNodeEnabled: new(true),
			wantPrefs: ipn.Prefs{
				ControlURL:            controlURL,
				ExitNodeID:            exitNode1.StableID(),
				AutoExitNode:          "any",
				InternalExitNodePrior: "auto:any",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "id-via-policy", // set exit node ID via syspolicy
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           clientNetmap,
			exitNodeIDPolicy: new(exitNode1.StableID()),
			wantPrefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode1.StableID(),
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "id-via-policy/cannot-override-via-prefs/by-id", // syspolicy should take precedence over prefs
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           clientNetmap,
			exitNodeIDPolicy: new(exitNode1.StableID()),
			changePrefs: &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					ExitNodeID: exitNode2.StableID(), // this should be ignored
				},
				ExitNodeIDSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode1.StableID(),
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
			wantChangePrefsErr:     errManagedByPolicy,
		},
		{
			name: "id-via-policy/cannot-override-via-prefs/by-ip", // syspolicy should take precedence over prefs
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           clientNetmap,
			exitNodeIDPolicy: new(exitNode1.StableID()),
			changePrefs: &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					ExitNodeIP: exitNode2.Addresses().At(0).Addr(), // this should be ignored
				},
				ExitNodeIPSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode1.StableID(),
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
			wantChangePrefsErr:     errManagedByPolicy,
		},
		{
			name: "id-via-policy/cannot-override-via-prefs/by-auto-expr", // syspolicy should take precedence over prefs
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           clientNetmap,
			exitNodeIDPolicy: new(exitNode1.StableID()),
			changePrefs: &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					AutoExitNode: "any", // this should be ignored
				},
				AutoExitNodeSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode1.StableID(),
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
			wantChangePrefsErr:     errManagedByPolicy,
		},
		{
			name: "ip-via-policy", // set exit node IP via syspolicy (should be resolved to an ID)
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           clientNetmap,
			exitNodeIPPolicy: new(exitNode2.Addresses().At(0).Addr()),
			wantPrefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode2.StableID(),
			},
			wantHostinfoExitNodeID: exitNode2.StableID(),
		},
		{
			name: "auto-any-via-policy", // set auto exit node via syspolicy (an exit node should be selected)
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           clientNetmap,
			report:           report,
			exitNodeIDPolicy: new(tailcfg.StableNodeID("auto:any")),
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode1.StableID(),
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-any-via-policy/no-report", // set auto exit node via syspolicy without a netcheck report (no exit node should be selected)
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           clientNetmap,
			report:           nil,
			exitNodeIDPolicy: new(tailcfg.StableNodeID("auto:any")),
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   ipn.UnresolvedExitNodeID,
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: "",
		},
		{
			name: "auto-any-via-policy/no-netmap", // similarly, but without a netmap (no exit node should be selected)
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           nil,
			report:           report,
			exitNodeIDPolicy: new(tailcfg.StableNodeID("auto:any")),
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   ipn.UnresolvedExitNodeID,
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: "",
		},
		{
			name: "auto-any-via-policy/no-netmap/with-existing", // set auto exit node via syspolicy without a netmap, but with a previously set exit node ID
			prefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode2.StableID(), // should be retained
			},
			netMap:             nil,
			report:             report,
			exitNodeIDPolicy:   new(tailcfg.StableNodeID("auto:any")),
			exitNodeAllowedIDs: nil, // not configured, so all exit node IDs are implicitly allowed
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode2.StableID(),
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: exitNode2.StableID(),
		},
		{
			name: "auto-any-via-policy/no-netmap/with-allowed-existing", // same, but now with a syspolicy setting that explicitly allows the existing exit node ID
			prefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode2.StableID(), // should be retained
			},
			netMap:           nil,
			report:           report,
			exitNodeIDPolicy: new(tailcfg.StableNodeID("auto:any")),
			exitNodeAllowedIDs: []tailcfg.StableNodeID{
				exitNode2.StableID(), // the current exit node ID is allowed
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode2.StableID(),
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: exitNode2.StableID(),
		},
		{
			name: "auto-any-via-policy/no-netmap/with-disallowed-existing", // same, but now with a syspolicy setting that does not allow the existing exit node ID
			prefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode2.StableID(), // not allowed by [pkey.AllowedSuggestedExitNodes]
			},
			netMap:           nil,
			report:           report,
			exitNodeIDPolicy: new(tailcfg.StableNodeID("auto:any")),
			exitNodeAllowedIDs: []tailcfg.StableNodeID{
				exitNode1.StableID(), // a different exit node ID; the current one is not allowed
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   ipn.UnresolvedExitNodeID, // we don't have a netmap yet, and the current exit node ID is not allowed; block traffic
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: "",
		},
		{
			name: "auto-any-via-policy/with-netmap/with-allowed-existing", // same, but now with a syspolicy setting that does not allow the existing exit node ID
			prefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode1.StableID(), // not allowed by [pkey.AllowedSuggestedExitNodes]
			},
			netMap:           clientNetmap,
			report:           report,
			exitNodeIDPolicy: new(tailcfg.StableNodeID("auto:any")),
			exitNodeAllowedIDs: []tailcfg.StableNodeID{
				exitNode2.StableID(), // a different exit node ID; the current one is not allowed
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode2.StableID(), // we have a netmap; switch to the best allowed exit node
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: exitNode2.StableID(),
		},
		{
			name: "auto-any-via-policy/with-netmap/switch-to-better", // if all exit nodes are allowed, switch to the best one once we have a netmap
			prefs: ipn.Prefs{
				ControlURL: controlURL,
				ExitNodeID: exitNode2.StableID(),
			},
			netMap:           clientNetmap,
			report:           report,
			exitNodeIDPolicy: new(tailcfg.StableNodeID("auto:any")),
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode1.StableID(), // switch to the best exit node
				AutoExitNode: "any",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-foo-via-policy", // set auto exit node via syspolicy with an unknown/unsupported expression
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:           clientNetmap,
			report:           report,
			exitNodeIDPolicy: new(tailcfg.StableNodeID("auto:foo")),
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode1.StableID(), // unknown exit node expressions should work as "any"
				AutoExitNode: "foo",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-foo-via-edit-prefs", // set auto exit node via EditPrefs with an unknown/unsupported expression
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap: clientNetmap,
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs:           ipn.Prefs{AutoExitNode: "foo"},
				AutoExitNodeSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode1.StableID(), // unknown exit node expressions should work as "any"
				AutoExitNode: "foo",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-any-via-policy/toggle-off", // cannot toggle off the exit node if it was set via syspolicy
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:                clientNetmap,
			report:                report,
			exitNodeIDPolicy:      new(tailcfg.StableNodeID("auto:any")),
			useExitNodeEnabled:    new(false), // should fail with an error
			wantExitNodeToggleErr: errManagedByPolicy,
			wantPrefs: ipn.Prefs{
				ControlURL:            controlURL,
				ExitNodeID:            exitNode1.StableID(), // still enforced by the policy setting
				AutoExitNode:          "any",
				InternalExitNodePrior: "",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-any-via-policy/allow-override/change", // changing the exit node is allowed by [pkey.AllowExitNodeOverride]
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:                clientNetmap,
			report:                report,
			exitNodeIDPolicy:      new(tailcfg.StableNodeID("auto:any")),
			exitNodeAllowOverride: true, // allow changing the exit node
			changePrefs: &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					ExitNodeID: exitNode2.StableID(), // change the exit node ID
				},
				ExitNodeIDSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				ExitNodeID:   exitNode2.StableID(), // overridden by user
				AutoExitNode: "",                   // cleared, as we are setting the exit node ID explicitly
			},
			wantHostinfoExitNodeID: exitNode2.StableID(),
		},
		{
			name: "auto-any-via-policy/allow-override/clear", // clearing the exit node ID is not allowed by [pkey.AllowExitNodeOverride]
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:                clientNetmap,
			report:                report,
			exitNodeIDPolicy:      new(tailcfg.StableNodeID("auto:any")),
			exitNodeAllowOverride: true, // allow changing, but not disabling, the exit node
			changePrefs: &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					ExitNodeID: "", // clearing the exit node ID disables the exit node and should not be allowed
				},
				ExitNodeIDSet: true,
			},
			wantChangePrefsErr: errManagedByPolicy, // edit prefs should fail with an error
			wantPrefs: ipn.Prefs{
				ControlURL:            controlURL,
				ExitNodeID:            exitNode1.StableID(), // still enforced by the policy setting
				AutoExitNode:          "any",
				InternalExitNodePrior: "",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-any-via-policy/allow-override/toggle-off", // similarly, toggling off the exit node is not allowed even with [pkey.AllowExitNodeOverride]
			prefs: ipn.Prefs{
				ControlURL: controlURL,
			},
			netMap:                clientNetmap,
			report:                report,
			exitNodeIDPolicy:      new(tailcfg.StableNodeID("auto:any")),
			exitNodeAllowOverride: true,       // allow changing, but not disabling, the exit node
			useExitNodeEnabled:    new(false), // should fail with an error
			wantExitNodeToggleErr: errManagedByPolicy,
			wantPrefs: ipn.Prefs{
				ControlURL:            controlURL,
				ExitNodeID:            exitNode1.StableID(), // still enforced by the policy setting
				AutoExitNode:          "any",
				InternalExitNodePrior: "",
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
		{
			name: "auto-any-via-initial-prefs/no-netmap/clear-auto-exit-node",
			prefs: ipn.Prefs{
				ControlURL:   controlURL,
				AutoExitNode: ipn.AnyExitNode,
			},
			netMap: nil, // no netmap; exit node cannot be resolved
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					AutoExitNode: "", // clear the auto exit node
				},
				AutoExitNodeSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				AutoExitNode: "", // cleared
				ExitNodeID:   "", // has never been resolved, so it should be cleared as well
			},
			wantHostinfoExitNodeID: "",
		},
		{
			name: "auto-any-via-initial-prefs/with-netmap/clear-auto-exit-node",
			prefs: ipn.Prefs{
				ControlURL:   controlURL,
				AutoExitNode: ipn.AnyExitNode,
			},
			netMap: clientNetmap, // has a netmap; exit node will be resolved
			report: report,
			changePrefs: &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					AutoExitNode: "", // clear the auto exit node
				},
				AutoExitNodeSet: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:   controlURL,
				AutoExitNode: "",                   // cleared
				ExitNodeID:   exitNode1.StableID(), // a resolved exit node ID should be retained
			},
			wantHostinfoExitNodeID: exitNode1.StableID(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var pol policytest.Config
			// Configure policy settings, if any.
			if tt.exitNodeIDPolicy != nil {
				pol.Set(pkey.ExitNodeID, string(*tt.exitNodeIDPolicy))
			}
			if tt.exitNodeIPPolicy != nil {
				pol.Set(pkey.ExitNodeIP, tt.exitNodeIPPolicy.String())
			}
			if tt.exitNodeAllowedIDs != nil {
				pol.Set(pkey.AllowedSuggestedExitNodes, toStrings(tt.exitNodeAllowedIDs))
			}
			if tt.exitNodeAllowOverride {
				pol.Set(pkey.AllowExitNodeOverride, true)
			}

			// Create a new LocalBackend with the given prefs.
			// Any syspolicy settings will be applied to the initial prefs.
			sys := tsd.NewSystem()
			sys.PolicyClient.Set(pol)
			lb := newTestLocalBackendWithSys(t, sys)
			lb.ForTest().SetPrefs(tt.prefs.Clone())

			// Then set the netcheck report and netmap, if any. Clone the shared
			// report because AddNetcheckReportForTest mutates it and subtests run
			// in parallel.
			if tt.report != nil {
				lb.MagicConn().AddNetcheckReportForTest(clientNetmap.DERPMap, tt.report, time.Now())
			}
			if tt.netMap != nil {
				lb.SetControlClientStatus(lb.cc, controlclient.Status{NetMap: tt.netMap})
			}

			user := &ipnauth.TestActor{}
			// If we have a changePrefs, apply it.
			if tt.changePrefs != nil {
				_, err := lb.EditPrefsAs(tt.changePrefs, user)
				checkError(t, err, tt.wantChangePrefsErr, true)
			}

			// If we need to flip exit node toggle on or off, do it.
			if tt.useExitNodeEnabled != nil {
				_, err := lb.SetUseExitNodeEnabled(user, *tt.useExitNodeEnabled)
				checkError(t, err, tt.wantExitNodeToggleErr, true)
			}

			// Now check the prefs.
			opts := []cmp.Option{
				cmpopts.EquateComparable(netip.Addr{}, netip.Prefix{}),
			}
			if diff := cmp.Diff(&tt.wantPrefs, lb.Prefs().AsStruct(), opts...); diff != "" {
				t.Errorf("Prefs(+got -want): %v", diff)
			}

			// And check Hostinfo.
			if got := lb.hostinfo.ExitNodeID; got != tt.wantHostinfoExitNodeID {
				t.Errorf("Hostinfo.ExitNodeID got %s, want %s", got, tt.wantHostinfoExitNodeID)
			}
		})
	}
}

func TestPrefsChangeDisablesExitNode(t *testing.T) {
	tests := []struct {
		name                 string
		netMap               *netmap.NetworkMap
		prefs                ipn.Prefs
		change               ipn.MaskedPrefs
		wantDisablesExitNode bool
	}{
		{
			name: "has-exit-node-id/no-change",
			prefs: ipn.Prefs{
				ExitNodeID: "test-exit-node",
			},
			change:               ipn.MaskedPrefs{},
			wantDisablesExitNode: false,
		},
		{
			name: "has-exit-node-ip/no-change",
			prefs: ipn.Prefs{
				ExitNodeIP: netip.MustParseAddr("100.100.1.1"),
			},
			change:               ipn.MaskedPrefs{},
			wantDisablesExitNode: false,
		},
		{
			name: "has-auto-exit-node/no-change",
			prefs: ipn.Prefs{
				AutoExitNode: ipn.AnyExitNode,
			},
			change:               ipn.MaskedPrefs{},
			wantDisablesExitNode: false,
		},
		{
			name: "has-exit-node-id/non-exit-node-change",
			prefs: ipn.Prefs{
				ExitNodeID: "test-exit-node",
			},
			change: ipn.MaskedPrefs{
				WantRunningSet:            true,
				HostnameSet:               true,
				ExitNodeAllowLANAccessSet: true,
				Prefs: ipn.Prefs{
					WantRunning:            true,
					Hostname:               "test-hostname",
					ExitNodeAllowLANAccess: true,
				},
			},
			wantDisablesExitNode: false,
		},
		{
			name: "has-exit-node-ip/non-exit-node-change",
			prefs: ipn.Prefs{
				ExitNodeIP: netip.MustParseAddr("100.100.1.1"),
			},
			change: ipn.MaskedPrefs{
				WantRunningSet: true,
				RouteAllSet:    true,
				ShieldsUpSet:   true,
				Prefs: ipn.Prefs{
					WantRunning: false,
					RouteAll:    false,
					ShieldsUp:   true,
				},
			},
			wantDisablesExitNode: false,
		},
		{
			name: "has-auto-exit-node/non-exit-node-change",
			prefs: ipn.Prefs{
				AutoExitNode: ipn.AnyExitNode,
			},
			change: ipn.MaskedPrefs{
				CorpDNSSet:                true,
				RouteAllSet:               true,
				ExitNodeAllowLANAccessSet: true,
				Prefs: ipn.Prefs{
					CorpDNS:                true,
					RouteAll:               false,
					ExitNodeAllowLANAccess: true,
				},
			},
			wantDisablesExitNode: false,
		},
		{
			name: "has-exit-node-id/change-exit-node-id",
			prefs: ipn.Prefs{
				ExitNodeID: "exit-node-1",
			},
			change: ipn.MaskedPrefs{
				ExitNodeIDSet: true,
				Prefs: ipn.Prefs{
					ExitNodeID: "exit-node-2",
				},
			},
			wantDisablesExitNode: false, // changing the exit node ID does not disable it
		},
		{
			name: "has-exit-node-id/enable-auto-exit-node",
			prefs: ipn.Prefs{
				ExitNodeID: "exit-node-1",
			},
			change: ipn.MaskedPrefs{
				AutoExitNodeSet: true,
				Prefs: ipn.Prefs{
					AutoExitNode: ipn.AnyExitNode,
				},
			},
			wantDisablesExitNode: false, // changing the exit node ID does not disable it
		},
		{
			name: "has-exit-node-id/clear-exit-node-id",
			prefs: ipn.Prefs{
				ExitNodeID: "exit-node-1",
			},
			change: ipn.MaskedPrefs{
				ExitNodeIDSet: true,
				Prefs: ipn.Prefs{
					ExitNodeID: "",
				},
			},
			wantDisablesExitNode: true, // clearing the exit node ID disables it
		},
		{
			name: "has-auto-exit-node/clear-exit-node-id",
			prefs: ipn.Prefs{
				AutoExitNode: ipn.AnyExitNode,
			},
			change: ipn.MaskedPrefs{
				ExitNodeIDSet: true,
				Prefs: ipn.Prefs{
					ExitNodeID: "",
				},
			},
			wantDisablesExitNode: true, // clearing the exit node ID disables auto exit node as well...
		},
		{
			name: "has-auto-exit-node/clear-exit-node-id/but-keep-auto-exit-node",
			prefs: ipn.Prefs{
				AutoExitNode: ipn.AnyExitNode,
			},
			change: ipn.MaskedPrefs{
				ExitNodeIDSet:   true,
				AutoExitNodeSet: true,
				Prefs: ipn.Prefs{
					ExitNodeID:   "",
					AutoExitNode: ipn.AnyExitNode,
				},
			},
			wantDisablesExitNode: false, // ... unless we explicitly keep the auto exit node enabled
		},
		{
			name: "has-auto-exit-node/clear-exit-node-ip",
			prefs: ipn.Prefs{
				AutoExitNode: ipn.AnyExitNode,
			},
			change: ipn.MaskedPrefs{
				ExitNodeIPSet: true,
				Prefs: ipn.Prefs{
					ExitNodeIP: netip.Addr{},
				},
			},
			wantDisablesExitNode: false, // auto exit node is still enabled
		},
		{
			name: "has-auto-exit-node/clear-auto-exit-node",
			prefs: ipn.Prefs{
				AutoExitNode: ipn.AnyExitNode,
			},
			change: ipn.MaskedPrefs{
				AutoExitNodeSet: true,
				Prefs: ipn.Prefs{
					AutoExitNode: "",
				},
			},
			wantDisablesExitNode: true, // clearing the auto exit while the exit node ID is unresolved disables exit node usage
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lb := newTestLocalBackend(t)
			if tt.netMap != nil {
				lb.SetControlClientStatus(lb.cc, controlclient.Status{NetMap: tt.netMap})
			}
			// Set the initial prefs via the test helper.
			// to apply necessary adjustments.
			lb.ForTest().SetPrefs(tt.prefs.Clone())
			initialPrefs := lb.Prefs()

			// Check whether changeDisablesExitNodeLocked correctly identifies the change.
			if got := lb.changeDisablesExitNodeLocked(initialPrefs, &tt.change); got != tt.wantDisablesExitNode {
				t.Errorf("disablesExitNode: got %v; want %v", got, tt.wantDisablesExitNode)
			}

			// Apply the change and check if it the actual behavior matches the expectation.
			gotPrefs, err := lb.EditPrefsAs(&tt.change, &ipnauth.TestActor{})
			if err != nil {
				t.Fatalf("EditPrefsAs failed: %v", err)
			}
			gotDisabledExitNode := initialPrefs.ExitNodeID() != "" && gotPrefs.ExitNodeID() == ""
			if gotDisabledExitNode != tt.wantDisablesExitNode {
				t.Errorf("disabledExitNode: got %v; want %v", gotDisabledExitNode, tt.wantDisablesExitNode)
			}
		})
	}
}

// TestFullNetmapNotifyCombined checks that a full netmap produces one
// notification carrying the self node, the peers, the prefs that select the
// auto exit node, and the exit node suggestion. No other notification may
// carry any of those fields.
func TestFullNetmapNotifyCombined(t *testing.T) {
	const controlURL = "https://localhost:1/"

	report := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 5 * time.Millisecond,
			2: 10 * time.Millisecond,
		},
		PreferredDERP: 1,
	}

	exitNode1 := makeExitNode(1, withName("node-1"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	exitNode2 := makeExitNode(2, withName("node-2"), withDERP(2), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))
	selfNode := makeExitNode(3, withName("node-3"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.3/32")))
	clientNetmap := buildNetmapWithPeers(selfNode, exitNode1, exitNode2)

	lb := newTestLocalBackend(t)
	lb.sys.MagicSock.Get().AddNetcheckReportForTest(clientNetmap.DERPMap, report, time.Now())
	lb.ForTest().SetPrefs(&ipn.Prefs{
		ControlURL:   controlURL,
		AutoExitNode: ipn.AnyExitNode,
	})

	nw := newNotificationWatcher(t, lb, ipnauth.Self)
	nw.watch(ipn.NotifyPeerChanges|ipn.NotifyNoNetMap, []wantedNotification{{
		name: "self, peers, prefs and suggestion in one notification",
		cond: func(_ testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			hasSelf := n.SelfChange != nil && n.SelfChange.StableID == selfNode.StableID()
			hasPeer := slices.ContainsFunc(n.PeersChanged, func(p tailcfg.NodeView) bool { return p.ID() == exitNode1.ID() })
			hasPrefs := n.Prefs != nil && n.Prefs.Valid() && n.Prefs.ExitNodeID() == exitNode1.StableID()
			hasSuggestion := n.SuggestedExitNode != nil && *n.SuggestedExitNode == exitNode1.StableID()
			return hasSelf && hasPeer && hasPrefs && hasSuggestion
		},
	}}, func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
		if n.LoginFinished != nil || n.Prefs != nil || n.SelfChange != nil || len(n.PeersChanged) > 0 || n.SuggestedExitNode != nil {
			t.Errorf("netmap fields sent outside the combined notification: %v", n)
		}
		return false
	})
	lb.SetControlClientStatus(lb.cc, controlclient.Status{NetMap: clientNetmap})
	nw.check()
}

// TestSuggestExitNodeNotifies checks that SuggestExitNode broadcasts a changed
// suggestion and stays silent when the suggestion is unchanged.
func TestSuggestExitNodeNotifies(t *testing.T) {
	report := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 5 * time.Millisecond,
			2: 10 * time.Millisecond,
		},
		PreferredDERP: 1,
	}
	exitNode1 := makeExitNode(1, withName("node-1"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	exitNode2 := makeExitNode(2, withName("node-2"), withDERP(2), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))
	selfNode := makeExitNode(3, withName("node-3"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.3/32")))
	nm := buildNetmapWithPeers(selfNode, exitNode1, exitNode2)

	lb := newTestLocalBackend(t)
	lb.sys.MagicSock.Get().AddNetcheckReportForTest(nm.DERPMap, report, time.Now())
	lb.currentNode().SetNetMap(nm)

	nw := newNotificationWatcher(t, lb, ipnauth.Self)
	nw.watch(0, []wantedNotification{{
		name: "suggested exit node",
		cond: func(_ testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			return n.SuggestedExitNode != nil && *n.SuggestedExitNode == exitNode1.StableID()
		},
	}})
	if res, err := lb.SuggestExitNode(); err != nil || res.ID != exitNode1.StableID() {
		t.Fatalf("SuggestExitNode = %q, %v; want %q", res.ID, err, exitNode1.StableID())
	}
	nw.check()

	// The same suggestion again is not announced.
	nw.watch(0, nil, func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
		if n.SuggestedExitNode != nil {
			t.Errorf("unchanged suggestion was announced: %v", n)
		}
		return false
	})
	if _, err := lb.SuggestExitNode(); err != nil {
		t.Fatal(err)
	}
	nw.check()
}

// TestSuggestExitNodeLockedNotify checks that a changed suggestion is
// recorded in the caller's Notify and that suggestExitNodeLocked sends
// nothing itself.
func TestSuggestExitNodeLockedNotify(t *testing.T) {
	report := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 5 * time.Millisecond,
			2: 10 * time.Millisecond,
		},
		PreferredDERP: 1,
	}
	exitNode1 := makeExitNode(1, withName("node-1"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	exitNode2 := makeExitNode(2, withName("node-2"), withDERP(2), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))
	selfNode := makeExitNode(3, withName("node-3"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.3/32")))
	nm := buildNetmapWithPeers(selfNode, exitNode1, exitNode2)

	lb := newTestLocalBackend(t)
	lb.sys.MagicSock.Get().AddNetcheckReportForTest(nm.DERPMap, report, time.Now())
	lb.currentNode().SetNetMap(nm)

	nw := newNotificationWatcher(t, lb, ipnauth.Self)
	nw.watch(0, nil, func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
		if n.SuggestedExitNode != nil {
			t.Errorf("suggestExitNodeLocked sent a notification itself: %v", n)
		}
		return false
	})
	var n ipn.Notify
	lb.mu.Lock()
	_, err := lb.suggestExitNodeLocked(&n)
	lb.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if n.SuggestedExitNode == nil || *n.SuggestedExitNode != exitNode1.StableID() {
		t.Fatalf("Notify.SuggestedExitNode = %v, want %q", n.SuggestedExitNode, exitNode1.StableID())
	}
	nw.check()

	// The same suggestion again records nothing.
	n = ipn.Notify{}
	lb.mu.Lock()
	_, err = lb.suggestExitNodeLocked(&n)
	lb.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !n.IsZero() {
		t.Errorf("unchanged suggestion was recorded: %v", n)
	}
}

func TestInternalAndExternalInterfaces(t *testing.T) {
	type interfacePrefix struct {
		i   netmon.Interface
		pfx netip.Prefix
	}

	masked := func(ips ...interfacePrefix) (pfxs []netip.Prefix) {
		for _, ip := range ips {
			pfxs = append(pfxs, ip.pfx.Masked())
		}
		return pfxs
	}
	iList := func(ips ...interfacePrefix) (il netmon.InterfaceList) {
		for _, ip := range ips {
			il = append(il, ip.i)
		}
		return il
	}
	newInterface := func(name, pfx string, wsl2, loopback bool) interfacePrefix {
		ippfx := netip.MustParsePrefix(pfx)
		ip := netmon.Interface{
			Interface: &net.Interface{},
			AltAddrs: []net.Addr{
				netipx.PrefixIPNet(ippfx),
			},
		}
		if loopback {
			ip.Flags = net.FlagLoopback
		}
		if wsl2 {
			ip.HardwareAddr = []byte{0x00, 0x15, 0x5d, 0x00, 0x00, 0x00}
		}
		return interfacePrefix{i: ip, pfx: ippfx}
	}
	var (
		en0      = newInterface("en0", "10.20.2.5/16", false, false)
		en1      = newInterface("en1", "192.168.1.237/24", false, false)
		wsl      = newInterface("wsl", "192.168.5.34/24", true, false)
		loopback = newInterface("lo0", "127.0.0.1/8", false, true)
	)

	tests := []struct {
		name    string
		goos    string
		il      netmon.InterfaceList
		wantInt []netip.Prefix
		wantExt []netip.Prefix
	}{
		{
			name: "single-interface",
			goos: "linux",
			il: iList(
				en0,
				loopback,
			),
			wantInt: masked(loopback),
			wantExt: masked(en0),
		},
		{
			name: "multiple-interfaces",
			goos: "linux",
			il: iList(
				en0,
				en1,
				wsl,
				loopback,
			),
			wantInt: masked(loopback),
			wantExt: masked(en0, en1, wsl),
		},
		{
			name: "wsl2",
			goos: "windows",
			il: iList(
				en0,
				en1,
				wsl,
				loopback,
			),
			wantInt: masked(loopback, wsl),
			wantExt: masked(en0, en1),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotInt, gotExt, err := internalAndExternalInterfacesFrom(tc.il, tc.goos)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotInt, tc.wantInt) {
				t.Errorf("unexpected internal prefixes\ngot %v\nwant %v", gotInt, tc.wantInt)
			}
			if !reflect.DeepEqual(gotExt, tc.wantExt) {
				t.Errorf("unexpected external prefixes\ngot %v\nwant %v", gotExt, tc.wantExt)
			}
		})
	}
}

func TestPacketFilterPermitsUnlockedNodes(t *testing.T) {
	tests := []struct {
		name   string
		peers  []*tailcfg.Node
		filter []filter.Match
		want   bool
	}{
		{
			name: "empty",
			want: false,
		},
		{
			name: "no-unsigned",
			peers: []*tailcfg.Node{
				{ID: 1},
			},
			want: false,
		},
		{
			name: "unsigned-good",
			peers: []*tailcfg.Node{
				{ID: 1, UnsignedPeerAPIOnly: true},
			},
			want: false,
		},
		{
			name: "unsigned-bad",
			peers: []*tailcfg.Node{
				{
					ID:                  1,
					UnsignedPeerAPIOnly: true,
					AllowedIPs: []netip.Prefix{
						netip.MustParsePrefix("100.64.0.0/32"),
					},
				},
			},
			filter: []filter.Match{
				{
					Srcs: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/32")},
					Dsts: []filter.NetPortRange{
						{
							Net: netip.MustParsePrefix("100.99.0.0/32"),
						},
					},
				},
			},
			want: true,
		},
		{
			name: "unsigned-bad-src-is-superset",
			peers: []*tailcfg.Node{
				{
					ID:                  1,
					UnsignedPeerAPIOnly: true,
					AllowedIPs: []netip.Prefix{
						netip.MustParsePrefix("100.64.0.0/32"),
					},
				},
			},
			filter: []filter.Match{
				{
					Srcs: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")},
					Dsts: []filter.NetPortRange{
						{
							Net: netip.MustParsePrefix("100.99.0.0/32"),
						},
					},
				},
			},
			want: true,
		},
		{
			name: "unsigned-okay-because-no-dsts",
			peers: []*tailcfg.Node{
				{
					ID:                  1,
					UnsignedPeerAPIOnly: true,
					AllowedIPs: []netip.Prefix{
						netip.MustParsePrefix("100.64.0.0/32"),
					},
				},
			},
			filter: []filter.Match{
				{
					Srcs: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/32")},
					Caps: []filter.CapMatch{
						{
							Dst: netip.MustParsePrefix("100.99.0.0/32"),
							Cap: "foo",
						},
					},
				},
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := packetFilterPermitsUnlockedNodes(peersMap(nodeViews(tt.peers)), tt.filter); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestStatusPeerCapabilities(t *testing.T) {
	tests := []struct {
		name                     string
		peers                    []tailcfg.NodeView
		expectedPeerCapabilities map[tailcfg.StableNodeID][]nodecap.Cap
		expectedPeerCapMap       map[tailcfg.StableNodeID]tailcfg.NodeCapMap
	}{
		{
			name: "peers-with-capabilities",
			peers: []tailcfg.NodeView{
				(&tailcfg.Node{
					ID:              1,
					StableID:        "foo",
					Key:             makeNodeKeyFromID(1),
					IsWireGuardOnly: true,
					Hostinfo:        (&tailcfg.Hostinfo{}).View(),
					Capabilities:    []nodecap.Cap{nodecap.SSH},
					CapMap: (tailcfg.NodeCapMap)(map[nodecap.Cap][]tailcfg.RawMessage{
						nodecap.SSH: nil,
					}),
				}).View(),
				(&tailcfg.Node{
					ID:           2,
					StableID:     "bar",
					Key:          makeNodeKeyFromID(2),
					Hostinfo:     (&tailcfg.Hostinfo{}).View(),
					Capabilities: []nodecap.Cap{nodecap.Admin},
					CapMap: (tailcfg.NodeCapMap)(map[nodecap.Cap][]tailcfg.RawMessage{
						nodecap.Admin: {`{"test": "true}`},
					}),
				}).View(),
				(&tailcfg.Node{
					ID:           3,
					StableID:     "baz",
					Key:          makeNodeKeyFromID(3),
					Hostinfo:     (&tailcfg.Hostinfo{}).View(),
					Capabilities: []nodecap.Cap{nodecap.Owner},
					CapMap: (tailcfg.NodeCapMap)(map[nodecap.Cap][]tailcfg.RawMessage{
						nodecap.Owner: nil,
					}),
				}).View(),
			},
			expectedPeerCapabilities: map[tailcfg.StableNodeID][]nodecap.Cap{
				tailcfg.StableNodeID("foo"): {nodecap.SSH},
				tailcfg.StableNodeID("bar"): {nodecap.Admin},
				tailcfg.StableNodeID("baz"): {nodecap.Owner},
			},
			expectedPeerCapMap: map[tailcfg.StableNodeID]tailcfg.NodeCapMap{
				tailcfg.StableNodeID("foo"): (tailcfg.NodeCapMap)(map[nodecap.Cap][]tailcfg.RawMessage{
					nodecap.SSH: nil,
				}),
				tailcfg.StableNodeID("bar"): (tailcfg.NodeCapMap)(map[nodecap.Cap][]tailcfg.RawMessage{
					nodecap.Admin: {`{"test": "true}`},
				}),
				tailcfg.StableNodeID("baz"): (tailcfg.NodeCapMap)(map[nodecap.Cap][]tailcfg.RawMessage{
					nodecap.Owner: nil,
				}),
			},
		},
		{
			name: "peers-without-capabilities",
			peers: []tailcfg.NodeView{
				(&tailcfg.Node{
					ID:              1,
					StableID:        "foo",
					Key:             makeNodeKeyFromID(1),
					IsWireGuardOnly: true,
					Hostinfo:        (&tailcfg.Hostinfo{}).View(),
				}).View(),
				(&tailcfg.Node{
					ID:       2,
					StableID: "bar",
					Key:      makeNodeKeyFromID(2),
					Hostinfo: (&tailcfg.Hostinfo{}).View(),
				}).View(),
			},
		},
	}
	b := newTestLocalBackend(t)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b.setNetMapLocked(&netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					MachineAuthorized: true,
					Addresses:         ipps("100.101.101.101"),
				}).View(),
				Peers: tt.peers,
			})
			got := b.Status()
			for _, peer := range got.Peer {
				if !reflect.DeepEqual(peer.Capabilities, tt.expectedPeerCapabilities[peer.ID]) {
					t.Errorf("peer capabilities: expected %v got %v", tt.expectedPeerCapabilities, peer.Capabilities)
				}
				if !reflect.DeepEqual(peer.CapMap, tt.expectedPeerCapMap[peer.ID]) {
					t.Errorf("peer capmap: expected %v got %v", tt.expectedPeerCapMap, peer.CapMap)
				}
			}
		})
	}
}

func TestStatusStableTailnetID(t *testing.T) {
	b := newTestLocalBackend(t)
	for _, tt := range []struct {
		name     string
		stableID tailcfg.StableTailnetID
	}{
		{name: "populated", stableID: "tailnet-abcd"},
		{name: "missing"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b.setNetMapLocked(&netmap.NetworkMap{
				Domain: "example.com",
				SelfNode: (&tailcfg.Node{
					MachineAuthorized: true,
					Addresses:         ipps("100.101.101.101"),
					StableTailnetID:   tt.stableID,
				}).View(),
			})

			// The ID is returned with or without peers.
			t.Run("with_peers", func(t *testing.T) {
				st := b.Status()
				if st.CurrentTailnet == nil {
					t.Fatalf("CurrentTailnet is nil")
				}
				if got := st.CurrentTailnet.StableID; got != tt.stableID {
					t.Errorf("CurrentTailnet.StableID = %q; want %q", got, tt.stableID)
				}
			})
			t.Run("without_peers", func(t *testing.T) {
				st := b.StatusWithoutPeers()
				if st.CurrentTailnet == nil {
					t.Fatalf("CurrentTailnet is nil")
				}
				if got := st.CurrentTailnet.StableID; got != tt.stableID {
					t.Errorf("CurrentTailnet.StableID = %q; want %q", got, tt.stableID)
				}
			})
		})
	}
}

// TestStatusWithoutPeersSelfUserProfile verifies that the self user's
// UserProfile is reported in Status.User even when peers are omitted, so that
// callers like `tailscale status --peers=false` can resolve the self node's
// owner to a login name rather than a bare user ID.
// Regression test for https://github.com/tailscale/tailscale/issues/19894.
func TestStatusWithoutPeersSelfUserProfile(t *testing.T) {
	b := newTestLocalBackend(t)
	const selfUID = tailcfg.UserID(42)
	const loginName = "alice@example.com"
	b.setNetMapLocked(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			MachineAuthorized: true,
			Addresses:         ipps("100.101.101.101"),
			User:              selfUID,
		}).View(),
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			selfUID: (&tailcfg.UserProfile{
				ID:        selfUID,
				LoginName: loginName,
			}).View(),
		},
	})
	st := b.StatusWithoutPeers()
	if st.Self == nil {
		t.Fatal("Status.Self is nil")
	}
	if got, want := st.Self.UserID, selfUID; got != want {
		t.Errorf("Status.Self.UserID = %v; want %v", got, want)
	}
	up, ok := st.User[selfUID]
	if !ok {
		t.Fatalf("Status.User missing entry for self UserID %v; got %v", selfUID, st.User)
	}
	if got, want := up.LoginName, loginName; got != want {
		t.Errorf("Status.User[%v].LoginName = %q; want %q", selfUID, got, want)
	}
}

// legacyBackend was the interface between Tailscale frontends
// (e.g. cmd/tailscale, iOS/MacOS/Windows GUIs) and the tailscale
// backend (e.g. cmd/tailscaled) running on the same machine.
// (It has nothing to do with the interface between the backends
// and the cloud control plane.)
type legacyBackend interface {
	// SetNotifyCallback sets the callback to be called on updates
	// from the backend to the client.
	SetNotifyCallback(func(ipn.Notify))
	// Start starts or restarts the backend, typically when a
	// frontend client connects.
	Start(ipn.Options) error
}

// Verify that LocalBackend still implements the legacyBackend interface
// for now, at least until the macOS and iOS clients move off of it.
var _ legacyBackend = (*LocalBackend)(nil)

func TestWatchNotificationsCallbacks(t *testing.T) {
	b := new(LocalBackend)
	n := new(ipn.Notify)
	b.WatchNotifications(context.Background(), 0, func() {
		b.mu.Lock()
		defer b.mu.Unlock()

		// Ensure a watcher has been installed.
		if len(b.notifyWatchers) != 1 {
			t.Fatalf("unexpected number of watchers in new LocalBackend, want: 1 got: %v", len(b.notifyWatchers))
		}
		// Send a notification. Range over notifyWatchers to get the channel
		// because WatchNotifications doesn't expose the handle for it.
		for _, sess := range b.notifyWatchers {
			select {
			case sess.ch <- n:
			default:
				t.Fatalf("could not send notification")
			}
		}
	}, func(roNotify *ipn.Notify) bool {
		if roNotify != n {
			t.Fatalf("unexpected notification received. want: %v got: %v", n, roNotify)
		}
		return false
	})

	// Ensure watchers have been cleaned up.
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.notifyWatchers) != 0 {
		t.Fatalf("unexpected number of watchers in new LocalBackend, want: 0 got: %v", len(b.notifyWatchers))
	}
}

func TestWatchNotificationsClosesSlowConsumer(t *testing.T) {
	b := newTestLocalBackend(t)
	ctx := t.Context()

	watchAdded := make(chan struct{})
	firstNotify := make(chan struct{}, 1)
	releaseFirstNotify := make(chan struct{})
	terminalMessage := make(chan string, 1)
	done := make(chan struct{})

	go func() {
		defer close(done)
		b.WatchNotificationsAs(ctx, nil, 0, func() { close(watchAdded) }, func(n *ipn.Notify) bool {
			if n.ErrMessage != nil {
				terminalMessage <- *n.ErrMessage
				return true
			}
			select {
			case firstNotify <- struct{}{}:
				<-releaseFirstNotify
			default:
			}
			return true
		})
	}()
	<-watchAdded

	state := ipn.Running
	b.send(ipn.Notify{State: &state})
	select {
	case <-firstNotify:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for first notification")
	}

	// The watcher's callback is blocked on the first notification. Fill the
	// 128-slot queue, then send one more notification to force overflow.
	for range 129 {
		b.send(ipn.Notify{State: &state})
	}

	close(releaseFirstNotify)

	select {
	case got := <-terminalMessage:
		if got != watchIPNBusFellBehindMessage {
			t.Fatalf("terminal message = %q; want %q", got, watchIPNBusFellBehindMessage)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for terminal notification")
	}

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for watcher to close")
	}
}

func TestWatchNotificationsSuspendsSlowConsumer(t *testing.T) {
	b := newTestLocalBackend(t)
	ctx := t.Context()

	watchAdded := make(chan struct{})
	releaseFirstNotify := make(chan struct{})
	got := make(chan *ipn.Notify, 256)

	go func() {
		first := true
		b.WatchNotificationsAs(ctx, nil, ipn.NotifyInitialState|ipn.NotifySuspendWhenBehind, func() { close(watchAdded) }, func(n *ipn.Notify) bool {
			if first {
				first = false
				<-releaseFirstNotify
			}
			got <- n
			return true
		})
	}()
	<-watchAdded

	next := func() *ipn.Notify {
		t.Helper()
		select {
		case n := <-got:
			return n
		case <-time.After(10 * time.Second):
			t.Fatal("timeout waiting for notification")
			return nil
		}
	}
	numWatchers := func() int {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.notifyWatchers)
	}

	// The watcher's callback is blocked on the initial notification. Fill
	// the 128-slot queue, then send one more notification to force overflow.
	running := ipn.Running
	for range 129 {
		b.send(ipn.Notify{State: &running})
	}
	close(releaseFirstNotify)

	ini := next()
	if ini.SessionID == "" || ini.State == nil {
		t.Fatalf("initial notification = %v; want SessionID and State", ini)
	}
	var n *ipn.Notify
	for n = next(); !n.Suspended; n = next() {
		if n.State == nil || *n.State != ipn.Running {
			t.Fatalf("got %v before suspension; want Running state", n)
		}
	}
	if got := numWatchers(); got != 1 {
		t.Fatalf("watchers after suspension = %d; want 1", got)
	}

	// Nothing is delivered while suspended. Resuming re-delivers the
	// initial notification and then new notifications.
	stopped := ipn.Stopped
	b.send(ipn.Notify{State: &stopped})
	if err := b.ResumeWatchNotifications(ctx, "bogus"); err == nil {
		t.Fatal("ResumeWatchNotifications(bogus) succeeded; want error")
	}
	if err := b.ResumeWatchNotifications(ctx, ini.SessionID); err != nil {
		t.Fatalf("ResumeWatchNotifications: %v", err)
	}
	if n := next(); n.Suspended || n.SessionID != ini.SessionID || n.State == nil || *n.State != *ini.State {
		t.Fatalf("after resume got %v; want initial notification", n)
	}
	b.send(ipn.Notify{State: &stopped})
	if n := next(); n.State == nil || *n.State != ipn.Stopped {
		t.Fatalf("after resume got %v; want Stopped state", n)
	}
	if got := numWatchers(); got != 1 {
		t.Fatalf("watchers after resume = %d; want 1", got)
	}
}

func TestWatchNotificationsInProcessNoDisconnectBlocksSender(t *testing.T) {
	b := newTestLocalBackend(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	watchAdded := make(chan struct{})
	firstNotify := make(chan struct{}, 1)
	releaseFirstNotify := make(chan struct{})
	terminalMessage := make(chan string, 1)
	done := make(chan struct{})

	go func() {
		defer close(done)
		b.WatchNotificationsAs(ctx, nil, ipn.NotifyInProcessNoDisconnect, func() { close(watchAdded) }, func(n *ipn.Notify) bool {
			if n.ErrMessage != nil {
				terminalMessage <- *n.ErrMessage
				return true
			}
			select {
			case firstNotify <- struct{}{}:
				<-releaseFirstNotify
			default:
			}
			return true
		})
	}()
	<-watchAdded

	state := ipn.Running
	b.send(ipn.Notify{State: &state})
	select {
	case <-firstNotify:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for first notification")
	}

	// Fill the 128-slot queue. The next send should block until the
	// subscriber catches up, not disconnect the subscriber.
	for range 128 {
		b.send(ipn.Notify{State: &state})
	}

	sendDone := make(chan struct{})
	go func() {
		b.send(ipn.Notify{State: &state})
		close(sendDone)
	}()
	select {
	case <-sendDone:
		t.Fatal("send returned before the subscriber caught up")
	case <-time.After(100 * time.Millisecond):
	}

	select {
	case got := <-terminalMessage:
		close(releaseFirstNotify)
		t.Fatalf("got terminal message %q; want none", got)
	default:
	}

	close(releaseFirstNotify)
	select {
	case <-sendDone:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for blocked send to complete")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for watcher to close")
	}
}

// TestNotifyForSessionPeerVisibility verifies the per-session masking
// logic in [LocalBackend.notifyForSessionLocked] for the
// NotifyPeerChanges / NotifyPeerPatches flag pair:
//
//   - A watcher with no peer-change bits should not see PeersChanged,
//     PeersRemoved, or PeerChangedPatch.
//   - A watcher with NotifyPeerChanges (but not NotifyPeerPatches) should
//     see PeersChanged and PeersRemoved, AND any incoming
//     PeerChangedPatch entries should be promoted to full Nodes in
//     PeersChanged. PeerChangedPatch itself must be cleared.
//   - A watcher with NotifyPeerPatches should see all three fields.
func TestNotifyForSessionPeerVisibility(t *testing.T) {
	b := newTestLocalBackend(t)

	// Install a netmap with two peers so the patch-promotion path can
	// resolve PeerChangedPatch entries to full Nodes.
	nm := &netmap.NetworkMap{}
	for _, id := range []tailcfg.NodeID{10, 20} {
		nm.Peers = append(nm.Peers, (&tailcfg.Node{
			ID:        id,
			Key:       makeNodeKeyFromID(id),
			Addresses: []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("100.64.0.%d/32", id))},
		}).View())
	}
	b.currentNode().SetNetMap(nm)

	// Build a Notify carrying every peer-change kind: an added peer
	// (PeersChanged), a removed peer (PeersRemoved), and a patch for an
	// existing peer (PeerChangedPatch).
	addedPeer := &tailcfg.Node{ID: 30, Key: makeNodeKeyFromID(30)}
	online := true
	notify := ipn.Notify{
		PeersChanged:     []tailcfg.NodeView{addedPeer.View()},
		PeersRemoved:     []tailcfg.NodeID{99},
		PeerChangedPatch: []*tailcfg.PeerChange{{NodeID: 10, Online: &online}},
	}

	deliver := func(mask ipn.NotifyWatchOpt) *ipn.Notify {
		sess := &watchSession{mask: mask}
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.notifyForSessionLocked(sess, &notify)
	}

	t.Run("no_peer_bits", func(t *testing.T) {
		n := deliver(0)
		if len(n.PeersChanged) != 0 {
			t.Errorf("PeersChanged = %v; want empty", n.PeersChanged)
		}
		if len(n.PeersRemoved) != 0 {
			t.Errorf("PeersRemoved = %v; want empty", n.PeersRemoved)
		}
		if len(n.PeerChangedPatch) != 0 {
			t.Errorf("PeerChangedPatch = %v; want empty", n.PeerChangedPatch)
		}
	})

	t.Run("peer_changes_only_promotes_patches", func(t *testing.T) {
		n := deliver(ipn.NotifyPeerChanges)
		if len(n.PeerChangedPatch) != 0 {
			t.Errorf("PeerChangedPatch should be stripped; got %v", n.PeerChangedPatch)
		}
		if len(n.PeersRemoved) != 1 || n.PeersRemoved[0] != 99 {
			t.Errorf("PeersRemoved = %v; want [99]", n.PeersRemoved)
		}
		// PeersChanged should contain the originally-added peer (30) AND
		// a promoted full-Node entry for the patched peer (10).
		ids := make(map[tailcfg.NodeID]bool, len(n.PeersChanged))
		for _, p := range n.PeersChanged {
			ids[p.ID()] = true
		}
		if !ids[30] {
			t.Errorf("PeersChanged missing added peer 30; got %+v", n.PeersChanged)
		}
		if !ids[10] {
			t.Errorf("PeersChanged missing promoted peer 10; got %+v", n.PeersChanged)
		}
	})

	t.Run("peer_patches_keeps_patch_field", func(t *testing.T) {
		n := deliver(ipn.NotifyPeerPatches)
		if len(n.PeerChangedPatch) != 1 || n.PeerChangedPatch[0].NodeID != 10 {
			t.Errorf("PeerChangedPatch = %v; want [{NodeID:10,...}]", n.PeerChangedPatch)
		}
		if len(n.PeersChanged) != 1 || n.PeersChanged[0].ID() != 30 {
			t.Errorf("PeersChanged = %v; want [{ID:30}]", n.PeersChanged)
		}
		if len(n.PeersRemoved) != 1 || n.PeersRemoved[0] != 99 {
			t.Errorf("PeersRemoved = %v; want [99]", n.PeersRemoved)
		}
	})

	t.Run("both_bits_unchanged", func(t *testing.T) {
		n := deliver(ipn.NotifyPeerChanges | ipn.NotifyPeerPatches)
		if len(n.PeerChangedPatch) != 1 {
			t.Errorf("PeerChangedPatch len = %d; want 1", len(n.PeerChangedPatch))
		}
		if len(n.PeersChanged) != 1 {
			t.Errorf("PeersChanged len = %d; want 1", len(n.PeersChanged))
		}
		if len(n.PeersRemoved) != 1 {
			t.Errorf("PeersRemoved len = %d; want 1", len(n.PeersRemoved))
		}
	})
}

func TestNotifyForSessionPeerWireGuardStateVisibility(t *testing.T) {
	b := newTestLocalBackend(t)
	notify := ipn.Notify{
		PeerState: map[tailcfg.StableNodeID]ipn.PeerState{
			"stable1": {PeerWireGuardState: ipn.PeerWireGuardStateEstablished},
		},
	}

	deliver := func(mask ipn.NotifyWatchOpt) *ipn.Notify {
		sess := &watchSession{mask: mask}
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.notifyForSessionLocked(sess, &notify)
	}

	if n := deliver(0); len(n.PeerState) != 0 {
		t.Fatalf("PeerState without watch bit = %v; want empty", n.PeerState)
	}
	if n := deliver(ipn.NotifyPeerWireGuardState); n.PeerState["stable1"].PeerWireGuardState != ipn.PeerWireGuardStateEstablished {
		t.Fatalf("PeerState with watch bit = %v; want stable1=established", n.PeerState)
	}
}

func TestPeerWireGuardStateValuesMatchWireguardGo(t *testing.T) {
	const unknownPeerSessionState device.PeerSessionState = 255

	tests := []struct {
		name string
		in   device.PeerSessionState
		want ipn.PeerWireGuardState
	}{
		{"none", device.PeerSessionNone, ipn.PeerWireGuardStateNone},
		{"handshake", device.PeerSessionHandshake, ipn.PeerWireGuardStateHandshake},
		{"established", device.PeerSessionEstablished, ipn.PeerWireGuardStateEstablished},
		{"expired", device.PeerSessionExpired, ipn.PeerWireGuardStateExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := peerWireGuardStateFromDevice(tt.in); got != tt.want {
				t.Fatalf("converted state = %v; want %v", got, tt.want)
			}
			if got, want := uint8(tt.in), uint8(tt.want); got != want {
				t.Fatalf("wireguard-go const = %v; want %v", got, want)
			}
		})
	}

	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for unknown wireguard-go state")
		}
	}()
	_ = peerWireGuardStateFromDevice(unknownPeerSessionState)
}

func TestPeerWireGuardStateWatchInitialThenDeltas(t *testing.T) {
	b := newTestLocalBackend(t)

	peer1 := &tailcfg.Node{
		ID:       1,
		StableID: "stable1",
		Key:      makeNodeKeyFromID(1),
	}
	peer2 := &tailcfg.Node{
		ID:       2,
		StableID: "stable2",
		Key:      makeNodeKeyFromID(2),
	}
	b.currentNode().SetNetMap(&netmap.NetworkMap{
		Peers: []tailcfg.NodeView{peer1.View(), peer2.View()},
	})

	t1 := time.Unix(1700000000, 0)
	b.handlePeerWireGuardState(peer1.Key, ipn.PeerWireGuardStateEstablished, "", t1)
	b.handlePeerWireGuardState(peer1.Key, ipn.PeerWireGuardStateEstablished, "", t1.Add(time.Second))
	defer b.handlePeerWireGuardState(peer1.Key, ipn.PeerWireGuardStateNone, "", time.Now())
	defer b.handlePeerWireGuardState(peer2.Key, ipn.PeerWireGuardStateNone, "", time.Now())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan *ipn.Notify, 2)
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		var got int
		b.WatchNotificationsAs(ctx, nil, ipn.NotifyPeerWireGuardState, func() {
			b.onPeerWireGuardState(peer2.Key, device.PeerSessionInfo{State: device.PeerSessionHandshake})
		}, func(n *ipn.Notify) bool {
			gotCh <- n
			got++
			if got == 2 {
				cancel()
				return false
			}
			return true
		})
	}()

	var got []*ipn.Notify
	for len(got) < 2 {
		select {
		case n := <-gotCh:
			got = append(got, n)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for notifications; got %v", got)
		}
	}
	<-doneCh

	if got[0].PeerState["stable1"].PeerWireGuardState != ipn.PeerWireGuardStateEstablished {
		t.Fatalf("initial PeerState = %v; want stable1=established", got[0].PeerState)
	}
	if got, want := got[0].PeerState["stable1"].PeerWireGuardStateAt, t1; !got.Equal(want) {
		t.Fatalf("initial PeerState[stable1].PeerWireGuardStateAt = %v; want %v (no-op transition preserves first-entry time)", got, want)
	}
	if _, ok := got[0].PeerState["stable2"]; ok {
		t.Fatalf("initial PeerState includes post-registration delta: %v", got[0].PeerState)
	}
	if len(got[1].PeerState) != 1 || got[1].PeerState["stable2"].PeerWireGuardState != ipn.PeerWireGuardStateHandshake {
		t.Fatalf("delta PeerState = %v; want stable2=handshake only", got[1].PeerState)
	}
	if got[1].PeerState["stable2"].PeerWireGuardStateAt.IsZero() {
		t.Fatalf("delta PeerState[stable2].PeerWireGuardStateAt is zero; want set by LocalBackend clock")
	}
}

func TestPeerLastProtocol(t *testing.T) {
	b := newTestLocalBackend(t)
	peer := &tailcfg.Node{
		ID:       1,
		StableID: "stable1",
		Key:      makeNodeKeyFromID(1),
		Cap:      152, // first capver to support hybrid handshakes
	}
	self := (&tailcfg.Node{ID: 100}).View()
	netMapWith := func(peers ...*tailcfg.Node) *netmap.NetworkMap {
		nm := &netmap.NetworkMap{SelfNode: self}
		for _, p := range peers {
			nm.Peers = append(nm.Peers, p.View())
		}
		return nm
	}
	b.currentNode().SetNetMap(netMapWith(peer))

	check := func(t *testing.T, wantProtocol, wantLast string) {
		t.Helper()
		sb := &ipnstate.StatusBuilder{WantPeers: true}
		b.UpdateStatus(sb)
		peers := sb.Status().Peer
		if len(peers) != 1 {
			t.Fatalf("got %d peers in status, want 1", len(peers))
		}
		var ps *ipnstate.PeerStatus
		for _, ps = range peers {
		}
		if ps.Protocol != wantProtocol || ps.LastProtocol != wantLast {
			t.Fatalf("Protocol, LastProtocol = %q, %q; want %q, %q",
				ps.Protocol, ps.LastProtocol, wantProtocol, wantLast)
		}
	}
	const (
		classical = ipnstate.ProtocolWireGuardV1
		hybrid    = ipnstate.ProtocolWireGuardV1TSPQHybridV1
	)
	now := time.Now()

	check(t, "", "")
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateHandshake, "", now)
	check(t, "", "")
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, classical, now)
	check(t, classical, classical)
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, hybrid, now)
	check(t, hybrid, hybrid)

	// The last protocol is kept after the session ends.
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateExpired, "", now)
	check(t, "", hybrid)
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", now)
	check(t, "", hybrid)

	// It is forgotten once the peer is removed or its node key changes.
	rekeyed := peer.Clone()
	rekeyed.Key = makeNodeKeyFromID(2)
	nb := b.currentNode()
	for _, tt := range []struct {
		name string
		to   *tailcfg.Node // or nil to remove the peer
	}{
		{"removed", nil},
		{"rekeyed", rekeyed},
	} {
		for _, delta := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/delta=%v", tt.name, delta), func(t *testing.T) {
				nb.SetNetMap(netMapWith(peer))
				b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, hybrid, now)
				b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", now)
				check(t, "", hybrid)

				switch {
				case !delta && tt.to == nil:
					nb.SetNetMap(netMapWith())
				case !delta:
					nb.SetNetMap(netMapWith(tt.to))
				case tt.to == nil:
					nb.UpdateNetmapDelta([]netmap.NodeMutation{netmap.MakeNodeMutationRemove(peer.ID)})
				default:
					nb.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: tt.to.View()}})
				}
				nb.mu.Lock()
				n := len(nb.lastProtocols)
				nb.mu.Unlock()
				if n != 0 {
					t.Errorf("got %d recorded protocols, want none", n)
				}
				if tt.to == nil {
					nb.SetNetMap(netMapWith(peer))
				}
				check(t, "", "")
			})
		}
	}

	// It is kept when the peer's handshake type changes,
	// until a session of the new type is established.
	classicalOnly := peer.Clone()
	classicalOnly.Cap = 151
	for _, delta := range []bool{false, true} {
		nb.SetNetMap(netMapWith(peer))
		b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, hybrid, now)
		b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", now)
		if delta {
			nb.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: classicalOnly.View()}})
		} else {
			nb.SetNetMap(netMapWith(classicalOnly))
		}
		check(t, "", hybrid)
		b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, classical, now)
		b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", now)
		check(t, "", classical)
	}

	// It is not empty while the previous key's session is still reported.
	nb.SetNetMap(netMapWith(peer))
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, hybrid, now)
	nb.SetNetMap(netMapWith(rekeyed))
	check(t, hybrid, hybrid)
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", now)
	check(t, "", "")

	// It is kept when another node takes over the key.
	nb.SetNetMap(netMapWith(peer))
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, hybrid, now)
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", now)
	replacement := peer.Clone()
	replacement.ID = 2
	replacement.StableID = "stable2"
	nb.UpdateNetmapDelta([]netmap.NodeMutation{
		netmap.MakeNodeMutationRemove(peer.ID),
		netmap.NodeMutationUpsert{Node: replacement.View()},
	})
	check(t, "", hybrid)
}

func TestPeerWireGuardStateMetrics(t *testing.T) {
	b := newTestLocalBackend(t)
	peer := &tailcfg.Node{
		ID:       1,
		StableID: "stable1",
		Key:      makeNodeKeyFromID(1),
	}
	b.currentNode().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{ID: 100}).View(),
		Peers:    []tailcfg.NodeView{peer.View()},
	})
	now := time.Now()
	defer b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", now)

	baseHandshake := metricPeerWGStateHandshake.Value()
	baseEstablished := metricPeerWGStateEstablished.Value()
	baseExpired := metricPeerWGStateExpired.Value()

	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, "", now)
	if got, want := metricPeerWGStateEstablished.Value(), baseEstablished+1; got != want {
		t.Fatalf("established gauge = %v; want %v", got, want)
	}
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, "", now)
	if got, want := metricPeerWGStateEstablished.Value(), baseEstablished+1; got != want {
		t.Fatalf("established gauge after no-op = %v; want %v", got, want)
	}

	// A rekey with a different handshake type keeps the state and its time.
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateEstablished, ipnstate.ProtocolWireGuardV1TSPQHybridV1, now.Add(time.Second))
	if got, want := metricPeerWGStateEstablished.Value(), baseEstablished+1; got != want {
		t.Fatalf("established gauge after rekey = %v; want %v", got, want)
	}
	b.mu.Lock()
	gotState := b.peerWGState[peer.StableID]
	b.mu.Unlock()
	wantState := ipn.PeerState{
		PeerWireGuardState:   ipn.PeerWireGuardStateEstablished,
		PeerWireGuardStateAt: now,
		Protocol:             ipnstate.ProtocolWireGuardV1TSPQHybridV1,
	}
	if gotState != wantState {
		t.Fatalf("peer state after rekey = %+v; want %+v", gotState, wantState)
	}
	sb := &ipnstate.StatusBuilder{WantPeers: true}
	b.UpdateStatus(sb)
	ps := sb.Status().Peer[peer.Key]
	if got, want := ps.Protocol, ipnstate.ProtocolWireGuardV1TSPQHybridV1; got != want {
		t.Fatalf("PeerStatus.Protocol = %q; want %q", got, want)
	}

	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateHandshake, "", now)
	if got, want := metricPeerWGStateEstablished.Value(), baseEstablished; got != want {
		t.Fatalf("established gauge after transition = %v; want %v", got, want)
	}
	if got, want := metricPeerWGStateHandshake.Value(), baseHandshake+1; got != want {
		t.Fatalf("handshake gauge = %v; want %v", got, want)
	}

	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateExpired, "", now)
	if got, want := metricPeerWGStateHandshake.Value(), baseHandshake; got != want {
		t.Fatalf("handshake gauge after transition = %v; want %v", got, want)
	}
	if got, want := metricPeerWGStateExpired.Value(), baseExpired+1; got != want {
		t.Fatalf("expired gauge = %v; want %v", got, want)
	}

	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", now)
	if got, want := metricPeerWGStateExpired.Value(), baseExpired; got != want {
		t.Fatalf("expired gauge after none = %v; want %v", got, want)
	}
}

func TestPeerWireGuardStateCallbackDoesNotBlockOnLocalBackendMu(t *testing.T) {
	b := newTestLocalBackend(t)
	peer := &tailcfg.Node{
		ID:       1,
		StableID: "stable1",
		Key:      makeNodeKeyFromID(1),
	}
	b.currentNode().SetNetMap(&netmap.NetworkMap{
		Peers: []tailcfg.NodeView{peer.View()},
	})

	b.mu.Lock()
	done := make(chan struct{})
	go func() {
		b.onPeerWireGuardState(peer.Key, device.PeerSessionInfo{State: device.PeerSessionEstablished})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		b.mu.Unlock()
		t.Fatal("onPeerWireGuardState blocked on LocalBackend.mu")
	}
	b.mu.Unlock()

	_ = b.peerWGStateQueue.Wait(context.Background())
	b.handlePeerWireGuardState(peer.Key, ipn.PeerWireGuardStateNone, "", time.Now())
}

func TestSetControlClientStatusSendsFullNetmapAsPeerChanges(t *testing.T) {
	b := newTestLocalBackend(t)
	nw := newNotificationWatcher(t, b, ipnauth.Self)
	nw.watch(ipn.NotifyPeerChanges|ipn.NotifyNoNetMap, []wantedNotification{{
		name: "full netmap as peer changes",
		cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			if n.SelfChange == nil {
				return false
			}
			if got, want := len(n.PeersChanged), 2; got != want {
				t.Errorf("PeersChanged len = %d; want %d", got, want)
				return false
			}
			if got, want := len(n.UserProfiles), 3; got != want {
				t.Errorf("UserProfiles len = %d; want %d", got, want)
				return false
			}
			gotPeers := set.Of(n.PeersChanged[0].ID(), n.PeersChanged[1].ID())
			wantPeers := set.Of(tailcfg.NodeID(10), tailcfg.NodeID(20))
			if !gotPeers.Equal(wantPeers) {
				t.Errorf("PeersChanged IDs = %v; want %v", gotPeers, wantPeers)
			}
			return true
		},
	}})

	nm := &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:   1,
			User: 1,
			Key:  makeNodeKeyFromID(1),
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{ID: 10, User: 2, Key: makeNodeKeyFromID(10)}).View(),
			(&tailcfg.Node{ID: 20, User: 3, Key: makeNodeKeyFromID(20)}).View(),
		},
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			1: (&tailcfg.UserProfile{ID: 1, LoginName: "self@example.com"}).View(),
			2: (&tailcfg.UserProfile{ID: 2, LoginName: "peer1@example.com"}).View(),
			3: (&tailcfg.UserProfile{ID: 3, LoginName: "peer2@example.com"}).View(),
		},
	}
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: nm, LoggedIn: true})
	nw.check()
}

// TestExitNodeIPResolvedOnDeltaUpsert checks that an exit node selected by
// IP before it was in the netmap is resolved to a node ID when the node
// arrives as a delta upsert, not only on the next full netmap.
//
// See https://github.com/tailscale/tailscale/issues/22012.
func TestExitNodeIPResolvedOnDeltaUpsert(t *testing.T) {
	self := makePeer(1, withName("self"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	exitNode := makeExitNode(2, withName("exit"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))
	other := makePeer(10, withName("other"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.10/32")))

	b := newTestLocalBackend(t)
	b.ForTest().SetPrefs(&ipn.Prefs{
		ControlURL: "https://localhost:1/",
		ExitNodeIP: exitNode.Addresses().At(0).Addr(),
	})

	// A full netmap that does not contain the exit node leaves the IP unresolved.
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: buildNetmapWithPeers(self, other), LoggedIn: true})
	if p := b.Prefs(); p.ExitNodeID() != "" || !p.ExitNodeIP().IsValid() {
		t.Fatalf("after netmap without exit node: ExitNodeID=%q ExitNodeIP=%v; want unresolved", p.ExitNodeID(), p.ExitNodeIP())
	}

	// A peer that is not the exit node does not resolve it.
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: makePeer(11, withAddresses(netip.MustParsePrefix("100.64.1.11/32")))}}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	if p := b.Prefs(); p.ExitNodeID() != "" || !p.ExitNodeIP().IsValid() {
		t.Fatalf("after unrelated upsert: ExitNodeID=%q ExitNodeIP=%v; want unresolved", p.ExitNodeID(), p.ExitNodeIP())
	}

	// The exit node arrives by delta and is resolved. Watchers must learn
	// about the peer and the prefs that select it in the same notification.
	nw := newNotificationWatcher(t, b, ipnauth.Self)
	nw.watch(ipn.NotifyPeerChanges|ipn.NotifyNoNetMap, []wantedNotification{{
		name: "exit node peer change with prefs selecting it",
		cond: func(_ testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			hasPeer := slices.ContainsFunc(n.PeersChanged, func(p tailcfg.NodeView) bool { return p.ID() == exitNode.ID() })
			hasPrefs := n.Prefs != nil && n.Prefs.Valid() && n.Prefs.ExitNodeID() == exitNode.StableID()
			return hasPeer && hasPrefs
		},
	}})
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: exitNode}}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	nw.check()
	p := b.Prefs()
	if p.ExitNodeID() != exitNode.StableID() {
		t.Errorf("after delta upsert: ExitNodeID = %q, want %q", p.ExitNodeID(), exitNode.StableID())
	}
	if p.ExitNodeIP().IsValid() {
		t.Errorf("after delta upsert: ExitNodeIP = %v, want cleared", p.ExitNodeIP())
	}
	if got := b.hostinfo.ExitNodeID; got != exitNode.StableID() {
		t.Errorf("after delta upsert: hostinfo.ExitNodeID = %q, want %q", got, exitNode.StableID())
	}
}

// TestAutoExitNodeResolvedOnDeltaUpsert checks that an auto exit node that
// could not be resolved, because no exit node was in the netmap, is selected
// when the first exit node arrives as a delta upsert.
func TestAutoExitNodeResolvedOnDeltaUpsert(t *testing.T) {
	self := makePeer(1, withName("self"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	exitNode := makeExitNode(2, withName("exit"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))
	other := makePeer(10, withName("other"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.10/32")))

	b := newTestLocalBackend(t)
	b.ForTest().SetPrefs(&ipn.Prefs{
		ControlURL:   "https://localhost:1/",
		AutoExitNode: ipn.AnyExitNode,
	})

	nm := buildNetmapWithPeers(self, other)
	b.MagicConn().AddNetcheckReportForTest(nm.DERPMap, &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{1: 5 * time.Millisecond},
		PreferredDERP: 1,
	}, time.Now())
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: nm, LoggedIn: true})
	if p := b.Prefs(); p.ExitNodeID() != ipn.UnresolvedExitNodeID {
		t.Fatalf("after netmap without exit nodes: ExitNodeID=%q; want %q", p.ExitNodeID(), ipn.UnresolvedExitNodeID)
	}

	// A peer that is not an exit node leaves the blackhole in place.
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: makePeer(11, withAddresses(netip.MustParsePrefix("100.64.1.11/32")))}}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	if p := b.Prefs(); p.ExitNodeID() != ipn.UnresolvedExitNodeID {
		t.Fatalf("after unrelated upsert: ExitNodeID=%q; want %q", p.ExitNodeID(), ipn.UnresolvedExitNodeID)
	}

	// The exit node arrives by delta. The peer, the prefs that select it,
	// and the new suggestion all ride in the same notification.
	nw := newNotificationWatcher(t, b, ipnauth.Self)
	nw.watch(ipn.NotifyPeerChanges|ipn.NotifyNoNetMap, []wantedNotification{{
		name: "exit node peer change with prefs and suggestion",
		cond: func(_ testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			hasPeer := slices.ContainsFunc(n.PeersChanged, func(p tailcfg.NodeView) bool { return p.ID() == exitNode.ID() })
			hasPrefs := n.Prefs != nil && n.Prefs.Valid() && n.Prefs.ExitNodeID() == exitNode.StableID()
			hasSuggestion := n.SuggestedExitNode != nil && *n.SuggestedExitNode == exitNode.StableID()
			return hasPeer && hasPrefs && hasSuggestion
		},
	}})
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: exitNode}}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	nw.check()
	if p := b.Prefs(); p.ExitNodeID() != exitNode.StableID() {
		t.Errorf("after delta upsert: ExitNodeID = %q, want %q", p.ExitNodeID(), exitNode.StableID())
	}
	if got := b.hostinfo.ExitNodeID; got != exitNode.StableID() {
		t.Errorf("after delta upsert: hostinfo.ExitNodeID = %q, want %q", got, exitNode.StableID())
	}
}

// TestAutoExitNodeResolvedOnDeltaOnline checks that an auto exit node that
// could not be resolved, because every exit node in the netmap was offline,
// is selected when an exit node comes online by delta patch.
func TestAutoExitNodeResolvedOnDeltaOnline(t *testing.T) {
	self := makePeer(1, withName("self"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	exitNode := makeExitNode(2, withName("exit"), withDERP(1), withOnline(false), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))

	b := newTestLocalBackend(t)
	b.ForTest().SetPrefs(&ipn.Prefs{
		ControlURL:   "https://localhost:1/",
		AutoExitNode: ipn.AnyExitNode,
	})

	nm := buildNetmapWithPeers(self, exitNode)
	b.MagicConn().AddNetcheckReportForTest(nm.DERPMap, &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{1: 5 * time.Millisecond},
		PreferredDERP: 1,
	}, time.Now())
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: nm, LoggedIn: true})
	if p := b.Prefs(); p.ExitNodeID() != ipn.UnresolvedExitNodeID {
		t.Fatalf("after netmap with only an offline exit node: ExitNodeID=%q; want %q", p.ExitNodeID(), ipn.UnresolvedExitNodeID)
	}

	muts, ok := netmap.MutationsFromMapResponse(&tailcfg.MapResponse{
		PeersChangedPatch: []*tailcfg.PeerChange{{NodeID: exitNode.ID(), Online: new(true)}},
	}, time.Now())
	if !ok {
		t.Fatal("MutationsFromMapResponse failed")
	}
	if !b.UpdateNetmapDelta(muts) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	if p := b.Prefs(); p.ExitNodeID() != exitNode.StableID() {
		t.Errorf("after online patch: ExitNodeID = %q, want %q", p.ExitNodeID(), exitNode.StableID())
	}
	if got := b.hostinfo.ExitNodeID; got != exitNode.StableID() {
		t.Errorf("after online patch: hostinfo.ExitNodeID = %q, want %q", got, exitNode.StableID())
	}
}

// TestAutoExitNodeReselectedOnDeltaRemove checks that an auto exit node is
// reselected when the selected exit node is removed by delta.
func TestAutoExitNodeReselectedOnDeltaRemove(t *testing.T) {
	self := makePeer(1, withName("self"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	// Both exit nodes are in the preferred region, so the previous suggestion
	// is kept while it exists.
	exitNode2 := makeExitNode(2, withName("exit2"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))
	exitNode3 := makeExitNode(3, withName("exit3"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.3/32")))

	b := newTestLocalBackend(t)
	b.ForTest().SetPrefs(&ipn.Prefs{
		ControlURL:   "https://localhost:1/",
		AutoExitNode: ipn.AnyExitNode,
	})

	nm := buildNetmapWithPeers(self, exitNode2, exitNode3)
	b.MagicConn().AddNetcheckReportForTest(nm.DERPMap, &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{1: 5 * time.Millisecond},
		PreferredDERP: 1,
	}, time.Now())
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: nm, LoggedIn: true})
	selected := b.Prefs().ExitNodeID()
	if selected != exitNode2.StableID() && selected != exitNode3.StableID() {
		t.Fatalf("after netmap: ExitNodeID=%q; want one of the exit nodes", selected)
	}
	removed, remaining := exitNode2, exitNode3
	if selected == exitNode3.StableID() {
		removed, remaining = exitNode3, exitNode2
	}

	// Removing the other exit node leaves the selection alone.
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.MakeNodeMutationRemove(remaining.ID())}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	if got := b.Prefs().ExitNodeID(); got != selected {
		t.Fatalf("after removing the other exit node: ExitNodeID=%q; want %q", got, selected)
	}
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: remaining}}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}

	// Removing the selected exit node switches to the remaining one.
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.MakeNodeMutationRemove(removed.ID())}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	if got := b.Prefs().ExitNodeID(); got != remaining.StableID() {
		t.Errorf("after removing the selected exit node: ExitNodeID=%q; want %q", got, remaining.StableID())
	}
	if got := b.hostinfo.ExitNodeID; got != remaining.StableID() {
		t.Errorf("after removing the selected exit node: hostinfo.ExitNodeID = %q, want %q", got, remaining.StableID())
	}
}

// TestAutoExitNodeReselectedOnDeltaUpsertOffline checks that an auto exit
// node is reselected when an upsert of the selected exit node marks it
// offline.
func TestAutoExitNodeReselectedOnDeltaUpsertOffline(t *testing.T) {
	self := makePeer(1, withName("self"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.1/32")))
	exitNode2 := makeExitNode(2, withName("exit2"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.2/32")))
	exitNode3 := makeExitNode(3, withName("exit3"), withDERP(1), withAddresses(netip.MustParsePrefix("100.64.1.3/32")))

	b := newTestLocalBackend(t)
	b.ForTest().SetPrefs(&ipn.Prefs{
		ControlURL:   "https://localhost:1/",
		AutoExitNode: ipn.AnyExitNode,
	})

	nm := buildNetmapWithPeers(self, exitNode2, exitNode3)
	b.MagicConn().AddNetcheckReportForTest(nm.DERPMap, &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{1: 5 * time.Millisecond},
		PreferredDERP: 1,
	}, time.Now())
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: nm, LoggedIn: true})
	selected := b.Prefs().ExitNodeID()
	if selected != exitNode2.StableID() && selected != exitNode3.StableID() {
		t.Fatalf("after netmap: ExitNodeID=%q; want one of the exit nodes", selected)
	}
	selectedNode, other := exitNode2, exitNode3
	if selected == exitNode3.StableID() {
		selectedNode, other = exitNode3, exitNode2
	}

	// An upsert of the other exit node leaves the selection alone.
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: other}}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	if got := b.Prefs().ExitNodeID(); got != selected {
		t.Fatalf("after upsert of the other exit node: ExitNodeID=%q; want %q", got, selected)
	}

	// An upsert that marks the selected exit node offline switches away from it.
	offline := selectedNode.AsStruct()
	offline.Online = new(false)
	if !b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: offline.View()}}) {
		t.Fatal("UpdateNetmapDelta returned false")
	}
	if got := b.Prefs().ExitNodeID(); got != other.StableID() {
		t.Errorf("after upsert marking the selected exit node offline: ExitNodeID=%q; want %q", got, other.StableID())
	}
}

// sendFullNetmap delivers a full netmap from control, as after a
// MapResponse that can't be applied as a delta or on a new map session.
func sendFullNetmap(b *LocalBackend, peers ...tailcfg.NodeView) {
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: &netmap.NetworkMap{
		SelfNode: makePeer(1),
		Peers:    peers,
	}, LoggedIn: true})
}

// TestSetControlClientStatusFullNetmapReportsRemovedPeers checks that peers
// missing from a full netmap reach peer-change watchers as
// [ipn.Notify.PeersRemoved]. Watchers upsert PeersChanged, so without it they
// list the missing peers forever.
func TestSetControlClientStatusFullNetmapReportsRemovedPeers(t *testing.T) {
	tests := []struct {
		name        string
		next        []tailcfg.NodeView
		wantRemoved []tailcfg.NodeID
	}{
		{"some-peers-dropped", []tailcfg.NodeView{makePeer(10)}, []tailcfg.NodeID{20, 30}},
		{"last-peer-dropped", nil, []tailcfg.NodeID{10, 20, 30}},
		{"no-peer-dropped", []tailcfg.NodeView{makePeer(10), makePeer(20), makePeer(30)}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newTestLocalBackend(t)
			sendFullNetmap(b, makePeer(10), makePeer(20))
			// Peer 30 arrives by delta, so it is in the live peer set but
			// not in the previous full netmap.
			b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: makePeer(30)}})

			nw := newNotificationWatcher(t, b, ipnauth.Self)
			nw.watch(ipn.NotifyPeerChanges, []wantedNotification{{
				name: "next full netmap",
				cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
					if n.SelfChange == nil {
						return false
					}
					got := slices.Sorted(slices.Values(n.PeersRemoved))
					if !slices.Equal(got, tt.wantRemoved) {
						t.Errorf("PeersRemoved = %v; want %v", got, tt.wantRemoved)
					}
					return true
				},
			}})
			sendFullNetmap(b, tt.next...)
			nw.check()
		})
	}
}

// TestFullNetmapPeerDroppedThenRestored checks that a peer dropped by one
// full netmap and back in the next is reported removed, then changed.
func TestFullNetmapPeerDroppedThenRestored(t *testing.T) {
	b := newTestLocalBackend(t)
	sendFullNetmap(b, makePeer(10), makePeer(20))

	nw := newNotificationWatcher(t, b, ipnauth.Self)
	nw.watch(ipn.NotifyPeerChanges, []wantedNotification{{
		name: "full netmap without peer 20",
		cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			if n.SelfChange == nil {
				return false
			}
			if !slices.Equal(n.PeersRemoved, []tailcfg.NodeID{20}) {
				t.Errorf("PeersRemoved = %v; want [20]", n.PeersRemoved)
			}
			return true
		},
	}, {
		name: "full netmap with peer 20 again",
		cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			if n.SelfChange == nil {
				return false
			}
			if len(n.PeersRemoved) != 0 {
				t.Errorf("PeersRemoved = %v; want none", n.PeersRemoved)
			}
			if !slices.ContainsFunc(n.PeersChanged, func(p tailcfg.NodeView) bool { return p.ID() == 20 }) {
				t.Errorf("PeersChanged lacks peer 20")
			}
			return true
		},
	}})
	sendFullNetmap(b, makePeer(10))
	sendFullNetmap(b, makePeer(10), makePeer(20))
	nw.check()
}

// TestDeltaPeerRemovalReportedOnce checks that a peer removed by a delta is
// not reported again by the next full netmap.
func TestDeltaPeerRemovalReportedOnce(t *testing.T) {
	b := newTestLocalBackend(t)
	sendFullNetmap(b, makePeer(10), makePeer(20))

	nw := newNotificationWatcher(t, b, ipnauth.Self)
	nw.watch(ipn.NotifyPeerChanges, []wantedNotification{{
		name: "delta removing peer 20",
		cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			return slices.Equal(n.PeersRemoved, []tailcfg.NodeID{20})
		},
	}, {
		name: "next full netmap",
		cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			if n.SelfChange == nil {
				return false
			}
			if len(n.PeersRemoved) != 0 {
				t.Errorf("PeersRemoved = %v; want none", n.PeersRemoved)
			}
			return true
		},
	}})
	b.UpdateNetmapDelta([]netmap.NodeMutation{netmap.MakeNodeMutationRemove(20)})
	sendFullNetmap(b, makePeer(10))
	nw.check()
}

// TestWatchNotificationsInitialStatusPeers verifies that the initial
// status is sized to the subscription: Status.Peer entries are only
// populated for watchers that subscribed to peer deltas, while
// Status.Self is populated either way.
func TestWatchNotificationsInitialStatusPeers(t *testing.T) {
	tests := []struct {
		name      string
		mask      ipn.NotifyWatchOpt
		wantPeers bool
	}{
		{"self-only", ipn.NotifyInitialStatus, false},
		{"peer-changes", ipn.NotifyInitialStatus | ipn.NotifyPeerChanges, true},
		{"peer-patches", ipn.NotifyInitialStatus | ipn.NotifyPeerPatches, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newTestLocalBackend(t)
			b.currentNode().SetNetMap(&netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					ID:   1,
					User: 1,
					Key:  makeNodeKeyFromID(1),
				}).View(),
				Peers: []tailcfg.NodeView{
					(&tailcfg.Node{ID: 10, User: 1, Key: makeNodeKeyFromID(10)}).View(),
				},
			})

			nw := newNotificationWatcher(t, b, ipnauth.Self)
			nw.watch(tt.mask, []wantedNotification{{
				name: "initial status",
				cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
					if n.InitialStatus == nil {
						return false
					}
					if n.InitialStatus.Self == nil {
						t.Errorf("InitialStatus.Self = nil; want non-nil")
					}
					if got := len(n.InitialStatus.Peer); (got > 0) != tt.wantPeers {
						t.Errorf("len(InitialStatus.Peer) = %d; wantPeers = %v", got, tt.wantPeers)
					}
					return true
				},
			}})
			nw.check()
		})
	}
}

type expiryCallbackClock struct {
	tstime.StdClock
	now       time.Time
	afterFunc func()
	resets    []time.Duration // durations passed to the timer's Reset
}

type expiryCallbackTimer struct{ c *expiryCallbackClock }

func (t *expiryCallbackTimer) Reset(d time.Duration) bool {
	t.c.resets = append(t.c.resets, d)
	return false
}
func (*expiryCallbackTimer) Stop() bool { return true }

func (c *expiryCallbackClock) Now() time.Time { return c.now }

func (c *expiryCallbackClock) AfterFunc(_ time.Duration, f func()) tstime.TimerController {
	c.afterFunc = f
	return &expiryCallbackTimer{c}
}

func TestNetmapExpiryTimerPreservesPeerDeltas(t *testing.T) {
	b := newTestLocalBackend(t)
	now := time.Unix(1770000000, 0)
	clock := &expiryCallbackClock{now: now}
	b.ForTest().SetClock(clock)

	oldPeer := makePeer(1, func(n *tailcfg.Node) {
		n.KeyExpiry = now.Add(time.Minute)
	})
	nm := &netmap.NetworkMap{
		SelfNode: makePeer(2),
		Peers:    []tailcfg.NodeView{oldPeer},
	}
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: nm})
	if clock.afterFunc == nil {
		t.Fatal("expiry timer was not scheduled")
	}
	expiryFunc := clock.afterFunc

	newPeer := oldPeer.AsStruct()
	newPeer.Key = makeNodeKeyFromID(3)
	newPeer.KeyExpiry = now.Add(time.Hour)
	b.UpdateNetmapDelta([]netmap.NodeMutation{
		netmap.NodeMutationUpsert{Node: newPeer.View()},
	})

	clock.now = now.Add(time.Minute + 10*time.Second)
	expiryFunc()

	got, ok := b.PeerByID(oldPeer.ID())
	if !ok {
		t.Fatal("peer disappeared when expiry timer fired")
	}
	if got.Key() != newPeer.Key {
		t.Errorf("peer key reverted when expiry timer fired: got %v, want %v", got.Key(), newPeer.Key)
	}
	if got.Expired() {
		t.Error("re-authenticated peer was marked expired when expiry timer fired")
	}
}

func TestNetmapExpiryIgnoredDuringControlClientShutdown(t *testing.T) {
	b := newTestLocalBackend(t)
	call := b.numClientStatusCalls.Load()
	b.ignoreControlClientUpdates.Store(true)

	b.handleNetmapExpiry(b.cc, controlclient.Status{}, call, 0)

	if got := b.numClientStatusCalls.Load(); got != call {
		t.Errorf("status calls = %d, want %d", got, call)
	}
}

// TestNotifyForSessionUserProfilesGating verifies that
// [Notify.UserProfiles] is only delivered to sessions opted in to
// NotifyPeerChanges/NotifyPeerPatches, and is deduped per-UserID
// against [watchSession.lastSentUserProfile] across successive sends.
func TestNotifyForSessionUserProfilesGating(t *testing.T) {
	b := newTestLocalBackend(t)

	deliver := func(sess *watchSession, profiles map[tailcfg.UserID]tailcfg.UserProfileView) *ipn.Notify {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.notifyForSessionLocked(sess, &ipn.Notify{UserProfiles: profiles})
	}

	profiles := map[tailcfg.UserID]tailcfg.UserProfileView{
		7: (&tailcfg.UserProfile{ID: 7, LoginName: "alice@example.com", DisplayName: "Alice"}).View(),
	}

	t.Run("no_bits_strips", func(t *testing.T) {
		n := deliver(&watchSession{}, profiles)
		if len(n.UserProfiles) != 0 {
			t.Errorf("UserProfiles = %v; want empty", n.UserProfiles)
		}
	})
	t.Run("peer_changes_delivers", func(t *testing.T) {
		n := deliver(&watchSession{mask: ipn.NotifyPeerChanges}, profiles)
		if got, want := len(n.UserProfiles), 1; got != want {
			t.Fatalf("UserProfiles len = %d; want %d", got, want)
		}
		if n.UserProfiles[7].LoginName() != "alice@example.com" {
			t.Errorf("got %+v; want alice", n.UserProfiles)
		}
	})
	t.Run("peer_patches_delivers", func(t *testing.T) {
		n := deliver(&watchSession{mask: ipn.NotifyPeerPatches}, profiles)
		if got, want := len(n.UserProfiles), 1; got != want {
			t.Fatalf("UserProfiles len = %d; want %d", got, want)
		}
	})

	// The remaining cases share a single session so the dedup state on
	// [watchSession.lastSentUserProfile] persists across deliveries.
	sess := &watchSession{mask: ipn.NotifyPeerChanges}

	t.Run("first_send", func(t *testing.T) {
		n := deliver(sess, profiles)
		if got, want := len(n.UserProfiles), 1; got != want {
			t.Fatalf("UserProfiles len = %d; want %d", got, want)
		}
	})
	t.Run("dedup_repeat_same_map", func(t *testing.T) {
		// Resending the exact same map should deliver nothing.
		n := deliver(sess, profiles)
		if len(n.UserProfiles) != 0 {
			t.Errorf("got UserProfiles=%v on repeat; want empty (deduped)", n.UserProfiles)
		}
	})
	t.Run("per_user_dedup", func(t *testing.T) {
		// A Notify with two profiles where only one changed should
		// deliver only the changed one.
		mixed := map[tailcfg.UserID]tailcfg.UserProfileView{
			7: (&tailcfg.UserProfile{ID: 7, LoginName: "alice@example.com", DisplayName: "Alice"}).View(),     // unchanged
			8: (&tailcfg.UserProfile{ID: 8, LoginName: "bob@example.com", DisplayName: "Bob the New"}).View(), // new
		}
		n := deliver(sess, mixed)
		if got, want := len(n.UserProfiles), 1; got != want {
			t.Fatalf("UserProfiles len = %d; want %d (only the new user)", got, want)
		}
		if _, ok := n.UserProfiles[7]; ok {
			t.Errorf("UserProfiles still includes user 7 (should have been deduped)")
		}
		if got := n.UserProfiles[8].LoginName(); got != "bob@example.com" {
			t.Errorf("UserProfiles[8].LoginName = %q; want bob", got)
		}
	})
	t.Run("changed_user_delivers", func(t *testing.T) {
		// Updating an existing UserID re-sends just that one.
		updated := map[tailcfg.UserID]tailcfg.UserProfileView{
			7: (&tailcfg.UserProfile{ID: 7, LoginName: "alice@example.com", DisplayName: "Alice 2.0"}).View(),
		}
		n := deliver(sess, updated)
		if n.UserProfiles[7].DisplayName() != "Alice 2.0" {
			t.Errorf("got %+v; want updated alice", n.UserProfiles)
		}
	})
}

func TestNotifyForSessionUserProfilesDedupResetsOnSelfChange(t *testing.T) {
	b := newTestLocalBackend(t)

	deliver := func(sess *watchSession, n *ipn.Notify) *ipn.Notify {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.notifyForSessionLocked(sess, n)
	}

	sess := &watchSession{mask: ipn.NotifyPeerChanges}
	self1 := &tailcfg.Node{ID: 1, StableID: "self1", User: 10}
	self2 := &tailcfg.Node{ID: 2, StableID: "self2", User: 20}
	profiles1 := map[tailcfg.UserID]tailcfg.UserProfileView{
		10: (&tailcfg.UserProfile{ID: 10, LoginName: "alice@example.com", DisplayName: "Alice"}).View(),
		11: (&tailcfg.UserProfile{ID: 11, LoginName: "peer@example.com", DisplayName: "Peer"}).View(),
	}
	profiles2 := map[tailcfg.UserID]tailcfg.UserProfileView{
		20: (&tailcfg.UserProfile{ID: 20, LoginName: "bob@example.com", DisplayName: "Bob"}).View(),
	}

	n := deliver(sess, &ipn.Notify{SelfChange: self1, UserProfiles: profiles1})
	if got, want := len(n.UserProfiles), len(profiles1); got != want {
		t.Fatalf("initial UserProfiles len = %d; want %d", got, want)
	}
	n = deliver(sess, &ipn.Notify{SelfChange: self1, UserProfiles: profiles1})
	if len(n.UserProfiles) != 0 {
		t.Fatalf("same self duplicate UserProfiles = %v; want empty", n.UserProfiles)
	}
	n = deliver(sess, &ipn.Notify{SelfChange: self2, UserProfiles: profiles2})
	if got, want := len(n.UserProfiles), len(profiles2); got != want {
		t.Fatalf("new self UserProfiles len = %d; want %d", got, want)
	}
	n = deliver(sess, &ipn.Notify{SelfChange: self1, UserProfiles: profiles1})
	if got, want := len(n.UserProfiles), len(profiles1); got != want {
		t.Fatalf("returned self UserProfiles len = %d; want %d", got, want)
	}

	sess = &watchSession{mask: ipn.NotifyPeerChanges}
	n = deliver(sess, &ipn.Notify{UserProfiles: profiles1})
	if got, want := len(n.UserProfiles), len(profiles1); got != want {
		t.Fatalf("pre-self UserProfiles len = %d; want %d", got, want)
	}
	n = deliver(sess, &ipn.Notify{SelfChange: self1, UserProfiles: profiles1})
	if got, want := len(n.UserProfiles), len(profiles1); got != want {
		t.Fatalf("first self UserProfiles len = %d; want %d", got, want)
	}
}

// TestNotifyForSessionUserProfilesDedupResetsOnProfileChange tests that
// user profiles are resent after switching to a profile that never gets
// a self node, such as a logged out one, and back.
func TestNotifyForSessionUserProfilesDedupResetsOnProfileChange(t *testing.T) {
	b := newTestLocalBackend(t)

	sess := &watchSession{
		sessionID: "test-session",
		ctx:       t.Context(),
		mask:      ipn.NotifyPeerChanges,
		ch:        make(chan *ipn.Notify, 100),
	}
	self := &tailcfg.Node{ID: 1, StableID: "self", User: 10}
	profiles := map[tailcfg.UserID]tailcfg.UserProfileView{
		10: (&tailcfg.UserProfile{ID: 10, LoginName: "alice@example.com", DisplayName: "Alice"}).View(),
		11: (&tailcfg.UserProfile{ID: 11, LoginName: "tagged-devices", DisplayName: "Tagged Devices"}).View(),
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	mak.Set(&b.notifyWatchers, sess.sessionID, sess)

	n := b.notifyForSessionLocked(sess, &ipn.Notify{SelfChange: self, UserProfiles: profiles})
	if got, want := len(n.UserProfiles), len(profiles); got != want {
		t.Fatalf("initial UserProfiles len = %d; want %d", got, want)
	}
	if err := b.resetForProfileChangeLocked(); err != nil {
		t.Fatal(err)
	}
	n = b.notifyForSessionLocked(sess, &ipn.Notify{SelfChange: self, UserProfiles: profiles})
	if got, want := len(n.UserProfiles), len(profiles); got != want {
		t.Fatalf("UserProfiles len after profile change = %d; want %d", got, want)
	}
}

// tests LocalBackend.updateNetmapDeltaLocked
func TestUpdateNetmapDelta(t *testing.T) {
	b := newTestLocalBackend(t)
	if _, handled := b.currentNode().UpdateNetmapDelta(nil); handled {
		t.Errorf("updateNetmapDeltaLocked() = true, want false with nil netmap")
	}

	nm := &netmap.NetworkMap{}
	for i := range 5 {
		id := tailcfg.NodeID(i + 1)
		nm.Peers = append(nm.Peers, (&tailcfg.Node{
			ID:  id,
			Key: makeNodeKeyFromID(id),
		}).View())
	}
	b.currentNode().SetNetMap(nm)

	someTime := time.Unix(123, 0)
	muts, ok := netmap.MutationsFromMapResponse(&tailcfg.MapResponse{
		PeersChangedPatch: []*tailcfg.PeerChange{
			{
				NodeID:     1,
				DERPRegion: 1,
			},
			{
				NodeID: 2,
				Online: new(true),
			},
			{
				NodeID: 3,
				Online: new(false),
			},
			{
				NodeID:   4,
				LastSeen: new(someTime),
			},
		},
	}, someTime)
	if !ok {
		t.Fatal("netmap.MutationsFromMapResponse failed")
	}

	if _, handled := b.currentNode().UpdateNetmapDelta(muts); !handled {
		t.Fatalf("updateNetmapDeltaLocked() = false, want true with new netmap")
	}

	wants := []*tailcfg.Node{
		{
			ID:       1,
			Key:      makeNodeKeyFromID(1),
			HomeDERP: 1,
		},
		{
			ID:     2,
			Key:    makeNodeKeyFromID(2),
			Online: new(true),
		},
		{
			ID:     3,
			Key:    makeNodeKeyFromID(3),
			Online: new(false),
		},
		{
			ID:       4,
			Key:      makeNodeKeyFromID(4),
			LastSeen: new(someTime),
		},
	}
	for _, want := range wants {
		gotv, ok := b.currentNode().NodeByID(want.ID)
		if !ok {
			t.Errorf("netmap.Peer %v missing from b.profile.Peers", want.ID)
			continue
		}
		got := gotv.AsStruct()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("netmap.Peer %v wrong.\n got: %v\nwant: %v", want.ID, logger.AsJSON(got), logger.AsJSON(want))
		}
	}
}

type whoIsTestParams struct {
	testName   string
	q          string
	want       tailcfg.NodeID // 0 means want ok=false
	wantName   string
	wantGroups []string
}

func expectWhois(t *testing.T, tests []whoIsTestParams, b *LocalBackend) {
	t.Helper()

	checkWhoIs := func(t *testing.T, tt whoIsTestParams, nv tailcfg.NodeView, up tailcfg.UserProfile, ok bool) {
		t.Helper()
		var got tailcfg.NodeID
		if ok {
			got = nv.ID()
		}
		if got != tt.want {
			t.Errorf("got nodeID %v; want %v", got, tt.want)
		}
		if up.DisplayName != tt.wantName {
			t.Errorf("got name %q; want %q", up.DisplayName, tt.wantName)
		}
		if !slices.Equal(up.Groups, tt.wantGroups) {
			t.Errorf("got groups %q; want %q", up.Groups, tt.wantGroups)
		}
	}

	for _, tt := range tests {
		t.Run("ByAddr/"+tt.testName, func(t *testing.T) {
			nv, up, ok := b.WhoIs("", netip.MustParseAddrPort(tt.q))
			checkWhoIs(t, tt, nv, up, ok)
		})
		t.Run("ByNodeKey/"+tt.testName, func(t *testing.T) {
			nv, up, ok := b.WhoIsNodeKey(makeNodeKeyFromID(tt.want))
			checkWhoIs(t, tt, nv, up, ok)
		})
	}
}

// Test WhoIs and WhoIsNodeKey.
// This indirectly asserts that localBackend's setNetMapLocked updates nodeBackend's b.nodeByAddr and b.nodeByKey correctly.
func TestWhoIs(t *testing.T) {

	b := newTestLocalBackend(t)

	// Simple two-node netmap.
	b.setNetMapLocked(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:        1,
			User:      10,
			Key:       makeNodeKeyFromID(1),
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.101.102.103/32")},
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:        2,
				User:      20,
				Key:       makeNodeKeyFromID(2),
				Addresses: []netip.Prefix{netip.MustParsePrefix("100.200.200.200/32")},
			}).View(),
		},
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			10: (&tailcfg.UserProfile{
				DisplayName: "Myself",
			}).View(),
			20: (&tailcfg.UserProfile{
				DisplayName: "Peer2",
				Groups:      []string{"group:foo"},
			}).View(),
		},
	})
	testsRound1 := []whoIsTestParams{
		{"round1MyselfNoPort", "100.101.102.103:0", 1, "Myself", nil},
		{"round1MyselfWithPort", "100.101.102.103:123", 1, "Myself", nil},
		{"round1Peer2NoPort", "100.200.200.200:0", 2, "Peer2", []string{"group:foo"}},
		{"round1Peer2WithPort", "100.200.200.200:123", 2, "Peer2", []string{"group:foo"}},
		{"round1Peer2Mapped4in6", "[::ffff:100.200.200.200]:123", 2, "Peer2", []string{"group:foo"}},
		{"round1UnknownPeer", "100.4.0.4:404", 0, "", nil},
	}
	expectWhois(t, testsRound1, b)

	// Now push a new netmap where a new peer is added
	// This verifies we add nodes to indexes correctly
	b.setNetMapLocked(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:        1,
			User:      10,
			Key:       makeNodeKeyFromID(1),
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.101.102.103/32")},
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:        2,
				User:      20,
				Key:       makeNodeKeyFromID(2),
				Addresses: []netip.Prefix{netip.MustParsePrefix("100.200.200.200/32")},
			}).View(),
			(&tailcfg.Node{
				ID:        3,
				User:      30,
				Key:       makeNodeKeyFromID(3),
				Addresses: []netip.Prefix{netip.MustParsePrefix("100.233.233.233/32")},
			}).View(),
		},
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			10: (&tailcfg.UserProfile{
				DisplayName: "Myself",
			}).View(),
			20: (&tailcfg.UserProfile{
				DisplayName: "Peer2",
				Groups:      []string{"group:foo"},
			}).View(),
			30: (&tailcfg.UserProfile{
				DisplayName: "Peer3",
			}).View(),
		},
	})

	testsRound2 := []whoIsTestParams{
		{"round2MyselfNoPort", "100.101.102.103:0", 1, "Myself", nil},
		{"round2MyselfWithPort", "100.101.102.103:123", 1, "Myself", nil},
		{"round2Peer2NoPort", "100.200.200.200:0", 2, "Peer2", []string{"group:foo"}},
		{"round2Peer2WithPort", "100.200.200.200:123", 2, "Peer2", []string{"group:foo"}},
		{"round2Peer3NoPort", "100.233.233.233:0", 3, "Peer3", nil},
		{"round2Peer3WithPort", "100.233.233.233:123", 3, "Peer3", nil},
		{"round2UnknownPeer", "100.4.0.4:404", 0, "", nil},
	}
	expectWhois(t, testsRound2, b)

	// Finally push a new netmap where a peer is removed
	// This verifies we remove nodes from indexes correctly
	b.setNetMapLocked(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:        1,
			User:      10,
			Key:       makeNodeKeyFromID(1),
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.101.102.103/32")},
		}).View(),
		Peers: []tailcfg.NodeView{
			// Node ID 2 removed
			(&tailcfg.Node{
				ID:        3,
				User:      30,
				Key:       makeNodeKeyFromID(3),
				Addresses: []netip.Prefix{netip.MustParsePrefix("100.233.233.233/32")},
			}).View(),
		},
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
			10: (&tailcfg.UserProfile{
				DisplayName: "Myself",
			}).View(),
			30: (&tailcfg.UserProfile{
				DisplayName: "Peer3",
			}).View(),
		},
	})

	testsRound3 := []whoIsTestParams{
		{"round3MyselfNoPort", "100.101.102.103:0", 1, "Myself", nil},
		{"round3MyselfWithPort", "100.101.102.103:123", 1, "Myself", nil},
		{"round3Peer2NoPortUnknown", "100.200.200.200:0", 0, "", nil},
		{"round3Peer2WithPortUnknown", "100.200.200.200:123", 0, "", nil},
		{"round3Peer3NoPort", "100.233.233.233:0", 3, "Peer3", nil},
		{"round3Peer3WithPort", "100.233.233.233:123", 3, "Peer3", nil},
		{"round3UnknownPeer", "100.4.0.4:404", 0, "", nil},
	}
	expectWhois(t, testsRound3, b)
}

func TestWireguardExitNodeDNSResolvers(t *testing.T) {
	type tc struct {
		name          string
		id            tailcfg.StableNodeID
		peers         []*tailcfg.Node
		wantOK        bool
		wantResolvers []*dnstype.Resolver
	}

	tests := []tc{
		{
			name:          "no peers",
			id:            "1",
			wantOK:        false,
			wantResolvers: nil,
		},
		{
			name: "non wireguard peer",
			id:   "1",
			peers: []*tailcfg.Node{
				{
					ID:                   1,
					StableID:             "1",
					IsWireGuardOnly:      false,
					ExitNodeDNSResolvers: []*dnstype.Resolver{{Addr: "dns.example.com"}},
				},
			},
			wantOK:        false,
			wantResolvers: nil,
		},
		{
			name: "no matching IDs",
			id:   "2",
			peers: []*tailcfg.Node{
				{
					ID:                   1,
					StableID:             "1",
					IsWireGuardOnly:      true,
					ExitNodeDNSResolvers: []*dnstype.Resolver{{Addr: "dns.example.com"}},
				},
			},
			wantOK:        false,
			wantResolvers: nil,
		},
		{
			name: "wireguard peer",
			id:   "1",
			peers: []*tailcfg.Node{
				{
					ID:                   1,
					StableID:             "1",
					IsWireGuardOnly:      true,
					ExitNodeDNSResolvers: []*dnstype.Resolver{{Addr: "dns.example.com"}},
				},
			},
			wantOK:        true,
			wantResolvers: []*dnstype.Resolver{{Addr: "dns.example.com"}},
		},
	}

	for _, tc := range tests {
		peers := peersMap(nodeViews(tc.peers))
		nm := &netmap.NetworkMap{}
		gotResolvers, gotOK := wireguardExitNodeDNSResolvers(nm, peers, tc.id)

		if gotOK != tc.wantOK || !resolversEqual(t, gotResolvers, tc.wantResolvers) {
			t.Errorf("case: %s: got %v, %v, want %v, %v", tc.name, gotOK, gotResolvers, tc.wantOK, tc.wantResolvers)
		}
	}
}

func TestDNSConfigForNetmapForExitNodeConfigs(t *testing.T) {
	type tc struct {
		name                 string
		exitNode             tailcfg.StableNodeID
		peers                []tailcfg.NodeView
		dnsConfig            *tailcfg.DNSConfig
		wantDefaultResolvers []*dnstype.Resolver
		wantRoutes           map[dnsname.FQDN][]*dnstype.Resolver
	}

	const tsUseWithExitNodeResolverAddr = "usewithexitnode.example.com"
	defaultResolvers := []*dnstype.Resolver{
		{Addr: "default.example.com"},
	}
	containsFlaggedResolvers := append([]*dnstype.Resolver{
		{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true},
	}, defaultResolvers...)

	wgResolvers := []*dnstype.Resolver{{Addr: "wg.example.com"}}
	peers := []tailcfg.NodeView{
		(&tailcfg.Node{
			ID:                   1,
			StableID:             "wg",
			IsWireGuardOnly:      true,
			ExitNodeDNSResolvers: wgResolvers,
			Hostinfo:             (&tailcfg.Hostinfo{}).View(),
		}).View(),
		// regular tailscale exit node with DNS capabilities
		(&tailcfg.Node{
			Cap:      26,
			ID:       2,
			StableID: "ts",
			Hostinfo: (&tailcfg.Hostinfo{}).View(),
		}).View(),
	}
	exitDOH := peerAPIBase(&netmap.NetworkMap{Peers: peers}, peers[0]) + "/dns-query"
	baseRoutes := map[dnsname.FQDN][]*dnstype.Resolver{
		"route.example.com.": {{Addr: "route.example.com"}},
	}
	containsEmptyRoutes := map[dnsname.FQDN][]*dnstype.Resolver{
		"route.example.com.": {{Addr: "route.example.com"}},
		"empty.example.com.": {},
	}
	containsFlaggedRoutes := map[dnsname.FQDN][]*dnstype.Resolver{
		"route.example.com.":    {{Addr: "route.example.com"}},
		"withexit.example.com.": {{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true}},
	}
	containsFlaggedAndEmptyRoutes := map[dnsname.FQDN][]*dnstype.Resolver{
		"empty.example.com.":    {},
		"route.example.com.":    {{Addr: "route.example.com"}},
		"withexit.example.com.": {{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true}},
	}
	flaggedRoutes := map[dnsname.FQDN][]*dnstype.Resolver{
		"withexit.example.com.": {{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true}},
	}
	emptyRoutes := map[dnsname.FQDN][]*dnstype.Resolver{
		"empty.example.com.": {},
	}
	flaggedAndEmptyRoutes := map[dnsname.FQDN][]*dnstype.Resolver{
		"empty.example.com.":    {},
		"withexit.example.com.": {{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true}},
	}

	stringifyRoutes := func(routes map[dnsname.FQDN][]*dnstype.Resolver) map[string][]*dnstype.Resolver {
		if routes == nil {
			return nil
		}
		m := make(map[string][]*dnstype.Resolver)
		for k, v := range routes {
			m[string(k)] = v
		}
		return m
	}

	tests := []tc{
		{
			name:                 "noExit/noRoutes/noResolver",
			exitNode:             "",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{},
			wantDefaultResolvers: nil,
			wantRoutes:           nil,
		},
		{
			name:                 "tsExit/noRoutes/noResolver",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: exitDOH}},
			wantRoutes:           nil,
		},
		{
			name:                 "tsExit/noRoutes/defaultResolver",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Resolvers: defaultResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: exitDOH}},
			wantRoutes:           nil,
		},
		{
			name:                 "tsExit/noRoutes/flaggedResolverOnly",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Resolvers: containsFlaggedResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true}},
			wantRoutes:           nil,
		},

		// When at tailscale exit node is in use,
		// only routes that reference resolvers with the UseWithExitNode should be installed,
		// as well as routes with 0-length resolver lists, which should be installed in all cases.
		{
			name:                 "tsExit/routes/noResolver",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(baseRoutes)},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: exitDOH}},
			wantRoutes:           nil,
		},
		{
			name:                 "tsExit/routes/defaultResolver",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(baseRoutes), Resolvers: defaultResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: exitDOH}},
			wantRoutes:           nil,
		},
		{
			name:                 "tsExit/routes/flaggedResolverOnly",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(baseRoutes), Resolvers: containsFlaggedResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true}},
			wantRoutes:           nil,
		},
		{
			name:                 "tsExit/flaggedRoutesOnly/defaultResolver",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(containsFlaggedRoutes), Resolvers: defaultResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: exitDOH}},
			wantRoutes:           flaggedRoutes,
		},
		{
			name:                 "tsExit/flaggedRoutesOnly/flaggedResolverOnly",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(containsFlaggedRoutes), Resolvers: containsFlaggedResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true}},
			wantRoutes:           flaggedRoutes,
		},
		{
			name:                 "tsExit/emptyRoutesOnly/defaultResolver",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(containsEmptyRoutes), Resolvers: defaultResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: exitDOH}},
			wantRoutes:           emptyRoutes,
		},
		{
			name:                 "tsExit/flaggedAndEmptyRoutesOnly/defaultResolver",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(containsFlaggedAndEmptyRoutes), Resolvers: defaultResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: exitDOH}},
			wantRoutes:           flaggedAndEmptyRoutes,
		},
		{
			name:                 "tsExit/flaggedAndEmptyRoutesOnly/flaggedResolverOnly",
			exitNode:             "ts",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(containsFlaggedAndEmptyRoutes), Resolvers: containsFlaggedResolvers},
			wantDefaultResolvers: []*dnstype.Resolver{{Addr: tsUseWithExitNodeResolverAddr, UseWithExitNode: true}},
			wantRoutes:           flaggedAndEmptyRoutes,
		},

		// WireGuard exit nodes with DNS capabilities provide a "fallback" type
		// behavior, they have a lower precedence than a default resolver, but
		// otherwise allow split-DNS to operate as normal, and are used when
		// there is no default resolver.
		{
			name:                 "wgExit/noRoutes/noResolver",
			exitNode:             "wg",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{},
			wantDefaultResolvers: wgResolvers,
			wantRoutes:           nil,
		},
		{
			name:                 "wgExit/noRoutes/defaultResolver",
			exitNode:             "wg",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Resolvers: defaultResolvers},
			wantDefaultResolvers: defaultResolvers,
			wantRoutes:           nil,
		},
		{
			name:                 "wgExit/routes/defaultResolver",
			exitNode:             "wg",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(baseRoutes), Resolvers: defaultResolvers},
			wantDefaultResolvers: defaultResolvers,
			wantRoutes:           baseRoutes,
		},
		{
			name:                 "wgExit/routes/noResolver",
			exitNode:             "wg",
			peers:                peers,
			dnsConfig:            &tailcfg.DNSConfig{Routes: stringifyRoutes(baseRoutes)},
			wantDefaultResolvers: wgResolvers,
			wantRoutes:           baseRoutes,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nm := &netmap.NetworkMap{
				Peers: tc.peers,
				DNS:   *tc.dnsConfig,
			}

			prefs := &ipn.Prefs{ExitNodeID: tc.exitNode, CorpDNS: true}
			got := dnsConfigForNetmap(nm, peersMap(tc.peers), prefs.View(), false, t.Logf, "", nil)
			if !resolversEqual(t, got.DefaultResolvers, tc.wantDefaultResolvers) {
				t.Errorf("DefaultResolvers: got %#v, want %#v", got.DefaultResolvers, tc.wantDefaultResolvers)
			}
			if !routesEqual(t, got.Routes, tc.wantRoutes) {
				t.Errorf("Routes: got %#v, want %#v", got.Routes, tc.wantRoutes)
			}
		})
	}
}

func TestProfileMkdirAll(t *testing.T) {
	t.Run("NoVarRoot", func(t *testing.T) {
		b := newTestBackend(t)
		b.SetVarRoot("")

		got, err := b.ProfileMkdirAll(b.CurrentProfile().ID())
		if got != "" || !errors.Is(err, ErrProfileStorageUnavailable) {
			t.Errorf(`ProfileMkdirAll: got %q, %v; want "", %v`, got, err, ErrProfileStorageUnavailable)
		}
	})

	t.Run("InvalidProfileID", func(t *testing.T) {
		b := newTestBackend(t)
		got, err := b.ProfileMkdirAll("")
		if got != "" || !errors.Is(err, errProfileNotFound) {
			t.Errorf("ProfileMkdirAll: got %q, %v; want %q, %v", got, err, "", errProfileNotFound)
		}
	})

	t.Run("ProfileRoot", func(t *testing.T) {
		b := newTestBackend(t)
		want := filepath.Join(b.TailscaleVarRoot(), "profile-data", "id0")

		got, err := b.ProfileMkdirAll(b.CurrentProfile().ID())
		if err != nil || got != want {
			t.Errorf("ProfileMkdirAll: got %q, %v, want %q, nil", got, err, want)
		}
		if fi, err := os.Stat(got); err != nil {
			t.Errorf("Check directory: %v", err)
		} else if !fi.IsDir() {
			t.Errorf("Path %q is not a directory", got)
		}
	})

	t.Run("ProfileSubdir", func(t *testing.T) {
		b := newTestBackend(t)
		want := filepath.Join(b.TailscaleVarRoot(), "profile-data", "id0", "a", "b")

		got, err := b.ProfileMkdirAll(b.CurrentProfile().ID(), "a", "b")
		if err != nil || got != want {
			t.Errorf("ProfileMkdirAll: got %q, %v, want %q, nil", got, err, want)
		}
		if fi, err := os.Stat(got); err != nil {
			t.Errorf("Check directory: %v", err)
		} else if !fi.IsDir() {
			t.Errorf("Path %q is not a directory", got)
		}
	})
}

func TestOfferingAppConnector(t *testing.T) {
	for _, shouldStore := range []bool{false, true} {
		b := newTestBackend(t)
		bus := b.sys.Bus.Get()
		if b.OfferingAppConnector() {
			t.Fatal("unexpected offering app connector")
		}
		b.appConnector = appc.NewAppConnector(appc.Config{
			Logf: t.Logf, EventBus: bus, HasStoredRoutes: shouldStore,
		})
		if !b.OfferingAppConnector() {
			t.Fatal("unexpected not offering app connector")
		}
	}
}

func TestRouteAdvertiser(t *testing.T) {
	b := newTestBackend(t)
	testPrefix := netip.MustParsePrefix("192.0.0.8/32")

	ra := appc.RouteAdvertiser(b)
	must.Do(ra.AdvertiseRoute(testPrefix))

	routes := b.Prefs().AdvertiseRoutes()
	if routes.Len() != 1 || routes.At(0) != testPrefix {
		t.Fatalf("got routes %v, want %v", routes, []netip.Prefix{testPrefix})
	}

	must.Do(ra.UnadvertiseRoute(testPrefix))

	routes = b.Prefs().AdvertiseRoutes()
	if routes.Len() != 0 {
		t.Fatalf("got routes %v, want none", routes)
	}
}

func TestRouterAdvertiserIgnoresContainedRoutes(t *testing.T) {
	b := newTestBackend(t)
	testPrefix := netip.MustParsePrefix("192.0.0.0/24")
	ra := appc.RouteAdvertiser(b)
	must.Do(ra.AdvertiseRoute(testPrefix))

	routes := b.Prefs().AdvertiseRoutes()
	if routes.Len() != 1 || routes.At(0) != testPrefix {
		t.Fatalf("got routes %v, want %v", routes, []netip.Prefix{testPrefix})
	}

	must.Do(ra.AdvertiseRoute(netip.MustParsePrefix("192.0.0.8/32")))

	// the above /32 is not added as it is contained within the /24
	routes = b.Prefs().AdvertiseRoutes()
	if routes.Len() != 1 || routes.At(0) != testPrefix {
		t.Fatalf("got routes %v, want %v", routes, []netip.Prefix{testPrefix})
	}
}

func TestObserveDNSResponse(t *testing.T) {
	for _, shouldStore := range []bool{false, true} {
		b := newTestBackend(t)
		bus := b.sys.Bus.Get()
		w := eventbustest.NewWatcher(t, bus)

		// ensure no error when no app connector is configured
		if err := b.ObserveDNSResponse(dnsResponse("example.com.", "192.0.0.8")); err != nil {
			t.Errorf("ObserveDNSResponse: %v", err)
		}

		rc := &appctest.RouteCollector{}
		a := appc.NewAppConnector(appc.Config{
			Logf:            t.Logf,
			EventBus:        bus,
			RouteAdvertiser: rc,
			HasStoredRoutes: shouldStore,
		})
		a.UpdateDomains([]string{"example.com"})
		a.Wait(t.Context())
		b.appConnector = a

		if err := b.ObserveDNSResponse(dnsResponse("example.com.", "192.0.0.8")); err != nil {
			t.Errorf("ObserveDNSResponse: %v", err)
		}
		a.Wait(t.Context())
		wantRoutes := []netip.Prefix{netip.MustParsePrefix("192.0.0.8/32")}
		if !slices.Equal(rc.Routes(), wantRoutes) {
			t.Fatalf("got routes %v, want %v", rc.Routes(), wantRoutes)
		}

		if err := eventbustest.Expect(w,
			eqUpdate(appctype.RouteUpdate{Advertise: mustPrefix("192.0.0.8/32")}),
		); err != nil {
			t.Error(err)
		}
	}
}

func TestCoveredRouteRangeNoDefault(t *testing.T) {
	tests := []struct {
		existingRoute netip.Prefix
		newRoute      netip.Prefix
		want          bool
	}{
		{
			existingRoute: netip.MustParsePrefix("192.0.0.1/32"),
			newRoute:      netip.MustParsePrefix("192.0.0.1/32"),
			want:          true,
		},
		{
			existingRoute: netip.MustParsePrefix("192.0.0.1/32"),
			newRoute:      netip.MustParsePrefix("192.0.0.2/32"),
			want:          false,
		},
		{
			existingRoute: netip.MustParsePrefix("192.0.0.0/24"),
			newRoute:      netip.MustParsePrefix("192.0.0.1/32"),
			want:          true,
		},
		{
			existingRoute: netip.MustParsePrefix("192.0.0.0/16"),
			newRoute:      netip.MustParsePrefix("192.0.0.0/24"),
			want:          true,
		},
		{
			existingRoute: netip.MustParsePrefix("0.0.0.0/0"),
			newRoute:      netip.MustParsePrefix("192.0.0.0/24"),
			want:          false,
		},
		{
			existingRoute: netip.MustParsePrefix("::/0"),
			newRoute:      netip.MustParsePrefix("2001:db8::/32"),
			want:          false,
		},
	}

	for _, tt := range tests {
		got := coveredRouteRangeNoDefault([]netip.Prefix{tt.existingRoute}, tt.newRoute)
		if got != tt.want {
			t.Errorf("coveredRouteRange(%v, %v) = %v, want %v", tt.existingRoute, tt.newRoute, got, tt.want)
		}
	}
}

func TestReconfigureAppConnector(t *testing.T) {
	b := newTestBackend(t)
	b.reconfigAppConnectorLocked(b.currentNode().Self(), b.pm.prefs)
	if b.appConnector != nil {
		t.Fatal("unexpected app connector")
	}

	b.EditPrefs(&ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			AppConnector: ipn.AppConnectorPrefs{
				Advertise: true,
			},
		},
		AppConnectorSet: true,
	})
	b.reconfigAppConnectorLocked(b.currentNode().Self(), b.pm.prefs)
	if b.appConnector == nil {
		t.Fatal("expected app connector")
	}

	conn25Cfg := `{
		"name": "example",
		"domains": ["example.com"],
		"connectors": ["tag:example"],
		"mode": "magicip"
	}`

	nm := &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			Name: "example.ts.net",
			Tags: []string{"tag:example"},
			CapMap: (tailcfg.NodeCapMap)(map[nodecap.Cap][]tailcfg.RawMessage{
				"tailscale.com/app-connectors": {tailcfg.RawMessage(conn25Cfg)},
			}),
		}).View(),
	}

	b.currentNode().SetNetMap(nm)

	b.reconfigAppConnectorLocked(b.currentNode().Self(), b.pm.prefs)
	b.appConnector.Wait(context.Background())
	if b.appConnector.Domains().Len() != 0 {
		t.Fatalf("expected no configured domains conn25 app")
	}

	appCfg := `{
		"name": "example",
		"domains": ["example.com"],
		"connectors": ["tag:example"]
	}`

	nm = &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			Name: "example.ts.net",
			Tags: []string{"tag:example"},
			CapMap: (tailcfg.NodeCapMap)(map[nodecap.Cap][]tailcfg.RawMessage{
				"tailscale.com/app-connectors": {tailcfg.RawMessage(appCfg)},
			}),
		}).View(),
	}

	b.currentNode().SetNetMap(nm)

	b.reconfigAppConnectorLocked(b.currentNode().Self(), b.pm.prefs)
	b.appConnector.Wait(context.Background())

	want := []string{"example.com"}
	if !slices.Equal(b.appConnector.Domains().AsSlice(), want) {
		t.Fatalf("got domains %v, want %v", b.appConnector.Domains(), want)
	}
	if v, _ := b.hostinfo.AppConnector.Get(); !v {
		t.Fatalf("expected app connector service")
	}

	// disable the connector in order to assert that the service is removed
	b.EditPrefs(&ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			AppConnector: ipn.AppConnectorPrefs{
				Advertise: false,
			},
		},
		AppConnectorSet: true,
	})
	b.reconfigAppConnectorLocked(b.currentNode().Self(), b.pm.prefs)
	if b.appConnector != nil {
		t.Fatal("expected no app connector")
	}
	if v, _ := b.hostinfo.AppConnector.Get(); v {
		t.Fatalf("expected no app connector service")
	}
}

func TestBackfillAppConnectorRoutes(t *testing.T) {
	// Create backend with an empty app connector.
	b := newTestBackend(t)
	// newTestBackend creates a backend with a non-nil netmap,
	// but this test requires a nil netmap.
	// Otherwise, instead of backfilling, [LocalBackend.reconfigAppConnectorLocked]
	// uses the domains and routes from netmap's [appctype.AppConnectorAttr].
	// Additionally, a non-nil netmap makes reconfigAppConnectorLocked
	// asynchronous, resulting in a flaky test.
	// Therefore, we set the netmap to nil to simulate a fresh backend start
	// or a profile switch where the netmap is not yet available.
	b.setNetMapLocked(nil)
	if err := b.Start(ipn.Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.EditPrefs(&ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			AppConnector: ipn.AppConnectorPrefs{Advertise: true},
		},
		AppConnectorSet: true,
	}); err != nil {
		t.Fatal(err)
	}
	b.reconfigAppConnectorLocked(b.currentNode().Self(), b.pm.prefs)

	// Smoke check that AdvertiseRoutes doesn't have the test IP.
	ip := netip.MustParseAddr("1.2.3.4")
	routes := b.Prefs().AdvertiseRoutes().AsSlice()
	if slices.Contains(routes, netip.PrefixFrom(ip, ip.BitLen())) {
		t.Fatalf("AdvertiseRoutes %v on a fresh backend already contains advertised route for %v", routes, ip)
	}

	// Store the test IP in profile data, but not in Prefs.AdvertiseRoutes.
	b.ControlKnobs().AppCStoreRoutes.Store(true)
	if err := b.storeRouteInfo(appctype.RouteInfo{
		Domains: map[string][]netip.Addr{
			"example.com": {ip},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Mimic b.authReconfigure for the app connector bits.
	b.mu.Lock()
	b.reconfigAppConnectorLocked(b.currentNode().Self(), b.pm.prefs)
	b.mu.Unlock()
	b.readvertiseAppConnectorRoutes()

	// Check that Prefs.AdvertiseRoutes got backfilled with routes stored in
	// profile data.
	routes = b.Prefs().AdvertiseRoutes().AsSlice()
	if !slices.Contains(routes, netip.PrefixFrom(ip, ip.BitLen())) {
		t.Fatalf("AdvertiseRoutes %v was not backfilled from stored app connector routes with %v", routes, ip)
	}
}

func resolversEqual(t *testing.T, a, b []*dnstype.Resolver) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		t.Errorf("resolversEqual: a == nil || b == nil : %#v != %#v", a, b)
		return false
	}
	if len(a) != len(b) {
		t.Errorf("resolversEqual: len(a) != len(b) : %#v != %#v", a, b)
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			t.Errorf("resolversEqual: a != b [%d]: %v != %v", i, *a[i], *b[i])
			return false
		}
	}
	return true
}

func routesEqual(t *testing.T, a, b map[dnsname.FQDN][]*dnstype.Resolver) bool {
	if len(a) != len(b) {
		t.Logf("routes: len(a) != len(b): %d != %d", len(a), len(b))
		return false
	}
	for name := range a {
		if !resolversEqual(t, a[name], b[name]) {
			t.Logf("routes: a != b [%s]: %v != %v", name, a[name], b[name])
			return false
		}
	}
	return true
}

// dnsResponse is a test helper that creates a DNS response buffer for the given domain and address
func dnsResponse(domain, address string) []byte {
	addr := netip.MustParseAddr(address)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	b.EnableCompression()
	b.StartAnswers()
	switch addr.BitLen() {
	case 32:
		b.AResource(
			dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName(domain),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   0,
			},
			dnsmessage.AResource{
				A: addr.As4(),
			},
		)
	case 128:
		b.AAAAResource(
			dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName(domain),
				Type:  dnsmessage.TypeAAAA,
				Class: dnsmessage.ClassINET,
				TTL:   0,
			},
			dnsmessage.AAAAResource{
				AAAA: addr.As16(),
			},
		)
	default:
		panic("invalid address length")
	}
	return must.Get(b.Finish())
}

func TestSetExitNodeIDPolicy(t *testing.T) {
	zeroValHostinfoView := new(tailcfg.Hostinfo).View()
	pfx := netip.MustParsePrefix
	tests := []struct {
		name                  string
		exitNodeIPKey         bool
		exitNodeIDKey         bool
		exitNodeID            string
		exitNodeIP            string
		prefs                 *ipn.Prefs
		exitNodeIPWant        string
		exitNodeIDWant        string
		autoExitNodeWant      ipn.ExitNodeExpression
		prefsChanged          bool
		nm                    *netmap.NetworkMap
		lastSuggestedExitNode tailcfg.StableNodeID
	}{
		{
			name:           "exitNodeID-set",
			exitNodeIDKey:  true,
			exitNodeID:     "123",
			exitNodeIDWant: "123",
			prefsChanged:   true,
		},
		{
			name:           "exitNodeID-not-set",
			exitNodeIDKey:  true,
			exitNodeIDWant: "",
			prefsChanged:   false,
		},
		{
			name:           "exitNodeID-set-exitNodeIP-pref-set",
			exitNodeIDKey:  true,
			exitNodeID:     "123",
			prefs:          &ipn.Prefs{ExitNodeIP: netip.MustParseAddr("127.0.0.1")},
			exitNodeIDWant: "123",
			prefsChanged:   true,
		},
		{
			name:           "exitNodeID-not-set-exitNodeIP-set",
			exitNodeIPKey:  true,
			exitNodeIP:     "127.0.0.1",
			prefs:          &ipn.Prefs{ExitNodeIP: netip.MustParseAddr("127.0.0.1")},
			exitNodeIPWant: "127.0.0.1",
			prefsChanged:   false,
		},
		{
			name:           "exitNodeIP-set-existing-pref",
			exitNodeIPKey:  true,
			exitNodeIP:     "127.0.0.1",
			prefs:          &ipn.Prefs{ExitNodeIP: netip.MustParseAddr("127.0.0.1")},
			exitNodeIPWant: "127.0.0.1",
			prefsChanged:   false,
		},
		{
			name:           "existing-prefs-match-policy",
			exitNodeIDKey:  true,
			exitNodeID:     "123",
			prefs:          &ipn.Prefs{ExitNodeID: tailcfg.StableNodeID("123")},
			exitNodeIDWant: "123",
			prefsChanged:   false,
		},
		{
			// ExitNodeIP is set when net map does not have a corresponding node.
			name:           "exitNodeIP-set-no-matching-node",
			exitNodeIPKey:  true,
			prefs:          &ipn.Prefs{ExitNodeIP: netip.MustParseAddr("127.0.0.1")},
			exitNodeIP:     "127.0.0.1",
			exitNodeIPWant: "127.0.0.1",
			prefsChanged:   false,
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Name: "foo.tailnet.",
					Addresses: []netip.Prefix{
						pfx("100.102.103.104/32"),
						pfx("100::123/128"),
					},
				}).View(),
				Peers: []tailcfg.NodeView{
					(&tailcfg.Node{
						ID:   201,
						Name: "a.tailnet",
						Key:  makeNodeKeyFromID(201),
						Addresses: []netip.Prefix{
							pfx("100.0.0.201/32"),
							pfx("100::201/128"),
						},
					}).View(),
					(&tailcfg.Node{
						ID:   202,
						Name: "b.tailnet",
						Key:  makeNodeKeyFromID(202),
						Addresses: []netip.Prefix{
							pfx("100::202/128"),
						},
					}).View(),
				},
			},
		},
		{
			// ExitNodeIP cleared when net map has corresponding node and policy matches prefs.
			name:           "exitNodeIP-cleared-matching-node-policy-matches",
			prefs:          &ipn.Prefs{ExitNodeIP: netip.MustParseAddr("127.0.0.1")},
			exitNodeIPKey:  true,
			exitNodeIP:     "127.0.0.1",
			exitNodeIPWant: "",
			exitNodeIDWant: "123",
			prefsChanged:   true,
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Name: "foo.tailnet.",
					Addresses: []netip.Prefix{
						pfx("100.102.103.104/32"),
						pfx("100::123/128"),
					},
				}).View(),
				Peers: []tailcfg.NodeView{
					(&tailcfg.Node{
						ID:       123,
						Name:     "a.tailnet",
						StableID: tailcfg.StableNodeID("123"),
						Key:      makeNodeKeyFromID(123),
						Addresses: []netip.Prefix{
							pfx("127.0.0.1/32"),
							pfx("100::201/128"),
						},
						Hostinfo: zeroValHostinfoView,
					}).View(),
					(&tailcfg.Node{
						ID:   202,
						Name: "b.tailnet",
						Key:  makeNodeKeyFromID(202),
						Addresses: []netip.Prefix{
							pfx("100::202/128"),
						},
						Hostinfo: zeroValHostinfoView,
					}).View(),
				},
			},
		},
		{
			// ExitNodeIP cleared when net map has corresponding node and no policy is set.
			name:           "exitNodeIP-cleared-matching-node-no-policy",
			prefs:          &ipn.Prefs{ExitNodeIP: netip.MustParseAddr("127.0.0.1")},
			exitNodeIPWant: "",
			exitNodeIDWant: "123",
			prefsChanged:   true,
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Name: "foo.tailnet.",
					Addresses: []netip.Prefix{
						pfx("100.102.103.104/32"),
						pfx("100::123/128"),
					},
				}).View(),
				Peers: []tailcfg.NodeView{
					(&tailcfg.Node{
						ID:       123,
						Name:     "a.tailnet",
						StableID: tailcfg.StableNodeID("123"),
						Key:      makeNodeKeyFromID(123),
						Addresses: []netip.Prefix{
							pfx("127.0.0.1/32"),
							pfx("100::201/128"),
						},
						Hostinfo: zeroValHostinfoView,
					}).View(),
					(&tailcfg.Node{
						ID:   202,
						Name: "b.tailnet",
						Key:  makeNodeKeyFromID(202),
						Addresses: []netip.Prefix{
							pfx("100::202/128"),
						},
						Hostinfo: zeroValHostinfoView,
					}).View(),
				},
			},
		},
		{
			// ExitNodeIP cleared when net map has corresponding node but policy has different exit node IP.
			name:           "exitNodeIP-cleared-matching-node-different-policy-IP",
			exitNodeIPKey:  true,
			prefs:          &ipn.Prefs{ExitNodeIP: netip.MustParseAddr("127.0.0.1")},
			exitNodeIP:     "100.64.5.6",
			exitNodeIPWant: "",
			exitNodeIDWant: "123",
			prefsChanged:   true,
			nm: &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Name: "foo.tailnet.",
					Addresses: []netip.Prefix{
						pfx("100.102.103.104/32"),
						pfx("100::123/128"),
					},
				}).View(),
				Peers: []tailcfg.NodeView{
					(&tailcfg.Node{
						ID:       123,
						Name:     "a.tailnet",
						StableID: tailcfg.StableNodeID("123"),
						Key:      makeNodeKeyFromID(123),
						Addresses: []netip.Prefix{
							pfx("100.64.5.6/32"),
							pfx("100::201/128"),
						},
						Hostinfo: zeroValHostinfoView,
					}).View(),
					(&tailcfg.Node{
						ID:   202,
						Name: "b.tailnet",
						Key:  makeNodeKeyFromID(202),
						Addresses: []netip.Prefix{
							pfx("100::202/128"),
						},
						Hostinfo: zeroValHostinfoView,
					}).View(),
				},
			},
		},
		{
			name:                  "exitNodeID-auto-any-last-suggested-populated",
			exitNodeIDKey:         true,
			exitNodeID:            "auto:any",
			lastSuggestedExitNode: "123",
			exitNodeIDWant:        "123",
			autoExitNodeWant:      "any",
			prefsChanged:          true,
		},
		{
			name:             "exitNodeID-auto-any-last-suggested-not-populated",
			exitNodeIDKey:    true,
			exitNodeID:       "auto:any",
			exitNodeIDWant:   "auto:any",
			autoExitNodeWant: "any",
			prefsChanged:     true,
		},
		{
			name:                  "exitNodeID-auto-foo-last-suggested-populated",
			exitNodeIDKey:         true,
			exitNodeID:            "auto:foo",
			lastSuggestedExitNode: "123",
			exitNodeIDWant:        "123",
			autoExitNodeWant:      "foo",
			prefsChanged:          true,
		},
		{
			name:             "exitNodeID-auto-foo-last-suggested-not-populated",
			exitNodeIDKey:    true,
			exitNodeID:       "auto:foo",
			exitNodeIDWant:   "auto:any", // should be "auto:any" for compatibility with existing clients
			autoExitNodeWant: "foo",
			prefsChanged:     true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var polc policytest.Config
			if test.exitNodeIDKey {
				polc.Set(pkey.ExitNodeID, test.exitNodeID)
			}
			if test.exitNodeIPKey {
				polc.Set(pkey.ExitNodeIP, test.exitNodeIP)
			}
			b := newTestBackend(t, polc)

			if test.nm == nil {
				test.nm = new(netmap.NetworkMap)
			}
			if test.prefs == nil {
				test.prefs = ipn.NewPrefs()
			}
			pm := must.Get(newProfileManager(new(mem.Store), t.Logf, health.NewTracker(eventbustest.NewBus(t))))
			pm.prefs = test.prefs.View()
			b.currentNode().SetNetMap(test.nm)
			b.pm = pm
			b.lastSuggestedExitNode = test.lastSuggestedExitNode
			prefs := b.pm.prefs.AsStruct()
			if changed := b.reconcilePrefsLocked(prefs, new(ipn.Notify)); changed != test.prefsChanged {
				t.Errorf("wanted prefs changed %v, got prefs changed %v", test.prefsChanged, changed)
			}

			// Both [forTest.SetPrefs] and [LocalBackend.EditPrefs]
			// apply syspolicy settings to the current profile's preferences. Therefore,
			// we pass the current, unmodified preferences and expect the effective
			// preferences to change.
			b.ForTest().SetPrefs(pm.CurrentPrefs().AsStruct())

			if got := b.Prefs().ExitNodeID(); got != tailcfg.StableNodeID(test.exitNodeIDWant) {
				t.Errorf("ExitNodeID: got %q; want %q", got, test.exitNodeIDWant)
			}
			if got := b.Prefs().ExitNodeIP(); test.exitNodeIPWant == "" {
				if got.String() != "invalid IP" {
					t.Errorf("ExitNodeIP: got %v want invalid IP", got)
				}
			} else if got.String() != test.exitNodeIPWant {
				t.Errorf("ExitNodeIP: got %q; want %q", got, test.exitNodeIPWant)
			}
			if got := b.Prefs().AutoExitNode(); got != test.autoExitNodeWant {
				t.Errorf("AutoExitNode: got %q; want %q", got, test.autoExitNodeWant)
			}
		})
	}
}

func TestUpdateNetmapDeltaAutoExitNode(t *testing.T) {
	peer1 := makePeer(1, withCap(26), withSuggest(), withOnline(true), withExitRoutes())
	peer2 := makePeer(2, withCap(26), withSuggest(), withOnline(true), withExitRoutes())
	derpMap := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				Nodes: []*tailcfg.DERPNode{
					{
						Name:     "t1",
						RegionID: 1,
					},
				},
			},
			2: {
				Nodes: []*tailcfg.DERPNode{
					{
						Name:     "t2",
						RegionID: 2,
					},
				},
			},
		},
	}
	report := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 10 * time.Millisecond,
			2: 5 * time.Millisecond,
			3: 30 * time.Millisecond,
		},
		PreferredDERP: 2,
	}
	tests := []struct {
		name                  string
		lastSuggestedExitNode tailcfg.StableNodeID
		netmap                *netmap.NetworkMap
		muts                  []*tailcfg.PeerChange
		exitNodeIDWant        tailcfg.StableNodeID
		report                *netcheck.Report
	}{
		{
			// selected auto exit node goes offline
			name: "exit-node-goes-offline",
			// PreferredDERP is 2, and it's also the region with the lowest latency.
			// So, peer2 should be selected as the exit node.
			lastSuggestedExitNode: peer2.StableID(),
			netmap: &netmap.NetworkMap{
				Peers: []tailcfg.NodeView{
					peer1,
					peer2,
				},
				DERPMap: derpMap,
			},
			muts: []*tailcfg.PeerChange{
				{
					NodeID: 1,
					Online: new(true),
				},
				{
					NodeID: 2,
					Online: new(false), // the selected exit node goes offline
				},
			},
			exitNodeIDWant: peer1.StableID(),
			report:         report,
		},
		{
			// other exit node goes offline doesn't change selected auto exit node that's still online
			name:                  "other-node-goes-offline",
			lastSuggestedExitNode: peer2.StableID(),
			netmap: &netmap.NetworkMap{
				Peers: []tailcfg.NodeView{
					peer1,
					peer2,
				},
				DERPMap: derpMap,
			},
			muts: []*tailcfg.PeerChange{
				{
					NodeID: 1,
					Online: new(false), // a different exit node goes offline
				},
				{
					NodeID: 2,
					Online: new(true),
				},
			},
			exitNodeIDWant: peer2.StableID(),
			report:         report,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sys := tsd.NewSystem()
			sys.PolicyClient.Set(policytest.Config{
				pkey.ExitNodeID: "auto:any",
			})
			b := newTestLocalBackendWithSys(t, sys)
			b.currentNode().SetNetMap(tt.netmap)
			b.lastSuggestedExitNode = tt.lastSuggestedExitNode
			b.sys.MagicSock.Get().AddNetcheckReportForTest(derpMap, tt.report, time.Now())
			b.ForTest().SetPrefs(b.pm.CurrentPrefs().AsStruct())

			allDone := make(chan bool, 1)
			defer b.goTracker.AddDoneCallback(func() {
				b.mu.Lock()
				defer b.mu.Unlock()
				if b.goTracker.RunningGoroutines() > 0 {
					return
				}
				select {
				case allDone <- true:
				default:
				}
			})()

			someTime := time.Unix(123, 0)
			muts, ok := netmap.MutationsFromMapResponse(&tailcfg.MapResponse{
				PeersChangedPatch: tt.muts,
			}, someTime)
			if !ok {
				t.Fatal("netmap.MutationsFromMapResponse failed")
			}

			if b.pm.prefs.ExitNodeID() != tt.lastSuggestedExitNode {
				t.Fatalf("did not set exit node ID to last suggested exit node despite auto policy")
			}

			was := b.goTracker.StartedGoroutines()
			got := b.UpdateNetmapDelta(muts)
			if !got {
				t.Error("got false from UpdateNetmapDelta")
			}
			startedGoroutine := b.goTracker.StartedGoroutines() != was

			wantChange := tt.exitNodeIDWant != tt.lastSuggestedExitNode
			if startedGoroutine != wantChange {
				t.Errorf("got startedGoroutine %v, want %v", startedGoroutine, wantChange)
			}
			if startedGoroutine {
				select {
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for goroutine to finish")
				case <-allDone:
				}
			}
			b.mu.Lock()
			gotExitNode := b.pm.prefs.ExitNodeID()
			b.mu.Unlock()
			if gotExitNode != tt.exitNodeIDWant {
				t.Fatalf("exit node ID after UpdateNetmapDelta = %v; want %v", gotExitNode, tt.exitNodeIDWant)
			}
		})
	}
}

func TestAutoExitNodeSetNetInfoCallback(t *testing.T) {
	polc := policytest.Config{
		pkey.ExitNodeID: "auto:any",
	}
	sys := tsd.NewSystem()
	sys.PolicyClient.Set(polc)

	b := newTestLocalBackendWithSys(t, sys)
	hi := hostinfo.New()
	ni := tailcfg.NetInfo{LinkType: "wired"}
	hi.NetInfo = &ni
	b.hostinfo = hi
	k := key.NewMachine()
	var cc *mockControl
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(sys.Bus.Get())
	opts := controlclient.Options{
		ServerURL: "https://example.com",
		GetMachinePrivateKey: func() (key.MachinePrivate, error) {
			return k, nil
		},
		Dialer:       dialer,
		Logf:         b.logf,
		PolicyClient: polc,
	}
	cc = newClient(t, opts)
	b.cc = cc
	peer1 := makePeer(1, withCap(26), withDERP(3), withSuggest(), withExitRoutes())
	peer2 := makePeer(2, withCap(26), withDERP(2), withSuggest(), withExitRoutes())
	selfNode := tailcfg.Node{
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.1.1/32"),
			netip.MustParsePrefix("fe70::1/128"),
		},
		HomeDERP: 2,
	}
	defaultDERPMap := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				Nodes: []*tailcfg.DERPNode{
					{
						Name:     "t1",
						RegionID: 1,
					},
				},
			},
			2: {
				Nodes: []*tailcfg.DERPNode{
					{
						Name:     "t2",
						RegionID: 2,
					},
				},
			},
			3: {
				Nodes: []*tailcfg.DERPNode{
					{
						Name:     "t3",
						RegionID: 3,
					},
				},
			},
		},
	}
	b.currentNode().SetNetMap(&netmap.NetworkMap{
		SelfNode: selfNode.View(),
		Peers: []tailcfg.NodeView{
			peer1,
			peer2,
		},
		DERPMap: defaultDERPMap,
	})
	b.lastSuggestedExitNode = peer1.StableID()
	b.ForTest().SetPrefs(b.pm.CurrentPrefs().AsStruct())
	if eid := b.Prefs().ExitNodeID(); eid != peer1.StableID() {
		t.Errorf("got initial exit node %v, want %v", eid, peer1.StableID())
	}
	b.refreshAutoExitNode = true
	b.sys.MagicSock.Get().AddNetcheckReportForTest(defaultDERPMap, &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 10 * time.Millisecond,
			2: 5 * time.Millisecond,
			3: 30 * time.Millisecond,
		},
		PreferredDERP: 2,
	}, time.Now())
	b.setNetInfo(&ni)
	if eid := b.Prefs().ExitNodeID(); eid != peer2.StableID() {
		t.Errorf("got final exit node %v, want %v", eid, peer2.StableID())
	}
}

// newAutoExitNodeNetInfoTestBackend returns a LocalBackend with a control
// client and a netmap containing two exit node candidates: peer1 in DERP
// region 3 and peer2 in DERP region 2. No netcheck report is installed.
func newAutoExitNodeNetInfoTestBackend(t *testing.T) (b *LocalBackend, ni *tailcfg.NetInfo, derpMap *tailcfg.DERPMap, peer1, peer2 tailcfg.NodeView) {
	t.Helper()
	sys := tsd.NewSystem()
	b = newTestLocalBackendWithSys(t, sys)
	hi := hostinfo.New()
	ni = &tailcfg.NetInfo{LinkType: "wired"}
	hi.NetInfo = ni
	b.hostinfo = hi
	k := key.NewMachine()
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(sys.Bus.Get())
	b.cc = newClient(t, controlclient.Options{
		ServerURL:            "https://example.com",
		GetMachinePrivateKey: func() (key.MachinePrivate, error) { return k, nil },
		Dialer:               dialer,
		Logf:                 b.logf,
	})
	peer1 = makePeer(1, withCap(26), withDERP(3), withSuggest(), withExitRoutes())
	peer2 = makePeer(2, withCap(26), withDERP(2), withSuggest(), withExitRoutes())
	selfNode := tailcfg.Node{
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.1.1/32")},
		HomeDERP:  2,
	}
	derpMap = &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		2: {Nodes: []*tailcfg.DERPNode{{Name: "t2", RegionID: 2}}},
		3: {Nodes: []*tailcfg.DERPNode{{Name: "t3", RegionID: 3}}},
	}}
	b.currentNode().SetNetMap(&netmap.NetworkMap{
		SelfNode: selfNode.View(),
		Peers:    []tailcfg.NodeView{peer1, peer2},
		DERPMap:  derpMap,
	})
	return b, ni, derpMap, peer1, peer2
}

// TestAutoExitNodeResolvesOnFirstNetcheckReport checks that an auto exit node
// left unresolved because no netcheck report existed yet is resolved when the
// first report arrives, without a link change.
//
// See tailscale/tailscale#18199.
func TestAutoExitNodeResolvesOnFirstNetcheckReport(t *testing.T) {
	b, ni, derpMap, _, peer2 := newAutoExitNodeNetInfoTestBackend(t)

	prefs := b.pm.CurrentPrefs().AsStruct()
	prefs.AutoExitNode = ipn.AnyExitNode
	b.ForTest().SetPrefs(prefs)
	if eid := b.Prefs().ExitNodeID(); eid != ipn.UnresolvedExitNodeID {
		t.Fatalf("before netcheck report: got exit node %q, want %q", eid, ipn.UnresolvedExitNodeID)
	}

	b.sys.MagicSock.Get().AddNetcheckReportForTest(derpMap, &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			2: 5 * time.Millisecond,
			3: 30 * time.Millisecond,
		},
		PreferredDERP: 2,
	}, time.Now())
	b.setNetInfo(ni)
	if eid := b.Prefs().ExitNodeID(); eid != peer2.StableID() {
		t.Errorf("after netcheck report: got exit node %q, want %q", eid, peer2.StableID())
	}
}

// TestAutoExitNodeSetNetInfoKeepsResolvedNode checks that a new netcheck
// report alone does not move an already resolved auto exit node. Only a link
// change (b.refreshAutoExitNode) may do that.
func TestAutoExitNodeSetNetInfoKeepsResolvedNode(t *testing.T) {
	b, ni, derpMap, peer1, _ := newAutoExitNodeNetInfoTestBackend(t)

	b.lastSuggestedExitNode = peer1.StableID()
	prefs := b.pm.CurrentPrefs().AsStruct()
	prefs.AutoExitNode = ipn.AnyExitNode
	b.ForTest().SetPrefs(prefs)
	if eid := b.Prefs().ExitNodeID(); eid != peer1.StableID() {
		t.Fatalf("got initial exit node %q, want %q", eid, peer1.StableID())
	}

	// The report prefers region 2, where peer2 lives, but peer1 must stay.
	b.sys.MagicSock.Get().AddNetcheckReportForTest(derpMap, &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			2: 5 * time.Millisecond,
			3: 30 * time.Millisecond,
		},
		PreferredDERP: 2,
	}, time.Now())
	b.setNetInfo(ni)
	if eid := b.Prefs().ExitNodeID(); eid != peer1.StableID() {
		t.Errorf("after netcheck report: got exit node %q, want %q", eid, peer1.StableID())
	}
}

func TestSetControlClientStatusAutoExitNode(t *testing.T) {
	peer1 := makePeer(1, withCap(26), withSuggest(), withExitRoutes(), withOnline(true), withNodeKey())
	peer2 := makePeer(2, withCap(26), withSuggest(), withExitRoutes(), withOnline(true), withNodeKey())
	derpMap := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				Nodes: []*tailcfg.DERPNode{
					{
						Name:     "t1",
						RegionID: 1,
					},
				},
			},
			2: {
				Nodes: []*tailcfg.DERPNode{
					{
						Name:     "t2",
						RegionID: 2,
					},
				},
			},
		},
	}
	report := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 10 * time.Millisecond,
			2: 5 * time.Millisecond,
			3: 30 * time.Millisecond,
		},
		PreferredDERP: 1,
	}
	nm := &netmap.NetworkMap{
		Peers: []tailcfg.NodeView{
			peer1,
			peer2,
		},
		DERPMap: derpMap,
	}

	polc := policytest.Config{
		pkey.ExitNodeID: "auto:any",
	}
	sys := tsd.NewSystem()
	sys.PolicyClient.Set(polc)

	b := newTestLocalBackendWithSys(t, sys)
	b.currentNode().SetNetMap(nm)
	// Peer 2 should be the initial exit node, as it's better than peer 1
	// in terms of latency and DERP region.
	b.lastSuggestedExitNode = peer2.StableID()
	b.sys.MagicSock.Get().AddNetcheckReportForTest(derpMap, report, time.Now())
	b.ForTest().SetPrefs(b.pm.CurrentPrefs().AsStruct())
	offlinePeer2 := makePeer(2, withCap(26), withSuggest(), withExitRoutes(), withOnline(false), withNodeKey())
	updatedNetmap := &netmap.NetworkMap{
		Peers: []tailcfg.NodeView{
			peer1,
			offlinePeer2,
		},
		DERPMap: derpMap,
	}
	b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: updatedNetmap})
	// But now that peer 2 is offline, we should switch to peer 1.
	wantExitNode := peer1.StableID()
	gotExitNode := b.Prefs().ExitNodeID()
	if gotExitNode != wantExitNode {
		t.Errorf("did not switch exit nodes despite auto exit node going offline: got %q; want %q", gotExitNode, wantExitNode)
	}
}

func TestApplySysPolicy(t *testing.T) {
	tests := []struct {
		name           string
		prefs          ipn.Prefs
		wantPrefs      ipn.Prefs
		wantAnyChange  bool
		stringPolicies map[pkey.Key]string
	}{
		{
			name: "empty-prefs-no-policies",
		},
		{
			name: "prefs-set-no-policies",
			prefs: ipn.Prefs{
				ControlURL:             "1",
				ShieldsUp:              true,
				ForceDaemon:            true,
				ExitNodeAllowLANAccess: true,
				CorpDNS:                true,
				RouteAll:               true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:             "1",
				ShieldsUp:              true,
				ForceDaemon:            true,
				ExitNodeAllowLANAccess: true,
				CorpDNS:                true,
				RouteAll:               true,
			},
		},
		{
			name: "empty-prefs-with-policies",
			wantPrefs: ipn.Prefs{
				ControlURL:             "1",
				ShieldsUp:              true,
				ForceDaemon:            true,
				ExitNodeAllowLANAccess: true,
				CorpDNS:                true,
				RouteAll:               true,
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.ControlURL:                "1",
				pkey.EnableIncomingConnections: "never",
				pkey.EnableServerMode:          "always",
				pkey.ExitNodeAllowLANAccess:    "always",
				pkey.EnableTailscaleDNS:        "always",
				pkey.EnableTailscaleSubnets:    "always",
			},
		},
		{
			name: "prefs-set-matching-policies",
			prefs: ipn.Prefs{
				ControlURL:  "1",
				ShieldsUp:   true,
				ForceDaemon: true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:  "1",
				ShieldsUp:   true,
				ForceDaemon: true,
			},
			stringPolicies: map[pkey.Key]string{
				pkey.ControlURL:                "1",
				pkey.EnableIncomingConnections: "never",
				pkey.EnableServerMode:          "always",
				pkey.ExitNodeAllowLANAccess:    "never",
				pkey.EnableTailscaleDNS:        "never",
				pkey.EnableTailscaleSubnets:    "never",
			},
		},
		{
			name: "prefs-set-conflicting-policies",
			prefs: ipn.Prefs{
				ControlURL:             "1",
				ShieldsUp:              true,
				ForceDaemon:            true,
				ExitNodeAllowLANAccess: false,
				CorpDNS:                true,
				RouteAll:               false,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:             "2",
				ShieldsUp:              false,
				ForceDaemon:            false,
				ExitNodeAllowLANAccess: true,
				CorpDNS:                false,
				RouteAll:               true,
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.ControlURL:                "2",
				pkey.EnableIncomingConnections: "always",
				pkey.EnableServerMode:          "never",
				pkey.ExitNodeAllowLANAccess:    "always",
				pkey.EnableTailscaleDNS:        "never",
				pkey.EnableTailscaleSubnets:    "always",
			},
		},
		{
			name: "prefs-set-neutral-policies",
			prefs: ipn.Prefs{
				ControlURL:             "1",
				ShieldsUp:              true,
				ForceDaemon:            true,
				ExitNodeAllowLANAccess: false,
				CorpDNS:                true,
				RouteAll:               true,
			},
			wantPrefs: ipn.Prefs{
				ControlURL:             "1",
				ShieldsUp:              true,
				ForceDaemon:            true,
				ExitNodeAllowLANAccess: false,
				CorpDNS:                true,
				RouteAll:               true,
			},
			stringPolicies: map[pkey.Key]string{
				pkey.EnableIncomingConnections: "user-decides",
				pkey.EnableServerMode:          "user-decides",
				pkey.ExitNodeAllowLANAccess:    "user-decides",
				pkey.EnableTailscaleDNS:        "user-decides",
				pkey.EnableTailscaleSubnets:    "user-decides",
			},
		},
		{
			name: "ControlURL",
			wantPrefs: ipn.Prefs{
				ControlURL: "set",
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.ControlURL: "set",
			},
		},
		{
			name: "Tailnet",
			wantPrefs: ipn.Prefs{
				Tailnet: "required:tn123",
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.Tailnet: "required:tn123",
			},
		},
		{
			// The value is passed through verbatim, including a comma-separated
			// list and a single leading "required:" prefix governing the set.
			name: "Tailnet-comma-separated-required",
			wantPrefs: ipn.Prefs{
				Tailnet: "required:tn123,tn456",
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.Tailnet: "required:tn123,tn456",
			},
		},
		{
			// A comma-separated list without the prefix is a recommendation
			// over the set, again passed through unchanged.
			name: "Tailnet-comma-separated-recommended",
			wantPrefs: ipn.Prefs{
				Tailnet: "tn123,tn456",
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.Tailnet: "tn123,tn456",
			},
		},
		{
			name: "Tailnet-overrides-prefs",
			prefs: ipn.Prefs{
				Tailnet: "tn123",
			},
			wantPrefs: ipn.Prefs{
				Tailnet: "required:tn456",
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.Tailnet: "required:tn456",
			},
		},
		{
			name: "enable-apply-keeps-check",
			prefs: ipn.Prefs{
				AutoUpdate: ipn.AutoUpdatePrefs{
					Check: true,
					Apply: opt.NewBool(false),
				},
			},
			wantPrefs: ipn.Prefs{
				AutoUpdate: ipn.AutoUpdatePrefs{
					Check: true,
					Apply: opt.NewBool(true),
				},
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.ApplyUpdates: "always",
			},
		},
		{
			name: "disable-apply-keeps-check",
			prefs: ipn.Prefs{
				AutoUpdate: ipn.AutoUpdatePrefs{
					Check: true,
					Apply: opt.NewBool(true),
				},
			},
			wantPrefs: ipn.Prefs{
				AutoUpdate: ipn.AutoUpdatePrefs{
					Check: true,
					Apply: opt.NewBool(false),
				},
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.ApplyUpdates: "never",
			},
		},
		{
			name: "enable-check-keeps-apply",
			prefs: ipn.Prefs{
				AutoUpdate: ipn.AutoUpdatePrefs{
					Check: false,
					Apply: opt.NewBool(true),
				},
			},
			wantPrefs: ipn.Prefs{
				AutoUpdate: ipn.AutoUpdatePrefs{
					Check: true,
					Apply: opt.NewBool(true),
				},
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.CheckUpdates: "always",
			},
		},
		{
			name: "disable-check-keeps-apply",
			prefs: ipn.Prefs{
				AutoUpdate: ipn.AutoUpdatePrefs{
					Check: true,
					Apply: opt.NewBool(true),
				},
			},
			wantPrefs: ipn.Prefs{
				AutoUpdate: ipn.AutoUpdatePrefs{
					Check: false,
					Apply: opt.NewBool(true),
				},
			},
			wantAnyChange: true,
			stringPolicies: map[pkey.Key]string{
				pkey.CheckUpdates: "never",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var polc policytest.Config
			for k, v := range tt.stringPolicies {
				polc.Set(k, v)
			}

			t.Run("unit", func(t *testing.T) {
				prefs := tt.prefs.Clone()

				sys := tsd.NewSystem()
				sys.PolicyClient.Set(polc)

				lb := newTestLocalBackendWithSys(t, sys)
				gotAnyChange := lb.applySysPolicyLocked(prefs)

				if gotAnyChange && prefs.Equals(&tt.prefs) {
					t.Errorf("anyChange but prefs is unchanged: %v", prefs.Pretty())
				}
				if !gotAnyChange && !prefs.Equals(&tt.prefs) {
					t.Errorf("!anyChange but prefs changed from %v to %v", tt.prefs.Pretty(), prefs.Pretty())
				}
				if gotAnyChange != tt.wantAnyChange {
					t.Errorf("anyChange=%v, want %v", gotAnyChange, tt.wantAnyChange)
				}
				if !prefs.Equals(&tt.wantPrefs) {
					t.Errorf("prefs=%v, want %v", prefs.Pretty(), tt.wantPrefs.Pretty())
				}
			})

			t.Run("status-update", func(t *testing.T) {
				// Profile manager fills in blank ControlURL but it's not set
				// in most test cases to avoid cluttering them, so adjust for
				// that.
				usePrefs := tt.prefs.Clone()
				if usePrefs.ControlURL == "" {
					usePrefs.ControlURL = ipn.DefaultControlURL
				}
				wantPrefs := tt.wantPrefs.Clone()
				if wantPrefs.ControlURL == "" {
					wantPrefs.ControlURL = ipn.DefaultControlURL
				}

				pm := must.Get(newProfileManager(new(mem.Store), t.Logf, health.NewTracker(eventbustest.NewBus(t))))
				pm.prefs = usePrefs.View()

				b := newTestBackend(t, polc)
				b.mu.Lock()
				b.pm = pm
				b.mu.Unlock()

				b.SetControlClientStatus(b.cc, controlclient.Status{})
				if !b.Prefs().Equals(wantPrefs.View()) {
					t.Errorf("prefs=%v, want %v", b.Prefs().Pretty(), wantPrefs.Pretty())
				}
			})
		})
	}
}

func TestPreferencePolicyInfo(t *testing.T) {
	tests := []struct {
		name         string
		initialValue bool
		wantValue    bool
		wantChange   bool
		policyValue  string
		policyError  error
	}{
		{
			name:         "force-enable-modify",
			initialValue: false,
			wantValue:    true,
			wantChange:   true,
			policyValue:  "always",
		},
		{
			name:         "force-enable-unchanged",
			initialValue: true,
			wantValue:    true,
			policyValue:  "always",
		},
		{
			name:         "force-disable-modify",
			initialValue: true,
			wantValue:    false,
			wantChange:   true,
			policyValue:  "never",
		},
		{
			name:         "force-disable-unchanged",
			initialValue: false,
			wantValue:    false,
			policyValue:  "never",
		},
		{
			name:         "unforced-enabled",
			initialValue: true,
			wantValue:    true,
			policyValue:  "user-decides",
		},
		{
			name:         "unforced-disabled",
			initialValue: false,
			wantValue:    false,
			policyValue:  "user-decides",
		},
		{
			name:         "blank-enabled",
			initialValue: true,
			wantValue:    true,
			policyValue:  "",
		},
		{
			name:         "blank-disabled",
			initialValue: false,
			wantValue:    false,
			policyValue:  "",
		},
		{
			name:         "unset-enabled",
			initialValue: true,
			wantValue:    true,
			policyError:  syspolicy.ErrNoSuchKey,
		},
		{
			name:         "unset-disabled",
			initialValue: false,
			wantValue:    false,
			policyError:  syspolicy.ErrNoSuchKey,
		},
		{
			name:         "error-enabled",
			initialValue: true,
			wantValue:    true,
			policyError:  errors.New("test error"),
		},
		{
			name:         "error-disabled",
			initialValue: false,
			wantValue:    false,
			policyError:  errors.New("test error"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, pp := range preferencePolicies {
				t.Run(string(pp.key), func(t *testing.T) {
					t.Parallel()

					var polc policytest.Config
					if tt.policyError != nil {
						polc.Set(pp.key, tt.policyError)
					} else {
						polc.Set(pp.key, tt.policyValue)
					}

					prefs := defaultPrefs.AsStruct()
					pp.set(prefs, tt.initialValue)

					bus := eventbustest.NewBus(t)
					sys := tsd.NewSystemWithBus(bus)
					sys.PolicyClient.Set(polc)

					lb := newTestLocalBackendWithSys(t, sys)
					gotAnyChange := lb.applySysPolicyLocked(prefs)

					if gotAnyChange != tt.wantChange {
						t.Errorf("anyChange=%v, want %v", gotAnyChange, tt.wantChange)
					}
					got := pp.get(prefs.View())
					if got != tt.wantValue {
						t.Errorf("pref=%v, want %v", got, tt.wantValue)
					}
				})
			}
		})
	}
}

func TestOnTailnetDefaultAutoUpdate(t *testing.T) {
	tests := []struct {
		before, after  opt.Bool
		container      opt.Bool
		tailnetDefault bool
	}{
		{
			before:         opt.Bool(""),
			tailnetDefault: true,
			after:          opt.NewBool(true),
		},
		{
			before:         opt.Bool(""),
			tailnetDefault: false,
			after:          opt.NewBool(false),
		},
		{
			before:         opt.Bool("unset"),
			tailnetDefault: true,
			after:          opt.NewBool(true),
		},
		{
			before:         opt.Bool("unset"),
			tailnetDefault: false,
			after:          opt.NewBool(false),
		},
		{
			before:         opt.NewBool(false),
			tailnetDefault: true,
			after:          opt.NewBool(false),
		},
		{
			before:         opt.NewBool(true),
			tailnetDefault: false,
			after:          opt.NewBool(true),
		},
		{
			before:         opt.Bool(""),
			container:      opt.NewBool(true),
			tailnetDefault: true,
			after:          opt.Bool(""),
		},
		{
			before:         opt.NewBool(false),
			container:      opt.NewBool(true),
			tailnetDefault: true,
			after:          opt.NewBool(false),
		},
		{
			before:         opt.NewBool(true),
			container:      opt.NewBool(true),
			tailnetDefault: false,
			after:          opt.NewBool(true),
		},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("before=%s,after=%s", tt.before, tt.after), func(t *testing.T) {
			b := newTestBackend(t)
			b.hostinfo = hostinfo.New()
			b.hostinfo.Container = tt.container
			p := ipn.NewPrefs()
			p.AutoUpdate.Apply = tt.before
			if err := b.pm.setPrefsNoPermCheck(p.View()); err != nil {
				t.Fatal(err)
			}
			b.onTailnetDefaultAutoUpdate(tt.tailnetDefault)
			want := tt.after
			// On platforms that don't support auto-update we can never
			// transition to auto-updates being enabled. The value should
			// remain unchanged after onTailnetDefaultAutoUpdate.
			if !feature.CanAutoUpdate() {
				want = tt.before
			}
			if got := b.pm.CurrentPrefs().AutoUpdate().Apply; got != want {
				t.Errorf("got: %q, want %q", got, want)
			}
		})
	}
}

func TestTCPHandlerForDst(t *testing.T) {
	b := newTestBackend(t)
	tests := []struct {
		name      string
		desc      string
		dst       string
		intercept bool
	}{
		{
			name:      "100_100_100_100-port80",
			desc:      "intercept port 80 (Web UI) on quad100 IPv4",
			dst:       "100.100.100.100:80",
			intercept: true,
		},
		{
			name:      "fd7a-115c-a1e0--53-port80",
			desc:      "intercept port 80 (Web UI) on quad100 IPv6",
			dst:       "[fd7a:115c:a1e0::53]:80",
			intercept: true,
		},
		{
			name:      "100_100_103_100-port80",
			desc:      "don't intercept port 80 on local ip",
			dst:       "100.100.103.100:80",
			intercept: false,
		},
		{
			name:      "fd7a-115c-a1e0--53-port8080",
			desc:      "intercept port 8080 (Taildrive) on quad100 IPv4",
			dst:       "[fd7a:115c:a1e0::53]:8080",
			intercept: true,
		},
		{
			name:      "100_100_103_100-port8080",
			desc:      "don't intercept port 8080 on local ip",
			dst:       "100.100.103.100:8080",
			intercept: false,
		},
		{
			name:      "100_100_100_100-port9080",
			desc:      "don't intercept port 9080 on quad100 IPv4",
			dst:       "100.100.100.100:9080",
			intercept: false,
		},
		{
			name:      "fd7a-115c-a1e0--53-port9080",
			desc:      "don't intercept port 9080 on quad100 IPv6",
			dst:       "[fd7a:115c:a1e0::53]:9080",
			intercept: false,
		},
		{
			name:      "100_100_103_100-port9080",
			desc:      "don't intercept port 9080 on local ip",
			dst:       "100.100.103.100:9080",
			intercept: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Log(tt.desc)
			src := netip.MustParseAddrPort("100.100.102.100:51234")
			h, _ := b.TCPHandlerForDst(src, netip.MustParseAddrPort(tt.dst))
			if !tt.intercept && h != nil {
				t.Error("intercepted traffic we shouldn't have")
			} else if tt.intercept && h == nil {
				t.Error("failed to intercept traffic we should have")
			}
		})
	}
}

func TestTCPHandlerForDstWithVIPService(t *testing.T) {
	b := newTestBackend(t)
	svcIPMap := tailcfg.ServiceIPMappings{
		"svc:foo": []netip.Addr{
			netip.MustParseAddr("100.101.101.101"),
			netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:6565:6565"),
		},
		"svc:bar": []netip.Addr{
			netip.MustParseAddr("100.99.99.99"),
			netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:626b:628b"),
		},
		"svc:baz": []netip.Addr{
			netip.MustParseAddr("100.133.133.133"),
			netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:8585:8585"),
		},
	}
	svcIPMapJSON, err := json.Marshal(svcIPMap)
	if err != nil {
		t.Fatal(err)
	}
	b.setNetMapLocked(
		&netmap.NetworkMap{
			SelfNode: (&tailcfg.Node{
				Name: "example.ts.net",
				CapMap: tailcfg.NodeCapMap{
					nodecap.ServiceHost: []tailcfg.RawMessage{tailcfg.RawMessage(svcIPMapJSON)},
				},
			}).View(),
			UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
				tailcfg.UserID(1): (&tailcfg.UserProfile{
					LoginName:     "someone@example.com",
					DisplayName:   "Some One",
					ProfilePicURL: "https://example.com/photo.jpg",
				}).View(),
			},
		},
	)

	err = b.setServeConfigLocked(
		&ipn.ServeConfig{
			Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
				"svc:foo": {
					TCP: map[uint16]*ipn.TCPPortHandler{
						882: {HTTP: true},
						883: {HTTPS: true},
					},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.example.ts.net:882": {
							Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://127.0.0.1:3000"},
							},
						},
						"foo.example.ts.net:883": {
							Handlers: map[string]*ipn.HTTPHandler{
								"/": {Text: "test"},
							},
						},
					},
				},
				"svc:bar": {
					TCP: map[uint16]*ipn.TCPPortHandler{
						990: {TCPForward: "127.0.0.1:8443"},
						991: {TCPForward: "127.0.0.1:5432", TerminateTLS: "bar.test.ts.net"},
					},
				},
				"svc:qux": {
					TCP: map[uint16]*ipn.TCPPortHandler{
						600: {HTTPS: true},
					},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"qux.example.ts.net:600": {
							Handlers: map[string]*ipn.HTTPHandler{
								"/": {Text: "qux"},
							},
						},
					},
				},
			},
		},
		"",
	)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		desc      string
		dst       string
		intercept bool
	}{
		{
			name:      "100_100_100_100-port80",
			desc:      "intercept port 80 (Web UI) on quad100 IPv4",
			dst:       "100.100.100.100:80",
			intercept: true,
		},
		{
			name:      "fd7a-115c-a1e0--53-port80",
			desc:      "intercept port 80 (Web UI) on quad100 IPv6",
			dst:       "[fd7a:115c:a1e0::53]:80",
			intercept: true,
		},
		{
			name:      "100_100_103_100-port80",
			desc:      "don't intercept port 80 on local ip",
			dst:       "100.100.103.100:80",
			intercept: false,
		},
		{
			name:      "100_100_100_100-port8080",
			desc:      "intercept port 8080 (Taildrive) on quad100 IPv4",
			dst:       "100.100.100.100:8080",
			intercept: true,
		},
		{
			name:      "fd7a-115c-a1e0--53-port8080",
			desc:      "intercept port 8080 (Taildrive) on quad100 IPv6",
			dst:       "[fd7a:115c:a1e0::53]:8080",
			intercept: true,
		},
		{
			name:      "100_100_103_100-port8080",
			desc:      "don't intercept port 8080 on local ip",
			dst:       "100.100.103.100:8080",
			intercept: false,
		},
		{
			name:      "100_100_100_100-port9080",
			desc:      "don't intercept port 9080 on quad100 IPv4",
			dst:       "100.100.100.100:9080",
			intercept: false,
		},
		{
			name:      "fd7a-115c-a1e0--53-port9080",
			desc:      "don't intercept port 9080 on quad100 IPv6",
			dst:       "[fd7a:115c:a1e0::53]:9080",
			intercept: false,
		},
		{
			name:      "100_100_103_100-port9080",
			desc:      "don't intercept port 9080 on local ip",
			dst:       "100.100.103.100:9080",
			intercept: false,
		},
		// VIP service destinations
		{
			name:      "100_101_101_101-port882",
			desc:      "intercept port 882 (HTTP) on service foo IPv4",
			dst:       "100.101.101.101:882",
			intercept: true,
		},
		{
			name:      "fd7a-115c-a1e0-ab12-4843-cd96-6565-6565-port882",
			desc:      "intercept port 882 (HTTP) on service foo IPv6",
			dst:       "[fd7a:115c:a1e0:ab12:4843:cd96:6565:6565]:882",
			intercept: true,
		},
		{
			name:      "100_101_101_101-port883",
			desc:      "intercept port 883 (HTTPS) on service foo IPv4",
			dst:       "100.101.101.101:883",
			intercept: true,
		},
		{
			name:      "fd7a-115c-a1e0-ab12-4843-cd96-6565-6565-port883",
			desc:      "intercept port 883 (HTTPS) on service foo IPv6",
			dst:       "[fd7a:115c:a1e0:ab12:4843:cd96:6565:6565]:883",
			intercept: true,
		},
		{
			name:      "100_99_99_99-port990",
			desc:      "intercept port 990 (TCPForward) on service bar IPv4",
			dst:       "100.99.99.99:990",
			intercept: true,
		},
		{
			name:      "fd7a-115c-a1e0-ab12-4843-cd96-626b-628b-port990",
			desc:      "intercept port 990 (TCPForward) on service bar IPv6",
			dst:       "[fd7a:115c:a1e0:ab12:4843:cd96:626b:628b]:990",
			intercept: true,
		},
		{
			name:      "100_99_99_99-port990-terminateTLS",
			desc:      "intercept port 991 (TCPForward with TerminateTLS) on service bar IPv4",
			dst:       "100.99.99.99:990",
			intercept: true,
		},
		{
			name:      "fd7a-115c-a1e0-ab12-4843-cd96-626b-628b-port990-terminateTLS",
			desc:      "intercept port 991 (TCPForward with TerminateTLS) on service bar IPv6",
			dst:       "[fd7a:115c:a1e0:ab12:4843:cd96:626b:628b]:990",
			intercept: true,
		},
		{
			name:      "100_101_101_101-port4444",
			desc:      "don't intercept port 4444 on service foo IPv4",
			dst:       "100.101.101.101:4444",
			intercept: false,
		},
		{
			name:      "fd7a-115c-a1e0-ab12-4843-cd96-6565-6565-port4444",
			desc:      "don't intercept port 4444 on service foo IPv6",
			dst:       "[fd7a:115c:a1e0:ab12:4843:cd96:6565:6565]:4444",
			intercept: false,
		},
		{
			name:      "100_22_22_22-port883",
			desc:      "don't intercept port 600 on unknown service IPv4",
			dst:       "100.22.22.22:883",
			intercept: false,
		},
		{
			name:      "fd7a-115c-a1e0-ab12-4843-cd96-626b-628b-port883",
			desc:      "don't intercept port 600 on unknown service IPv6",
			dst:       "[fd7a:115c:a1e0:ab12:4843:cd96:626b:628b]:883",
			intercept: false,
		},
		{
			name:      "100_133_133_133-port600",
			desc:      "don't intercept port 600 (HTTPS) on service baz IPv4",
			dst:       "100.133.133.133:600",
			intercept: false,
		},
		{
			name:      "fd7a-115c-a1e0-ab12-4843-cd96-8585-8585-port600",
			desc:      "don't intercept port 600 (HTTPS) on service baz IPv6",
			dst:       "[fd7a:115c:a1e0:ab12:4843:cd96:8585:8585]:600",
			intercept: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Log(tt.desc)
			src := netip.MustParseAddrPort("100.100.102.100:51234")
			h, _ := b.TCPHandlerForDst(src, netip.MustParseAddrPort(tt.dst))
			if !tt.intercept && h != nil {
				t.Error("intercepted traffic we shouldn't have")
			} else if tt.intercept && h == nil {
				t.Error("failed to intercept traffic we should have")
			}
		})
	}
}

func TestDriveManageShares(t *testing.T) {
	tests := []struct {
		name     string
		disabled bool
		existing []*drive.Share
		add      *drive.Share
		remove   string
		rename   [2]string
		expect   any
	}{
		{
			name: "append",
			existing: []*drive.Share{
				{Name: "b"},
				{Name: "d"},
			},
			add: &drive.Share{Name: "  E  "},
			expect: []*drive.Share{
				{Name: "b"},
				{Name: "d"},
				{Name: "e"},
			},
		},
		{
			name: "prepend",
			existing: []*drive.Share{
				{Name: "b"},
				{Name: "d"},
			},
			add: &drive.Share{Name: "  A  "},
			expect: []*drive.Share{
				{Name: "a"},
				{Name: "b"},
				{Name: "d"},
			},
		},
		{
			name: "insert",
			existing: []*drive.Share{
				{Name: "b"},
				{Name: "d"},
			},
			add: &drive.Share{Name: "  C  "},
			expect: []*drive.Share{
				{Name: "b"},
				{Name: "c"},
				{Name: "d"},
			},
		},
		{
			name: "replace",
			existing: []*drive.Share{
				{Name: "b", Path: "i"},
				{Name: "d"},
			},
			add: &drive.Share{Name: "  B  ", Path: "ii"},
			expect: []*drive.Share{
				{Name: "b", Path: "ii"},
				{Name: "d"},
			},
		},
		{
			name:   "add_bad_name",
			add:    &drive.Share{Name: "$"},
			expect: drive.ErrInvalidShareName,
		},
		{
			name:     "add_disabled",
			disabled: true,
			add:      &drive.Share{Name: "a"},
			expect:   drive.ErrDriveNotEnabled,
		},
		{
			name: "remove",
			existing: []*drive.Share{
				{Name: "a"},
				{Name: "b"},
				{Name: "c"},
			},
			remove: "b",
			expect: []*drive.Share{
				{Name: "a"},
				{Name: "c"},
			},
		},
		{
			name: "remove_non_existing",
			existing: []*drive.Share{
				{Name: "a"},
				{Name: "b"},
				{Name: "c"},
			},
			remove: "D",
			expect: os.ErrNotExist,
		},
		{
			name:     "remove_disabled",
			disabled: true,
			remove:   "b",
			expect:   drive.ErrDriveNotEnabled,
		},
		{
			name: "rename",
			existing: []*drive.Share{
				{Name: "a"},
				{Name: "b"},
			},
			rename: [2]string{"a", "  C  "},
			expect: []*drive.Share{
				{Name: "b"},
				{Name: "c"},
			},
		},
		{
			name: "rename_not_exist",
			existing: []*drive.Share{
				{Name: "a"},
				{Name: "b"},
			},
			rename: [2]string{"d", "c"},
			expect: os.ErrNotExist,
		},
		{
			name: "rename_exists",
			existing: []*drive.Share{
				{Name: "a"},
				{Name: "b"},
			},
			rename: [2]string{"a", "b"},
			expect: os.ErrExist,
		},
		{
			name:   "rename_bad_name",
			rename: [2]string{"a", "$"},
			expect: drive.ErrInvalidShareName,
		},
		{
			name:     "rename_disabled",
			disabled: true,
			rename:   [2]string{"a", "c"},
			expect:   drive.ErrDriveNotEnabled,
		},
	}

	drive.DisallowShareAs = true
	t.Cleanup(func() {
		drive.DisallowShareAs = false
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newTestBackend(t)
			b.mu.Lock()
			if tt.existing != nil {
				b.driveSetSharesLocked(tt.existing)
			}
			if !tt.disabled {
				nm := new(*b.currentNode().NetMap())
				self := nm.SelfNode.AsStruct()
				self.CapMap = tailcfg.NodeCapMap{nodecap.TaildriveShare: nil}
				nm.SelfNode = self.View()
				b.currentNode().SetNetMap(nm)
				b.sys.Set(driveimpl.NewFileSystemForRemote(b.logf))
			}
			b.mu.Unlock()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			t.Cleanup(cancel)

			result := make(chan views.SliceView[*drive.Share, drive.ShareView], 1)

			var wg sync.WaitGroup
			wg.Add(1)
			go b.WatchNotifications(
				ctx,
				0,
				func() { wg.Done() },
				func(n *ipn.Notify) bool {
					if n.DriveShares.IsNil() {
						// Skip unrelated notifications, such as the
						// initial SelfChange sent to every watcher.
						return true
					}
					select {
					case result <- n.DriveShares:
					default:
						//
					}
					return false
				},
			)
			wg.Wait()

			var err error
			switch {
			case tt.add != nil:
				err = b.DriveSetShare(tt.add)
			case tt.remove != "":
				err = b.DriveRemoveShare(tt.remove)
			default:
				err = b.DriveRenameShare(tt.rename[0], tt.rename[1])
			}

			switch e := tt.expect.(type) {
			case error:
				if !errors.Is(err, e) {
					t.Errorf("expected error, want: %v got: %v", e, err)
				}
			case []*drive.Share:
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				} else {
					r := <-result

					got, err := json.MarshalIndent(r, "", "  ")
					if err != nil {
						t.Fatalf("can't marshal got: %v", err)
					}
					want, err := json.MarshalIndent(e, "", "  ")
					if err != nil {
						t.Fatalf("can't marshal want: %v", err)
					}
					if diff := cmp.Diff(string(got), string(want)); diff != "" {
						t.Errorf("wrong shares; (-got+want):%v", diff)
					}
				}
			}
		})
	}
}

func TestValidPopBrowserURL(t *testing.T) {
	b := newTestBackend(t)
	tests := []struct {
		desc          string
		controlURL    string
		popBrowserURL string
		want          bool
	}{
		{"saas_login", "https://login.tailscale.com", "https://login.tailscale.com/a/foo", true},
		{"saas_controlplane", "https://controlplane.tailscale.com", "https://controlplane.tailscale.com/a/foo", true},
		{"saas_root", "https://login.tailscale.com", "https://tailscale.com/", true},
		{"saas_bad_hostname", "https://login.tailscale.com", "https://example.com/a/foo", false},
		{"localhost", "http://localhost", "http://localhost/a/foo", true},
		{"custom_control_url_https", "https://example.com", "https://example.com/a/foo", true},
		{"custom_control_url_https_diff_domain", "https://example.com", "https://other.com/a/foo", true},
		{"custom_control_url_http", "http://example.com", "http://example.com/a/foo", true},
		{"custom_control_url_http_diff_domain", "http://example.com", "http://other.com/a/foo", true},
		{"bad_scheme", "https://example.com", "http://example.com/a/foo", false},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			if _, err := b.EditPrefs(&ipn.MaskedPrefs{
				ControlURLSet: true,
				Prefs: ipn.Prefs{
					ControlURL: tt.controlURL,
				},
			}); err != nil {
				t.Fatal(err)
			}

			got := b.validPopBrowserURL(tt.popBrowserURL)
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRoundTraffic(t *testing.T) {
	tests := []struct {
		name  string
		bytes int64
		want  float64
	}{
		{name: "under-5B", bytes: 4, want: 4},
		{name: "under-1000B", bytes: 987, want: 990},
		{name: "under-10000B", bytes: 8875, want: 8900},
		{name: "under-100000B", bytes: 77777, want: 78000},
		{name: "under-1000000B", bytes: 666523, want: 670000},
		{name: "under-10000000B", bytes: 22556677, want: 23000000},
		{name: "under-1000000000B", bytes: 1234234234, want: 1200000000},
		{name: "over-1000000000B", bytes: 123423423499, want: 123400000000},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if result := roundTraffic(tt.bytes); result != tt.want {
				t.Errorf("unexpected rounding got %v want %v", result, tt.want)
			}
		})
	}
}

type peerOptFunc func(*tailcfg.Node)

func makePeer(id tailcfg.NodeID, opts ...peerOptFunc) tailcfg.NodeView {
	node := &tailcfg.Node{
		ID:                id,
		Key:               makeNodeKeyFromID(id),
		DiscoKey:          makeDiscoKeyFromID(id),
		StableID:          tailcfg.StableNodeID(fmt.Sprintf("stable%d", id)),
		Name:              fmt.Sprintf("peer%d", id),
		Online:            new(true),
		MachineAuthorized: true,
		HomeDERP:          tailcfg.DERPRegionID(id), // reuse node ID as DERP region ID
	}
	for _, opt := range opts {
		opt(node)
	}
	return node.View()
}

func withName(name string) peerOptFunc {
	return func(n *tailcfg.Node) {
		n.Name = name
	}
}

func withDERP(region tailcfg.DERPRegionID) peerOptFunc {
	return func(n *tailcfg.Node) {
		n.HomeDERP = region
	}
}

func withoutDERP() peerOptFunc {
	return func(n *tailcfg.Node) {
		n.HomeDERP = 0
	}
}

func withLocation(loc tailcfg.LocationView) peerOptFunc {
	return func(n *tailcfg.Node) {
		var hi *tailcfg.Hostinfo
		if n.Hostinfo.Valid() {
			hi = n.Hostinfo.AsStruct()
		} else {
			hi = new(tailcfg.Hostinfo)
		}
		hi.Location = loc.AsStruct()

		n.Hostinfo = hi.View()
	}
}

func withLocationPriority(pri int) peerOptFunc {
	return func(n *tailcfg.Node) {
		var hi *tailcfg.Hostinfo
		if n.Hostinfo.Valid() {
			hi = n.Hostinfo.AsStruct()
		} else {
			hi = new(tailcfg.Hostinfo)
		}
		if hi.Location == nil {
			hi.Location = new(tailcfg.Location)
		}
		hi.Location.Priority = pri

		n.Hostinfo = hi.View()
	}
}

func withExitRoutes() peerOptFunc {
	return func(n *tailcfg.Node) {
		n.AllowedIPs = append(n.AllowedIPs, tsaddr.ExitRoutes()...)
	}
}

func withSuggest() peerOptFunc {
	return func(n *tailcfg.Node) {
		mak.Set(&n.CapMap, nodecap.SuggestExitNode, []tailcfg.RawMessage{})
	}
}

func withCap(version tailcfg.CapabilityVersion) peerOptFunc {
	return func(n *tailcfg.Node) {
		n.Cap = version
	}
}

func withOnline(isOnline bool) peerOptFunc {
	return func(n *tailcfg.Node) {
		n.Online = &isOnline
	}
}

func withNodeKey() peerOptFunc {
	return func(n *tailcfg.Node) {
		n.Key = key.NewNode().Public()
	}
}

func withAddresses(addresses ...netip.Prefix) peerOptFunc {
	return func(n *tailcfg.Node) {
		n.Addresses = append(n.Addresses, addresses...)
	}
}

func withAllowedIPs(prefixes ...netip.Prefix) peerOptFunc {
	return func(n *tailcfg.Node) {
		n.AllowedIPs = append(n.AllowedIPs, prefixes...)
	}
}

func deterministicRegionForTest(t testing.TB, want views.Slice[tailcfg.DERPRegionID], use tailcfg.DERPRegionID) selectRegionFunc {
	t.Helper()

	if !views.SliceContains(want, use) {
		t.Errorf("invalid test: use %v is not in want %v", use, want)
	}

	return func(got views.Slice[tailcfg.DERPRegionID]) tailcfg.DERPRegionID {
		if !views.SliceEqualAnyOrder(got, want) {
			t.Errorf("candidate regions = %v, want %v", got, want)
		}
		return use
	}
}

// deterministicNodeForTest returns a deterministic selectNodeFunc, which
// allows us to make stable assertions about which exit node will be chosen
// from a list of possible candidates.
//
// When given a list of candidates, it checks that `use` is in the list and
// returns that.
//
// It verifies that `wantLast` was passed to `selectNode(…, want)`.
func deterministicNodeForTest(t testing.TB, want views.Slice[tailcfg.StableNodeID], wantLast tailcfg.StableNodeID, use tailcfg.StableNodeID) selectNodeFunc {
	t.Helper()

	if !views.SliceContains(want, use) {
		t.Errorf("invalid test: use %v is not in want %v", use, want)
	}

	return func(got views.Slice[tailcfg.NodeView], last tailcfg.StableNodeID) tailcfg.NodeView {
		// In the tests, we choose nodes deterministically so we can get
		// stable results, but in the real code, we choose nodes randomly.
		//
		// Call the randomNode function anyway, and ensure it returns
		// a sensible result.
		view := randomNode(got, last)
		if !views.SliceContains(got, view) {
			t.Fatalf("randomNode returns an unexpected node")
		}

		var ret tailcfg.NodeView

		gotIDs := make([]tailcfg.StableNodeID, got.Len())
		for i, nv := range got.All() {
			if !nv.Valid() {
				t.Fatalf("invalid node at index %v", i)
			}
			gotIDs[i] = nv.StableID()
			if nv.StableID() == use {
				ret = nv
			}
		}
		if !views.SliceEqualAnyOrder(views.SliceOf(gotIDs), want) {
			t.Errorf("candidate nodes = %v, want %v", gotIDs, want)
		}
		if last != wantLast {
			t.Errorf("last node = %v, want %v", last, wantLast)
		}
		if !ret.Valid() {
			t.Fatalf("did not find matching node in %v, want %v", gotIDs, use)
		}

		return ret
	}
}

func TestMutationsAreWorthyOfRecalculatingSuggestedExitNode(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())
	nb.SetNetMap(&netmap.NetworkMap{Peers: []tailcfg.NodeView{
		(&tailcfg.Node{ID: 1, StableID: "exit", AllowedIPs: tsaddr.ExitRoutes()}).View(),
		(&tailcfg.Node{ID: 2, StableID: "other"}).View(),
	}})

	tests := []struct {
		name   string
		change tailcfg.PeerChange
		sid    tailcfg.StableNodeID
		want   bool
	}{
		{"exit-online", tailcfg.PeerChange{NodeID: 1, Online: new(true)}, "", true},
		{"exit-derp", tailcfg.PeerChange{NodeID: 1, DERPRegion: 2}, "", true},
		{"exit-lastseen", tailcfg.PeerChange{NodeID: 1, LastSeen: new(time.Now())}, "", false},
		{"other-derp", tailcfg.PeerChange{NodeID: 2, DERPRegion: 2}, "", false},
		{"suggested-lastseen", tailcfg.PeerChange{NodeID: 2, LastSeen: new(time.Now())}, "other", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			muts, ok := netmap.NodeMutationsFromPatch(&tt.change)
			if !ok {
				t.Fatal("NodeMutationsFromPatch failed")
			}
			if got := mutationsAreWorthyOfRecalculatingSuggestedExitNode(muts, nb, tt.sid); got != tt.want {
				t.Errorf("got %v; want %v", got, tt.want)
			}
		})
	}
}

func TestSuggestExitNode(t *testing.T) {
	t.Parallel()

	defaultDERPMap := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				Latitude:  32,
				Longitude: -97,
			},
			2: {},
			3: {},
		},
	}

	preferred1Report := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 10 * time.Millisecond,
			2: 20 * time.Millisecond,
			3: 30 * time.Millisecond,
		},
		PreferredDERP: 1,
	}
	noLatency1Report := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 0,
			2: 0,
			3: 0,
		},
		PreferredDERP: 1,
	}
	preferredNoneReport := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 10 * time.Millisecond,
			2: 20 * time.Millisecond,
			3: 30 * time.Millisecond,
		},
		PreferredDERP: 0,
	}

	dallas := tailcfg.Location{
		Latitude:  32.779167,
		Longitude: -96.808889,
		Priority:  100,
	}
	sanJose := tailcfg.Location{
		Latitude:  37.3382082,
		Longitude: -121.8863286,
		Priority:  20,
	}
	fortWorth := tailcfg.Location{
		Latitude:  32.756389,
		Longitude: -97.3325,
		Priority:  150,
	}
	fortWorthLowPriority := tailcfg.Location{
		Latitude:  32.756389,
		Longitude: -97.3325,
		Priority:  100,
	}
	var emptyLocation *tailcfg.Location

	peer1 := makePeer(1,
		withExitRoutes(),
		withSuggest())
	peer2DERP1 := makePeer(2,
		withDERP(1),
		withExitRoutes(),
		withSuggest())
	peer3 := makePeer(3,
		withExitRoutes(),
		withSuggest())
	peer4DERP3 := makePeer(4,
		withDERP(3),
		withExitRoutes(),
		withSuggest())
	dallasPeer5 := makePeer(5,
		withName("Dallas"),
		withoutDERP(),
		withExitRoutes(),
		withSuggest(),
		withLocation(dallas.View()))
	sanJosePeer6 := makePeer(6,
		withName("San Jose"),
		withoutDERP(),
		withExitRoutes(),
		withSuggest(),
		withLocation(sanJose.View()))
	fortWorthPeer7 := makePeer(7,
		withName("Fort Worth"),
		withoutDERP(),
		withExitRoutes(),
		withSuggest(),
		withLocation(fortWorth.View()))
	fortWorthPeer8LowPriority := makePeer(8,
		withName("Fort Worth Low"),
		withoutDERP(),
		withExitRoutes(),
		withSuggest(),
		withLocation(fortWorthLowPriority.View()))
	emptyLocationPeer9 := makePeer(9,
		withoutDERP(),
		withExitRoutes(),
		withSuggest(),
		withLocation(emptyLocation.View()),
	)
	emptyLocationPeer10 := makePeer(10,
		withoutDERP(),
		withExitRoutes(),
		withSuggest(),
		withLocation(emptyLocation.View()),
	)

	selfNode := tailcfg.Node{
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.1.1/32"),
			netip.MustParsePrefix("fe70::1/128"),
		},
	}

	defaultNetmap := &netmap.NetworkMap{
		SelfNode: selfNode.View(),
		DERPMap:  defaultDERPMap,
		Peers: []tailcfg.NodeView{
			peer2DERP1,
			peer3,
		},
	}
	locationNetmap := &netmap.NetworkMap{
		SelfNode: selfNode.View(),
		DERPMap:  defaultDERPMap,
		Peers: []tailcfg.NodeView{
			dallasPeer5,
			sanJosePeer6,
		},
	}
	largeNetmap := &netmap.NetworkMap{
		SelfNode: selfNode.View(),
		DERPMap:  defaultDERPMap,
		Peers: []tailcfg.NodeView{
			peer1,
			peer2DERP1,
			peer3,
			peer4DERP3,
			dallasPeer5,
			sanJosePeer6,
			fortWorthPeer7,
		},
	}

	tests := []struct {
		name string

		lastReport     *netcheck.Report
		netMap         *netmap.NetworkMap
		lastSuggestion tailcfg.StableNodeID

		allowPolicy []tailcfg.StableNodeID

		wantRegions []tailcfg.DERPRegionID
		useRegion   tailcfg.DERPRegionID

		wantNodes []tailcfg.StableNodeID

		wantID       tailcfg.StableNodeID
		wantName     string
		wantLocation tailcfg.LocationView

		wantError error
	}{
		{
			name:       "2-exits-same-region",
			lastReport: preferred1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					peer1,
					peer2DERP1,
				},
			},
			wantNodes: []tailcfg.StableNodeID{
				"stable1",
				"stable2",
			},
			wantName: "peer1",
			wantID:   "stable1",
		},
		{
			name:        "2-exits-different-regions-unknown-latency",
			lastReport:  noLatency1Report,
			netMap:      defaultNetmap,
			wantRegions: []tailcfg.DERPRegionID{1, 3}, // the only regions with peers
			useRegion:   1,
			wantName:    "peer2",
			wantID:      "stable2",
		},
		{
			name: "2-derp-exits-different-regions-equal-latency",
			lastReport: &netcheck.Report{
				RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
					1: 10,
					2: 20,
					3: 10,
				},
				PreferredDERP: 1,
			},
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					peer1,
					peer3,
				},
			},
			wantRegions: []tailcfg.DERPRegionID{1, 2},
			useRegion:   1,
			wantName:    "peer1",
			wantID:      "stable1",
		},
		{
			name:         "mullvad-no-derp-exits",
			lastReport:   noLatency1Report,
			netMap:       locationNetmap,
			wantID:       "stable5",
			wantLocation: dallas.View(),
			wantName:     "Dallas",
		},
		{
			name:       "nearby-mullvad-different-priorities",
			lastReport: noLatency1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					dallasPeer5,
					sanJosePeer6,
					fortWorthPeer7,
				},
			},
			wantID:       "stable7",
			wantLocation: fortWorth.View(),
			wantName:     "Fort Worth",
		},
		{
			name:       "nearby-mullvad-same-priorities",
			lastReport: noLatency1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					dallasPeer5,
					sanJosePeer6,
					fortWorthPeer8LowPriority,
				},
			},
			wantNodes:    []tailcfg.StableNodeID{"stable5", "stable8"},
			wantID:       "stable5",
			wantLocation: dallas.View(),
			wantName:     "Dallas",
		},
		{
			name:       "mullvad-remaining-not-in-preferred-derp",
			lastReport: noLatency1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					dallasPeer5,
					sanJosePeer6,
					peer4DERP3,
				},
			},
			useRegion: 3,
			wantID:    "stable4",
			wantName:  "peer4",
		},
		{
			name:       "no-peers",
			lastReport: noLatency1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
			},
		},
		{
			name:       "nil-report",
			lastReport: nil,
			netMap:     largeNetmap,
			wantError:  ErrNoPreferredDERP,
		},
		{
			name:       "no-preferred-derp-region",
			lastReport: preferredNoneReport,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
			},
			wantError: ErrNoPreferredDERP,
		},
		{
			name:       "nil-netmap",
			lastReport: noLatency1Report,
			netMap:     nil,
			wantError:  ErrNoPreferredDERP,
		},
		{
			name:       "nil-derpmap",
			lastReport: noLatency1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  nil,
				Peers: []tailcfg.NodeView{
					dallasPeer5,
				},
			},
			wantError: ErrNoPreferredDERP,
		},
		{
			name:       "missing-suggestion-capability",
			lastReport: noLatency1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					makePeer(1, withExitRoutes()),
					makePeer(2, withLocation(dallas.View()), withExitRoutes()),
				},
			},
		},
		{
			name:       "prefer-last-node",
			lastReport: preferred1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					peer1,
					peer2DERP1,
				},
			},
			lastSuggestion: "stable2",
			wantNodes: []tailcfg.StableNodeID{
				"stable1",
				"stable2",
			},
			wantName: "peer2",
			wantID:   "stable2",
		},
		{
			name:           "found-better-derp-node",
			lastSuggestion: "stable3",
			lastReport:     preferred1Report,
			netMap:         defaultNetmap,
			wantID:         "stable2",
			wantName:       "peer2",
		},
		{
			name:           "prefer-last-mullvad-node",
			lastSuggestion: "stable2",
			lastReport:     preferred1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					dallasPeer5,
					sanJosePeer6,
					fortWorthPeer8LowPriority,
				},
			},
			wantNodes:    []tailcfg.StableNodeID{"stable5", "stable8"},
			wantID:       "stable5",
			wantName:     "Dallas",
			wantLocation: dallas.View(),
		},
		{
			name:           "prefer-better-mullvad-node",
			lastSuggestion: "stable2",
			lastReport:     preferred1Report,
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					dallasPeer5,
					sanJosePeer6,
					fortWorthPeer7,
				},
			},
			wantNodes:    []tailcfg.StableNodeID{"stable7"},
			wantID:       "stable7",
			wantName:     "Fort Worth",
			wantLocation: fortWorth.View(),
		},
		{
			name:       "large-netmap",
			lastReport: preferred1Report,
			netMap:     largeNetmap,
			wantNodes:  []tailcfg.StableNodeID{"stable1", "stable2"},
			wantID:     "stable2",
			wantName:   "peer2",
		},
		{
			name:        "no-allowed-suggestions",
			lastReport:  preferred1Report,
			netMap:      largeNetmap,
			allowPolicy: []tailcfg.StableNodeID{},
		},
		{
			name:        "only-derp-suggestions",
			lastReport:  preferred1Report,
			netMap:      largeNetmap,
			allowPolicy: []tailcfg.StableNodeID{"stable1", "stable2", "stable3"},
			wantNodes:   []tailcfg.StableNodeID{"stable1", "stable2"},
			wantID:      "stable2",
			wantName:    "peer2",
		},
		{
			name:         "only-mullvad-suggestions",
			lastReport:   preferred1Report,
			netMap:       largeNetmap,
			allowPolicy:  []tailcfg.StableNodeID{"stable5", "stable6", "stable7"},
			wantID:       "stable7",
			wantName:     "Fort Worth",
			wantLocation: fortWorth.View(),
		},
		{
			name:        "only-worst-derp",
			lastReport:  preferred1Report,
			netMap:      largeNetmap,
			allowPolicy: []tailcfg.StableNodeID{"stable3"},
			wantID:      "stable3",
			wantName:    "peer3",
		},
		{
			name:         "only-worst-mullvad",
			lastReport:   preferred1Report,
			netMap:       largeNetmap,
			allowPolicy:  []tailcfg.StableNodeID{"stable6"},
			wantID:       "stable6",
			wantName:     "San Jose",
			wantLocation: sanJose.View(),
		},
		{
			// Regression test for https://github.com/tailscale/tailscale/issues/17661
			name: "exits-no-home-DERP-random-selection",
			lastReport: &netcheck.Report{
				RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
					1: 10,
					2: 20,
					3: 10,
				},
				PreferredDERP: 1,
			},
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				DERPMap:  defaultDERPMap,
				Peers: []tailcfg.NodeView{
					emptyLocationPeer9,
					emptyLocationPeer10,
				},
			},
			wantRegions: []tailcfg.DERPRegionID{1, 2},
			wantName:    "peer9",
			wantNodes:   []tailcfg.StableNodeID{"stable9", "stable10"},
			wantID:      "stable9",
			useRegion:   1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantRegions := tt.wantRegions
			if wantRegions == nil {
				wantRegions = []tailcfg.DERPRegionID{tt.useRegion}
			}
			selectRegion := deterministicRegionForTest(t, views.SliceOf(wantRegions), tt.useRegion)

			wantNodes := tt.wantNodes
			if wantNodes == nil {
				wantNodes = []tailcfg.StableNodeID{tt.wantID}
			}
			selectNode := deterministicNodeForTest(t, views.SliceOf(wantNodes), tt.lastSuggestion, tt.wantID)

			var allowList set.Set[tailcfg.StableNodeID]
			if tt.allowPolicy != nil {
				allowList = set.SetOf(tt.allowPolicy)
			}

			nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())
			defer nb.shutdown(errShutdown)
			nb.SetNetMap(tt.netMap)

			var preferredDERP tailcfg.DERPRegionID
			var regionLatency map[tailcfg.DERPRegionID]time.Duration
			if tt.lastReport != nil {
				preferredDERP = tt.lastReport.PreferredDERP
				regionLatency = tt.lastReport.RegionLatency
			}

			got, err := suggestExitNode(preferredDERP, regionLatency, nil, nb, tt.lastSuggestion, selectRegion, selectNode, allowList)
			if got.Name != tt.wantName {
				t.Errorf("name=%v, want %v", got.Name, tt.wantName)
			}
			if got.ID != tt.wantID {
				t.Errorf("ID=%v, want %v", got.ID, tt.wantID)
			}
			if tt.wantError == nil && err != nil {
				t.Errorf("err=%v, want no error", err)
			}
			if tt.wantError != nil && !errors.Is(err, tt.wantError) {
				t.Errorf("err=%v, want %v", err, tt.wantError)
			}
			if !reflect.DeepEqual(got.Location, tt.wantLocation) {
				t.Errorf("location=%v, want %v", got.Location, tt.wantLocation)
			}
		})
	}
}

// TestSuggestExitNodeUsesRecentDERPLatency exercises DERP latency-based exit node
// suggestion when the most recent netcheck report is incremental.
func TestSuggestExitNodeUsesRecentDERPLatency(t *testing.T) {
	t.Parallel()

	derpMap := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {Nodes: []*tailcfg.DERPNode{{Name: "1a", RegionID: 1}}},
			2: {Nodes: []*tailcfg.DERPNode{{Name: "2a", RegionID: 2}}},
			3: {Nodes: []*tailcfg.DERPNode{{Name: "3a", RegionID: 3}}},
			4: {Nodes: []*tailcfg.DERPNode{{Name: "4a", RegionID: 4}}},
			5: {Nodes: []*tailcfg.DERPNode{{Name: "5a", RegionID: 5}}},
		},
	}

	// Two candidate exit nodes, each homed in a far region (4 and 5) that the most
	// recent (incremental) netcheck won't re-probe.
	exitRegion4 := makePeer(4, withDERP(4), withExitRoutes(), withSuggest())
	exitRegion5 := makePeer(5, withDERP(5), withExitRoutes(), withSuggest())

	selfNode := tailcfg.Node{
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.1.1/32")},
	}
	netMap := &netmap.NetworkMap{
		SelfNode: selfNode.View(),
		DERPMap:  derpMap,
		Peers:    []tailcfg.NodeView{exitRegion4, exitRegion5},
	}

	// A full netcheck measured every region: region 4 (100ms) is closer than
	// region 5 (200ms).
	fullReport := &netcheck.Report{
		PreferredDERP: 1,
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 10 * time.Millisecond,
			2: 20 * time.Millisecond,
			3: 30 * time.Millisecond,
			4: 100 * time.Millisecond,
			5: 200 * time.Millisecond,
		},
	}
	// A later incremental netcheck only re-probed the home and fastest regions, so
	// it has no latency for regions 4 or 5.
	incrementalReport := &netcheck.Report{
		RegionLatency: map[tailcfg.DERPRegionID]time.Duration{
			1: 10 * time.Millisecond,
			2: 20 * time.Millisecond,
			3: 30 * time.Millisecond,
		},
	}

	b := newTestLocalBackend(t)
	b.currentNode().SetNetMap(netMap)
	mc := b.sys.MagicSock.Get()

	// Without any netcheck reports, SuggestExitNode returns an error because no
	// preferred DERP can be determined.
	if _, err := b.SuggestExitNode(); !errors.Is(err, ErrNoPreferredDERP) {
		t.Fatalf("SuggestExitNode() error = %v, want ErrNoPreferredDERP", err)
	}

	// Seed the full report, then the incremental one a minute later, so both
	// remain in netcheck's recent history.
	now := time.Now()
	mc.AddNetcheckReportForTest(derpMap, fullReport, now.Add(-time.Minute))
	mc.AddNetcheckReportForTest(derpMap, incrementalReport, now)

	// suggestExitNodeLocked falls back to a random region when it cannot order the
	// candidates by latency, so query repeatedly to make sure it always returns the closer region-4 node.
	const iterations = 64
	got := make(map[tailcfg.StableNodeID]int)
	for range iterations {
		res, err := b.SuggestExitNode()
		if err != nil {
			t.Fatalf("SuggestExitNode() error = %v", err)
		}
		got[res.ID]++
	}
	if len(got) != 1 || got[exitRegion4.StableID()] != iterations {
		t.Errorf("expected all %v suggestions to be for %v, got %+v", iterations, exitRegion4.StableID(), got)
	}
}

func TestSuggestExitNodePickWeighted(t *testing.T) {
	location10 := tailcfg.Location{
		Priority: 10,
	}
	location20 := tailcfg.Location{
		Priority: 20,
	}

	tests := []struct {
		name       string
		candidates []tailcfg.NodeView
		wantIDs    []tailcfg.StableNodeID
	}{
		{
			name: "different-priorities",
			candidates: []tailcfg.NodeView{
				makePeer(2, withExitRoutes(), withLocation(location20.View())),
				makePeer(3, withExitRoutes(), withLocation(location10.View())),
			},
			wantIDs: []tailcfg.StableNodeID{"stable2"},
		},
		{
			name: "same-priorities",
			candidates: []tailcfg.NodeView{
				makePeer(2, withExitRoutes(), withLocation(location10.View())),
				makePeer(3, withExitRoutes(), withLocation(location10.View())),
			},
			wantIDs: []tailcfg.StableNodeID{"stable2", "stable3"},
		},
		{
			name:       "lt1-candidates",
			candidates: []tailcfg.NodeView{},
		},
		{
			name: "1-candidate",
			candidates: []tailcfg.NodeView{
				makePeer(2, withExitRoutes(), withLocation(location20.View())),
			},
			wantIDs: []tailcfg.StableNodeID{"stable2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pickWeighted(tt.candidates)
			gotIDs := make([]tailcfg.StableNodeID, 0, len(got))
			for _, n := range got {
				if !n.Valid() {
					gotIDs = append(gotIDs, "<invalid>")
					continue
				}
				gotIDs = append(gotIDs, n.StableID())
			}
			if !views.SliceEqualAnyOrder(views.SliceOf(gotIDs), views.SliceOf(tt.wantIDs)) {
				t.Errorf("node IDs = %v, want %v", gotIDs, tt.wantIDs)
			}
		})
	}
}

func TestSuggestExitNodeLongLatDistance(t *testing.T) {
	tests := []struct {
		name     string
		fromLat  float64
		fromLong float64
		toLat    float64
		toLong   float64
		want     float64
	}{
		{
			name:     "zero-values",
			fromLat:  0,
			fromLong: 0,
			toLat:    0,
			toLong:   0,
			want:     0,
		},
		{
			name:     "valid-values",
			fromLat:  40.73061,
			fromLong: -73.935242,
			toLat:    37.3382082,
			toLong:   -121.8863286,
			want:     4117266.873301274,
		},
		{
			// Locations in north and south of equator.
			name:     "valid-values-cross-equator",
			fromLat:  40.73061,
			fromLong: -73.935242,
			toLat:    -33.861481,
			toLong:   151.205475,
			want:     15994089.144368416,
		},
	}
	// The wanted values are computed using a more precise algorithm using the WGS84 model but
	// longLatDistance uses a spherical approximation for simplicity. To account for this, we allow for
	// 10km of error.
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := longLatDistance(tt.fromLat, tt.fromLong, tt.toLat, tt.toLong)
			const maxError = 10000 // 10km
			if math.Abs(got-tt.want) > maxError {
				t.Errorf("distance=%vm, want within %vm of %vm", got, maxError, tt.want)
			}
		})
	}
}

func TestSuggestExitNodeTrafficSteering(t *testing.T) {
	city := &tailcfg.Location{
		Country:     "Canada",
		CountryCode: "CA",
		City:        "Montreal",
		CityCode:    "MTR",
		Latitude:    45.5053,
		Longitude:   -73.5525,
	}
	noLatLng := &tailcfg.Location{
		Country:     "Canada",
		CountryCode: "CA",
		City:        "Montreal",
		CityCode:    "MTR",
	}

	selfNode := tailcfg.Node{
		ID: 0, // randomness is seeded off NetMap.SelfNode.ID
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.1.1/32"),
			netip.MustParsePrefix("fe70::1/128"),
		},
		CapMap: tailcfg.NodeCapMap{
			nodecap.TrafficSteering: []tailcfg.RawMessage{},
		},
	}

	for _, tt := range []struct {
		name string

		netMap      *netmap.NetworkMap
		lastExit    tailcfg.StableNodeID
		allowPolicy []tailcfg.StableNodeID

		wantID   tailcfg.StableNodeID
		wantName string
		wantLoc  *tailcfg.Location
		wantPri  int

		wantErr error
	}{
		{
			name:    "no-netmap",
			netMap:  nil,
			wantErr: ErrNoNetMap,
		},
		{
			name: "no-nodes",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers:    []tailcfg.NodeView{},
			},
			wantID: "",
		},
		{
			name: "no-exit-nodes",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1),
				},
			},
			wantID: "",
		},
		{
			name: "exit-node-without-suggestion",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes()),
				},
			},
			wantID: "",
		},
		{
			name: "suggested-exit-node-without-routes",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withSuggest()),
				},
			},
			wantID: "",
		},
		{
			name: "suggested-exit-node",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest()),
				},
			},
			wantID:   "stable1",
			wantName: "peer1",
		},
		{
			name: "suggest-exit-node-stable-pick",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest()),
					makePeer(2,
						withExitRoutes(),
						withSuggest()),
					makePeer(3,
						withExitRoutes(),
						withSuggest()),
					makePeer(4,
						withExitRoutes(),
						withSuggest()),
				},
			},
			// Change this, if the hashing function changes.
			wantID:   "stable4",
			wantName: "peer4",
		},
		{
			name: "exit-nodes-without-priority-for-suggestions",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest()),
					makePeer(2,
						withExitRoutes(),
						withSuggest()),
					makePeer(3,
						withExitRoutes(),
						withLocationPriority(1)),
				},
			},
			// Change this, if the hashing function changes.
			wantID:   "stable2",
			wantName: "peer2",
			wantPri:  0,
		},
		{
			name: "exit-nodes-with-and-without-priority",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(1)),
					makePeer(2,
						withExitRoutes(),
						withSuggest()),
				},
			},
			wantID:   "stable1",
			wantName: "peer1",
			wantPri:  1,
		},
		{
			name: "exit-nodes-without-and-with-priority",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest()),
					makePeer(2,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(1)),
				},
			},
			wantID:   "stable2",
			wantName: "peer2",
			wantPri:  1,
		},
		{
			name: "exit-nodes-with-negative-priority",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(-1)),
					makePeer(2,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(-2)),
					makePeer(3,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(-3)),
					makePeer(4,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(-4)),
				},
			},
			wantID:   "stable1",
			wantName: "peer1",
			wantPri:  -1,
		},
		{
			name: "exit-nodes-no-priority-beats-negative-priority",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(-1)),
					makePeer(2,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(-2)),
					makePeer(3,
						withExitRoutes(),
						withSuggest()),
				},
			},
			wantID:   "stable3",
			wantName: "peer3",
		},
		{
			name: "exit-nodes-same-priority",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(1)),
					makePeer(2,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(2)), // top
					makePeer(3,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(1)),
					makePeer(4,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(2)), // top
					makePeer(5,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(2)), // top
					makePeer(6,
						withExitRoutes(),
						withSuggest()),
					makePeer(7,
						withExitRoutes(),
						withSuggest(),
						withLocationPriority(2)), // top
				},
			},
			// Change this, if the hashing function changes.
			wantID:   "stable7",
			wantName: "peer7",
			wantPri:  2,
		},
		{
			name: "suggested-exit-node-with-city",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest(),
						withLocation(city.View())),
				},
			},
			wantID:   "stable1",
			wantName: "peer1",
			wantLoc:  city,
		},
		{
			name: "suggested-exit-node-with-city-and-priority",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest(),
						withLocation(city.View()),
						withLocationPriority(1)),
				},
			},
			wantID:   "stable1",
			wantName: "peer1",
			wantLoc:  city,
			wantPri:  1,
		},
		{
			name: "suggested-exit-node-without-latlng",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest(),
						withLocation(noLatLng.View())),
				},
			},
			wantID:   "stable1",
			wantName: "peer1",
			wantLoc:  noLatLng,
		},
		{
			name: "suggested-exit-node-without-latlng-with-priority",
			netMap: &netmap.NetworkMap{
				SelfNode: selfNode.View(),
				Peers: []tailcfg.NodeView{
					makePeer(1,
						withExitRoutes(),
						withSuggest(),
						withLocation(noLatLng.View()),
						withLocationPriority(1)),
				},
			},
			wantID:   "stable1",
			wantName: "peer1",
			wantLoc:  noLatLng,
			wantPri:  1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var allowList set.Set[tailcfg.StableNodeID]
			if tt.allowPolicy != nil {
				allowList = set.SetOf(tt.allowPolicy)
			}

			// HACK: NetMap.AllCaps is populated by Control:
			if tt.netMap != nil {
				caps := maps.Keys(tt.netMap.SelfNode.CapMap().AsMap())
				tt.netMap.AllCaps = set.SetOf(slices.Collect(caps))
			}

			nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())
			defer nb.shutdown(errShutdown)
			nb.SetNetMap(tt.netMap)

			got, err := suggestExitNodeUsingTrafficSteering(nil, nb, allowList)
			if tt.wantErr == nil && err != nil {
				t.Fatalf("err=%v, want nil", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("err=%v, want %v", err, tt.wantErr)
			}

			if got.Name != tt.wantName {
				t.Errorf("name=%q, want %q", got.Name, tt.wantName)
			}

			if got.ID != tt.wantID {
				t.Errorf("ID=%q, want %q", got.ID, tt.wantID)
			}

			wantLoc := tt.wantLoc
			if tt.wantPri != 0 {
				if wantLoc == nil {
					wantLoc = new(tailcfg.Location)
				}
				wantLoc.Priority = tt.wantPri
			}
			if diff := cmp.Diff(got.Location.AsStruct(), wantLoc); diff != "" {
				t.Errorf("location mismatch (+want -got)\n%s", diff)
			}
		})
	}
}

func TestMinLatencyDERPregion(t *testing.T) {
	tests := []struct {
		name          string
		regions       []tailcfg.DERPRegionID
		regionLatency map[tailcfg.DERPRegionID]time.Duration
		wantRegion    tailcfg.DERPRegionID
	}{
		{
			name:       "regions-no-latency",
			regions:    []tailcfg.DERPRegionID{1, 2, 3},
			wantRegion: 0,
		},
		{
			name:       "regions-different-latency",
			regions:    []tailcfg.DERPRegionID{1, 2, 3},
			wantRegion: 2,
			regionLatency: map[tailcfg.DERPRegionID]time.Duration{
				1: 10 * time.Millisecond,
				2: 5 * time.Millisecond,
				3: 30 * time.Millisecond,
			},
		},
		{
			name:       "regions-same-latency",
			regions:    []tailcfg.DERPRegionID{1, 2, 3},
			wantRegion: 1,
			regionLatency: map[tailcfg.DERPRegionID]time.Duration{
				1: 10 * time.Millisecond,
				2: 10 * time.Millisecond,
				3: 10 * time.Millisecond,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := minLatencyDERPRegion(tt.regions, tt.regionLatency)
			if got != tt.wantRegion {
				t.Errorf("got region %v want region %v", got, tt.wantRegion)
			}
		})
	}
}

func TestEnableAutoUpdates(t *testing.T) {
	lb := newTestLocalBackend(t)

	_, err := lb.EditPrefs(&ipn.MaskedPrefs{
		AutoUpdateSet: ipn.AutoUpdatePrefsMask{
			ApplySet: true,
		},
		Prefs: ipn.Prefs{
			AutoUpdate: ipn.AutoUpdatePrefs{
				Apply: opt.NewBool(true),
			},
		},
	})
	// Enabling may fail, depending on which environment we are running this
	// test in.
	wantErr := !feature.CanAutoUpdate()
	gotErr := err != nil
	if gotErr != wantErr {
		t.Fatalf("enabling auto-updates: got error: %v (%v); want error: %v", gotErr, err, wantErr)
	}

	// Disabling should always succeed.
	if _, err := lb.EditPrefs(&ipn.MaskedPrefs{
		AutoUpdateSet: ipn.AutoUpdatePrefsMask{
			ApplySet: true,
		},
		Prefs: ipn.Prefs{
			AutoUpdate: ipn.AutoUpdatePrefs{
				Apply: opt.NewBool(false),
			},
		},
	}); err != nil {
		t.Fatalf("disabling auto-updates: got error: %v", err)
	}
}

func TestReadWriteRouteInfo(t *testing.T) {
	// set up a backend with more than one profile
	b := newTestBackend(t)
	prof1 := ipn.LoginProfile{ID: "id1", Key: "key1"}
	prof2 := ipn.LoginProfile{ID: "id2", Key: "key2"}
	b.pm.knownProfiles["id1"] = prof1.View()
	b.pm.knownProfiles["id2"] = prof2.View()
	b.pm.currentProfile = prof1.View()

	// set up routeInfo
	ri1 := appctype.RouteInfo{}
	ri1.Wildcards = []string{"1"}

	ri2 := appctype.RouteInfo{}
	ri2.Wildcards = []string{"2"}

	// read before write
	readRi, err := b.readRouteInfoLocked()
	if readRi != nil {
		t.Fatalf("read before writing: want nil, got %v", readRi)
	}
	if err != ipn.ErrStateNotExist {
		t.Fatalf("read before writing: want %v, got %v", ipn.ErrStateNotExist, err)
	}

	// write the first routeInfo
	if err := b.storeRouteInfo(ri1); err != nil {
		t.Fatal(err)
	}

	// write the other routeInfo as the other profile
	if _, _, err := b.pm.SwitchToProfileByID("id2"); err != nil {
		t.Fatal(err)
	}
	if err := b.storeRouteInfo(ri2); err != nil {
		t.Fatal(err)
	}

	// read the routeInfo of the first profile
	if _, _, err := b.pm.SwitchToProfileByID("id1"); err != nil {
		t.Fatal(err)
	}
	readRi, err = b.readRouteInfoLocked()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(readRi.Wildcards, ri1.Wildcards) {
		t.Fatalf("read prof1 routeInfo wildcards:  want %v, got %v", ri1.Wildcards, readRi.Wildcards)
	}

	// read the routeInfo of the second profile
	if _, _, err := b.pm.SwitchToProfileByID("id2"); err != nil {
		t.Fatal(err)
	}
	readRi, err = b.readRouteInfoLocked()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(readRi.Wildcards, ri2.Wildcards) {
		t.Fatalf("read prof2 routeInfo wildcards:  want %v, got %v", ri2.Wildcards, readRi.Wildcards)
	}
}

func TestFillAllowedSuggestions(t *testing.T) {
	tests := []struct {
		name        string
		allowPolicy []string
		want        []tailcfg.StableNodeID
	}{
		{
			name: "unset",
		},
		{
			name:        "zero",
			allowPolicy: []string{},
			want:        []tailcfg.StableNodeID{},
		},
		{
			name:        "one",
			allowPolicy: []string{"one"},
			want:        []tailcfg.StableNodeID{"one"},
		},
		{
			name:        "many",
			allowPolicy: []string{"one", "two", "three", "four"},
			want:        []tailcfg.StableNodeID{"one", "three", "four", "two"}, // order should not matter
		},
		{
			name:        "preserve-case",
			allowPolicy: []string{"ABC", "def", "gHiJ"},
			want:        []tailcfg.StableNodeID{"ABC", "def", "gHiJ"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var pol policytest.Config
			pol.Set(pkey.AllowedSuggestedExitNodes, tt.allowPolicy)

			got, err := fillAllowedSuggestions(pol)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil {
				if tt.want == nil {
					return
				}
				t.Errorf("got nil, want %v", tt.want)
			}
			if tt.want == nil {
				t.Errorf("got %v, want nil", got)
			}

			if !got.Equal(set.SetOf(tt.want)) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNotificationTargetMatch(t *testing.T) {
	tests := []struct {
		name      string
		target    notificationTarget
		actor     ipnauth.Actor
		wantMatch bool
	}{
		{
			name:      "AllClients/Nil",
			target:    allClients,
			actor:     nil,
			wantMatch: true,
		},
		{
			name:      "AllClients/NoUID/NoCID",
			target:    allClients,
			actor:     &ipnauth.TestActor{},
			wantMatch: true,
		},
		{
			name:      "AllClients/WithUID/NoCID",
			target:    allClients,
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4", CID: ipnauth.NoClientID},
			wantMatch: true,
		},
		{
			name:      "AllClients/NoUID/WithCID",
			target:    allClients,
			actor:     &ipnauth.TestActor{CID: ipnauth.ClientIDFrom("A")},
			wantMatch: true,
		},
		{
			name:      "AllClients/WithUID/WithCID",
			target:    allClients,
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4", CID: ipnauth.ClientIDFrom("A")},
			wantMatch: true,
		},
		{
			name:      "FilterByUID/Nil",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4"},
			actor:     nil,
			wantMatch: false,
		},
		{
			name:      "FilterByUID/NoUID/NoCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4"},
			actor:     &ipnauth.TestActor{},
			wantMatch: false,
		},
		{
			name:      "FilterByUID/NoUID/WithCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4"},
			actor:     &ipnauth.TestActor{CID: ipnauth.ClientIDFrom("A")},
			wantMatch: false,
		},
		{
			name:      "FilterByUID/SameUID/NoCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4"},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4"},
			wantMatch: true,
		},
		{
			name:      "FilterByUID/DifferentUID/NoCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4"},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-5-6-7-8"},
			wantMatch: false,
		},
		{
			name:      "FilterByUID/SameUID/WithCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4"},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4", CID: ipnauth.ClientIDFrom("A")},
			wantMatch: true,
		},
		{
			name:      "FilterByUID/DifferentUID/WithCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4"},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-5-6-7-8", CID: ipnauth.ClientIDFrom("A")},
			wantMatch: false,
		},
		{
			name:      "FilterByCID/Nil",
			target:    notificationTarget{clientID: ipnauth.ClientIDFrom("A")},
			actor:     nil,
			wantMatch: false,
		},
		{
			name:      "FilterByCID/NoUID/NoCID",
			target:    notificationTarget{clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{},
			wantMatch: false,
		},
		{
			name:      "FilterByCID/NoUID/SameCID",
			target:    notificationTarget{clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{CID: ipnauth.ClientIDFrom("A")},
			wantMatch: true,
		},
		{
			name:      "FilterByCID/NoUID/DifferentCID",
			target:    notificationTarget{clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{CID: ipnauth.ClientIDFrom("B")},
			wantMatch: false,
		},
		{
			name:      "FilterByCID/WithUID/NoCID",
			target:    notificationTarget{clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4"},
			wantMatch: false,
		},
		{
			name:      "FilterByCID/WithUID/SameCID",
			target:    notificationTarget{clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4", CID: ipnauth.ClientIDFrom("A")},
			wantMatch: true,
		},
		{
			name:      "FilterByCID/WithUID/DifferentCID",
			target:    notificationTarget{clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4", CID: ipnauth.ClientIDFrom("B")},
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/Nil",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4"},
			actor:     nil,
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/NoUID/NoCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{},
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/NoUID/SameCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{CID: ipnauth.ClientIDFrom("A")},
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/NoUID/DifferentCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{CID: ipnauth.ClientIDFrom("B")},
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/SameUID/NoCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4"},
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/SameUID/SameCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4", CID: ipnauth.ClientIDFrom("A")},
			wantMatch: true,
		},
		{
			name:      "FilterByUID-CID/SameUID/DifferentCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-1-2-3-4", CID: ipnauth.ClientIDFrom("B")},
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/DifferentUID/NoCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-5-6-7-8"},
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/DifferentUID/SameCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-5-6-7-8", CID: ipnauth.ClientIDFrom("A")},
			wantMatch: false,
		},
		{
			name:      "FilterByUID-CID/DifferentUID/DifferentCID",
			target:    notificationTarget{userID: "S-1-5-21-1-2-3-4", clientID: ipnauth.ClientIDFrom("A")},
			actor:     &ipnauth.TestActor{UID: "S-1-5-21-5-6-7-8", CID: ipnauth.ClientIDFrom("B")},
			wantMatch: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotMatch := tt.target.match(tt.actor)
			if gotMatch != tt.wantMatch {
				t.Errorf("match: got %v; want %v", gotMatch, tt.wantMatch)
			}
		})
	}
}

type newTestControlFn func(tb testing.TB, opts controlclient.Options) controlclient.Client

func newLocalBackendWithTestControl(t testing.TB, enableLogging bool, newControl newTestControlFn) *LocalBackend {
	bus := eventbustest.NewBus(t)
	return newLocalBackendWithSysAndTestControl(t, enableLogging, tsd.NewSystemWithBus(bus), newControl)
}

func newLocalBackendWithSysAndTestControl(t testing.TB, enableLogging bool, sys *tsd.System, newControl newTestControlFn) *LocalBackend {
	logf := logger.Discard
	if enableLogging {
		logf = tstest.WhileTestRunningLogger(t)
	}

	if _, hasStore := sys.StateStore.GetOK(); !hasStore {
		store := new(mem.Store)
		sys.Set(store)
	}
	if _, hasEngine := sys.Engine.GetOK(); !hasEngine {
		e, err := wgengine.NewFakeUserspaceEngine(logf, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
		if err != nil {
			t.Fatalf("NewFakeUserspaceEngine: %v", err)
		}
		t.Cleanup(e.Close)
		sys.Set(e)
	}

	b, err := NewLocalBackend(logf, logid.PublicID{}, sys, 0)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(b.Shutdown)

	b.ForTest().SetControlClientGetter(func(opts controlclient.Options) (controlclient.Client, error) {
		return newControl(t, opts), nil
	})
	return b
}

// notificationHandler is any function that can process (e.g., check) a notification.
// It returns whether the notification has been handled or should be passed to the next handler.
// The handler may be called from any goroutine, so it must avoid calling functions
// that are restricted to the goroutine running the test or benchmark function,
// such as [testing.common.FailNow] and [testing.common.Fatalf].
type notificationHandler func(testing.TB, ipnauth.Actor, *ipn.Notify) bool

// wantedNotification names a [notificationHandler] that processes a notification
// the test expects and wants to receive. The name is used to report notifications
// that haven't been received within the expected timeout.
type wantedNotification struct {
	name string
	cond notificationHandler
}

// notificationWatcher observes [LocalBackend] notifications as the specified actor,
// reporting missing but expected notifications using [testing.common.Error],
// and delegating the handling of unexpected notifications to the [notificationHandler]s.
type notificationWatcher struct {
	tb    testing.TB
	lb    *LocalBackend
	actor ipnauth.Actor

	mu          sync.Mutex
	mask        ipn.NotifyWatchOpt
	want        []wantedNotification  // notifications we want to receive
	unexpected  []notificationHandler // funcs that are called to check any other notifications
	ctxCancel   context.CancelFunc    // cancels the outstanding [LocalBackend.WatchNotificationsAs] call
	got         []*ipn.Notify         // all notifications, both wanted and unexpected, we've received so far
	gotWanted   []*ipn.Notify         // only the expected notifications; holds nil for any notification that hasn't been received
	gotWantedCh chan struct{}         // closed when we have received the last wanted notification
	doneCh      chan struct{}         // closed when [LocalBackend.WatchNotificationsAs] returns
}

func newNotificationWatcher(tb testing.TB, lb *LocalBackend, actor ipnauth.Actor) *notificationWatcher {
	return &notificationWatcher{tb: tb, lb: lb, actor: actor}
}

func (w *notificationWatcher) watch(mask ipn.NotifyWatchOpt, wanted []wantedNotification, unexpected ...notificationHandler) {
	w.tb.Helper()

	// Cancel any outstanding [LocalBackend.WatchNotificationsAs] calls.
	w.mu.Lock()
	ctxCancel := w.ctxCancel
	doneCh := w.doneCh
	w.mu.Unlock()
	if doneCh != nil {
		ctxCancel()
		<-doneCh
	}

	doneCh = make(chan struct{})
	gotWantedCh := make(chan struct{})
	ctx, ctxCancel := context.WithCancel(context.Background())
	w.tb.Cleanup(func() {
		ctxCancel()
		<-doneCh
	})

	w.mu.Lock()
	w.mask = mask
	w.want = wanted
	w.unexpected = unexpected
	w.ctxCancel = ctxCancel
	w.got = nil
	w.gotWanted = make([]*ipn.Notify, len(wanted))
	w.gotWantedCh = gotWantedCh
	w.doneCh = doneCh
	w.mu.Unlock()

	watchAddedCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		if len(wanted) == 0 {
			close(gotWantedCh)
			if len(unexpected) == 0 {
				close(watchAddedCh)
				return
			}
		}

		var nextWantIdx int
		w.lb.WatchNotificationsAs(ctx, w.actor, w.mask, func() { close(watchAddedCh) }, func(notify *ipn.Notify) (keepGoing bool) {
			w.tb.Helper()

			w.mu.Lock()
			defer w.mu.Unlock()
			w.got = append(w.got, notify)

			wanted := false
			for i := nextWantIdx; i < len(w.want); i++ {
				if wanted = w.want[i].cond(w.tb, w.actor, notify); wanted {
					w.gotWanted[i] = notify
					nextWantIdx = i + 1
					break
				}
			}

			if wanted && nextWantIdx == len(w.want) {
				close(w.gotWantedCh)
				if len(w.unexpected) == 0 {
					// If we have received the last wanted notification,
					// and we don't have any handlers for the unexpected notifications,
					// we can stop the watcher right away.
					return false
				}

			}

			if !wanted {
				// If we've received a notification we didn't expect,
				// it could either be an unwanted notification caused by a bug
				// or just a miscellaneous one that's irrelevant for the current test.
				// Call unexpected notification handlers, if any, to
				// check and fail the test if necessary.
				for _, h := range w.unexpected {
					if h(w.tb, w.actor, notify) {
						break
					}
				}
			}

			return true
		})
	}()
	<-watchAddedCh
}

func (w *notificationWatcher) check() []*ipn.Notify {
	w.tb.Helper()

	w.mu.Lock()
	cancel := w.ctxCancel
	gotWantedCh := w.gotWantedCh
	checkUnexpected := len(w.unexpected) != 0
	doneCh := w.doneCh
	w.mu.Unlock()

	// Wait for up to 10 seconds to receive expected notifications.
	timeout := 10 * time.Second
	for {
		select {
		case <-gotWantedCh:
			if checkUnexpected {
				gotWantedCh = nil
				// But do not wait longer than 500ms for unexpected notifications after
				// the expected notifications have been received.
				timeout = 500 * time.Millisecond
				continue
			}
		case <-doneCh:
			// [LocalBackend.WatchNotificationsAs] has already returned, so no further
			// notifications will be received. There's no reason to wait any longer.
		case <-time.After(timeout):
		}
		cancel()
		<-doneCh
		break
	}

	// Report missing notifications, if any, and log all received notifications,
	// including both expected and unexpected ones.
	w.mu.Lock()
	defer w.mu.Unlock()
	if hasMissing := slices.Contains(w.gotWanted, nil); hasMissing {
		want := make([]string, len(w.want))
		got := make([]string, 0, len(w.want))
		for i, wn := range w.want {
			want[i] = wn.name
			if w.gotWanted[i] != nil {
				got = append(got, wn.name)
			}
		}
		w.tb.Errorf("Notifications(%s): got %q; want %q", actorDescriptionForTest(w.actor), strings.Join(got, ", "), strings.Join(want, ", "))
		for i, n := range w.got {
			w.tb.Logf("%d. %v", i, n)
		}
		return nil
	}

	return w.gotWanted
}

func actorDescriptionForTest(actor ipnauth.Actor) string {
	var parts []string
	if actor != nil {
		if name, _ := actor.Username(); name != "" {
			parts = append(parts, name)
		}
		if uid := actor.UserID(); uid != "" {
			parts = append(parts, string(uid))
		}
		if clientID, _ := actor.ClientID(); clientID != ipnauth.NoClientID {
			parts = append(parts, clientID.String())
		}
	}
	return fmt.Sprintf("Actor{%s}", strings.Join(parts, ", "))
}

func TestLoginNotifications(t *testing.T) {
	const (
		enableLogging = true
		controlURL    = "https://localhost:1/"
		loginURL      = "https://localhost:1/1"
	)

	wantBrowseToURL := wantedNotification{
		name: "BrowseToURL",
		cond: func(t testing.TB, actor ipnauth.Actor, n *ipn.Notify) bool {
			if n.BrowseToURL != nil && *n.BrowseToURL != loginURL {
				t.Errorf("BrowseToURL (%s): got %q; want %q", actorDescriptionForTest(actor), *n.BrowseToURL, loginURL)
				return false
			}
			return n.BrowseToURL != nil
		},
	}
	unexpectedBrowseToURL := func(t testing.TB, actor ipnauth.Actor, n *ipn.Notify) bool {
		if n.BrowseToURL != nil {
			t.Errorf("Unexpected BrowseToURL(%s): %v", actorDescriptionForTest(actor), n)
			return true
		}
		return false
	}

	tests := []struct {
		name            string
		logInAs         ipnauth.Actor
		urlExpectedBy   []ipnauth.Actor
		urlUnexpectedBy []ipnauth.Actor
	}{
		{
			name:          "NoObservers",
			logInAs:       &ipnauth.TestActor{UID: "A"},
			urlExpectedBy: []ipnauth.Actor{}, // ensure that it does not panic if no one is watching
		},
		{
			name:          "SingleUser",
			logInAs:       &ipnauth.TestActor{UID: "A"},
			urlExpectedBy: []ipnauth.Actor{&ipnauth.TestActor{UID: "A"}},
		},
		{
			name:          "SameUser/TwoSessions/NoCID",
			logInAs:       &ipnauth.TestActor{UID: "A"},
			urlExpectedBy: []ipnauth.Actor{&ipnauth.TestActor{UID: "A"}, &ipnauth.TestActor{UID: "A"}},
		},
		{
			name:            "SameUser/TwoSessions/OneWithCID",
			logInAs:         &ipnauth.TestActor{UID: "A", CID: ipnauth.ClientIDFrom("123")},
			urlExpectedBy:   []ipnauth.Actor{&ipnauth.TestActor{UID: "A", CID: ipnauth.ClientIDFrom("123")}},
			urlUnexpectedBy: []ipnauth.Actor{&ipnauth.TestActor{UID: "A"}},
		},
		{
			name:            "SameUser/TwoSessions/BothWithCID",
			logInAs:         &ipnauth.TestActor{UID: "A", CID: ipnauth.ClientIDFrom("123")},
			urlExpectedBy:   []ipnauth.Actor{&ipnauth.TestActor{UID: "A", CID: ipnauth.ClientIDFrom("123")}},
			urlUnexpectedBy: []ipnauth.Actor{&ipnauth.TestActor{UID: "A", CID: ipnauth.ClientIDFrom("456")}},
		},
		{
			name:            "DifferentUsers/NoCID",
			logInAs:         &ipnauth.TestActor{UID: "A"},
			urlExpectedBy:   []ipnauth.Actor{&ipnauth.TestActor{UID: "A"}},
			urlUnexpectedBy: []ipnauth.Actor{&ipnauth.TestActor{UID: "B"}},
		},
		{
			name:            "DifferentUsers/SameCID",
			logInAs:         &ipnauth.TestActor{UID: "A"},
			urlExpectedBy:   []ipnauth.Actor{&ipnauth.TestActor{UID: "A", CID: ipnauth.ClientIDFrom("123")}},
			urlUnexpectedBy: []ipnauth.Actor{&ipnauth.TestActor{UID: "B", CID: ipnauth.ClientIDFrom("123")}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			lb := newLocalBackendWithTestControl(t, enableLogging, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
				return newClient(tb, opts)
			})
			if _, err := lb.EditPrefs(&ipn.MaskedPrefs{ControlURLSet: true, Prefs: ipn.Prefs{ControlURL: controlURL}}); err != nil {
				t.Fatalf("(*EditPrefs).Start(): %v", err)
			}
			if err := lb.Start(ipn.Options{}); err != nil {
				t.Fatalf("(*LocalBackend).Start(): %v", err)
			}

			sessions := make([]*notificationWatcher, 0, len(tt.urlExpectedBy)+len(tt.urlUnexpectedBy))
			for _, actor := range tt.urlExpectedBy {
				session := newNotificationWatcher(t, lb, actor)
				session.watch(0, []wantedNotification{wantBrowseToURL})
				sessions = append(sessions, session)
			}
			for _, actor := range tt.urlUnexpectedBy {
				session := newNotificationWatcher(t, lb, actor)
				session.watch(0, nil, unexpectedBrowseToURL)
				sessions = append(sessions, session)
			}

			if err := lb.StartLoginInteractiveAs(context.Background(), tt.logInAs); err != nil {
				t.Fatal(err)
			}

			lb.cc.(*mockControl).send(sendOpt{url: loginURL})

			var wg sync.WaitGroup
			wg.Add(len(sessions))
			for _, sess := range sessions {
				go func() { // check all sessions in parallel
					sess.check()
					wg.Done()
				}()
			}
			wg.Wait()
		})
	}
}

// TestConfigFileReload tests that the LocalBackend reloads its configuration
// when the configuration file changes.
func TestConfigFileReload(t *testing.T) {
	type testCase struct {
		name    string
		initial *conffile.Config
		updated *conffile.Config
		checkFn func(*testing.T, *LocalBackend)
	}

	tests := []testCase{
		{
			name: "hostname_change",
			initial: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:  "alpha0",
					Hostname: new("initial-host"),
				},
			},
			updated: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:  "alpha0",
					Hostname: new("updated-host"),
				},
			},
			checkFn: func(t *testing.T, b *LocalBackend) {
				if got := b.Prefs().Hostname(); got != "updated-host" {
					t.Errorf("hostname = %q; want updated-host", got)
				}
			},
		},
		{
			name: "start_advertising_services",
			initial: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version: "alpha0",
				},
			},
			updated: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:           "alpha0",
					AdvertiseServices: []string{"svc:abc", "svc:def"},
				},
			},
			checkFn: func(t *testing.T, b *LocalBackend) {
				if got := b.Prefs().AdvertiseServices().AsSlice(); !reflect.DeepEqual(got, []string{"svc:abc", "svc:def"}) {
					t.Errorf("AdvertiseServices = %v; want [svc:abc, svc:def]", got)
				}
			},
		},
		{
			name: "change_advertised_services",
			initial: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:           "alpha0",
					AdvertiseServices: []string{"svc:abc", "svc:def"},
				},
			},
			updated: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:           "alpha0",
					AdvertiseServices: []string{"svc:abc", "svc:ghi"},
				},
			},
			checkFn: func(t *testing.T, b *LocalBackend) {
				if got := b.Prefs().AdvertiseServices().AsSlice(); !reflect.DeepEqual(got, []string{"svc:abc", "svc:ghi"}) {
					t.Errorf("AdvertiseServices = %v; want [svc:abc, svc:ghi]", got)
				}
			},
		},
		{
			name: "unset_advertised_services",
			initial: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:           "alpha0",
					AdvertiseServices: []string{"svc:abc"},
				},
			},
			updated: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version: "alpha0",
				},
			},
			checkFn: func(t *testing.T, b *LocalBackend) {
				if b.Prefs().AdvertiseServices().Len() != 0 {
					t.Errorf("got %d AdvertiseServices wants none", b.Prefs().AdvertiseServices().Len())
				}
			},
		},
		{
			name: "enable_relay_server",
			initial: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version: "alpha0",
				},
			},
			updated: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:                    "alpha0",
					RelayServerPort:            new(uint16(12345)),
					RelayServerStaticEndpoints: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:40000")},
				},
			},
			checkFn: func(t *testing.T, b *LocalBackend) {
				pv := b.Prefs()
				if port, ok := pv.RelayServerPort().GetOk(); !ok || port != 12345 {
					t.Errorf("RelayServerPort = (%d, %v); want (12345, true)", port, ok)
				}
				if got := pv.RelayServerStaticEndpoints().AsSlice(); !slices.Equal(got, []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:40000")}) {
					t.Errorf("RelayServerStaticEndpoints = %v; want [[2001:db8::1]:40000]", got)
				}
			},
		},
		{
			// Disabling: a config that omits the relay server fields
			// must clear any previously configured values, because
			// ToPrefs sets the masks unconditionally.
			name: "disable_relay_server",
			initial: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:                    "alpha0",
					RelayServerPort:            new(uint16(12345)),
					RelayServerStaticEndpoints: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:40000")},
				},
			},
			updated: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version: "alpha0",
				},
			},
			checkFn: func(t *testing.T, b *LocalBackend) {
				pv := b.Prefs()
				if _, ok := pv.RelayServerPort().GetOk(); ok {
					t.Errorf("RelayServerPort = %v; want disabled", pv.RelayServerPort())
				}
				if got := pv.RelayServerStaticEndpoints().AsSlice(); len(got) != 0 {
					t.Errorf("RelayServerStaticEndpoints = %v; want empty", got)
				}
			},
		},
		{
			name: "change_relay_server_port",
			initial: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:         "alpha0",
					RelayServerPort: new(uint16(12345)),
				},
			},
			updated: &conffile.Config{
				Parsed: ipn.ConfigVAlpha{
					Version:         "alpha0",
					RelayServerPort: new(uint16(54321)),
				},
			},
			checkFn: func(t *testing.T, b *LocalBackend) {
				pv := b.Prefs()
				if port, ok := pv.RelayServerPort().GetOk(); !ok || port != 54321 {
					t.Errorf("RelayServerPort = (%d, %v); want (54321, true)", port, ok)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "tailscale.conf")

			// Write initial config
			initialJSON, err := json.Marshal(tc.initial.Parsed)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, initialJSON, 0644); err != nil {
				t.Fatal(err)
			}

			// Create backend with initial config
			tc.initial.Path = path
			tc.initial.Raw = initialJSON
			sys := tsd.NewSystem()
			sys.InitialConfig = tc.initial
			b := newTestLocalBackendWithSys(t, sys)

			// Update config file
			updatedJSON, err := json.Marshal(tc.updated.Parsed)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, updatedJSON, 0644); err != nil {
				t.Fatal(err)
			}

			// Trigger reload
			if ok, err := b.ReloadConfig(); !ok || err != nil {
				t.Fatalf("ReloadConfig() = %v, %v; want true, nil", ok, err)
			}

			// Check outcome
			tc.checkFn(t, b)
		})
	}
}

func TestGetVIPServices(t *testing.T) {
	tests := []struct {
		name        string
		advertised  []string
		serveConfig *ipn.ServeConfig
		want        []*tailcfg.VIPService
	}{
		{
			"advertised-only",
			[]string{"svc:abc", "svc:def"},
			&ipn.ServeConfig{},
			[]*tailcfg.VIPService{
				{
					Name:   "svc:abc",
					Active: true,
				},
				{
					Name:   "svc:def",
					Active: true,
				},
			},
		},
		{
			"served-only",
			[]string{},
			&ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {Tun: true},
				},
			},
			[]*tailcfg.VIPService{
				{
					Name:  "svc:abc",
					Ports: []tailcfg.ProtoPortRange{{Ports: tailcfg.PortRangeAny}},
				},
			},
		},
		{
			"served-and-advertised",
			[]string{"svc:abc"},
			&ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {Tun: true},
				},
			},
			[]*tailcfg.VIPService{
				{
					Name:   "svc:abc",
					Active: true,
					Ports:  []tailcfg.ProtoPortRange{{Ports: tailcfg.PortRangeAny}},
				},
			},
		},
		{
			"served-and-advertised-different-service",
			[]string{"svc:def"},
			&ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {Tun: true},
				},
			},
			[]*tailcfg.VIPService{
				{
					Name:  "svc:abc",
					Ports: []tailcfg.ProtoPortRange{{Ports: tailcfg.PortRangeAny}},
				},
				{
					Name:   "svc:def",
					Active: true,
				},
			},
		},
		{
			"served-with-port-ranges-one-range-single",
			[]string{},
			&ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {TCP: map[uint16]*ipn.TCPPortHandler{
						80: {HTTPS: true},
					}},
				},
			},
			[]*tailcfg.VIPService{
				{
					Name:  "svc:abc",
					Ports: []tailcfg.ProtoPortRange{{Proto: 6, Ports: tailcfg.PortRange{First: 80, Last: 80}}},
				},
			},
		},
		{
			"served-with-port-ranges-one-range-multiple",
			[]string{},
			&ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {TCP: map[uint16]*ipn.TCPPortHandler{
						80: {HTTPS: true},
						81: {HTTPS: true},
						82: {HTTPS: true},
					}},
				},
			},
			[]*tailcfg.VIPService{
				{
					Name:  "svc:abc",
					Ports: []tailcfg.ProtoPortRange{{Proto: 6, Ports: tailcfg.PortRange{First: 80, Last: 82}}},
				},
			},
		},
		{
			"served-with-port-ranges-multiple-ranges",
			[]string{},
			&ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {TCP: map[uint16]*ipn.TCPPortHandler{
						80:   {HTTPS: true},
						81:   {HTTPS: true},
						82:   {HTTPS: true},
						1212: {HTTPS: true},
						1213: {HTTPS: true},
						1214: {HTTPS: true},
					}},
				},
			},
			[]*tailcfg.VIPService{
				{
					Name: "svc:abc",
					Ports: []tailcfg.ProtoPortRange{
						{Proto: 6, Ports: tailcfg.PortRange{First: 80, Last: 82}},
						{Proto: 6, Ports: tailcfg.PortRange{First: 1212, Last: 1214}},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lb := newLocalBackendWithTestControl(t, false, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
				return newClient(tb, opts)
			})
			lb.serveConfig = tt.serveConfig.View()
			prefs := &ipn.Prefs{
				AdvertiseServices: tt.advertised,
			}
			got := lb.vipServicesFromPrefsLocked(prefs.View())
			slices.SortFunc(got, func(a, b *tailcfg.VIPService) int {
				return strings.Compare(a.Name.String(), b.Name.String())
			})
			if !reflect.DeepEqual(tt.want, got) {
				t.Logf("want:")
				for _, s := range tt.want {
					t.Logf("%+v", s)
				}
				t.Logf("got:")
				for _, s := range got {
					t.Logf("%+v", s)
				}
				t.Fail()
				return
			}
		})
	}
}

func TestUpdatePrefsOnSysPolicyChange(t *testing.T) {
	const enableLogging = false

	type fieldChange struct {
		name string
		want any
	}

	wantPrefsChanges := func(want ...fieldChange) *wantedNotification {
		return &wantedNotification{
			name: "Prefs",
			cond: func(t testing.TB, actor ipnauth.Actor, n *ipn.Notify) bool {
				if n.Prefs != nil {
					prefs := reflect.Indirect(reflect.ValueOf(n.Prefs.AsStruct()))
					for _, f := range want {
						got := prefs.FieldByName(f.name).Interface()
						if !reflect.DeepEqual(got, f.want) {
							t.Errorf("%v: got %v; want %v", f.name, got, f.want)
						}
					}
				}
				return n.Prefs != nil
			},
		}
	}

	unexpectedPrefsChange := func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
		if n.Prefs != nil {
			t.Errorf("Unexpected Prefs: %v", n.Prefs.Pretty())
			return true
		}
		return false
	}

	tests := []struct {
		name           string
		initialPrefs   *ipn.Prefs
		stringSettings []source.TestSetting[string]
		want           *wantedNotification
	}{
		{
			name:           "ShieldsUp/True",
			stringSettings: []source.TestSetting[string]{source.TestSettingOf(pkey.EnableIncomingConnections, "never")},
			want:           wantPrefsChanges(fieldChange{"ShieldsUp", true}),
		},
		{
			name:           "ShieldsUp/False",
			initialPrefs:   &ipn.Prefs{ShieldsUp: true},
			stringSettings: []source.TestSetting[string]{source.TestSettingOf(pkey.EnableIncomingConnections, "always")},
			want:           wantPrefsChanges(fieldChange{"ShieldsUp", false}),
		},
		{
			name:           "ExitNodeID",
			stringSettings: []source.TestSetting[string]{source.TestSettingOf(pkey.ExitNodeID, "foo")},
			want:           wantPrefsChanges(fieldChange{"ExitNodeID", tailcfg.StableNodeID("foo")}),
		},
		{
			name:           "EnableRunExitNode",
			stringSettings: []source.TestSetting[string]{source.TestSettingOf(pkey.EnableRunExitNode, "always")},
			want:           wantPrefsChanges(fieldChange{"AdvertiseRoutes", []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()}}),
		},
		{
			name: "Multiple",
			initialPrefs: &ipn.Prefs{
				ExitNodeAllowLANAccess: true,
			},
			stringSettings: []source.TestSetting[string]{
				source.TestSettingOf(pkey.EnableServerMode, "always"),
				source.TestSettingOf(pkey.ExitNodeAllowLANAccess, "never"),
				source.TestSettingOf(pkey.ExitNodeIP, "127.0.0.1"),
			},
			want: wantPrefsChanges(
				fieldChange{"ForceDaemon", true},
				fieldChange{"ExitNodeAllowLANAccess", false},
				fieldChange{"ExitNodeIP", netip.MustParseAddr("127.0.0.1")},
			),
		},
		{
			name: "NoChange",
			initialPrefs: &ipn.Prefs{
				CorpDNS:         true,
				ExitNodeID:      "foo",
				AdvertiseRoutes: []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()},
			},
			stringSettings: []source.TestSetting[string]{
				source.TestSettingOf(pkey.EnableTailscaleDNS, "always"),
				source.TestSettingOf(pkey.ExitNodeID, "foo"),
				source.TestSettingOf(pkey.EnableRunExitNode, "always"),
			},
			want: nil, // syspolicy settings match the preferences; no change notification is expected.
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var polc policytest.Config
			polc.EnableRegisterChangeCallback()

			sys := tsd.NewSystem()
			sys.PolicyClient.Set(polc)
			lb := newLocalBackendWithSysAndTestControl(t, enableLogging, sys, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
				opts.PolicyClient = polc
				return newClient(tb, opts)
			})
			if tt.initialPrefs != nil {
				lb.ForTest().SetPrefs(tt.initialPrefs)
			}
			if err := lb.Start(ipn.Options{}); err != nil {
				t.Fatalf("(*LocalBackend).Start(): %v", err)
			}

			nw := newNotificationWatcher(t, lb, &ipnauth.TestActor{})
			if tt.want != nil {
				nw.watch(0, []wantedNotification{*tt.want})
			} else {
				nw.watch(0, nil, unexpectedPrefsChange)
			}

			var batch policytest.Config
			for _, ss := range tt.stringSettings {
				batch.Set(ss.Key, ss.Value)
			}
			polc.SetMultiple(batch)

			nw.check()
		})
	}
}

func TestUpdateIngressAndServiceHashLocked(t *testing.T) {
	prefs := ipn.NewPrefs().View()
	previousSC := &ipn.ServeConfig{
		Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
			"svc:abc": {Tun: true},
		},
	}
	tests := []struct {
		name              string
		hi                *tailcfg.Hostinfo
		hasPreviousSC     bool // whether to overwrite the ServeConfig hash in the Hostinfo using previousSC
		sc                *ipn.ServeConfig
		wantIngress       bool
		wantWireIngress   bool
		wantControlUpdate bool
	}{
		{
			name: "no_hostinfo_no_serve_config",
			hi:   nil,
		},
		{
			name: "empty_hostinfo_no_serve_config",
			hi:   &tailcfg.Hostinfo{},
		},
		{
			name: "empty_hostinfo_funnel_enabled",
			hi:   &tailcfg.Hostinfo{},
			sc: &ipn.ServeConfig{
				AllowFunnel: map[ipn.HostPort]bool{
					"tailnet.xyz:443": true,
				},
			},
			wantIngress:       true,
			wantWireIngress:   false, // implied by wantIngress
			wantControlUpdate: true,
		},
		{
			name: "empty_hostinfo_service_configured",
			hi:   &tailcfg.Hostinfo{},
			sc: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {Tun: true},
				},
			},
			wantControlUpdate: true,
		},
		{
			name: "empty_hostinfo_funnel_disabled",
			hi:   &tailcfg.Hostinfo{},
			sc: &ipn.ServeConfig{
				AllowFunnel: map[ipn.HostPort]bool{
					"tailnet.xyz:443": false,
				},
			},
			wantWireIngress:   true, // true if there is any AllowFunnel block
			wantControlUpdate: true,
		},
		{
			name: "empty_hostinfo_no_funnel_no_service",
			hi:   &tailcfg.Hostinfo{},
			sc: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{
					80: {HTTPS: true},
				},
			},
		},
		{
			name: "funnel_enabled_no_change",
			hi: &tailcfg.Hostinfo{
				IngressEnabled: true,
			},
			sc: &ipn.ServeConfig{
				AllowFunnel: map[ipn.HostPort]bool{
					"tailnet.xyz:443": true,
				},
			},
			wantIngress:     true,
			wantWireIngress: false, // implied by wantIngress
		},
		{
			name:          "service_hash_no_change",
			hi:            &tailcfg.Hostinfo{},
			hasPreviousSC: true,
			sc: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {Tun: true},
				},
			},
		},
		{
			name: "funnel_disabled_no_change",
			hi: &tailcfg.Hostinfo{
				WireIngress: true,
			},
			sc: &ipn.ServeConfig{
				AllowFunnel: map[ipn.HostPort]bool{
					"tailnet.xyz:443": false,
				},
			},
			wantWireIngress: true, // true if there is any AllowFunnel block
		},
		{
			name:              "service_got_removed",
			hi:                &tailcfg.Hostinfo{},
			hasPreviousSC:     true,
			sc:                &ipn.ServeConfig{},
			wantControlUpdate: true,
		},
		{
			name: "funnel_changes_to_disabled",
			hi: &tailcfg.Hostinfo{
				IngressEnabled: true,
			},
			sc: &ipn.ServeConfig{
				AllowFunnel: map[ipn.HostPort]bool{
					"tailnet.xyz:443": false,
				},
			},
			wantWireIngress:   true, // true if there is any AllowFunnel block
			wantControlUpdate: true,
		},
		{
			name: "funnel_changes_to_enabled",
			hi: &tailcfg.Hostinfo{
				WireIngress: true,
			},
			sc: &ipn.ServeConfig{
				AllowFunnel: map[ipn.HostPort]bool{
					"tailnet.xyz:443": true,
				},
			},
			wantIngress:       true,
			wantWireIngress:   false, // implied by wantIngress
			wantControlUpdate: true,
		},
		{
			name: "both_funnel_and_service_changes",
			hi: &tailcfg.Hostinfo{
				IngressEnabled: true,
			},
			sc: &ipn.ServeConfig{
				AllowFunnel: map[ipn.HostPort]bool{
					"tailnet.xyz:443": false,
				},
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:abc": {Tun: true},
				},
			},
			wantWireIngress:   true, // true if there is any AllowFunnel block
			wantControlUpdate: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := newTestLocalBackend(t)
			b.hostinfo = tt.hi
			if tt.hasPreviousSC {
				b.mu.Lock()
				b.serveConfig = previousSC.View()
				b.hostinfo.ServicesHash = vipServiceHash(b.logf, b.vipServicesFromPrefsLocked(prefs))
				b.mu.Unlock()
			}
			b.serveConfig = tt.sc.View()
			allDone := make(chan bool, 1)
			defer b.goTracker.AddDoneCallback(func() {
				b.mu.Lock()
				defer b.mu.Unlock()
				if b.goTracker.RunningGoroutines() > 0 {
					return
				}
				select {
				case allDone <- true:
				default:
				}
			})()

			was := b.goTracker.StartedGoroutines()
			b.maybeSentHostinfoIfChangedLocked(prefs)

			if tt.hi != nil {
				if tt.hi.IngressEnabled != tt.wantIngress {
					t.Errorf("IngressEnabled = %v, want %v", tt.hi.IngressEnabled, tt.wantIngress)
				}
				if tt.hi.WireIngress != tt.wantWireIngress {
					t.Errorf("WireIngress = %v, want %v", tt.hi.WireIngress, tt.wantWireIngress)
				}
				b.mu.Lock()
				svcHash := vipServiceHash(b.logf, b.vipServicesFromPrefsLocked(prefs))
				b.mu.Unlock()
				if tt.hi.ServicesHash != svcHash {
					t.Errorf("ServicesHash = %v, want %v", tt.hi.ServicesHash, svcHash)
				}
			}

			startedGoroutine := b.goTracker.StartedGoroutines() != was
			if startedGoroutine != tt.wantControlUpdate {
				t.Errorf("control update triggered = %v, want %v", startedGoroutine, tt.wantControlUpdate)
			}

			if startedGoroutine {
				select {
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for goroutine to finish")
				case <-allDone:
				}
			}
		})
	}
}

// TestSrcCapPacketFilter tests that LocalBackend handles packet filters with
// SrcCaps instead of Srcs (IPs)
func TestSrcCapPacketFilter(t *testing.T) {
	lb := newLocalBackendWithTestControl(t, false, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
		return newClient(tb, opts)
	})
	if err := lb.Start(ipn.Options{}); err != nil {
		t.Fatalf("(*LocalBackend).Start(): %v", err)
	}

	var k key.NodePublic
	must.Do(k.UnmarshalText([]byte("nodekey:5c8f86d5fc70d924e55f02446165a5dae8f822994ad26bcf4b08fd841f9bf261")))

	controlClient := lb.cc.(*mockControl)
	controlClient.send(sendOpt{nm: &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			Addresses: []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				Addresses: []netip.Prefix{netip.MustParsePrefix("2.2.2.2/32")},
				ID:        2,
				Key:       k,
				CapMap:    tailcfg.NodeCapMap{"cap-X": nil}, // node 2 has cap
			}).View(),
			(&tailcfg.Node{
				Addresses: []netip.Prefix{netip.MustParsePrefix("3.3.3.3/32")},
				ID:        3,
				Key:       k,
				CapMap:    tailcfg.NodeCapMap{}, // node 3 does not have the cap
			}).View(),
		},
		PacketFilter: []filtertype.Match{{
			IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}),
			SrcCaps: []nodecap.Cap{"cap-X"}, // cap in packet filter rule
			Dsts: []filtertype.NetPortRange{{
				Net: netip.MustParsePrefix("1.1.1.1/32"),
				Ports: filtertype.PortRange{
					First: 22,
					Last:  22,
				},
			}},
		}},
	}})

	f := lb.ForTest().GetFilter()
	res := f.Check(netip.MustParseAddr("2.2.2.2"), netip.MustParseAddr("1.1.1.1"), 22, ipproto.TCP)
	if res != filter.Accept {
		t.Errorf("Check(2.2.2.2, ...) = %s, want %s", res, filter.Accept)
	}

	res = f.Check(netip.MustParseAddr("3.3.3.3"), netip.MustParseAddr("1.1.1.1"), 22, ipproto.TCP)
	if !res.IsDrop() {
		t.Error("IsDrop() for node without cap = false, want true")
	}
}

func TestSrcCapPacketFilterUnsignedPeer(t *testing.T) {
	lb := newLocalBackendWithTestControl(t, false, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
		return newClient(tb, opts)
	})
	if err := lb.Start(ipn.Options{}); err != nil {
		t.Fatalf("(*LocalBackend).Start(): %v", err)
	}

	var signedKey, unsignedKey key.NodePublic
	must.Do(signedKey.UnmarshalText([]byte("nodekey:5c8f86d5fc70d924e55f02446165a5dae8f822994ad26bcf4b08fd841f9bf261")))
	must.Do(unsignedKey.UnmarshalText([]byte("nodekey:6c8f86d5fc70d924e55f02446165a5dae8f822994ad26bcf4b08fd841f9bf262")))

	controlClient := lb.cc.(*mockControl)
	controlClient.send(sendOpt{nm: &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			Addresses: []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
		}).View(),
		Peers: []tailcfg.NodeView{
			// A normal (signed) peer holding cap-X: it should be accepted.
			(&tailcfg.Node{
				Addresses: []netip.Prefix{netip.MustParsePrefix("2.2.2.2/32")},
				ID:        2,
				Key:       signedKey,
				CapMap:    tailcfg.NodeCapMap{"cap-X": nil},
			}).View(),
			// An unsigned peer that control has also granted cap-X: it must be
			// dropped despite holding the capability, because tailnet lock does
			// not trust it.
			(&tailcfg.Node{
				Addresses:           []netip.Prefix{netip.MustParsePrefix("3.3.3.3/32")},
				ID:                  3,
				Key:                 unsignedKey,
				UnsignedPeerAPIOnly: true,
				CapMap:              tailcfg.NodeCapMap{"cap-X": nil},
			}).View(),
		},
		PacketFilter: []filtertype.Match{{
			IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}),
			SrcCaps: []nodecap.Cap{"cap-X"},
			Dsts: []filtertype.NetPortRange{{
				Net: netip.MustParsePrefix("1.1.1.1/32"),
				Ports: filtertype.PortRange{
					First: 22,
					Last:  22,
				},
			}},
		}},
	}})

	f := lb.ForTest().GetFilter()

	// The signed peer with the capability is accepted
	if res := f.Check(netip.MustParseAddr("2.2.2.2"), netip.MustParseAddr("1.1.1.1"), 22, ipproto.TCP); res != filter.Accept {
		t.Errorf("Check(signed 2.2.2.2, ...) = %s, want %s", res, filter.Accept)
	}

	// The unsigned peer with the same capability is dropped
	if res := f.Check(netip.MustParseAddr("3.3.3.3"), netip.MustParseAddr("1.1.1.1"), 22, ipproto.TCP); !res.IsDrop() {
		t.Errorf("Check(unsigned 3.3.3.3, ...) = %s, want drop", res)
	}

	// Directly exercise the runtime capability test used by the filter
	if lb.srcIPHasCapForFilter(netip.MustParseAddr("3.3.3.3"), "cap-X") {
		t.Error("srcIPHasCapForFilter returned true for UnsignedPeerAPIOnly peer")
	}
	if !lb.srcIPHasCapForFilter(netip.MustParseAddr("2.2.2.2"), "cap-X") {
		t.Error("srcIPHasCapForFilter returned false for signed peer with cap")
	}
}

// TestCapsGrantPacketFilterUnsignedPeer verifies that a CapGrant-style packet filter match
// (Srcs + Caps, no Dsts) whose broad Srcs covers an unsigned peer's AllowedIPs does NOT cause
// the packet filter to be discarded: a grant alone permits no traffic, so legitimate rules for
// signed peers must keep working.
func TestCapsGrantPacketFilterUnsignedPeer(t *testing.T) {
	lb := newLocalBackendWithTestControl(t, false, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
		return newClient(tb, opts)
	})
	if err := lb.Start(ipn.Options{}); err != nil {
		t.Fatalf("(*LocalBackend).Start(): %v", err)
	}

	var signedKey, unsignedKey key.NodePublic
	must.Do(signedKey.UnmarshalText([]byte("nodekey:5c8f86d5fc70d924e55f02446165a5dae8f822994ad26bcf4b08fd841f9bf261")))
	must.Do(unsignedKey.UnmarshalText([]byte("nodekey:6c8f86d5fc70d924e55f02446165a5dae8f822994ad26bcf4b08fd841f9bf262")))

	controlClient := lb.cc.(*mockControl)
	// Send a netmap with:
	//  - a broad CapGrant-style match (Srcs 0.0.0.0/0) covering both peers
	//  - a legitimate traffic rule for the signed peer
	controlClient.send(sendOpt{nm: &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			Addresses: []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")},
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				Addresses:  []netip.Prefix{netip.MustParsePrefix("2.2.2.2/32")},
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("2.2.2.2/32")},
				ID:         2,
				Key:        signedKey,
			}).View(),
			(&tailcfg.Node{
				Addresses:           []netip.Prefix{netip.MustParsePrefix("3.3.3.3/32")},
				AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("3.3.3.3/32")},
				ID:                  3,
				Key:                 unsignedKey,
				UnsignedPeerAPIOnly: true,
			}).View(),
		},
		PacketFilter: []filtertype.Match{
			{
				// Broad grant covering both peers: must NOT trigger vetting
				Srcs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
				Caps: []filtertype.CapMatch{{
					Dst: netip.MustParsePrefix("1.1.1.1/32"),
					Cap: "cap-X",
				}},
			},
			{
				// Legitimate traffic rule for the signed peer
				IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP}),
				Srcs:    []netip.Prefix{netip.MustParsePrefix("2.2.2.2/32")},
				Dsts: []filtertype.NetPortRange{{
					Net:   netip.MustParsePrefix("1.1.1.1/32"),
					Ports: filtertype.PortRange{First: 22, Last: 22},
				}},
			},
		},
	}})

	f := lb.ForTest().GetFilter()

	// The filter must be installed, not discarded: the signed peer's legitimate traffic rule accepts traffic
	if res := f.Check(netip.MustParseAddr("2.2.2.2"), netip.MustParseAddr("1.1.1.1"), 22, ipproto.TCP); res != filter.Accept {
		t.Errorf("Check(signed 2.2.2.2, ...) = %s, want %s (filter must not be discarded for a caps-only grant)", res, filter.Accept)
	}

	// The unsigned peer has no traffic rule, so its packets are dropped
	if res := f.Check(netip.MustParseAddr("3.3.3.3"), netip.MustParseAddr("1.1.1.1"), 22, ipproto.TCP); !res.IsDrop() {
		t.Errorf("Check(unsigned 3.3.3.3, ...) = %s, want drop", res)
	}

	// The unsigned peer is denied the granted capability at resolution time
	if caps := lb.PeerCapsForIP(netip.MustParseAddr("3.3.3.3"), netip.MustParseAddr("1.1.1.1")); len(caps) != 0 {
		t.Errorf("PeerCapsForIP(unsigned src) = %v, want empty", caps)
	}
	if caps := lb.PeerCaps(netip.MustParseAddr("3.3.3.3")); len(caps) != 0 {
		t.Errorf("PeerCaps(unsigned src) = %v, want empty", caps)
	}

	// The signed peer keeps its grant: legitimate functionality is unaffected
	if caps := lb.PeerCapsForIP(netip.MustParseAddr("2.2.2.2"), netip.MustParseAddr("1.1.1.1")); !caps.HasCapability("cap-X") {
		t.Errorf("PeerCapsForIP(signed src) missing cap-X: %v", caps)
	}
	if caps := lb.PeerCaps(netip.MustParseAddr("2.2.2.2")); !caps.HasCapability("cap-X") {
		t.Errorf("PeerCaps(signed src) missing cap-X: %v", caps)
	}
}

func TestDisplayMessages(t *testing.T) {
	b := newTestLocalBackend(t)

	// Pretend we're in a map poll so health updates get processed
	ht := b.HealthTracker()
	ht.SetIPNState("NeedsLogin", true)
	ht.GotStreamedMapResponse()

	b.mu.Lock()
	defer b.mu.Unlock()
	b.setNetMapLocked(&netmap.NetworkMap{
		DisplayMessages: map[tailcfg.DisplayMessageID]tailcfg.DisplayMessage{
			"test-message": {
				Title: "Testing",
			},
		},
	})

	state := ht.CurrentState()
	wantID := health.WarnableCode("control-health.test-message")
	_, ok := state.Warnings[wantID]

	if !ok {
		t.Errorf("no warning found with id %q", wantID)
	}
}

// TestDisplayMessagesURLFilter tests that we filter out any URLs that are not
// valid as a pop browser URL (see [LocalBackend.validPopBrowserURL]).
func TestDisplayMessagesURLFilter(t *testing.T) {
	b := newTestLocalBackend(t)

	// Pretend we're in a map poll so health updates get processed
	ht := b.HealthTracker()
	ht.SetIPNState("NeedsLogin", true)
	ht.GotStreamedMapResponse()

	b.mu.Lock()
	defer b.mu.Unlock()
	b.setNetMapLocked(&netmap.NetworkMap{
		DisplayMessages: map[tailcfg.DisplayMessageID]tailcfg.DisplayMessage{
			"test-message": {
				Title:    "Testing",
				Severity: tailcfg.SeverityHigh,
				PrimaryAction: &tailcfg.DisplayMessageAction{
					URL:   "https://www.evil.com",
					Label: "Phishing Link",
				},
			},
		},
	})

	state := ht.CurrentState()
	wantID := health.WarnableCode("control-health.test-message")
	got, ok := state.Warnings[wantID]

	if !ok {
		t.Fatalf("no warning found with id %q", wantID)
	}

	want := health.UnhealthyState{
		WarnableCode: wantID,
		Title:        "Testing",
		Severity:     health.SeverityHigh,
	}

	if diff := cmp.Diff(want, got, cmpopts.IgnoreFields(health.UnhealthyState{}, "ETag")); diff != "" {
		t.Errorf("Unexpected message content (-want/+got):\n%s", diff)
	}
}

// TestDisplayMessageIPNBus checks that we send health messages appropriately
// based on whether the watcher has sent the [ipn.NotifyHealthActions] watch
// option or not.
func TestDisplayMessageIPNBus(t *testing.T) {
	type test struct {
		name        string
		mask        ipn.NotifyWatchOpt
		wantWarning health.UnhealthyState
	}

	msgs := map[tailcfg.DisplayMessageID]tailcfg.DisplayMessage{
		"test-message": {
			Title:    "Message title",
			Text:     "Message text.",
			Severity: tailcfg.SeverityMedium,
			PrimaryAction: &tailcfg.DisplayMessageAction{
				URL:   "https://example.com",
				Label: "Learn more",
			},
		},
	}

	wantID := health.WarnableCode("control-health.test-message")

	for _, tt := range []test{
		{
			name: "older-client-no-actions",
			mask: 0,
			wantWarning: health.UnhealthyState{
				WarnableCode:  wantID,
				Severity:      health.SeverityMedium,
				Title:         "Message title",
				Text:          "Message text. Learn more: https://example.com", // PrimaryAction appended to text
				PrimaryAction: nil,                                             // PrimaryAction not included
			},
		},
		{
			name: "new-client-with-actions",
			mask: ipn.NotifyHealthActions,
			wantWarning: health.UnhealthyState{
				WarnableCode: wantID,
				Severity:     health.SeverityMedium,
				Title:        "Message title",
				Text:         "Message text.",
				PrimaryAction: &health.UnhealthyStateAction{
					URL:   "https://example.com",
					Label: "Learn more",
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			lb := newLocalBackendWithTestControl(t, false, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
				return newClient(tb, opts)
			})

			ipnWatcher := newNotificationWatcher(t, lb, nil)
			ipnWatcher.watch(tt.mask, []wantedNotification{{
				name: fmt.Sprintf("warning with ID %q", wantID),
				cond: func(_ testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
					if n.Health == nil {
						return false
					}
					got, ok := n.Health.Warnings[wantID]
					if ok {
						if diff := cmp.Diff(tt.wantWarning, got, cmpopts.IgnoreFields(health.UnhealthyState{}, "ETag")); diff != "" {
							t.Errorf("unexpected warning details (-want/+got):\n%s", diff)
							return true // we failed the test so tell the watcher we've seen what we need to stop it waiting
						}
					} else {
						got := slices.Collect(maps.Keys(n.Health.Warnings))
						t.Logf("saw warnings: %v", got)
					}
					return ok
				},
			}})

			lb.ForTest().SetPrefs(&ipn.Prefs{
				ControlURL:  "https://localhost:1/",
				WantRunning: true,
				LoggedOut:   false,
			})
			if err := lb.Start(ipn.Options{}); err != nil {
				t.Fatalf("(*LocalBackend).Start(): %v", err)
			}

			cc := lb.cc.(*mockControl)

			// Assert that we are logged in and authorized, and also send our DisplayMessages
			cc.send(sendOpt{loginFinished: true, nm: &netmap.NetworkMap{
				SelfNode:        (&tailcfg.Node{MachineAuthorized: true}).View(),
				DisplayMessages: msgs,
			}})

			// Tell the health tracker that we are in a map poll because
			// mockControl doesn't tell it
			lb.HealthTracker().GotStreamedMapResponse()

			// Assert that we got the expected notification
			ipnWatcher.check()
		})
	}
}

func TestHardwareAttested(t *testing.T) {
	b := new(LocalBackend)

	// default false
	if got := b.HardwareAttested(); got != false {
		t.Errorf("HardwareAttested() = %v, want false", got)
	}

	// set true
	b.SetHardwareAttested()
	if got := b.HardwareAttested(); got != true {
		t.Errorf("HardwareAttested() = %v, want true after SetHardwareAttested()", got)
	}

	// repeat calls are safe; still true
	b.SetHardwareAttested()
	if got := b.HardwareAttested(); got != true {
		t.Errorf("HardwareAttested() = %v, want true after second SetHardwareAttested()", got)
	}
}

func TestDeps(t *testing.T) {
	deptest.DepChecker{
		OnImport: func(pkg string) {
			switch pkg {
			case "tailscale.com/util/syspolicy",
				"tailscale.com/util/syspolicy/setting",
				"tailscale.com/util/syspolicy/rsop":
				t.Errorf("ipn/ipnlocal: importing syspolicy package %q is not allowed; only policyclient and its deps should be used by ipn/ipnlocal", pkg)
			}
		},
	}.Check(t)
}

func TestOnClientVersionRespectsAutoUpdateCheck(t *testing.T) {
	lb := newTestLocalBackend(t)

	cv := &tailcfg.ClientVersion{
		RunningLatest: false,
		LatestVersion: "1.96.0",
	}

	// With Check disabled, onClientVersion should cache but not broadcast.
	lb.ForTest().SetPrefs(&ipn.Prefs{
		AutoUpdate: ipn.AutoUpdatePrefs{Check: false},
	})

	nw := newNotificationWatcher(t, lb, ipnauth.Self)
	nw.watch(0, nil, unexpectedClientVersion)
	lb.onClientVersion(*cv)
	nw.check()

	// Verify it was cached despite not being broadcast.
	lb.mu.Lock()
	cached := lb.lastClientVersion
	lb.mu.Unlock()
	if cached == nil || cached.LatestVersion != "1.96.0" {
		t.Fatalf("lastClientVersion not cached: got %v", cached)
	}

	// With Check enabled, onClientVersion should broadcast.
	lb.ForTest().SetPrefs(&ipn.Prefs{
		AutoUpdate: ipn.AutoUpdatePrefs{Check: true},
	})

	nw.watch(0, []wantedNotification{
		wantClientVersionNotify("1.96.0"),
	})
	lb.onClientVersion(*cv)
	nw.check()
}

func TestWatchNotificationsInitialClientVersion(t *testing.T) {
	lb := newTestLocalBackend(t)

	cv := &tailcfg.ClientVersion{
		RunningLatest: false,
		LatestVersion: "1.96.0",
	}

	// Set Check=true and cache a ClientVersion.
	lb.ForTest().SetPrefs(&ipn.Prefs{
		AutoUpdate: ipn.AutoUpdatePrefs{Check: true},
	})
	lb.mu.Lock()
	lb.lastClientVersion = cv
	lb.mu.Unlock()

	// Watch with NotifyInitialClientVersion should include ClientVersion.
	nw := newNotificationWatcher(t, lb, ipnauth.Self)
	nw.watch(ipn.NotifyInitialClientVersion, []wantedNotification{
		wantClientVersionNotify("1.96.0"),
	})
	nw.check()

	// Watch without the flag, should not include it.
	nw2 := newNotificationWatcher(t, lb, ipnauth.Self)
	nw2.watch(0, nil, unexpectedClientVersion)
	nw2.check()

	// Watch with the flag but Check=false, should not include it.
	lb.ForTest().SetPrefs(&ipn.Prefs{
		AutoUpdate: ipn.AutoUpdatePrefs{Check: false},
	})
	nw3 := newNotificationWatcher(t, lb, ipnauth.Self)
	nw3.watch(ipn.NotifyInitialClientVersion, nil, unexpectedClientVersion)
	nw3.check()
}

func wantClientVersionNotify(wantLatest string) wantedNotification {
	return wantedNotification{
		name: fmt.Sprintf("ClientVersion-%s", wantLatest),
		cond: func(_ testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			return n.ClientVersion != nil && n.ClientVersion.LatestVersion == wantLatest
		},
	}
}

func unexpectedClientVersion(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
	if n.ClientVersion != nil {
		t.Errorf("unexpected ClientVersion: %v", n.ClientVersion)
		return true
	}
	return false
}

func checkError(tb testing.TB, got, want error, fatal bool) {
	tb.Helper()
	f := tb.Errorf
	if fatal {
		f = tb.Fatalf
	}
	if (want == nil) != (got == nil) ||
		(want != nil && got != nil && want.Error() != got.Error() && !errors.Is(got, want)) {
		f("gotErr: %v; wantErr: %v", got, want)
	}
}

func toStrings[T ~string](in []T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(v)
	}
	return out
}

func TestWatchNotificationsInitialPolicy(t *testing.T) {
	setting.SetDefinitionsForTest(t,
		setting.NewDefinition(pkey.AdminConsoleVisibility, setting.UserSetting, setting.VisibilityValue),
	)
	store := source.NewTestStore(t)
	rsop.RegisterStoreForTest(t, "TestStore", setting.DeviceScope, store)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	lb := newTestLocalBackendWithSys(t, sys)

	nw := newNotificationWatcher(t, lb, &ipnauth.TestActor{})
	nw.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		wantPolicyNotify(),
	})
	nw.check()

	nw2 := newNotificationWatcher(t, lb, &ipnauth.TestActor{})
	nw2.watch(0, nil, unexpectedPolicy)
	nw2.check()
}

func TestPolicyChangeNotifiesWatcher(t *testing.T) {
	setting.SetDefinitionsForTest(t,
		setting.NewDefinition(pkey.AdminConsoleVisibility, setting.UserSetting, setting.VisibilityValue),
	)
	store := source.NewTestStore(t)
	rsop.RegisterStoreForTest(t, "TestStore", setting.DeviceScope, store)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	lb := newTestLocalBackendWithSys(t, sys)
	if err := lb.Start(ipn.Options{}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	nw := newNotificationWatcher(t, lb, &ipnauth.TestActor{})
	nw.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		wantPolicyNotify(),
		wantPolicyWithSetting(pkey.AdminConsoleVisibility, "hide"),
	})

	store.SetStrings(source.TestSettingOf(pkey.AdminConsoleVisibility, "hide"))

	nw.check()
}

func TestSysPolicyChangeSuspendsSlowConsumer(t *testing.T) {
	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	b := newTestLocalBackendWithSys(t, sys)

	sess := &watchSession{
		sessionID: "test-session",
		ctx:       t.Context(),
		mask:      ipn.NotifySysPolicyChanges | ipn.NotifySuspendWhenBehind,
		ch:        make(chan *ipn.Notify, 1),
	}

	func() {
		b.mu.Lock()
		defer b.mu.Unlock()

		if b.notifyWatchers == nil {
			b.notifyWatchers = make(map[string]*watchSession)
		}
		b.notifyWatchers[sess.sessionID] = sess
	}()

	sess.ch <- &ipn.Notify{} // sess.ch is 1-buffered; fill it before sending the policy changed notification

	b.sysPolicyChangedForSession(sess) // shouldn't block

	b.mu.Lock()
	suspended := sess.suspended
	numWatchers := len(b.notifyWatchers)
	b.mu.Unlock()

	if !suspended {
		t.Error("watcher was not suspended after policy notification")
	}
	if numWatchers != 1 {
		t.Errorf("watchers after suspension = %d; want 1", numWatchers)
	}

	select {
	case n := <-sess.ch:
		if n == nil || !n.Suspended {
			t.Errorf("notification = %v; want Suspended", n)
		}
	default:
		t.Fatal("no suspension notification received")
	}
}

func TestPolicyNotifyPerUser(t *testing.T) {
	setting.SetDefinitionsForTest(t,
		setting.NewDefinition(
			pkey.ManagedByOrganizationName,
			setting.UserSetting,
			setting.StringValue,
		),
	)

	deviceStore := source.NewTestStore(t)
	rsop.RegisterStoreForTest(t, "DeviceStore", setting.DeviceScope, deviceStore)

	uidA := "S-1-5-21-1001"
	uidB := "S-1-5-21-1002"

	userStoreA := source.NewTestStore(t)
	userStoreA.SetStrings(
		source.TestSettingOf(pkey.ManagedByOrganizationName, "Org A"),
	)
	rsop.RegisterStoreForTest(t, "UserStoreA", setting.UserScopeOf(uidA), userStoreA)

	userStoreB := source.NewTestStore(t)
	userStoreB.SetStrings(
		source.TestSettingOf(pkey.ManagedByOrganizationName, "Org B"),
	)
	rsop.RegisterStoreForTest(t, "UserStoreB", setting.UserScopeOf(uidB), userStoreB)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	lb := newTestLocalBackendWithSys(t, sys)

	actorA := &ipnauth.TestActor{UID: ipn.WindowsUserID(uidA)}
	actorB := &ipnauth.TestActor{UID: ipn.WindowsUserID(uidB)}

	nwA := newNotificationWatcher(t, lb, actorA)
	nwA.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		wantPolicyWithSetting(pkey.ManagedByOrganizationName, "Org A"),
	})
	nwA.check()

	nwB := newNotificationWatcher(t, lb, actorB)
	nwB.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		wantPolicyWithSetting(pkey.ManagedByOrganizationName, "Org B"),
	})
	nwB.check()
}

func wantPolicyNotify() wantedNotification {
	return wantedNotification{
		name: "Policy",
		cond: func(_ testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			return n.Policy != nil
		},
	}
}

func wantPolicyWithSetting(key pkey.Key, value string) wantedNotification {
	return wantedNotification{
		name: fmt.Sprintf("Policy-%s=%s", key, value),
		cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
			if n.Policy == nil {
				return false
			}
			if n.Policy == nil {
				return false
			}
			got := n.Policy.Get(key)
			if got == nil {
				return false
			}
			if fmt.Sprint(got) != value {
				t.Errorf("Policy[%s] = %v (%T); want %q", key, got, got, value)
			}
			return true
		},
	}
}

func unexpectedPolicy(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
	if n.Policy != nil {
		t.Errorf("unexpected Policy notification")
		return true
	}
	return false
}

type testPolicyClient struct {
	policyclient.NoPolicyClient
}

func (testPolicyClient) GetPolicySnapshot(uid string) (*policyclient.PolicySnapshot, error) {
	scope := setting.DefaultScope()
	if uid != "" {
		scope = setting.UserScopeOf(uid)
	}
	p, err := rsop.PolicyFor(scope)
	if err != nil {
		return nil, err
	}
	snap := p.Get()
	log.Printf("GetPolicySnapshot(%q): scope=%v snap=%v", uid, scope, snap)
	return snap, nil
}

func (testPolicyClient) RegisterChangeCallback(uid string, cb func(policyclient.PolicyChange)) (func(), error) {
	scope := setting.DefaultScope()
	if uid != "" {
		scope = setting.UserScopeOf(uid)
	}
	p, err := rsop.PolicyFor(scope)
	if err != nil {
		return func() {}, err
	}
	return p.RegisterChangeCallback(func(change policyclient.PolicyChange) {
		cb(change)
	}), nil
}

func TestHiddenNetworkDevicesNotifyPerUser(t *testing.T) {
	setting.SetDefinitionsForTest(t,
		setting.NewDefinition(
			pkey.HiddenNetworkDevices,
			setting.UserSetting,
			setting.StringListValue,
		),
	)

	uidA := "S-1-5-21-1001"
	uidB := "S-1-5-21-1002"

	userStoreA := source.NewTestStore(t)
	userStoreA.SetStringLists(
		source.TestSettingOf(
			pkey.HiddenNetworkDevices,
			[]string{"other-users"},
		),
	)
	rsop.RegisterStoreForTest(t, "UserStoreA", setting.UserScopeOf(uidA), userStoreA)

	userStoreB := source.NewTestStore(t)
	rsop.RegisterStoreForTest(t, "UserStoreB", setting.UserScopeOf(uidB), userStoreB)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	lb := newTestLocalBackendWithSys(t, sys)
	lb.extHost.Init()

	lb.currentNode().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:       1,
			StableID: "self",
			User:     1,
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:       10,
				StableID: "peer-10",
				User:     2,
			}).View(),
		},
	})

	actorA := &ipnauth.TestActor{UID: ipn.WindowsUserID(uidA)}
	actorB := &ipnauth.TestActor{UID: ipn.WindowsUserID(uidB)}

	wantVisibility := func(wantHidden bool) wantedNotification {
		return wantedNotification{
			name: fmt.Sprintf("NodeGUIVisibility-hidden=%v", wantHidden),
			cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
				if n.Policy == nil {
					return false
				}

				got := n.NodeGUIVisibility["peer-10"]
				if got.HideInGUI != wantHidden {
					t.Errorf(
						"NodeGUIVisibility[peer-10].HideInGUI = %v; want %v",
						got.HideInGUI,
						wantHidden,
					)
				}
				return true
			},
		}
	}

	nwA := newNotificationWatcher(t, lb, actorA)
	nwA.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		wantVisibility(true),
	})
	nwA.check()

	nwB := newNotificationWatcher(t, lb, actorB)
	nwB.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		wantVisibility(false),
	})
	nwB.check()
}

func TestHiddenNetworkDevicesPolicyChangeUpdatesVisibility(t *testing.T) {
	setting.SetDefinitionsForTest(t,
		setting.NewDefinition(
			pkey.HiddenNetworkDevices,
			setting.UserSetting,
			setting.StringListValue,
		),
	)

	uid := "S-1-5-21-1001"
	userStore := source.NewTestStore(t)
	rsop.RegisterStoreForTest(t, "UserStore", setting.UserScopeOf(uid), userStore)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	lb := newTestLocalBackendWithSys(t, sys)
	lb.extHost.Init()
	lb.currentNode().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:       1,
			StableID: "self",
			User:     1,
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:       10,
				StableID: "peer-10",
				User:     2,
			}).View(),
		},
	})

	actor := &ipnauth.TestActor{UID: ipn.WindowsUserID(uid)}
	nw := newNotificationWatcher(t, lb, actor)
	nw.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		{
			name: "initially visible",
			cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
				if n.Policy == nil {
					return false
				}
				if len(n.NodeGUIVisibility) != 0 {
					t.Errorf("NodeGUIVisibility = %v; want empty", n.NodeGUIVisibility)
				}
				return true
			},
		},
		{
			name: "hidden after policy change",
			cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
				if n.Policy == nil || !n.NodeGUIVisibility["peer-10"].HideInGUI {
					return false
				}
				if len(n.PeersChanged) != 0 {
					t.Errorf("PeersChanged = %v; want none", n.PeersChanged)
				}
				if len(n.PeersRemoved) != 0 {
					t.Errorf("PeersRemoved = %v; want none", n.PeersRemoved)
				}
				if len(n.PeerChangedPatch) != 0 {
					t.Errorf("PeerChangedPatch = %v; want none", n.PeerChangedPatch)
				}
				return true
			},
		},
	})

	userStore.SetStringLists(
		source.TestSettingOf(
			pkey.HiddenNetworkDevices,
			[]string{"other-users"},
		),
	)

	nw.check()
}

func TestHiddenNetworkDevicesPolicyRemovalUpdatesVisibility(t *testing.T) {
	setting.SetDefinitionsForTest(t,
		setting.NewDefinition(
			pkey.HiddenNetworkDevices,
			setting.UserSetting,
			setting.StringListValue,
		),
	)

	uid := "S-1-5-21-1001"
	userStore := source.NewTestStore(t)
	userStore.SetStringLists(
		source.TestSettingOf(
			pkey.HiddenNetworkDevices,
			[]string{"other-users"},
		),
	)
	rsop.RegisterStoreForTest(t, "UserStore", setting.UserScopeOf(uid), userStore)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	lb := newTestLocalBackendWithSys(t, sys)
	lb.extHost.Init()
	lb.currentNode().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:       1,
			StableID: "self",
			User:     1,
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:       10,
				StableID: "peer-10",
				User:     2,
			}).View(),
		},
	})

	actor := &ipnauth.TestActor{UID: ipn.WindowsUserID(uid)}
	nw := newNotificationWatcher(t, lb, actor)
	nw.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		{
			name: "initially hidden",
			cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
				if n.Policy == nil {
					return false
				}
				if !n.NodeGUIVisibility["peer-10"].HideInGUI {
					t.Errorf("NodeGUIVisibility = %v; want peer-10 hidden", n.NodeGUIVisibility)
				}
				return true
			},
		},
		{
			name: "visible after policy removal",
			cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
				if n.Policy == nil {
					return false
				}
				if len(n.NodeGUIVisibility) != 0 {
					t.Errorf("NodeGUIVisibility = %v; want empty", n.NodeGUIVisibility)
				}
				if len(n.PeersChanged) != 0 {
					t.Errorf("PeersChanged = %v; want none", n.PeersChanged)
				}
				if len(n.PeersRemoved) != 0 {
					t.Errorf("PeersRemoved = %v; want none", n.PeersRemoved)
				}
				if len(n.PeerChangedPatch) != 0 {
					t.Errorf("PeerChangedPatch = %v; want none", n.PeerChangedPatch)
				}
				return true
			},
		},
	})

	userStore.SetStringLists(
		source.TestSettingOf(
			pkey.HiddenNetworkDevices,
			[]string{},
		),
	)

	nw.check()
}

func TestHiddenNetworkDevicesIncrementalPeerUpdates(t *testing.T) {
	setting.SetDefinitionsForTest(t,
		setting.NewDefinition(
			pkey.HiddenNetworkDevices,
			setting.UserSetting,
			setting.StringListValue,
		),
	)

	uid := "S-1-5-21-1001"
	userStore := source.NewTestStore(t)
	userStore.SetStringLists(
		source.TestSettingOf(
			pkey.HiddenNetworkDevices,
			[]string{"other-users"},
		),
	)
	rsop.RegisterStoreForTest(t, "UserStore", setting.UserScopeOf(uid), userStore)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	lb := newTestLocalBackendWithSys(t, sys)
	lb.extHost.Init()

	lb.currentNode().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			ID:       1,
			StableID: "self",
			User:     1,
		}).View(),
		Peers: []tailcfg.NodeView{
			(&tailcfg.Node{
				ID:       10,
				StableID: "peer-10",
				User:     2,
			}).View(),
		},
	})

	// wantVisibility matches a peer-change notification and checks that
	// its NodeGUIVisibility hides exactly the given peers.
	wantVisibility := func(name string, hidden ...tailcfg.StableNodeID) wantedNotification {
		return wantedNotification{
			name: name,
			cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
				if len(n.PeersChanged) == 0 && len(n.PeersRemoved) == 0 {
					return false
				}
				want := make(map[tailcfg.StableNodeID]ipn.NodeGUIVisibility)
				for _, id := range hidden {
					want[id] = ipn.NodeGUIVisibility{HideInGUI: true}
				}
				if got := n.NodeGUIVisibility; !maps.Equal(got, want) {
					t.Errorf("%s: NodeGUIVisibility = %v; want %v", name, got, want)
				}
				return true
			},
		}
	}

	actor := &ipnauth.TestActor{UID: ipn.WindowsUserID(uid)}
	nw := newNotificationWatcher(t, lb, actor)
	nw.watch(ipn.NotifySysPolicyChanges|ipn.NotifyPeerChanges, []wantedNotification{
		{
			name: "initial visibility snapshot",
			cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
				if n.Policy == nil {
					return false
				}
				if len(n.NodeGUIVisibility) != 1 || !n.NodeGUIVisibility["peer-10"].HideInGUI {
					t.Errorf("unexpected initial visibility: %v", n.NodeGUIVisibility)
				}
				return true
			},
		},
		wantVisibility("hidden peer added", "peer-20"),
		wantVisibility("hidden peer becomes visible"),
		wantVisibility("hidden peer removed"),
	}, func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
		if n.NodeGUIVisibility != nil {
			t.Errorf("unexpected visibility update: %v", n.NodeGUIVisibility)
		}
		return false
	})

	lb.SendNotify(ipn.Notify{
		PeersChanged: []tailcfg.NodeView{
			(&tailcfg.Node{ID: 20, StableID: "peer-20", User: 2}).View(),
		},
	})

	lb.SendNotify(ipn.Notify{
		PeersChanged: []tailcfg.NodeView{
			(&tailcfg.Node{ID: 20, StableID: "peer-20", User: 1}).View(),
		},
	})

	lb.SendNotify(ipn.Notify{
		PeersRemoved: []tailcfg.NodeID{10},
	})

	nw.check()
}

func TestPolicySnapshotMergesDeviceAndUserScopes(t *testing.T) {
	setting.SetDefinitionsForTest(t,
		setting.NewDefinition(pkey.AdminConsoleVisibility, setting.UserSetting, setting.VisibilityValue),
		setting.NewDefinition(pkey.ExitNodeMenuVisibility, setting.UserSetting, setting.VisibilityValue),
		setting.NewDefinition(pkey.ManagedByOrganizationName, setting.UserSetting, setting.StringValue),
	)

	deviceStore := source.NewTestStore(t)
	deviceStore.SetStrings(
		source.TestSettingOf(pkey.AdminConsoleVisibility, "hide"),
		source.TestSettingOf(pkey.ManagedByOrganizationName, "DeviceCorp"),
	)
	rsop.RegisterStoreForTest(t, "DeviceStore", setting.DeviceScope, deviceStore)

	uid := "S-1-5-21-1001"
	userStore := source.NewTestStore(t)
	userStore.SetStrings(
		source.TestSettingOf(pkey.AdminConsoleVisibility, "show"),
		source.TestSettingOf(pkey.ExitNodeMenuVisibility, "hide"),
	)
	rsop.RegisterStoreForTest(t, "UserStore", setting.UserScopeOf(uid), userStore)

	sys := tsd.NewSystem()
	sys.PolicyClient.Set(testPolicyClient{})
	lb := newTestLocalBackendWithSys(t, sys)

	snap, err := rsop.PolicyFor(setting.UserScopeOf(uid))
	if err != nil {
		t.Fatalf("PolicyFor: %v", err)
	}
	t.Logf("direct PolicyFor snapshot: %v", snap.Get())

	nw := newNotificationWatcher(t, lb, &ipnauth.TestActor{UID: ipn.WindowsUserID(uid)})
	nw.watch(ipn.NotifySysPolicyChanges, []wantedNotification{
		{
			name: "MergedPolicy",
			cond: func(t testing.TB, _ ipnauth.Actor, n *ipn.Notify) bool {
				if n.Policy == nil {
					return false
				}

				// Device scope should win on conflict.
				if got := fmt.Sprint(n.Policy.Get(pkey.AdminConsoleVisibility)); got != "hide" {
					t.Errorf("AdminConsole = %v; want hide (device wins)", got)
				}

				if got := fmt.Sprint(n.Policy.Get(pkey.ExitNodeMenuVisibility)); got != "hide" {
					t.Errorf("ExitNodesPicker = %v; want hide (from user)", got)
				}

				if got := fmt.Sprint(n.Policy.Get(pkey.ManagedByOrganizationName)); got != "DeviceCorp" {
					t.Errorf("ManagedByOrganizationName = %v; want DeviceCorp", got)
				}

				return true
			},
		},
	})
	nw.check()
}

type textUpdate struct {
	Advertise   []string
	Unadvertise []string
}

func routeUpdateToText(u appctype.RouteUpdate) textUpdate {
	var out textUpdate
	for _, p := range u.Advertise {
		out.Advertise = append(out.Advertise, p.String())
	}
	for _, p := range u.Unadvertise {
		out.Unadvertise = append(out.Unadvertise, p.String())
	}
	return out
}

func mustPrefix(ss ...string) (out []netip.Prefix) {
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}

// eqUpdate generates an eventbus test filter that matches an appctype.RouteUpdate
// message equal to want, or reports an error giving a human-readable diff.
//
// TODO(creachadair): This is copied from the appc test package, but we can't
// put it into the appctest package because the appc tests depend on it and
// that makes a cycle. Clean up those tests and put this somewhere common.
func eqUpdate(want appctype.RouteUpdate) func(appctype.RouteUpdate) error {
	return func(got appctype.RouteUpdate) error {
		if diff := cmp.Diff(routeUpdateToText(got), routeUpdateToText(want)); diff != "" {
			return fmt.Errorf("wrong update (-got, +want):\n%s", diff)
		}
		return nil
	}
}

type fakeAttestationKey struct{ key.HardwareAttestationKey }

func (f *fakeAttestationKey) Clone() key.HardwareAttestationKey {
	return &fakeAttestationKey{}
}

// TestStripKeysFromPrefs tests that LocalBackend's [stripKeysFromPrefs] (as used
// by sendNotify etc) correctly removes all private keys from an ipn.Notify.
//
// It does so by testing the two ways that Notifys are sent: via sendNotify,
// and via extension hooks.
func TestStripKeysFromPrefs(t *testing.T) {
	// genNotify generates a sample ipn.Notify with various private keys set
	// at a certain path through the Notify data structure.
	genNotify := map[string]func() ipn.Notify{
		"Notify.Prefs.ж.Persist.PrivateNodeKey": func() ipn.Notify {
			return ipn.Notify{
				Prefs: new((&ipn.Prefs{
					Persist: &persist.Persist{PrivateNodeKey: key.NewNode()},
				}).View()),
			}
		},
		"Notify.Prefs.ж.Persist.OldPrivateNodeKey": func() ipn.Notify {
			return ipn.Notify{
				Prefs: new((&ipn.Prefs{
					Persist: &persist.Persist{OldPrivateNodeKey: key.NewNode()},
				}).View()),
			}
		},
		"Notify.Prefs.ж.Persist.NetworkLockKey": func() ipn.Notify {
			return ipn.Notify{
				Prefs: new((&ipn.Prefs{
					Persist: &persist.Persist{NetworkLockKey: key.NewTLPrivate()},
				}).View()),
			}
		},
		"Notify.Prefs.ж.Persist.AttestationKey": func() ipn.Notify {
			return ipn.Notify{
				Prefs: new((&ipn.Prefs{
					Persist: &persist.Persist{AttestationKey: new(fakeAttestationKey)},
				}).View()),
			}
		},
	}

	private := key.PrivateTypesForTest()

	for path := range typewalk.MatchingPaths(reflect.TypeFor[ipn.Notify](), private.Contains) {
		t.Run(path.Name, func(t *testing.T) {
			gen, ok := genNotify[path.Name]
			if !ok {
				t.Fatalf("no genNotify function for path %q", path.Name)
			}
			withKey := gen()

			if path.Walk(reflect.ValueOf(withKey)).IsZero() {
				t.Fatalf("generated notify does not have non-zero value at path %q", path.Name)
			}

			h := &ExtensionHost{}
			ch := make(chan *ipn.Notify, 1)
			b := &LocalBackend{
				extHost: h,
				health:  health.NewTracker(eventbustest.NewBus(t)),
				notifyWatchers: map[string]*watchSession{
					"test": {ch: ch},
				},
			}

			var okay atomic.Int32
			testNotify := func(via string) func(*ipn.Notify) {
				return func(n *ipn.Notify) {
					if n == nil {
						t.Errorf("notify from %s is nil", via)
						return
					}
					if !path.Walk(reflect.ValueOf(*n)).IsZero() {
						t.Errorf("notify from %s has non-zero value at path %q; key not stripped", via, path.Name)
					} else {
						okay.Add(1)
					}
				}
			}

			h.Hooks().MutateNotifyLocked.Add(testNotify("MutateNotifyLocked hook"))

			b.send(withKey)

			select {
			case n := <-ch:
				testNotify("watchSession")(n)
			default:
				t.Errorf("no notify sent to watcher channel")
			}

			if got := okay.Load(); got != 2 {
				t.Errorf("notify passed validation %d times; want 2", got)
			}
		})
	}
}

func TestRouteAllDisabled(t *testing.T) {
	pp := netip.MustParsePrefix

	peer := &tailcfg.Node{
		ID:       1,
		Key:      key.NewNode().Public(),
		HomeDERP: 1,
		Addresses: []netip.Prefix{
			pp("100.80.207.38/32"),
		},
		AllowedIPs: []netip.Prefix{
			pp("100.80.207.38/32"),

			// If one IP in the Tailscale ULA range is added, the
			// entire range is added to the router config.
			pp("fd7a:115c:a1e0::2501:9b83/128"),

			// Other single CGNAT IPs (such as VIP service addresses)
			// are added individually regardless of RouteAll.
			pp("100.80.207.56/32"),
			pp("100.80.207.40/32"),
			pp("100.94.122.93/32"),
			pp("100.79.141.115/32"),

			// A /28 is a subnet route, added only with RouteAll.
			pp("100.64.0.0/28"),

			// Single IPs outside the Tailscale CGNAT/ULA ranges are
			// subnet routes too.
			pp("192.168.0.45/32"),
			pp("fd7a:115c:b1e0::2501:9b83/128"),
			pp("fdf8:f966:e27c:0:5:0:0:10/128"),
		},
	}

	tests := []struct {
		name     string
		routeAll bool
		want     []netip.Prefix
	}{
		{
			name:     "route_all_disabled",
			routeAll: false,
			want: []netip.Prefix{
				pp("100.79.141.115/32"),
				pp("100.80.207.38/32"),
				pp("100.80.207.40/32"),
				pp("100.80.207.56/32"),
				pp("100.94.122.93/32"),
				pp("fd7a:115c:a1e0::/48"),
			},
		},
		{
			name:     "route_all_enabled",
			routeAll: true,
			want: []netip.Prefix{
				pp("100.64.0.0/28"),
				pp("100.79.141.115/32"),
				pp("100.80.207.38/32"),
				pp("100.80.207.40/32"),
				pp("100.80.207.56/32"),
				pp("100.94.122.93/32"),
				pp("192.168.0.45/32"),
				pp("fd7a:115c:a1e0::/48"),
				pp("fd7a:115c:b1e0::2501:9b83/128"),
				pp("fdf8:f966:e27c:0:5:0:0:10/128"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prefs := ipn.Prefs{RouteAll: tt.routeAll}
			lb := newTestLocalBackend(t)
			ServiceIPMappings := tailcfg.ServiceIPMappings{
				"svc:test-service": []netip.Addr{
					netip.MustParseAddr("100.64.1.2"),
					netip.MustParseAddr("fd7a:abcd:1234::1"),
				},
			}
			svcIPMapJSON, err := json.Marshal(ServiceIPMappings)
			if err != nil {
				t.Fatalf("failed to marshal ServiceIPMappings: %v", err)
			}
			nm := &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Name: "test-node",
					Addresses: []netip.Prefix{
						pp("100.64.1.1/32"),
					},
					CapMap: tailcfg.NodeCapMap{
						nodecap.ServiceHost: []tailcfg.RawMessage{
							tailcfg.RawMessage(svcIPMapJSON),
						},
					},
				}).View(),
				Peers: []tailcfg.NodeView{peer.View()},
			}
			cn := lb.currentNode()
			cn.SetNetMap(nm)
			cn.updateRouteManagerPrefs(routePrefs{RouteAll: tt.routeAll})

			rcfg := lb.routerConfigLocked(&wgcfg.Config{}, prefs.View(), nm)
			if !slices.Equal(rcfg.Routes, tt.want) {
				t.Errorf("Routes = %v; want %v", rcfg.Routes, tt.want)
			}
		})
	}
}

// TestRouterConfigServiceAddrs verifies that routerConfigLocked reports the
// addresses of the Services this node hosts as ServiceAddrs, sorted, and only
// for the IP families the node has an address in.
func TestRouterConfigServiceAddrs(t *testing.T) {
	pp := netip.MustParsePrefix
	svcIPMapJSON, err := json.Marshal(tailcfg.ServiceIPMappings{
		"svc:a": []netip.Addr{netip.MustParseAddr("100.99.1.2"), netip.MustParseAddr("fd7a:115c:a1e0::9902")},
		"svc:b": []netip.Addr{netip.MustParseAddr("100.99.1.1"), netip.MustParseAddr("fd7a:115c:a1e0::9901")},
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		addrs []netip.Prefix
		want  []netip.Prefix
	}{
		{
			name:  "dual_stack",
			addrs: []netip.Prefix{pp("100.64.1.1/32"), pp("fd7a:115c:a1e0::1/128")},
			want: []netip.Prefix{
				pp("100.99.1.1/32"), pp("100.99.1.2/32"),
				pp("fd7a:115c:a1e0::9901/128"), pp("fd7a:115c:a1e0::9902/128"),
			},
		},
		{
			name:  "v4_only",
			addrs: []netip.Prefix{pp("100.64.1.1/32")},
			want:  []netip.Prefix{pp("100.99.1.1/32"), pp("100.99.1.2/32")},
		},
		{
			name:  "no_addrs",
			addrs: nil,
			want:  nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lb := newTestLocalBackend(t)
			nm := &netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Name:      "test-node",
					Addresses: tt.addrs,
					CapMap: tailcfg.NodeCapMap{
						nodecap.ServiceHost: []tailcfg.RawMessage{tailcfg.RawMessage(svcIPMapJSON)},
					},
				}).View(),
			}
			lb.currentNode().SetNetMap(nm)
			rcfg := lb.routerConfigLocked(&wgcfg.Config{Addresses: tt.addrs}, new(ipn.Prefs).View(), nm)
			if !slices.Equal(rcfg.ServiceAddrs, tt.want) {
				t.Errorf("ServiceAddrs = %v; want %v", rcfg.ServiceAddrs, tt.want)
			}
		})
	}
}

// TestAdvertiseRoute_InvalidPrefix tests that AdvertiseRoute rejects routes
// with non-address bits set in the prefix.
func TestAdvertiseRoute_InvalidPrefix(t *testing.T) {
	b := newTestLocalBackend(t)

	tests := []struct {
		name    string
		routes  []netip.Prefix
		wantErr bool
	}{
		{
			name: "valid_routes",
			routes: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("2001:db8::/32"),
			},
			wantErr: false,
		},
		{
			name: "invalid_ipv4_route",
			routes: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.1/24"), // has non-address bits
			},
			wantErr: true,
		},
		{
			name: "invalid_ipv6_route",
			routes: []netip.Prefix{
				netip.MustParsePrefix("2a01:4f9:c010:c015::1/64"), // has non-address bits
			},
			wantErr: true,
		},
		{
			name: "mixed_valid_and_invalid",
			routes: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),    // valid
				netip.MustParsePrefix("192.168.1.1/16"), // invalid - this should cause rejection
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := b.AdvertiseRoute(tt.routes...)
			if (err != nil) != tt.wantErr {
				t.Errorf("AdvertiseRoute() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestEditPrefs_InvalidAdvertiseRoutes tests that EditPrefs (used by the local
// API) rejects routes with non-address bits set.
func TestEditPrefs_InvalidAdvertiseRoutes(t *testing.T) {
	b := newTestLocalBackend(t)

	tests := []struct {
		name    string
		routes  []netip.Prefix
		wantErr bool
	}{
		{
			name: "valid_routes",
			routes: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("2001:db8::/32"),
			},
			wantErr: false,
		},
		{
			name: "invalid_ipv4_route",
			routes: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.1/24"), // has non-address bits
			},
			wantErr: true,
		},
		{
			name: "invalid_ipv6_route",
			routes: []netip.Prefix{
				netip.MustParsePrefix("fdf2:8bc1:6276:4f3f:dc33:c4ff:fe0b:120a/64"), // has non-address bits
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					AdvertiseRoutes: tt.routes,
				},
				AdvertiseRoutesSet: true,
			}

			_, err := b.EditPrefs(mp)
			if (err != nil) != tt.wantErr {
				t.Errorf("EditPrefs() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestNoSNATWithAdvertisedExitNodeWarning(t *testing.T) {
	exitRoutes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}
	warnCode := health.WarnableCode("nosnat-with-advertised-exit-node")

	tests := []struct {
		name        string
		prefs       *ipn.Prefs
		wantWarning bool
	}{
		{
			name: "no-snat-without-exit-node",
			prefs: &ipn.Prefs{
				NoSNAT:          true,
				AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
			},
			wantWarning: false,
		},
		{
			name: "snat-enabled-with-exit-node",
			prefs: &ipn.Prefs{
				NoSNAT:          false,
				AdvertiseRoutes: exitRoutes,
			},
			wantWarning: false,
		},
		{
			name: "no-snat-with-exit-node",
			prefs: &ipn.Prefs{
				NoSNAT:          true,
				AdvertiseRoutes: exitRoutes,
			},
			wantWarning: true,
		},
		{
			name: "no-snat-with-exit-node-and-subnet",
			prefs: &ipn.Prefs{
				NoSNAT: true,
				AdvertiseRoutes: append([]netip.Prefix{
					netip.MustParsePrefix("10.0.0.0/24"),
				}, exitRoutes...),
			},
			wantWarning: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newTestLocalBackend(t)
			b.ForTest().SetPrefs(tt.prefs)
			_, hasWarning := b.HealthTracker().CurrentState().Warnings[warnCode]
			if hasWarning != tt.wantWarning {
				t.Errorf("warning present = %v, want %v", hasWarning, tt.wantWarning)
			}
		})
	}

	// Verify that the warning clears when the conflicting combination is resolved.
	t.Run("warning-clears-on-fix", func(t *testing.T) {
		b := newTestLocalBackend(t)
		b.ForTest().SetPrefs(&ipn.Prefs{NoSNAT: true, AdvertiseRoutes: exitRoutes})
		if _, ok := b.HealthTracker().CurrentState().Warnings[warnCode]; !ok {
			t.Fatal("expected warning to be set")
		}
		b.ForTest().SetPrefs(&ipn.Prefs{NoSNAT: false, AdvertiseRoutes: exitRoutes})
		if _, ok := b.HealthTracker().CurrentState().Warnings[warnCode]; ok {
			t.Fatal("expected warning to be cleared after enabling SNAT")
		}
	})
}

// TestStartPreservesLoginFlags is a regression test for a bug where the
// LoginEphemeral flag stored on LocalBackend was silently dropped by the
// auto-login paths in Start() and setPrefsLocked(). The user-visible symptom
// was tsnet.Server.Ephemeral=true being ignored when combined with an auth
// key, because the resulting RegisterRequest.Ephemeral was false.
//
// The test manually constructs the LocalBackend to be able set
// loginFlags=LoginEphemeral, and then checks that at least one cc.Login call
// carried the LoginEphemeral bit.
func TestStartPreservesLoginFlags(t *testing.T) {
	logf := tstest.WhileTestRunningLogger(t)
	sys := tsd.NewSystem()
	sys.Set(new(mem.Store))
	e, err := wgengine.NewFakeUserspaceEngine(logf, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
	if err != nil {
		t.Fatalf("NewFakeUserspaceEngine: %v", err)
	}
	t.Cleanup(e.Close)
	sys.Set(e)

	b, err := NewLocalBackend(logf, logid.PublicID{}, sys, controlclient.LoginEphemeral)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(b.Shutdown)

	var cc *mockControl
	b.ForTest().SetControlClientGetter(func(opts controlclient.Options) (controlclient.Client, error) {
		cc = newClient(t, opts)
		return cc, nil
	})

	if err := b.Start(ipn.Options{
		UpdatePrefs: &ipn.Prefs{
			ControlURL:  "https://controlplane.example.com",
			WantRunning: false,
		},
		AuthKey: "tskey-auth-test",
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	if _, err := b.EditPrefs(&ipn.MaskedPrefs{
		Prefs:          ipn.Prefs{WantRunning: true},
		WantRunningSet: true,
	}); err != nil {
		t.Fatalf("EditPrefs: %v", err)
	}

	cc.mu.Lock()
	flags := cc.loginFlags
	cc.mu.Unlock()
	if flags&controlclient.LoginEphemeral == 0 {
		t.Errorf("cc.Login was never called with LoginEphemeral; got flags=%v", flags)
	}
}

func TestShouldUseOneCGNATRoute(t *testing.T) {
	tstest.AssertNotParallel(t)

	makeInterface := func(index int, name, addr string) netmon.Interface {
		t.Helper()

		_, ipnet, err := net.ParseCIDR(addr)
		if err != nil {
			t.Fatalf("invalid CIDR %q: %v", addr, err)
		}

		// Loopback interface:
		flags := net.FlagUp
		if strings.HasPrefix(name, "lo") || strings.HasPrefix(name, "Loopback") || name == "/net/ipifc/0" {
			flags |= net.FlagLoopback
		}

		return netmon.Interface{
			Interface: &net.Interface{
				Index: index,
				Name:  name,
				Flags: flags,
			},
			AltAddrs: []net.Addr{ipnet},
		}
	}

	tests := []struct {
		name      string
		versionOS string
		ifaces    []netmon.Interface
		tsName    string
		tsIndex   int
		want      bool
	}{
		{
			name:      "android/tailscale-cgnat",
			versionOS: "android",
			ifaces: []netmon.Interface{
				makeInterface(1, "lo", "127.0.0.1/8"),
				makeInterface(15, "rmnet_data1", "10.203.33.114/23"),
				makeInterface(26, "tun0", "100.95.71.186/32"),
			},
			tsName: "tun0",
			want:   true,
		},
		{
			name:      "android/multiple-cgnats",
			versionOS: "android",
			ifaces: []netmon.Interface{
				makeInterface(1, "lo", "127.0.0.1/8"),
				makeInterface(2, "rmnet_data1", "100.124.0.1/32"),
				makeInterface(26, "tun0", "100.95.71.186/32"),
			},
			tsName: "tun0",
			want:   false,
		},
		{
			name:      "linux/tailscale-cgnat",
			versionOS: "linux",
			ifaces: []netmon.Interface{
				makeInterface(1, "lo", "127.0.0.1/8"),
				makeInterface(2, "eth0", "10.203.33.114/23"),
				makeInterface(3, "tailscale0", "100.95.71.186/32"),
			},
			tsName:  "tailscale0",
			tsIndex: 3,
			want:    false,
		},
		{
			name:      "linux/multiple-cgnats",
			versionOS: "linux",
			ifaces: []netmon.Interface{
				makeInterface(1, "lo", "127.0.0.1/8"),
				makeInterface(2, "eth0", "100.124.0.1/32"),
				makeInterface(3, "tailscale0", "100.95.71.186/32"),
			},
			tsName:  "tailscale0",
			tsIndex: 3,
			want:    false,
		},
		{
			name:      "macOS/tailscale-cgnat",
			versionOS: "macOS",
			ifaces: []netmon.Interface{
				makeInterface(1, "lo0", "127.0.0.1/8"),
				makeInterface(2, "en0", "10.203.33.114/23"),
				makeInterface(3, "utun0", "100.95.71.186/32"),
			},
			tsName:  "utun0",
			tsIndex: 3,
			want:    true,
		},
		{
			name:      "macOS/multiple-cgnats",
			versionOS: "macOS",
			ifaces: []netmon.Interface{
				makeInterface(1, "lo0", "127.0.0.1/8"),
				makeInterface(2, "en0", "100.124.0.1/32"),
				makeInterface(3, "utun0", "100.95.71.186/32"),
			},
			tsName:  "utun0",
			tsIndex: 3,
			want:    false,
		},
		{
			name:      "plan9/tailscale-cgnat",
			versionOS: "plan9",
			ifaces: []netmon.Interface{
				makeInterface(1, "/net/ipifc/0", "127.0.0.1/8"),
				makeInterface(2, "/net/ipifc/1", "10.203.33.114/23"),
				makeInterface(3, "/net/ipifc/2", "100.95.71.186/32"),
			},
			tsName:  "/net/ipifc/2",
			tsIndex: 3,
			want:    true,
		},
		{
			name:      "plan9/multiple-cgnats",
			versionOS: "plan9",
			ifaces: []netmon.Interface{
				makeInterface(1, "/net/ipifc/0", "127.0.0.1/8"),
				makeInterface(2, "/net/ipifc/1", "100.124.0.1/32"),
				makeInterface(3, "/net/ipifc/2", "100.95.71.186/32"),
			},
			tsName:  "/net/ipifc/2",
			tsIndex: 3,
			want:    true,
		},
		{
			name:      "windows/tailscale-cgnat",
			versionOS: "windows",
			ifaces: []netmon.Interface{
				makeInterface(1, "Loopback Pseudo-Interface 1", "127.0.0.1/8"),
				makeInterface(2, "Wi-Fi", "10.203.33.114/23"),
				makeInterface(3, "Tailscale", "100.95.71.186/32"),
			},
			tsName:  "Tailscale",
			tsIndex: 3,
			want:    false,
		},
		{
			name:      "windows/multiple-cgnats",
			versionOS: "windows",
			ifaces: []netmon.Interface{
				makeInterface(1, "Loopback Pseudo-Interface 1", "127.0.0.1/8"),
				makeInterface(2, "Wi-Fi", "100.124.0.1/32"),
				makeInterface(3, "Tailscale", "100.95.71.186/32"),
			},
			tsName:  "Tailscale",
			tsIndex: 3,
			want:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tstest.AssertNotParallel(t)

			// Stub out the network interfaces from the system.
			t.Cleanup(func() {
				netmon.RegisterInterfaceGetter(nil)
			})
			netmon.RegisterInterfaceGetter(func() ([]netmon.Interface, error) {
				return tt.ifaces, nil
			})

			// Stub out the Tailscale interface properties.
			tsName, _ := netmon.TailscaleInterfaceName()
			tsIndex, _ := netmon.TailscaleInterfaceIndex()
			t.Cleanup(func() {
				netmon.SetTailscaleInterfaceProps(tsName, tsIndex)
			})
			netmon.SetTailscaleInterfaceProps(tt.tsName, tt.tsIndex)

			got := shouldUseOneCGNATRoute(t.Logf, nil, nil, tt.versionOS)
			if got != tt.want {
				t.Errorf("shouldUseOneCGNATRoute(%q) = %v; want %v", tt.versionOS, got, tt.want)
			}

			// Control knob takes precedence over everything.
			t.Run("control-knob-override", func(t *testing.T) {
				knobs := &controlknobs.Knobs{}
				knobs.OneCGNAT.Store(opt.NewBool(false))
				if got := shouldUseOneCGNATRoute(t.Logf, nil, knobs, tt.versionOS); got {
					t.Errorf("control knob should override %s; got true, want false", tt.versionOS)
				}
				knobs.OneCGNAT.Store(opt.NewBool(true))
				if got := shouldUseOneCGNATRoute(t.Logf, nil, knobs, tt.versionOS); !got {
					t.Errorf("control knob should override %s; got false, want true", tt.versionOS)
				}
			})
		})
	}

}

func TestResetAuthClearsMachineKey(t *testing.T) {
	store := new(mem.Store)

	// Write a machine key to the store.
	machineKey := key.NewMachine()
	keyText, _ := machineKey.MarshalText()
	if err := store.WriteState(ipn.MachineKeyStateKey, keyText); err != nil {
		t.Fatal(err)
	}

	// Verify key is readable.
	if bs, err := store.ReadState(ipn.MachineKeyStateKey); err != nil {
		t.Fatalf("ReadState before clear: %v", err)
	} else if len(bs) == 0 {
		t.Fatal("machine key is empty before clear")
	}

	// Clear the key the same way ResetAuth does.
	if err := ipn.WriteState(store, ipn.MachineKeyStateKey, nil); err != nil {
		t.Fatal(err)
	}

	// Verify key is gone. It should return ErrStateNotExist,
	// not nil/nil which would cause initMachineKeyLocked to
	// fail with "invalid key ... doesn't have expected type prefix".
	if _, err := store.ReadState(ipn.MachineKeyStateKey); err != ipn.ErrStateNotExist {
		t.Fatalf("ReadState after clear: got err %v, want ErrStateNotExist", err)
	}
}

// failKeySetWritesStore is a mem.Store whose writes of
// [ipn.MachineKeySetStateKey] fail while fail is set.
type failKeySetWritesStore struct {
	*mem.Store
	fail atomic.Bool
}

func (s *failKeySetWritesStore) WriteState(id ipn.StateKey, bs []byte) error {
	if id == ipn.MachineKeySetStateKey && s.fail.Load() {
		return errors.New("injected write failure")
	}
	return s.Store.WriteState(id, bs)
}

// TestMachineKeySetWriteFailure tests that LocalBackend never advertises
// machine key set keys that it failed to persist, and instead falls back to
// whatever it last loaded from the store.
func TestMachineKeySetWriteFailure(t *testing.T) {
	store := &failKeySetWritesStore{Store: new(mem.Store)}

	// newBackend returns the machine key set that a newly started
	// LocalBackend using store would advertise to control.
	newBackend := func() key.SetPrivate {
		t.Helper()
		sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
		sys.Set(store)
		b := newTestLocalBackendWithSys(t, sys)
		b.mu.Lock()
		err := b.initMachineKeyLocked()
		b.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		return b.createGetMachineKeySetFunc()()
	}
	storedPublic := func() map[key.Type]string {
		t.Helper()
		j, err := store.ReadState(ipn.MachineKeySetStateKey)
		if err == ipn.ErrStateNotExist {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		var ks key.SetPrivate
		if err := ks.UnmarshalJSON(j); err != nil {
			t.Fatal(err)
		}
		return ks.Public()
	}

	// A new machine key whose key set can't be written must not
	// advertise any key set.
	store.fail.Store(true)
	if got := newBackend().Public(); got != nil {
		t.Fatalf("advertising unpersisted keys: %v", slices.Sorted(maps.Keys(got)))
	}
	if got := storedPublic(); got != nil {
		t.Fatalf("unexpected stored key set: %v", got)
	}

	// Once writes work, a restart generates, persists, and advertises a
	// full key set.
	store.fail.Store(false)
	full := newBackend().Public()
	if len(full) != 4 {
		t.Fatalf("got %d key types; want 4", len(full))
	}
	if !maps.Equal(full, storedPublic()) {
		t.Fatal("advertised key set differs from stored key set")
	}

	// Make the stored set look like one from a version that didn't know
	// about one of the key types. If saving the completed set fails, the
	// backend must advertise exactly the stored set, without the newly
	// generated key.
	j, err := store.ReadState(ipn.MachineKeySetStateKey)
	if err != nil {
		t.Fatal(err)
	}
	var m map[key.Type]json.RawMessage
	if err := json.Unmarshal(j, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, key.TypeMLDSA65)
	if j, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteState(ipn.MachineKeySetStateKey, j); err != nil {
		t.Fatal(err)
	}
	stored := storedPublic()
	store.fail.Store(true)
	if got := newBackend().Public(); !maps.Equal(got, stored) {
		t.Fatalf("advertised %v; want stored %v", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(stored)))
	}
	if !maps.Equal(storedPublic(), stored) {
		t.Fatal("stored key set changed despite write failure")
	}

	// With writes working again, a restart completes the set while
	// keeping the existing keys.
	store.fail.Store(false)
	got := newBackend().Public()
	if !maps.Equal(got, storedPublic()) {
		t.Fatal("advertised key set differs from stored key set")
	}
	for typ, v := range stored {
		if got[typ] != v {
			t.Errorf("%s key changed", typ)
		}
	}
	if got[key.TypeMLDSA65] == "" {
		t.Errorf("%s key not generated", key.TypeMLDSA65)
	}
}

// shutdownHookControl is a [mockControl] that runs onShutdown before shutting down.
type shutdownHookControl struct {
	*mockControl
	onShutdown func()
}

func (cc *shutdownHookControl) Shutdown() {
	cc.onShutdown()
	cc.mockControl.Shutdown()
}

// TestResetAuthWaitsForControlClientShutdown verifies that ResetAuth waits for
// the old control client to shut down before generating a new machine key, so
// an in-flight login on the old client can't see a key set that doesn't match
// its machine key.
func TestResetAuthWaitsForControlClientShutdown(t *testing.T) {
	type keys struct {
		mk key.MachinePublic
		ks map[key.Type]string
	}
	var (
		mu           sync.Mutex
		ccs          []controlclient.Options
		shutdownDone bool
		shutdownKeys keys
	)
	b := newLocalBackendWithTestControl(t, false, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
		mu.Lock()
		first := len(ccs) == 0
		ccs = append(ccs, opts)
		mu.Unlock()
		cc := &shutdownHookControl{mockControl: newClient(tb, opts), onShutdown: func() {}}
		if first {
			cc.onShutdown = func() {
				// Simulate an in-flight login on the old client
				// reading its keys while it is shutting down.
				mk, err := opts.GetMachinePrivateKey()
				if err != nil {
					tb.Errorf("GetMachinePrivateKey during Shutdown: %v", err)
				}
				k := keys{mk.Public(), opts.GetMachineKeySet().Public()}
				mu.Lock()
				defer mu.Unlock()
				shutdownKeys = k
				shutdownDone = true
			}
		}
		return cc
	})
	if err := b.Start(ipn.Options{}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	oldOpts := ccs[0]
	mu.Unlock()
	mk1, err := oldOpts.GetMachinePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	want := keys{mk1.Public(), oldOpts.GetMachineKeySet().Public()}
	if len(want.ks) == 0 {
		t.Fatal("empty machine key set before ResetAuth")
	}

	if err := b.ResetAuth(); err != nil {
		t.Fatalf("ResetAuth: %v", err)
	}

	mu.Lock()
	done, got := shutdownDone, shutdownKeys
	numCC := len(ccs)
	mu.Unlock()
	if !done {
		t.Fatal("ResetAuth returned before old control client shut down")
	}
	if got.mk != want.mk {
		t.Errorf("old control client saw machine key %v during Shutdown; want %v", got.mk, want.mk)
	}
	if !maps.Equal(got.ks, want.ks) {
		t.Errorf("old control client saw a different machine key set during Shutdown (%d keys; want %d)", len(got.ks), len(want.ks))
	}
	if numCC < 2 {
		t.Fatalf("got %d control clients; want a new one after ResetAuth", numCC)
	}

	b.mu.Lock()
	mk2 := b.machinePrivKey
	b.mu.Unlock()
	if mk2.Equal(mk1) {
		t.Error("machine key not regenerated after ResetAuth")
	}
}

func TestEnginePeerForIPAdjustsForPrefs(t *testing.T) {
	// Build a netmap with:
	//   - self node at 100.64.0.1
	//   - exitA (node 1): exit node at 100.64.0.2
	//   - exitB (node 2): exit node at 100.64.0.3
	//   - subnetBig (node 3): subnet router for 10.0.0.0/16 at 100.64.0.4
	//   - subnetSmall (node 4): subnet router for 10.0.0.0/24 at 100.64.0.5
	hi := (&tailcfg.Hostinfo{}).View()

	selfNode := (&tailcfg.Node{
		ID:       10,
		StableID: "self",
		Key:      makeNodeKeyFromID(10),
		DiscoKey: makeDiscoKeyFromID(10),
		Name:     "self",
		Hostinfo: hi,
		Cap:      26,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.1/32"),
		},
		MachineAuthorized: true,
	}).View()

	exitA := (&tailcfg.Node{
		ID:       1,
		StableID: "exitA",
		Key:      makeNodeKeyFromID(1),
		DiscoKey: makeDiscoKeyFromID(1),
		Name:     "exitA",
		Hostinfo: hi,
		Cap:      26,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.2/32"),
		},
		AllowedIPs:        append([]netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}, tsaddr.ExitRoutes()...),
		MachineAuthorized: true,
		HomeDERP:          1,
	}).View()

	exitB := (&tailcfg.Node{
		ID:       2,
		StableID: "exitB",
		Key:      makeNodeKeyFromID(2),
		DiscoKey: makeDiscoKeyFromID(2),
		Name:     "exitB",
		Hostinfo: hi,
		Cap:      26,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.3/32"),
		},
		AllowedIPs:        append([]netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}, tsaddr.ExitRoutes()...),
		MachineAuthorized: true,
		HomeDERP:          2,
	}).View()

	subnetBig := (&tailcfg.Node{
		ID:       3,
		StableID: "subnetBig",
		Key:      makeNodeKeyFromID(3),
		DiscoKey: makeDiscoKeyFromID(3),
		Name:     "subnetBig",
		Hostinfo: hi,
		Cap:      26,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.4/32"),
		},
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.4/32"),
			netip.MustParsePrefix("10.0.0.0/16"),
		},
		PrimaryRoutes:     []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")},
		MachineAuthorized: true,
		HomeDERP:          1,
	}).View()

	subnetSmall := (&tailcfg.Node{
		ID:       4,
		StableID: "subnetSmall",
		Key:      makeNodeKeyFromID(4),
		DiscoKey: makeDiscoKeyFromID(4),
		Name:     "subnetSmall",
		Hostinfo: hi,
		Cap:      26,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.5/32"),
		},
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.5/32"),
			netip.MustParsePrefix("10.0.0.0/24"),
		},
		PrimaryRoutes:     []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		MachineAuthorized: true,
		HomeDERP:          1,
	}).View()

	nm := buildNetmapWithPeers(selfNode, exitA, exitB, subnetBig, subnetSmall)

	var curLB *LocalBackend
	var curT *testing.T // active subtest, for test helpers

	wantPeer := func(ip string, n tailcfg.NodeView) {
		t := curT
		t.Helper()
		pip, ok := curLB.PeerForIP(netip.MustParseAddr(ip))
		if !ok {
			t.Fatalf("PeerForIP(%s): ok=false, want true", ip)
		}
		if pip.IsSelf {
			t.Fatalf("PeerForIP(%s): IsSelf=true, want false", ip)
		}
		if pip.Node.Key() != n.Key() {
			t.Fatalf("PeerForIP(%s): key=%v, want %v", ip, pip.Node.Key(), n.Key())
		}
	}
	wantNotPeer := func(ip string) {
		t := curT
		t.Helper()
		if _, ok := curLB.PeerForIP(netip.MustParseAddr(ip)); ok {
			t.Fatalf("PeerForIP(%s): ok=true, want false", ip)
		}
	}
	wantKey := func(ip string, n tailcfg.NodeView) {
		t := curT
		t.Helper()
		pr, ok := curLB.currentNode().routeMgr.Outbound().Lookup(netip.MustParseAddr(ip))
		if !ok {
			t.Fatalf("routeMgr.Outbound().Lookup(%s): ok=false, want true", ip)
		}
		if pr.Key != n.Key() {
			t.Fatalf("routeMgr.Outbound().Lookup(%s): key=%v, want %v", ip, pr.Key, n.Key())
		}
	}
	wantNotKey := func(ip string) {
		t := curT
		t.Helper()
		if _, ok := curLB.currentNode().routeMgr.Outbound().Lookup(netip.MustParseAddr(ip)); ok {
			t.Fatalf("routeMgr.Outbound().Lookup(%s): ok=true, want false", ip)
		}
	}
	wantSelf := func(ip string) {
		t := curT
		t.Helper()
		pip, ok := curLB.PeerForIP(netip.MustParseAddr(ip))
		if !ok {
			t.Fatalf("PeerForIP(%s): ok=false, want true", ip)
		}
		if !pip.IsSelf {
			t.Fatalf("PeerForIP(%s): IsSelf=false, want true", ip)
		}
	}

	tests := []struct {
		name  string
		prefs ipn.Prefs
		check func()
	}{
		{
			name: "no_routes_no_exit",
			prefs: ipn.Prefs{
				RouteAll:   false,
				ExitNodeID: "",
			},
			check: func() {
				wantSelf("100.64.0.1")
				wantPeer("100.64.0.2", exitA)
				wantPeer("100.64.0.3", exitB)
				wantPeer("100.64.0.4", subnetBig)
				wantPeer("100.64.0.5", subnetSmall)
				wantNotPeer("10.0.0.5")
				wantNotPeer("10.0.1.5")
				wantNotPeer("8.8.8.8")
				wantNotKey("10.0.0.5")
				wantNotKey("8.8.8.8")
			},
		},
		{
			name: "accept_routes_on",
			prefs: ipn.Prefs{
				RouteAll:   true,
				ExitNodeID: "",
			},
			check: func() {
				// 10.0.0.5 is in both /16 and /24; longest prefix match picks subnetSmall.
				wantPeer("10.0.0.5", subnetSmall)
				wantKey("10.0.0.5", subnetSmall)
				// 10.0.1.5 is in /16 only; goes to subnetBig.
				wantPeer("10.0.1.5", subnetBig)
				wantKey("10.0.1.5", subnetBig)
				wantNotPeer("8.8.8.8")
			},
		},
		{
			name: "exit_node_A",
			prefs: ipn.Prefs{
				RouteAll:   true,
				ExitNodeID: "exitA",
			},
			check: func() {
				wantPeer("8.8.8.8", exitA)
				wantKey("8.8.8.8", exitA)
				wantPeer("10.0.0.5", subnetSmall)
				wantPeer("10.0.1.5", subnetBig)
			},
		},
		{
			name: "exit_node_B",
			prefs: ipn.Prefs{
				RouteAll:   true,
				ExitNodeID: "exitB",
			},
			check: func() {
				wantPeer("8.8.8.8", exitB)
				wantKey("8.8.8.8", exitB)
				wantPeer("10.0.0.5", subnetSmall)
				wantPeer("10.0.1.5", subnetBig)
			},
		},
		{
			name: "exit_node_off_routes_on",
			prefs: ipn.Prefs{
				RouteAll:   true,
				ExitNodeID: "",
			},
			check: func() {
				wantNotPeer("8.8.8.8")
				wantNotKey("8.8.8.8")
				wantPeer("10.0.0.5", subnetSmall)
				wantPeer("10.0.1.5", subnetBig)
			},
		},
		{
			name: "accept_routes_off",
			prefs: ipn.Prefs{
				RouteAll:   false,
				ExitNodeID: "",
			},
			check: func() {
				wantNotPeer("10.0.0.5")
				wantNotKey("10.0.0.5")
				wantPeer("100.64.0.4", subnetBig)
				wantPeer("100.64.0.5", subnetSmall)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lb := newTestLocalBackend(t)

			nk := key.NewNode()
			nmCopy := new(*nm)
			nmCopy.NodeKey = nk.Public()

			lb.mu.Lock()
			err := lb.pm.SetPrefs((&ipn.Prefs{
				ControlURL:  "https://localhost:1/",
				WantRunning: true,
				RouteAll:    tt.prefs.RouteAll,
				ExitNodeID:  tt.prefs.ExitNodeID,
				Persist:     &persist.Persist{PrivateNodeKey: nk},
			}).View(), ipn.NetworkProfile{})
			lb.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}

			lb.SetControlClientStatus(lb.cc, controlclient.Status{
				NetMap:   nmCopy,
				LoggedIn: true,
			})

			curLB = lb
			curT = t
			tt.check()
		})
	}
}

// Tests that selecting an exit node that doesn't resolve to any
// current peer (a nonexistent node, or MDM's "auto:any" placeholder
// before it is resolved) still installs the blackhole default routes,
// so internet traffic is dropped rather than escaping to the local
// network. That behavior is documented on [ipn.Prefs.ExitNodeID] and
// must survive the migration of OS route computation to
// net/routemanager.
func TestRouterConfigExitNodeBlackhole(t *testing.T) {
	lb := newTestLocalBackend(t)
	nm := &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			Name:      "test-node",
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.1.1/32")},
		}).View(),
	}
	cfg := &wgcfg.Config{} // no peer carries the default routes

	hasDefaults := func(routes []netip.Prefix) bool {
		return slices.Contains(routes, tsaddr.AllIPv4()) && slices.Contains(routes, tsaddr.AllIPv6())
	}
	// Push the netmap and prefs into the route manager first, as
	// authReconfigLocked does before calling routerConfigLocked, now
	// that the OS routes are derived from the route manager.
	cn := lb.currentNode()
	cn.SetNetMap(nm)
	for _, exitID := range []tailcfg.StableNodeID{"auto:any", "no-such-node"} {
		prefs := ipn.Prefs{ExitNodeID: exitID}
		cn.updateRouteManagerPrefs(routePrefs{ExitNodeID: exitID, ExitNodeSelected: true})
		rcfg := lb.routerConfigLocked(cfg, prefs.View(), nm)
		if !hasDefaults(rcfg.Routes) {
			t.Errorf("ExitNodeID=%q: Routes = %v; want blackhole default routes", exitID, rcfg.Routes)
		}
	}

	// With no exit node selected, there must be no default routes.
	cn.updateRouteManagerPrefs(routePrefs{})
	rcfg := lb.routerConfigLocked(cfg, new(ipn.Prefs).View(), nm)
	if hasDefaults(rcfg.Routes) {
		t.Errorf("no exit node: Routes = %v; want no default routes", rcfg.Routes)
	}
}

func TestApplyPrefsToHostinfoDedup(t *testing.T) {
	t.Parallel()

	pfx := netip.MustParsePrefix
	tests := []struct {
		name       string
		routes     []netip.Prefix
		tags       []string
		wantRoutes []netip.Prefix
		wantTags   []string
	}{
		{
			name:       "no_dups",
			routes:     []netip.Prefix{pfx("10.0.0.0/8"), pfx("192.168.0.0/16")},
			tags:       []string{"tag:a", "tag:b"},
			wantRoutes: []netip.Prefix{pfx("10.0.0.0/8"), pfx("192.168.0.0/16")},
			wantTags:   []string{"tag:a", "tag:b"},
		},
		{
			name:       "dup_routes",
			routes:     []netip.Prefix{pfx("10.0.0.0/8"), pfx("192.168.0.0/16"), pfx("10.0.0.0/8")},
			wantRoutes: []netip.Prefix{pfx("10.0.0.0/8"), pfx("192.168.0.0/16")},
		},
		{
			name:     "dup_tags",
			tags:     []string{"tag:b", "tag:a", "tag:b", "tag:a"},
			wantTags: []string{"tag:a", "tag:b"},
		},
		{
			name:       "dups_unsorted_input",
			routes:     []netip.Prefix{pfx("192.168.0.0/16"), pfx("10.0.0.0/8"), pfx("192.168.0.0/16")},
			tags:       []string{"tag:z", "tag:a", "tag:z"},
			wantRoutes: []netip.Prefix{pfx("10.0.0.0/8"), pfx("192.168.0.0/16")},
			wantTags:   []string{"tag:a", "tag:z"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := newTestLocalBackend(t)
			prefs := &ipn.Prefs{
				AdvertiseRoutes: tt.routes,
				AdvertiseTags:   tt.tags,
			}

			var hi tailcfg.Hostinfo
			b.mu.Lock()
			b.applyPrefsToHostinfoLocked(&hi, prefs.View())
			b.mu.Unlock()

			if !slices.Equal(tt.wantRoutes, hi.RoutableIPs) {
				t.Errorf("RoutableIPs mismatch, got %v; want %v", hi.RoutableIPs, tt.wantRoutes)
			}
			if !slices.Equal(tt.wantTags, hi.RequestTags) {
				t.Errorf("RequestTags mismatch, got %v; want %v", hi.RequestTags, tt.wantTags)
			}
		})
	}
}

// Engine updates being blocked must not suppress exit node health evaluation.
func TestExtensionStateHooksWhileBlocked(t *testing.T) {
	b := newTestLocalBackend(t)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blocked = true
	var selections []tailcfg.StableNodeID
	b.extHost.Hooks().ProfileStateChange.Add(func(_ ipn.LoginProfileView, prefs ipn.PrefsView, _ bool) {
		selections = append(selections, prefs.ExitNodeID())
	})
	b.setPrefsLocked(&ipn.Prefs{ExitNodeID: "missing"})
	if len(selections) == 0 {
		t.Fatal("prefs change did not notify extensions while blocked")
	}
	if got := selections[len(selections)-1]; got != "missing" {
		t.Errorf("hook got exit node %q, want missing", got)
	}
	var peerUpdates int
	b.extHost.Hooks().OnPeerUpdate.Add(func() {
		peerUpdates++
		if len(b.currentNode().Peers()) != 0 {
			t.Error("peer update callback did not observe the cleared peers")
		}
	})
	var configured []bool
	b.extHost.Hooks().NetworkConfiguredChange.Add(func(v bool) {
		configured = append(configured, v)
	})
	b.setNetMapLocked(nil)
	if peerUpdates != 1 {
		t.Errorf("got %d peer update callbacks while blocked, want 1", peerUpdates)
	}
	if !slices.Equal(configured, []bool{false}) {
		t.Errorf("network configuration events = %v, want [false]", configured)
	}
}

func TestEnableSSHRequiresAdminOnWindows(t *testing.T) {
	envknob.Setenv("TS_DEBUG_FAKE_GOOS", "windows")
	t.Cleanup(func() { envknob.Setenv("TS_DEBUG_FAKE_GOOS", "") })

	off := (&ipn.Prefs{}).View()
	on := (&ipn.Prefs{RunSSH: true}).View()
	user := &ipnauth.TestActor{}
	admin := &ipnauth.TestActor{LocalAdmin: true}

	tests := []struct {
		name    string
		actor   ipnauth.Actor
		prefs   ipn.PrefsView
		wantSSH bool
		wantErr bool
	}{
		{"non-admin-enable", user, off, true, true},
		{"admin-enable", admin, off, true, false},
		{"tailscaled-enable", ipnauth.Self, off, true, false},
		{"non-admin-keep-on", user, on, true, false},
		{"non-admin-disable", user, on, false, false},
	}
	lb := newTestLocalBackend(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &ipn.MaskedPrefs{RunSSHSet: true, Prefs: ipn.Prefs{RunSSH: tt.wantSSH}}
			lb.mu.Lock()
			err := lb.checkEditPrefsAccessLocked(tt.actor, tt.prefs, mp)
			lb.mu.Unlock()
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v; want error: %v", err, tt.wantErr)
			}
		})
	}
}

func TestFileStoreMachineKeySetWriteFailure(t *testing.T) {
	subDir := filepath.Join(t.TempDir(), "sub")
	if err := os.Mkdir(subDir, 0700); err != nil {
		t.Fatal(err)
	}
	fs, err := store.NewFileStore(t.Logf, filepath.Join(subDir, "state.conf"))
	if err != nil {
		t.Fatal(err)
	}
	keyText, err := key.NewMachine().MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteState(ipn.MachineKeyStateKey, keyText); err != nil {
		t.Fatal(err)
	}

	// Make subsequent FileStore writes fail, then call initMachineKeyLocked
	// twice (as startLocked followed by controlclient's first login do) to
	// verify the failed write did not poison FileStore's in-memory cache.
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatal(err)
	}

	sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
	sys.Set(fs)
	b := newTestLocalBackendWithSys(t, sys)
	for i := range 2 {
		b.mu.Lock()
		err := b.initMachineKeyLocked()
		got := b.machineKeySet.Public()
		b.mu.Unlock()
		if err != nil {
			t.Fatalf("initMachineKeyLocked #%d: %v", i+1, err)
		}
		if got != nil {
			t.Fatalf("initMachineKeyLocked #%d advertised unpersisted keys: %v", i+1, slices.Sorted(maps.Keys(got)))
		}
	}
}

func TestImplicitProfileMergeRebindsControlClientExtensions(t *testing.T) {
	b := newTestLocalBackend(t)

	var ccMu sync.Mutex
	var shutdowns []func()
	b.ForTest().SetControlClientGetter(func(opts controlclient.Options) (controlclient.Client, error) {
		cc := newClient(t, opts)
		ccMu.Lock()
		shutdowns = append(shutdowns, opts.Shutdown)
		ccMu.Unlock()
		return cc, nil
	})

	type profileEvent struct {
		id       ipn.ProfileID
		sameNode bool
	}
	type binding struct {
		cc        controlclient.Client
		profileID ipn.ProfileID
		cleaned   atomic.Int32
	}

	var mu sync.Mutex
	var profileEvents []profileEvent
	var bindings []*binding
	b.extHost.Hooks().ProfileStateChange.Add(func(p ipn.LoginProfileView, _ ipn.PrefsView, sameNode bool) {
		mu.Lock()
		profileEvents = append(profileEvents, profileEvent{id: p.ID(), sameNode: sameNode})
		mu.Unlock()
	})
	b.extHost.Hooks().NewControlClient.Add(func(cc controlclient.Client, p ipn.LoginProfileView) func() {
		bind := &binding{cc: cc, profileID: p.ID()}
		mu.Lock()
		bindings = append(bindings, bind)
		mu.Unlock()
		return func() {
			bind.cleaned.Add(1)
		}
	})

	// Create and persist profileA.
	profileAPersist := persist.Persist{
		PrivateNodeKey: key.NewNode(),
		NodeID:         "nodeA",
		UserProfile: tailcfg.UserProfile{
			ID:        1,
			LoginName: "alice@example.com",
		},
	}
	if err := b.ForTest().SetPersist(&profileAPersist); err != nil {
		t.Fatalf("SetPersist(profileA): %v", err)
	}
	b.ForTest().SetPrefs(&ipn.Prefs{
		ControlURL:  ipn.DefaultControlURL,
		WantRunning: true,
		Persist:     &profileAPersist,
	})
	profileAID := b.CurrentProfile().ID()
	if profileAID == "" {
		t.Fatal("expected profileA to have a persisted ID")
	}

	// Simulate `tailscale login` switching to a new empty profile.
	// NewProfile calls resetForProfileChangeLocked -> startLocked, which creates
	// a control client for the empty profile.
	if err := b.NewProfile(); err != nil {
		t.Fatalf("NewProfile: %v", err)
	}

	mu.Lock()
	if len(bindings) != 1 || bindings[0].profileID != "" {
		mu.Unlock()
		t.Fatalf("initial bindings = %+v, want 1 binding for empty profile", bindings)
	}
	emptyBind := bindings[0]
	profileEvents = nil
	cc := b.cc
	mu.Unlock()

	// Complete login matching profileA so profileManager implicitly merges.
	b.SetControlClientStatus(cc, controlclient.Status{
		LoggedIn: true,
		Persist:  profileAPersist.View(),
		NetMap: &netmap.NetworkMap{
			SelfNode: (&tailcfg.Node{
				ID:       1,
				StableID: "nodeA",
				User:     1,
			}).View(),
			UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{
				1: profileAPersist.UserProfile.View(),
			},
		},
	})

	mu.Lock()
	gotEvents := slices.Clone(profileEvents)
	gotBindings := slices.Clone(bindings)
	mu.Unlock()

	if !slices.Contains(gotEvents, profileEvent{id: profileAID, sameNode: false}) {
		t.Errorf("ProfileStateChange events = %+v, want to contain {id:%q sameNode:false}", gotEvents, profileAID)
	}
	if len(gotBindings) != 2 {
		t.Fatalf("NewControlClient bindings len = %d, want 2 after implicit merge", len(gotBindings))
	}
	mergedBind := gotBindings[1]
	if mergedBind.cc != cc || mergedBind.profileID != profileAID {
		t.Errorf("merged binding = (cc=%p, profileID=%q), want (cc=%p, profileID=%q)", mergedBind.cc, mergedBind.profileID, cc, profileAID)
	}

	// Previous binding cleanup runs asynchronously.
	deadline := time.Now().Add(2 * time.Second)
	for emptyBind.cleaned.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := emptyBind.cleaned.Load(); got != 1 {
		t.Errorf("old binding cleanup count = %d, want 1", got)
	}
	if got := mergedBind.cleaned.Load(); got != 0 {
		t.Errorf("merged binding cleanup count before shutdown = %d, want 0", got)
	}

	// Invoking the control client's Shutdown callback (as Shutdown() does) cleans up only the merged binding.
	ccMu.Lock()
	lastShutdown := shutdowns[len(shutdowns)-1]
	ccMu.Unlock()
	lastShutdown()

	if got := emptyBind.cleaned.Load(); got != 1 {
		t.Errorf("old binding cleanup count after shutdown = %d, want 1", got)
	}
	if got := mergedBind.cleaned.Load(); got != 1 {
		t.Errorf("merged binding cleanup count after shutdown = %d, want 1", got)
	}
}
