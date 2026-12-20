// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin || freebsd

package osrouter

import (
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"

	"tailscale.com/wgengine/router"
)

func TestUserspaceBSDRouterFailedAddNotTrackedOrDeleted(t *testing.T) {
	peerRoute := netip.MustParsePrefix("100.64.0.2/32")
	lanRoute := netip.MustParsePrefix("192.168.1.0/24")
	defaultV4 := netip.MustParsePrefix("0.0.0.0/0")
	localAddr := netip.MustParsePrefix("100.64.0.1/32")

	var cmds []string
	r := &userspaceBSDRouter{
		logf:    t.Logf,
		tunname: "utun9",
		runCmd: func(args ...string) ([]byte, error) {
			line := strings.Join(args, " ")
			cmds = append(cmds, line)
			if len(args) >= 6 && args[0] == "route" && args[3] == "add" && (args[5] == "0.0.0.0/0" || args[5] == "192.168.1.0/24") {
				return []byte("route: writing to routing socket: File exists\n"), errors.New("exit status 1")
			}
			return nil, nil
		},
		routeOwnedByTun: func(p netip.Prefix) (bool, error) {
			return true, nil
		},
	}

	err := r.Set(&router.Config{
		LocalAddrs: []netip.Prefix{localAddr},
		Routes:     []netip.Prefix{peerRoute, lanRoute, defaultV4},
	})
	if err == nil {
		t.Fatal("Set() = nil; want error from failed route adds")
	}
	if !r.routes[peerRoute] || len(r.routes) != 1 {
		t.Fatalf("r.routes = %v; want only %v", r.routes, peerRoute)
	}
	if !slices.Equal(r.local, []netip.Prefix{localAddr}) {
		t.Fatalf("r.local = %v; want [%v] (ifconfig succeeded)", r.local, localAddr)
	}

	cmds = nil
	if err := r.Set(&router.Config{
		LocalAddrs: []netip.Prefix{localAddr},
		Routes:     []netip.Prefix{peerRoute},
	}); err != nil {
		t.Fatalf("clearing failed routes returned error: %v", err)
	}
	for _, c := range cmds {
		if strings.Contains(c, "0.0.0.0/0") || strings.Contains(c, "192.168.1.0/24") {
			t.Errorf("unexpected route command for unadded route: %q", c)
		}
	}

	cmds = nil
	if err := r.Set(nil); err != nil {
		t.Fatalf("Set(nil) returned error: %v", err)
	}
	var deleted []string
	for _, c := range cmds {
		if strings.HasPrefix(c, "route -q -n del") {
			deleted = append(deleted, c)
		}
	}
	if len(deleted) != 1 || !strings.Contains(deleted[0], "100.64.0.2/32") {
		t.Errorf("Set(nil) deleted = %v; want only 100.64.0.2/32", deleted)
	}
}

func TestUserspaceBSDRouterDeleteSkipsUnownedRoute(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("route get ownership check is darwin-only")
	}
	defaultV4 := netip.MustParsePrefix("0.0.0.0/0")
	defaultV6 := netip.MustParsePrefix("::/0")

	var cmds []string
	owners := map[string]string{
		"0.0.0.0/0": "utun9",
		"::/0":      "utun9",
	}
	r := &userspaceBSDRouter{
		logf:    t.Logf,
		tunname: "utun9",
		runCmd: func(args ...string) ([]byte, error) {
			cmds = append(cmds, strings.Join(args, " "))
			if len(args) >= 5 && args[0] == "route" && args[2] == "get" {
				target := args[4]
				iface, ok := owners[target]
				if !ok {
					return []byte("route: writing to routing socket: not in table\n"), errors.New("exit status 1")
				}
				return []byte("destination: default\n       mask: default\n  interface: " + iface + "\n"), nil
			}
			return nil, nil
		},
	}

	if err := r.Set(&router.Config{Routes: []netip.Prefix{defaultV4, defaultV6}}); err != nil {
		t.Fatalf("initial Set: %v", err)
	}
	// Simulate en0 taking over the IPv4 default route while utun9 still owns ::/0.
	owners["0.0.0.0/0"] = "en0"
	cmds = nil

	if err := r.Set(&router.Config{}); err != nil {
		t.Fatalf("clear Set: %v", err)
	}
	if len(r.routes) != 0 {
		t.Errorf("r.routes = %v; want empty", r.routes)
	}
	var deletedV4, deletedV6 bool
	for _, c := range cmds {
		if strings.HasPrefix(c, "route -q -n del") {
			if strings.Contains(c, "0.0.0.0/0") {
				deletedV4 = true
			}
			if strings.Contains(c, "::/0") {
				deletedV6 = true
			}
		}
	}
	if deletedV4 {
		t.Errorf("deleted 0.0.0.0/0 despite en0 owning it (cmds=%v)", cmds)
	}
	if !deletedV6 {
		t.Errorf("did not delete ::/0 still owned by utun9 (cmds=%v)", cmds)
	}
}

func TestUserspaceBSDRouterDeleteAlreadyNotInTableAndGetError(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("route get ownership check is darwin-only")
	}
	p := netip.MustParsePrefix("0.0.0.0/0")

	t.Run("not_in_table_skips_delete", func(t *testing.T) {
		var sawDel bool
		r := &userspaceBSDRouter{
			logf:    t.Logf,
			tunname: "utun9",
			routes:  map[netip.Prefix]bool{p: true},
			runCmd: func(args ...string) ([]byte, error) {
				if args[0] == "route" && args[2] == "get" {
					return []byte("route: writing to routing socket: not in table\n"), errors.New("exit status 1")
				}
				if args[0] == "route" && strings.HasPrefix(args[3], "del") {
					sawDel = true
				}
				return nil, nil
			},
		}
		if err := r.Set(&router.Config{}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if sawDel {
			t.Error("expected route delete to be skipped when route get reports not in table")
		}
		if len(r.routes) != 0 {
			t.Errorf("r.routes = %v; want empty", r.routes)
		}
	})

	t.Run("get_error_preserves_route_and_skips_delete", func(t *testing.T) {
		var sawDel bool
		r := &userspaceBSDRouter{
			logf:    t.Logf,
			tunname: "utun9",
			routes:  map[netip.Prefix]bool{p: true},
			runCmd: func(args ...string) ([]byte, error) {
				if args[0] == "route" && args[2] == "get" {
					return []byte("permission denied\n"), errors.New("exit status 1")
				}
				if args[0] == "route" && strings.HasPrefix(args[3], "del") {
					sawDel = true
				}
				return nil, nil
			},
		}
		if err := r.Set(&router.Config{}); err == nil {
			t.Fatal("Set = nil; want error when route get fails unexpectedly")
		}
		if sawDel {
			t.Error("expected route delete to be skipped when route get fails")
		}
		if !r.routes[p] {
			t.Errorf("expected %v to stay tracked when ownership check fails", p)
		}
	})
}

func TestUserspaceBSDRouterSingleIPRouteGetOmitsMask(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("route get ownership check is darwin-only")
	}
	tests := []struct {
		prefix     string
		wantFamily string
		wantTarget string
		out        string
	}{
		{"100.64.0.2/32", "-inet", "100.64.0.2", "destination: 100.64.0.2\n  interface: utun9\n"},
		{"fd7a:115c:a1e0::1/128", "-inet6", "fd7a:115c:a1e0::1", "destination: fd7a:115c:a1e0::1\n  interface: utun9\n"},
		{"0.0.0.0/0", "-inet", "0.0.0.0/0", "destination: default\n       mask: default\n  interface: utun9\n"},
		{"::/0", "-inet6", "::/0", "destination: default\n       mask: default\n  interface: utun9\n"},
		{"100.64.0.0/10", "-inet", "100.64.0.0/10", "destination: 100.64.0.0\n       mask: 255.192.0.0\n  interface: utun9\n"},
	}
	for _, tc := range tests {
		var got []string
		r := &userspaceBSDRouter{
			logf:    t.Logf,
			tunname: "utun9",
			runCmd: func(args ...string) ([]byte, error) {
				got = args
				return []byte(tc.out), nil
			},
		}
		owned, err := r.defaultRouteOwnedByTun(netip.MustParsePrefix(tc.prefix))
		if err != nil || !owned {
			t.Fatalf("defaultRouteOwnedByTun(%s) = (%v, %v); want (true, nil)", tc.prefix, owned, err)
		}
		want := []string{"route", "-n", "get", tc.wantFamily, tc.wantTarget}
		if !slices.Equal(got, want) {
			t.Errorf("prefix %s: cmd = %v; want %v", tc.prefix, got, want)
		}
	}
}

func TestRouteGetOutputMatches(t *testing.T) {
	tests := []struct {
		name      string
		prefix    string
		tunname   string
		out       string
		wantOwned bool
		wantErr   bool
	}{
		{
			name:    "macos_default_other_iface",
			prefix:  "0.0.0.0/0",
			tunname: "utun9",
			out: `   route to: default
destination: default
       mask: default
    gateway: 192.168.50.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`,
			wantOwned: false,
		},
		{
			name:      "macos_default_tun",
			prefix:    "0.0.0.0/0",
			tunname:   "utun9",
			out:       "destination: default\n       mask: default\n  interface: utun9\n",
			wantOwned: true,
		},
		{
			name:      "macos_ipv4_subnet_match",
			prefix:    "192.168.50.0/24",
			tunname:   "utun9",
			out:       "destination: 192.168.50.0\n       mask: 255.255.255.0\n  interface: utun9\n",
			wantOwned: true,
		},
		{
			name:      "macos_ipv6_subnet_match",
			prefix:    "fd7a:115c:a1e0::/48",
			tunname:   "utun6",
			out:       "destination: fd7a:115c:a1e0::\n       mask: ffff:ffff:ffff::\n  interface: utun6\n",
			wantOwned: true,
		},
		{
			name:      "macos_host_v4_no_mask",
			prefix:    "127.0.0.1/32",
			tunname:   "lo0",
			out:       "destination: 127.0.0.1\n  interface: lo0\n",
			wantOwned: true,
		},
		{
			name:      "macos_host_v6_no_mask",
			prefix:    "fd7a:115c:a1e0::53/128",
			tunname:   "utun6",
			out:       "destination: fd7a:115c:a1e0::53\n  interface: utun6\n",
			wantOwned: true,
		},
		{
			name:      "fallthrough_to_default_mismatch",
			prefix:    "192.168.1.0/24",
			tunname:   "utun9",
			out:       "destination: default\n       mask: default\n  interface: utun9\n",
			wantOwned: false,
		},
		{
			name:      "narrower_route_mask_mismatch",
			prefix:    "192.168.0.0/16",
			tunname:   "utun9",
			out:       "destination: 192.168.0.0\n       mask: 255.255.255.0\n  interface: utun9\n",
			wantOwned: false,
		},
		{
			name:    "missing_interface",
			prefix:  "0.0.0.0/0",
			tunname: "utun9",
			out:     "   route to: default\ngateway: 192.168.50.1\n",
			wantErr: true,
		},
		{
			name:    "empty_interface",
			prefix:  "0.0.0.0/0",
			tunname: "utun9",
			out:     "destination: default\n       mask: default\n  interface:   \n",
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := routeGetOutputMatches(netip.MustParsePrefix(tc.prefix), tc.tunname, []byte(tc.out))
			if (err != nil) != tc.wantErr {
				t.Fatalf("routeGetOutputMatches() err = %v; wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.wantOwned {
				t.Errorf("routeGetOutputMatches() = %v; want %v", got, tc.wantOwned)
			}
		})
	}
}

func TestUserspaceBSDRouterResetRoutesPartialFailure(t *testing.T) {
	oldLocal := netip.MustParsePrefix("100.64.0.1/32")
	newLocal := netip.MustParsePrefix("100.64.0.2/32")
	keepRoute := netip.MustParsePrefix("100.64.0.10/32")
	failRoute := netip.MustParsePrefix("0.0.0.0/0")

	t.Run("readds_kept_route_and_drops_failed_add", func(t *testing.T) {
		var sawKeepDel, sawKeepAdd bool
		r := &userspaceBSDRouter{
			logf:    t.Logf,
			tunname: "utun9",
			local:   []netip.Prefix{oldLocal},
			routes:  map[netip.Prefix]bool{keepRoute: true},
			runCmd: func(args ...string) ([]byte, error) {
				if len(args) >= 6 && args[0] == "route" && args[5] == "100.64.0.10/32" {
					if strings.HasPrefix(args[3], "del") {
						sawKeepDel = true
					}
					if args[3] == "add" {
						sawKeepAdd = true
					}
				}
				if len(args) >= 6 && args[0] == "route" && args[3] == "add" && args[5] == "0.0.0.0/0" {
					return []byte("File exists\n"), errors.New("exit status 1")
				}
				return nil, nil
			},
			routeOwnedByTun: func(p netip.Prefix) (bool, error) {
				return true, nil
			},
		}

		err := r.Set(&router.Config{
			LocalAddrs: []netip.Prefix{newLocal},
			Routes:     []netip.Prefix{keepRoute, failRoute},
		})
		if err == nil {
			t.Fatal("Set = nil; want error from failed 0.0.0.0/0 add")
		}
		if !sawKeepDel || !sawKeepAdd {
			t.Errorf("expected keepRoute delete and re-add: del=%v add=%v", sawKeepDel, sawKeepAdd)
		}
		if !r.routes[keepRoute] || r.routes[failRoute] {
			t.Errorf("r.routes = %v; want only %v", r.routes, keepRoute)
		}
		if !slices.Equal(r.local, []netip.Prefix{newLocal}) {
			t.Errorf("r.local = %v; want [%v]", r.local, newLocal)
		}
	})

	t.Run("reset_delete_error_keeps_route", func(t *testing.T) {
		var sawKeepAdd bool
		r := &userspaceBSDRouter{
			logf:    t.Logf,
			tunname: "utun9",
			local:   []netip.Prefix{oldLocal},
			routes:  map[netip.Prefix]bool{keepRoute: true},
			runCmd: func(args ...string) ([]byte, error) {
				if len(args) >= 6 && args[0] == "route" && args[5] == "100.64.0.10/32" {
					if strings.HasPrefix(args[3], "del") {
						return []byte("permission denied\n"), errors.New("exit status 1")
					}
					if args[3] == "add" {
						sawKeepAdd = true
					}
				}
				return nil, nil
			},
			routeOwnedByTun: func(p netip.Prefix) (bool, error) {
				return true, nil
			},
		}
		if err := r.Set(&router.Config{LocalAddrs: []netip.Prefix{newLocal}, Routes: []netip.Prefix{keepRoute}}); err == nil {
			t.Fatal("Set = nil; want error on delete failure")
		}
		if sawKeepAdd {
			t.Error("expected kept route not to be re-added after delete failure")
		}
		if !r.routes[keepRoute] {
			t.Errorf("expected %v to stay tracked after delete failure", keepRoute)
		}
	})

	t.Run("reset_delete_not_in_table_readds_route", func(t *testing.T) {
		var sawKeepAdd bool
		r := &userspaceBSDRouter{
			logf:    t.Logf,
			tunname: "utun9",
			local:   []netip.Prefix{oldLocal},
			routes:  map[netip.Prefix]bool{keepRoute: true},
			runCmd: func(args ...string) ([]byte, error) {
				if len(args) >= 6 && args[0] == "route" && args[5] == "100.64.0.10/32" {
					if strings.HasPrefix(args[3], "del") {
						return []byte("route: writing to routing socket: not in table\n"), errors.New("exit status 1")
					}
					if args[3] == "add" {
						sawKeepAdd = true
					}
				}
				return nil, nil
			},
			routeOwnedByTun: func(p netip.Prefix) (bool, error) {
				return true, nil
			},
		}
		if err := r.Set(&router.Config{LocalAddrs: []netip.Prefix{newLocal}, Routes: []netip.Prefix{keepRoute}}); err != nil {
			t.Fatalf("Set = %v; want nil", err)
		}
		if !sawKeepAdd || !r.routes[keepRoute] {
			t.Errorf("expected kept route re-added and tracked: add=%v routes=%v", sawKeepAdd, r.routes)
		}
	})

	t.Run("addr_err_keeps_local_but_updates_routes", func(t *testing.T) {
		r := &userspaceBSDRouter{
			logf:    t.Logf,
			tunname: "utun9",
			local:   []netip.Prefix{oldLocal},
			routes:  map[netip.Prefix]bool{},
			runCmd: func(args ...string) ([]byte, error) {
				if args[0] == "ifconfig" {
					return []byte("ifconfig failed\n"), errors.New("exit status 1")
				}
				return nil, nil
			},
			routeOwnedByTun: func(p netip.Prefix) (bool, error) {
				return true, nil
			},
		}
		if err := r.Set(&router.Config{LocalAddrs: []netip.Prefix{newLocal}, Routes: []netip.Prefix{keepRoute}}); err == nil {
			t.Fatal("Set = nil; want error from ifconfig failure")
		}
		if !slices.Equal(r.local, []netip.Prefix{oldLocal}) {
			t.Errorf("r.local = %v; want unchanged [%v]", r.local, oldLocal)
		}
		if !r.routes[keepRoute] {
			t.Errorf("r.routes = %v; want %v tracked", r.routes, keepRoute)
		}
	})
}
