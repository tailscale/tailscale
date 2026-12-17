// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

import (
	"errors"
	"net"
	"net/netip"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/tstest"
)

func TestMatchInterfacePattern(t *testing.T) {
	tests := []struct {
		pattern string
		name    string
		want    bool
		wantErr error
	}{
		// Exact matches
		{"eth0", "eth0", true, nil},
		{"eth0", "eth1", false, nil},
		{"", "", true, nil},
		{"", "eth0", false, nil},

		// Wildcards '*' and '?'
		{"en*", "en0", true, nil},
		{"en*", "enp0s3", true, nil},
		{"en*", "eth0", false, nil},
		{"*", "", true, nil},
		{"*", "eth0", true, nil},
		{"eth?", "eth0", true, nil},
		{"eth?", "eth10", false, nil},
		{"eth?", "eth", false, nil},
		{"*wg*", "my-wg0-vpn", true, nil},

		// Slashes must match as ordinary characters (Windows friendly names, Plan 9)
		{"*", "/net/ether0", true, nil},
		{"/net/ether*", "/net/ether0", true, nil},
		{"vEthernet (*)", "vEthernet (Default/Switch)", true, nil},
		{"foo?bar", "foo/bar", true, nil},
		{"[a-z/]*", "/net/ether0", true, nil},

		// Escaping (e.g. Windows "Local Area Connection* 10")
		{`Local Area Connection\* 10`, "Local Area Connection* 10", true, nil},
		{`Local Area Connection\* 10`, "Local Area ConnectionX 10", false, nil},
		{`eth\?`, "eth?", true, nil},
		{`eth\?`, "eth0", false, nil},
		{`eth\[0\]`, "eth[0]", true, nil},
		{`foo\\bar`, `foo\bar`, true, nil},

		// Character classes
		{"eth[0-3]", "eth0", true, nil},
		{"eth[0-3]", "eth3", true, nil},
		{"eth[0-3]", "eth4", false, nil},
		{"eth[^0-3]", "eth4", true, nil},
		{"eth[^0-3]", "eth2", false, nil},
		{"eth[!0-3]", "eth4", true, nil},
		{"eth[!0-3]", "eth0", false, nil},
		{"[ew]th0", "eth0", true, nil},
		{"[ew]th0", "wth0", true, nil},
		{"[ew]th0", "ath0", false, nil},

		// Unicode
		{"网*", "网卡0", true, nil},
		{"网?", "网卡", true, nil},

		// Linear-time '*' matching (no exponential backtracking)
		{"*a*a*a*a*a*b", strings.Repeat("a", 50), false, nil},
		{"*a*a*a*a*a*b", strings.Repeat("a", 50) + "b", true, nil},

		// Invalid patterns
		{"[eth0", "eth0", false, path.ErrBadPattern},
		{"[]", "a", false, path.ErrBadPattern},
		{"[^]", "a", false, path.ErrBadPattern},
		{"[z-a]", "m", false, path.ErrBadPattern},
		{`eth\`, "eth", false, path.ErrBadPattern},
		{"a[bad", "x", false, path.ErrBadPattern}, // syntax error even on early mismatch
	}

	for _, tt := range tests {
		got, err := matchInterfacePattern(tt.pattern, tt.name)
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("matchInterfacePattern(%q, %q) err = %v, want %v", tt.pattern, tt.name, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("matchInterfacePattern(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}

func TestIsAllowedInterface(t *testing.T) {
	tests := []struct {
		name  string
		only  string
		avoid string
		iface string
		want  bool
	}{
		{"unset", "", "", "eth0", true},
		{"avoid_match", "", "wg*,tun*", "wg0", false},
		{"avoid_nomatch", "", "wg*,tun*", "eth0", true},
		{"avoid_spaces", "", " wg* , tun* , ", "tun1", false},
		{"only_match", "en*,wl*", "", "en0", true},
		{"only_nomatch", "en*,wl*", "", "wg0", false},
		{"only_and_avoid_additive", "en*,eth*", "eth1", "eth0", true},
		{"only_and_avoid_excluded", "en*,eth*", "eth1", "eth1", false},
		{"only_whitespace_only_treated_as_unset", " , , ", "", "eth0", true},
		{"avoid_whitespace_only", "", " , , ", "eth0", true},
		{"only_all_invalid_fails_closed", "[bad", "", "eth0", false},
		{"only_mixed_valid_and_invalid", "[bad,eth*", "", "eth0", true},
		{"avoid_invalid_ignored", "", "[bad,wg*", "wg0", false},
		{"avoid_only_invalid_fails_open", "", "[bad", "eth0", true},
		{"slash_in_name_avoid", "", "vEthernet (*)", "vEthernet (Default/Switch)", false},
		{"slash_in_name_only", "/net/ether*", "", "/net/ether0", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_ONLY_INTERFACES", tt.only)
			envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", tt.avoid)
			if got := IsAllowedInterface(tt.iface); got != tt.want {
				t.Errorf("IsAllowedInterface(%q) = %v, want %v (only=%q avoid=%q)", tt.iface, got, tt.want, tt.only, tt.avoid)
			}
		})
	}
}

func TestIsAllowedAddress(t *testing.T) {
	tests := []struct {
		name  string
		avoid string
		ip    netip.Addr
		want  bool
	}{
		{"invalid_addr", "", netip.Addr{}, false},
		{"unset", "", netip.MustParseAddr("192.0.2.1"), true},
		{"v4_cidr_match", "10.1.2.0/24, 192.168.0.0/16", netip.MustParseAddr("10.1.2.55"), false},
		{"v4_cidr_nomatch", "10.1.2.0/24", netip.MustParseAddr("10.1.3.1"), true},
		{"v6_cidr_match", "2001:db8:abcd::/48", netip.MustParseAddr("2001:db8:abcd:1::1"), false},
		{"v6_cidr_nomatch", "2001:db8:abcd::/48", netip.MustParseAddr("2001:db8:1234::1"), true},
		{"bare_v4_match", "10.1.2.3", netip.MustParseAddr("10.1.2.3"), false},
		{"bare_v4_nomatch", "10.1.2.3", netip.MustParseAddr("10.1.2.4"), true},
		{"bare_v6_match", "2001:db8::1", netip.MustParseAddr("2001:db8::1"), false},
		{"v4_mapped_v6_input", "10.1.2.0/24", netip.MustParseAddr("::ffff:10.1.2.5"), false},
		{"v4_mapped_v6_prefix", "::ffff:10.1.2.0/120", netip.MustParseAddr("10.1.2.5"), false},
		{"zoned_v6_input", "fe80::/10", netip.MustParseAddr("fe80::1%eth0"), false},
		{"invalid_entries_ignored", "not-a-prefix, 10.0.0.0/33, 10.2.0.0/16", netip.MustParseAddr("10.2.3.4"), false},
		{"whitespace_only", " , ", netip.MustParseAddr("10.2.3.4"), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_AVOID_PREFIX", tt.avoid)
			if got := IsAllowedAddress(tt.ip); got != tt.want {
				t.Errorf("IsAllowedAddress(%v) = %v, want %v (avoid=%q)", tt.ip, got, tt.want, tt.avoid)
			}
		})
	}
}

func TestLocalAddresses(t *testing.T) {
	ipnet := func(s string) net.Addr {
		t.Helper()
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	addrs := func(ss ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		sortIPs(out)
		return out
	}

	mockIfaces := []Interface{
		{
			Interface: &net.Interface{
				Index: 1,
				Name:  "lo",
				Flags: net.FlagUp | net.FlagLoopback,
			},
			AltAddrs: []net.Addr{
				ipnet("127.0.0.1/8"),
				ipnet("::1/128"),
			},
		},
		{
			Interface: &net.Interface{
				Index: 2,
				Name:  "eth0",
				Flags: net.FlagUp | net.FlagBroadcast | net.FlagMulticast,
			},
			AltAddrs: []net.Addr{
				ipnet("192.168.1.10/24"),
				ipnet("2001:db8:1::1/64"),
				ipnet("2001:db8:1::2/64"),
				ipnet("2001:db8:1::3/64"), // 3rd v6 in same /64 -> trimmed unless one of first two is avoided
				ipnet("169.254.1.10/16"),
				ipnet("fe80::1/64"),
			},
		},
		{
			Interface: &net.Interface{
				Index: 3,
				Name:  "wg0",
				Flags: net.FlagUp | net.FlagPointToPoint,
			},
			AltAddrs: []net.Addr{
				ipnet("10.99.0.2/24"),
				ipnet("fd12:3456::2/64"),
			},
		},
		{
			Interface: &net.Interface{
				Index: 4,
				Name:  "zt0",
				Flags: net.FlagUp | net.FlagBroadcast,
			},
			AltAddrs: []net.Addr{
				ipnet("10.147.0.5/24"),
			},
		},
		{
			Interface: &net.Interface{
				Index: 5,
				Name:  "eth1",
				Flags: net.FlagBroadcast, // down
			},
			AltAddrs: []net.Addr{
				ipnet("192.168.2.10/24"),
			},
		},
		{
			Interface: &net.Interface{
				Index: 6,
				Name:  "tailscale0",
				Flags: net.FlagUp | net.FlagPointToPoint,
			},
			AltAddrs: []net.Addr{
				ipnet("100.64.0.1/32"),
				ipnet("fd7a:115c:a1e0::1/128"),
			},
		},
		{
			Interface: &net.Interface{
				Index: 7,
				Name:  "wt0", // NetBird
				Flags: net.FlagUp | net.FlagPointToPoint,
			},
			AltAddrs: []net.Addr{
				ipnet("100.120.0.5/16"),
			},
		},
		{
			// Nil std net.Interface must not panic.
			Interface: nil,
		},
	}
	if runtime.GOOS == "windows" {
		mockIfaces = append(mockIfaces, Interface{
			Interface: &net.Interface{
				Index: 8,
				Name:  "ZeroTier One [abc123]",
				Flags: net.FlagUp | net.FlagBroadcast,
			},
			AltAddrs: []net.Addr{
				ipnet("10.148.0.5/24"),
			},
		})
	}

	tstest.Replace(t, &altNetInterfaces, func() ([]Interface, error) {
		return mockIfaces, nil
	})

	tests := []struct {
		name         string
		only         string
		avoid        string
		avoidPrefix  string
		wantRegular  []netip.Addr
		wantLoopback []netip.Addr
	}{
		{
			name:         "default_no_knobs",
			wantRegular:  addrs("192.168.1.10", "10.99.0.2", "2001:db8:1::1", "2001:db8:1::2"),
			wantLoopback: addrs("127.0.0.1", "::1"),
		},
		{
			name:         "avoid_wg",
			avoid:        "wg*",
			wantRegular:  addrs("192.168.1.10", "2001:db8:1::1", "2001:db8:1::2"),
			wantLoopback: addrs("127.0.0.1", "::1"),
		},
		{
			name:         "only_eth",
			only:         "eth*",
			wantRegular:  addrs("192.168.1.10", "2001:db8:1::1", "2001:db8:1::2"),
			wantLoopback: nil, // lo excluded by TS_ONLY_INTERFACES
		},
		{
			name:         "only_zt_still_blocked_by_problematic",
			only:         "zt*",
			wantRegular:  nil,
			wantLoopback: nil,
		},
		{
			name:         "only_and_avoid_additive",
			only:         "eth*,wg*,lo",
			avoid:        "wg0",
			wantRegular:  addrs("192.168.1.10", "2001:db8:1::1", "2001:db8:1::2"),
			wantLoopback: addrs("127.0.0.1", "::1"),
		},
		{
			name:         "avoid_prefix_v4_and_v6",
			avoidPrefix:  "10.99.0.0/24, 2001:db8:1::1/128",
			wantRegular:  addrs("192.168.1.10", "2001:db8:1::2", "2001:db8:1::3"), // ::1 avoided so ::3 takes 2nd subnet slot
			wantLoopback: addrs("127.0.0.1", "::1"),
		},
		{
			name:         "avoid_all_regular_falls_back_to_linklocal_and_ula",
			avoidPrefix:  "192.168.1.0/24, 10.99.0.0/24, 2001:db8:1::/64",
			wantRegular:  addrs("169.254.1.10", "fd12:3456::2"),
			wantLoopback: addrs("127.0.0.1", "::1"),
		},
		{
			name:         "avoid_all_interfaces",
			avoid:        "*",
			wantRegular:  nil,
			wantLoopback: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_ONLY_INTERFACES", tt.only)
			envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", tt.avoid)
			envknob.SetenvForTest(t, "TS_AVOID_PREFIX", tt.avoidPrefix)

			gotReg, gotLo, err := LocalAddresses()
			if err != nil {
				t.Fatalf("LocalAddresses() error: %v", err)
			}
			if !slices.Equal(gotReg, tt.wantRegular) {
				t.Errorf("regular = %v, want %v", gotReg, tt.wantRegular)
			}
			if !slices.Equal(gotLo, tt.wantLoopback) {
				t.Errorf("loopback = %v, want %v", gotLo, tt.wantLoopback)
			}
		})
	}
}

// TestLocalAddresses_Live exercises interface and address filtering against the
// host OS's actual network interfaces.
func TestLocalAddresses_Live(t *testing.T) {
	ifaces, err := GetInterfaceList()
	if err != nil {
		t.Fatalf("GetInterfaceList() error: %v", err)
	}
	var ifNames []string
	for _, ifc := range ifaces {
		if ifc.Interface != nil {
			ifNames = append(ifNames, ifc.Name)
		}
	}
	t.Logf("live interfaces: %q", ifNames)

	baseReg, baseLo, err := LocalAddresses()
	if err != nil {
		t.Fatalf("LocalAddresses() error: %v", err)
	}
	t.Logf("live LocalAddresses: regular=%v loopback=%v", baseReg, baseLo)

	t.Run("avoid_all", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", "*")
		reg, lo, err := LocalAddresses()
		if err != nil {
			t.Fatalf("LocalAddresses() error: %v", err)
		}
		if len(reg) != 0 || len(lo) != 0 {
			t.Errorf("with TS_AVOID_INTERFACES=*, got regular=%v loopback=%v, want empty", reg, lo)
		}
	})

	if len(baseReg) > 0 {
		t.Run("avoid_first_regular_ip", func(t *testing.T) {
			target := baseReg[0]
			envknob.SetenvForTest(t, "TS_AVOID_PREFIX", target.String())
			reg, _, err := LocalAddresses()
			if err != nil {
				t.Fatalf("LocalAddresses() error: %v", err)
			}
			if slices.Contains(reg, target) {
				t.Errorf("TS_AVOID_PREFIX=%s still included %s in %v", target, target, reg)
			}
		})

		// Find an up, non-problematic, non-loopback interface that owns a
		// regular address and verify TS_ONLY_INTERFACES selects it.
		var targetIface string
		for _, ifc := range ifaces {
			if ifc.Interface == nil || !ifc.IsUp() || ifc.IsLoopback() || isProblematicInterface(ifc.Interface) {
				continue
			}
			addrs, err := ifc.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipn, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip, ok := netip.AddrFromSlice(ipn.IP)
				if !ok {
					continue
				}
				if slices.Contains(baseReg, ip.Unmap()) {
					targetIface = ifc.Name
					break
				}
			}
			if targetIface != "" {
				break
			}
		}
		if targetIface != "" {
			t.Run("only_single_live_interface", func(t *testing.T) {
				envknob.SetenvForTest(t, "TS_ONLY_INTERFACES", escapeGlobLiteral(targetIface))
				reg, lo, err := LocalAddresses()
				if err != nil {
					t.Fatalf("LocalAddresses() error: %v", err)
				}
				if len(reg) == 0 {
					t.Errorf("TS_ONLY_INTERFACES=%q returned no regular addresses (base=%v)", targetIface, baseReg)
				}
				if len(lo) != 0 {
					t.Errorf("TS_ONLY_INTERFACES=%q unexpectedly returned loopback=%v", targetIface, lo)
				}
			})
		}
	}
}

func escapeGlobLiteral(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '*', '?', '[', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func TestLikelyHomeRouterIP_Avoided(t *testing.T) {
	ipnet := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}

	mockIfaces := []Interface{
		{
			Interface: &net.Interface{
				Index: 1,
				Name:  "eth0",
				Flags: net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning,
			},
			AltAddrs: []net.Addr{
				ipnet("192.168.7.100/24"),
			},
		},
	}

	tstest.Replace(t, &altNetInterfaces, func() ([]Interface, error) {
		return mockIfaces, nil
	})
	tstest.Replace(t, &likelyHomeRouterIP, func() (netip.Addr, netip.Addr, bool) {
		return netip.MustParseAddr("192.168.7.1"), netip.Addr{}, true
	})

	t.Run("avoid_interface", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", "eth0")
		if gw, my, ok := LikelyHomeRouterIP(); ok {
			t.Errorf("LikelyHomeRouterIP() = (%v, %v, true), want false", gw, my)
		}
	})

	t.Run("avoid_prefix_gateway", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_AVOID_PREFIX", "192.168.7.0/24")
		if gw, my, ok := LikelyHomeRouterIP(); ok {
			t.Errorf("LikelyHomeRouterIP() = (%v, %v, true), want false", gw, my)
		}
	})

	t.Run("avoid_prefix_self_ip_direct", func(t *testing.T) {
		tstest.Replace(t, &likelyHomeRouterIP, func() (netip.Addr, netip.Addr, bool) {
			return netip.MustParseAddr("192.168.7.1"), netip.MustParseAddr("192.168.7.100"), true
		})
		envknob.SetenvForTest(t, "TS_AVOID_PREFIX", "192.168.7.100/32")
		if gw, my, ok := LikelyHomeRouterIP(); ok {
			t.Errorf("LikelyHomeRouterIP() = (%v, %v, true), want false", gw, my)
		}
	})
}

func TestRebindRequired_AvoidedInterfaceAndPrefix(t *testing.T) {
	baseState := func(extraIf string, extraIPs ...string) *State {
		s := &State{
			DefaultRouteInterface: "eth0",
			HaveV4:                true,
			Interface: map[string]Interface{
				"eth0": {Interface: &net.Interface{Name: "eth0", Flags: net.FlagUp}},
			},
			InterfaceIPs: map[string][]netip.Prefix{
				"eth0": {netip.MustParsePrefix("192.168.1.10/24")},
			},
		}
		if extraIf != "" {
			s.Interface[extraIf] = Interface{Interface: &net.Interface{Name: extraIf, Flags: net.FlagUp}}
			for _, p := range extraIPs {
				s.InterfaceIPs[extraIf] = append(s.InterfaceIPs[extraIf], netip.MustParsePrefix(p))
			}
		}
		return s
	}

	t.Run("avoided_interface_added_no_rebind", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", "veth*,docker*")
		oldState := baseState("")
		newState := baseState("veth123", "172.17.0.2/16")
		cd, err := NewChangeDelta(oldState, newState, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		if cd.InterfaceIPsChanged || cd.RebindLikelyRequired {
			t.Errorf("avoided interface added: InterfaceIPsChanged=%v RebindLikelyRequired=%v, want false",
				cd.InterfaceIPsChanged, cd.RebindLikelyRequired)
		}
	})

	t.Run("avoided_interface_removed_no_rebind", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", "veth*,docker*")
		oldState := baseState("veth123", "172.17.0.2/16")
		newState := baseState("")
		cd, err := NewChangeDelta(oldState, newState, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		if cd.InterfaceIPsChanged || cd.RebindLikelyRequired {
			t.Errorf("avoided interface removed: InterfaceIPsChanged=%v RebindLikelyRequired=%v, want false",
				cd.InterfaceIPsChanged, cd.RebindLikelyRequired)
		}
	})

	t.Run("allowed_interface_changed_still_rebinds", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", "veth*,docker*")
		oldState := baseState("")
		newState := baseState("")
		newState.InterfaceIPs["eth0"] = []netip.Prefix{netip.MustParsePrefix("192.168.1.99/24")}
		cd, err := NewChangeDelta(oldState, newState, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		if !cd.InterfaceIPsChanged || !cd.RebindLikelyRequired {
			t.Errorf("allowed interface changed: InterfaceIPsChanged=%v RebindLikelyRequired=%v, want true",
				cd.InterfaceIPsChanged, cd.RebindLikelyRequired)
		}
	})

	t.Run("avoided_prefix_changed_no_rebind", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_AVOID_PREFIX", "10.99.0.0/16")
		oldState := baseState("wg0", "10.99.0.1/24")
		newState := baseState("wg0", "10.99.0.2/24")
		cd, err := NewChangeDelta(oldState, newState, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		if cd.InterfaceIPsChanged || cd.RebindLikelyRequired {
			t.Errorf("avoided prefix changed: InterfaceIPsChanged=%v RebindLikelyRequired=%v, want false",
				cd.InterfaceIPsChanged, cd.RebindLikelyRequired)
		}
	})
}

func TestGetState_PreservesAvoidedInterfaces(t *testing.T) {
	ipnet := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	mockIfaces := []Interface{
		{
			Interface: &net.Interface{
				Index: 1,
				Name:  "eth0",
				Flags: net.FlagUp | net.FlagBroadcast,
			},
			AltAddrs: []net.Addr{ipnet("192.168.1.10/24")},
		},
		{
			Interface: &net.Interface{
				Index: 2,
				Name:  "wg0",
				Flags: net.FlagUp | net.FlagPointToPoint,
			},
			AltAddrs: []net.Addr{ipnet("10.99.0.2/24")},
		},
	}
	tstest.Replace(t, &altNetInterfaces, func() ([]Interface, error) {
		return mockIfaces, nil
	})
	envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", "wg*")
	envknob.SetenvForTest(t, "TS_AVOID_PREFIX", "10.99.0.0/24")

	st, err := getState("")
	if err != nil {
		t.Fatalf("getState: %v", err)
	}
	if _, ok := st.Interface["wg0"]; !ok {
		t.Error("getState() omitted avoided interface wg0 from State.Interface")
	}
	if !st.HasIP(netip.MustParseAddr("10.99.0.2")) {
		t.Error("getState() omitted avoided IP 10.99.0.2 from State.HasIP")
	}
}

func TestFilterConcurrent(t *testing.T) {
	envknob.SetenvForTest(t, "TS_ONLY_INTERFACES", "en*,eth*")
	envknob.SetenvForTest(t, "TS_AVOID_INTERFACES", "eth9*")
	envknob.SetenvForTest(t, "TS_AVOID_PREFIX", "10.99.0.0/24, 2001:db8::/32")

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				if !IsAllowedInterface("eth0") || IsAllowedInterface("eth99") || IsAllowedInterface("wg0") {
					t.Error("unexpected IsAllowedInterface result")
				}
				if IsAllowedAddress(netip.MustParseAddr("10.99.0.1")) || !IsAllowedAddress(netip.MustParseAddr("192.168.1.1")) {
					t.Error("unexpected IsAllowedAddress result")
				}
			}
		})
	}
	wg.Wait()
}
