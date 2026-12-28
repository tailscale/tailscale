// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tstest"
)

type localPrefsHandler http.HandlerFunc

func (h localPrefsHandler) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h(w, r)
	return w.Result(), nil
}

func TestSetSubnetMap(t *testing.T) {
	const spec = "192.168.23.0/24=192.168.0.0/24"
	m, err := ipn.ParseSubnetMapping(spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TS_DEBUG_UP_FLAG_GOOS", "linux")
	for _, tt := range []struct {
		name, flag string
		oldDaemon  bool
		wantSet    bool
		want       []ipn.SubnetMapping
	}{
		{name: "set", flag: "--subnet-map=" + spec, wantSet: true, want: []ipn.SubnetMapping{m}},
		{name: "clear", flag: "--subnet-map=", wantSet: true},
		{name: "reduced-clear", flag: "--subnet-map=", wantSet: true},
		{name: "unrelated", flag: "--hostname=router", want: []ipn.SubnetMapping{m}},
		{name: "old-daemon", flag: "--subnet-map=" + spec, oldDaemon: true},
		{name: "old-daemon-clear", flag: "--subnet-map=", oldDaemon: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tstest.AssertNotParallel(t)
			tstest.Replace(t, &setArgs, setArgsT{})
			tstest.Replace(t, &setFlagSet, newSetFlagSet("linux", &setArgs))
			p := ipn.Prefs{AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
			if tt.name == "clear" || tt.name == "reduced-clear" || tt.name == "unrelated" {
				p.SubnetMappings = []ipn.SubnetMapping{m}
			}
			st := &ipnstate.Status{SupportsSubnetMapping: !tt.oldDaemon}
			if tt.name == "reduced-clear" {
				st.SupportsSubnetMapping = false
				got, _, err := selectSettings(&p, st, "linux", []string{"subnet-map"})
				if err != nil || len(got) != 1 || got[0].value != spec {
					t.Fatalf("saved mapping = %v, %v; want %q", got, err, spec)
				}
			}
			var edited bool
			h := localPrefsHandler(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /localapi/v0/status":
					json.NewEncoder(w).Encode(st)
				case "POST /localapi/v0/check-prefs":
					w.Write([]byte("{}"))
				case "GET /localapi/v0/prefs":
					json.NewEncoder(w).Encode(p)
				case "PATCH /localapi/v0/prefs":
					var mp ipn.MaskedPrefs
					if err := json.NewDecoder(r.Body).Decode(&mp); err != nil {
						t.Fatal(err)
					}
					if mp.SubnetMappingsSet != tt.wantSet || mp.AdvertiseRoutesSet {
						t.Fatalf("unexpected edit mask: %v", mp.Pretty())
					}
					p.ApplyEdits(&mp)
					edited = true
					json.NewEncoder(w).Encode(p)
				default:
					t.Fatalf("unexpected LocalAPI request: %v %v", r.Method, r.URL.Path)
				}
			})
			tstest.Replace(t, &localClient, local.Client{Transport: h, OmitAuth: true})
			args := []string{tt.flag}
			if tt.oldDaemon {
				args = append(args, "--hostname=router")
			}
			if err := setFlagSet.Parse(args); err != nil {
				t.Fatal(err)
			}
			err := runSet(t.Context(), nil)
			if tt.oldDaemon {
				if err == nil || !strings.Contains(err.Error(), "does not support --subnet-map") || edited {
					t.Errorf("old daemon: err=%v, edited=%v", err, edited)
				}
				if containsSetting(getSettingsFromPrefs(&p, st, "linux", false), "subnet-map") {
					t.Error("get returned an unsupported setting")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !edited || !slices.Equal(p.SubnetMappings, tt.want) {
				t.Errorf("edited=%v, mappings=%v; want %v", edited, p.SubnetMappings, tt.want)
			}
			if !st.SupportsSubnetMapping {
				return
			}
			got, _, err := selectSettings(&p, st, "linux", []string{"subnet-map"})
			wantValue := ""
			if len(tt.want) > 0 {
				wantValue = spec
			}
			if err != nil || len(got) != 1 || got[0].value != wantValue {
				t.Errorf("get subnet-map = %v, %v; want %q", got, err, wantValue)
			}
		})
	}
}

func TestSubnetMapFlag(t *testing.T) {
	for _, goos := range []string{"darwin", "windows", "freebsd", "android", "ios"} {
		if newSetFlagSet(goos, new(setArgsT)).Lookup("subnet-map") != nil {
			t.Errorf("unexpected --subnet-map on %v", goos)
		}
	}
	fs := newSetFlagSet("linux", new(setArgsT))
	if err := fs.Set("subnet-map", "invalid"); err == nil {
		t.Error("accepted invalid subnet mapping")
	}
	if err := fs.Set("subnet-map", ""); err != nil {
		t.Fatal(err)
	}
}

func TestCalcAdvertiseRoutesForSet(t *testing.T) {
	pfx := netip.MustParsePrefix
	tests := []struct {
		name      string
		setExit   *bool
		setRoutes *string
		was       []netip.Prefix
		want      []netip.Prefix
	}{
		{
			name: "empty",
		},
		{
			name:    "advertise-exit",
			setExit: new(true),
			want:    tsaddr.ExitRoutes(),
		},
		{
			name:    "advertise-exit/already-routes",
			was:     []netip.Prefix{pfx("34.0.0.0/16")},
			setExit: new(true),
			want:    []netip.Prefix{pfx("34.0.0.0/16"), tsaddr.AllIPv4(), tsaddr.AllIPv6()},
		},
		{
			name:    "advertise-exit/already-exit",
			was:     tsaddr.ExitRoutes(),
			setExit: new(true),
			want:    tsaddr.ExitRoutes(),
		},
		{
			name:    "stop-advertise-exit",
			was:     tsaddr.ExitRoutes(),
			setExit: new(false),
			want:    nil,
		},
		{
			name:    "stop-advertise-exit/with-routes",
			was:     []netip.Prefix{pfx("34.0.0.0/16"), tsaddr.AllIPv4(), tsaddr.AllIPv6()},
			setExit: new(false),
			want:    []netip.Prefix{pfx("34.0.0.0/16")},
		},
		{
			name:      "advertise-routes",
			setRoutes: new("10.0.0.0/24,192.168.0.0/16"),
			want:      []netip.Prefix{pfx("10.0.0.0/24"), pfx("192.168.0.0/16")},
		},
		{
			name:      "advertise-routes/already-exit",
			was:       tsaddr.ExitRoutes(),
			setRoutes: new("10.0.0.0/24,192.168.0.0/16"),
			want:      []netip.Prefix{pfx("10.0.0.0/24"), pfx("192.168.0.0/16"), tsaddr.AllIPv4(), tsaddr.AllIPv6()},
		},
		{
			name:      "advertise-routes/already-diff-routes",
			was:       []netip.Prefix{pfx("34.0.0.0/16")},
			setRoutes: new("10.0.0.0/24,192.168.0.0/16"),
			want:      []netip.Prefix{pfx("10.0.0.0/24"), pfx("192.168.0.0/16")},
		},
		{
			name:      "stop-advertise-routes",
			was:       []netip.Prefix{pfx("34.0.0.0/16")},
			setRoutes: new(""),
			want:      nil,
		},
		{
			name:      "stop-advertise-routes/already-exit",
			was:       []netip.Prefix{pfx("34.0.0.0/16"), tsaddr.AllIPv4(), tsaddr.AllIPv6()},
			setRoutes: new(""),
			want:      tsaddr.ExitRoutes(),
		},
		{
			name:      "advertise-routes-and-exit",
			setExit:   new(true),
			setRoutes: new("10.0.0.0/24,192.168.0.0/16"),
			want:      []netip.Prefix{pfx("10.0.0.0/24"), pfx("192.168.0.0/16"), tsaddr.AllIPv4(), tsaddr.AllIPv6()},
		},
		{
			name:      "advertise-routes-and-exit/already-exit",
			was:       tsaddr.ExitRoutes(),
			setExit:   new(true),
			setRoutes: new("10.0.0.0/24,192.168.0.0/16"),
			want:      []netip.Prefix{pfx("10.0.0.0/24"), pfx("192.168.0.0/16"), tsaddr.AllIPv4(), tsaddr.AllIPv6()},
		},
		{
			name:      "advertise-routes-and-exit/already-routes",
			was:       []netip.Prefix{pfx("10.0.0.0/24"), pfx("192.168.0.0/16")},
			setExit:   new(true),
			setRoutes: new("10.0.0.0/24,192.168.0.0/16"),
			want:      []netip.Prefix{pfx("10.0.0.0/24"), pfx("192.168.0.0/16"), tsaddr.AllIPv4(), tsaddr.AllIPv6()},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			curPrefs := &ipn.Prefs{
				AdvertiseRoutes: tc.was,
			}
			sa := setArgsT{}
			if tc.setExit != nil {
				sa.advertiseDefaultRoute = *tc.setExit
			}
			if tc.setRoutes != nil {
				sa.advertiseRoutes = *tc.setRoutes
			}
			got, err := calcAdvertiseRoutesForSet(tc.setExit != nil, tc.setRoutes != nil, curPrefs, sa)
			if err != nil {
				t.Fatal(err)
			}
			tsaddr.SortPrefixes(got)
			tsaddr.SortPrefixes(tc.want)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSetDefaultsMatchUpDefaults is meant to ensure that the default values
// for `tailscale set` and `tailscale up` are the same.
// Since `tailscale set` only sets preferences that are explicitly mentioned,
// the default values for its flags are only used for `--help` documentation.
func TestSetDefaultsMatchUpDefaults(t *testing.T) {
	upFlagSet.VisitAll(func(up *flag.Flag) {
		if preflessFlag(up.Name) {
			return
		}

		set := setFlagSet.Lookup(up.Name)
		if set == nil {
			return
		}

		if set.DefValue != up.DefValue {
			t.Errorf("--%s: set defaults to %q, but up defaults to %q", up.Name, set.DefValue, up.DefValue)
		}
	})
}
