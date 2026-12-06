// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/kube/ingressservices"
	"tailscale.com/kube/kubeapi"
	"tailscale.com/kube/kubeclient"
	klc "tailscale.com/kube/localclient"
	"tailscale.com/util/linuxfw"
)

// fakePrefsClient is a prefsClient that applies the edits it receives, as
// tailscaled would, so that a later GetPrefs sees them.
type fakePrefsClient struct {
	prefs ipn.Prefs
	calls []*ipn.MaskedPrefs
}

var _ prefsClient = (*fakePrefsClient)(nil)
var _ prefsClient = (*klc.FakeLocalClient)(nil)

func (f *fakePrefsClient) GetPrefs(context.Context) (*ipn.Prefs, error) {
	return f.prefs.Clone(), nil
}

func (f *fakePrefsClient) EditPrefs(_ context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error) {
	f.calls = append(f.calls, mp)
	f.prefs.ApplyEdits(mp)
	return f.prefs.Clone(), nil
}

// writeTailscaledConfig writes a tailscaled config file advertising the given
// Services and returns its path.
func writeTailscaledConfig(t *testing.T, services ...string) string {
	t.Helper()
	conf := ipn.ConfigVAlpha{Version: "alpha0", AdvertiseServices: services}
	b, err := json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cap-95.hujson")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReconcileAdvertisement(t *testing.T) {
	tests := []struct {
		name           string
		deferDisabled  bool
		rulesReady     bool
		shuttingDown   bool
		advertised     []string // AdvertiseServices currently in prefs
		wantEdit       bool
		wantAdvertised []string // AdvertiseServices in the EditPrefs call
	}{
		{
			name:           "not_ready_withholds",
			advertised:     []string{"svc:a", "svc:b"},
			wantEdit:       true,
			wantAdvertised: nil,
		},
		{
			name:       "not_ready_nothing_advertised",
			advertised: nil,
			wantEdit:   false,
		},
		{
			name:           "ready_advertises_full_config",
			rulesReady:     true,
			advertised:     nil,
			wantEdit:       true,
			wantAdvertised: []string{"svc:a", "svc:b"},
		},
		{
			name:       "ready_keeps_ingress_service_without_dnat",
			rulesReady: true,
			advertised: nil,
			wantEdit:   true,
			// svc:b is an Ingress Service served by the serve config, so it
			// does not have a DNAT rule in the ingress proxy config.
			wantAdvertised: []string{"svc:a", "svc:b"},
		},
		{
			name:           "ready_advertises_without_dnat_config",
			rulesReady:     true,
			advertised:     nil,
			wantEdit:       true,
			wantAdvertised: []string{"svc:a", "svc:b"},
		},
		{
			name:       "ready_prefs_already_equal",
			rulesReady: true,
			advertised: []string{"svc:b", "svc:a"}, // order must not matter
			wantEdit:   false,
		},
		{
			name:         "shutting_down",
			rulesReady:   true,
			shuttingDown: true,
			advertised:   []string{"svc:a", "svc:b"},
			wantEdit:     false,
		},
		{
			name:          "defer_disabled",
			deferDisabled: true,
			advertised:    []string{"svc:a", "svc:b"},
			wantEdit:      false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lc := &fakePrefsClient{prefs: ipn.Prefs{AdvertiseServices: tt.advertised}}
			p := &ingressProxy{
				deferAdvertise:    !tt.deferDisabled,
				lc:                lc,
				tailscaledCfgPath: writeTailscaledConfig(t, "svc:a", "svc:b"),
			}
			p.rulesReady.Store(tt.rulesReady)
			p.shuttingDown.Store(tt.shuttingDown)

			if err := p.reconcileAdvertisement(context.Background()); err != nil {
				t.Fatalf("reconcileAdvertisement: %v", err)
			}
			if !tt.wantEdit {
				if len(lc.calls) != 0 {
					t.Fatalf("got %d EditPrefs calls, want none: %+v", len(lc.calls), lc.calls)
				}
				return
			}
			if len(lc.calls) != 1 {
				t.Fatalf("got %d EditPrefs calls, want 1", len(lc.calls))
			}
			mp := lc.calls[0]
			if !mp.AdvertiseServicesSet {
				t.Error("EditPrefs call does not set AdvertiseServices")
			}
			if !reflect.DeepEqual(mp.AdvertiseServices, tt.wantAdvertised) {
				t.Errorf("EditPrefs AdvertiseServices = %v, want %v", mp.AdvertiseServices, tt.wantAdvertised)
			}
		})
	}
}

// TestSyncAdvertisesAfterRules runs a full sync against fake netfilter, kube
// and local clients and checks that the DNAT rules are installed first and the
// matching Services advertised after.
func TestSyncAdvertisesAfterRules(t *testing.T) {
	tests := []struct {
		name           string
		configs        *ingressservices.Configs // nil for no ingress config file
		tsServices     []string                 // AdvertiseServices in the tailscaled config file
		wantAdvertised []string
	}{
		{
			name: "all_advertised_services_configured",
			configs: &ingressservices.Configs{
				"svc:a": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
				"svc:b": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
			},
			tsServices:     []string{"svc:a", "svc:b"},
			wantAdvertised: []string{"svc:a", "svc:b"},
		},
		{
			name: "ingress_service_without_dnat_rule",
			configs: &ingressservices.Configs{
				"svc:a": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
			},
			// svc:b is an Ingress Service advertised through the serve config;
			// it is intentionally absent from the DNAT configuration.
			tsServices:     []string{"svc:a", "svc:b"},
			wantAdvertised: []string{"svc:a", "svc:b"},
		},
		{
			// An ingress-only ProxyGroup: HA Ingress Services have no DNAT
			// rules, but must still be advertised after the first sync.
			name:           "ingress_only_no_ingress_config",
			configs:        nil,
			tsServices:     []string{"svc:a", "svc:b"},
			wantAdvertised: []string{"svc:a", "svc:b"},
		},
		{
			name:           "no_services_configured",
			configs:        nil,
			tsServices:     nil,
			wantAdvertised: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, ingressservices.IngressConfigKey)
			if tt.configs != nil {
				b, err := json.Marshal(tt.configs)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfgPath, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			secret := &kubeapi.Secret{Data: map[string][]byte{}}
			kc := &kubeclient.FakeClient{
				GetSecretImpl: func(context.Context, string) (*kubeapi.Secret, error) { return secret, nil },
				JSONPatchResourceImpl: func(context.Context, string, string, []kubeclient.JSONPatch) error {
					return nil
				},
			}
			nfr := linuxfw.NewFakeNetfilterRunner()
			// tailscaled has applied the config file's full list already.
			lc := &fakePrefsClient{prefs: ipn.Prefs{AdvertiseServices: []string{"svc:a", "svc:b"}}}
			p := &ingressProxy{}
			p.configure(ingressProxyOpts{
				cfgPath:           cfgPath,
				nfr:               nfr,
				kc:                kc,
				stateSecret:       "tailscale",
				podIPv4:           "10.0.0.2",
				deferAdvertise:    true,
				lc:                lc,
				tailscaledCfgPath: writeTailscaledConfig(t, tt.tsServices...),
			})

			// Before the first sync nothing may be advertised.
			if err := p.reconcileAdvertisement(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := p.sync(context.Background()); err != nil {
				t.Fatalf("sync: %v", err)
			}

			wantRules := 0
			if tt.configs != nil {
				wantRules = len(*tt.configs)
			}
			if got := len(nfr.GetServiceState()); got != wantRules {
				t.Errorf("got %d DNAT rules, want %d", got, wantRules)
			}
			if len(lc.calls) == 0 || len(lc.calls[0].AdvertiseServices) != 0 {
				t.Fatalf("first EditPrefs call must withhold everything, got calls %+v", lc.calls)
			}
			if tt.wantAdvertised == nil {
				// Nothing to advertise: the withholding edit is all there is.
				if len(lc.calls) != 1 {
					t.Fatalf("got %d EditPrefs calls, want 1: %+v", len(lc.calls), lc.calls)
				}
			} else if len(lc.calls) != 2 {
				t.Fatalf("got %d EditPrefs calls, want 2 (withhold, then advertise): %+v", len(lc.calls), lc.calls)
			}
			got := slices.Sorted(slices.Values(lc.prefs.AdvertiseServices))
			if !reflect.DeepEqual(got, tt.wantAdvertised) {
				t.Errorf("advertised %v after sync, want %v", got, tt.wantAdvertised)
			}
		})
	}
}

func TestSyncIngressConfigs(t *testing.T) {
	tests := []struct {
		name           string
		currentConfigs *ingressservices.Configs
		currentStatus  *ingressservices.Status
		wantServices   map[string]struct {
			TailscaleServiceIP netip.Addr
			ClusterIP          netip.Addr
		}
		wantClampedAddrs []netip.Addr // cluster IPs that should have MSS clamping applied
	}{
		{
			name: "add_new_rules_when_no_existing_config",
			currentConfigs: &ingressservices.Configs{
				"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
			},
			currentStatus: nil,
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:foo": makeWantService("100.64.0.1", "10.0.0.1"),
			},
			wantClampedAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		},
		{
			name: "add_multiple_services",
			currentConfigs: &ingressservices.Configs{
				"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
				"svc:bar": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
				"svc:baz": makeServiceConfig("100.64.0.3", "10.0.0.3", "", ""),
			},
			currentStatus: nil,
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:foo": makeWantService("100.64.0.1", "10.0.0.1"),
				"svc:bar": makeWantService("100.64.0.2", "10.0.0.2"),
				"svc:baz": makeWantService("100.64.0.3", "10.0.0.3"),
			},
			wantClampedAddrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.1"),
				netip.MustParseAddr("10.0.0.2"),
				netip.MustParseAddr("10.0.0.3"),
			},
		},
		{
			name: "add_both_ipv4_and_ipv6_rules",
			currentConfigs: &ingressservices.Configs{
				"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "2001:db8::1", "2001:db8::2"),
			},
			currentStatus: nil,
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:foo": makeWantService("2001:db8::1", "2001:db8::2"),
			},
			wantClampedAddrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.1"),
				netip.MustParseAddr("2001:db8::2"),
			},
		},
		{
			name: "add_ipv6_only_rules",
			currentConfigs: &ingressservices.Configs{
				"svc:ipv6": makeServiceConfig("", "", "2001:db8::10", "2001:db8::20"),
			},
			currentStatus: nil,
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:ipv6": makeWantService("2001:db8::10", "2001:db8::20"),
			},
			wantClampedAddrs: []netip.Addr{netip.MustParseAddr("2001:db8::20")},
		},
		{
			name:           "delete_all_rules_when_config_removed",
			currentConfigs: nil,
			currentStatus: &ingressservices.Status{
				Configs: ingressservices.Configs{
					"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
					"svc:bar": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
				},
				PodIPv4: "10.0.0.2",    // Current pod IPv4
				PodIPv6: "2001:db8::2", // Current pod IPv6
			},
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{},
			wantClampedAddrs: nil, // no rules added, no clamping
		},
		{
			name: "add_remove_modify",
			currentConfigs: &ingressservices.Configs{
				"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.2", "", ""), // Changed cluster IP
				"svc:new": makeServiceConfig("100.64.0.4", "10.0.0.4", "", ""),
			},
			currentStatus: &ingressservices.Status{
				Configs: ingressservices.Configs{
					"svc:foo": makeServiceConfig("100.64.0.1", "10.0.0.1", "", ""),
					"svc:bar": makeServiceConfig("100.64.0.2", "10.0.0.2", "", ""),
					"svc:baz": makeServiceConfig("100.64.0.3", "10.0.0.3", "", ""),
				},
				PodIPv4: "10.0.0.2",    // Current pod IPv4
				PodIPv6: "2001:db8::2", // Current pod IPv6
			},
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:foo": makeWantService("100.64.0.1", "10.0.0.2"),
				"svc:new": makeWantService("100.64.0.4", "10.0.0.4"),
			},
			wantClampedAddrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.2"),
				netip.MustParseAddr("10.0.0.4"),
			},
		},
		{
			name: "update_with_outdated_status",
			currentConfigs: &ingressservices.Configs{
				"svc:web": makeServiceConfig("100.64.0.10", "10.0.0.10", "", ""),
				"svc:web-ipv6": {
					IPv6Mapping: &ingressservices.Mapping{
						TailscaleServiceIP: netip.MustParseAddr("2001:db8::10"),
						ClusterIP:          netip.MustParseAddr("2001:db8::20"),
					},
				},
				"svc:api": makeServiceConfig("100.64.0.20", "10.0.0.20", "", ""),
			},
			currentStatus: &ingressservices.Status{
				Configs: ingressservices.Configs{
					"svc:web": makeServiceConfig("100.64.0.10", "10.0.0.10", "", ""),
					"svc:web-ipv6": {
						IPv6Mapping: &ingressservices.Mapping{
							TailscaleServiceIP: netip.MustParseAddr("2001:db8::10"),
							ClusterIP:          netip.MustParseAddr("2001:db8::20"),
						},
					},
					"svc:old": makeServiceConfig("100.64.0.30", "10.0.0.30", "", ""),
				},
				PodIPv4: "10.0.0.1",    // Outdated pod IP
				PodIPv6: "2001:db8::1", // Outdated pod IP
			},
			wantServices: map[string]struct {
				TailscaleServiceIP netip.Addr
				ClusterIP          netip.Addr
			}{
				"svc:web":      makeWantService("100.64.0.10", "10.0.0.10"),
				"svc:web-ipv6": makeWantService("2001:db8::10", "2001:db8::20"),
				"svc:api":      makeWantService("100.64.0.20", "10.0.0.20"),
			},
			wantClampedAddrs: []netip.Addr{
				netip.MustParseAddr("10.0.0.10"),
				netip.MustParseAddr("10.0.0.20"),
				netip.MustParseAddr("2001:db8::20"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nfr := linuxfw.NewFakeNetfilterRunner()

			ep := &ingressProxy{
				nfr:     nfr,
				podIPv4: "10.0.0.2",    // Current pod IPv4
				podIPv6: "2001:db8::2", // Current pod IPv6
			}

			err := ep.syncIngressConfigs(tt.currentConfigs, tt.currentStatus)
			if err != nil {
				t.Fatalf("syncIngressConfigs failed: %v", err)
			}

			gotServices := nfr.GetServiceState()
			if len(gotServices) != len(tt.wantServices) {
				t.Errorf("got %d services, want %d", len(gotServices), len(tt.wantServices))
			}
			for svc, want := range tt.wantServices {
				got, ok := gotServices[svc]
				if !ok {
					t.Errorf("service %s not found", svc)
					continue
				}
				if got.TailscaleServiceIP != want.TailscaleServiceIP {
					t.Errorf("service %s: got TailscaleServiceIP %v, want %v", svc, got.TailscaleServiceIP, want.TailscaleServiceIP)
				}
				if got.ClusterIP != want.ClusterIP {
					t.Errorf("service %s: got ClusterIP %v, want %v", svc, got.ClusterIP, want.ClusterIP)
				}
			}

			gotClamped := nfr.GetClampedAddrs()
			slices.SortFunc(gotClamped, func(a, b netip.Addr) int { return a.Compare(b) })
			slices.SortFunc(tt.wantClampedAddrs, func(a, b netip.Addr) int { return a.Compare(b) })
			if len(gotClamped) != len(tt.wantClampedAddrs) {
				t.Errorf("ClampMSSToPMTU: got %v, want %v", gotClamped, tt.wantClampedAddrs)
			} else {
				for i := range gotClamped {
					if gotClamped[i] != tt.wantClampedAddrs[i] {
						t.Errorf("ClampMSSToPMTU: got %v, want %v", gotClamped, tt.wantClampedAddrs)
						break
					}
				}
			}
		})
	}
}

func makeServiceConfig(tsIP, clusterIP string, tsIP6, clusterIP6 string) ingressservices.Config {
	cfg := ingressservices.Config{}
	if tsIP != "" && clusterIP != "" {
		cfg.IPv4Mapping = &ingressservices.Mapping{
			TailscaleServiceIP: netip.MustParseAddr(tsIP),
			ClusterIP:          netip.MustParseAddr(clusterIP),
		}
	}
	if tsIP6 != "" && clusterIP6 != "" {
		cfg.IPv6Mapping = &ingressservices.Mapping{
			TailscaleServiceIP: netip.MustParseAddr(tsIP6),
			ClusterIP:          netip.MustParseAddr(clusterIP6),
		}
	}
	return cfg
}

func makeWantService(tsIP, clusterIP string) struct {
	TailscaleServiceIP netip.Addr
	ClusterIP          netip.Addr
} {
	return struct {
		TailscaleServiceIP netip.Addr
		ClusterIP          netip.Addr
	}{
		TailscaleServiceIP: netip.MustParseAddr(tsIP),
		ClusterIP:          netip.MustParseAddr(clusterIP),
	}
}
