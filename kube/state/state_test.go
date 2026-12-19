// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !plan9

package state

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	klc "tailscale.com/kube/localclient"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/logger"
)

func TestSetInitialStateKeys(t *testing.T) {
	var (
		podUID         = []byte("test-pod-uid")
		expectedCapVer = fmt.Appendf(nil, "%d", tailcfg.CurrentCapabilityVersion)
	)
	for name, tc := range map[string]struct {
		initial  map[ipn.StateKey][]byte
		expected map[ipn.StateKey][]byte
	}{
		"empty_initial": {
			initial: map[ipn.StateKey][]byte{},
			expected: map[ipn.StateKey][]byte{
				keyPodUID:           podUID,
				keyCapVer:           expectedCapVer,
				keyApprovedServices: []byte("[]"),
			},
		},
		"existing_pod_uid_and_capver": {
			initial: map[ipn.StateKey][]byte{
				keyPodUID:           podUID,
				keyCapVer:           expectedCapVer,
				keyApprovedServices: []byte(`["svc:stale"]`),
			},
			expected: map[ipn.StateKey][]byte{
				keyPodUID:           podUID,
				keyCapVer:           expectedCapVer,
				keyApprovedServices: []byte("[]"),
			},
		},
		"all_keys_preexisting": {
			initial: map[ipn.StateKey][]byte{
				keyPodUID:           podUID,
				keyCapVer:           expectedCapVer,
				keyDeviceID:         []byte("existing-device-id"),
				keyDeviceFQDN:       []byte("existing-device-fqdn"),
				keyDeviceIPs:        []byte(`["1.2.3.4"]`),
				keyApprovedServices: []byte(`["svc:stale"]`),
			},
			expected: map[ipn.StateKey][]byte{
				keyPodUID:           podUID,
				keyCapVer:           expectedCapVer,
				keyDeviceID:         []byte("existing-device-id"),
				keyDeviceFQDN:       []byte("existing-device-fqdn"),
				keyDeviceIPs:        []byte(`["1.2.3.4"]`),
				keyApprovedServices: []byte("[]"),
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			store, err := store.New(logger.Discard, "mem:")
			if err != nil {
				t.Fatalf("error creating in-memory store: %v", err)
			}

			for key, value := range tc.initial {
				if err := store.WriteState(key, value); err != nil {
					t.Fatalf("error writing initial state key %q: %v", key, err)
				}
			}

			if err := SetInitialKeys(store, string(podUID)); err != nil {
				t.Fatalf("setInitialStateKeys failed: %v", err)
			}

			actual := make(map[ipn.StateKey][]byte)
			for expectedKey, expectedValue := range tc.expected {
				actualValue, err := store.ReadState(expectedKey)
				if err != nil {
					t.Errorf("error reading state key %q: %v", expectedKey, err)
					continue
				}

				actual[expectedKey] = actualValue
				if !bytes.Equal(actualValue, expectedValue) {
					t.Errorf("state key %q mismatch: expected %q, got %q", expectedKey, expectedValue, actualValue)
				}
			}
			if diff := cmp.Diff(actual, tc.expected); diff != "" {
				t.Errorf("state keys mismatch (-got +want):\n%s", diff)
			}
		})
	}
}

func TestKeepStateKeysUpdated(t *testing.T) {
	store := fakeStore{
		writeChan: make(chan string),
	}

	errs := make(chan error)
	notifyChan := make(chan ipn.Notify)
	lc := &klc.FakeLocalClient{
		FakeIPNBusWatcher: klc.FakeIPNBusWatcher{
			NotifyChan: notifyChan,
		},
	}

	go func() {
		err := KeepKeysUpdated(t.Context(), store, lc)
		if err != nil {
			errs <- fmt.Errorf("keepStateKeysUpdated returned with error: %w", err)
		}
	}()

	for _, tc := range []struct {
		name     string
		notify   ipn.Notify
		expected []string
	}{
		{
			name:     "initial_not_authed",
			notify:   ipn.Notify{},
			expected: nil,
		},
		{
			name: "authed",
			notify: ipn.Notify{
				SelfChange: &tailcfg.Node{
					StableID:  "TESTCTRL00000001",
					Name:      "test-node.test.ts.net",
					Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd7a:115c:a1e0:ab12:4843:cd96:0:1/128")},
				},
			},
			expected: []string{
				fmt.Sprintf("%s=%s", keyDeviceID, "TESTCTRL00000001"),
				fmt.Sprintf("%s=%s", keyDeviceFQDN, "test-node.test.ts.net"),
				fmt.Sprintf("%s=%s", keyDeviceIPs, `["100.64.0.1","fd7a:115c:a1e0:ab12:4843:cd96:0:1"]`),
				fmt.Sprintf("%s=%s", keyApprovedServices, `[]`),
			},
		},
		{
			name: "updated_fields",
			notify: ipn.Notify{
				SelfChange: &tailcfg.Node{
					StableID:  "TESTCTRL00000001",
					Name:      "updated.test.ts.net",
					Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.250/32")},
				},
			},
			expected: []string{
				fmt.Sprintf("%s=%s", keyDeviceFQDN, "updated.test.ts.net"),
				fmt.Sprintf("%s=%s", keyDeviceIPs, `["100.64.0.250"]`),
			},
		},
		{
			name: "initial_status_copies_capmap",
			notify: ipn.Notify{
				InitialStatus: &ipnstate.Status{
					Self: &ipnstate.PeerStatus{
						ID:           "TESTCTRL00000001",
						DNSName:      "updated.test.ts.net",
						TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.250")},
						CapMap: tailcfg.NodeCapMap{
							nodecap.ServiceHost: {`{"svc:b":["100.64.1.2"],"svc:a":["100.64.1.1"]}`},
						},
					},
				},
			},
			expected: []string{
				fmt.Sprintf("%s=%s", keyApprovedServices, `["svc:a","svc:b"]`),
			},
		},
		{
			name: "self_change_capmap_only_revokes_service",
			notify: ipn.Notify{
				SelfChange: &tailcfg.Node{
					StableID:  "TESTCTRL00000001",
					Name:      "updated.test.ts.net",
					Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.250/32")},
					CapMap: tailcfg.NodeCapMap{
						nodecap.ServiceHost: {`{"svc:b":["100.64.1.2"]}`},
					},
				},
			},
			expected: []string{
				fmt.Sprintf("%s=%s", keyApprovedServices, `["svc:b"]`),
			},
		},
		{
			name: "self_change_capmap_cleared",
			notify: ipn.Notify{
				SelfChange: &tailcfg.Node{
					StableID:  "TESTCTRL00000001",
					Name:      "updated.test.ts.net",
					Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.250/32")},
				},
			},
			expected: []string{
				fmt.Sprintf("%s=%s", keyApprovedServices, `[]`),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notifyChan <- tc.notify
			for _, expected := range tc.expected {
				select {
				case got := <-store.writeChan:
					if got != expected {
						t.Errorf("expected %q, got %q", expected, got)
					}
				case err := <-errs:
					t.Fatalf("unexpected error: %v", err)
				case <-time.After(5 * time.Second):
					t.Fatalf("timed out waiting for expected write %q", expected)
				}
			}
		})
	}
}

type fakeStore struct {
	writeChan chan string
}

func (f fakeStore) ReadState(key ipn.StateKey) ([]byte, error) {
	return nil, fmt.Errorf("ReadState not implemented")
}

func (f fakeStore) WriteState(key ipn.StateKey, value []byte) error {
	f.writeChan <- fmt.Sprintf("%s=%s", key, value)
	return nil
}

func TestApprovedServices(t *testing.T) {
	tests := []struct {
		name    string
		capMap  tailcfg.NodeCapMap
		want    []string
		wantErr bool
	}{
		{
			name: "absent_cap",
			want: []string{},
		},
		{
			name: "single_mapping_sorted",
			capMap: tailcfg.NodeCapMap{
				nodecap.ServiceHost: {`{"svc:z":["100.64.1.2"],"svc:a":["100.64.1.1"],"svc:empty":[]}`},
			},
			want: []string{"svc:a", "svc:z"},
		},
		{
			name: "multiple_mappings_later_overrides",
			capMap: tailcfg.NodeCapMap{
				nodecap.ServiceHost: {
					`{"svc:a":["100.64.1.1"],"svc:b":["100.64.1.2"]}`,
					`{"svc:a":[],"svc:c":["100.64.1.3"]}`,
				},
			},
			want: []string{"svc:b", "svc:c"},
		},
		{
			name: "malformed_json",
			capMap: tailcfg.NodeCapMap{
				nodecap.ServiceHost: {`{not-json`},
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := (&tailcfg.Node{CapMap: tc.capMap}).View()
			got, err := ApprovedServices(n)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ApprovedServices() err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if got == nil {
				t.Fatalf("ApprovedServices() returned nil slice; want non-nil so JSON encodes as []")
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ApprovedServices() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
