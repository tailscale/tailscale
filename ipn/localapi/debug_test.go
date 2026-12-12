// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_debug

package localapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/wgengine/filter"
)

// TestServeDevSetStateStore verifies writing state keys requires a local admin,
// not just PermitWrite; guards against bypassing serve-config's authz check.
func TestServeDevSetStateStore(t *testing.T) {
	tstest.Replace(t, &validLocalHostForTesting, true)

	profileID := ipn.ProfileID("test-profile")
	tests := []struct {
		desc        string
		permitWrite bool
		localAdmin  bool
		wantStatus  int
	}{
		{
			desc:        "no-permission",
			permitWrite: false,
			localAdmin:  false,
			wantStatus:  http.StatusForbidden,
		},
		{
			desc:        "write-not-admin",
			permitWrite: true,
			localAdmin:  false,
			wantStatus:  http.StatusUnauthorized,
		},
		{
			desc:        "write-admin",
			permitWrite: true,
			localAdmin:  true,
			wantStatus:  http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			h := handlerForTest(t, &Handler{
				PermitWrite: tt.permitWrite,
				Actor:       &ipnauth.TestActor{LocalAdmin: tt.localAdmin},
				b:           newTestLocalBackend(t),
			})
			s := httptest.NewServer(h)
			t.Cleanup(s.Close)

			form := url.Values{
				"key":   {string(ipn.ServeConfigKey(profileID))},
				"value": {"{}"},
			}
			res, err := s.Client().PostForm(s.URL+"/localapi/v0/dev-set-state-store", form)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tt.wantStatus {
				t.Errorf("res.StatusCode = %d, want %d", res.StatusCode, tt.wantStatus)
			}
		})
	}
}

func TestServeDebugLogGate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		desc        string
		permitRead  bool
		permitWrite bool
		wantStatus  int
	}{
		{
			desc:       "read-only-denied",
			permitRead: true,
			wantStatus: http.StatusForbidden,
		},
		{
			desc:        "write-allowed",
			permitRead:  true,
			permitWrite: true,
			wantStatus:  http.StatusNoContent,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			h := handlerForTest(t, &Handler{
				PermitRead:  tt.permitRead,
				PermitWrite: tt.permitWrite,
				b:           newTestLocalBackend(t),
			})
			req := httptest.NewRequest("POST", "http://local-tailscaled.sock/localapi/v0/debug-log",
				strings.NewReader(`{"prefix":"test","lines":["line"]}`))
			resp := httptest.NewRecorder()
			h.serveDebugLog(resp, req)

			if resp.Code != tt.wantStatus {
				t.Errorf("resp.Code = %d, want %d; body: %s", resp.Code, tt.wantStatus, resp.Body.String())
			}
		})
	}
}

// TestServeDebugPacketFilterAfterUpdate verifies that the packet filter debug
// endpoints return the filter installed by [ipnlocal.LocalBackend.UpdatePacketFilter],
// which changes the filter without a new netmap.
func TestServeDebugPacketFilterAfterUpdate(t *testing.T) {
	rulesFor := func(port uint16) []tailcfg.FilterRule {
		return []tailcfg.FilterRule{{
			SrcIPs:   []string{"100.64.0.1"},
			DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRange{First: port, Last: port}}},
		}}
	}
	parse := func(rules []tailcfg.FilterRule) []filter.Match {
		m, err := filter.MatchesFromFilterRules(rules)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	b := newTestLocalBackend(t)
	old := rulesFor(22)
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		PacketFilterRules: views.SliceOf(old),
		PacketFilter:      parse(old),
	})
	updated := rulesFor(443)
	if !b.UpdatePacketFilter(views.SliceOf(updated), parse(updated)) {
		t.Fatal("UpdatePacketFilter returned false")
	}

	h := handlerForTest(t, &Handler{PermitWrite: true, b: b})
	get := func(serve func(http.ResponseWriter, *http.Request)) string {
		rec := httptest.NewRecorder()
		serve(rec, httptest.NewRequest("POST", "http://local-tailscaled.sock/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}

	var gotRules []tailcfg.FilterRule
	if err := json.Unmarshal([]byte(get(h.serveDebugPacketFilterRules)), &gotRules); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotRules, updated) {
		t.Errorf("debug-packet-filter-rules = %+v, want %+v", gotRules, updated)
	}

	var gotMatches []filter.Match
	if err := json.Unmarshal([]byte(get(h.serveDebugPacketFilterMatches)), &gotMatches); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(gotMatches)
	want, _ := json.Marshal(parse(updated))
	if string(got) != string(want) {
		t.Errorf("debug-packet-filter-matches = %s, want %s", got, want)
	}
}
