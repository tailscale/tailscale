// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine"
)

type statusSelectorHandler struct {
	http.Handler
	selectFn func(string) (*ipnlocal.LocalBackend, error)
}

func (s statusSelectorHandler) StatusBackend(selector string) (*ipnlocal.LocalBackend, error) {
	return s.selectFn(selector)
}

func TestProfileNetworkPermissions(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		for _, permit := range []bool{false, true} {
			t.Run(method+"/"+map[bool]string{false: "denied", true: "operator"}[permit], func(t *testing.T) {
				b := new(ipnlocal.LocalBackend)
				called := false
				b.SetProfileNetworkHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(http.StatusNoContent) }))
				h := &Handler{b: b, PermitRead: true, PermitWrite: permit}
				w := httptest.NewRecorder()
				h.serveProfileNetwork(w, httptest.NewRequest(method, "http://local-tailscaled.sock/localapi/v0/profile-network", nil))
				want := http.StatusForbidden
				if permit {
					want = http.StatusNoContent
				}
				if w.Code != want || called != permit {
					t.Fatal("incorrect profile authorization", w.Code, called)
				}
			})
		}
	}
	b := new(ipnlocal.LocalBackend)
	h := &Handler{b: b, PermitWrite: true}
	w := httptest.NewRecorder()
	h.serveProfileNetwork(w, httptest.NewRequest("GET", "http://local-tailscaled.sock/localapi/v0/profile-network", nil))
	if w.Code != http.StatusNotImplemented {
		t.Fatal("normal daemon exposed experimental controls", w.Code)
	}
}

func TestServeStatusProfile(t *testing.T) {
	newBackend := func(t *testing.T, hostname string) (*ipnlocal.LocalBackend, key.NodePublic) {
		t.Helper()
		sys := tsd.NewSystem()
		sys.Set(new(mem.Store))
		eng, err := wgengine.NewFakeUserspaceEngine(logger.Discard, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(eng.Close)
		sys.Set(eng)
		b, err := ipnlocal.NewLocalBackend(logger.Discard, logid.PublicID{}, sys, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Shutdown)
		pub := key.NewNode().Public()
		b.ForTest().SetNetMap(&netmap.NetworkMap{
			SelfNode: (&tailcfg.Node{
				Key:      pub,
				Hostinfo: (&tailcfg.Hostinfo{Hostname: hostname}).View(),
			}).View(),
		})
		return b, pub
	}

	primary, primaryKey := newBackend(t, "primary")
	secondary, secondaryKey := newBackend(t, "secondary")

	t.Run("denied_without_read", func(t *testing.T) {
		h := &Handler{b: primary, PermitRead: false}
		w := httptest.NewRecorder()
		h.serveStatus(w, httptest.NewRequest("GET", "http://local-tailscaled.sock/localapi/v0/status?profile=work", nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
	})

	t.Run("denied_when_profile_scoped", func(t *testing.T) {
		h := &Handler{b: primary, PermitRead: true, profileScoped: true}
		w := httptest.NewRecorder()
		h.serveStatus(w, httptest.NewRequest("GET", "http://local-tailscaled.sock/localapi/v0/status?profile=work", nil))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
	})

	t.Run("not_implemented_on_normal_daemon", func(t *testing.T) {
		h := &Handler{b: primary, PermitRead: true}
		w := httptest.NewRecorder()
		h.serveStatus(w, httptest.NewRequest("GET", "http://local-tailscaled.sock/localapi/v0/status?profile=work", nil))
		if w.Code != http.StatusNotImplemented {
			t.Fatalf("status = %d, want 501", w.Code)
		}
	})

	t.Run("selects_attached_backend_and_handles_missing", func(t *testing.T) {
		var gotSelector string
		primary.SetProfileNetworkHandler(statusSelectorHandler{
			Handler: http.NotFoundHandler(),
			selectFn: func(sel string) (*ipnlocal.LocalBackend, error) {
				gotSelector = sel
				if sel == "work" {
					return secondary, nil
				}
				return nil, errors.New("profile is not attached")
			},
		})
		h := &Handler{b: primary, PermitRead: true}

		w := httptest.NewRecorder()
		h.serveStatus(w, httptest.NewRequest("GET", "http://local-tailscaled.sock/localapi/v0/status?profile=work&peers=false", nil))
		if w.Code != http.StatusOK || gotSelector != "work" {
			t.Fatalf("status = %d selector = %q, want 200 work", w.Code, gotSelector)
		}
		var st ipnstate.Status
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if st.Self == nil || st.Self.PublicKey != secondaryKey || st.Self.PublicKey == primaryKey || st.Self.HostName != "secondary" {
			t.Fatalf("status Self = %+v, want secondary %v (primary %v)", st.Self, secondaryKey, primaryKey)
		}

		w = httptest.NewRecorder()
		h.serveStatus(w, httptest.NewRequest("GET", "http://local-tailscaled.sock/localapi/v0/status?profile=unknown", nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("missing profile status = %d, want 404", w.Code)
		}
	})
}
