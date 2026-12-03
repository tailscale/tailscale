// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"tailscale.com/ipn/ipnlocal"
)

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
