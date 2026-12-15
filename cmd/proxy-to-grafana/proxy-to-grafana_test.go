// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"fmt"
	"net/http/httptest"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type mockWhoisSource struct {
	id *apitype.WhoIsResponse
}

func (m *mockWhoisSource) WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
	if m.id == nil {
		return nil, fmt.Errorf("missing mock identity")
	}
	return m.id, nil
}

var whois = &apitype.WhoIsResponse{
	UserProfile: &tailcfg.UserProfile{
		LoginName:   "foobar@example.com",
		DisplayName: "Foobar",
	},
	Node: &tailcfg.Node{
		ID: 1,
	},
}

func TestModifyRequest_Login(t *testing.T) {
	req := httptest.NewRequest("GET", "/login", nil)
	modifyRequest(req, &mockWhoisSource{id: whois})

	if got := req.Header.Get("X-Webauth-User"); got != "foobar@example.com" {
		t.Errorf("X-Webauth-User = %q; want %q", got, "foobar@example.com")
	}

	if got := req.Header.Get("X-Webauth-Role"); got != "Viewer" {
		t.Errorf("X-Webauth-Role = %q; want %q", got, "Viewer")
	}
}

func TestModifyRequest_RemoveHeaders_Login(t *testing.T) {
	req := httptest.NewRequest("GET", "/login", nil)
	req.Header.Set("X-Webauth-User", "malicious@example.com")
	req.Header.Set("X-Webauth-Role", "Admin")

	modifyRequest(req, &mockWhoisSource{id: whois})

	if got := req.Header.Get("X-Webauth-User"); got != "foobar@example.com" {
		t.Errorf("X-Webauth-User = %q; want %q", got, "foobar@example.com")
	}
	if got := req.Header.Get("X-Webauth-Role"); got != "Viewer" {
		t.Errorf("X-Webauth-Role = %q; want %q", got, "Viewer")
	}
}

func TestModifyRequest_RemoveHeaders_API(t *testing.T) {
	req := httptest.NewRequest("DELETE", "/api/org/users/1", nil)
	req.Header.Set("X-Webauth-User", "malicious@example.com")
	req.Header.Set("X-Webauth-Role", "Admin")

	modifyRequest(req, &mockWhoisSource{id: whois})

	if got := req.Header.Get("X-Webauth-User"); got != "" {
		t.Errorf("X-Webauth-User = %q; want %q", got, "")
	}
	if got := req.Header.Get("X-Webauth-Role"); got != "" {
		t.Errorf("X-Webauth-Role = %q; want %q", got, "")
	}
}

func TestModifyRequest_TaggedNode(t *testing.T) {
	taggedNoGrant := &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			ID:   2,
			Name: "tbox.corp.ts.net.",
			Tags: []string{"tag:tbox"},
		},
	}
	taggedViewer := &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			ID:   2,
			Name: "tbox.corp.ts.net.",
			Tags: []string{"tag:tbox"},
		},
		CapMap: tailcfg.PeerCapMap{
			aclCap: []tailcfg.RawMessage{`{"role":"viewer"}`},
		},
	}

	// Tagged node without an explicit grant must be denied on /login and /api/.
	for _, path := range []string{"/login", "/api/search"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("X-Webauth-User", "spoofed@example.com")
		req.Header.Set("X-Webauth-Role", "Admin")
		modifyRequest(req, &mockWhoisSource{id: taggedNoGrant})
		if got := req.Header.Get("X-Webauth-User"); got != "" {
			t.Errorf("%s without grant: X-Webauth-User = %q; want empty", path, got)
		}
		if got := req.Header.Get("X-Webauth-Role"); got != "" {
			t.Errorf("%s without grant: X-Webauth-Role = %q; want empty", path, got)
		}
	}

	// Tagged node with a viewer grant gets X-Webauth-* on /api/ and /login.
	for _, path := range []string{"/login", "/api/search?type=dash-db"} {
		req := httptest.NewRequest("GET", path, nil)
		modifyRequest(req, &mockWhoisSource{id: taggedViewer})
		if got := req.Header.Get("X-Webauth-User"); got != "tbox@corp.ts.net" {
			t.Errorf("%s with grant: X-Webauth-User = %q; want %q", path, got, "tbox@corp.ts.net")
		}
		if got := req.Header.Get("X-Webauth-Name"); got != "tbox.corp.ts.net" {
			t.Errorf("%s with grant: X-Webauth-Name = %q; want %q", path, got, "tbox.corp.ts.net")
		}
		if got := req.Header.Get("X-Webauth-Role"); got != "Viewer" {
			t.Errorf("%s with grant: X-Webauth-Role = %q; want %q", path, got, "Viewer")
		}
	}

	// Tagged node passing its own Bearer token on /api/ is left untouched.
	reqBearer := httptest.NewRequest("GET", "/api/search", nil)
	reqBearer.Header.Set("Authorization", "Bearer glsa_example")
	modifyRequest(reqBearer, &mockWhoisSource{id: taggedViewer})
	if got := reqBearer.Header.Get("X-Webauth-User"); got != "" {
		t.Errorf("Bearer request: X-Webauth-User = %q; want empty", got)
	}

	// Tagged node with an empty Name must fail instead of falling back.
	taggedEmptyName := &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			ID:   3,
			Tags: []string{"tag:tbox"},
		},
		CapMap: tailcfg.PeerCapMap{
			aclCap: []tailcfg.RawMessage{`{"role":"viewer"}`},
		},
	}
	reqEmpty := httptest.NewRequest("GET", "/api/search", nil)
	modifyRequest(reqEmpty, &mockWhoisSource{id: taggedEmptyName})
	if got := reqEmpty.Header.Get("X-Webauth-User"); got != "" {
		t.Errorf("empty Name: X-Webauth-User = %q; want empty", got)
	}
}
