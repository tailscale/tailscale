// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_serve

package ipnlocal

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
)

func mustRawJSON(t testing.TB, v any) tailcfg.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return tailcfg.RawMessage(b)
}

func TestFunnelAuthConfigFromCaps(t *testing.T) {
	client := tailcfg.FunnelOAuthClient{
		Host:         "foo.example.ts.net",
		ClientID:     "kXYZ",
		Issuer:       "https://login.example.com",
		AuthorizeURL: "https://login.example.com/a/oauth_authorize",
	}
	svcClient := tailcfg.FunnelOAuthClient{
		Host:         "web.example.ts.net",
		Service:      "svc:web",
		ClientID:     "kSVC",
		Issuer:       "https://login.example.com",
		AuthorizeURL: "https://login.example.com/a/oauth_authorize",
	}
	tests := []struct {
		name         string
		caps         tailcfg.NodeCapMap
		host         string
		svc          tailcfg.ServiceName
		wantRequired bool
		wantClient   bool
	}{
		{name: "no_caps", caps: nil, host: "foo.example.ts.net"},
		{
			name: "plain_funnel",
			caps: tailcfg.NodeCapMap{nodecap.Funnel: nil},
			host: "foo.example.ts.net",
		},
		{
			name: "app_cap_no_params",
			caps: tailcfg.NodeCapMap{nodecap.FunnelApp: {`{}`}},
			host: "foo.example.ts.net",
		},
		{
			name:         "authenticated_no_client",
			caps:         tailcfg.NodeCapMap{nodecap.FunnelApp: {`{"authenticated":true}`}},
			host:         "foo.example.ts.net",
			wantRequired: true,
		},
		{
			name: "authenticated_with_client",
			caps: tailcfg.NodeCapMap{
				nodecap.FunnelApp:   {`{}`, `{"authenticated":true}`},
				nodecap.FunnelOAuth: {mustRawJSON(t, client)},
			},
			host:         "FOO.example.ts.net.",
			wantRequired: true,
			wantClient:   true,
		},
		{
			name: "authenticated_client_for_other_host",
			caps: tailcfg.NodeCapMap{
				nodecap.FunnelApp:   {`{"authenticated":true}`},
				nodecap.FunnelOAuth: {mustRawJSON(t, client)},
			},
			host:         "bar.example.ts.net",
			wantRequired: true,
		},
		{
			name:         "bad_value_fails_closed",
			caps:         tailcfg.NodeCapMap{nodecap.FunnelApp: {`"bogus"`}},
			host:         "foo.example.ts.net",
			wantRequired: true,
		},
		{
			name: "service_unauthenticated",
			caps: tailcfg.NodeCapMap{
				nodecap.FunnelApp:      {`{"authenticated":true}`},
				nodecap.FunnelServices: {`{"name":"svc:web"}`},
			},
			host: "web.example.ts.net",
			svc:  "svc:web",
		},
		{
			name: "service_authenticated_with_client",
			caps: tailcfg.NodeCapMap{
				nodecap.FunnelServices: {`{"name":"svc:other"}`, `{"name":"svc:web","authenticated":true}`},
				nodecap.FunnelOAuth:    {mustRawJSON(t, client), mustRawJSON(t, svcClient)},
			},
			host:         "web.example.ts.net",
			svc:          "svc:web",
			wantRequired: true,
			wantClient:   true,
		},
		{
			name: "service_ignores_node_client",
			caps: tailcfg.NodeCapMap{
				nodecap.FunnelServices: {`{"name":"svc:web","authenticated":true}`},
				nodecap.FunnelOAuth:    {mustRawJSON(t, tailcfg.FunnelOAuthClient{Host: "web.example.ts.net", ClientID: "k", Issuer: "i", AuthorizeURL: "a"})},
			},
			host:         "web.example.ts.net",
			svc:          "svc:web",
			wantRequired: true,
		},
		{
			name:         "service_not_allowed_fails_closed",
			caps:         tailcfg.NodeCapMap{nodecap.FunnelServices: {`{"name":"svc:other"}`}},
			host:         "web.example.ts.net",
			svc:          "svc:web",
			wantRequired: true,
		},
		{
			name:         "service_bad_value_fails_closed",
			caps:         tailcfg.NodeCapMap{nodecap.FunnelServices: {`"bogus"`}},
			host:         "web.example.ts.net",
			svc:          "svc:web",
			wantRequired: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := funnelAuthConfigFromCaps(views.MapSliceOf(tt.caps), tt.host, tt.svc)
			if cfg.Required != tt.wantRequired {
				t.Errorf("Required = %v, want %v", cfg.Required, tt.wantRequired)
			}
			if (cfg.Client != nil) != tt.wantClient {
				t.Errorf("Client = %v, want client %v", cfg.Client, tt.wantClient)
			}
		})
	}
}

func TestStripFunnelAuthCookies(t *testing.T) {
	h := http.Header{}
	h.Add("Cookie", "a=1; tailscale-funnel-auth=tok; b=2")
	h.Add("Cookie", "tailscale-funnel-oauth-abc=x")
	stripFunnelAuthCookies(h)
	if got, want := h.Values("Cookie"), []string{"a=1; b=2"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q, want %q", got, want)
	}

	h = http.Header{"Cookie": {"tailscale-funnel-auth=tok"}}
	stripFunnelAuthCookies(h)
	if _, ok := h["Cookie"]; ok {
		t.Errorf("Cookie header not removed: %q", h)
	}
}

func TestSanitizeFunnelReturnPath(t *testing.T) {
	for in, want := range map[string]string{
		"/":                 "/",
		"/foo?bar=baz":      "/foo?bar=baz",
		"//evil.com/":       "/",
		"/\\evil.com":       "/",
		"https://evil.com/": "/",
		"":                  "/",
		"/.tailscale/funnel/oauth_callback?code=x": "/",
	} {
		if got := sanitizeFunnelReturnPath(in); got != want {
			t.Errorf("sanitizeFunnelReturnPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFunnelAuthRedirectURI(t *testing.T) {
	if got, want := funnelAuthRedirectURI("foo.ts.net", 443), "https://foo.ts.net/.tailscale/funnel/oauth_callback"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := funnelAuthRedirectURI("foo.ts.net", 8443), "https://foo.ts.net:8443/.tailscale/funnel/oauth_callback"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// testIssuer is a fake control OIDC issuer.
type testIssuer struct {
	key *rsa.PrivateKey
	kid string
	srv *httptest.Server
}

func newTestIssuer(t *testing.T) *testIssuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ti := &testIssuer{key: key, kid: "1"}
	ti.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "RSA",
				"kid": ti.kid,
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			}},
		})
	}))
	t.Cleanup(ti.srv.Close)
	t.Cleanup(func() {
		funnelJWKS.mu.Lock()
		defer funnelJWKS.mu.Unlock()
		delete(funnelJWKS.issuers, ti.srv.URL)
	})
	return ti
}

func (ti *testIssuer) sign(t testing.TB, claims map[string]any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(mustRawJSON(t, map[string]string{"alg": "RS256", "kid": ti.kid, "typ": "JWT"})))
	payload := base64.RawURLEncoding.EncodeToString([]byte(mustRawJSON(t, claims)))
	digest := sha256.Sum256([]byte(hdr + "." + payload))
	sig, err := rsa.SignPKCS1v15(rand.Reader, ti.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return hdr + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyFunnelIDToken(t *testing.T) {
	ti := newTestIssuer(t)
	client := &tailcfg.FunnelOAuthClient{Host: "foo.ts.net", ClientID: "kABC", Issuer: ti.srv.URL}
	now := time.Now()
	base := func() map[string]any {
		return map[string]any{
			"iss":  ti.srv.URL,
			"aud":  "kABC",
			"sub":  "uXYZ",
			"exp":  now.Add(5 * time.Minute).Unix(),
			"iat":  now.Unix(),
			"nbf":  now.Unix(),
			"user": "alice@example.com",
			"name": "Alice",
		}
	}
	keyFor := func(ctx context.Context, kid string) (*rsa.PublicKey, error) {
		return funnelJWKS.key(ctx, http.DefaultClient, ti.srv.URL, kid)
	}

	c, err := verifyFunnelIDToken(t.Context(), ti.sign(t, base()), client, now, keyFor)
	if err != nil {
		t.Fatalf("valid token: %v", err)
	}
	if c.User != "alice@example.com" || c.Name != "Alice" {
		t.Errorf("claims = %+v", c)
	}

	for name, mod := range map[string]func(m map[string]any){
		"wrong_aud":    func(m map[string]any) { m["aud"] = "kOTHER" },
		"wrong_iss":    func(m map[string]any) { m["iss"] = "https://evil.example.com" },
		"expired":      func(m map[string]any) { m["exp"] = now.Add(-10 * time.Minute).Unix() },
		"not_yet":      func(m map[string]any) { m["nbf"] = now.Add(10 * time.Minute).Unix() },
		"no_sub":       func(m map[string]any) { delete(m, "sub") },
		"no_exp":       func(m map[string]any) { delete(m, "exp") },
		"aud_list_bad": func(m map[string]any) { m["aud"] = []string{"a", "b"} },
	} {
		t.Run(name, func(t *testing.T) {
			m := base()
			mod(m)
			if _, err := verifyFunnelIDToken(t.Context(), ti.sign(t, m), client, now, keyFor); err == nil {
				t.Error("unexpected success")
			}
		})
	}

	m := base()
	m["aud"] = []string{"x", "kABC"}
	if _, err := verifyFunnelIDToken(t.Context(), ti.sign(t, m), client, now, keyFor); err != nil {
		t.Errorf("aud list: %v", err)
	}

	// Tampered payload.
	tok := ti.sign(t, base())
	parts := strings.Split(tok, ".")
	m = base()
	m["user"] = "mallory@example.com"
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(mustRawJSON(t, m)))
	if _, err := verifyFunnelIDToken(t.Context(), strings.Join(parts, "."), client, now, keyFor); err == nil {
		t.Error("tampered token verified")
	}

	// Expired tokens are reported as such, so callers can silently renew.
	m = base()
	m["exp"] = now.Add(-10 * time.Minute).Unix()
	if _, err := verifyFunnelIDToken(t.Context(), ti.sign(t, m), client, now, keyFor); !errors.Is(err, errFunnelTokenExpired) {
		t.Errorf("expired err = %v", err)
	}
}

func TestServeWebHandlerFunnelAuth(t *testing.T) {
	ti := newTestIssuer(t)
	var gotHeader http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		w.Write([]byte("backend"))
	}))
	defer backend.Close()

	const host = "example.ts.net"
	client := tailcfg.FunnelOAuthClient{
		Host:         host,
		ClientID:     "kCLIENT",
		Issuer:       ti.srv.URL,
		AuthorizeURL: "https://login.example.com/a/oauth_authorize",
	}
	b := newTestBackend(t)
	nm := b.currentNode().NetMap()
	self := nm.SelfNode.AsStruct()
	self.CapMap = tailcfg.NodeCapMap{
		nodecap.Funnel:      nil,
		nodecap.FunnelApp:   {`{"authenticated":true}`},
		nodecap.FunnelOAuth: {mustRawJSON(t, client)},
	}
	nm2 := *nm
	nm2.SelfNode = self.View()
	b.currentNode().SetNetMap(&nm2)

	if err := b.SetServeConfig(&ipn.ServeConfig{
		Web: map[ipn.HostPort]*ipn.WebServerConfig{
			host + ":443": {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: backend.URL}}},
		},
		AllowFunnel: map[ipn.HostPort]bool{host + ":443": true},
	}, ""); err != nil {
		t.Fatal(err)
	}

	sctx := &serveHTTPContext{
		Funnel:   &funnelFlow{Host: host},
		SrcAddr:  netip.MustParseAddrPort("1.2.3.4:1234"),
		DestPort: 443,
	}
	do := func(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("GET", "https://"+host+path, nil)
		req = req.WithContext(serveHTTPContextKey.WithValue(req.Context(), sctx))
		req.Header.Set("Tailscale-User-Login", "spoofed@example.com")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		b.serveWebHandler(rec, req)
		return rec
	}

	// 1. Unauthenticated request redirects to control's authorize endpoint.
	rec := do("/some/page?x=1")
	if rec.Code != http.StatusFound {
		t.Fatalf("unauthenticated: code %d, body %q", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if loc.Host != "login.example.com" || q.Get("client_id") != "kCLIENT" ||
		q.Get("redirect_uri") != "https://example.ts.net/.tailscale/funnel/oauth_callback" ||
		q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" {
		t.Fatalf("bad authorize redirect: %v", loc)
	}
	var stateCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, funnelAuthStateCookiePrefix) {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatal("no state cookie set")
	}

	// 2. Callback with a bad state fails.
	if rec := do("/.tailscale/funnel/oauth_callback?code=abc&state=wrong", stateCookie); rec.Code != http.StatusBadRequest {
		t.Errorf("bad state: code %d", rec.Code)
	}

	// 3. Callback exchanges the code (checking PKCE) and sets the cookie.
	challenge := q.Get("code_challenge")
	testHookExchangeFunnelAuthCode = func(clientID, code, redirectURI, verifier string) (string, error) {
		sum := sha256.Sum256([]byte(verifier))
		if clientID != "kCLIENT" || code != "thecode" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			return "", errors.New("bad exchange")
		}
		return ti.sign(t, map[string]any{
			"iss":     ti.srv.URL,
			"aud":     "kCLIENT",
			"sub":     "uALICE",
			"exp":     time.Now().Add(5 * time.Minute).Unix(),
			"user":    "alice@example.com",
			"name":    "Alice",
			"picture": "https://example.com/alice.jpg",
		}), nil
	}
	defer func() { testHookExchangeFunnelAuthCode = nil }()
	rec = do("/.tailscale/funnel/oauth_callback?code=thecode&state="+url.QueryEscape(q.Get("state")), stateCookie)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("callback: code %d, body %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "/some/page?x=1" {
		t.Errorf("callback redirect = %q", got)
	}
	var authCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == funnelAuthCookieName {
			authCookie = c
		}
	}
	if authCookie == nil || !authCookie.HttpOnly || !authCookie.Secure {
		t.Fatalf("auth cookie = %+v", authCookie)
	}

	// 4. Authenticated request is proxied with identity headers and without
	// the auth cookie.
	rec = do("/some/page", authCookie, &http.Cookie{Name: "app", Value: "1"})
	if rec.Code != http.StatusOK || rec.Body.String() != "backend" {
		t.Fatalf("authenticated: code %d, body %q", rec.Code, rec.Body.String())
	}
	if got := gotHeader.Get("Tailscale-User-Login"); got != "alice@example.com" {
		t.Errorf("Tailscale-User-Login = %q", got)
	}
	if got := gotHeader.Get("Tailscale-User-Name"); got != "Alice" {
		t.Errorf("Tailscale-User-Name = %q", got)
	}
	if got := gotHeader.Get("Tailscale-Funnel-Request"); got != "?1" {
		t.Errorf("Tailscale-Funnel-Request = %q", got)
	}
	if got := gotHeader.Get("Cookie"); got != "app=1" {
		t.Errorf("Cookie = %q", got)
	}

	// 5. Other /.tailscale/ paths are reserved.
	if rec := do("/.tailscale/other", authCookie); rec.Code != http.StatusNotFound {
		t.Errorf("reserved path: code %d", rec.Code)
	}

	// 6. Denied logins render an error and clear the session.
	rec = do("/.tailscale/funnel/oauth_callback?error=access_denied&state=x", authCookie)
	if rec.Code != http.StatusForbidden {
		t.Errorf("denied: code %d", rec.Code)
	}

	// 6b. If control denies the user by the endpoint's src policy, render
	// its message and clear the session.
	rec = do("/other")
	loc, err = url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rec.Result().Cookies() {
		if strings.HasPrefix(c.Name, funnelAuthStateCookiePrefix) {
			stateCookie = c
		}
	}
	testHookExchangeFunnelAuthCode = func(clientID, code, redirectURI, verifier string) (string, error) {
		return "", funnelAccessDeniedError{msg: "bob@example.com is not allowed to access this site."}
	}
	rec = do("/.tailscale/funnel/oauth_callback?code=thecode&state="+url.QueryEscape(loc.Query().Get("state")), stateCookie, authCookie)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "bob@example.com is not allowed") {
		t.Errorf("src denied: code %d, body %q", rec.Code, rec.Body.String())
	}
	var cleared bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == funnelAuthCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Errorf("src denied: auth cookie not cleared")
	}
	// Since retrying would silently log in as the same user, the page
	// offers to log in with another account, returning to the same page.
	if !strings.Contains(rec.Body.String(), `href="/.tailscale/funnel/login?next=%2Fother"`) {
		t.Errorf("src denied: no switch account link in body %q", rec.Body.String())
	}

	// 6c. Switching accounts or logging out clears the session and asks
	// control to prompt for login, even though the user is logged in and
	// approved the app. Logging out forces re-authentication.
	for _, tt := range []struct {
		path       string
		wantReturn string
		wantPrompt string
	}{
		{"/.tailscale/funnel/login?next=%2Fother%3Fx%3D1", "/other?x=1", "select_account"},
		{"/.tailscale/funnel/login", "/", "select_account"},
		{"/.tailscale/funnel/login?next=%2F%2Fevil.example.com", "/", "select_account"},
		{"/.tailscale/funnel/login?next=https%3A%2F%2Fevil.example.com", "/", "select_account"},
		{"/.tailscale/funnel/login?next=%2F.tailscale%2Ffunnel%2Flogin", "/", "select_account"},
		{"/.tailscale/funnel/logout?next=%2Fother%3Fx%3D1", "/other?x=1", "login"},
		{"/.tailscale/funnel/logout", "/", "login"},
		{"/.tailscale/funnel/logout?next=%2F%2Fevil.example.com", "/", "login"},
		{"/.tailscale/funnel/logout?next=%2F.tailscale%2Ffunnel%2Flogout", "/", "login"},
	} {
		rec = do(tt.path, authCookie)
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: code %d, body %q", tt.path, rec.Code, rec.Body.String())
		}
		loc, err = url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if loc.Host != "login.example.com" || loc.Query().Get("prompt") != tt.wantPrompt || loc.Query().Get("client_id") != "kCLIENT" {
			t.Errorf("%s: bad authorize redirect: %v", tt.path, loc)
		}
		var st funnelAuthState
		cleared = false
		for _, c := range rec.Result().Cookies() {
			switch {
			case c.Name == funnelAuthCookieName && c.MaxAge < 0:
				cleared = true
			case strings.HasPrefix(c.Name, funnelAuthStateCookiePrefix):
				j, err := base64.RawURLEncoding.DecodeString(c.Value)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(j, &st); err != nil {
					t.Fatal(err)
				}
			}
		}
		if !cleared {
			t.Errorf("%s: auth cookie not cleared", tt.path)
		}
		if st.State != loc.Query().Get("state") || st.Return != tt.wantReturn {
			t.Errorf("%s: got state %+v, want return %q", tt.path, st, tt.wantReturn)
		}
	}

	// Regular logins don't prompt.
	if rec := do("/"); rec.Code != http.StatusFound || strings.Contains(rec.Header().Get("Location"), "prompt") {
		t.Errorf("regular login: code %d, location %q", rec.Code, rec.Header().Get("Location"))
	}

	// 7. Without an OAuth client from control, fail closed.
	self.CapMap = tailcfg.NodeCapMap{nodecap.FunnelApp: {`{"authenticated":true}`}}
	nm3 := nm2
	nm3.SelfNode = self.View()
	b.currentNode().SetNetMap(&nm3)
	if rec := do("/", authCookie); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no client: code %d", rec.Code)
	}

	// 8. Unauthenticated Funnel endpoints are unaffected.
	self.CapMap = tailcfg.NodeCapMap{nodecap.Funnel: nil}
	nm4 := nm2
	nm4.SelfNode = self.View()
	b.currentNode().SetNetMap(&nm4)
	if rec := do("/"); rec.Code != http.StatusOK {
		t.Errorf("unauthenticated funnel: code %d", rec.Code)
	}
	if got := gotHeader.Get("Tailscale-User-Login"); got != "" {
		t.Errorf("unauthenticated funnel: Tailscale-User-Login = %q", got)
	}
}

func TestHandleIngressTCPConnService(t *testing.T) {
	const svc = tailcfg.ServiceName("svc:web")
	tests := []struct {
		name     string
		caps     tailcfg.NodeCapMap
		target   ipn.HostPort
		wantConn bool
	}{
		{
			name:   "not_allowed",
			caps:   tailcfg.NodeCapMap{nodecap.Funnel: nil},
			target: "web.example.ts.net:443",
		},
		{
			name:     "allowed",
			caps:     tailcfg.NodeCapMap{nodecap.FunnelServices: {`{"name":"svc:web"}`}},
			target:   "web.example.ts.net:443",
			wantConn: true,
		},
		{
			name:     "allowed_case_insensitive",
			caps:     tailcfg.NodeCapMap{nodecap.FunnelServices: {`{"name":"svc:web"}`}},
			target:   "WEB.example.ts.net:443",
			wantConn: true,
		},
		{
			// Raw TCP forwarding can't authenticate users.
			name:   "authenticated_tcp_forward",
			caps:   tailcfg.NodeCapMap{nodecap.FunnelServices: {`{"name":"svc:web","authenticated":true}`}},
			target: "web.example.ts.net:443",
		},
		{
			name:   "funnel_not_enabled_for_port",
			caps:   tailcfg.NodeCapMap{nodecap.FunnelServices: {`{"name":"svc:web"}`}},
			target: "web.example.ts.net:8443",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newTestBackend(t)
			b.currentNode().SetNetMap(&netmap.NetworkMap{
				SelfNode: (&tailcfg.Node{
					Name:   "node.example.ts.net.",
					CapMap: tt.caps,
				}).View(),
			})
			sc := &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					svc: {TCP: map[uint16]*ipn.TCPPortHandler{
						443:  {TCPForward: "127.0.0.1:1"},
						8443: {TCPForward: "127.0.0.1:1"},
					}},
				},
				AllowFunnel: map[ipn.HostPort]bool{
					"web.example.ts.net:443": true,
					"WEB.example.ts.net:443": true, // AllowFunnel keys are matched exactly
				},
			}
			b.mu.Lock()
			b.serveConfig = sc.View()
			b.mu.Unlock()

			var gotConn, gotRST bool
			b.HandleIngressTCPConn(tailcfg.NodeView{}, tt.target, netip.MustParseAddrPort("1.2.3.4:5678"),
				func() (net.Conn, bool) { gotConn = true; return nil, false },
				func() { gotRST = true })
			if gotConn != tt.wantConn || gotRST == tt.wantConn {
				t.Errorf("gotConn=%v gotRST=%v; want conn %v", gotConn, gotRST, tt.wantConn)
			}
		})
	}
}
