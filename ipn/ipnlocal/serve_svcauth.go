// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"tailscale.com/tailcfg"
)

// svcAuthCallbackPath is the path, on a Funnel service's own hostname, that the
// svc-auth middleware intercepts to complete the OIDC login: control redirects
// the browser here with a code, and the node exchanges it for a session token.
const svcAuthCallbackPath = "/.tailscale/auth/callback"

// svcAuthCookieName is the name of the cookie holding the service session JWT.
const svcAuthCookieName = "ts_svc_auth"

// svcAuthStateCookieName is the name of the short-lived cookie holding the CSRF
// state and the original request path across the authorize redirect.
const svcAuthStateCookieName = "ts_svc_auth_state"

// svcAuthAuthorizePath is control's OAuth authorization endpoint path.
const svcAuthAuthorizePath = "/a/oauth_authorize"

// svcAuthLeeway is the clock-skew allowance when validating token times.
const svcAuthLeeway = 1 * time.Minute

// serveSvcAuthMiddleware gates an HTTP handler for a Funnel-exposed mount that
// requires Tailscale authentication (HTTPHandler.SvcAuth). It:
//
//   - intercepts the OIDC callback at svcAuthCallbackPath, exchanging the code
//     for a session token (over the Noise channel to control) and setting it as
//     a cookie;
//   - otherwise requires a valid session cookie, and if absent redirects the
//     browser to control's authorization endpoint;
//   - passes authenticated requests through to next.
//
// It only applies to Funnel traffic; tailnet-internal requests (where
// serveHTTPContext.Funnel is nil) are already authenticated and pass through.
func (b *LocalBackend) serveSvcAuthMiddleware(next http.Handler, auth tailcfg.StableVIPServiceID, lifetime time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sctx, ok := serveHTTPContextKey.ValueOk(r.Context())
		funnel := ok && sctx.Funnel != nil
		b.logf("svc-auth: req host=%q path=%q funnel=%v forSvc=%q", r.Host, r.URL.Path, funnel, sctx.ForVIPService)
		if !funnel {
			// Not Funnel traffic: already authenticated as a tailnet peer.
			next.ServeHTTP(w, r)
			return
		}

		svcID, err := b.svcAuthServiceID(sctx.ForVIPService, auth)
		if err != nil {
			b.logf("svc-auth: %v", err)
			http.Error(w, "service authentication misconfigured", http.StatusInternalServerError)
			return
		}

		if r.URL.Path == svcAuthCallbackPath {
			b.logf("svc-auth: handling callback")
			b.serveSvcAuthCallback(w, r, svcID, lifetime)
			return
		}

		if tok := svcAuthCookieValue(r); tok != "" {
			if _, err := b.verifySvcAuthToken(r.Context(), tok, svcID); err == nil {
				b.logf("svc-auth: valid cookie, passing through")
				next.ServeHTTP(w, r)
				return
			} else {
				b.logf("svc-auth: cookie present but invalid: %v", err)
			}
			// Fall through to re-authenticate on an invalid/expired token.
		}

		b.logf("svc-auth: no valid session, redirecting to login for svcID=%q", svcID)
		b.redirectToSvcAuthLogin(w, r, svcID)
	})
}

// svcAuthServiceID resolves the stable VIP service ID to scope tokens to. If the
// handler config carries one it is authoritative; otherwise it is looked up from
// the netmap by the service name the request arrived on.
func (b *LocalBackend) svcAuthServiceID(svcName tailcfg.ServiceName, configured tailcfg.StableVIPServiceID) (tailcfg.StableVIPServiceID, error) {
	if !configured.IsZero() {
		return configured, nil
	}
	if svcName == "" {
		return "", fmt.Errorf("svc-auth requires a Tailscale Service; mount is not served for a service")
	}
	nm := b.currentNode().NetMap()
	if nm == nil {
		return "", fmt.Errorf("no netmap")
	}
	sd, ok := nm.Services()[svcName]
	if !ok || sd.ID.IsZero() {
		return "", fmt.Errorf("no stable ID known for service %q", svcName)
	}
	return sd.ID, nil
}

// redirectToSvcAuthLogin sends the browser to control's OAuth authorization
// endpoint with the implicit svc-auth client_id. It stores a random state (and
// the original request target) in a short-lived cookie for the callback to
// verify.
func (b *LocalBackend) redirectToSvcAuthLogin(w http.ResponseWriter, r *http.Request, svcID tailcfg.StableVIPServiceID) {
	self := b.currentNode().Self()
	nm := b.currentNode().NetMap()
	if !self.Valid() || nm == nil {
		http.Error(w, "service authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	clientID := svcAuthClientID(nm.StableTailnetID(), self.StableID(), svcID)

	controlURL := b.svcAuthControlURL()
	if controlURL == "" {
		http.Error(w, "service authentication unavailable", http.StatusServiceUnavailable)
		return
	}

	state, err := svcAuthRandomState()
	if err != nil {
		http.Error(w, "service authentication unavailable", http.StatusInternalServerError)
		return
	}
	// Bind the state to the original request path so the callback can restore
	// it. The value is opaque to control.
	stateVal := state + ":" + r.URL.RequestURI()
	http.SetCookie(w, &http.Cookie{
		Name:     svcAuthStateCookieName,
		Value:    stateVal,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(10 * time.Minute / time.Second),
	})

	redirectURI := "https://" + r.Host + svcAuthCallbackPath

	u, err := url.Parse(strings.TrimRight(controlURL, "/") + svcAuthAuthorizePath)
	if err != nil {
		http.Error(w, "service authentication unavailable", http.StatusInternalServerError)
		return
	}
	q := u.Query()
	q.Set("client_id", clientID)
	q.Set("response_type", "code")
	q.Set("scope", "openid")
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	u.RawQuery = q.Encode()

	b.logf("svc-auth: 302 -> %s (client_id=%s redirect_uri=%s)", u.String(), clientID, redirectURI)
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// serveSvcAuthCallback handles svcAuthCallbackPath: it validates state, exchanges
// the authorization code for a session token over Noise, sets the session
// cookie, and redirects to the original request path.
func (b *LocalBackend) serveSvcAuthCallback(w http.ResponseWriter, r *http.Request, svcID tailcfg.StableVIPServiceID, lifetime time.Duration) {
	if errStr := r.URL.Query().Get("error"); errStr != "" {
		http.Error(w, "authentication denied", http.StatusForbidden)
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		http.Error(w, "missing code or state", http.StatusBadRequest)
		return
	}

	// Validate state against the cookie and recover the original path.
	c, err := r.Cookie(svcAuthStateCookieName)
	if err != nil {
		http.Error(w, "missing state", http.StatusBadRequest)
		return
	}
	wantState, origTarget, ok := strings.Cut(c.Value, ":")
	if !ok || wantState == "" || wantState != state {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	// Clear the state cookie.
	http.SetCookie(w, &http.Cookie{
		Name:     svcAuthStateCookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	self := b.currentNode().Self()
	nm := b.currentNode().NetMap()
	if !self.Valid() || nm == nil {
		http.Error(w, "service authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	clientID := svcAuthClientID(nm.StableTailnetID(), self.StableID(), svcID)
	redirectURI := "https://" + r.Host + svcAuthCallbackPath

	token, expiresIn, err := b.exchangeSvcAuthCode(r.Context(), code, clientID, redirectURI)
	if err != nil {
		b.logf("svc-auth: code exchange failed: %v", err)
		http.Error(w, "authentication failed", http.StatusBadGateway)
		return
	}

	// Confirm the minted token is valid and scoped to this service before
	// handing it to the browser.
	if _, err := b.verifySvcAuthToken(r.Context(), token, svcID); err != nil {
		b.logf("svc-auth: minted token failed verification: %v", err)
		http.Error(w, "authentication failed", http.StatusBadGateway)
		return
	}

	maxAge := expiresIn
	if maxAge <= 0 {
		maxAge = int(lifetime / time.Second)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     svcAuthCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})

	dest := origTarget
	if !strings.HasPrefix(dest, "/") {
		dest = "/"
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

// svcAuthTokenResponse mirrors control's /machine/svc-auth/token response body.
type svcAuthTokenResponse struct {
	SessionJWT       string `json:"session_jwt"`
	ExpiresInSeconds int    `json:"expires_in"`
}

// exchangeSvcAuthCode exchanges an authorization code for a session token by
// calling control's /machine/svc-auth/token endpoint over the Noise channel.
func (b *LocalBackend) exchangeSvcAuthCode(ctx context.Context, code, clientID, redirectURI string) (token string, expiresIn int, err error) {
	nodeKey := b.currentNode().Self().Key()
	body := map[string]any{
		"CapVersion":  tailcfg.CurrentCapabilityVersion,
		"NodeKey":     nodeKey,
		"Code":        code,
		"ClientID":    clientID,
		"RedirectURI": redirectURI,
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://unused/machine/svc-auth/token", strings.NewReader(string(buf)))
	if err != nil {
		return "", 0, err
	}
	resp, err := b.DoNoiseRequest(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("control returned %s: %s", resp.Status, strings.TrimSpace(string(rb)))
	}
	var tr svcAuthTokenResponse
	if err := json.Unmarshal(rb, &tr); err != nil {
		return "", 0, err
	}
	if tr.SessionJWT == "" {
		return "", 0, fmt.Errorf("empty session token")
	}
	return tr.SessionJWT, tr.ExpiresInSeconds, nil
}

// svcAuthClientID builds the implicit svc-auth client_id of the form
// "tid:<tailnet>-nid:<node>-sid:<service>".
func svcAuthClientID(tailnet tailcfg.StableTailnetID, node tailcfg.StableNodeID, svc tailcfg.StableVIPServiceID) string {
	return "tid:" + string(tailnet) + "-nid:" + string(node) + "-sid:" + string(svc)
}

// svcAuthCookieValue returns the session JWT from the request's cookie, or "".
func svcAuthCookieValue(r *http.Request) string {
	c, err := r.Cookie(svcAuthCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// svcAuthRandomState returns a URL-safe random state value.
func svcAuthRandomState() (string, error) {
	var b [24]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// svcAuthControlURL returns the control server base URL the node is using.
func (b *LocalBackend) svcAuthControlURL() string {
	prefs := b.pm.CurrentPrefs()
	if !prefs.Valid() {
		return ""
	}
	return prefs.ControlURLOrDefault(b.polc)
}

// svcAuthClaims are the service session token claims the node verifies.
type svcAuthClaims struct {
	jwt.Claims
	Tailnet string `json:"tailnet,omitempty"`
	User    string `json:"user,omitempty"`
	Nonce   string `json:"nonce,omitempty"`
}

// verifySvcAuthToken verifies a session JWT: its RS256 signature against
// control's published JWKS, its issuer against the node's control URL, its
// audience against svcID, and its time claims. It returns the validated claims.
func (b *LocalBackend) verifySvcAuthToken(ctx context.Context, token string, svcID tailcfg.StableVIPServiceID) (*svcAuthClaims, error) {
	controlURL := b.svcAuthControlURL()
	if controlURL == "" {
		return nil, fmt.Errorf("no control URL")
	}
	issuer := strings.TrimRight(controlURL, "/")

	sig, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}

	keys, err := b.svcAuthJWKS(ctx, issuer)
	if err != nil {
		return nil, err
	}

	var raw []byte
	var verified bool
	for _, sh := range sig.Signatures {
		kid := sh.Header.KeyID
		for _, k := range keys.Keys {
			if kid != "" && k.KeyID != "" && kid != k.KeyID {
				continue
			}
			if b, err := sig.Verify(k.Key); err == nil {
				raw = b
				verified = true
				break
			}
		}
		if verified {
			break
		}
	}
	if !verified {
		return nil, fmt.Errorf("no JWKS key verified the token signature")
	}

	var claims svcAuthClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, fmt.Errorf("decode claims: %w", err)
	}
	if err := claims.Validate(jwt.Expected{
		Issuer:      issuer,
		AnyAudience: jwt.Audience{string(svcID)},
		Time:        time.Now(),
	}); err != nil {
		return nil, fmt.Errorf("invalid claims: %w", err)
	}
	return &claims, nil
}

// svcAuthJWKSCache caches control's JWKS, refetched when a token references an
// unknown key ID.
type svcAuthJWKSCache struct {
	mu      sync.Mutex
	issuer  string
	keys    *jose.JSONWebKeySet
	fetched time.Time
}

// svcAuthJWKSMinRefresh bounds how often the JWKS is refetched.
const svcAuthJWKSMinRefresh = 1 * time.Minute

// svcAuthJWKS returns control's JWKS for issuer, fetching and caching it. It
// refetches at most once per svcAuthJWKSMinRefresh.
func (b *LocalBackend) svcAuthJWKS(ctx context.Context, issuer string) (*jose.JSONWebKeySet, error) {
	c := &b.svcAuthJWKSCacheVal
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys != nil && c.issuer == issuer && time.Since(c.fetched) < svcAuthJWKSMinRefresh {
		return c.keys, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS fetch returned %s", resp.Status)
	}
	var ks jose.JSONWebKeySet
	if err := json.NewDecoder(resp.Body).Decode(&ks); err != nil {
		return nil, err
	}
	c.issuer = issuer
	c.keys = &ks
	c.fetched = time.Now()
	return c.keys, nil
}
