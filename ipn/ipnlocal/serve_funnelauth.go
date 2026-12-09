// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_serve

package ipnlocal

// This file implements Authenticated Funnel: when the tailnet policy grants a
// node the "tailscale.com/funnel" app capability with "authenticated": true,
// HTTP(S) requests arriving over Funnel must carry a valid Tailscale ID token
// in a cookie. Browsers without one are sent through a standard OAuth
// authorization code flow (with PKCE) against control, using an OAuth client
// that control provisions for the Funnel endpoint. The node redeems the
// authorization code over its Noise channel to control, verifies the
// resulting ID token against control's JWKS, and stores it in a cookie.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/views"
	"tailscale.com/util/ctxkey"
)

const (
	// funnelAuthPathPrefix is the path prefix reserved on Authenticated Funnel
	// endpoints for authentication-related endpoints. Requests under this
	// prefix are never forwarded to the serve destination.
	funnelAuthPathPrefix = "/.tailscale/"

	// funnelAuthCallbackPath is the OAuth redirect_uri path.
	funnelAuthCallbackPath = "/.tailscale/funnel/oauth_callback"

	// funnelAuthLoginPath starts a fresh login, letting the user pick a
	// different account than the one they're logged in to control with.
	// Without it, a user denied by the endpoint's access policy would be
	// silently logged in as the same user again, since they previously
	// approved the OAuth app. Its optional "next" query parameter is the
	// path to return to after login.
	funnelAuthLoginPath = "/.tailscale/funnel/login"

	// funnelAuthLogoutPath ends the user's session with the Funnel endpoint
	// by clearing its auth cookie, and sends them to control to log in again.
	// Since the user previously approved the OAuth app, sending them back
	// into the site would silently log them in again, so it asks control to
	// force a fresh login (OIDC prompt=login). Its optional "next" query
	// parameter is the path to return to after login.
	funnelAuthLogoutPath = "/.tailscale/funnel/logout"

	// funnelAuthCookieName is the name of the cookie holding the user's ID
	// token, issued by control.
	funnelAuthCookieName = "tailscale-funnel-auth"

	// funnelAuthStateCookiePrefix is the name prefix of the short-lived
	// cookies holding the OAuth state, PKCE verifier and original request URI
	// across the authorization redirect. The full name is suffixed with a
	// prefix of the state value, so concurrent logins (e.g. in multiple tabs)
	// don't clobber each other.
	funnelAuthStateCookiePrefix = "tailscale-funnel-oauth-"

	// funnelAuthStateTTL is how long a browser has to complete login.
	funnelAuthStateTTL = 10 * time.Minute

	// funnelAuthLeeway is the clock-skew allowance for token time claims.
	funnelAuthLeeway = 1 * time.Minute
)

// funnelUserContextKey holds the verified *funnelAuthClaims of the user making
// an Authenticated Funnel request.
var funnelUserContextKey = ctxkey.New("ipnlocal.funnelUser", (*funnelAuthClaims)(nil))

// funnelAuthConfig is the Authenticated Funnel configuration of one Funnel
// endpoint (host).
type funnelAuthConfig struct {
	// Required is whether clients must authenticate.
	Required bool
	// Client is the OAuth client provisioned by control for the endpoint, or
	// nil if control hasn't provided one (yet).
	Client *tailcfg.FunnelOAuthClient
}

// funnelAuthConfigFromCaps returns the Authenticated Funnel configuration for
// Funnel endpoint host, given the self node's capabilities. If svc is
// non-empty, host serves that Tailscale Service rather than the node itself.
//
// It fails closed: if the [nodecap.FunnelApp] or [nodecap.FunnelServices]
// capability values can't be parsed, or svc is not in the latter,
// authentication is required.
func funnelAuthConfigFromCaps(caps views.MapSlice[nodecap.Cap, tailcfg.RawMessage], host string, svc tailcfg.ServiceName) funnelAuthConfig {
	var cfg funnelAuthConfig
	if svc != "" {
		cfg.Required = true
		svcs, err := tailcfg.UnmarshalNodeCapViewJSON[tailcfg.FunnelServiceConfig](caps, nodecap.FunnelServices)
		if err == nil {
			for _, s := range svcs {
				if s.Name == svc {
					cfg.Required = s.Authenticated
					break
				}
			}
		}
	} else {
		vals, err := tailcfg.UnmarshalNodeCapViewJSON[tailcfg.FunnelCapValue](caps, nodecap.FunnelApp)
		if err != nil {
			cfg.Required = true
		}
		for _, v := range vals {
			if v.Authenticated {
				cfg.Required = true
			}
		}
	}
	if !cfg.Required {
		return cfg
	}
	clients, _ := tailcfg.UnmarshalNodeCapViewJSON[tailcfg.FunnelOAuthClient](caps, nodecap.FunnelOAuth)
	host = normalizeFunnelHost(host)
	for _, c := range clients {
		if normalizeFunnelHost(c.Host) == host && c.Service == svc && c.ClientID != "" && c.Issuer != "" && c.AuthorizeURL != "" {
			cfg.Client = &c
			break
		}
	}
	return cfg
}

func normalizeFunnelHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// funnelAuthConfigForHost returns the Authenticated Funnel configuration for
// the Funnel endpoint host (serving Tailscale Service svc, if non-empty),
// based on the current netmap.
func (b *LocalBackend) funnelAuthConfigForHost(host string, svc tailcfg.ServiceName) funnelAuthConfig {
	self := b.currentNode().Self()
	if !self.Valid() {
		// Fail closed until we know better.
		return funnelAuthConfig{Required: true}
	}
	return funnelAuthConfigFromCaps(self.CapMap(), host, svc)
}

// funnelAuthRequired reports whether Funnel connections to host (serving
// Tailscale Service svc, if non-empty) must be authenticated. Only HTTP(S)
// handlers can authenticate users, so other handlers must reject such
// connections.
func (b *LocalBackend) funnelAuthRequired(host string, svc tailcfg.ServiceName) bool {
	return b.funnelAuthConfigForHost(host, svc).Required
}

// funnelServiceForHost returns the Tailscale Service that the node serves
// over Funnel at host, a MagicDNS name, or "" if host is not a Service
// configured in sc.
func (b *LocalBackend) funnelServiceForHost(sc ipn.ServeConfigView, host string) tailcfg.ServiceName {
	label, suffix, ok := strings.Cut(normalizeFunnelHost(host), ".")
	if !ok || !sc.Valid() {
		return ""
	}
	if suffix != normalizeFunnelHost(b.currentNode().NetMap().MagicDNSSuffix()) {
		return ""
	}
	svc := tailcfg.ServiceName("svc:" + label)
	if _, ok := sc.Services().GetOk(svc); !ok {
		return ""
	}
	return svc
}

// canFunnelService reports whether control allows the node to serve the
// Tailscale Service svc over Funnel.
func (b *LocalBackend) canFunnelService(svc tailcfg.ServiceName) bool {
	self := b.currentNode().Self()
	if !self.Valid() {
		return false
	}
	svcs, err := tailcfg.UnmarshalNodeCapViewJSON[tailcfg.FunnelServiceConfig](self.CapMap(), nodecap.FunnelServices)
	if err != nil {
		return false
	}
	for _, s := range svcs {
		if s.Name == svc {
			return true
		}
	}
	return false
}

// maybeAuthenticateFunnelRequest enforces Authenticated Funnel for r, which
// arrived over Funnel per sctx.
//
// If it returns handled, the response has been written and r must not be
// served further. Otherwise, it returns the request to continue serving with:
// for authenticated endpoints, the auth cookies are stripped from it and its
// context carries the verified user claims.
func (b *LocalBackend) maybeAuthenticateFunnelRequest(w http.ResponseWriter, r *http.Request, sctx *serveHTTPContext) (_ *http.Request, handled bool) {
	if sctx == nil || sctx.Funnel == nil {
		return r, false
	}
	host := normalizeFunnelHost(sctx.Funnel.Host)
	cfg := b.funnelAuthConfigForHost(host, sctx.ForVIPService)
	if !cfg.Required {
		return r, false
	}
	if cfg.Client == nil {
		b.logf("funnel-auth: authentication required for %q but control has not provided an OAuth client", host)
		http.Error(w, "Authenticated Funnel is not ready yet; try again shortly.", http.StatusServiceUnavailable)
		return r, true
	}

	redirectURI := funnelAuthRedirectURI(host, sctx.DestPort)
	if r.URL.Path == funnelAuthCallbackPath {
		b.serveFunnelAuthCallback(w, r, cfg.Client, redirectURI)
		return r, true
	}
	if r.URL.Path == funnelAuthLoginPath {
		// Drop the current session: the user explicitly asked to log in
		// again, possibly as someone else.
		clearFunnelAuthCookie(w)
		next := sanitizeFunnelReturnPath(r.URL.Query().Get("next"))
		b.redirectToFunnelAuthorize(w, r, cfg.Client, redirectURI, next, "login")
		return r, true
	}
	if r.URL.Path == funnelAuthLogoutPath {
		// Drop the current session and have control force the user to
		// re-authenticate, rather than silently logging them back in.
		clearFunnelAuthCookie(w)
		next := sanitizeFunnelReturnPath(r.URL.Query().Get("next"))
		b.redirectToFunnelAuthorize(w, r, cfg.Client, redirectURI, next, "login")
		return r, true
	}
	if strings.HasPrefix(r.URL.Path, funnelAuthPathPrefix) {
		http.NotFound(w, r)
		return r, true
	}

	if c, err := r.Cookie(funnelAuthCookieName); err == nil && c.Value != "" {
		claims, err := b.verifyFunnelIDToken(r.Context(), c.Value, cfg.Client)
		if err == nil {
			stripFunnelAuthCookies(r.Header)
			return r.WithContext(funnelUserContextKey.WithValue(r.Context(), claims)), false
		}
		// Expired or otherwise invalid: fall through to (re-)authenticate.
		// For a recently-approved app, control silently issues a new
		// authorization code if the user is still allowed in.
		if !errors.Is(err, errFunnelTokenExpired) {
			b.logf("funnel-auth: invalid token cookie for %q: %v", host, err)
		}
	}

	returnPath := "/"
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		returnPath = sanitizeFunnelReturnPath(r.URL.RequestURI())
	}
	b.redirectToFunnelAuthorize(w, r, cfg.Client, redirectURI, returnPath, "")
	return r, true
}

// funnelAuthRedirectURI returns the OAuth redirect_uri for the Funnel
// endpoint host:port.
func funnelAuthRedirectURI(host string, port uint16) string {
	hp := host
	if port != 0 && port != 443 {
		hp = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	return "https://" + hp + funnelAuthCallbackPath
}

// funnelAuthState is stored, JSON- and base64-encoded, in the state cookie.
type funnelAuthState struct {
	State    string `json:"s"`
	Verifier string `json:"v"`
	Return   string `json:"r"`
}

// redirectToFunnelAuthorize starts the OAuth authorization code flow by
// redirecting the browser to control's authorization endpoint. After login,
// the browser is sent to returnPath, a sanitized same-origin path.
//
// If prompt is non-empty, it's passed as the OIDC "prompt" parameter, such as
// "select_account" to have control ask the user to log in even if they're
// already logged in, or "login" to force the user to re-authenticate.
func (b *LocalBackend) redirectToFunnelAuthorize(w http.ResponseWriter, r *http.Request, client *tailcfg.FunnelOAuthClient, redirectURI, returnPath, prompt string) {
	st := funnelAuthState{
		State:    randBase64URL(24),
		Verifier: randBase64URL(32),
		Return:   returnPath,
	}
	stj, err := json.Marshal(st)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     funnelAuthStateCookieName(st.State),
		Value:    base64.RawURLEncoding.EncodeToString(stj),
		Path:     funnelAuthCallbackPath,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(funnelAuthStateTTL / time.Second),
	})

	u, err := url.Parse(client.AuthorizeURL)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	challenge := sha256.Sum256([]byte(st.Verifier))
	q := u.Query()
	q.Set("client_id", client.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid")
	q.Set("state", st.State)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	if prompt != "" {
		q.Set("prompt", prompt)
	}
	u.RawQuery = q.Encode()

	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func funnelAuthStateCookieName(state string) string {
	if len(state) > 12 {
		state = state[:12]
	}
	return funnelAuthStateCookiePrefix + state
}

// sanitizeFunnelReturnPath returns p if it's a safe same-origin path to
// redirect to after login, or "/" otherwise.
func sanitizeFunnelReturnPath(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") ||
		strings.HasPrefix(p, funnelAuthPathPrefix) {
		return "/"
	}
	return p
}

// serveFunnelAuthCallback handles the OAuth redirect back from control.
func (b *LocalBackend) serveFunnelAuthCallback(w http.ResponseWriter, r *http.Request, client *tailcfg.FunnelOAuthClient, redirectURI string) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	state := q.Get("state")

	var st funnelAuthState
	var stateOK bool
	if state != "" {
		name := funnelAuthStateCookieName(state)
		if c, err := r.Cookie(name); err == nil {
			if j, err := base64.RawURLEncoding.DecodeString(c.Value); err == nil {
				stateOK = json.Unmarshal(j, &st) == nil && st.State == state && st.Verifier != ""
			}
		}
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Path:     funnelAuthCallbackPath,
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})
	}

	// switchAccountURL starts a fresh login that lets the user pick another
	// account, returning to the page they originally requested.
	returnPath := "/"
	if stateOK {
		returnPath = sanitizeFunnelReturnPath(st.Return)
	}
	switchAccountURL := funnelAuthLoginPath + "?" + url.Values{"next": {returnPath}}.Encode()

	if e := q.Get("error"); e != "" {
		// Login was denied, either by the user or by the endpoint's access
		// policy. Drop any stale session so the next attempt starts fresh.
		clearFunnelAuthCookie(w)
		msg := "You are not allowed to access this site."
		if e == "access_denied" && q.Get("error_description") == "" {
			msg = "Access was denied."
		} else if d := q.Get("error_description"); d != "" {
			msg = d
		}
		writeFunnelAuthErrorPage(w, http.StatusForbidden, msg, switchAccountURL)
		return
	}
	if !stateOK {
		writeFunnelAuthErrorPage(w, http.StatusBadRequest, "Your login attempt expired or is invalid. Please try again.", switchAccountURL)
		return
	}
	code := q.Get("code")
	if code == "" {
		writeFunnelAuthErrorPage(w, http.StatusBadRequest, "Missing authorization code.", switchAccountURL)
		return
	}

	token, err := b.exchangeFunnelAuthCode(r.Context(), client.ClientID, code, redirectURI, st.Verifier)
	if denied, ok := errors.AsType[funnelAccessDeniedError](err); ok {
		// The user logged in, but the endpoint's access policy doesn't
		// allow them. Drop any session they had from before a policy change.
		// Since they approved the OAuth app before, retrying would silently
		// log them in as the same user again, so offer to switch accounts.
		clearFunnelAuthCookie(w)
		msg := denied.msg
		if msg == "" {
			msg = "You are not allowed to access this site."
		}
		writeFunnelAuthErrorPage(w, http.StatusForbidden, msg, switchAccountURL)
		return
	}
	if err != nil {
		b.logf("funnel-auth: code exchange for %q failed: %v", client.Host, err)
		writeFunnelAuthErrorPage(w, http.StatusBadGateway, "Login failed. Please try again.", switchAccountURL)
		return
	}
	if _, err := b.verifyFunnelIDToken(r.Context(), token, client); err != nil {
		b.logf("funnel-auth: token from control for %q failed verification: %v", client.Host, err)
		writeFunnelAuthErrorPage(w, http.StatusBadGateway, "Login failed. Please try again.", switchAccountURL)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     funnelAuthCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, sanitizeFunnelReturnPath(st.Return), http.StatusSeeOther)
}

func clearFunnelAuthCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     funnelAuthCookieName,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// writeFunnelAuthErrorPage writes an HTML error page with status code and
// message msg. If switchAccountURL is non-empty, the page links to it to log
// in with a different account.
func writeFunnelAuthErrorPage(w http.ResponseWriter, code int, msg, switchAccountURL string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tailscale Funnel</title></head>
<body style="font-family: sans-serif; max-width: 40em; margin: 4em auto; padding: 0 1em;">
<h1>%s</h1><p>%s</p><p><a href="%s">Log in again</a></p>
</body></html>
`, html.EscapeString(http.StatusText(code)), html.EscapeString(msg), html.EscapeString(switchAccountURL))
}

// exchangeFunnelAuthCode redeems an authorization code for an ID token via
// control's /machine/oauth/token endpoint over Noise.
func (b *LocalBackend) exchangeFunnelAuthCode(ctx context.Context, clientID, code, redirectURI, verifier string) (string, error) {
	if testHookExchangeFunnelAuthCode != nil {
		return testHookExchangeFunnelAuthCode(clientID, code, redirectURI, verifier)
	}
	self := b.currentNode().Self()
	if !self.Valid() {
		return "", errors.New("no self node")
	}
	reqBody, err := json.Marshal(tailcfg.FunnelOAuthTokenRequest{
		CapVersion:   tailcfg.CurrentCapabilityVersion,
		NodeKey:      self.Key(),
		ClientID:     clientID,
		Code:         code,
		RedirectURI:  redirectURI,
		CodeVerifier: verifier,
	})
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://unused/machine/oauth/token", bytes.NewReader(reqBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := b.DoNoiseRequest(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if res.StatusCode == http.StatusForbidden {
		var tr tailcfg.FunnelOAuthTokenResponse
		if json.Unmarshal(body, &tr) == nil && tr.AccessDenied {
			return "", funnelAccessDeniedError{msg: tr.Error}
		}
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("control returned %v: %s", res.Status, strings.TrimSpace(string(body)))
	}
	var tr tailcfg.FunnelOAuthTokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", err
	}
	if tr.IDToken == "" {
		return "", errors.New("empty id_token")
	}
	return tr.IDToken, nil
}

// funnelAccessDeniedError is returned by exchangeFunnelAuthCode when control
// refuses to issue a token because the endpoint's access policy doesn't allow
// the user who logged in.
type funnelAccessDeniedError struct {
	msg string // user-visible message from control, or empty
}

func (e funnelAccessDeniedError) Error() string {
	if e.msg == "" {
		return "access denied"
	}
	return "access denied: " + e.msg
}

// testHookExchangeFunnelAuthCode, if non-nil, replaces the Noise request to
// control in exchangeFunnelAuthCode.
var testHookExchangeFunnelAuthCode func(clientID, code, redirectURI, verifier string) (string, error)

// stripFunnelAuthCookies removes the Authenticated Funnel cookies from the
// Cookie header(s) in h, so they're never passed to the serve destination.
func stripFunnelAuthCookies(h http.Header) {
	vals := h.Values("Cookie")
	if len(vals) == 0 {
		return
	}
	var keep []string
	for _, v := range vals {
		for part := range strings.SplitSeq(v, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, _, _ := strings.Cut(part, "=")
			if name == funnelAuthCookieName || strings.HasPrefix(name, funnelAuthStateCookiePrefix) {
				continue
			}
			keep = append(keep, part)
		}
	}
	h.Del("Cookie")
	if len(keep) > 0 {
		h.Set("Cookie", strings.Join(keep, "; "))
	}
}

func randBase64URL(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// funnelAuthClaims are the ID token claims that the node uses.
type funnelAuthClaims struct {
	Issuer    string          `json:"iss"`
	Subject   string          `json:"sub"`
	Audience  json.RawMessage `json:"aud"` // string or []string
	Expiry    int64           `json:"exp"`
	NotBefore int64           `json:"nbf"`
	IssuedAt  int64           `json:"iat"`

	// Tailscale-specific claims.
	User    string `json:"user"`    // login name
	Name    string `json:"name"`    // display name
	Picture string `json:"picture"` // profile picture URL
	Tailnet string `json:"tailnet"` // stable tailnet ID
}

func (c *funnelAuthClaims) hasAudience(want string) bool {
	var one string
	if json.Unmarshal(c.Audience, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(c.Audience, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

var errFunnelTokenExpired = errors.New("token expired")

// verifyFunnelIDToken verifies an ID token issued by control for client:
// its RS256 signature against the issuer's JWKS, and its issuer, audience and
// time claims.
func (b *LocalBackend) verifyFunnelIDToken(ctx context.Context, token string, client *tailcfg.FunnelOAuthClient) (*funnelAuthClaims, error) {
	return verifyFunnelIDToken(ctx, token, client, time.Now(), func(ctx context.Context, kid string) (*rsa.PublicKey, error) {
		return funnelJWKS.key(ctx, b.funnelJWKSHTTPClient(), client.Issuer, kid)
	})
}

func verifyFunnelIDToken(ctx context.Context, token string, client *tailcfg.FunnelOAuthClient, now time.Time, keyFor func(ctx context.Context, kid string) (*rsa.PublicKey, error)) (*funnelAuthClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	hdrJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("malformed token header: %w", err)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return nil, fmt.Errorf("malformed token header: %w", err)
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported token algorithm %q", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("malformed token signature: %w", err)
	}
	pub, err := keyFor(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return nil, errors.New("invalid token signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("malformed token payload: %w", err)
	}
	var claims funnelAuthClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("malformed token claims: %w", err)
	}
	if claims.Issuer != client.Issuer {
		return nil, fmt.Errorf("unexpected issuer %q", claims.Issuer)
	}
	if !claims.hasAudience(client.ClientID) {
		return nil, errors.New("unexpected audience")
	}
	if claims.Subject == "" {
		return nil, errors.New("missing subject")
	}
	nowUnix := now.Unix()
	leeway := int64(funnelAuthLeeway / time.Second)
	if claims.Expiry == 0 || nowUnix > claims.Expiry+leeway {
		return nil, errFunnelTokenExpired
	}
	if claims.NotBefore != 0 && nowUnix+leeway < claims.NotBefore {
		return nil, errors.New("token not yet valid")
	}
	return &claims, nil
}

func (b *LocalBackend) funnelJWKSHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext:         b.Dialer().SystemDial,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
}

// funnelJWKS caches control's JWKS, per issuer.
var funnelJWKS jwksCache

const (
	// jwksMaxAge is how long fetched JWKS are used before refetching.
	jwksMaxAge = time.Hour
	// jwksMinRefetch bounds how often JWKS are refetched to look for an
	// unknown key ID.
	jwksMinRefetch = 30 * time.Second
)

type jwksCache struct {
	mu      sync.Mutex
	issuers map[string]*jwksEntry
}

type jwksEntry struct {
	fetched time.Time
	keys    map[string]*rsa.PublicKey // by kid
}

func (c *jwksCache) key(ctx context.Context, hc *http.Client, issuer, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.issuers[issuer]
	if e != nil {
		if k, ok := e.keys[kid]; ok && time.Since(e.fetched) < jwksMaxAge {
			return k, nil
		}
		if time.Since(e.fetched) < jwksMinRefetch {
			return nil, fmt.Errorf("unknown token key ID %q", kid)
		}
	}
	keys, err := fetchJWKS(ctx, hc, issuer)
	if err != nil {
		return nil, fmt.Errorf("fetching JWKS: %w", err)
	}
	if c.issuers == nil {
		c.issuers = make(map[string]*jwksEntry)
	}
	c.issuers[issuer] = &jwksEntry{fetched: time.Now(), keys: keys}
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown token key ID %q", kid)
}

func fetchJWKS(ctx context.Context, hc *http.Client, issuer string) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(issuer, "/")+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	res, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %v", res.Status)
	}
	return parseJWKS(io.LimitReader(res.Body, 1<<20))
}

func parseJWKS(r io.Reader) (map[string]*rsa.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(r).Decode(&set); err != nil {
		return nil, err
	}
	keys := make(map[string]*rsa.PublicKey)
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		var eInt int
		for _, b := range e {
			eInt = eInt<<8 | int(b)
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: eInt}
	}
	return keys, nil
}
