// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/store/mem"
	xacme "tailscale.com/tempfork/acme"
	"tailscale.com/tstest/acmetest"
	"tailscale.com/types/logger"
	"tailscale.com/util/httpm"
)

func newTestACMEClient(t *testing.T, s *acmetest.Server) *xacme.Client {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &xacme.Client{Key: key, DirectoryURL: s.DirectoryURL()}
}

// TestIssueACMECertSurfacesAuthorizationError checks that when the CA
// marks the authorization invalid, the error returned to the caller is
// the authorization's problem detail, not just the order's status.
// See tailscale/tailscale#21759.
func TestIssueACMECertSurfacesAuthorizationError(t *testing.T) {
	const domain = "example.com"
	const detail = `Incorrect TXT record "abc" (and 29 more) found at _acme-challenge.example.com`
	s := acmetest.Start(t)
	s.ChallengeType = "tls-alpn-01"
	s.Validate = func(identifier, challengeType string) error { return errors.New(detail) }

	e := &extension{logf: t.Logf}
	var logged atomic.Bool
	logf := func(format string, args ...any) {
		if strings.Contains(fmt.Sprintf(format, args...), "WaitAuthorization") {
			logged.Store(true)
		}
		t.Logf(format, args...)
	}
	_, err := e.issueACMECert(context.Background(), nil, newTestACMEClient(t, s), acmeCertIssueArgs{
		cs:            certStateStore{StateStore: new(mem.Store)},
		logf:          logf,
		domain:        domain,
		challengeType: acmeChallengeTLSALPN01,
	})
	if err == nil {
		t.Fatal("issueACMECert succeeded; want an authorization error")
	}
	var ae *xacme.AuthorizationError
	if !errors.As(err, &ae) {
		t.Fatalf("error is %T, want *acme.AuthorizationError: %v", err, err)
	}
	if !strings.Contains(err.Error(), detail) {
		t.Errorf("error does not carry the CA's challenge detail:\n got: %v\nwant substring: %s", err, detail)
	}
	if !strings.Contains(err.Error(), domain) {
		t.Errorf("error does not name the identifier %q: %v", domain, err)
	}
	// The first order is ID 1; see [acmetest.Server.Requests].
	if n := s.Requests("/order/1"); n != 0 {
		t.Errorf("order was polled %d times; the authorization error should be reported before WaitOrder", n)
	}
	if !logged.Load() {
		t.Error("the WaitAuthorization failure was not logged")
	}
}

// TestIssueACMECertValidAuthorization checks that waiting on the
// authorizations does not disturb the happy path: a valid authorization
// leads to a finalized order and a stored certificate.
func TestIssueACMECertValidAuthorization(t *testing.T) {
	const domain = "example.com"
	s := acmetest.Start(t)
	s.ChallengeType = "tls-alpn-01"

	e := &extension{logf: t.Logf}
	roots := x509.NewCertPool()
	roots.AddCert(s.Root())
	cs := certStateStore{StateStore: new(mem.Store), testRoots: roots}
	pair, err := e.issueACMECert(context.Background(), nil, newTestACMEClient(t, s), acmeCertIssueArgs{
		cs:            cs,
		logf:          logger.Logf(t.Logf),
		domain:        domain,
		challengeType: acmeChallengeTLSALPN01,
	})
	if err != nil {
		t.Fatalf("issueACMECert: %v", err)
	}
	if pair == nil || len(pair.CertPEM) == 0 || len(pair.KeyPEM) == 0 {
		t.Fatalf("issueACMECert returned an incomplete pair: %+v", pair)
	}
	// The first order is ID 1 and its authorization ID 2.
	if n := s.Requests("/authz/2"); n < 2 {
		t.Errorf("authorization was fetched %d times; want the initial fetch plus at least one WaitAuthorization poll", n)
	}
	if _, err := cs.Read(domain, time.Now()); err != nil {
		t.Errorf("stored certificate does not read back: %v", err)
	}

	tlsCert, err := tls.X509KeyPair(pair.CertPEM, pair.KeyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	ecPriv, ok := tlsCert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("private key type = %T, want *ecdsa.PrivateKey", tlsCert.PrivateKey)
	}
	if ecPriv.Curve != elliptic.P384() {
		t.Errorf("private key curve = %s, want P-384", ecPriv.Curve.Params().Name)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	ecPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("leaf public key type = %T, want *ecdsa.PublicKey", leaf.PublicKey)
	}
	if ecPub.Curve != elliptic.P384() {
		t.Errorf("leaf public key curve = %s, want P-384", ecPub.Curve.Params().Name)
	}
}

// TestIssueACMECertRetriesWithoutReplaces checks that a renewal order the
// CA rejects for its ARI "replaces" field is retried once without it, and
// that the cert from the retried order is stored.
// See tailscale/tailscale#22042.
func TestIssueACMECertRetriesWithoutReplaces(t *testing.T) {
	const domain = "example.com"
	prev := &x509.Certificate{AuthorityKeyId: []byte{1, 2, 3}, SerialNumber: big.NewInt(42)}
	tests := []struct {
		name         string
		replaces     *x509.Certificate
		rejectCode   int    // if non-zero, status for orders naming "replaces"
		rejectType   string // ACME problem type for rejected orders
		rejectPlain  bool   // also reject orders that don't name "replaces"
		wantErr      string // "replaces=<bool>" detail of the rejected order whose error is returned, or "" for success
		wantReplaces []bool // whether each new order request named "replaces"
	}{
		{
			name:         "no_previous_cert",
			wantReplaces: []bool{false},
		},
		{
			name:         "replaces_accepted",
			replaces:     prev,
			wantReplaces: []bool{true},
		},
		{
			name:         "account_mismatch_retries_without_replaces",
			replaces:     prev,
			rejectCode:   http.StatusForbidden,
			rejectType:   "unauthorized",
			wantReplaces: []bool{true, false},
		},
		{
			name:         "already_replaced_retries_without_replaces",
			replaces:     prev,
			rejectCode:   http.StatusConflict,
			rejectType:   "alreadyReplaced",
			wantReplaces: []bool{true, false},
		},
		{
			name:         "plain_order_rejected_too",
			replaces:     prev,
			rejectCode:   http.StatusBadRequest,
			rejectType:   "rejectedIdentifier",
			rejectPlain:  true,
			wantErr:      "replaces=false",
			wantReplaces: []bool{true, false},
		},
		{
			name:         "rate_limited_not_retried",
			replaces:     prev,
			rejectCode:   http.StatusTooManyRequests,
			rejectType:   "rateLimited",
			wantErr:      "replaces=true",
			wantReplaces: []bool{true},
		},
		{
			name:         "server_error_not_retried",
			replaces:     prev,
			rejectCode:   http.StatusInternalServerError,
			rejectType:   "serverInternal",
			wantErr:      "replaces=true",
			wantReplaces: []bool{true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu          sync.Mutex
				gotReplaces []bool
				s           *acmetest.Server
			)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/new-order" {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Errorf("reading new-order request: %v", err)
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
					var jws struct {
						Payload string `json:"payload"`
					}
					if err := json.Unmarshal(body, &jws); err != nil {
						t.Errorf("decoding JWS: %v", err)
					}
					payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
					if err != nil {
						t.Errorf("decoding JWS payload: %v", err)
					}
					var req struct {
						Replaces string `json:"replaces"`
					}
					if err := json.Unmarshal(payload, &req); err != nil {
						t.Errorf("decoding order: %v", err)
					}
					named := req.Replaces != ""
					mu.Lock()
					gotReplaces = append(gotReplaces, named)
					mu.Unlock()
					if tt.rejectCode != 0 && (named || tt.rejectPlain) {
						w.Header().Set("Content-Type", "application/problem+json")
						w.WriteHeader(tt.rejectCode)
						fmt.Fprintf(w, `{"type":"urn:ietf:params:acme:error:%s","detail":"replaces=%v"}`, tt.rejectType, named)
						return
					}
				}
				s.ServeHTTP(w, r)
			}))
			t.Cleanup(ts.Close)
			s = acmetest.New(ts.URL)
			s.ChallengeType = "tls-alpn-01"

			ac := newTestACMEClient(t, s)
			// Return rate limits and server errors straight away.
			ac.RetryBackoff = func(int, *http.Request, *http.Response) time.Duration { return 0 }
			roots := x509.NewCertPool()
			roots.AddCert(s.Root())
			cs := certStateStore{StateStore: new(mem.Store), testRoots: roots}
			e := &extension{logf: t.Logf}
			_, err := e.issueACMECert(t.Context(), nil, ac, acmeCertIssueArgs{
				cs:            cs,
				logf:          t.Logf,
				domain:        domain,
				replaces:      tt.replaces,
				challengeType: acmeChallengeTLSALPN01,
			})
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("issueACMECert: %v", err)
				}
				if _, err := cs.Read(domain, time.Now()); err != nil {
					t.Errorf("stored certificate does not read back: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("issueACMECert error = %v, want it to contain %q", err, tt.wantErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(gotReplaces, tt.wantReplaces) {
				t.Errorf("new order requests naming replaces = %v, want %v", gotReplaces, tt.wantReplaces)
			}
		})
	}
}

type failingWriteACMEKeyStore struct {
	certStore
	writeErr error
}

func (s failingWriteACMEKeyStore) WriteACMEKey([]byte) error {
	return s.writeErr
}

// testRolloverACMEServer is a minimal ACME server that tracks the single
// registered account key and validates RFC 8555 §7.3.5 key-change requests.
type testRolloverACMEServer struct {
	t            *testing.T
	ts           *httptest.Server
	advertiseKC  bool
	keyChangeErr int // if non-zero, HTTP status returned by /key-change

	mu              sync.Mutex
	accountKey      *ecdsa.PublicKey // currently registered key
	keyChangeCalls  int
	newAccountCalls int
}

func newTestRolloverACMEServer(t *testing.T, initialKey *ecdsa.PublicKey, advertiseKC bool) *testRolloverACMEServer {
	t.Helper()
	srv := &testRolloverACMEServer{
		t:           t,
		advertiseKC: advertiseKC,
		accountKey:  initialKey,
	}
	srv.ts = httptest.NewServer(http.HandlerFunc(srv.serveHTTP))
	t.Cleanup(srv.ts.Close)
	return srv
}

func (s *testRolloverACMEServer) directoryURL() string { return s.ts.URL + "/directory" }

func (s *testRolloverACMEServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", "test-nonce")
	switch {
	case r.Method == httpm.GET && r.URL.Path == "/directory":
		dir := map[string]string{
			"newNonce":   s.ts.URL + "/new-nonce",
			"newAccount": s.ts.URL + "/new-account",
			"newOrder":   s.ts.URL + "/new-order",
		}
		if s.advertiseKC {
			dir["keyChange"] = s.ts.URL + "/key-change"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(dir)
	case (r.Method == httpm.HEAD || r.Method == httpm.GET) && r.URL.Path == "/new-nonce":
		w.WriteHeader(http.StatusOK)
	case r.Method == httpm.POST && r.URL.Path == "/new-account":
		s.serveNewAccount(w, r)
	case r.Method == httpm.POST && r.URL.Path == "/key-change":
		s.serveKeyChange(w, r)
	default:
		http.NotFound(w, r)
	}
}

type rawJWS struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type jwsProtectedHeader struct {
	Alg   string          `json:"alg"`
	KID   string          `json:"kid"`
	JWK   json.RawMessage `json:"jwk"`
	Nonce string          `json:"nonce"`
	URL   string          `json:"url"`
}

func parseECJWK(raw []byte) (*ecdsa.PublicKey, error) {
	var jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, err
	}
	if jwk.Kty != "EC" {
		return nil, fmt.Errorf("unexpected kty %q", jwk.Kty)
	}
	var curve elliptic.Curve
	switch jwk.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	default:
		return nil, fmt.Errorf("unsupported curve %q", jwk.Crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, err
	}
	yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}, nil
}

func verifyECJWS(msg rawJWS, pub *ecdsa.PublicKey, alg string) error {
	var digest []byte
	var coordLen int
	switch alg {
	case "ES256":
		if pub.Curve != elliptic.P256() {
			return fmt.Errorf("ES256 with curve %s", pub.Curve.Params().Name)
		}
		sum := sha256.Sum256([]byte(msg.Protected + "." + msg.Payload))
		digest = sum[:]
		coordLen = 32
	case "ES384":
		if pub.Curve != elliptic.P384() {
			return fmt.Errorf("ES384 with curve %s", pub.Curve.Params().Name)
		}
		sum := sha512.Sum384([]byte(msg.Protected + "." + msg.Payload))
		digest = sum[:]
		coordLen = 48
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(msg.Signature)
	if err != nil {
		return err
	}
	if len(sig) != coordLen*2 {
		return fmt.Errorf("signature length = %d, want %d", len(sig), coordLen*2)
	}
	r := new(big.Int).SetBytes(sig[:coordLen])
	s := new(big.Int).SetBytes(sig[coordLen:])
	if !ecdsa.Verify(pub, digest, r, s) {
		return errors.New("ECDSA signature verification failed")
	}
	return nil
}

func (s *testRolloverACMEServer) serveNewAccount(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var msg rawJWS
	if err := json.Unmarshal(body, &msg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	phBytes, err := base64.RawURLEncoding.DecodeString(msg.Protected)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var ph jwsProtectedHeader
	if err := json.Unmarshal(phBytes, &ph); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pub, err := parseECJWK(ph.JWK)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := verifyECJWS(msg, pub, ph.Alg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(msg.Payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req struct {
		OnlyReturnExisting bool `json:"onlyReturnExisting"`
	}
	if err := json.Unmarshal(payloadBytes, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.newAccountCalls++
	if s.accountKey == nil || !s.accountKey.Equal(pub) {
		if req.OnlyReturnExisting {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"no account for key"}`))
			return
		}
		s.accountKey = pub
		w.Header().Set("Location", s.ts.URL+"/account/1")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"status":"valid"}`))
		return
	}
	w.Header().Set("Location", s.ts.URL+"/account/1")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"valid"}`))
}

func (s *testRolloverACMEServer) serveKeyChange(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyChangeCalls++
	if s.keyChangeErr != 0 {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(s.keyChangeErr)
		w.Write([]byte(`{"type":"urn:ietf:params:acme:error:serverInternal","detail":"keyChange failed"}`))
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var outer rawJWS
	if err := json.Unmarshal(body, &outer); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	outerPHBytes, err := base64.RawURLEncoding.DecodeString(outer.Protected)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var outerPH jwsProtectedHeader
	if err := json.Unmarshal(outerPHBytes, &outerPH); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	wantURL := s.ts.URL + "/key-change"
	wantAcct := s.ts.URL + "/account/1"
	if outerPH.URL != wantURL || outerPH.KID != wantAcct || outerPH.Nonce == "" {
		http.Error(w, fmt.Sprintf("invalid outer protected header: %+v", outerPH), http.StatusBadRequest)
		return
	}
	if err := verifyECJWS(outer, s.accountKey, outerPH.Alg); err != nil {
		http.Error(w, fmt.Sprintf("outer JWS verify: %v", err), http.StatusBadRequest)
		return
	}

	innerBytes, err := base64.RawURLEncoding.DecodeString(outer.Payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var inner rawJWS
	if err := json.Unmarshal(innerBytes, &inner); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	innerPHBytes, err := base64.RawURLEncoding.DecodeString(inner.Protected)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var innerPH jwsProtectedHeader
	if err := json.Unmarshal(innerPHBytes, &innerPH); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if innerPH.URL != wantURL || innerPH.Nonce != "" || innerPH.KID != "" {
		http.Error(w, fmt.Sprintf("invalid inner protected header: %+v", innerPH), http.StatusBadRequest)
		return
	}
	newPub, err := parseECJWK(innerPH.JWK)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := verifyECJWS(inner, newPub, innerPH.Alg); err != nil {
		http.Error(w, fmt.Sprintf("inner JWS verify: %v", err), http.StatusBadRequest)
		return
	}

	innerPayloadBytes, err := base64.RawURLEncoding.DecodeString(inner.Payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var rollover struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err := json.Unmarshal(innerPayloadBytes, &rollover); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if rollover.Account != wantAcct {
		http.Error(w, fmt.Sprintf("rollover account = %q, want %q", rollover.Account, wantAcct), http.StatusBadRequest)
		return
	}
	oldPub, err := parseECJWK(rollover.OldKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !oldPub.Equal(s.accountKey) {
		http.Error(w, "rollover oldKey does not match registered account key", http.StatusBadRequest)
		return
	}

	s.accountKey = newPub
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(`{"status":"valid"}`))
}

func writeTestAccountKey(t *testing.T, cs certStore, key *ecdsa.PrivateKey) {
	t.Helper()
	var buf bytes.Buffer
	if err := encodeECDSAKey(&buf, key); err != nil {
		t.Fatalf("encodeECDSAKey: %v", err)
	}
	if err := cs.WriteACMEKey(buf.Bytes()); err != nil {
		t.Fatalf("WriteACMEKey: %v", err)
	}
}

func TestEnsureAccount_RotatesP256KeyToP384(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestRolloverACMEServer(t, &oldKey.PublicKey, true)
	cs := certStateStore{StateStore: new(mem.Store)}
	writeTestAccountKey(t, cs, oldKey)

	e := &extension{logf: t.Logf}
	ac := &xacme.Client{
		Key:          oldKey,
		DirectoryURL: srv.directoryURL(),
		RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 0 },
	}
	a, err := e.ensureAccount(t.Context(), cs, ac, t.Logf, func(any) {})
	if err != nil {
		t.Fatalf("ensureAccount: %v", err)
	}
	if a.Status != xacme.StatusValid {
		t.Fatalf("account status = %q, want valid", a.Status)
	}

	gotClientKey, ok := ac.Key.(*ecdsa.PrivateKey)
	if !ok || gotClientKey.Curve != elliptic.P384() {
		t.Fatalf("ac.Key = %T (curve=%v), want ECDSA P-384", ac.Key, gotClientKey)
	}
	stored, err := readACMEKey(cs)
	if err != nil {
		t.Fatalf("readACMEKey: %v", err)
	}
	storedEC, ok := stored.(*ecdsa.PrivateKey)
	if !ok || !storedEC.Equal(gotClientKey) {
		t.Fatalf("persisted key does not match rotated client key")
	}
	srv.mu.Lock()
	kcCalls := srv.keyChangeCalls
	srvKey := srv.accountKey
	srv.mu.Unlock()
	if kcCalls != 1 {
		t.Errorf("keyChange calls = %d, want 1", kcCalls)
	}
	if !srvKey.Equal(&gotClientKey.PublicKey) {
		t.Errorf("server account key does not match rotated P-384 key")
	}

	// A subsequent ensureAccount with the persisted P-384 key must not rotate again.
	ac2 := &xacme.Client{Key: stored, DirectoryURL: srv.directoryURL()}
	if _, err := e.ensureAccount(t.Context(), cs, ac2, t.Logf, func(any) {}); err != nil {
		t.Fatalf("second ensureAccount: %v", err)
	}
	srv.mu.Lock()
	kcCalls = srv.keyChangeCalls
	srv.mu.Unlock()
	if kcCalls != 1 {
		t.Errorf("keyChange calls after second ensureAccount = %d, want 1", kcCalls)
	}
}

func TestEnsureAccount_SkipsRotationWithoutKeyChangeURL(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestRolloverACMEServer(t, &oldKey.PublicKey, false)
	cs := certStateStore{StateStore: new(mem.Store)}
	writeTestAccountKey(t, cs, oldKey)

	e := &extension{logf: t.Logf}
	ac := &xacme.Client{Key: oldKey, DirectoryURL: srv.directoryURL()}
	if _, err := e.ensureAccount(t.Context(), cs, ac, t.Logf, func(any) {}); err != nil {
		t.Fatalf("ensureAccount: %v", err)
	}
	if gotEC, ok := ac.Key.(*ecdsa.PrivateKey); !ok || !gotEC.Equal(oldKey) {
		t.Errorf("ac.Key changed despite CA not advertising keyChange")
	}
	stored, err := readACMEKey(cs)
	if err != nil {
		t.Fatalf("readACMEKey: %v", err)
	}
	if storedEC, ok := stored.(*ecdsa.PrivateKey); !ok || !storedEC.Equal(oldKey) {
		t.Errorf("stored key changed despite CA not advertising keyChange")
	}
}

func TestEnsureAccount_RolloverFailureIsNonFatal(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestRolloverACMEServer(t, &oldKey.PublicKey, true)
	srv.keyChangeErr = http.StatusInternalServerError
	cs := certStateStore{StateStore: new(mem.Store)}
	writeTestAccountKey(t, cs, oldKey)

	e := &extension{logf: t.Logf}
	ac := &xacme.Client{
		Key:          oldKey,
		DirectoryURL: srv.directoryURL(),
		RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 0 },
	}
	if _, err := e.ensureAccount(t.Context(), cs, ac, t.Logf, func(any) {}); err != nil {
		t.Fatalf("ensureAccount failed on rollover error: %v", err)
	}
	if gotEC, ok := ac.Key.(*ecdsa.PrivateKey); !ok || !gotEC.Equal(oldKey) {
		t.Errorf("ac.Key changed after failed rollover")
	}
	stored, err := readACMEKey(cs)
	if err != nil {
		t.Fatalf("readACMEKey: %v", err)
	}
	if storedEC, ok := stored.(*ecdsa.PrivateKey); !ok || !storedEC.Equal(oldKey) {
		t.Errorf("stored key changed after failed rollover")
	}
}

func TestEnsureAccount_RolloverPersistFailureReturnsError(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestRolloverACMEServer(t, &oldKey.PublicKey, true)
	baseCS := certStateStore{StateStore: new(mem.Store)}
	writeTestAccountKey(t, baseCS, oldKey)
	cs := failingWriteACMEKeyStore{certStore: baseCS, writeErr: errors.New("disk full")}

	e := &extension{logf: t.Logf}
	ac := &xacme.Client{Key: oldKey, DirectoryURL: srv.directoryURL()}
	_, err = e.ensureAccount(t.Context(), cs, ac, t.Logf, func(any) {})
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("ensureAccount err = %v, want error containing %q", err, "disk full")
	}
}

// TestIssueACMECertSkipsValidAuthorization verifies that when an order reuses
// an already-valid authorization (whose Challenges list only contains the
// completed dns-01 challenge), tls-alpn-01 issuance skips challenge fulfillment
// and succeeds instead of failing with "tls-alpn-01 challenge not offered".
func TestIssueACMECertSkipsValidAuthorization(t *testing.T) {
	const domain = "example.com"
	var (
		s              *acmetest.Server
		clientChalReqs atomic.Int64
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/challenge/") {
			clientChalReqs.Add(1)
		}
		s.ServeHTTP(w, r)
		if r.URL.Path == "/new-order" {
			// Pre-validate the order's authorization (ID 2, challenge ID 3)
			// to simulate a cached dns-01 authorization from an earlier order.
			req := httptest.NewRequest(httpm.POST, "/challenge/3", strings.NewReader("{}"))
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("pre-validating challenge 3: status %d: %s", rec.Code, rec.Body.String())
			}
		}
	}))
	t.Cleanup(ts.Close)
	s = acmetest.New(ts.URL)
	s.ChallengeType = "dns-01"
	s.Validate = func(string, string) error { return nil }

	e := &extension{logf: t.Logf}
	roots := x509.NewCertPool()
	roots.AddCert(s.Root())
	cs := certStateStore{StateStore: new(mem.Store), testRoots: roots}
	pair, err := e.issueACMECert(t.Context(), nil, newTestACMEClient(t, s), acmeCertIssueArgs{
		cs:            cs,
		logf:          t.Logf,
		domain:        domain,
		challengeType: acmeChallengeTLSALPN01,
	})
	if err != nil {
		t.Fatalf("issueACMECert: %v", err)
	}
	if pair == nil || len(pair.CertPEM) == 0 || len(pair.KeyPEM) == 0 {
		t.Fatalf("issueACMECert returned incomplete pair: %+v", pair)
	}
	if n := clientChalReqs.Load(); n != 0 {
		t.Errorf("client posted to /challenge/ %d times; want 0 for already-valid authorization", n)
	}
}

func TestEnsureAccount_ConcurrentP256RolloverRotatesOnce(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestRolloverACMEServer(t, &oldKey.PublicKey, true)
	cs := certStateStore{StateStore: new(mem.Store)}
	writeTestAccountKey(t, cs, oldKey)

	e := &extension{logf: t.Logf}
	const n = 4
	clients := make([]*xacme.Client, n)
	for i := range clients {
		clients[i] = &xacme.Client{
			Key:          oldKey,
			DirectoryURL: srv.directoryURL(),
			RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 0 },
		}
	}

	var start sync.WaitGroup
	start.Add(1)
	errs := make(chan error, n)
	for _, ac := range clients {
		go func() {
			start.Wait()
			_, err := e.ensureAccount(t.Context(), cs, ac, t.Logf, func(any) {})
			errs <- err
		}()
	}
	start.Done()

	for range n {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent ensureAccount: %v", err)
		}
	}

	srv.mu.Lock()
	kcCalls := srv.keyChangeCalls
	srvKey := srv.accountKey
	srv.mu.Unlock()
	if kcCalls != 1 {
		t.Errorf("keyChange calls = %d, want 1", kcCalls)
	}
	stored, err := readACMEKey(cs)
	if err != nil {
		t.Fatalf("readACMEKey: %v", err)
	}
	storedEC, ok := stored.(*ecdsa.PrivateKey)
	if !ok || storedEC.Curve != elliptic.P384() {
		t.Fatalf("stored key = %T, want ECDSA P-384", stored)
	}
	if !srvKey.Equal(&storedEC.PublicKey) {
		t.Errorf("server key does not match stored rotated key")
	}
	for i, ac := range clients {
		gotEC, ok := ac.Key.(*ecdsa.PrivateKey)
		if !ok || !gotEC.Equal(storedEC) {
			t.Errorf("client %d key does not match stored rotated key", i)
		}
	}
}

// dynamicACMEKeyStore lets a test swap the stored ACME account key dynamically
// on each read (simulating another pod updating a shared Kubernetes Secret).
type dynamicACMEKeyStore struct {
	certStore
	onRead func()
}

func (s *dynamicACMEKeyStore) ACMEKey() ([]byte, error) {
	if s.onRead != nil {
		s.onRead()
	}
	return s.certStore.ACMEKey()
}

func TestEnsureAccount_AdoptsKeyRotatedByPeerOnErrNoAccount(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Server already has peerKey (another pod just completed keyChange).
	srv := newTestRolloverACMEServer(t, &peerKey.PublicKey, true)
	baseCS := certStateStore{StateStore: new(mem.Store)}
	writeTestAccountKey(t, baseCS, oldKey)

	// First read (pre-GetReg) still sees oldKey; second read (after GetReg
	// returns ErrNoAccount) sees peerKey written to the shared Secret.
	var reads atomic.Int32
	cs := &dynamicACMEKeyStore{
		certStore: baseCS,
		onRead: func() {
			if reads.Add(1) == 2 {
				writeTestAccountKey(t, baseCS, peerKey)
			}
		},
	}

	e := &extension{logf: t.Logf}
	ac := &xacme.Client{
		Key:          oldKey,
		DirectoryURL: srv.directoryURL(),
		RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 0 },
	}
	a, err := e.ensureAccount(t.Context(), cs, ac, t.Logf, func(any) {})
	if err != nil {
		t.Fatalf("ensureAccount: %v", err)
	}
	if a.Status != xacme.StatusValid {
		t.Fatalf("account status = %q, want valid", a.Status)
	}
	gotEC, ok := ac.Key.(*ecdsa.PrivateKey)
	if !ok || !gotEC.Equal(peerKey) {
		t.Fatalf("ac.Key did not adopt peer's rotated P-384 key")
	}
	srv.mu.Lock()
	kcCalls := srv.keyChangeCalls
	srvKey := srv.accountKey
	srv.mu.Unlock()
	if kcCalls != 0 {
		t.Errorf("keyChange calls = %d, want 0", kcCalls)
	}
	if !srvKey.Equal(&peerKey.PublicKey) {
		t.Errorf("server account key changed unexpectedly")
	}
}

func TestEnsureAccount_AdoptsKeyRotatedByPeerOnRolloverFailure(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTestRolloverACMEServer(t, &oldKey.PublicKey, true)
	srv.keyChangeErr = http.StatusBadRequest
	baseCS := certStateStore{StateStore: new(mem.Store)}
	writeTestAccountKey(t, baseCS, oldKey)

	// First read (pre-GetReg) sees oldKey; second read (after keyChange fails)
	// sees peerKey written by the peer pod that won the rollover race.
	var reads atomic.Int32
	cs := &dynamicACMEKeyStore{
		certStore: baseCS,
		onRead: func() {
			if reads.Add(1) == 2 {
				writeTestAccountKey(t, baseCS, peerKey)
			}
		},
	}

	e := &extension{logf: t.Logf}
	ac := &xacme.Client{
		Key:          oldKey,
		DirectoryURL: srv.directoryURL(),
		RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 0 },
	}
	if _, err := e.ensureAccount(t.Context(), cs, ac, t.Logf, func(any) {}); err != nil {
		t.Fatalf("ensureAccount: %v", err)
	}
	gotEC, ok := ac.Key.(*ecdsa.PrivateKey)
	if !ok || !gotEC.Equal(peerKey) {
		t.Fatalf("ac.Key did not adopt peer's rotated P-384 key after rollover failure")
	}
}

// dns01TestEnv wires an extension and an acmetest server for a dns-01
// issuance: SetDNS writes into a map the server validates against, and
// both the publish and the Accept are timestamped.
type dns01TestEnv struct {
	e      *extension
	s      *acmetest.Server
	logs   []string
	logsMu sync.Mutex

	mu        sync.Mutex
	records   map[string][]string
	published []time.Time
	accepted  []time.Time
}

func newDNS01TestEnv(t *testing.T, settle time.Duration) *dns01TestEnv {
	t.Helper()
	env := &dns01TestEnv{records: map[string][]string{}}
	env.s = acmetest.Start(t)
	env.s.LookupTXT = func(name string) []string {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.records[strings.TrimSuffix(name, ".")]
	}
	env.s.Validate = func(identifier, challengeType string) error {
		env.mu.Lock()
		defer env.mu.Unlock()
		env.accepted = append(env.accepted, time.Now())
		name := "_acme-challenge." + strings.TrimPrefix(identifier, "*.")
		if len(env.records[name]) == 0 {
			return errors.New("No TXT record found at " + name)
		}
		return nil
	}
	env.e = &extension{
		logf:      t.Logf,
		dnsSettle: settle,
		setDNS: func(ctx context.Context, b *ipnlocal.LocalBackend, name, value string) error {
			env.mu.Lock()
			defer env.mu.Unlock()
			env.records[name] = append(env.records[name], value)
			env.published = append(env.published, time.Now())
			return nil
		},
		lookupTXT: func(ctx context.Context, name string) ([]string, error) { return nil, nil },
	}
	return env
}

func (env *dns01TestEnv) logf(format string, args ...any) {
	env.logsMu.Lock()
	env.logs = append(env.logs, fmt.Sprintf(format, args...))
	env.logsMu.Unlock()
}

func (env *dns01TestEnv) settleLogs() int {
	env.logsMu.Lock()
	defer env.logsMu.Unlock()
	n := 0
	for _, line := range env.logs {
		if strings.Contains(line, "for the DNS record to propagate") {
			n++
		}
	}
	return n
}

func (env *dns01TestEnv) issue(ctx context.Context, t *testing.T, domain string) (*ipnlocal.TLSCertKeyPair, error) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(env.s.Root())
	return env.e.issueACMECert(ctx, nil, newTestACMEClient(t, env.s), acmeCertIssueArgs{
		cs:            certStateStore{StateStore: new(mem.Store), testRoots: roots},
		logf:          env.logf,
		domain:        domain,
		challengeType: acmeChallengeDNS01,
	})
}

// TestIssueACMECertDNS01SettlesBeforeAccept checks that a dns-01
// issuance waits dnsSettle between publishing the TXT record and asking
// the CA to validate it.
func TestIssueACMECertDNS01SettlesBeforeAccept(t *testing.T) {
	const settle = 100 * time.Millisecond
	env := newDNS01TestEnv(t, settle)
	pair, err := env.issue(context.Background(), t, "example.com")
	if err != nil {
		t.Fatalf("issueACMECert: %v", err)
	}
	if pair == nil || len(pair.CertPEM) == 0 {
		t.Fatal("no certificate issued")
	}
	env.mu.Lock()
	defer env.mu.Unlock()
	if len(env.published) != 1 || len(env.accepted) != 1 {
		t.Fatalf("published %d, accepted %d; want 1 and 1", len(env.published), len(env.accepted))
	}
	if gap := env.accepted[0].Sub(env.published[0]); gap < settle {
		t.Errorf("Accept came %v after SetDNS; want at least %v", gap, settle)
	}
	if n := env.settleLogs(); n != 1 {
		t.Errorf("settle logged %d times, want 1", n)
	}
}

// TestIssueACMECertDNS01WildcardSettlesOnce checks that a wildcard order,
// whose two authorizations share one TXT record name, publishes both
// values and waits once.
func TestIssueACMECertDNS01WildcardSettlesOnce(t *testing.T) {
	env := newDNS01TestEnv(t, 50*time.Millisecond)
	if _, err := env.issue(context.Background(), t, "*.example.com"); err != nil {
		t.Fatalf("issueACMECert: %v", err)
	}
	env.mu.Lock()
	defer env.mu.Unlock()
	if got := env.records["_acme-challenge.example.com"]; len(got) != 2 {
		t.Errorf("TXT values at _acme-challenge.example.com = %d, want 2", len(got))
	}
	if len(env.accepted) != 2 {
		t.Errorf("accepted %d challenges, want 2", len(env.accepted))
	}
	if n := env.settleLogs(); n != 1 {
		t.Errorf("settle logged %d times, want 1", n)
	}
}

// TestIssueACMECertDNS01SkipsSettleForExistingRecord checks that when the
// pre-check finds the TXT record already published, neither SetDNS nor
// the settle runs.
func TestIssueACMECertDNS01SkipsSettleForExistingRecord(t *testing.T) {
	env := newDNS01TestEnv(t, time.Hour)
	ac := newTestACMEClient(t, env.s)
	// The pre-check skips SetDNS only for the exact value the CA wants.
	// The token is fixed by acmetest's ID sequence, so compute that value
	// the way the client will.
	rec, err := ac.DNS01ChallengeRecord("token-3")
	if err != nil {
		t.Fatal(err)
	}
	env.e.lookupTXT = func(ctx context.Context, name string) ([]string, error) {
		return []string{rec}, nil
	}
	env.e.setDNS = func(ctx context.Context, b *ipnlocal.LocalBackend, name, value string) error {
		t.Errorf("SetDNS(%q) called; the pre-check should have found the record", name)
		return nil
	}
	env.s.Validate = nil
	env.s.LookupTXT = func(name string) []string { return []string{rec} }

	roots := x509.NewCertPool()
	roots.AddCert(env.s.Root())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := env.e.issueACMECert(ctx, nil, ac, acmeCertIssueArgs{
		cs:            certStateStore{StateStore: new(mem.Store), testRoots: roots},
		logf:          env.logf,
		domain:        "example.com",
		challengeType: acmeChallengeDNS01,
	}); err != nil {
		t.Fatalf("issueACMECert: %v", err)
	}
	if n := env.settleLogs(); n != 0 {
		t.Errorf("settle logged %d times, want 0", n)
	}
}

// TestIssueACMECertDNS01SettleHonorsContext checks that cancelling the
// issuance during the settle returns promptly without accepting.
func TestIssueACMECertDNS01SettleHonorsContext(t *testing.T) {
	env := newDNS01TestEnv(t, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	orig := env.e.setDNS
	env.e.setDNS = func(ctx2 context.Context, b *ipnlocal.LocalBackend, name, value string) error {
		err := orig(ctx2, b, name, value)
		cancel() // the settle starts right after publishing
		return err
	}
	done := make(chan error, 1)
	go func() {
		_, err := env.issue(ctx, t, "example.com")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("issuance did not return after cancellation during the settle")
	}
	if n := env.s.Requests("/challenge/3"); n != 0 {
		t.Errorf("challenge was accepted %d times; want 0", n)
	}
}
