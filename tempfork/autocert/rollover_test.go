// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package autocert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"golang.org/x/crypto/acme"
)

type rolloverACMEServer struct {
	t   *testing.T
	srv *httptest.Server

	mu                 sync.Mutex
	omitKeyChange      bool
	failKeyChange      bool
	dropAfterKeyChange bool   // commit key-change then drop TCP conn without response
	onKeyChange        func() // optional hook invoked before key-change check

	acctURL         string
	acctKey         *ecdsa.PublicKey // currently registered account public key
	registrations   int              // new accounts created (201)
	keyChangeCalls  int
	keyChangeAccept int
}

func newRolloverACMEServer(t *testing.T, initialKey *ecdsa.PrivateKey) *rolloverACMEServer {
	t.Helper()
	s := &rolloverACMEServer{
		t:       t,
		acctKey: &initialKey.PublicKey,
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serveHTTP))
	s.acctURL = s.srv.URL + "/accounts/1"
	t.Cleanup(s.srv.Close)
	return s
}

func (s *rolloverACMEServer) directoryURL() string { return s.srv.URL + "/directory" }

func (s *rolloverACMEServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", "test-nonce")
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}

	switch r.URL.Path {
	case "/directory":
		s.mu.Lock()
		omit := s.omitKeyChange
		s.mu.Unlock()
		dir := map[string]any{
			"newNonce":   s.srv.URL + "/new-nonce",
			"newAccount": s.srv.URL + "/new-account",
			"newOrder":   s.srv.URL + "/new-order",
		}
		if !omit {
			dir["keyChange"] = s.srv.URL + "/key-change"
		}
		writeJSON(http.StatusOK, dir)

	case "/new-nonce":
		w.WriteHeader(http.StatusOK)

	case "/new-account":
		protected, payload := decodeTestJWS(s.t, r)
		pub := parseECJWK(s.t, protected.JWK)
		var req struct {
			OnlyReturnExisting bool `json:"onlyReturnExisting"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			s.t.Fatalf("unmarshal new-account payload: %v", err)
		}

		s.mu.Lock()
		defer s.mu.Unlock()
		if s.acctKey != nil && s.acctKey.Equal(pub) {
			w.Header().Set("Location", s.acctURL)
			writeJSON(http.StatusOK, map[string]any{"status": "valid"})
			return
		}
		if req.OnlyReturnExisting {
			writeJSON(http.StatusBadRequest, map[string]any{
				"type":   "urn:ietf:params:acme:error:accountDoesNotExist",
				"detail": "account does not exist",
			})
			return
		}
		s.registrations++
		s.acctKey = pub
		w.Header().Set("Location", s.acctURL)
		writeJSON(http.StatusCreated, map[string]any{"status": "valid"})

	case "/key-change":
		protected, payload := decodeTestJWS(s.t, r)
		s.mu.Lock()
		s.keyChangeCalls++
		hook := s.onKeyChange
		fail := s.failKeyChange
		acctURL := s.acctURL
		s.mu.Unlock()

		if hook != nil {
			hook()
		}
		if fail {
			writeJSON(http.StatusMethodNotAllowed, map[string]any{
				"type":   "urn:ietf:params:acme:error:malformed",
				"detail": "keyChange disabled",
			})
			return
		}
		if protected.KID != acctURL {
			writeJSON(http.StatusBadRequest, map[string]any{
				"type":   "urn:ietf:params:acme:error:unauthorized",
				"detail": "unexpected kid",
			})
			return
		}

		innerProt, innerPayload := decodeTestJWSBytes(s.t, payload)
		newPub := parseECJWK(s.t, innerProt.JWK)

		var inner struct {
			Account string          `json:"account"`
			OldKey  json.RawMessage `json:"oldKey"`
		}
		if err := json.Unmarshal(innerPayload, &inner); err != nil {
			s.t.Fatalf("unmarshal inner payload: %v", err)
		}
		oldPub := parseECJWK(s.t, inner.OldKey)

		s.mu.Lock()
		defer s.mu.Unlock()
		if inner.Account != s.acctURL || s.acctKey == nil || !s.acctKey.Equal(oldPub) {
			writeJSON(http.StatusBadRequest, map[string]any{
				"type":   "urn:ietf:params:acme:error:malformed",
				"detail": "oldKey does not match current account key",
			})
			return
		}
		s.acctKey = newPub
		s.keyChangeAccept++
		drop := s.dropAfterKeyChange
		if drop {
			hj, ok := w.(http.Hijacker)
			if !ok {
				s.t.Fatal("ResponseWriter does not implement http.Hijacker")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				s.t.Fatalf("Hijack: %v", err)
			}
			conn.Close()
			return
		}
		writeJSON(http.StatusOK, map[string]any{"status": "valid"})

	default:
		s.t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

type testJWSProtected struct {
	KID string          `json:"kid"`
	JWK json.RawMessage `json:"jwk"`
}

func decodeTestJWS(t *testing.T, r *http.Request) (testJWSProtected, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r.Body); err != nil {
		t.Fatalf("read JWS body: %v", err)
	}
	return decodeTestJWSBytes(t, buf.Bytes())
}

func decodeTestJWSBytes(t *testing.T, raw []byte) (testJWSProtected, []byte) {
	t.Helper()
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal JWS envelope: %v", err)
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		t.Fatalf("decode protected: %v", err)
	}
	var prot testJWSProtected
	if err := json.Unmarshal(protBytes, &prot); err != nil {
		t.Fatalf("unmarshal protected: %v", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	return prot, payloadBytes
}

func parseECJWK(t *testing.T, raw json.RawMessage) *ecdsa.PublicKey {
	t.Helper()
	var jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		t.Fatalf("unmarshal JWK: %v", err)
	}
	var curve elliptic.Curve
	switch jwk.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		t.Fatalf("unsupported JWK curve %q", jwk.Crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		t.Fatalf("decode JWK x: %v", err)
	}
	yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		t.Fatalf("decode JWK y: %v", err)
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}
}

func putECDSAKeyInCache(t *testing.T, c Cache, name string, key *ecdsa.PrivateKey) {
	t.Helper()
	var buf bytes.Buffer
	if err := encodeECDSAKey(&buf, key); err != nil {
		t.Fatalf("encodeECDSAKey: %v", err)
	}
	if err := c.Put(context.Background(), name, buf.Bytes()); err != nil {
		t.Fatalf("cache.Put(%q): %v", name, err)
	}
}

func mustGenerateECKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return k
}

func assertECKeyCurve(t *testing.T, label string, key crypto.Signer, want elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("%s type = %T; want *ecdsa.PrivateKey", label, key)
	}
	if ec.Curve != want {
		t.Fatalf("%s curve = %s; want %s", label, ec.Curve.Params().Name, want.Params().Name)
	}
	return ec
}

func TestAccountKeyRollover_P256ToP384(t *testing.T) {
	oldKey := mustGenerateECKey(t, elliptic.P256())
	srv := newRolloverACMEServer(t, oldKey)

	cache := newMemCache(t)
	putECDSAKeyInCache(t, cache, accountKeyName, oldKey)

	m := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}
	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("acmeClient: %v", err)
	}
	rotated := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P384())

	srv.mu.Lock()
	if srv.keyChangeAccept != 1 || srv.registrations != 0 {
		t.Errorf("keyChangeAccept=%d registrations=%d; want 1, 0", srv.keyChangeAccept, srv.registrations)
	}
	if !srv.acctKey.Equal(&rotated.PublicKey) {
		t.Error("server account key does not match rotated P-384 key")
	}
	srv.mu.Unlock()

	// A new Manager sharing the same cache must load the persisted P-384 key
	// and not trigger another keyChange.
	m2 := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}
	cl2, err := m2.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("second Manager acmeClient: %v", err)
	}
	got2 := assertECKeyCurve(t, "m2 client.Key", cl2.Key, elliptic.P384())
	if !got2.Equal(rotated) {
		t.Error("second Manager loaded a different key than the persisted rotated key")
	}
	srv.mu.Lock()
	if srv.keyChangeCalls != 1 {
		t.Errorf("keyChangeCalls = %d; want 1", srv.keyChangeCalls)
	}
	srv.mu.Unlock()
}

func TestAccountKeyRollover_LegacyKeyName(t *testing.T) {
	oldKey := mustGenerateECKey(t, elliptic.P256())
	srv := newRolloverACMEServer(t, oldKey)

	cache := newMemCache(t)
	putECDSAKeyInCache(t, cache, legacyAccountKeyName, oldKey)

	m := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}
	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("acmeClient: %v", err)
	}
	rotated := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P384())

	// Subsequent read must prefer the new accountKeyName with the P-384 key.
	got, err := m.readCachedAccountKey(context.Background())
	if err != nil {
		t.Fatalf("readCachedAccountKey: %v", err)
	}
	gotEC := assertECKeyCurve(t, "cached key", got, elliptic.P384())
	if !gotEC.Equal(rotated) {
		t.Error("cached key does not match rotated key")
	}
}

func TestAccountKeyRollover_NoKeyChangeURL(t *testing.T) {
	oldKey := mustGenerateECKey(t, elliptic.P256())
	srv := newRolloverACMEServer(t, oldKey)
	srv.omitKeyChange = true

	cache := newMemCache(t)
	putECDSAKeyInCache(t, cache, accountKeyName, oldKey)

	m := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}
	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("acmeClient: %v", err)
	}
	got := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P256())
	if !got.Equal(oldKey) {
		t.Error("client.Key changed despite missing keyChange URL")
	}
}

func TestAccountKeyRollover_PreCommitFailureNonFatal(t *testing.T) {
	oldKey := mustGenerateECKey(t, elliptic.P256())
	srv := newRolloverACMEServer(t, oldKey)
	srv.failKeyChange = true

	cache := newMemCache(t)
	putECDSAKeyInCache(t, cache, accountKeyName, oldKey)

	m := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}
	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("acmeClient: %v", err)
	}
	got := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P256())
	if !got.Equal(oldKey) {
		t.Error("client.Key changed after failed keyChange")
	}
	stored, err := m.readCachedAccountKey(context.Background())
	if err != nil {
		t.Fatalf("readCachedAccountKey: %v", err)
	}
	if !assertECKeyCurve(t, "cached key", stored, elliptic.P256()).Equal(oldKey) {
		t.Error("cached key was modified after failed keyChange")
	}
}

func TestAccountKeyRollover_EABGated(t *testing.T) {
	eab := &acme.ExternalAccountBinding{
		KID: "eab-kid",
		Key: make([]byte, 32),
	}

	t.Run("disabled_by_default", func(t *testing.T) {
		oldKey := mustGenerateECKey(t, elliptic.P256())
		srv := newRolloverACMEServer(t, oldKey)

		cache := newMemCache(t)
		putECDSAKeyInCache(t, cache, accountKeyName, oldKey)

		m := &Manager{
			Prompt:                 AcceptTOS,
			Cache:                  cache,
			Client:                 &acme.Client{DirectoryURL: srv.directoryURL()},
			ExternalAccountBinding: eab,
		}
		cl, err := m.acmeClient(context.Background())
		if err != nil {
			t.Fatalf("acmeClient: %v", err)
		}
		if !assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P256()).Equal(oldKey) {
			t.Error("client.Key changed despite AllowEABAccountKeyRollover=false")
		}
		srv.mu.Lock()
		if srv.keyChangeCalls != 0 {
			t.Errorf("keyChangeCalls = %d; want 0", srv.keyChangeCalls)
		}
		srv.mu.Unlock()
	})

	t.Run("enabled_explicitly", func(t *testing.T) {
		oldKey := mustGenerateECKey(t, elliptic.P256())
		srv := newRolloverACMEServer(t, oldKey)

		cache := newMemCache(t)
		putECDSAKeyInCache(t, cache, accountKeyName, oldKey)

		m := &Manager{
			Prompt:                     AcceptTOS,
			Cache:                      cache,
			Client:                     &acme.Client{DirectoryURL: srv.directoryURL()},
			ExternalAccountBinding:     eab,
			AllowEABAccountKeyRollover: true,
		}
		cl, err := m.acmeClient(context.Background())
		if err != nil {
			t.Fatalf("acmeClient: %v", err)
		}
		rotated := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P384())
		srv.mu.Lock()
		if srv.keyChangeAccept != 1 || !srv.acctKey.Equal(&rotated.PublicKey) {
			t.Errorf("keyChangeAccept=%d acctKeyMatch=%v; want 1, true", srv.keyChangeAccept, srv.acctKey.Equal(&rotated.PublicKey))
		}
		srv.mu.Unlock()
	})
}

func TestAccountKeyRollover_CallerSuppliedKeyNotRotated(t *testing.T) {
	callerKey := mustGenerateECKey(t, elliptic.P256())
	srv := newRolloverACMEServer(t, callerKey)

	cache := newMemCache(t)
	m := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{
			Key:          callerKey,
			DirectoryURL: srv.directoryURL(),
		},
	}
	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("acmeClient: %v", err)
	}
	if !assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P256()).Equal(callerKey) {
		t.Error("caller-supplied Client.Key was unexpectedly modified")
	}
	if srv.keyChangeCalls != 0 {
		t.Errorf("keyChangeCalls = %d; want 0", srv.keyChangeCalls)
	}
	if _, err := cache.Get(context.Background(), accountKeyName); err != ErrCacheMiss {
		t.Errorf("cache.Get(%q) err = %v; want ErrCacheMiss", accountKeyName, err)
	}
}

type flakyPutCache struct {
	Cache
	mu       sync.Mutex
	failNext int
}

func (c *flakyPutCache) Put(ctx context.Context, key string, data []byte) error {
	c.mu.Lock()
	if c.failNext > 0 {
		c.failNext--
		c.mu.Unlock()
		return errors.New("injected cache write failure")
	}
	c.mu.Unlock()
	return c.Cache.Put(ctx, key, data)
}

func TestAccountKeyRollover_PersistFailureRetriesWithoutKeyLoss(t *testing.T) {
	oldKey := mustGenerateECKey(t, elliptic.P256())
	srv := newRolloverACMEServer(t, oldKey)

	base := newMemCache(t)
	putECDSAKeyInCache(t, base, accountKeyName, oldKey)
	cache := &flakyPutCache{Cache: base, failNext: 1}

	m := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}
	if _, err := m.acmeClient(context.Background()); err == nil {
		t.Fatal("first acmeClient succeeded; want cache persistence error")
	}

	// Second call must retry persisting the already-committed key without
	// calling keyChange a second time.
	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("second acmeClient: %v", err)
	}
	rotated := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P384())

	stored, err := m.readCachedAccountKey(context.Background())
	if err != nil {
		t.Fatalf("readCachedAccountKey: %v", err)
	}
	if !assertECKeyCurve(t, "cached key", stored, elliptic.P384()).Equal(rotated) {
		t.Error("persisted key does not match committed P-384 key")
	}
	srv.mu.Lock()
	if srv.keyChangeCalls != 1 || srv.keyChangeAccept != 1 {
		t.Errorf("keyChangeCalls=%d keyChangeAccept=%d; want 1, 1", srv.keyChangeCalls, srv.keyChangeAccept)
	}
	srv.mu.Unlock()
}

func TestAccountKeyRollover_AdoptsPeerKeyOnErrNoAccount(t *testing.T) {
	oldKey := mustGenerateECKey(t, elliptic.P256())
	peerKey := mustGenerateECKey(t, elliptic.P384())
	// Server already has peer's P-384 key registered; oldKey is no longer valid.
	srv := newRolloverACMEServer(t, peerKey)

	cache := newMemCache(t)
	putECDSAKeyInCache(t, cache, accountKeyName, oldKey)

	// Simulate a race: m loads oldKey from cache, then a peer writes peerKey
	// to cache before m's GetReg returns ErrNoAccount.
	var reads int
	m := &Manager{
		Prompt: AcceptTOS,
		Cache: &callbackGetCache{
			Cache: cache,
			afterGet: func(key string) {
				if key == accountKeyName {
					reads++
					if reads == 1 {
						putECDSAKeyInCache(t, cache, accountKeyName, peerKey)
					}
				}
			},
		},
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}

	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("acmeClient: %v", err)
	}
	got := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P384())
	if !got.Equal(peerKey) {
		t.Error("Manager did not adopt peer's rotated P-384 key")
	}
	srv.mu.Lock()
	if srv.registrations != 0 || srv.keyChangeCalls != 0 {
		t.Errorf("registrations=%d keyChangeCalls=%d; want 0, 0", srv.registrations, srv.keyChangeCalls)
	}
	srv.mu.Unlock()
}

func TestAccountKeyRollover_AdoptsPeerKeyOnRolloverFailure(t *testing.T) {
	oldKey := mustGenerateECKey(t, elliptic.P256())
	peerKey := mustGenerateECKey(t, elliptic.P384())
	srv := newRolloverACMEServer(t, oldKey)

	cache := newMemCache(t)
	putECDSAKeyInCache(t, cache, accountKeyName, oldKey)

	// Simulate peer completing rollover on the CA and writing peerKey to cache
	// right as our /key-change arrives.
	srv.onKeyChange = func() {
		srv.mu.Lock()
		srv.acctKey = &peerKey.PublicKey
		srv.mu.Unlock()
		putECDSAKeyInCache(t, cache, accountKeyName, peerKey)
	}

	m := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}
	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("acmeClient: %v", err)
	}
	got := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P384())
	if !got.Equal(peerKey) {
		t.Error("Manager did not adopt peer's rotated P-384 key after rollover failure")
	}
}

func TestAccountKeyRollover_RecoversCommittedKeyOnDroppedResponse(t *testing.T) {
	oldKey := mustGenerateECKey(t, elliptic.P256())
	srv := newRolloverACMEServer(t, oldKey)
	srv.dropAfterKeyChange = true

	cache := newMemCache(t)
	putECDSAKeyInCache(t, cache, accountKeyName, oldKey)

	m := &Manager{
		Prompt: AcceptTOS,
		Cache:  cache,
		Client: &acme.Client{DirectoryURL: srv.directoryURL()},
	}
	cl, err := m.acmeClient(context.Background())
	if err != nil {
		t.Fatalf("acmeClient: %v", err)
	}
	recovered := assertECKeyCurve(t, "client.Key", cl.Key, elliptic.P384())

	srv.mu.Lock()
	if srv.keyChangeAccept != 1 || !srv.acctKey.Equal(&recovered.PublicKey) {
		t.Errorf("keyChangeAccept=%d acctKeyMatch=%v; want 1, true", srv.keyChangeAccept, srv.acctKey.Equal(&recovered.PublicKey))
	}
	srv.mu.Unlock()

	stored, err := m.readCachedAccountKey(context.Background())
	if err != nil {
		t.Fatalf("readCachedAccountKey: %v", err)
	}
	if !assertECKeyCurve(t, "cached key", stored, elliptic.P384()).Equal(recovered) {
		t.Error("persisted key does not match recovered P-384 key")
	}
}

type callbackGetCache struct {
	Cache
	afterGet func(key string)
}

func (c *callbackGetCache) Get(ctx context.Context, key string) ([]byte, error) {
	b, err := c.Cache.Get(ctx, key)
	if c.afterGet != nil {
		c.afterGet(key)
	}
	return b, err
}
