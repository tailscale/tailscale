// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package kubestore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/kube/kubeapi"
	"tailscale.com/kube/kubeclient"
	"tailscale.com/kube/kubetypes"
	"tailscale.com/tstest"
	"tailscale.com/tstime"
)

func TestKubernetesPodMigrationWithTPMAttestationKey(t *testing.T) {
	stateWithAttestationKey := `{
		"Config": {
			"NodeID": "nSTABLE123456",
			"AttestationKey": {
				"tpmPrivate": "c2Vuc2l0aXZlLXRwbS1kYXRhLXRoYXQtb25seS13b3Jrcy1vbi1vcmlnaW5hbC1ub2Rl",
				"tpmPublic": "cHVibGljLXRwbS1kYXRhLWZvci1hdHRlc3RhdGlvbi1rZXk="
			}
		}
	}`

	secretData := map[string][]byte{
		"profile-abc123":   []byte(stateWithAttestationKey),
		"_current-profile": []byte("profile-abc123"),
	}

	client := &kubeclient.FakeClient{
		GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
			return &kubeapi.Secret{Data: secretData}, nil
		},
		CheckSecretPermissionsImpl: func(ctx context.Context, name string) (bool, bool, error) {
			return true, true, nil
		},
		JSONPatchResourceImpl: func(ctx context.Context, name, resourceType string, patches []kubeclient.JSONPatch) error {
			for _, p := range patches {
				if p.Op == "add" && p.Path == "/data" {
					secretData = p.Value.(map[string][]byte)
				}
			}
			return nil
		},
	}

	store := &Store{
		client:     client,
		canPatch:   true,
		secretName: "ts-state",
		memory:     mem.Store{},
		logf:       t.Logf,
	}

	if err := store.loadState(); err != nil {
		t.Fatalf("loadState failed: %v", err)
	}

	// Verify we can read the state from the store
	stateBytes, err := store.ReadState("profile-abc123")
	if err != nil {
		t.Fatalf("ReadState failed: %v", err)
	}

	// The state should be readable as JSON
	var state map[string]json.RawMessage
	if err := json.Unmarshal(stateBytes, &state); err != nil {
		t.Fatalf("failed to unmarshal state: %v", err)
	}

	// Verify the Config field exists
	configRaw, ok := state["Config"]
	if !ok {
		t.Fatal("Config field not found in state")
	}

	// Parse the Config to verify fields are preserved
	var config map[string]json.RawMessage
	if err := json.Unmarshal(configRaw, &config); err != nil {
		t.Fatalf("failed to unmarshal Config: %v", err)
	}

	// The AttestationKey should be stripped by the kubestore
	if _, hasAttestation := config["AttestationKey"]; hasAttestation {
		t.Error("AttestationKey should be stripped from state loaded by kubestore")
	}

	// Verify other fields are preserved
	var nodeID string
	if err := json.Unmarshal(config["NodeID"], &nodeID); err != nil {
		t.Fatalf("failed to unmarshal NodeID: %v", err)
	}
	if nodeID != "nSTABLE123456" {
		t.Errorf("NodeID mismatch: got %q, want %q", nodeID, "nSTABLE123456")
	}
}

func TestWriteState(t *testing.T) {
	tests := []struct {
		name       string
		initial    map[string][]byte
		key        ipn.StateKey
		value      []byte
		wantData   map[string][]byte
		allowPatch bool
	}{
		{
			name: "basic_write",
			initial: map[string][]byte{
				"existing": []byte("old"),
			},
			key:   "foo",
			value: []byte("bar"),
			wantData: map[string][]byte{
				"existing": []byte("old"),
				"foo":      []byte("bar"),
			},
			allowPatch: true,
		},
		{
			name: "update_existing",
			initial: map[string][]byte{
				"foo": []byte("old"),
			},
			key:   "foo",
			value: []byte("new"),
			wantData: map[string][]byte{
				"foo": []byte("new"),
			},
			allowPatch: true,
		},
		{
			name:  "create_new_secret",
			key:   "foo",
			value: []byte("bar"),
			wantData: map[string][]byte{
				"foo": []byte("bar"),
			},
			allowPatch: true,
		},
		{
			name: "patch_denied",
			initial: map[string][]byte{
				"foo": []byte("old"),
			},
			key:   "foo",
			value: []byte("new"),
			wantData: map[string][]byte{
				"foo": []byte("new"),
			},
			allowPatch: false,
		},
		{
			name: "sanitize_key",
			initial: map[string][]byte{
				"clean-key": []byte("old"),
			},
			key:   "dirty@key",
			value: []byte("new"),
			wantData: map[string][]byte{
				"clean-key": []byte("old"),
				"dirty_key": []byte("new"),
			},
			allowPatch: true,
		},
		{
			name: "delete_with_patch",
			initial: map[string][]byte{
				"foo": []byte("bar"),
				"baz": []byte("quux"),
			},
			key:   "foo",
			value: nil,
			wantData: map[string][]byte{
				"baz": []byte("quux"),
			},
			allowPatch: true,
		},
		{
			name: "delete_with_update",
			initial: map[string][]byte{
				"foo": []byte("bar"),
				"baz": []byte("quux"),
			},
			key:   "foo",
			value: nil,
			wantData: map[string][]byte{
				"baz": []byte("quux"),
			},
			allowPatch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := tt.initial // track current state
			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					if secret == nil {
						return nil, &kubeapi.Status{Code: 404}
					}
					return &kubeapi.Secret{Data: secret}, nil
				},
				CheckSecretPermissionsImpl: func(ctx context.Context, name string) (bool, bool, error) {
					return tt.allowPatch, true, nil
				},
				CreateSecretImpl: func(ctx context.Context, s *kubeapi.Secret) error {
					secret = s.Data
					return nil
				},
				UpdateSecretImpl: func(ctx context.Context, s *kubeapi.Secret) error {
					secret = s.Data
					return nil
				},
				JSONPatchResourceImpl: func(ctx context.Context, name, resourceType string, patches []kubeclient.JSONPatch) error {
					if !tt.allowPatch {
						return &kubeapi.Status{Reason: "Forbidden"}
					}
					if secret == nil {
						secret = make(map[string][]byte)
					}
					for _, p := range patches {
						if p.Op == "add" && p.Path == "/data" {
							secret = p.Value.(map[string][]byte)
						} else if p.Op == "add" && strings.HasPrefix(p.Path, "/data/") {
							key := strings.TrimPrefix(p.Path, "/data/")
							secret[key] = p.Value.([]byte)
						} else if p.Op == "remove" && strings.HasPrefix(p.Path, "/data/") {
							key := strings.TrimPrefix(p.Path, "/data/")
							delete(secret, key)
						}
					}
					return nil
				},
			}

			s := &Store{
				client:     client,
				canPatch:   tt.allowPatch,
				secretName: "ts-state",
				memory:     mem.Store{},
			}

			err := s.WriteState(tt.key, tt.value)
			if err != nil {
				t.Errorf("WriteState() error = %v", err)
				return
			}

			// Verify secret data
			if diff := cmp.Diff(secret, tt.wantData); diff != "" {
				t.Errorf("secret data mismatch (-got +want):\n%s", diff)
			}

			// Verify memory store was updated
			got, err := s.memory.ReadState(ipn.StateKey(sanitizeKey(string(tt.key))))
			if tt.value == nil {
				if err != ipn.ErrStateNotExist {
					t.Errorf("reading deleted key from memory store: got err %v, want ErrStateNotExist", err)
				}
			} else {
				if err != nil {
					t.Errorf("reading from memory store: %v", err)
				}
				if !cmp.Equal(got, tt.value) {
					t.Errorf("memory store key %q = %v, want %v", tt.key, got, tt.value)
				}
			}
		})
	}
}

func TestWriteTLSCertAndKey(t *testing.T) {
	const (
		testDomain = "my-app.tailnetxyz.ts.net"
		testCert   = "fake-cert"
		testKey    = "fake-key"
	)

	tests := []struct {
		name            string
		initial         map[string][]byte // pre-existing cert and key
		certShareMode   string
		allowPatch      bool   // whether client can patch the Secret
		wantSecretName  string // name of the Secret where cert and key should be written
		wantSecretData  map[string][]byte
		wantMemoryStore map[ipn.StateKey][]byte
	}{
		{
			name: "basic_write",
			initial: map[string][]byte{
				"existing": []byte("old"),
			},
			allowPatch:     true,
			wantSecretName: "ts-state",
			wantSecretData: map[string][]byte{
				"existing":                     []byte("old"),
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
			wantMemoryStore: map[ipn.StateKey][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
		},
		{
			name:           "cert_share_mode_write",
			certShareMode:  "rw",
			allowPatch:     true,
			wantSecretName: "my-app.tailnetxyz.ts.net",
			wantSecretData: map[string][]byte{
				"tls.crt": []byte(testCert),
				"tls.key": []byte(testKey),
			},
		},
		{
			name: "cert_share_mode_write_update_existing",
			initial: map[string][]byte{
				"tls.crt": []byte("old-cert"),
				"tls.key": []byte("old-key"),
			},
			certShareMode:  "rw",
			allowPatch:     true,
			wantSecretName: "my-app.tailnetxyz.ts.net",
			wantSecretData: map[string][]byte{
				"tls.crt": []byte(testCert),
				"tls.key": []byte(testKey),
			},
		},
		{
			name: "update_existing",
			initial: map[string][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte("old-cert"),
				"my-app.tailnetxyz.ts.net.key": []byte("old-key"),
			},
			certShareMode:  "",
			allowPatch:     true,
			wantSecretName: "ts-state",
			wantSecretData: map[string][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
			wantMemoryStore: map[ipn.StateKey][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
		},
		{
			name:           "patch_denied",
			certShareMode:  "",
			allowPatch:     false,
			wantSecretName: "ts-state",
			wantSecretData: map[string][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
			wantMemoryStore: map[ipn.StateKey][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := tt.initial // track current state
			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					if secret == nil {
						return nil, &kubeapi.Status{Code: 404}
					}
					return &kubeapi.Secret{Data: secret}, nil
				},
				CheckSecretPermissionsImpl: func(ctx context.Context, name string) (bool, bool, error) {
					return tt.allowPatch, true, nil
				},
				CreateSecretImpl: func(ctx context.Context, s *kubeapi.Secret) error {
					if s.Name != tt.wantSecretName {
						t.Errorf("CreateSecret called with wrong name, got %q, want %q", s.Name, tt.wantSecretName)
					}
					secret = s.Data
					return nil
				},
				UpdateSecretImpl: func(ctx context.Context, s *kubeapi.Secret) error {
					if s.Name != tt.wantSecretName {
						t.Errorf("UpdateSecret called with wrong name, got %q, want %q", s.Name, tt.wantSecretName)
					}
					secret = s.Data
					return nil
				},
				JSONPatchResourceImpl: func(ctx context.Context, name, resourceType string, patches []kubeclient.JSONPatch) error {
					if !tt.allowPatch {
						return &kubeapi.Status{Reason: "Forbidden"}
					}
					if name != tt.wantSecretName {
						t.Errorf("JSONPatchResource called with wrong name, got %q, want %q", name, tt.wantSecretName)
					}
					if secret == nil {
						secret = make(map[string][]byte)
					}
					for _, p := range patches {
						if p.Op == "add" && p.Path == "/data" {
							secret = p.Value.(map[string][]byte)
						} else if p.Op == "add" && strings.HasPrefix(p.Path, "/data/") {
							key := strings.TrimPrefix(p.Path, "/data/")
							secret[key] = p.Value.([]byte)
						}
					}
					return nil
				},
			}

			s := &Store{
				client:        client,
				canPatch:      tt.allowPatch,
				secretName:    tt.wantSecretName,
				certShareMode: tt.certShareMode,
				memory:        mem.Store{},
			}

			err := s.WriteTLSCertAndKey(testDomain, []byte(testCert), []byte(testKey))
			if err != nil {
				t.Errorf("WriteTLSCertAndKey() error = '%v'", err)
				return
			}

			// Verify secret data
			if diff := cmp.Diff(secret, tt.wantSecretData); diff != "" {
				t.Errorf("secret data mismatch (-got +want):\n%s", diff)
			}

			// Verify memory store was updated
			for key, want := range tt.wantMemoryStore {
				got, err := s.memory.ReadState(key)
				if err != nil {
					t.Errorf("reading from memory store: %v", err)
					continue
				}
				if !cmp.Equal(got, want) {
					t.Errorf("memory store key %q = %v, want %v", key, got, want)
				}
			}
		})
	}
}

func TestReadTLSCertAndKey(t *testing.T) {
	const (
		testDomain = "my-app.tailnetxyz.ts.net"
		testCert   = "fake-cert"
		testKey    = "fake-key"
	)

	tests := []struct {
		name          string
		memoryStore   map[ipn.StateKey][]byte // pre-existing memory store state
		certShareMode string
		domain        string
		secretData    map[string][]byte // data to return from mock GetSecret
		secretGetErr  error             // error to return from mock GetSecret
		wantCert      []byte
		wantKey       []byte
		wantErr       error
		// what should end up in memory store after the store is created
		wantMemoryStore map[ipn.StateKey][]byte
	}{
		{
			name: "found_in_memory",
			memoryStore: map[ipn.StateKey][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
			domain:   testDomain,
			wantCert: []byte(testCert),
			wantKey:  []byte(testKey),
			wantMemoryStore: map[ipn.StateKey][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
		},
		{
			name:    "not_found_in_memory",
			domain:  testDomain,
			wantErr: ipn.ErrStateNotExist,
		},
		{
			name:          "cert_share_ro_mode_found_in_secret",
			certShareMode: "ro",
			domain:        testDomain,
			secretData: map[string][]byte{
				"tls.crt": []byte(testCert),
				"tls.key": []byte(testKey),
			},
			wantCert: []byte(testCert),
			wantKey:  []byte(testKey),
			wantMemoryStore: map[ipn.StateKey][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
		},
		{
			name:          "cert_share_rw_mode_found_in_secret",
			certShareMode: "rw",
			domain:        testDomain,
			secretData: map[string][]byte{
				"tls.crt": []byte(testCert),
				"tls.key": []byte(testKey),
			},
			wantCert: []byte(testCert),
			wantKey:  []byte(testKey),
		},
		{
			name:          "cert_share_ro_mode_found_in_memory",
			certShareMode: "ro",
			memoryStore: map[ipn.StateKey][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
			domain:   testDomain,
			wantCert: []byte(testCert),
			wantKey:  []byte(testKey),
			wantMemoryStore: map[ipn.StateKey][]byte{
				"my-app.tailnetxyz.ts.net.crt": []byte(testCert),
				"my-app.tailnetxyz.ts.net.key": []byte(testKey),
			},
		},
		{
			name:          "cert_share_ro_mode_not_found",
			certShareMode: "ro",
			domain:        testDomain,
			secretGetErr:  &kubeapi.Status{Code: 404},
			wantErr:       ipn.ErrStateNotExist,
		},
		{
			name:          "cert_share_ro_mode_forbidden",
			certShareMode: "ro",
			domain:        testDomain,
			secretGetErr:  &kubeapi.Status{Code: 403},
			wantErr:       ipn.ErrStateNotExist,
		},
		{
			name:          "cert_share_ro_mode_empty_cert_in_secret",
			certShareMode: "ro",
			domain:        testDomain,
			secretData: map[string][]byte{
				"tls.crt": {},
				"tls.key": []byte(testKey),
			},
			wantErr: ipn.ErrStateNotExist,
		},
		{
			name:          "cert_share_ro_mode_kube_api_error",
			certShareMode: "ro",
			domain:        testDomain,
			secretGetErr:  fmt.Errorf("api error"),
			wantErr:       fmt.Errorf("getting TLS Secret %q: api error", sanitizeKey(testDomain)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					if tt.secretGetErr != nil {
						return nil, tt.secretGetErr
					}
					return &kubeapi.Secret{Data: tt.secretData}, nil
				},
			}

			s := &Store{
				client:        client,
				secretName:    "ts-state",
				certShareMode: tt.certShareMode,
				memory:        mem.Store{},
			}

			// Initialize memory store
			for k, v := range tt.memoryStore {
				s.memory.WriteState(k, v)
			}

			gotCert, gotKey, err := s.ReadTLSCertAndKey(tt.domain)
			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("ReadTLSCertAndKey() error = nil, want error containing %v", tt.wantErr)
					return
				}
				if !strings.Contains(err.Error(), tt.wantErr.Error()) {
					t.Errorf("ReadTLSCertAndKey() error = %v, want error containing %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Errorf("ReadTLSCertAndKey() unexpected error: %v", err)
				return
			}

			if !bytes.Equal(gotCert, tt.wantCert) {
				t.Errorf("ReadTLSCertAndKey() gotCert = %v, want %v", gotCert, tt.wantCert)
			}
			if !bytes.Equal(gotKey, tt.wantKey) {
				t.Errorf("ReadTLSCertAndKey() gotKey = %v, want %v", gotKey, tt.wantKey)
			}

			// Verify memory store contents after operation
			if tt.wantMemoryStore != nil {
				for key, want := range tt.wantMemoryStore {
					got, err := s.memory.ReadState(key)
					if err != nil {
						t.Errorf("reading from memory store: %v", err)
						continue
					}
					if !bytes.Equal(got, want) {
						t.Errorf("memory store key %q = %v, want %v", key, got, want)
					}
				}
			}
		})
	}
}

func TestReadTLSCertAndKeyWriteReplicaCache(t *testing.T) {
	const testDomain = "my-app.tailnetxyz.ts.net"

	var (
		secretData   map[string][]byte
		secretGetErr error
		gets         int
		lastTimeout  time.Duration
	)
	client := &kubeclient.FakeClient{
		GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
			gets++
			if deadline, ok := ctx.Deadline(); ok {
				lastTimeout = time.Until(deadline)
			}
			if secretGetErr != nil {
				return nil, secretGetErr
			}
			return &kubeapi.Secret{Data: secretData}, nil
		},
		JSONPatchResourceImpl: func(context.Context, string, string, []kubeclient.JSONPatch) error {
			return nil
		},
	}
	clock := tstest.NewClock(tstest.ClockOpts{})
	s := &Store{
		client:        client,
		secretName:    "ts-state",
		certShareMode: "rw",
		clock:         tstime.DefaultClock{Clock: clock},
		logf:          t.Logf,
	}
	tlsData := func(cert, key string) map[string][]byte {
		return map[string][]byte{"tls.crt": []byte(cert), "tls.key": []byte(key)}
	}

	steps := []struct {
		name         string
		advance      time.Duration
		secretData   map[string][]byte
		secretGetErr error
		// write, if set, writes cert and key with WriteTLSCertAndKey
		// before the read.
		write       map[string][]byte
		wantCert    string
		wantKey     string
		wantErr     error
		wantGet     bool
		wantTimeout time.Duration // max GetSecret timeout, if wantGet
	}{
		{
			name:         "no_cache_api_error",
			secretGetErr: errors.New("api error"),
			wantErr:      errors.New("api error"),
			wantGet:      true,
			wantTimeout:  timeout,
		},
		{
			name:        "first_read_from_secret",
			secretData:  tlsData("cert-a", "key-a"),
			wantCert:    "cert-a",
			wantKey:     "key-a",
			wantGet:     true,
			wantTimeout: timeout,
		},
		{
			name:       "within_ttl_served_from_cache",
			advance:    rwCertTTL / 2,
			secretData: tlsData("cert-b", "key-b"),
			wantCert:   "cert-a",
			wantKey:    "key-a",
		},
		{
			name:        "after_ttl_read_from_secret",
			advance:     rwCertTTL,
			secretData:  tlsData("cert-b", "key-b"),
			wantCert:    "cert-b",
			wantKey:     "key-b",
			wantGet:     true,
			wantTimeout: rwCertFallbackTimeout,
		},
		{
			name:         "after_ttl_api_error_serves_last_known_good",
			advance:      rwCertTTL,
			secretGetErr: errors.New("api error"),
			wantCert:     "cert-b",
			wantKey:      "key-b",
			wantGet:      true,
			wantTimeout:  rwCertFallbackTimeout,
		},
		{
			name:         "after_fallback_served_from_cache",
			advance:      rwCertTTL / 2,
			secretGetErr: errors.New("api error"),
			wantCert:     "cert-b",
			wantKey:      "key-b",
		},
		{
			name:       "after_ttl_secret_emptied",
			advance:    rwCertTTL,
			secretData: map[string][]byte{},
			wantErr:    ipn.ErrStateNotExist,
			wantGet:    true,
		},
		{
			name:         "emptied_secret_clears_cache",
			secretGetErr: errors.New("api error"),
			wantErr:      errors.New("api error"),
			wantGet:      true,
			wantTimeout:  timeout,
		},
		{
			name:       "written_cert_served_from_cache",
			write:      tlsData("cert-c", "key-c"),
			secretData: tlsData("cert-c", "key-c"),
			wantCert:   "cert-c",
			wantKey:    "key-c",
		},
		{
			name:         "after_ttl_secret_not_found",
			advance:      rwCertTTL,
			secretGetErr: &kubeapi.Status{Code: 404},
			wantErr:      ipn.ErrStateNotExist,
			wantGet:      true,
		},
		{
			name:         "not_found_clears_cache",
			secretGetErr: errors.New("api error"),
			wantErr:      errors.New("api error"),
			wantGet:      true,
			wantTimeout:  timeout,
		},
		{
			name:       "written_cert_served_from_cache_again",
			write:      tlsData("cert-d", "key-d"),
			secretData: tlsData("cert-d", "key-d"),
			wantCert:   "cert-d",
			wantKey:    "key-d",
		},
		{
			name:         "after_ttl_secret_forbidden",
			advance:      rwCertTTL,
			secretGetErr: &kubeapi.Status{Code: 403},
			wantErr:      ipn.ErrStateNotExist,
			wantGet:      true,
		},
		{
			name:         "forbidden_clears_cache",
			secretGetErr: errors.New("api error"),
			wantErr:      errors.New("api error"),
			wantGet:      true,
			wantTimeout:  timeout,
		},
	}
	for _, st := range steps {
		clock.Advance(st.advance)
		secretData = st.secretData
		secretGetErr = st.secretGetErr
		if st.write != nil {
			if err := s.WriteTLSCertAndKey(testDomain, st.write["tls.crt"], st.write["tls.key"]); err != nil {
				t.Fatalf("%s: WriteTLSCertAndKey: %v", st.name, err)
			}
		}
		gets = 0

		cert, key, err := s.ReadTLSCertAndKey(testDomain)
		switch {
		case st.wantErr != nil:
			if err == nil || !strings.Contains(err.Error(), st.wantErr.Error()) {
				t.Errorf("%s: got error %v, want error containing %v", st.name, err, st.wantErr)
			}
		case err != nil:
			t.Errorf("%s: unexpected error: %v", st.name, err)
		default:
			if string(cert) != st.wantCert || string(key) != st.wantKey {
				t.Errorf("%s: got cert %q key %q, want cert %q key %q", st.name, cert, key, st.wantCert, st.wantKey)
			}
		}
		if gotGet := gets > 0; gotGet != st.wantGet {
			t.Errorf("%s: read Secret = %v, want %v", st.name, gotGet, st.wantGet)
		}
		if st.wantGet && st.wantTimeout != 0 && (lastTimeout > st.wantTimeout || lastTimeout < st.wantTimeout-time.Second) {
			t.Errorf("%s: GetSecret timeout = %v, want %v", st.name, lastTimeout, st.wantTimeout)
		}
	}
}

// TestReadTLSCertAndKeyWriteReplicaWriteDuringRead tests that a cert Secret
// read that is in flight when WriteTLSCertAndKey writes a new cert doesn't
// replace or remove the new cert in the write replica's cache.
func TestReadTLSCertAndKeyWriteReplicaWriteDuringRead(t *testing.T) {
	const testDomain = "my-app.tailnetxyz.ts.net"

	tests := []struct {
		name string
		// cached, if set, is cached and expired before the read.
		cached string
		// secretData and secretGetErr are what the in-flight read gets.
		secretData   map[string][]byte
		secretGetErr error
		wantCert     string
		wantErr      error
	}{
		{
			name:       "read_returns_old_cert",
			secretData: map[string][]byte{"tls.crt": []byte("cert-old"), "tls.key": []byte("key-old")},
			wantCert:   "cert-old",
		},
		{
			name:         "read_returns_not_found",
			secretGetErr: &kubeapi.Status{Code: 404},
			wantErr:      ipn.ErrStateNotExist,
		},
		{
			name:       "read_returns_old_cert_with_cached_cert",
			cached:     "cert-old",
			secretData: map[string][]byte{"tls.crt": []byte("cert-old"), "tls.key": []byte("key-old")},
			wantCert:   "cert-old",
		},
		{
			name:         "read_returns_not_found_with_cached_cert",
			cached:       "cert-old",
			secretGetErr: &kubeapi.Status{Code: 404},
			wantErr:      ipn.ErrStateNotExist,
		},
		{
			name:         "read_returns_api_error_with_cached_cert",
			cached:       "cert-old",
			secretGetErr: errors.New("api error"),
			wantCert:     "cert-old",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gets atomic.Int32
			getStarted := make(chan struct{})
			releaseGet := make(chan struct{})
			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					if gets.Add(1) > 1 {
						// WriteTLSCertAndKey reads the Secret
						// before it updates it.
						return &kubeapi.Secret{Data: map[string][]byte{"tls.crt": []byte("cert-new"), "tls.key": []byte("key-new")}}, nil
					}
					close(getStarted)
					<-releaseGet
					if tt.secretGetErr != nil {
						return nil, tt.secretGetErr
					}
					return &kubeapi.Secret{Data: tt.secretData}, nil
				},
				JSONPatchResourceImpl: func(context.Context, string, string, []kubeclient.JSONPatch) error {
					return nil
				},
				UpdateSecretImpl: func(context.Context, *kubeapi.Secret) error {
					return nil
				},
			}
			clock := tstest.NewClock(tstest.ClockOpts{})
			s := &Store{
				client:        client,
				secretName:    "ts-state",
				certShareMode: "rw",
				clock:         tstime.DefaultClock{Clock: clock},
				logf:          t.Logf,
			}
			if tt.cached != "" {
				s.setRWCert(testDomain, []byte(tt.cached), []byte("key"))
				clock.Advance(rwCertTTL)
			}

			type result struct {
				cert []byte
				err  error
			}
			done := make(chan result)
			go func() {
				cert, _, err := s.ReadTLSCertAndKey(testDomain)
				done <- result{cert, err}
			}()
			<-getStarted
			if err := s.WriteTLSCertAndKey(testDomain, []byte("cert-new"), []byte("key-new")); err != nil {
				t.Fatalf("WriteTLSCertAndKey: %v", err)
			}
			close(releaseGet)

			res := <-done
			if tt.wantErr != nil {
				if !errors.Is(res.err, tt.wantErr) {
					t.Errorf("in-flight read: got error %v, want %v", res.err, tt.wantErr)
				}
			} else if res.err != nil || string(res.cert) != tt.wantCert {
				t.Errorf("in-flight read: got cert %q, error %v, want cert %q", res.cert, res.err, tt.wantCert)
			}

			// The next read must serve the new cert from the cache.
			getsBefore := gets.Load()
			cert, key, err := s.ReadTLSCertAndKey(testDomain)
			if err != nil {
				t.Fatalf("next read: %v", err)
			}
			if string(cert) != "cert-new" || string(key) != "key-new" {
				t.Errorf("next read: got cert %q key %q, want cert %q key %q", cert, key, "cert-new", "key-new")
			}
			if gets.Load() != getsBefore {
				t.Errorf("next read: read Secret, want cached cert")
			}
		})
	}
}

// TestWriteTLSCertAndKeyWriteReplicaCopiesCert tests that a write replica
// caches copies of the cert and key that it writes, so that a caller that
// modifies them afterwards doesn't change the cached cert.
func TestWriteTLSCertAndKeyWriteReplicaCopiesCert(t *testing.T) {
	const testDomain = "my-app.tailnetxyz.ts.net"

	client := &kubeclient.FakeClient{
		GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
			return &kubeapi.Secret{Data: map[string][]byte{"tls.crt": []byte("cert"), "tls.key": []byte("key")}}, nil
		},
		JSONPatchResourceImpl: func(context.Context, string, string, []kubeclient.JSONPatch) error {
			return nil
		},
	}
	s := &Store{
		client:        client,
		secretName:    "ts-state",
		certShareMode: "rw",
		logf:          t.Logf,
	}
	cert, key := []byte("cert"), []byte("key")
	if err := s.WriteTLSCertAndKey(testDomain, cert, key); err != nil {
		t.Fatalf("WriteTLSCertAndKey: %v", err)
	}
	copy(cert, "XXXX")
	copy(key, "XXX")

	gotCert, gotKey, err := s.ReadTLSCertAndKey(testDomain)
	if err != nil {
		t.Fatalf("ReadTLSCertAndKey: %v", err)
	}
	if string(gotCert) != "cert" || string(gotKey) != "key" {
		t.Errorf("got cert %q key %q, want cert %q key %q", gotCert, gotKey, "cert", "key")
	}
}

// TestReadTLSCertAndKeyWriteReplicaConcurrentReads tests that concurrent
// reads of an expired cached cert read the cert Secret only once.
func TestReadTLSCertAndKeyWriteReplicaConcurrentReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			testDomain = "my-app.tailnetxyz.ts.net"
			readers    = 10
		)
		var gets atomic.Int32
		releaseGet := make(chan struct{})
		client := &kubeclient.FakeClient{
			GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
				gets.Add(1)
				<-releaseGet
				return &kubeapi.Secret{Data: map[string][]byte{"tls.crt": []byte("cert-new"), "tls.key": []byte("key-new")}}, nil
			},
		}
		clock := tstest.NewClock(tstest.ClockOpts{})
		s := &Store{
			client:        client,
			secretName:    "ts-state",
			certShareMode: "rw",
			clock:         tstime.DefaultClock{Clock: clock},
			logf:          t.Logf,
		}
		s.setRWCert(testDomain, []byte("cert-old"), []byte("key-old"))
		clock.Advance(rwCertTTL)

		var wg sync.WaitGroup
		for range readers {
			wg.Go(func() {
				cert, _, err := s.ReadTLSCertAndKey(testDomain)
				if err != nil || string(cert) != "cert-new" {
					t.Errorf("got cert %q, error %v, want cert %q", cert, err, "cert-new")
				}
			})
		}
		// Wait for all readers to block on the in-flight read.
		synctest.Wait()
		close(releaseGet)
		wg.Wait()

		if got := gets.Load(); got != 1 {
			t.Errorf("GetSecret called %d times, want 1", got)
		}
	})
}

func TestNewWithClient(t *testing.T) {
	const (
		secretName = "ts-state"
		testCert   = "fake-cert"
		testKey    = "fake-key"
	)

	certSecretsLabels := map[string]string{
		"tailscale.com/secret-type": kubetypes.LabelSecretTypeCerts,
		"tailscale.com/managed":     "true",
		"tailscale.com/proxy-group": "ingress-proxies",
	}

	// Helper function to create Secret objects for testing
	makeSecret := func(name string, labels map[string]string, certSuffix string) kubeapi.Secret {
		return kubeapi.Secret{
			ObjectMeta: kubeapi.ObjectMeta{
				Name:   name,
				Labels: labels,
			},
			Data: map[string][]byte{
				"tls.crt": []byte(testCert + certSuffix),
				"tls.key": []byte(testKey + certSuffix),
			},
		}
	}

	tests := []struct {
		name                    string
		stateSecretContents     map[string][]byte // data in state Secret
		TLSSecrets              []kubeapi.Secret  // list of TLS cert Secrets
		certMode                string
		secretGetErr            error // error to return from GetSecret
		wantMemoryStoreContents map[ipn.StateKey][]byte
		wantErr                 error
	}{
		{
			name:                    "empty_state_secret",
			stateSecretContents:     map[string][]byte{},
			wantMemoryStoreContents: map[ipn.StateKey][]byte{},
		},
		{
			name:                    "state_secret_not_found",
			secretGetErr:            &kubeapi.Status{Code: 404},
			wantMemoryStoreContents: map[ipn.StateKey][]byte{},
		},
		{
			name:         "state_secret_get_error",
			secretGetErr: fmt.Errorf("some error"),
			wantErr:      fmt.Errorf("error loading state from kube Secret: some error"),
		},
		{
			name: "load_existing_state",
			stateSecretContents: map[string][]byte{
				"foo": []byte("bar"),
				"baz": []byte("qux"),
			},
			wantMemoryStoreContents: map[ipn.StateKey][]byte{
				"foo": []byte("bar"),
				"baz": []byte("qux"),
			},
		},
		{
			name:     "do_not_preload_certs_in_read_only_mode",
			certMode: "ro",
			stateSecretContents: map[string][]byte{
				"foo": []byte("bar"),
			},
			TLSSecrets: []kubeapi.Secret{
				makeSecret("app1.tailnetxyz.ts.net", certSecretsLabels, "1"),
				makeSecret("app2.tailnetxyz.ts.net", certSecretsLabels, "2"),
				makeSecret("some-other-secret", nil, "3"),
				makeSecret("app3.other-proxies.ts.net", map[string]string{
					"tailscale.com/secret-type": kubetypes.LabelSecretTypeCerts,
					"tailscale.com/managed":     "true",
					"tailscale.com/proxy-group": "some-other-proxygroup",
				}, "4"),
			},
			wantMemoryStoreContents: map[ipn.StateKey][]byte{
				"foo": []byte("bar"),
			},
		},
		{
			name:     "do_not_load_certs_in_read_write_mode",
			certMode: "rw",
			stateSecretContents: map[string][]byte{
				"foo": []byte("bar"),
			},
			TLSSecrets: []kubeapi.Secret{
				makeSecret("app1.tailnetxyz.ts.net", certSecretsLabels, "1"),
				makeSecret("app2.tailnetxyz.ts.net", certSecretsLabels, "2"),
				makeSecret("some-other-secret", nil, "3"),
				makeSecret("app3.other-proxies.ts.net", map[string]string{
					"tailscale.com/secret-type": kubetypes.LabelSecretTypeCerts,
					"tailscale.com/managed":     "true",
					"tailscale.com/proxy-group": "some-other-proxygroup",
				}, "4"),
			},
			wantMemoryStoreContents: map[ipn.StateKey][]byte{
				"foo": []byte("bar"),
			},
		},
		{
			name:     "cert_secrets_not_loaded_when_not_in_share_mode",
			certMode: "",
			stateSecretContents: map[string][]byte{
				"foo": []byte("bar"),
			},
			TLSSecrets: []kubeapi.Secret{
				makeSecret("app1.tailnetxyz.ts.net", certSecretsLabels, "1"),
			},
			wantMemoryStoreContents: map[ipn.StateKey][]byte{
				"foo": []byte("bar"),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_CERT_SHARE_MODE", tt.certMode)

			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					if tt.secretGetErr != nil {
						return nil, tt.secretGetErr
					}
					if name == secretName {
						return &kubeapi.Secret{Data: tt.stateSecretContents}, nil
					}
					for _, secret := range tt.TLSSecrets {
						if secret.Name == name {
							return &secret, nil
						}
					}
					return nil, &kubeapi.Status{Code: 404}
				},
				CheckSecretPermissionsImpl: func(ctx context.Context, name string) (bool, bool, error) {
					return true, true, nil
				},
				ListSecretsImpl: func(ctx context.Context, selector map[string]string) (*kubeapi.SecretList, error) {
					t.Errorf("unexpected ListSecrets(%v) call", selector)
					return nil, &kubeapi.Status{Code: 403}
				},
			}

			s, err := newWithClient(t.Logf, client, secretName)
			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("NewWithClient() error = nil, want error containing %v", tt.wantErr)
					return
				}
				if !strings.Contains(err.Error(), tt.wantErr.Error()) {
					t.Errorf("NewWithClient() error = %v, want error containing %v", err, tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Errorf("NewWithClient() unexpected error: %v", err)
				return
			}

			// Verify memory store contents
			gotJSON, err := s.memory.ExportToJSON()
			if err != nil {
				t.Errorf("ExportToJSON failed: %v", err)
				return
			}
			var got map[ipn.StateKey][]byte
			if err := json.Unmarshal(gotJSON, &got); err != nil {
				t.Errorf("failed to unmarshal memory store JSON: %v", err)
				return
			}
			want := tt.wantMemoryStoreContents
			if want == nil {
				want = map[ipn.StateKey][]byte{}
			}
			if diff := cmp.Diff(got, want); diff != "" {
				t.Errorf("memory store contents mismatch (-got +want):\n%s", diff)
			}
		})
	}
}

func TestReloadCerts(t *testing.T) {
	const domain = "app1.tailnetxyz.ts.net"
	tlsSecret := func(cert string) *kubeapi.Secret {
		return &kubeapi.Secret{
			ObjectMeta: kubeapi.ObjectMeta{Name: domain},
			Data: map[string][]byte{
				"tls.crt": []byte(cert),
				"tls.key": []byte(cert + "-key"),
			},
		}
	}

	tests := []struct {
		name      string
		reloaded  *kubeapi.Secret // cert Secret at reload time, nil if deleted
		reloadErr error           // GetSecret error at reload time
		restored  *kubeapi.Secret // cert Secret recreated before a second reload
		wantCert  string
		wantLog   bool
	}{
		{
			name:     "loads_renewed_cert",
			reloaded: tlsSecret("renewed"),
			wantCert: "renewed",
		},
		{
			name:     "keeps_cert_when_secret_deleted",
			restored: tlsSecret("recreated"),
			wantCert: "original",
		},
		{
			name:      "keeps_cert_when_access_removed",
			reloadErr: &kubeapi.Status{Code: 403},
			restored:  tlsSecret("recreated"),
			wantCert:  "original",
		},
		{
			name:      "keeps_cert_and_logs_other_errors",
			reloadErr: &kubeapi.Status{Code: 500},
			wantCert:  "original",
			wantLog:   true,
		},
		{
			name:     "keeps_cert_when_secret_has_no_tls_data",
			reloaded: &kubeapi.Secret{ObjectMeta: kubeapi.ObjectMeta{Name: domain}},
			wantCert: "original",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secrets := map[string]*kubeapi.Secret{
				domain:                   tlsSecret("original"),
				"app2.tailnetxyz.ts.net": tlsSecret("not-served"),
			}
			var gets []string
			var getErr error
			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					gets = append(gets, name)
					if getErr != nil {
						return nil, getErr
					}
					if s, ok := secrets[name]; ok {
						return s, nil
					}
					return nil, &kubeapi.Status{Code: 404}
				},
				ListSecretsImpl: func(ctx context.Context, selector map[string]string) (*kubeapi.SecretList, error) {
					t.Errorf("unexpected ListSecrets(%v) call", selector)
					return nil, &kubeapi.Status{Code: 403}
				},
			}
			var logs []string
			s := &Store{
				client:        client,
				secretName:    "ts-state",
				certShareMode: "ro",
				memory:        mem.Store{},
				logf: func(format string, args ...any) {
					logs = append(logs, fmt.Sprintf(format, args...))
				},
			}

			if _, _, err := s.ReadTLSCertAndKey(domain); err != nil {
				t.Fatalf("ReadTLSCertAndKey() unexpected error: %v", err)
			}
			if tt.reloaded == nil {
				delete(secrets, domain)
			} else {
				secrets[domain] = tt.reloaded
			}
			getErr = tt.reloadErr
			gets = nil

			s.reloadCerts(t.Context())

			if diff := cmp.Diff([]string{domain}, gets); diff != "" {
				t.Errorf("reloadCerts() GetSecret calls mismatch (-want +got):\n%s", diff)
			}
			if gotLog := len(logs) > 0; gotLog != tt.wantLog {
				t.Errorf("reloadCerts() logs = %q, want logs: %v", logs, tt.wantLog)
			}
			for _, log := range logs {
				if strings.Contains(log, "[unexpected]") {
					t.Errorf("reloadCerts() logged %q, want no [unexpected] logs", log)
				}
			}
			getErr = nil
			cert, _, err := s.ReadTLSCertAndKey(domain)
			if err != nil {
				t.Fatalf("ReadTLSCertAndKey() unexpected error: %v", err)
			}
			if string(cert) != tt.wantCert {
				t.Errorf("ReadTLSCertAndKey() cert = %q, want %q", cert, tt.wantCert)
			}

			if tt.restored == nil {
				return
			}
			secrets[domain] = tt.restored
			s.reloadCerts(t.Context())
			cert, _, err = s.ReadTLSCertAndKey(domain)
			if err != nil {
				t.Fatalf("ReadTLSCertAndKey() unexpected error: %v", err)
			}
			if want := string(tt.restored.Data["tls.crt"]); string(cert) != want {
				t.Errorf("ReadTLSCertAndKey() after recreation cert = %q, want %q", cert, want)
			}
		})
	}
}

func TestSharedACMEAccountKey(t *testing.T) {
	const (
		stateSecretName  = "ingress-proxies-0"
		sharedSecretName = kubetypes.ACMEAccountsSecretName
		sharedField      = "my-tailnet" + kubetypes.ACMEAccountKeySuffix
	)
	existingKey := []byte("-----BEGIN PRIVATE KEY-----\nexisting\n-----END PRIVATE KEY-----")
	freshKey := []byte("-----BEGIN PRIVATE KEY-----\nfresh\n-----END PRIVATE KEY-----")

	tests := []struct {
		name             string
		certMode         string
		stateSecret      map[string][]byte
		sharedSecret     map[string][]byte // nil = Secret does not exist
		envSecretName    string
		envField         string
		writeAfterInit   []byte // if non-nil, call WriteState(acmeAccountStateKey, …) after init
		wantMemoryACME   []byte
		wantSharedSecret map[string][]byte
		wantStateSecret  map[string][]byte // optional: when set, asserts state Secret was not touched on the ACME path
		wantPreAdopted   []byte            // expected s.preAdoptedLocalKey (sha256 of pre-adoption local key)
	}{
		{
			name:             "adopts_shared_key_when_present",
			certMode:         "rw",
			envSecretName:    sharedSecretName,
			envField:         sharedField,
			stateSecret:      map[string][]byte{},
			sharedSecret:     map[string][]byte{sharedField: existingKey},
			wantMemoryACME:   existingKey,
			wantSharedSecret: map[string][]byte{sharedField: existingKey},
		},
		{
			name:          "shared_overrides_per_pod_key",
			certMode:      "rw",
			envSecretName: sharedSecretName,
			envField:      sharedField,
			stateSecret: map[string][]byte{
				acmeAccountStateKey: freshKey, // would be stale
			},
			sharedSecret:     map[string][]byte{sharedField: existingKey},
			wantMemoryACME:   existingKey,
			wantSharedSecret: map[string][]byte{sharedField: existingKey},
			wantPreAdopted:   sha256Sum(freshKey),
		},
		{
			name:          "adopting_matching_local_leaves_preadopted_nil",
			certMode:      "rw",
			envSecretName: sharedSecretName,
			envField:      sharedField,
			stateSecret: map[string][]byte{
				acmeAccountStateKey: existingKey, // matches shared
			},
			sharedSecret:     map[string][]byte{sharedField: existingKey},
			wantMemoryACME:   existingKey,
			wantSharedSecret: map[string][]byte{sharedField: existingKey},
		},
		{
			name:          "migrates_per_pod_key_when_shared_field_empty",
			certMode:      "rw",
			envSecretName: sharedSecretName,
			envField:      sharedField,
			stateSecret: map[string][]byte{
				acmeAccountStateKey: existingKey,
			},
			sharedSecret:     map[string][]byte{}, // exists but no field for this tailnet
			wantMemoryACME:   existingKey,
			wantSharedSecret: map[string][]byte{sharedField: existingKey},
		},
		{
			name:             "no_op_when_no_keys_anywhere",
			certMode:         "rw",
			envSecretName:    sharedSecretName,
			envField:         sharedField,
			stateSecret:      map[string][]byte{},
			sharedSecret:     map[string][]byte{},
			wantMemoryACME:   nil,
			wantSharedSecret: map[string][]byte{},
		},
		{
			name:          "ro_mode_ignores_env_vars",
			certMode:      "ro",
			envSecretName: sharedSecretName,
			envField:      sharedField,
			stateSecret: map[string][]byte{
				acmeAccountStateKey: freshKey,
			},
			sharedSecret:   map[string][]byte{sharedField: existingKey},
			wantMemoryACME: freshKey, // per-pod copy stays; shared Secret never consulted
		},
		{
			name:             "write_routes_to_shared_secret",
			certMode:         "rw",
			envSecretName:    sharedSecretName,
			envField:         sharedField,
			stateSecret:      map[string][]byte{},
			sharedSecret:     map[string][]byte{},
			writeAfterInit:   freshKey,
			wantMemoryACME:   freshKey,
			wantSharedSecret: map[string][]byte{sharedField: freshKey},
			wantStateSecret:  map[string][]byte{}, // state Secret untouched by the ACME write
		},
		{
			name:             "write_in_ro_mode_goes_to_state_secret",
			certMode:         "ro",
			envSecretName:    sharedSecretName,
			envField:         sharedField,
			stateSecret:      map[string][]byte{},
			sharedSecret:     map[string][]byte{},
			writeAfterInit:   freshKey,
			wantMemoryACME:   freshKey,
			wantSharedSecret: map[string][]byte{}, // env vars ignored in ro mode
			wantStateSecret:  map[string][]byte{acmeAccountStateKey: freshKey},
		},
		{
			name:          "no_env_vars_routes_to_state_secret",
			certMode:      "rw",
			envSecretName: "", // shared account disabled
			envField:      "",
			stateSecret: map[string][]byte{
				acmeAccountStateKey: existingKey,
			},
			sharedSecret:    nil, // does not exist; should not be touched
			wantMemoryACME:  existingKey,
			wantStateSecret: map[string][]byte{acmeAccountStateKey: existingKey},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TS_CERT_SHARE_MODE", tt.certMode)
			t.Setenv("TS_ACME_ACCOUNT_SECRET_NAME", tt.envSecretName)
			t.Setenv("TS_ACME_ACCOUNT_FIELD", tt.envField)

			stateData := cloneMap(tt.stateSecret)
			sharedData := cloneMap(tt.sharedSecret)
			sharedExists := tt.sharedSecret != nil

			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					switch name {
					case stateSecretName:
						return &kubeapi.Secret{Data: stateData}, nil
					case sharedSecretName:
						if !sharedExists {
							return nil, &kubeapi.Status{Code: 404}
						}
						return &kubeapi.Secret{Data: sharedData}, nil
					}
					return nil, &kubeapi.Status{Code: 404}
				},
				CheckSecretPermissionsImpl: func(ctx context.Context, name string) (bool, bool, error) {
					return true, true, nil
				},
				JSONPatchResourceImpl: func(ctx context.Context, name, resourceType string, patches []kubeclient.JSONPatch) error {
					var target *map[string][]byte
					switch name {
					case stateSecretName:
						target = &stateData
					case sharedSecretName:
						target = &sharedData
						sharedExists = true
					default:
						t.Errorf("unexpected patch target Secret %q", name)
						return nil
					}
					if *target == nil {
						*target = map[string][]byte{}
					}
					for _, p := range patches {
						if p.Op == "add" && p.Path == "/data" {
							*target = p.Value.(map[string][]byte)
						} else if p.Op == "add" && strings.HasPrefix(p.Path, "/data/") {
							key := strings.TrimPrefix(p.Path, "/data/")
							(*target)[key] = p.Value.([]byte)
						}
					}
					return nil
				},
				CreateSecretImpl: func(ctx context.Context, s *kubeapi.Secret) error {
					switch s.Name {
					case stateSecretName:
						stateData = s.Data
					case sharedSecretName:
						sharedData = s.Data
						sharedExists = true
					default:
						t.Errorf("unexpected create target Secret %q", s.Name)
					}
					return nil
				},
				ListSecretsImpl: func(ctx context.Context, selector map[string]string) (*kubeapi.SecretList, error) {
					// Used by ro-mode TLS Secret preload; irrelevant to this test.
					return &kubeapi.SecretList{}, nil
				},
			}

			s, err := newWithClient(t.Logf, client, stateSecretName)
			if err != nil {
				t.Fatalf("newWithClient: %v", err)
			}

			if tt.writeAfterInit != nil {
				if err := s.WriteState(ipn.StateKey(acmeAccountStateKey), tt.writeAfterInit); err != nil {
					t.Fatalf("WriteState(ACME key): %v", err)
				}
			}

			gotMemACME, err := s.memory.ReadState(ipn.StateKey(acmeAccountStateKey))
			if err != nil && tt.wantMemoryACME != nil {
				t.Errorf("memory ReadState(ACME key): %v", err)
			}
			if !bytes.Equal(gotMemACME, tt.wantMemoryACME) {
				t.Errorf("memory ACME key = %q, want %q", gotMemACME, tt.wantMemoryACME)
			}
			if tt.wantSharedSecret != nil {
				if diff := cmp.Diff(sharedData, tt.wantSharedSecret); diff != "" {
					t.Errorf("shared Secret contents mismatch (-got +want):\n%s", diff)
				}
			}
			if tt.wantStateSecret != nil {
				if diff := cmp.Diff(stateData, tt.wantStateSecret); diff != "" {
					t.Errorf("state Secret contents mismatch (-got +want):\n%s", diff)
				}
			}
			if !bytes.Equal(s.preAdoptedLocalKey, tt.wantPreAdopted) {
				t.Errorf("preAdoptedLocalKey = %x, want %x", s.preAdoptedLocalKey, tt.wantPreAdopted)
			}
		})
	}
}

func cloneMap(m map[string][]byte) map[string][]byte {
	if m == nil {
		return nil
	}
	out := make(map[string][]byte, len(m))
	for k, v := range m {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func TestShouldUseARIReplacesForRenewal(t *testing.T) {
	const domain = "app.tailnetxyz.ts.net"
	acmeKey := []byte("-----BEGIN PRIVATE KEY-----\ncurrent\n-----END PRIVATE KEY-----")
	otherKey := []byte("-----BEGIN PRIVATE KEY-----\nother\n-----END PRIVATE KEY-----")
	curFP := sha256Sum(acmeKey)
	otherFP := sha256Sum(otherKey)

	tests := []struct {
		name          string
		certShareMode string
		sharedSecret  string
		acmeInMemory  []byte // per-pod ACME key present in memory
		preAdopted    []byte // sha256 of pre-adoption local key (foreign-key path)
		certSecret    map[string][]byte
		certGetErr    error
		want          bool
		wantErr       bool
	}{
		{
			name:          "non_rw_mode_returns_true",
			certShareMode: "",
			want:          true,
		},
		{
			name:          "ro_mode_returns_true",
			certShareMode: "ro",
			want:          true,
		},
		{
			name:          "no_acme_key_returns_true",
			certShareMode: "rw",
			want:          true,
		},
		{
			name:          "cert_not_found_returns_true",
			certShareMode: "rw",
			acmeInMemory:  acmeKey,
			certGetErr:    &kubeapi.Status{Code: 404},
			want:          true,
		},
		{
			name:          "cert_get_error_returns_true_with_err",
			certShareMode: "rw",
			acmeInMemory:  acmeKey,
			certGetErr:    fmt.Errorf("api down"),
			want:          true,
			wantErr:       true,
		},
		{
			name:          "fingerprint_matches",
			certShareMode: "rw",
			acmeInMemory:  acmeKey,
			certSecret:    map[string][]byte{keyACMEAcctFP: curFP},
			want:          true,
		},
		{
			name:          "fingerprint_differs",
			certShareMode: "rw",
			acmeInMemory:  acmeKey,
			certSecret:    map[string][]byte{keyACMEAcctFP: otherFP},
			want:          false,
		},
		{
			name:          "legacy_cert_no_preadopted_returns_true",
			certShareMode: "rw",
			acmeInMemory:  acmeKey,
			certSecret:    map[string][]byte{}, // no fingerprint field
			want:          true,
		},
		{
			name:          "legacy_cert_with_preadopted_returns_false",
			certShareMode: "rw",
			acmeInMemory:  acmeKey,
			preAdopted:    sha256Sum(otherKey),
			certSecret:    map[string][]byte{}, // no fingerprint field
			want:          false,
		},
		{
			name:          "legacy_cert_with_shared_account_returns_false",
			certShareMode: "rw",
			sharedSecret:  "tailscale-acme-accounts",
			acmeInMemory:  acmeKey,
			certSecret:    map[string][]byte{},
			want:          false,
		},
		{
			name:          "shared_account_fingerprint_matches",
			certShareMode: "rw",
			sharedSecret:  "tailscale-acme-accounts",
			acmeInMemory:  acmeKey,
			certSecret:    map[string][]byte{keyACMEAcctFP: curFP},
			want:          true,
		},
		{
			name:          "shared_account_fingerprint_differs",
			certShareMode: "rw",
			sharedSecret:  "tailscale-acme-accounts",
			acmeInMemory:  acmeKey,
			certSecret:    map[string][]byte{keyACMEAcctFP: otherFP},
			want:          false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					if tt.certGetErr != nil {
						return nil, tt.certGetErr
					}
					return &kubeapi.Secret{Data: tt.certSecret}, nil
				},
			}
			s := &Store{
				client:                 client,
				certShareMode:          tt.certShareMode,
				acmeAccountsSecretName: tt.sharedSecret,
				memory:                 mem.Store{},
				preAdoptedLocalKey:     tt.preAdopted,
				logf:                   t.Logf,
			}
			if len(tt.acmeInMemory) > 0 {
				s.memory.WriteState(ipn.StateKey(acmeAccountStateKey), tt.acmeInMemory)
			}

			got, err := s.ShouldUseARIReplacesForRenewal(domain)
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v, wantErr = %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWriteTLSCertAndKeyStampsFingerprint(t *testing.T) {
	const domain = "app.tailnetxyz.ts.net"
	acmeKey := []byte("-----BEGIN PRIVATE KEY-----\naccount\n-----END PRIVATE KEY-----")
	wantFP := sha256Sum(acmeKey)

	tests := []struct {
		name         string
		certMode     string
		acmeInMemory []byte
		wantFP       []byte // expected value of keyACMEAcctFP field; nil means field must be absent
	}{
		{
			name:         "rw_mode_with_acme_key_stamps_fingerprint",
			certMode:     "rw",
			acmeInMemory: acmeKey,
			wantFP:       wantFP,
		},
		{
			name:     "rw_mode_no_acme_key_no_stamp",
			certMode: "rw",
		},
		{
			name:         "non_share_mode_no_stamp",
			certMode:     "",
			acmeInMemory: acmeKey,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := map[string][]byte{}
			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					return &kubeapi.Secret{Data: secret}, nil
				},
				CheckSecretPermissionsImpl: func(ctx context.Context, name string) (bool, bool, error) {
					return true, true, nil
				},
				JSONPatchResourceImpl: func(ctx context.Context, name, resourceType string, patches []kubeclient.JSONPatch) error {
					for _, p := range patches {
						if p.Op == "add" && p.Path == "/data" {
							secret = p.Value.(map[string][]byte)
						} else if p.Op == "add" && strings.HasPrefix(p.Path, "/data/") {
							secret[strings.TrimPrefix(p.Path, "/data/")] = p.Value.([]byte)
						}
					}
					return nil
				},
			}
			s := &Store{
				client:        client,
				canPatch:      true,
				secretName:    "ts-state",
				certShareMode: tt.certMode,
				memory:        mem.Store{},
				logf:          t.Logf,
			}
			if len(tt.acmeInMemory) > 0 {
				s.memory.WriteState(ipn.StateKey(acmeAccountStateKey), tt.acmeInMemory)
			}

			if err := s.WriteTLSCertAndKey(domain, []byte("cert"), []byte("key")); err != nil {
				t.Fatalf("WriteTLSCertAndKey: %v", err)
			}

			gotFP, present := secret[keyACMEAcctFP]
			if tt.wantFP == nil {
				if present {
					t.Errorf("unexpected fingerprint stamped: %x", gotFP)
				}
				return
			}
			if !bytes.Equal(gotFP, tt.wantFP) {
				t.Errorf("fingerprint = %x, want %x", gotFP, tt.wantFP)
			}
		})
	}
}

func TestReadState_RefreshesSharedACMEAccountKey(t *testing.T) {
	const (
		sharedSecretName = "tailscale-acme-accounts"
		sharedField      = "example.com.acme-account.key.pem"
	)
	oldKey := []byte("-----BEGIN EC PRIVATE KEY-----\nold-p256\n-----END EC PRIVATE KEY-----\n")
	newKey := []byte("-----BEGIN EC PRIVATE KEY-----\nnew-p384\n-----END EC PRIVATE KEY-----\n")

	tests := []struct {
		name           string
		sharedSecret   string
		readKey        ipn.StateKey
		inMemory       []byte
		remoteData     map[string][]byte
		remoteErr      error
		want           []byte
		wantErr        error
		wantMem        []byte
		wantGetSecrets int
	}{
		{
			name:           "refreshes_rotated_key_from_shared_secret",
			sharedSecret:   sharedSecretName,
			readKey:        acmeAccountStateKey,
			inMemory:       oldKey,
			remoteData:     map[string][]byte{sharedField: newKey},
			want:           newKey,
			wantMem:        newKey,
			wantGetSecrets: 1,
		},
		{
			name:           "falls_back_to_memory_on_api_error",
			sharedSecret:   sharedSecretName,
			readKey:        acmeAccountStateKey,
			inMemory:       oldKey,
			remoteErr:      errors.New("apiserver unreachable"),
			want:           oldKey,
			wantMem:        oldKey,
			wantGetSecrets: 1,
		},
		{
			name:           "falls_back_to_memory_when_field_empty",
			sharedSecret:   sharedSecretName,
			readKey:        acmeAccountStateKey,
			inMemory:       oldKey,
			remoteData:     map[string][]byte{},
			want:           oldKey,
			wantMem:        oldKey,
			wantGetSecrets: 1,
		},
		{
			name:           "falls_back_to_not_exist_when_neither_present",
			sharedSecret:   sharedSecretName,
			readKey:        acmeAccountStateKey,
			remoteErr:      &kubeapi.Status{Code: 404},
			wantErr:        ipn.ErrStateNotExist,
			wantGetSecrets: 1,
		},
		{
			name:           "skips_api_for_other_state_keys",
			sharedSecret:   sharedSecretName,
			readKey:        "other-key",
			inMemory:       oldKey,
			remoteData:     map[string][]byte{sharedField: newKey},
			wantErr:        ipn.ErrStateNotExist,
			wantMem:        oldKey,
			wantGetSecrets: 0,
		},
		{
			name:           "skips_api_when_shared_secret_unconfigured",
			sharedSecret:   "",
			readKey:        acmeAccountStateKey,
			inMemory:       oldKey,
			remoteData:     map[string][]byte{sharedField: newKey},
			want:           oldKey,
			wantMem:        oldKey,
			wantGetSecrets: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var getCalls int
			var gotDeadline time.Duration
			client := &kubeclient.FakeClient{
				GetSecretImpl: func(ctx context.Context, name string) (*kubeapi.Secret, error) {
					getCalls++
					if dl, ok := ctx.Deadline(); ok {
						gotDeadline = time.Until(dl)
					}
					if name != sharedSecretName {
						t.Errorf("GetSecret(%q), want %q", name, sharedSecretName)
					}
					if tt.remoteErr != nil {
						return nil, tt.remoteErr
					}
					return &kubeapi.Secret{Data: tt.remoteData}, nil
				},
			}
			s := &Store{
				client:                 client,
				secretName:             "ts-state",
				certShareMode:          "rw",
				acmeAccountsSecretName: tt.sharedSecret,
				acmeAccountField:       sharedField,
				logf:                   t.Logf,
			}
			if len(tt.inMemory) > 0 {
				s.memory.WriteState(ipn.StateKey(acmeAccountStateKey), tt.inMemory)
			}

			got, err := s.ReadState(tt.readKey)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ReadState(%q) err = %v, want %v", tt.readKey, err, tt.wantErr)
			}
			if !bytes.Equal(got, tt.want) {
				t.Errorf("ReadState(%q) = %q, want %q", tt.readKey, got, tt.want)
			}
			if getCalls != tt.wantGetSecrets {
				t.Errorf("GetSecret calls = %d, want %d", getCalls, tt.wantGetSecrets)
			}
			if getCalls > 0 {
				if len(tt.inMemory) > 0 {
					if gotDeadline > rwCertFallbackTimeout {
						t.Errorf("GetSecret timeout with cached key = %v, want <= %v", gotDeadline, rwCertFallbackTimeout)
					}
				} else if gotDeadline <= rwCertFallbackTimeout {
					t.Errorf("GetSecret timeout without cached key = %v, want > %v", gotDeadline, rwCertFallbackTimeout)
				}
			}
			if tt.wantMem != nil {
				gotMem, err := s.memory.ReadState(ipn.StateKey(acmeAccountStateKey))
				if err != nil {
					t.Fatalf("memory ReadState: %v", err)
				}
				if !bytes.Equal(gotMem, tt.wantMem) {
					t.Errorf("memory ACME key = %q, want %q", gotMem, tt.wantMem)
				}
			}
		})
	}
}
