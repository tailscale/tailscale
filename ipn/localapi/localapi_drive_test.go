// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_drive

package localapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"tailscale.com/drive"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/types/netmap"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/set"
	"tailscale.com/wgengine"
)

type fakeDriveFS struct {
	mu       sync.Mutex
	addr     string
	shares   []*drive.Share
	setCalls int
}

func (f *fakeDriveFS) SetFileServerAddr(addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addr = addr
}

func (f *fakeDriveFS) SetShares(shares []*drive.Share) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setCalls++
	f.shares = shares
}

func (f *fakeDriveFS) ServeHTTPWithPerms(drive.Permissions, http.ResponseWriter, *http.Request) {}

func (f *fakeDriveFS) Close() error { return nil }

func (f *fakeDriveFS) getAddr() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addr
}

func newDriveTestBackend(t *testing.T, fs *fakeDriveFS) *ipnlocal.LocalBackend {
	t.Helper()
	sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
	store := new(mem.Store)
	sys.Set(store)
	sys.Set(fs)
	eng, err := wgengine.NewFakeUserspaceEngine(logger.Discard, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
	if err != nil {
		t.Fatalf("NewFakeUserspaceEngine: %v", err)
	}
	t.Cleanup(eng.Close)
	sys.Set(eng)
	lb, err := ipnlocal.NewLocalBackend(logger.Discard, logid.PublicID{}, sys, 0)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(lb.Shutdown)
	lb.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{
			CapMap: tailcfg.NodeCapMap{nodecap.TaildriveShare: nil},
		}).View(),
		AllCaps: set.Of(nodecap.TaildriveShare),
	})
	return lb
}

func doDriveRequest(t *testing.T, h *Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://local-tailscaled.sock"+path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServeDriveServerAddrPermissionsAndLimits(t *testing.T) {
	fs := new(fakeDriveFS)
	lb := newDriveTestBackend(t, fs)

	t.Run("requires_permit_write", func(t *testing.T) {
		h := handlerForTest(t, &Handler{
			b:           lb,
			Actor:       &ipnauth.TestActor{Name: "alice"},
			PermitRead:  true,
			PermitWrite: false,
		})
		rec := doDriveRequest(t, h, "PUT", "/localapi/v0/drive/fileserver-address", "addr")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
		}
		if got := fs.getAddr(); got != "" {
			t.Fatalf("file server address = %q, want empty", got)
		}
	})

	h := handlerForTest(t, &Handler{
		b:           lb,
		Actor:       &ipnauth.TestActor{Name: "alice"},
		PermitRead:  true,
		PermitWrite: true,
	})

	t.Run("wrong_method", func(t *testing.T) {
		rec := doDriveRequest(t, h, "GET", "/localapi/v0/drive/fileserver-address", "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
		}
	})

	t.Run("too_large", func(t *testing.T) {
		rec := doDriveRequest(t, h, "PUT", "/localapi/v0/drive/fileserver-address", strings.Repeat("a", maxDriveBodyBytes+1))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
		}
		if got := fs.getAddr(); got != "" {
			t.Fatalf("file server address = %q after oversized request, want empty", got)
		}
	})

	t.Run("valid", func(t *testing.T) {
		const addr = "127.0.0.1:8080|secret"
		rec := doDriveRequest(t, h, "PUT", "/localapi/v0/drive/fileserver-address", addr)
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusCreated, rec.Body.String())
		}
		if got := fs.getAddr(); got != addr {
			t.Fatalf("file server address = %q, want %q", got, addr)
		}
	})
}

func TestServeSharesPermissions(t *testing.T) {
	fs := new(fakeDriveFS)
	lb := newDriveTestBackend(t, fs)
	dir := t.TempDir()
	if err := lb.DriveSetShare(&drive.Share{Name: "existing", Path: dir, As: "alice"}); err != nil {
		t.Fatalf("DriveSetShare: %v", err)
	}

	shareBody, err := json.Marshal(drive.Share{Name: "newshare", Path: dir})
	if err != nil {
		t.Fatal(err)
	}

	readOnly := handlerForTest(t, &Handler{
		b:           lb,
		Actor:       &ipnauth.TestActor{Name: "alice"},
		PermitRead:  true,
		PermitWrite: false,
	})
	tests := []struct {
		name   string
		method string
		body   string
	}{
		{"put", "PUT", string(shareBody)},
		{"delete", "DELETE", "existing"},
		{"post", "POST", `["existing","renamed"]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doDriveRequest(t, readOnly, tt.method, "/localapi/v0/drive/shares", tt.body)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
		})
	}

	t.Run("get_allowed_with_read", func(t *testing.T) {
		rec := doDriveRequest(t, readOnly, "GET", "/localapi/v0/drive/shares", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
		}
	})

	t.Run("get_requires_permit_read", func(t *testing.T) {
		h := handlerForTest(t, &Handler{
			b:           lb,
			Actor:       &ipnauth.TestActor{Name: "alice"},
			PermitRead:  false,
			PermitWrite: true,
		})
		rec := doDriveRequest(t, h, "GET", "/localapi/v0/drive/shares", "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
		}
	})

	shares := lb.DriveGetShares()
	if got := shares.Len(); got != 1 {
		t.Fatalf("got %d shares after denied mutations, want 1", got)
	}
	if got := shares.At(0).Name(); got != "existing" {
		t.Fatalf("share name = %q, want %q", got, "existing")
	}
}

func TestServeSharesOwnership(t *testing.T) {
	fs := new(fakeDriveFS)
	lb := newDriveTestBackend(t, fs)
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	hAlice := handlerForTest(t, &Handler{
		b:           lb,
		Actor:       &ipnauth.TestActor{Name: "alice"},
		PermitRead:  true,
		PermitWrite: true,
	})
	hBob := handlerForTest(t, &Handler{
		b:           lb,
		Actor:       &ipnauth.TestActor{Name: "bob"},
		PermitRead:  true,
		PermitWrite: true,
	})
	hAdmin := handlerForTest(t, &Handler{
		b:           lb,
		Actor:       &ipnauth.TestActor{Name: "admin", LocalAdmin: true},
		PermitRead:  true,
		PermitWrite: true,
	})

	putShare := func(t *testing.T, h *Handler, name, dir string, wantStatus int) {
		t.Helper()
		body, err := json.Marshal(drive.Share{Name: name, Path: dir})
		if err != nil {
			t.Fatal(err)
		}
		rec := doDriveRequest(t, h, "PUT", "/localapi/v0/drive/shares", string(body))
		if rec.Code != wantStatus {
			t.Fatalf("PUT %q status = %d, want %d; body: %s", name, rec.Code, wantStatus, rec.Body.String())
		}
	}

	putShare(t, hAlice, "alice_share", dir1, http.StatusCreated)
	shares := lb.DriveGetShares()
	if shares.Len() != 1 || shares.At(0).As() != "alice" {
		t.Fatalf("after alice PUT, shares = %v, want one share owned by alice", shares)
	}

	// Bob must not be able to overwrite, delete, or rename Alice's share.
	putShare(t, hBob, "alice_share", dir2, http.StatusForbidden)
	if rec := doDriveRequest(t, hBob, "DELETE", "/localapi/v0/drive/shares", "alice_share"); rec.Code != http.StatusForbidden {
		t.Fatalf("bob DELETE status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if rec := doDriveRequest(t, hBob, "POST", "/localapi/v0/drive/shares", `["alice_share","bob_share"]`); rec.Code != http.StatusForbidden {
		t.Fatalf("bob POST status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	shares = lb.DriveGetShares()
	if shares.Len() != 1 || shares.At(0).Name() != "alice_share" || shares.At(0).As() != "alice" || shares.At(0).Path() != dir1 {
		t.Fatalf("alice share changed by bob: %v", shares)
	}

	// Bob can create, update, rename, and delete his own share.
	putShare(t, hBob, "bob_share", dir1, http.StatusCreated)
	putShare(t, hBob, "bob_share", dir2, http.StatusCreated)
	if rec := doDriveRequest(t, hBob, "POST", "/localapi/v0/drive/shares", `["bob_share","bob_renamed"]`); rec.Code != http.StatusNoContent {
		t.Fatalf("bob own POST status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if rec := doDriveRequest(t, hBob, "DELETE", "/localapi/v0/drive/shares", "bob_renamed"); rec.Code != http.StatusNoContent {
		t.Fatalf("bob own DELETE status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}

	// Alice's share remains, and a local admin can remove it.
	putShare(t, hAlice, "alice_share", dir2, http.StatusCreated)
	if rec := doDriveRequest(t, hAdmin, "DELETE", "/localapi/v0/drive/shares", "alice_share"); rec.Code != http.StatusNoContent {
		t.Fatalf("admin DELETE status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if got := lb.DriveGetShares().Len(); got != 0 {
		t.Fatalf("got %d shares after admin DELETE, want 0", got)
	}
}

func TestServeSharesNilActor(t *testing.T) {
	origDisallow := drive.DisallowShareAs
	t.Cleanup(func() { drive.DisallowShareAs = origDisallow })

	dir := t.TempDir()
	body, err := json.Marshal(drive.Share{Name: "unowned", Path: dir, As: "spoofed"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name            string
		disallowShareAs bool
	}{
		{"default", false},
		{"disallow_share_as", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			drive.DisallowShareAs = tt.disallowShareAs
			fs := new(fakeDriveFS)
			lb := newDriveTestBackend(t, fs)

			h := handlerForTest(t, &Handler{
				b:           lb,
				PermitRead:  true,
				PermitWrite: true,
			})
			h.Actor = nil // override handlerForTest's default actor

			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PUT panicked with nil actor: %v", r)
				}
			}()
			rec := doDriveRequest(t, h, "PUT", "/localapi/v0/drive/shares", string(body))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if got := lb.DriveGetShares().Len(); got != 0 {
				t.Fatalf("got %d shares after nil-actor PUT, want 0", got)
			}
		})
	}
}

func TestServeSharesRenameNormalizationAndDestinationOwnership(t *testing.T) {
	fs := new(fakeDriveFS)
	lb := newDriveTestBackend(t, fs)
	dir := t.TempDir()

	if err := lb.DriveSetShare(&drive.Share{Name: "alice_share", Path: dir, As: "alice"}); err != nil {
		t.Fatalf("DriveSetShare alice_share: %v", err)
	}
	if err := lb.DriveSetShare(&drive.Share{Name: "bob_share", Path: dir, As: "bob"}); err != nil {
		t.Fatalf("DriveSetShare bob_share: %v", err)
	}

	hAlice := handlerForTest(t, &Handler{
		b:           lb,
		Actor:       &ipnauth.TestActor{Name: "alice"},
		PermitRead:  true,
		PermitWrite: true,
	})
	hBob := handlerForTest(t, &Handler{
		b:           lb,
		Actor:       &ipnauth.TestActor{Name: "bob"},
		PermitRead:  true,
		PermitWrite: true,
	})

	tests := []struct {
		name       string
		h          *Handler
		body       string
		wantStatus int
	}{
		{
			name:       "bob_unnormalized_source_denied",
			h:          hBob,
			body:       `[" ALICE_SHARE ","bob_stolen"]`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "bob_invalid_source_with_slash",
			h:          hBob,
			body:       `["alice/share","bob_new"]`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "bob_unauthorized_destination_denied",
			h:          hBob,
			body:       `["bob_share","alice_share"]`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "bob_unnormalized_unauthorized_destination_denied",
			h:          hBob,
			body:       `["bob_share"," ALICE_SHARE "]`,
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "alice_unnormalized_source_and_destination_allowed",
			h:          hAlice,
			body:       `[" ALICE_SHARE "," Alice_Renamed "]`,
			wantStatus: http.StatusNoContent,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := doDriveRequest(t, tt.h, "POST", "/localapi/v0/drive/shares", tt.body)
			if rec.Code != tt.wantStatus {
				t.Fatalf("POST %s status = %d, want %d; body: %s", tt.body, rec.Code, tt.wantStatus, rec.Body.String())
			}
		})
	}

	shares := lb.DriveGetShares()
	if shares.Len() != 2 {
		t.Fatalf("got %d shares, want 2: %v", shares.Len(), shares)
	}
	if shares.At(0).Name() != "alice_renamed" || shares.At(0).As() != "alice" {
		t.Fatalf("share[0] = %q (as %q), want alice_renamed (as alice)", shares.At(0).Name(), shares.At(0).As())
	}
	if shares.At(1).Name() != "bob_share" || shares.At(1).As() != "bob" {
		t.Fatalf("share[1] = %q (as %q), want bob_share (as bob)", shares.At(1).Name(), shares.At(1).As())
	}
}
