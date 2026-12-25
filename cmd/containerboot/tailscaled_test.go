// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/conffile"
)

func TestWatchTailscaledConfigChanges_BaselineBeforeStart(t *testing.T) {
	tests := []struct {
		name     string
		initial  func(current []byte) []byte
		wantLoad bool
	}{
		{
			name:     "update_after_tailscaled_read",
			initial:  func([]byte) []byte { return []byte(`{"Version":"alpha0"}`) },
			wantLoad: true,
		},
		{
			name:     "unchanged",
			initial:  func(current []byte) []byte { return current },
			wantLoad: false,
		},
		{
			name:     "initial_read_failed",
			initial:  func([]byte) []byte { return nil },
			wantLoad: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "cap-106.hujson")
			// The file as it is when the watcher starts, i.e. after the
			// operator has updated it.
			current := []byte(`{"Version":"alpha0","AdvertiseServices":["svc:a"]}`)
			if err := os.WriteFile(path, current, 0o600); err != nil {
				t.Fatal(err)
			}

			var reloads atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/localapi/v0/reload-config" {
					reloads.Add(1)
				}
				w.Write([]byte(`{"reloaded":true}`))
			}))
			defer srv.Close()
			lc := &local.Client{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			errCh := make(chan error, 1)
			go watchTailscaledConfigChanges(ctx, path, lc, tt.initial(current), errCh, nil, nil)

			deadline := time.After(2 * time.Second)
			for tt.wantLoad && reloads.Load() == 0 {
				select {
				case err := <-errCh:
					t.Fatal(err)
				case <-deadline:
					t.Fatal("config update made before the watcher started was never reloaded")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if !tt.wantLoad {
				time.Sleep(300 * time.Millisecond)
				if n := reloads.Load(); n != 0 {
					t.Fatalf("unchanged config was reloaded %d times", n)
				}
			}
		})
	}
}

func TestWriteTailscaledConfigWithoutAdvertiseServices(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "mounted.hujson")
	dstPath := filepath.Join(dir, "private", "config.hujson")

	first := &ipn.ConfigVAlpha{
		Version:           "alpha0",
		Locked:            "false",
		AuthKey:           new("test-auth-key"),
		Hostname:          new("first-host"),
		AcceptDNS:         "false",
		AdvertiseServices: []string{"svc:first"},
	}
	writeConfig := func(cfg *ipn.ConfigVAlpha) {
		t.Helper()
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(srcPath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	loadConfig := func(path string) ipn.ConfigVAlpha {
		t.Helper()
		conf, err := conffile.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return conf.Parsed
	}

	writeConfig(first)
	if err := writeTailscaledConfigWithoutAdvertiseServices(srcPath, dstPath); err != nil {
		t.Fatal(err)
	}
	want := *first
	want.AdvertiseServices = nil
	if got := loadConfig(dstPath); !reflect.DeepEqual(got, want) {
		t.Errorf("sanitized config = %#v, want %#v", got, want)
	}
	if got := loadConfig(srcPath); !reflect.DeepEqual(got, *first) {
		t.Errorf("mounted config changed: got %#v, want %#v", got, *first)
	}

	info, err := os.Stat(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("sanitized config mode = %04o, want 0600", got)
	}

	// Simulate a mounted Secret rotation. The next runtime config retains the
	// updated settings while still withholding all service advertisements.
	updated := *first
	updated.Hostname = new("updated-host")
	updated.AdvertiseServices = []string{"svc:updated"}
	writeConfig(&updated)
	if err := writeTailscaledConfigWithoutAdvertiseServices(srcPath, dstPath); err != nil {
		t.Fatal(err)
	}
	want = updated
	want.AdvertiseServices = nil
	if got := loadConfig(dstPath); !reflect.DeepEqual(got, want) {
		t.Errorf("sanitized config after rotation = %#v, want %#v", got, want)
	}
}
