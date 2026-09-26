// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_serve

package localapi

import (
	"errors"
	"fmt"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
)

func TestShouldDenyServeConfigForGOOSAndUserContext(t *testing.T) {
	newHandler := func(connIsLocalAdmin bool) *Handler {
		return handlerForTest(t, &Handler{
			Actor: &ipnauth.TestActor{LocalAdmin: connIsLocalAdmin},
			b:     newTestLocalBackend(t),
		})
	}
	tests := []struct {
		name     string
		configIn *ipn.ServeConfig
		h        *Handler
		wantErr  bool
	}{
		{
			name: "not-path-or-unix-handler",
			configIn: &ipn.ServeConfig{
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
						"/": {Proxy: "http://127.0.0.1:3000"},
					}},
				},
			},
			h:       newHandler(false),
			wantErr: false,
		},
		{
			name: "path-handler-admin",
			configIn: &ipn.ServeConfig{
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
						"/": {Path: "/tmp"},
					}},
				},
			},
			h:       newHandler(true),
			wantErr: false,
		},
		{
			name: "path-handler-not-admin",
			configIn: &ipn.ServeConfig{
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
						"/": {Path: "/tmp"},
					}},
				},
			},
			h:       newHandler(false),
			wantErr: true,
		},
		{
			name: "unix-handler-admin",
			configIn: &ipn.ServeConfig{
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
						"/": {Proxy: "unix:/var/run/foo.sock"},
					}},
				},
			},
			h:       newHandler(true),
			wantErr: false,
		},
		{
			name: "unix-handler-not-admin",
			configIn: &ipn.ServeConfig{
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
						"/": {Proxy: "unix:/var/run/foo.sock"},
					}},
				},
			},
			h:       newHandler(false),
			wantErr: true,
		},
	}

	for _, tt := range tests {
		for _, goos := range []string{"linux", "windows", "darwin", "illumos", "solaris"} {
			t.Run(goos+"-"+tt.name, func(t *testing.T) {
				err := authorizeServeConfigForGOOSAndUserContext(goos, false, tt.configIn, tt.h)
				gotErr := err != nil
				if gotErr != tt.wantErr {
					t.Errorf("authorizeServeConfigForGOOSAndUserContext() got error = %v, want error %v", err, tt.wantErr)
				}
			})
		}
	}

	// Path and Unix socket targets are refused for every caller on the
	// sandboxed macOS variants, including one reporting as a local admin.
	t.Run("sandboxed-macos", func(t *testing.T) {
		for _, tt := range tests {
			for _, isAdmin := range []bool{false, true} {
				name := fmt.Sprintf("%s-admin=%v", tt.name, isAdmin)
				t.Run(name, func(t *testing.T) {
					h := newHandler(isAdmin)
					err := authorizeServeConfigForGOOSAndUserContext("darwin", true, tt.configIn, h)

					wantErr := tt.configIn.HasPathHandler() || tt.configIn.IsServingUnixAny()
					if gotErr := err != nil; gotErr != wantErr {
						t.Errorf("got error = %v, want error %v", err, wantErr)
					}
					if wantErr && !errors.Is(err, errServeUnsupportedOnSandboxedMacOS) {
						t.Errorf("got error %v, want errServeUnsupportedOnSandboxedMacOS", err)
					}
				})
			}
		}
	})

	// The escape hatch restores the old permissive behaviour. It is read from
	// the extension's root-owned env file, so only an admin can set it.
	t.Run("sandboxed-macos-escape-hatch", func(t *testing.T) {
		configIn := &ipn.ServeConfig{
			Web: map[ipn.HostPort]*ipn.WebServerConfig{
				"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
					"/": {Path: "/etc/master.passwd"},
				}},
			},
		}
		h := newHandler(false)

		if err := authorizeServeConfigForGOOSAndUserContext("darwin", true, configIn, h); !errors.Is(err, errServeUnsupportedOnSandboxedMacOS) {
			t.Fatalf("without knob: got error = %v, want errServeUnsupportedOnSandboxedMacOS", err)
		}

		envknob.SetenvForTest(t, "TS_MACOS_DANGEROUSLY_ENABLE_SERVE_SET_PATH", "1")
		if err := authorizeServeConfigForGOOSAndUserContext("darwin", true, configIn, h); err != nil {
			t.Fatalf("with knob: got error = %v, want nil", err)
		}
	})

	// The reported config: an unprivileged user serving a root-only file.
	t.Run("sandboxed-macos-root-file-read", func(t *testing.T) {
		configIn := &ipn.ServeConfig{
			TCP: map[uint16]*ipn.TCPPortHandler{
				18080: {HTTPS: false, HTTP: true},
			},
			Web: map[ipn.HostPort]*ipn.WebServerConfig{
				"foo.test.ts.net:18080": {Handlers: map[string]*ipn.HTTPHandler{
					"/": {Path: "/etc/master.passwd"},
				}},
			},
		}
		err := authorizeServeConfigForGOOSAndUserContext("darwin", true, configIn, newHandler(false))
		if !errors.Is(err, errServeUnsupportedOnSandboxedMacOS) {
			t.Fatalf("got error = %v, want errServeUnsupportedOnSandboxedMacOS", err)
		}
	})
	t.Run("other-goos", func(t *testing.T) {
		configIn := &ipn.ServeConfig{
			Web: map[ipn.HostPort]*ipn.WebServerConfig{
				"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
					"/": {Path: "/tmp"},
				}},
			},
		}
		h := newHandler(false)
		err := authorizeServeConfigForGOOSAndUserContext("dos", false, configIn, h)
		if err != nil {
			t.Errorf("authorizeServeConfigForGOOSAndUserContext() got error = %v, want nil", err)
		}
	})
}
