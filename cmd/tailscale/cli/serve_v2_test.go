// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/peterbourgon/ff/v3/ffcli"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/views"
)

func TestServeDevConfigMutations(t *testing.T) {
	// step is a stateful mutation within a group
	type step struct {
		command []string                       // serve args; nil means no command to run (only reset)
		want    *ipn.ServeConfig               // non-nil means we want a save of this value
		wantErr func(error) (badErrMsg string) // nil means no error is wanted
	}

	// group is a group of steps that share the same
	// config mutation
	type group struct {
		name         string
		steps        []step
		initialState fakeLocalServeClient // use the zero value for empty config
		skipOn       []string             // platforms on which to skip; GOOS values
	}

	// creaet a temporary directory for path-based destinations
	td := t.TempDir()
	writeFile := func(suffix, contents string) {
		if err := os.WriteFile(filepath.Join(td, suffix), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("foo", "this is foo")
	err := os.MkdirAll(filepath.Join(td, "subdir"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	writeFile("subdir/file-a", "this is subdir")

	groups := [...]group{
		{
			name: "using_port_number",
			steps: []step{{
				command: cmd("funnel --bg 3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://127.0.0.1:3000"},
						}},
					},
					AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:443": true},
				},
			}},
		},
		{
			name: "funnel_background",
			steps: []step{{
				command: cmd("funnel --bg localhost:3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						}},
					},
					AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:443": true},
				},
			}},
		},
		{
			name: "serve_background",
			steps: []step{{
				command: cmd("serve --bg localhost:3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						}},
					},
				},
			}},
		},
		{
			name: "set_path_bg",
			steps: []step{{
				command: cmd("serve --set-path=/ --bg localhost:3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						}},
					},
				},
			}},
		},
		{
			name: "http_listener",
			steps: []step{{
				command: cmd("serve --bg --http=80 localhost:3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:80": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						}},
					},
				},
			}},
		},
		{
			name: "https_listener_valid_port",
			steps: []step{{
				command: cmd("serve --bg --https=8443 localhost:3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{8443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:8443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						}},
					},
				},
			}},
		},
		{
			name: "multiple_http_with_off",
			steps: []step{
				{
					command: cmd("serve --http=80 --bg http://localhost:3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:80": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{ // support non Funnel port
					command: cmd("serve --bg --http=9999 --set-path=/abc http://localhost:3001"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}, 9999: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:80": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
							"foo.test.ts.net:9999": {Handlers: map[string]*ipn.HTTPHandler{
								"/abc": {Proxy: "http://localhost:3001"},
							}},
						},
					},
				},
				{ // turn off one handler
					command: cmd("serve --bg --http=9999 --set-path=/abc off"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:80": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{ // add another handler
					command: cmd("serve --bg --http=8080 --set-path=/abc http://127.0.0.1:3001"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}, 8080: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:80": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
							"foo.test.ts.net:8080": {Handlers: map[string]*ipn.HTTPHandler{
								"/abc": {Proxy: "http://127.0.0.1:3001"},
							}},
						},
					},
				},
			},
		},
		{
			name: "invalid_port_too_low",
			steps: []step{{
				command: cmd("serve --https=443 --bg http://localhost:0"), // invalid port, too low
				wantErr: anyErr(),
			}},
		},
		{
			name: "invalid_port_too_high",
			steps: []step{{
				command: cmd("serve --https=443 --bg http://localhost:65536"), // invalid port, too high
				wantErr: anyErr(),
			}},
		},
		{
			name: "invalid_mount_port_too_high",
			steps: []step{{
				command: cmd("serve --https=65536 --bg http://localhost:3000"), // invalid port, too high
				wantErr: anyErr(),
			}},
		},
		{
			name: "ip_host",
			initialState: fakeLocalServeClient{
				SOMarkInUse: true,
			},
			steps: []step{{
				command: cmd("serve --https=443 --bg http://192.168.1.1:3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://192.168.1.1:3000"},
						}},
					},
				},
			}},
		},
		{
			name: "invalid_scheme",
			steps: []step{{
				command: cmd("serve --https=443 --bg httpz://127.0.0.1"), // invalid scheme
				wantErr: anyErr(),
			}},
		},
		{
			name: "no_scheme_remote_host_tcp",
			initialState: fakeLocalServeClient{
				SOMarkInUse: true,
			},
			steps: []step{{
				command: cmd("serve --https=443 --bg 192.168.1.1:3000"),
				wantErr: exactErrMsg(errHelp),
			}},
		},
		{
			name: "turn_off_https",
			steps: []step{
				{
					command: cmd("serve --bg --https=443 http://localhost:3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{
					command: cmd("serve --bg --https=9999 --set-path=/abc http://localhost:3001"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 9999: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
							"foo.test.ts.net:9999": {Handlers: map[string]*ipn.HTTPHandler{
								"/abc": {Proxy: "http://localhost:3001"},
							}},
						},
					},
				},
				{
					command: cmd("serve --bg --https=9999 --set-path=/abc off"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{
					command: cmd("serve --bg --https=8443 --set-path=/abc http://127.0.0.1:3001"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 8443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
							"foo.test.ts.net:8443": {Handlers: map[string]*ipn.HTTPHandler{
								"/abc": {Proxy: "http://127.0.0.1:3001"},
							}},
						},
					},
				},
			},
		},
		{
			name: "https_text_bg",
			steps: []step{{
				command: cmd("serve --bg --https=10000 text:hi"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{10000: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:10000": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Text: "hi"},
						}},
					},
				},
			}},
		},
		{
			name: "handler_not_found",
			steps: []step{{
				command: cmd("serve --https=443 --set-path=/foo off"),
				want:    nil, // nothing to save
				wantErr: anyErr(),
			}},
		},
		{
			name: "clean_mount", // "bar" becomes "/bar"
			steps: []step{{
				command: cmd("serve --bg --https=443 --set-path=bar https://127.0.0.1:8443"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/bar": {Proxy: "https://127.0.0.1:8443"},
						}},
					},
				},
			}},
		},
		{
			name: "serve_reset",
			steps: []step{
				{
					command: cmd("serve --bg --https=443 --set-path=bar https://127.0.0.1:8443"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/bar": {Proxy: "https://127.0.0.1:8443"},
							}},
						},
					},
				},
				{
					command: cmd("serve reset"),
					want:    &ipn.ServeConfig{},
				},
			},
		},
		{
			name: "https_insecure",
			steps: []step{{
				command: cmd("serve --bg --https=443 https+insecure://127.0.0.1:3001"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "https+insecure://127.0.0.1:3001"},
						}},
					},
				},
			}},
		},
		{
			name: "two_ports_same_dest",
			steps: []step{
				{
					command: cmd("serve --bg --https=443 --set-path=/foo localhost:3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/foo": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{
					command: cmd("serve --bg --https=8443 --set-path=/foo localhost:3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 8443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/foo": {Proxy: "http://localhost:3000"},
							}},
							"foo.test.ts.net:8443": {Handlers: map[string]*ipn.HTTPHandler{
								"/foo": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
			},
		},
		{
			name: "IPv6_localhost",
			steps: []step{{
				command: cmd("serve --bg --https=443 http://[::1]:3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://[::1]:3000"},
						}},
					},
				},
			}},
		},
		{
			name: "IPv6_localhost_TCP",
			steps: []step{{
				command: cmd("serve --tcp=5432 --bg tcp://[::1]:3000"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{5432: {TCPForward: "[::1]:3000"}},
				},
			}},
		},
		{
			name: "path_in_dest",
			steps: []step{{
				command: cmd("serve --bg --https=443 http://127.0.0.1:3000/foo/bar"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://127.0.0.1:3000/foo/bar"},
						}},
					},
				},
			}},
		},
		{
			name: "tcp_port_too_low",
			initialState: fakeLocalServeClient{
				SOMarkInUse: true,
			},
			steps: []step{{
				command: cmd("serve --tls-terminated-tcp=443 --bg tcp://somehost:0"),
				wantErr: exactErrMsg(errHelp),
			}},
		},
		{
			name: "tcp_port_too_high",
			initialState: fakeLocalServeClient{
				SOMarkInUse: true,
			},
			steps: []step{{
				command: cmd("serve --tls-terminated-tcp=443 --bg tcp://somehost:65536"),
				wantErr: exactErrMsg(errHelp),
			}},
		},
		{
			name: "tcp_shorthand",
			steps: []step{{
				command: cmd("serve --tls-terminated-tcp=443 --bg 5432"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{
						443: {
							TCPForward:   "127.0.0.1:5432",
							TerminateTLS: "foo.test.ts.net",
						},
					},
				},
			}},
		},
		{
			name: "tls_terminated_tcp",
			steps: []step{
				{
					command: cmd("serve --tls-terminated-tcp=443 --bg tcp://localhost:5432"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{
							443: {
								TCPForward:   "localhost:5432",
								TerminateTLS: "foo.test.ts.net",
							},
						},
					},
				},
				{
					command: cmd("serve --tls-terminated-tcp=443 --bg tcp://127.0.0.1:8443"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{
							443: {
								TCPForward:   "127.0.0.1:8443",
								TerminateTLS: "foo.test.ts.net",
							},
						},
					},
				},
			},
		},
		{
			name: "tcp_unix_socket",
			steps: []step{{
				command: cmd("serve --tcp=3128 --bg unix:/var/run/app.sock"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{
						3128: {
							TCPForward: "unix:/var/run/app.sock",
						},
					},
				},
			}},
			skipOn: []string{"windows"},
		},
		{
			name: "tls_terminated_tcp_unix_socket",
			steps: []step{{
				command: cmd("serve --tls-terminated-tcp=443 --bg unix:/var/run/app.sock"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{
						443: {
							TCPForward:   "unix:/var/run/app.sock",
							TerminateTLS: "foo.test.ts.net",
						},
					},
				},
			}},
			skipOn: []string{"windows"},
		},
		{
			name: "tcp_unix_socket_off",
			steps: []step{
				{
					command: cmd("serve --tcp=3128 --bg unix:/var/run/app.sock"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{
							3128: {
								TCPForward: "unix:/var/run/app.sock",
							},
						},
					},
				},
				{
					command: cmd("serve --tcp=3128 off"),
					want:    &ipn.ServeConfig{},
				},
			},
			skipOn: []string{"windows"},
		},
		{
			name: "tcp_unix_socket_proxy_protocol_rejected",
			steps: []step{{
				command: cmd("serve --tcp=3128 --proxy-protocol=1 --bg unix:/var/run/app.sock"),
				wantErr: anyErr(),
			}},
			skipOn: []string{"windows"},
		},
		{
			name: "tcp_off",
			steps: []step{
				{
					command: cmd("serve --tls-terminated-tcp=443 --bg tcp://localhost:123"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{
							443: {
								TCPForward:   "localhost:123",
								TerminateTLS: "foo.test.ts.net",
							},
						},
					},
				},
				{ // handler doesn't exist
					command: cmd("serve --tls-terminated-tcp=8443 off"),
					wantErr: anyErr(),
				},
				{
					command: cmd("serve --tls-terminated-tcp=443 off"),
					want:    &ipn.ServeConfig{},
				},
			},
		},
		{
			name: "text",
			steps: []step{{
				command: cmd("serve --https=443 --bg text:hello"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Text: "hello"},
						}},
					},
				},
			}},
		},
		{
			name: "path",
			steps: []step{
				{
					command: cmd("serve --https=443 --bg " + filepath.Join(td, "foo")),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Path: filepath.Join(td, "foo")},
							}},
						},
					},
				},
				{
					command: cmd("serve --bg --https=443 --set-path=/some/where " + filepath.Join(td, "subdir/file-a")),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/":           {Path: filepath.Join(td, "foo")},
								"/some/where": {Path: filepath.Join(td, "subdir/file-a")},
							}},
						},
					},
				},
			},
		},
		{
			name: "bad_path",
			initialState: fakeLocalServeClient{
				SOMarkInUse: true,
			},
			steps: []step{{
				command: cmd("serve --bg --https=443 bad/path"),
				wantErr: exactErrMsg(errHelp),
			}},
		},
		{
			name: "path_off",
			steps: []step{
				{
					command: cmd("serve --bg --https=443 " + filepath.Join(td, "subdir")),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Path: filepath.Join(td, "subdir/")},
							}},
						},
					},
				},
				{
					command: cmd("serve --bg --https=443 off"),
					want:    &ipn.ServeConfig{},
				},
			},
		},
		{
			name: "combos",
			steps: []step{
				{
					command: cmd("serve --bg localhost:3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{ // enable funnel for primary port
					command: cmd("funnel --bg localhost:3000"),
					want: &ipn.ServeConfig{
						AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:443": true},
						TCP:         map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{ // serving on secondary port doesn't change funnel on primary port
					command: cmd("serve --bg --https=8443 --set-path=/bar localhost:3001"),
					want: &ipn.ServeConfig{
						AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:443": true},
						TCP:         map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 8443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
							"foo.test.ts.net:8443": {Handlers: map[string]*ipn.HTTPHandler{
								"/bar": {Proxy: "http://localhost:3001"},
							}},
						},
					},
				},
				{ // turn funnel on for secondary port
					command: cmd("funnel --bg --https=8443 --set-path=/bar localhost:3001"),
					want: &ipn.ServeConfig{
						AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:443": true, "foo.test.ts.net:8443": true},
						TCP:         map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 8443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
							"foo.test.ts.net:8443": {Handlers: map[string]*ipn.HTTPHandler{
								"/bar": {Proxy: "http://localhost:3001"},
							}},
						},
					},
				},
				{ // turn funnel off for primary port 443
					command: cmd("serve --bg localhost:3000"),
					want: &ipn.ServeConfig{
						AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:8443": true},
						TCP:         map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 8443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
							"foo.test.ts.net:8443": {Handlers: map[string]*ipn.HTTPHandler{
								"/bar": {Proxy: "http://localhost:3001"},
							}},
						},
					},
				},
				{ // remove secondary port
					command: cmd("serve --bg --https=8443 --set-path=/bar off"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{ // start a tcp forwarder on 8443
					command: cmd("serve --bg --tcp=8443 tcp://localhost:5432"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}, 8443: {TCPForward: "localhost:5432"}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{ // remove primary port http handler
					command: cmd("serve off"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{8443: {TCPForward: "localhost:5432"}},
					},
				},
				{ // remove tcp forwarder
					command: cmd("serve --tls-terminated-tcp=8443 off"),
					want:    &ipn.ServeConfig{},
				},
			},
		},
		{
			name: "tricky_steps",
			steps: []step{
				{ // a directory with a trailing slash mount point
					command: cmd("serve --bg --https=443 --set-path=/dir " + filepath.Join(td, "subdir")),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/dir/": {Path: filepath.Join(td, "subdir/")},
							}},
						},
					},
				},
				{ // this should overwrite the previous one
					command: cmd("serve --bg --https=443 --set-path=/dir " + filepath.Join(td, "foo")),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/dir": {Path: filepath.Join(td, "foo")},
							}},
						},
					},
				},
				{ // reset and do opposite
					command: cmd("serve reset"),
					want:    &ipn.ServeConfig{},
				},
				{ // a file without a trailing slash mount point
					command: cmd("serve --bg --https=443 --set-path=/dir " + filepath.Join(td, "foo")),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/dir": {Path: filepath.Join(td, "foo")},
							}},
						},
					},
				},
				{ // this should overwrite the previous one
					command: cmd("serve --bg --https=443 --set-path=/dir " + filepath.Join(td, "subdir")),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/dir/": {Path: filepath.Join(td, "subdir/")},
							}},
						},
					},
				},
			},
		},
		{
			name: "cannot_override_tcp_with_http",
			steps: []step{
				{ // tcp forward 5432 on serve port 443
					command: cmd("serve --tls-terminated-tcp=443 --bg tcp://localhost:5432"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{
							443: {
								TCPForward:   "localhost:5432",
								TerminateTLS: "foo.test.ts.net",
							},
						},
					},
				},
				{
					command: cmd("serve --https=443 --bg localhost:3000"),
					wantErr: anyErr(),
				},
			},
		},
		{
			name: "cannot_override_http_with_tcp",
			steps: []step{
				{
					command: cmd("serve --https=443 --bg localhost:3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{ // try to start a tcp forwarder on the same serve port
					command: cmd("serve --tls-terminated-tcp=443 --bg tcp://localhost:5432"),
					wantErr: anyErr(),
				},
			},
		},
		{
			name: "turn_off_multiple_handlers",
			steps: []step{
				{
					command: cmd("serve --https=4545 --set-path=/foo --bg localhost:3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{4545: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:4545": {Handlers: map[string]*ipn.HTTPHandler{
								"/foo": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{
					command: cmd("serve --https=4545 --set-path=/bar --bg localhost:3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{4545: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:4545": {Handlers: map[string]*ipn.HTTPHandler{
								"/foo": {Proxy: "http://localhost:3000"},
								"/bar": {Proxy: "http://localhost:3000"},
							}},
						},
					},
				},
				{
					command: cmd("serve --https=4545 --bg --yes localhost:3000 off"),
					want:    &ipn.ServeConfig{},
				},
			},
		},
		{
			// The fake status only allows Funnel on ports 443 and 8443.
			name: "funnel_port_not_allowed",
			steps: []step{
				{
					command: cmd("funnel --bg --https=10000 3000"),
					wantErr: func(err error) (badErrMsg string) {
						if err == nil || !strings.Contains(err.Error(), "not allowed for funnel") {
							return fmt.Sprintf("want a port-not-allowed error; got %v", err)
						}
						return ""
					},
				},
				{
					command: cmd("funnel --bg --tcp=10000 tcp://localhost:5432"),
					wantErr: func(err error) (badErrMsg string) {
						if err == nil || !strings.Contains(err.Error(), "not allowed for funnel") {
							return fmt.Sprintf("want a port-not-allowed error; got %v", err)
						}
						return ""
					},
				},
			},
		},
		{
			// Turning Funnel off on a port that is no longer allowed must
			// still work, so users can clean up configs made before the
			// port check applied to the requested port.
			name: "funnel_off_on_disallowed_port",
			initialState: fakeLocalServeClient{
				config: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{10000: {HTTPS: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:10000": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://127.0.0.1:3000"},
						}},
					},
					AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:10000": true},
				},
			},
			steps: []step{{
				command: cmd("funnel --https=10000 off"),
				want:    &ipn.ServeConfig{},
			}},
		},
		{
			// Turning off a TCP forwarder must also clear the port's
			// AllowFunnel entry, as turning off a web handler does.
			name: "funnel_tcp_off_clears_allow_funnel",
			steps: []step{
				{
					command: cmd("funnel --bg --tcp=443 tcp://localhost:5432"),
					want: &ipn.ServeConfig{
						AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:443": true},
						TCP:         map[uint16]*ipn.TCPPortHandler{443: {TCPForward: "localhost:5432"}},
					},
				},
				{
					command: cmd("funnel --tcp=443 off"),
					want:    &ipn.ServeConfig{},
				},
				{
					command: cmd("funnel --bg --tls-terminated-tcp=8443 tcp://localhost:5432"),
					want: &ipn.ServeConfig{
						AllowFunnel: map[ipn.HostPort]bool{"foo.test.ts.net:8443": true},
						TCP: map[uint16]*ipn.TCPPortHandler{8443: {
							TCPForward:   "localhost:5432",
							TerminateTLS: "foo.test.ts.net",
						}},
					},
				},
				{
					command: cmd("serve --tls-terminated-tcp=8443 off"),
					want:    &ipn.ServeConfig{},
				},
			},
		},
		{
			// A non-root, non-operator user gets access denied from
			// tailscaled. For a path or Unix socket target the generic
			// "set up an operator" advice is wrong, so the serve command
			// replaces the error with one that says root is required.
			name:         "access_denied_path_target_needs_root",
			skipOn:       []string{"windows"},
			initialState: fakeLocalServeClient{setErr: &local.AccessDeniedError{}},
			steps: []step{
				{
					command: cmd("serve --bg " + filepath.Join(td, "foo")),
					wantErr: func(err error) (badErrMsg string) {
						if err == nil || !strings.Contains(err.Error(), "requires root") {
							return fmt.Sprintf("want an error mentioning root; got %v", err)
						}
						if local.IsAccessDeniedError(err) {
							return "error still reports as access denied, so the CLI would append operator advice"
						}
						return ""
					},
				},
				{
					command: cmd("serve --bg --tcp=80 unix:/tmp/foo.sock"),
					wantErr: func(err error) (badErrMsg string) {
						if err == nil || !strings.Contains(err.Error(), "requires root") {
							return fmt.Sprintf("want an error mentioning root; got %v", err)
						}
						if local.IsAccessDeniedError(err) {
							return "error still reports as access denied, so the CLI would append operator advice"
						}
						return ""
					},
				},
			},
		},
		{
			// Proxy targets do not need root, so the access denied error
			// passes through unchanged and the operator advice still applies.
			name:         "access_denied_proxy_target_passes_through",
			initialState: fakeLocalServeClient{setErr: &local.AccessDeniedError{}},
			steps: []step{{
				command: cmd("serve --bg 3000"),
				wantErr: func(err error) (badErrMsg string) {
					if !local.IsAccessDeniedError(err) {
						return fmt.Sprintf("want access denied error; got %v", err)
					}
					return ""
				},
			}},
		},
		{
			name: "no_http_with_funnel",
			steps: []step{
				{
					command: cmd("funnel --http=80 3000"),
					// error parsing commandline arguments: flag provided but not defined: -http
					wantErr: anyErr(),
				},
			},
		},
		{
			name: "advertise_service",
			initialState: fakeLocalServeClient{
				statusWithoutPeers: &ipnstate.Status{
					BackendState: ipn.Running.String(),
					Self: &ipnstate.PeerStatus{
						DNSName: "foo.test.ts.net",
						CapMap: tailcfg.NodeCapMap{
							nodecap.Funnel:                          nil,
							nodecap.FunnelPorts + "?ports=443,8443": nil,
						},
						Tags: ptrToReadOnlySlice([]string{"some-tag"}),
					},
					CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
				},
				SOMarkInUse: true,
			},
			steps: []step{{
				command: cmd("serve --service=svc:foo --http=80 text:foo"),
				want: &ipn.ServeConfig{
					Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
						"svc:foo": {
							TCP: map[uint16]*ipn.TCPPortHandler{
								80: {HTTP: true},
							},
							Web: map[ipn.HostPort]*ipn.WebServerConfig{
								"foo.test.ts.net:80": {Handlers: map[string]*ipn.HTTPHandler{
									"/": {Text: "foo"},
								}},
							},
						},
					},
				},
			}},
		},
		{
			name: "advertise_service_from_untagged_node",
			steps: []step{{
				command: cmd("serve --service=svc:foo --http=80 text:foo"),
				wantErr: anyErr(),
			}},
		},
		{
			name: "forward_grant_header",
			steps: []step{
				{
					command: cmd("serve --bg --accept-app-caps=example.com/cap/foo 3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {
									Proxy:         "http://127.0.0.1:3000",
									AcceptAppCaps: []peercap.Cap{"example.com/cap/foo"},
								},
							}},
						},
					},
				},
				{
					command: cmd("serve --bg --accept-app-caps=example.com/cap/foo,example.com/cap/bar 3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {
									Proxy:         "http://127.0.0.1:3000",
									AcceptAppCaps: []peercap.Cap{"example.com/cap/foo", "example.com/cap/bar"},
								},
							}},
						},
					},
				},
				{
					command: cmd("serve --bg --accept-app-caps=example.com/cap/bar 3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {
									Proxy:         "http://127.0.0.1:3000",
									AcceptAppCaps: []peercap.Cap{"example.com/cap/bar"},
								},
							}},
						},
					},
				},
			},
		},
		{
			name: "invalid_accept_caps_invalid_app_cap",
			steps: []step{
				{
					command: cmd("serve --bg --accept-app-caps=example.com/cap/fine,NOTFINE 3000"), // should be {domain.tld}/{name}
					wantErr: func(err error) (badErrMsg string) {
						if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q does not match", "NOTFINE")) {
							return fmt.Sprintf("wanted validation error that quotes the non-matching capability (and nothing more) but got %q", err.Error())
						}
						return ""
					},
				},
			},
		},
		{
			name: "tcp_with_proxy_protocol_v1",
			steps: []step{{
				command: cmd("serve --tcp=8000 --proxy-protocol=1 --bg tcp://localhost:5432"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{
						8000: {
							TCPForward:    "localhost:5432",
							ProxyProtocol: 1,
						},
					},
				},
			}},
		},
		{
			name: "tls_terminated_tcp_with_proxy_protocol_v2",
			steps: []step{{
				command: cmd("serve --tls-terminated-tcp=443 --proxy-protocol=2 --bg tcp://localhost:5432"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{
						443: {
							TCPForward:    "localhost:5432",
							TerminateTLS:  "foo.test.ts.net",
							ProxyProtocol: 2,
						},
					},
				},
			}},
		},
		{
			name: "tcp_update_to_add_proxy_protocol",
			steps: []step{
				{
					command: cmd("serve --tcp=8000 --bg tcp://localhost:5432"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{
							8000: {TCPForward: "localhost:5432"},
						},
					},
				},
				{
					command: cmd("serve --tcp=8000 --proxy-protocol=1 --bg tcp://localhost:5432"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{
							8000: {
								TCPForward:    "localhost:5432",
								ProxyProtocol: 1,
							},
						},
					},
				},
			},
		},
		{
			name: "tcp_proxy_protocol_invalid_version",
			steps: []step{{
				command: cmd("serve --tcp=8000 --proxy-protocol=3 --bg tcp://localhost:5432"),
				wantErr: anyErr(),
			}},
		},
		{
			name: "backend_http_h2c",
			steps: []step{
				{
					command: cmd("serve --bg --backend-http=h2c 3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {
									Proxy:       "http://127.0.0.1:3000",
									BackendHTTP: ipn.BackendHTTPH2C,
								},
							}},
						},
					},
				},
				{ // running the command again without the flag clears it
					command: cmd("serve --bg 3000"),
					want: &ipn.ServeConfig{
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:443": {Handlers: map[string]*ipn.HTTPHandler{
								"/": {Proxy: "http://127.0.0.1:3000"},
							}},
						},
					},
				},
			},
		},
		{
			name:   "backend_http_h2c_unix_socket",
			skipOn: []string{"windows"},
			steps: []step{{
				command: cmd("serve --bg --http=80 --backend-http=h2c unix:/var/run/app.sock"),
				want: &ipn.ServeConfig{
					TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
					Web: map[ipn.HostPort]*ipn.WebServerConfig{
						"foo.test.ts.net:80": {Handlers: map[string]*ipn.HTTPHandler{
							"/": {
								Proxy:       "unix:/var/run/app.sock",
								BackendHTTP: ipn.BackendHTTPH2C,
							},
						}},
					},
				},
			}},
		},
		{
			name: "backend_http_invalid_value",
			steps: []step{{
				command: cmd("serve --bg --backend-http=h3 3000"),
				wantErr: anyErr(),
			}},
		},
		{
			name: "backend_http_h2c_with_https_target",
			steps: []step{{
				command: cmd("serve --bg --backend-http=h2c https://localhost:3000"),
				wantErr: anyErr(),
			}},
		},
		{
			name: "backend_http_h2c_with_insecure_https_target",
			steps: []step{{
				command: cmd("serve --bg --backend-http=h2c https+insecure://localhost:3000"),
				wantErr: anyErr(),
			}},
		},
		{
			name: "backend_http_h2c_with_text",
			steps: []step{{
				command: cmd("serve --bg --backend-http=h2c text:hello"),
				wantErr: anyErr(),
			}},
		},
		{
			name: "backend_http_h2c_with_tcp",
			steps: []step{{
				command: cmd("serve --tcp=8000 --backend-http=h2c --bg tcp://localhost:5432"),
				wantErr: anyErr(),
			}},
		},
		{
			name: "proxy_protocol_without_tcp",
			steps: []step{{
				command: cmd("serve --https=443 --proxy-protocol=1 --bg http://localhost:3000"),
				wantErr: anyErr(),
			}},
		},
	}

	for _, group := range groups {
		t.Run(group.name, func(t *testing.T) {
			if slices.Contains(group.skipOn, runtime.GOOS) {
				t.Skip("skipping on", runtime.GOOS)
			}
			lc := group.initialState
			for i, st := range group.steps {
				var stderr bytes.Buffer
				var stdout bytes.Buffer
				var flagOut bytes.Buffer
				e := &serveEnv{
					lc:          &lc,
					testFlagOut: &flagOut,
					testStdout:  &stdout,
					testStderr:  &stderr,
				}
				lastCount := lc.setCount
				var cmd *ffcli.Command
				var args []string

				mode := serve
				if st.command[0] == "funnel" {
					mode = funnel
				}
				cmd = newServeV2Command(e, mode)
				args = st.command[1:]

				err := cmd.ParseAndRun(context.Background(), args)
				if flagOut.Len() > 0 {
					t.Logf("flag package output: %q", flagOut.Bytes())
				}
				if err != nil {
					if st.wantErr == nil {
						t.Fatalf("step #%d: unexpected error: %v", i, err)
					}
					if bad := st.wantErr(err); bad != "" {
						t.Fatalf("step #%d: unexpected error: %v", i, bad)
					}
					continue
				}
				if st.wantErr != nil {
					t.Fatalf("step #%d: got success (saved=%v), but wanted an error", i, lc.config != nil)
				}
				var got *ipn.ServeConfig = nil
				if lc.setCount > lastCount {
					got = lc.config
				}
				if !reflect.DeepEqual(got, st.want) {
					gotbts, _ := json.MarshalIndent(got, "", "\t")
					wantbts, _ := json.MarshalIndent(st.want, "", "\t")
					t.Fatalf("step: %d, cmd: %v, diff:\n%s", i, st.command, cmp.Diff(string(gotbts), string(wantbts)))

				}
			}
		})

	}
}

func TestSrcTypeFromFlags(t *testing.T) {
	tests := []struct {
		name         string
		env          *serveEnv
		expectedType serveType
		expectedPort uint16
		expectedErr  bool
	}{
		{
			name:         "only-http-set",
			env:          &serveEnv{http: 80},
			expectedType: serveTypeHTTP,
			expectedPort: 80,
			expectedErr:  false,
		},
		{
			name:         "only-https-set",
			env:          &serveEnv{https: 10000},
			expectedType: serveTypeHTTPS,
			expectedPort: 10000,
			expectedErr:  false,
		},
		{
			name:         "only-tcp-set",
			env:          &serveEnv{tcp: 8000},
			expectedType: serveTypeTCP,
			expectedPort: 8000,
			expectedErr:  false,
		},
		{
			name:         "only-tls-terminated-tcp-set",
			env:          &serveEnv{tlsTerminatedTCP: 8080},
			expectedType: serveTypeTLSTerminatedTCP,
			expectedPort: 8080,
			expectedErr:  false,
		},
		{
			name:         "defaults-to-https-443",
			env:          &serveEnv{},
			expectedType: serveTypeHTTPS,
			expectedPort: 443,
			expectedErr:  false,
		},
		{
			name:         "defaults-to-https-443-for-service",
			env:          &serveEnv{service: "svc:foo"},
			expectedType: serveTypeHTTPS,
			expectedPort: 443,
			expectedErr:  false,
		},
		{
			name:         "multiple-types-set",
			env:          &serveEnv{http: 80, https: 443},
			expectedPort: 0,
			expectedErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srcType, srcPort, err := srvTypeAndPortFromFlags(tt.env)
			if (err != nil) != tt.expectedErr {
				t.Errorf("Expected error: %v, got: %v", tt.expectedErr, err)
			}
			if srcType != tt.expectedType {
				t.Errorf("Expected srcType: %s, got: %s", tt.expectedType.String(), srcType)
			}
			if srcPort != tt.expectedPort {
				t.Errorf("Expected srcPort: %d, got: %d", tt.expectedPort, srcPort)
			}
		})
	}
}

func TestAcceptSetAppCapsFlag(t *testing.T) {
	testCases := []struct {
		name             string
		inputs           []string
		expectErr        bool
		expectErrToMatch *regexp.Regexp
		expectedValue    []peercap.Cap
	}{
		{
			name:          "valid_simple",
			inputs:        []string{"example.com/name"},
			expectErr:     false,
			expectedValue: []peercap.Cap{"example.com/name"},
		},
		{
			name:          "valid_unicode",
			inputs:        []string{"bücher.de/something"},
			expectErr:     false,
			expectedValue: []peercap.Cap{"bücher.de/something"},
		},
		{
			name:          "more_valid_unicode",
			inputs:        []string{"example.tw/某某某"},
			expectErr:     false,
			expectedValue: []peercap.Cap{"example.tw/某某某"},
		},
		{
			name:          "valid_path_slashes",
			inputs:        []string{"domain.com/path/to/name"},
			expectErr:     false,
			expectedValue: []peercap.Cap{"domain.com/path/to/name"},
		},
		{
			name:          "valid_multiple_sets",
			inputs:        []string{"one.com/foo,two.com/bar"},
			expectErr:     false,
			expectedValue: []peercap.Cap{"one.com/foo", "two.com/bar"},
		},
		{
			name:          "valid_empty_string",
			inputs:        []string{""},
			expectErr:     false,
			expectedValue: nil, // Empty string should be a no-op and not append anything.
		},
		{
			name:             "invalid_path_chars",
			inputs:           []string{"domain.com/path_with_underscore"},
			expectErr:        true,
			expectErrToMatch: regexp.MustCompile(`"domain.com/path_with_underscore"`),
			expectedValue:    nil, // Slice should remain empty.
		},
		{
			name:          "valid_subdomain",
			inputs:        []string{"sub.domain.com/name"},
			expectErr:     false,
			expectedValue: []peercap.Cap{"sub.domain.com/name"},
		},
		{
			name:             "invalid_no_path",
			inputs:           []string{"domain.com/"},
			expectErr:        true,
			expectErrToMatch: regexp.MustCompile(`"domain.com/"`),
			expectedValue:    nil,
		},
		{
			name:             "invalid_no_domain",
			inputs:           []string{"/path/only"},
			expectErr:        true,
			expectErrToMatch: regexp.MustCompile(`"/path/only"`),
			expectedValue:    nil,
		},
		{
			name:             "some_invalid_some_valid",
			inputs:           []string{"one.com/foo,bad/bar,two.com/baz"},
			expectErr:        true,
			expectErrToMatch: regexp.MustCompile(`"bad/bar"`),
			expectedValue:    []peercap.Cap{"one.com/foo"}, // Parsing will stop after first error
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var v []peercap.Cap
			flag := &acceptAppCapsFlag{Value: &v}

			var err error
			for _, s := range tc.inputs {
				err = flag.Set(s)
				if err != nil {
					break
				}
			}

			if tc.expectErr && err == nil {
				t.Errorf("expected an error, but got none")
			}
			if tc.expectErrToMatch != nil {
				if !tc.expectErrToMatch.MatchString(err.Error()) {
					t.Errorf("expected error to match %q, but was %q", tc.expectErrToMatch, err)
				}
			}
			if !tc.expectErr && err != nil {
				t.Errorf("did not expect an error, but got: %v", err)
			}

			if !reflect.DeepEqual(tc.expectedValue, v) {
				t.Errorf("unexpected value, got: %q, want: %q", v, tc.expectedValue)
			}
		})
	}
}

func TestCleanURLPath(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
		wantErr  bool
	}{
		{name: "empty", input: "", expected: "/"},
		{name: "slash", input: "/", expected: "/"},
		{name: "foo", input: "/foo", expected: "/foo"},
		{name: "foo-trailing-slash", input: "/foo/", expected: "/foo/"},
		{name: "dotdot-bar", input: "/../bar", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actual, err := cleanURLPath(tt.input)

			if tt.wantErr == true && err == nil {
				t.Errorf("Expected an error but got none")
				return
			}

			if tt.wantErr == false && err != nil {
				t.Errorf("Got an error, but didn't expect one: %v", err)
				return
			}

			if actual != tt.expected {
				t.Errorf("Got: %q; expected: %q", actual, tt.expected)
			}
		})
	}
}

func TestAddServiceToPrefs(t *testing.T) {
	tests := []struct {
		name          string
		svcName       tailcfg.ServiceName
		startServices []string
		expected      []string
	}{
		{
			name:     "add-service-to-empty-prefs",
			svcName:  "svc:foo",
			expected: []string{"svc:foo"},
		},
		{
			name:          "add-service-to-existing-prefs",
			svcName:       "svc:bar",
			startServices: []string{"svc:foo"},
			expected:      []string{"svc:foo", "svc:bar"},
		},
		{
			name:          "add-existing-service-to-prefs",
			svcName:       "svc:foo",
			startServices: []string{"svc:foo"},
			expected:      []string{"svc:foo"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lc := &fakeLocalServeClient{}
			ctx := t.Context()
			lc.EditPrefs(ctx, &ipn.MaskedPrefs{
				AdvertiseServicesSet: true,
				Prefs: ipn.Prefs{
					AdvertiseServices: tt.startServices,
				},
			})
			e := &serveEnv{lc: lc, bg: bgBoolFlag{true, false}}
			err := e.addServiceToPrefs(ctx, tt.svcName)
			if err != nil {
				t.Fatalf("addServiceToPrefs(%q) returned unexpected error: %v", tt.svcName, err)
			}
			if !slices.Equal(lc.prefs.AdvertiseServices, tt.expected) {
				t.Errorf("addServiceToPrefs(%q) = %v, want %v", tt.svcName, lc.prefs.AdvertiseServices, tt.expected)
			}
		})
	}

}

func TestRemoveServiceFromPrefs(t *testing.T) {
	tests := []struct {
		name          string
		svcName       tailcfg.ServiceName
		startServices []string
		expected      []string
	}{
		{
			name:     "remove-service-from-empty-prefs",
			svcName:  "svc:foo",
			expected: []string{},
		},
		{
			name:          "remove-existing-service-from-prefs",
			svcName:       "svc:foo",
			startServices: []string{"svc:foo"},
			expected:      []string{},
		},
		{
			name:          "remove-service-not-in-prefs",
			svcName:       "svc:bar",
			startServices: []string{"svc:foo"},
			expected:      []string{"svc:foo"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lc := &fakeLocalServeClient{}
			ctx := t.Context()
			lc.EditPrefs(ctx, &ipn.MaskedPrefs{
				AdvertiseServicesSet: true,
				Prefs: ipn.Prefs{
					AdvertiseServices: tt.startServices,
				},
			})
			e := &serveEnv{lc: lc, bg: bgBoolFlag{true, false}}
			err := e.removeServiceFromPrefs(ctx, tt.svcName)
			if err != nil {
				t.Fatalf("removeServiceFromPrefs(%q) returned unexpected error: %v", tt.svcName, err)
			}
			if !slices.Equal(lc.prefs.AdvertiseServices, tt.expected) {
				t.Errorf("removeServiceFromPrefs(%q) = %v, want %v", tt.svcName, lc.prefs.AdvertiseServices, tt.expected)
			}
		})
	}
}

func TestServeHandlerDesc(t *testing.T) {
	tests := []struct {
		name     string
		h        *ipn.HTTPHandler
		wantType string
		wantDesc string
	}{
		{"path", &ipn.HTTPHandler{Path: "/var/www"}, "path", "/var/www"},
		{"proxy", &ipn.HTTPHandler{Proxy: "http://127.0.0.1:3000"}, "proxy", "http://127.0.0.1:3000"},
		{"proxy_h2c", &ipn.HTTPHandler{Proxy: "http://127.0.0.1:3000", BackendHTTP: ipn.BackendHTTPH2C}, "proxy", "http://127.0.0.1:3000 (h2c)"},
		{"text", &ipn.HTTPHandler{Text: "hello"}, "text", `"hello"`},
		{"redirect", &ipn.HTTPHandler{Redirect: "301:https://example.com"}, "redirect", "301:https://example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotType, gotDesc := serveHandlerDesc(tt.h)
			if gotType != tt.wantType || gotDesc != tt.wantDesc {
				t.Errorf("serveHandlerDesc = %q, %q; want %q, %q", gotType, gotDesc, tt.wantType, tt.wantDesc)
			}
		})
	}
}

func TestMessageForPort(t *testing.T) {
	svcIPMap := tailcfg.ServiceIPMappings{
		"svc:foo": []netip.Addr{
			netip.MustParseAddr("100.101.101.101"),
			netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:6565:6565"),
		},
	}
	svcIPMapJSON, _ := json.Marshal(svcIPMap)
	svcIPMapJSONRawMSG := tailcfg.RawMessage(svcIPMapJSON)

	tests := []struct {
		name        string
		subcmd      serveMode
		serveConfig *ipn.ServeConfig
		status      *ipnstate.Status
		prefs       *ipn.Prefs
		dnsName     string
		srvType     serveType
		srvPort     uint16
		expected    string
	}{
		{
			name:   "funnel-https",
			subcmd: funnel,
			serveConfig: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{
					443: {HTTPS: true},
				},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:443": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://127.0.0.1:3000"},
						},
					},
				},
				AllowFunnel: map[ipn.HostPort]bool{
					"foo.test.ts.net:443": true,
				},
			},
			status:  &ipnstate.Status{CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"}},
			dnsName: "foo.test.ts.net",
			srvType: serveTypeHTTPS,
			srvPort: 443,
			expected: strings.Join([]string{
				msgFunnelAvailable,
				"",
				"https://foo.test.ts.net/",
				"|-- proxy http://127.0.0.1:3000",
				"",
				fmt.Sprintf(msgRunningInBackground, "Funnel"),
				fmt.Sprintf(msgDisableProxy, "funnel", "https", 443),
			}, "\n"),
		},
		{
			name:   "serve-http",
			subcmd: serve,
			serveConfig: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{
					443: {HTTP: true},
				},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:80": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://127.0.0.1:3000"},
						},
					},
				},
			},
			status:  &ipnstate.Status{CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"}},
			dnsName: "foo.test.ts.net",
			srvType: serveTypeHTTP,
			srvPort: 80,
			expected: strings.Join([]string{
				msgServeAvailable,
				"",
				"https://foo.test.ts.net:80/",
				"|-- proxy http://127.0.0.1:3000",
				"",
				fmt.Sprintf(msgRunningInBackground, "Serve"),
				fmt.Sprintf(msgDisableProxy, "serve", "http", 80),
			}, "\n"),
		},
		{
			name:   "serve-service-http",
			subcmd: serve,
			serveConfig: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:foo": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {HTTP: true},
						},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			status: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
				Self: &ipnstate.PeerStatus{
					CapMap: tailcfg.NodeCapMap{
						nodecap.ServiceHost: []tailcfg.RawMessage{svcIPMapJSONRawMSG},
					},
				},
			},
			prefs: &ipn.Prefs{
				AdvertiseServices: []string{"svc:foo"},
			},
			dnsName: "svc:foo",
			srvType: serveTypeHTTP,
			srvPort: 80,
			expected: strings.Join([]string{
				msgServeAvailable,
				"",
				"http://foo.test.ts.net/",
				"|-- proxy http://localhost:3000",
				"",
				fmt.Sprintf(msgRunningInBackground, "Serve"),
				fmt.Sprintf(msgDisableServiceProxy, "svc:foo", "http", 80),
				fmt.Sprintf(msgDisableService, "svc:foo"),
			}, "\n"),
		},
		{
			name:   "serve-service-no-capmap",
			subcmd: serve,
			serveConfig: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {HTTP: true},
						},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			status: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
				Self: &ipnstate.PeerStatus{
					CapMap: tailcfg.NodeCapMap{
						nodecap.ServiceHost: []tailcfg.RawMessage{svcIPMapJSONRawMSG},
					},
				},
			},
			prefs: &ipn.Prefs{
				AdvertiseServices: []string{"svc:bar"},
			},
			dnsName: "svc:bar",
			srvType: serveTypeHTTP,
			srvPort: 80,
			expected: strings.Join([]string{
				fmt.Sprintf(msgServiceWaitingApproval, "svc:bar"),
				"",
				"http://bar.test.ts.net/",
				"|-- proxy http://localhost:3000",
				"",
				fmt.Sprintf(msgRunningInBackground, "Serve"),
				fmt.Sprintf(msgDisableServiceProxy, "svc:bar", "http", 80),
				fmt.Sprintf(msgDisableService, "svc:bar"),
			}, "\n"),
		},
		{
			name:   "serve-service-https-non-default-port",
			subcmd: serve,
			serveConfig: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:foo": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							2200: {HTTPS: true},
						},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"foo.test.ts.net:2200": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			status: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
				Self: &ipnstate.PeerStatus{
					CapMap: tailcfg.NodeCapMap{
						nodecap.ServiceHost: []tailcfg.RawMessage{svcIPMapJSONRawMSG},
					},
				},
			},
			prefs:   &ipn.Prefs{AdvertiseServices: []string{"svc:foo"}},
			dnsName: "svc:foo",
			srvType: serveTypeHTTPS,
			srvPort: 2200,
			expected: strings.Join([]string{
				msgServeAvailable,
				"",
				"https://foo.test.ts.net:2200/",
				"|-- proxy http://localhost:3000",
				"",
				fmt.Sprintf(msgRunningInBackground, "Serve"),
				fmt.Sprintf(msgDisableServiceProxy, "svc:foo", "https", 2200),
				fmt.Sprintf(msgDisableService, "svc:foo"),
			}, "\n"),
		},
		{
			name:   "serve-service-TCPForward",
			subcmd: serve,
			serveConfig: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:foo": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							2200: {TCPForward: "localhost:3000"},
						},
					},
				},
			},
			status: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
				Self: &ipnstate.PeerStatus{
					CapMap: tailcfg.NodeCapMap{
						nodecap.ServiceHost: []tailcfg.RawMessage{svcIPMapJSONRawMSG},
					},
				},
			},
			prefs:   &ipn.Prefs{AdvertiseServices: []string{"svc:foo"}},
			dnsName: "svc:foo",
			srvType: serveTypeTCP,
			srvPort: 2200,
			expected: strings.Join([]string{
				msgServeAvailable,
				"",
				"|-- tcp://foo.test.ts.net:2200",
				"|-- tcp://100.101.101.101:2200",
				"|-- tcp://[fd7a:115c:a1e0:ab12:4843:cd96:6565:6565]:2200",
				"|--> tcp://localhost:3000",
				"",
				fmt.Sprintf(msgRunningInBackground, "Serve"),
				fmt.Sprintf(msgDisableServiceProxy, "svc:foo", "tcp", 2200),
				fmt.Sprintf(msgDisableService, "svc:foo"),
			}, "\n"),
		},
		{
			name:   "serve-service-Tun",
			subcmd: serve,
			serveConfig: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:foo": {
						Tun: true,
					},
				},
			},
			status: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
				Self: &ipnstate.PeerStatus{
					CapMap: tailcfg.NodeCapMap{
						nodecap.ServiceHost: []tailcfg.RawMessage{svcIPMapJSONRawMSG},
					},
				},
			},
			prefs:   &ipn.Prefs{AdvertiseServices: []string{"svc:foo"}},
			dnsName: "svc:foo",
			srvType: serveTypeTUN,
			expected: strings.Join([]string{
				msgServeAvailable,
				"",
				fmt.Sprintf(msgRunningTunService, "foo.test.ts.net"),
				fmt.Sprintf(msgDisableServiceTun, "svc:foo"),
				fmt.Sprintf(msgDisableService, "svc:foo"),
			}, "\n"),
		},
	}

	for _, tt := range tests {
		e := &serveEnv{bg: bgBoolFlag{true, false}, subcmd: tt.subcmd}

		t.Run(tt.name, func(t *testing.T) {
			actual := e.messageForPort(tt.serveConfig, tt.status, tt.dnsName, tt.srvType, tt.srvPort)

			if actual == "" {
				t.Errorf("Got empty message")
			}

			if actual != tt.expected {
				t.Errorf("\nGot:      %q\nExpected: %q", actual, tt.expected)
			}
		})
	}
}

func TestIsLegacyInvocation(t *testing.T) {
	tests := []struct {
		subcmd      serveMode
		args        []string
		expected    bool
		translation string
	}{
		{
			subcmd:      serve,
			args:        []string{"https", "/", "localhost:3000"},
			expected:    true,
			translation: "tailscale serve --bg localhost:3000",
		},
		{
			subcmd:      serve,
			args:        []string{"https", "/", "localhost:3000", "off"},
			expected:    true,
			translation: "tailscale serve --bg localhost:3000 off",
		},
		{
			subcmd:      serve,
			args:        []string{"https", "/", "off"},
			expected:    true,
			translation: "tailscale serve --bg off",
		},
		{
			subcmd:      serve,
			args:        []string{"https:4545", "/foo", "off"},
			expected:    true,
			translation: "tailscale serve --bg --https 4545 --set-path /foo off",
		},
		{
			subcmd:      serve,
			args:        []string{"https:4545", "/foo", "localhost:9090", "off"},
			expected:    true,
			translation: "tailscale serve --bg --https 4545 --set-path /foo localhost:9090 off",
		},
		{
			subcmd:      serve,
			args:        []string{"https:8443", "/", "localhost:3000"},
			expected:    true,
			translation: "tailscale serve --bg --https 8443 localhost:3000",
		},
		{
			subcmd:      serve,
			args:        []string{"http", "/", "localhost:3000"},
			expected:    true,
			translation: "tailscale serve --bg --http 80 localhost:3000",
		},
		{
			subcmd:      serve,
			args:        []string{"http:80", "/", "localhost:3000"},
			expected:    true,
			translation: "tailscale serve --bg --http 80 localhost:3000",
		},
		{
			subcmd:      serve,
			args:        []string{"https:10000", "/motd.txt", `text:Hello, world!`},
			expected:    true,
			translation: `tailscale serve --bg --https 10000 --set-path /motd.txt "text:Hello, world!"`,
		},
		{
			subcmd:      serve,
			args:        []string{"tcp:2222", "tcp://localhost:22"},
			expected:    true,
			translation: "tailscale serve --bg --tcp 2222 tcp://localhost:22",
		},
		{
			subcmd:      serve,
			args:        []string{"tls-terminated-tcp:443", "tcp://localhost:80"},
			expected:    true,
			translation: "tailscale serve --bg --tls-terminated-tcp 443 tcp://localhost:80",
		},
		{
			subcmd:   funnel,
			args:     []string{"443", "on"},
			expected: true,
		},
		{
			subcmd:   funnel,
			args:     []string{"443", "off"},
			expected: true,
		},

		{
			subcmd:   serve,
			args:     []string{"3000"},
			expected: false,
		},
		{
			subcmd:   serve,
			args:     []string{"localhost:3000"},
			expected: false,
		},
	}

	for idx, tt := range tests {
		t.Run(strconv.Itoa(idx), func(t *testing.T) {
			gotTranslation, actual := isLegacyInvocation(tt.subcmd, tt.args)

			if actual != tt.expected {
				t.Fatalf("got: %v; expected: %v", actual, tt.expected)
			}

			if gotTranslation != tt.translation {
				t.Fatalf("expected translation to be %q but got %q", tt.translation, gotTranslation)
			}
		})
	}
}

func TestSetServe(t *testing.T) {
	e := &serveEnv{}
	magicDNSSuffix := "test.ts.net"
	tests := []struct {
		name          string
		desc          string
		cfg           *ipn.ServeConfig
		st            *ipnstate.Status
		dnsName       string
		srvType       serveType
		srvPort       uint16
		mountPath     string
		target        string
		allowFunnel   bool
		proxyProtocol int
		expected      *ipn.ServeConfig
		expectErr     bool
	}{
		{
			name:      "add-new-handler",
			desc:      "add a new http handler to empty config",
			cfg:       &ipn.ServeConfig{},
			dnsName:   "foo.test.ts.net",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mountPath: "/",
			target:    "http://localhost:3000",
			expected: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:80": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						},
					},
				},
			},
		},
		{
			name: "update-http-handler",
			desc: "update an existing http handler on the same port to same type",
			cfg: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:80": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						},
					},
				},
			},
			dnsName:   "foo.test.ts.net",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mountPath: "/",
			target:    "http://localhost:3001",
			expected: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:80": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3001"},
						},
					},
				},
			},
		},
		{
			name: "update-TCP-handler",
			desc: "update an existing TCP handler on the same port to a http handler",
			cfg: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{80: {TCPForward: "http://localhost:3000"}},
			},
			dnsName:   "foo.test.ts.net",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mountPath: "/",
			target:    "http://localhost:3001",
			expectErr: true,
		},
		{
			name: "add-new-service-handler",
			desc: "add a new service TCP handler to empty config",
			cfg:  &ipn.ServeConfig{},

			dnsName: "svc:bar",
			srvType: serveTypeTCP,
			srvPort: 80,
			target:  "3000",
			expected: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {TCPForward: "127.0.0.1:3000"}},
					},
				},
			},
		},
		{
			name: "update-service-handler",
			desc: "update an existing service TCP handler on the same port to same type",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {TCPForward: "127.0.0.1:3000"}},
					},
				},
			},
			dnsName: "svc:bar",
			srvType: serveTypeTCP,
			srvPort: 80,
			target:  "3001",
			expected: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {TCPForward: "127.0.0.1:3001"}},
					},
				},
			},
		},
		{
			name: "update-service-handler",
			desc: "update an existing service TCP handler on the same port to a http handler",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {TCPForward: "127.0.0.1:3000"}},
					},
				},
			},
			dnsName:   "svc:bar",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mountPath: "/",
			target:    "http://localhost:3001",
			expectErr: true,
		},
		{
			name:      "add-new-service-handler",
			desc:      "add a new service HTTP handler to empty config",
			cfg:       &ipn.ServeConfig{},
			dnsName:   "svc:bar",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mountPath: "/",
			target:    "http://localhost:3000",
			expected: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "update-existing-service-handler",
			desc: "update an existing service HTTP handler",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			dnsName:   "svc:bar",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mountPath: "/",
			target:    "http://localhost:3001",
			expected: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3001"},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "add-new-service-handler",
			desc: "add a new service HTTP handler to existing service config",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			dnsName:   "svc:bar",
			srvType:   serveTypeHTTP,
			srvPort:   88,
			mountPath: "/",
			target:    "http://localhost:3001",
			expected: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {HTTP: true},
							88: {HTTP: true},
						},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
							"bar.test.ts.net:88": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3001"},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "add-new-service-mount",
			desc: "add a new service mount to existing service config",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			dnsName:   "svc:bar",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mountPath: "/added",
			target:    "http://localhost:3001",
			expected: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {HTTP: true},
						},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/":      {Proxy: "http://localhost:3000"},
									"/added": {Proxy: "http://localhost:3001"},
								},
							},
						},
					},
				},
			},
		},
		{
			name:    "add-new-service-handler",
			desc:    "add a new service handler in tun mode to empty config",
			cfg:     &ipn.ServeConfig{},
			dnsName: "svc:bar",
			srvType: serveTypeTUN,
			expected: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						Tun: true,
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := e.setServe(tt.cfg, tt.dnsName, tt.srvType, tt.srvPort, tt.mountPath, tt.target, tt.allowFunnel, magicDNSSuffix, nil, tt.proxyProtocol, "")
			if err != nil && !tt.expectErr {
				t.Fatalf("got error: %v; did not expect error.", err)
			}
			if err == nil && tt.expectErr {
				t.Fatalf("got no error; expected error.")
			}
			if !tt.expectErr {
				if diff := cmp.Diff(tt.expected, tt.cfg); diff != "" {
					// svcName := tailcfg.ServiceName(tt.dnsName)
					t.Fatalf("got diff:\n%s", diff)
				}
			}
		})
	}
}

func TestUnsetServe(t *testing.T) {
	tests := []struct {
		name        string
		desc        string
		cfg         *ipn.ServeConfig
		st          *ipnstate.Status
		dnsName     string
		srvType     serveType
		srvPort     uint16
		mount       string
		setServeEnv bool
		serveEnv    *serveEnv // if set, use this instead of the default serveEnv
		expected    *ipn.ServeConfig
		expectErr   bool
	}{
		{
			name: "unset-http-handler",
			desc: "remove an existing http handler",
			cfg: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{
					80: {HTTP: true},
				},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo.test.ts.net:80": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						},
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:   "foo.test.ts.net",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mount:     "/",
			expected:  &ipn.ServeConfig{},
			expectErr: false,
		},
		{
			name: "unset-service-handler",
			desc: "remove an existing service TCP handler",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {HTTP: true},
						},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:   "svc:bar",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mount:     "/",
			expected:  &ipn.ServeConfig{},
			expectErr: false,
		},
		{
			name: "unset-service-handler-tun",
			desc: "remove an existing service handler in tun mode",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						Tun: true,
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:   "svc:bar",
			srvType:   serveTypeTUN,
			expected:  &ipn.ServeConfig{},
			expectErr: false,
		},
		{
			name: "unset-service-handler-tcp",
			desc: "remove an existing service TCP handler",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {TCPForward: "11.11.11.11:3000"},
						},
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:   "svc:bar",
			srvType:   serveTypeTCP,
			srvPort:   80,
			expected:  &ipn.ServeConfig{},
			expectErr: false,
		},
		{
			name: "unset-http-handler-not-found",
			desc: "try to remove a non-existing http handler",
			cfg: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{
					80: {HTTP: true},
				},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo:80": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						},
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:   "bar.test.ts.net",
			srvType:   serveTypeHTTP,
			srvPort:   80,
			mount:     "/abc",
			expected:  &ipn.ServeConfig{},
			expectErr: true,
		},
		{
			name: "unset-service-handler-not-found",
			desc: "try to remove a non-existing service TCP handler",

			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {HTTP: true},
						},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:     "svc:bar",
			srvType:     serveTypeHTTP,
			srvPort:     80,
			mount:       "/abc",
			setServeEnv: true,
			serveEnv:    &serveEnv{setPath: "/abc"},
			expected:    &ipn.ServeConfig{},
			expectErr:   true,
		},
		{
			name: "unset-service-doesnt-exist",
			desc: "try to remove a non-existing service's handler",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {TCPForward: "11.11.11.11:3000"},
						},
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:   "svc:foo",
			srvType:   serveTypeTCP,
			srvPort:   80,
			expectErr: true,
		},
		{
			name: "unset-tcp-while-port-in-use",
			desc: "try to remove a TCP handler while the port is used for web",
			cfg: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{
					80: {HTTP: true},
				},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"foo:80": {
						Handlers: map[string]*ipn.HTTPHandler{
							"/": {Proxy: "http://localhost:3000"},
						},
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:   "foo.test.ts.net",
			srvType:   serveTypeTCP,
			srvPort:   80,
			mount:     "/",
			expectErr: true,
		},
		{
			name: "unset-service-tcp-while-port-in-use",
			desc: "try to remove a service TCP handler while the port is used for web",
			cfg: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:bar": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							80: {HTTP: true},
						},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"bar.test.ts.net:80": {
								Handlers: map[string]*ipn.HTTPHandler{
									"/": {Proxy: "http://localhost:3000"},
								},
							},
						},
					},
				},
			},
			st: &ipnstate.Status{
				CurrentTailnet: &ipnstate.TailnetStatus{MagicDNSSuffix: "test.ts.net"},
			},
			dnsName:   "svc:bar",
			srvType:   serveTypeTCP,
			srvPort:   80,
			mount:     "/",
			expectErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := &serveEnv{}
			if tt.setServeEnv {
				e = tt.serveEnv
			}
			err := e.unsetServe(tt.cfg, tt.dnsName, tt.srvType, tt.srvPort, tt.mount, tt.st.CurrentTailnet.MagicDNSSuffix)
			if err != nil && !tt.expectErr {
				t.Fatalf("got error: %v; did not expect error.", err)
			}
			if err == nil && tt.expectErr {
				t.Fatalf("got no error; expected error.")
			}
			if !tt.expectErr && !reflect.DeepEqual(tt.cfg, tt.expected) {
				t.Fatalf("got: %v; expected: %v", tt.cfg, tt.expected)
			}
		})
	}
}

// exactErrMsg returns an error checker that wants exactly the provided want error.
// If optName is non-empty, it's used in the error message.
func exactErrMsg(want error) func(error) string {
	return func(got error) string {
		if got.Error() == want.Error() {
			return ""
		}
		return fmt.Sprintf("\ngot:  %v\nwant: %v\n", got, want)
	}
}

func ptrToReadOnlySlice[T any](s []T) *views.Slice[T] {
	vs := views.SliceOf(s)
	return &vs
}

func writeTmpServeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "serve.json")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestRunServeSetConfig covers set-config accepting both the declarative
// Services configuration file (with a "version" field) and the legacy raw
// ipn.ServeConfig format (no "version"), the latter applying services only and
// warning on stderr.
func TestRunServeSetConfig(t *testing.T) {
	const fooSvc = tailcfg.ServiceName("svc:foo")

	t.Run("legacy_all_services_only", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, allServices: true, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"Services":{"svc:foo":{"TCP":{"443":{"HTTPS":true}}}}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		if lc.setCount != 1 {
			t.Fatalf("setCount = %d, want 1", lc.setCount)
		}
		svc := lc.config.Services[fooSvc]
		if svc == nil || svc.TCP[443] == nil || !svc.TCP[443].HTTPS {
			t.Errorf("svc:foo TCP/443 HTTPS not applied; got %+v", lc.config.Services)
		}
		if !slices.Contains(lc.prefs.AdvertiseServices, fooSvc.String()) {
			t.Errorf("svc:foo not advertised; AdvertiseServices=%v", lc.prefs.AdvertiseServices)
		}
		if !strings.Contains(stderr.String(), "legacy raw serve config format") ||
			!strings.Contains(stderr.String(), serveConfigDocsURL) {
			t.Errorf("missing legacy migration warning; stderr:\n%s", stderr.String())
		}
		if strings.Contains(stderr.String(), "ignoring node-level fields") {
			t.Errorf("unexpected dropped-fields warning; stderr:\n%s", stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout must stay clean, got:\n%s", stdout.String())
		}
	})

	t.Run("service_advertised_field", func(t *testing.T) {
		const barSvc = "svc:bar"
		file := func(advertised string) string {
			return writeTmpServeConfig(t, `{"version":"0.8.0"`+advertised+`,"listeners":{"443":{"protocol":"https","routes":{"/":{"text":"hi"}}}}}`)
		}
		tests := []struct {
			name       string
			advertised string // extra member of the file
			before     []string
			want       []string
		}{
			{"false_withdraws", `,"advertised":false`, []string{barSvc, fooSvc.String()}, []string{barSvc}},
			{"false_when_not_advertised", `,"advertised":false`, []string{barSvc}, []string{barSvc}},
			{"unset_advertises", ``, []string{barSvc}, []string{barSvc, fooSvc.String()}},
			{"true_keeps", `,"advertised":true`, []string{barSvc, fooSvc.String()}, []string{barSvc, fooSvc.String()}},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}, prefs: ipn.NewPrefs()}
				lc.prefs.AdvertiseServices = slices.Clone(tt.before)
				var stdout, stderr bytes.Buffer
				e := &serveEnv{lc: lc, service: fooSvc, testStdout: &stdout, testStderr: &stderr}
				if err := e.runServeSetConfig(context.Background(), []string{file(tt.advertised)}); err != nil {
					t.Fatal(err)
				}
				if got := lc.prefs.AdvertiseServices; !slices.Equal(got, tt.want) {
					t.Errorf("AdvertiseServices = %v, want %v", got, tt.want)
				}
			})
		}
	})

	t.Run("legacy_drops_node_level_fields", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, allServices: true, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{
			"TCP":{"443":{"HTTPS":true}},
			"Web":{"foo.test.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:3000"}}}},
			"AllowFunnel":{"foo.test.ts.net:443":true},
			"Services":{"svc:foo":{"Tun":true}}
		}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		if svc := lc.config.Services[fooSvc]; svc == nil || !svc.Tun {
			t.Errorf("svc:foo Tun not applied; got %+v", lc.config.Services)
		}
		// Fields are derived from the JSON dynamically and sorted.
		if !strings.Contains(stderr.String(), "ignoring node-level fields not supported by set-config: AllowFunnel, TCP, Web") {
			t.Errorf("missing/incorrect dropped-fields warning; stderr:\n%s", stderr.String())
		}
		// Node-level content must not have leaked into the applied config.
		if len(lc.config.TCP) != 0 || len(lc.config.Web) != 0 {
			t.Errorf("node-level TCP/Web should not be applied; got TCP=%v Web=%v", lc.config.TCP, lc.config.Web)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout must stay clean, got:\n%s", stdout.String())
		}
	})

	t.Run("versionless_new_format_errors", func(t *testing.T) {
		// A Services config file (lowercase "services"/"endpoints") that omits
		// the required "version" field must error, not be misread as a legacy
		// raw ServeConfig and silently wipe the existing config.
		existing := &ipn.ServeConfig{Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
			fooSvc: {Tun: true},
		}}
		lc := &fakeLocalServeClient{config: existing}
		e := &serveEnv{lc: lc, allServices: true, testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		path := writeTmpServeConfig(t, `{"services":{"svc:foo":{"endpoints":{"tcp:443":"https://localhost:8000"}}}}`)

		err := e.runServeSetConfig(context.Background(), []string{path})
		if err == nil || !strings.Contains(err.Error(), "version") {
			t.Fatalf("err = %v, want an error mentioning the missing version field", err)
		}
		if lc.setCount != 0 {
			t.Errorf("setCount = %d, want 0 (existing config must not be wiped)", lc.setCount)
		}
		if lc.config.Services[fooSvc] == nil {
			t.Errorf("existing svc:foo was wiped; got %+v", lc.config.Services)
		}
	})

	t.Run("version_0_0_0_rejected", func(t *testing.T) {
		// A file can never forge the internal LegacyVersion ("0.0.0") sentinel
		// that LoadServicesConfig uses to wrap a legacy raw config: it is
		// rejected as an unsupported version, and must not wipe existing config.
		existing := &ipn.ServeConfig{Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
			fooSvc: {Tun: true},
		}}
		lc := &fakeLocalServeClient{config: existing}
		e := &serveEnv{lc: lc, allServices: true, testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		path := writeTmpServeConfig(t, `{"version":"0.0.0","services":{}}`)

		err := e.runServeSetConfig(context.Background(), []string{path})
		if err == nil || !strings.Contains(err.Error(), `unsupported config file version "0.0.0"`) {
			t.Fatalf("err = %v, want an 'unsupported config file version \"0.0.0\"' error", err)
		}
		if lc.setCount != 0 {
			t.Errorf("setCount = %d, want 0 (existing config must not be wiped)", lc.setCount)
		}
		if lc.config.Services[fooSvc] == nil {
			t.Errorf("existing svc:foo was wiped; got %+v", lc.config.Services)
		}
	})

	t.Run("legacy_service_selects_one", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, service: fooSvc, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"Services":{"svc:foo":{"Tun":true},"svc:bar":{"Tun":true}}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		if lc.config.Services[fooSvc] == nil {
			t.Errorf("svc:foo not applied; got %+v", lc.config.Services)
		}
		if lc.config.Services[tailcfg.ServiceName("svc:bar")] != nil {
			t.Errorf("svc:bar should not be applied with --service=svc:foo; got %+v", lc.config.Services)
		}
	})

	t.Run("legacy_service_missing_errors", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		e := &serveEnv{lc: lc, service: tailcfg.ServiceName("svc:missing"), testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		path := writeTmpServeConfig(t, `{"Services":{"svc:foo":{"Tun":true}}}`)

		err := e.runServeSetConfig(context.Background(), []string{path})
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("err = %v, want a 'not found' error", err)
		}
		if lc.setCount != 0 {
			t.Errorf("setCount = %d, want 0", lc.setCount)
		}
	})

	t.Run("both_flags_error", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		e := &serveEnv{lc: lc, allServices: true, service: fooSvc, testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		err := e.runServeSetConfig(context.Background(), []string{"unused.json"})
		if err == nil || !strings.Contains(err.Error(), "cannot specify both") {
			t.Fatalf("err = %v, want 'cannot specify both'", err)
		}
	})

	t.Run("neither_flag_error", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		e := &serveEnv{lc: lc, testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		err := e.runServeSetConfig(context.Background(), []string{"unused.json"})
		if err == nil || !strings.Contains(err.Error(), "must specify either") {
			t.Fatalf("err = %v, want 'must specify either'", err)
		}
	})

	t.Run("new_format_all_no_warning", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, allServices: true, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"version":"0.0.1","services":{"svc:foo":{"endpoints":{"tcp:443":"https://localhost:8000"}}}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		if lc.setCount != 1 {
			t.Fatalf("setCount = %d, want 1", lc.setCount)
		}
		if lc.config.Services[fooSvc] == nil {
			t.Errorf("svc:foo not applied; got %+v", lc.config.Services)
		}
		if stderr.Len() != 0 {
			t.Errorf("new format must not warn; stderr:\n%s", stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout must stay clean, got:\n%s", stdout.String())
		}
	})

	t.Run("max_port_does_not_wrap", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		e := &serveEnv{lc: lc, allServices: true, testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		path := writeTmpServeConfig(t, `{"version":"0.0.1","services":{"svc:foo":{"endpoints":{"tcp:65535":"http://localhost:8080"}}}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		svc := lc.config.Services[fooSvc]
		if svc == nil || svc.TCP[65535] == nil || !svc.TCP[65535].HTTP {
			t.Errorf("svc:foo TCP/65535 HTTP not applied; got %+v", lc.config.Services)
		}
	})

	t.Run("new_format_single_service_no_warning", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, service: fooSvc, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"version":"0.0.1","endpoints":{"tcp:443":"https://localhost:8000"}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		if lc.config.Services[fooSvc] == nil {
			t.Errorf("svc:foo not applied; got %+v", lc.config.Services)
		}
		if stderr.Len() != 0 {
			t.Errorf("new format must not warn; stderr:\n%s", stderr.String())
		}
	})

	t.Run("http_over_unix_roundtrip", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("skipping on windows")
		}

		// set-config: apply HTTP-over-unix declarative config; then get-config
		// should write an HTTP listener that proxies to the socket, without
		// mangling the path through host:port parsing.
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, service: fooSvc, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"version":"0.0.1","endpoints":{"tcp:443":"http://unix:/var/run/app.sock"}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatalf("set-config: %v", err)
		}
		svc := lc.config.Services[fooSvc]
		if svc == nil {
			t.Fatalf("svc:foo not applied; got %+v", lc.config.Services)
		}
		if got := svc.Web["foo.test.ts.net:443"].Handlers["/"].Proxy; got != "unix:/var/run/app.sock" {
			t.Errorf("Handler Proxy = %q, want %q", got, "unix:/var/run/app.sock")
		}
		// A 0.0.1 "http://" endpoint is the ambiguous case, so it warns.
		if !strings.Contains(stderr.String(), "plain-HTTP listeners: svc:foo port 443.") {
			t.Errorf("missing 0.0.1 plain-HTTP warning; stderr:\n%s", stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout must stay clean, got:\n%s", stdout.String())
		}

		// Round-trip through get-config.
		var gotStdout, gotStderr bytes.Buffer
		g := &serveEnv{lc: lc, service: fooSvc, testStdout: &gotStdout, testStderr: &gotStderr}
		if err := g.runServeGetConfig(context.Background(), nil); err != nil {
			t.Fatalf("get-config: %v", err)
		}
		for _, want := range []string{`"version": "0.8.0"`, `"protocol": "http"`, `"url": "unix:/var/run/app.sock"`} {
			if !strings.Contains(gotStdout.String(), want) {
				t.Errorf("get-config output missing %s:\n%s", want, gotStdout.String())
			}
		}
	})

	t.Run("https_over_unix_roundtrip", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("skipping on windows")
		}

		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, service: fooSvc, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"version":"0.0.1","endpoints":{"tcp:443":"https://unix:/var/run/app.sock"}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatalf("set-config: %v", err)
		}

		var gotStdout, gotStderr bytes.Buffer
		g := &serveEnv{lc: lc, service: fooSvc, testStdout: &gotStdout, testStderr: &gotStderr}
		if err := g.runServeGetConfig(context.Background(), nil); err != nil {
			t.Fatalf("get-config: %v", err)
		}
		for _, want := range []string{`"protocol": "https"`, `"url": "unix:/var/run/app.sock"`} {
			if !strings.Contains(gotStdout.String(), want) {
				t.Errorf("get-config output missing %s:\n%s", want, gotStdout.String())
			}
		}
	})

	t.Run("tls_terminated_tcp_roundtrip", func(t *testing.T) {
		// A tls-terminated-tcp endpoint applies with TerminateTLS set and
		// round-trips through get-config.
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, service: fooSvc, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"version":"0.0.1","endpoints":{"tcp:443":"tls-terminated-tcp://localhost:9481"}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatalf("set-config: %v", err)
		}
		svc := lc.config.Services[fooSvc]
		if svc == nil || svc.TCP[443] == nil {
			t.Fatalf("svc:foo TCP/443 not applied; got %+v", lc.config.Services)
		}
		if got := svc.TCP[443].TCPForward; got != "localhost:9481" {
			t.Errorf("TCPForward = %q, want %q", got, "localhost:9481")
		}
		if got := svc.TCP[443].TerminateTLS; got != "foo.test.ts.net" {
			t.Errorf("TerminateTLS = %q, want %q", got, "foo.test.ts.net")
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr must be empty; got:\n%s", stderr.String())
		}

		// Round-trip through get-config.
		var gotStdout, gotStderr bytes.Buffer
		g := &serveEnv{lc: lc, service: fooSvc, testStdout: &gotStdout, testStderr: &gotStderr}
		if err := g.runServeGetConfig(context.Background(), nil); err != nil {
			t.Fatalf("get-config: %v", err)
		}
		for _, want := range []string{`"protocol": "tls-terminated-tcp"`, `"addr": "localhost:9481"`} {
			if !strings.Contains(gotStdout.String(), want) {
				t.Errorf("get-config output missing %s:\n%s", want, gotStdout.String())
			}
		}
	})

	t.Run("tls_terminated_tcp_all_services", func(t *testing.T) {
		// The --all path shares the endpoint loop, so it needs the same target
		// scheme.
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, allServices: true, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"version":"0.0.1","services":{"svc:foo":{"endpoints":{"tcp:443":"tls-terminated-tcp://localhost:9481"}}}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatalf("set-config: %v", err)
		}
		svc := lc.config.Services[fooSvc]
		if svc == nil || svc.TCP[443] == nil {
			t.Fatalf("svc:foo TCP/443 not applied; got %+v", lc.config.Services)
		}
		if got := svc.TCP[443].TCPForward; got != "localhost:9481" {
			t.Errorf("TCPForward = %q, want %q", got, "localhost:9481")
		}
		if got := svc.TCP[443].TerminateTLS; got != "foo.test.ts.net" {
			t.Errorf("TerminateTLS = %q, want %q", got, "foo.test.ts.net")
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr must be empty; got:\n%s", stderr.String())
		}
	})

	t.Run("v0_http_endpoint_warns", func(t *testing.T) {
		// The "http://" endpoint is applied as a plain-HTTP listener, with a
		// warning.
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, allServices: true, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"version":"0.0.1","services":{"svc:foo":{"endpoints":{"tcp:443":"http://127.0.0.1:30123","tcp:8443":"https://127.0.0.1:30124"}}}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		svc := lc.config.Services[fooSvc]
		if svc == nil || svc.TCP[443] == nil || !svc.TCP[443].HTTP {
			t.Errorf("svc:foo TCP/443 is not a plain-HTTP listener; got %+v", lc.config.Services)
		}
		if !strings.Contains(stderr.String(), "plain-HTTP listeners: svc:foo port 443.") ||
			!strings.Contains(stderr.String(), serveConfigDocsURL) {
			t.Errorf("missing or incorrect 0.0.1 plain-HTTP warning; stderr:\n%s", stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout must stay clean, got:\n%s", stdout.String())
		}
	})

	t.Run("v1_all_roundtrip", func(t *testing.T) {
		// get-config --all followed by set-config --all reproduces every
		// Service exactly, including the tailscale/tailscale#18381 case of an
		// HTTPS listener with a plain-HTTP back-end.
		const host = "foo.test.ts.net"
		barSvc := tailcfg.ServiceName("svc:bar")
		tunSvc := tailcfg.ServiceName("svc:tun")
		want := &ipn.ServeConfig{Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
			fooSvc: {
				TCP: map[uint16]*ipn.TCPPortHandler{
					80:   {HTTP: true},
					443:  {HTTPS: true},
					5432: {TCPForward: "127.0.0.1:5432", TerminateTLS: host, ProxyProtocol: 2},
				},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					host + ":80": {Handlers: map[string]*ipn.HTTPHandler{
						"/": {Redirect: "301:https://${HOST}${REQUEST_URI}"},
					}},
					host + ":443": {Handlers: map[string]*ipn.HTTPHandler{
						"/":      {Proxy: "http://127.0.0.1:30123", AcceptAppCaps: []peercap.Cap{"example.com/cap/x"}},
						"/rpc":   {Proxy: "http://127.0.0.1:30124", BackendHTTP: ipn.BackendHTTPH2C},
						"/tls":   {Proxy: "https+insecure://10.0.0.1:8443"},
						"/hello": {Text: "hello"},
					}},
				},
			},
			barSvc: {TCP: map[uint16]*ipn.TCPPortHandler{22: {TCPForward: "127.0.0.1:22"}}},
			tunSvc: {Tun: true},
		}}
		lc := &fakeLocalServeClient{
			config: want.Clone(),
			prefs:  &ipn.Prefs{AdvertiseServices: []string{fooSvc.String(), tunSvc.String()}},
		}
		var exported, stderr bytes.Buffer
		g := &serveEnv{lc: lc, allServices: true, testStdout: &exported, testStderr: &stderr}
		if err := g.runServeGetConfig(context.Background(), nil); err != nil {
			t.Fatalf("get-config: %v", err)
		}

		lc.config = &ipn.ServeConfig{}
		lc.prefs = ipn.NewPrefs()
		e := &serveEnv{lc: lc, allServices: true, testStdout: &bytes.Buffer{}, testStderr: &stderr}
		if err := e.runServeSetConfig(context.Background(), []string{writeTmpServeConfig(t, exported.String())}); err != nil {
			t.Fatalf("set-config: %v\nfile:\n%s", err, exported.String())
		}
		if diff := cmp.Diff(want, lc.config); diff != "" {
			t.Errorf("serve config after round trip (-want +got):\n%s\nfile:\n%s", diff, exported.String())
		}
		gotAdvertised := slices.Sorted(slices.Values(lc.prefs.AdvertiseServices))
		if wantAdvertised := []string{fooSvc.String(), tunSvc.String()}; !slices.Equal(gotAdvertised, wantAdvertised) {
			t.Errorf("AdvertiseServices = %v, want %v", gotAdvertised, wantAdvertised)
		}
		if stderr.Len() != 0 {
			t.Errorf("stderr must be empty; got:\n%s", stderr.String())
		}
	})

	t.Run("v1_single_service", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		var stdout, stderr bytes.Buffer
		e := &serveEnv{lc: lc, service: fooSvc, testStdout: &stdout, testStderr: &stderr}
		path := writeTmpServeConfig(t, `{"version":"0.8.0","listeners":{"443":{"protocol":"https","routes":{"/":{"proxy":{"url":"http://127.0.0.1:8080","http":"h2c"}}}}}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		svc := lc.config.Services[fooSvc]
		if svc == nil || svc.TCP[443] == nil || !svc.TCP[443].HTTPS {
			t.Fatalf("svc:foo TCP/443 HTTPS not applied; got %+v", lc.config.Services)
		}
		want := &ipn.HTTPHandler{Proxy: "http://127.0.0.1:8080", BackendHTTP: ipn.BackendHTTPH2C}
		if diff := cmp.Diff(want, svc.Web["foo.test.ts.net:443"].Handlers["/"]); diff != "" {
			t.Errorf("root handler (-want +got):\n%s", diff)
		}
		if stderr.Len() != 0 || stdout.Len() != 0 {
			t.Errorf("want no output; stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
		}
	})

	t.Run("v1_invalid_keeps_existing", func(t *testing.T) {
		existing := &ipn.ServeConfig{Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
			fooSvc: {Tun: true},
		}}
		lc := &fakeLocalServeClient{config: existing}
		e := &serveEnv{lc: lc, allServices: true, testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		path := writeTmpServeConfig(t, `{"version":"0.8.0","services":{"svc:foo":{"listeners":{"443":{"protocol":"https","forward":{"addr":"127.0.0.1:1"}}}}}}`)

		err := e.runServeSetConfig(context.Background(), []string{path})
		if err == nil || !strings.Contains(err.Error(), `does not take "forward"`) {
			t.Fatalf("err = %v, want a listener validation error", err)
		}
		if lc.setCount != 0 || lc.config.Services[fooSvc] == nil {
			t.Errorf("existing config must not change; setCount = %d, Services = %+v", lc.setCount, lc.config.Services)
		}
	})

	t.Run("v1_directory_mount_gets_trailing_slash", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		e := &serveEnv{lc: lc, allServices: true, testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		dir := t.TempDir()
		file := filepath.Join(dir, "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		// The directory path has a trailing separator that set-config cleans.
		routes, err := json.Marshal(map[string]map[string]string{
			"/docs": {"path": dir + string(filepath.Separator)},
			"/file": {"path": file},
		})
		if err != nil {
			t.Fatal(err)
		}
		path := writeTmpServeConfig(t, `{"version":"0.8.0","services":{"svc:foo":{"listeners":{"443":{"protocol":"https","routes":`+string(routes)+`}}}}}`)

		if err := e.runServeSetConfig(context.Background(), []string{path}); err != nil {
			t.Fatal(err)
		}
		want := map[string]*ipn.HTTPHandler{
			"/docs/": {Path: dir},
			"/file":  {Path: file},
		}
		got := lc.config.Services[fooSvc].Web["foo.test.ts.net:443"].Handlers
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("handlers (-want +got):\n%s", diff)
		}
	})

	t.Run("v1_missing_path_errors", func(t *testing.T) {
		lc := &fakeLocalServeClient{config: &ipn.ServeConfig{}}
		e := &serveEnv{lc: lc, allServices: true, testStdout: &bytes.Buffer{}, testStderr: &bytes.Buffer{}}
		missing := filepath.ToSlash(filepath.Join(t.TempDir(), "missing"))
		path := writeTmpServeConfig(t, `{"version":"0.8.0","services":{"svc:foo":{"listeners":{"443":{"protocol":"https","routes":{"/":{"path":"`+missing+`"}}}}}}}`)

		err := e.runServeSetConfig(context.Background(), []string{path})
		if err == nil || !strings.Contains(err.Error(), "invalid path") {
			t.Fatalf("err = %v, want an 'invalid path' error", err)
		}
		if lc.setCount != 0 {
			t.Errorf("setCount = %d, want 0", lc.setCount)
		}
	})
}

// TestRunServeGetConfigUnrepresentable tests that get-config writes nothing
// when a Service holds state that the file cannot describe. A file that left
// that Service out would delete it on set-config --all.
func TestRunServeGetConfigUnrepresentable(t *testing.T) {
	lc := &fakeLocalServeClient{config: &ipn.ServeConfig{Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
		"svc:good": {Tun: true},
		"svc:bad":  {TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}}}, // no web handlers
	}}}
	var stdout bytes.Buffer
	e := &serveEnv{lc: lc, allServices: true, testStdout: &stdout, testStderr: &bytes.Buffer{}}
	err := e.runServeGetConfig(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), `service "svc:bad"`) {
		t.Fatalf("err = %v, want an error naming svc:bad", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout must be empty on error, got:\n%s", stdout.String())
	}
}
