// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestResolvedUnderlayConfig(t *testing.T) {
	entries := []resolvedNameserverEx{
		{IfIndex: 2, Address: []byte{192, 0, 2, 53}, Port: 5353},
		{IfIndex: 3, Address: []byte{100, 100, 100, 100}},
	}
	for _, tc := range []struct {
		name, globalTLS, linkTLS string
		globalServer             bool
		wantErr                  bool
	}{
		{name: "link endpoint", globalTLS: "no"},
		{name: "link requires TLS", globalTLS: "no", linkTLS: "yes", wantErr: true},
		{name: "inherited strict TLS", globalTLS: "yes", wantErr: true},
		{name: "link overrides manager", globalTLS: "yes", linkTLS: "no"},
		{name: "unknown policy", wantErr: true},
		{name: "global server", globalTLS: "no", globalServer: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			servers := entries
			if tc.globalServer {
				servers = append(append([]resolvedNameserverEx(nil), entries...), resolvedNameserverEx{Address: []byte{203, 0, 113, 53}})
			}
			manager := map[string]dbus.Variant{"DNSOverTLS": dbus.MakeVariant(tc.globalTLS), "DNSEx": dbus.MakeVariant(servers)}
			link := map[string]dbus.Variant{"DNSOverTLS": dbus.MakeVariant(tc.linkTLS)}
			got, err := resolvedUnderlayConfig("wlan0", 2, manager, link)
			if tc.wantErr {
				if !errors.Is(err, ErrGetBaseConfigNotSupported) || len(got.Resolvers) != 0 {
					t.Fatalf("got %v, %v; want unsupported configuration with no resolvers", got, err)
				}
				return
			}
			if err != nil || len(got.Resolvers) != 1 || got.Resolvers[0].Addr != "192.0.2.53:5353" {
				t.Fatalf("did not preserve the selected link and port: %v, %v", got, err)
			}
		})
	}
}
