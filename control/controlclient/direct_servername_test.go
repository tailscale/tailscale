// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import "testing"

func TestControlServerName(t *testing.T) {
	for _, tt := range []struct {
		name     string
		url      string
		wantName string
	}{
		{name: "ipv4", url: "https://192.0.2.10", wantName: "192.0.2.10"},
		{name: "ipv4 with port", url: "https://192.0.2.10:8443", wantName: "192.0.2.10"},
		{name: "ipv4 with userinfo and path", url: "https://user:pass@192.0.2.10:8443/key", wantName: "192.0.2.10"},
		{name: "ipv6 with port", url: "https://[2001:db8::1]:8443", wantName: "2001:db8::1"},
		{name: "ipv6 without port", url: "https://[::1]", wantName: "::1"},
		{name: "dns name", url: "https://control.example.com:443", wantName: ""},
		{name: "url without scheme", url: "control.example.com", wantName: ""},
		{name: "garbage url", url: "://bad url", wantName: ""},
		{name: "unclosed ipv6 bracket", url: "https://[::1", wantName: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := controlServerName(tt.url); got != tt.wantName {
				t.Errorf("controlServerName(%q) = %q, want %q", tt.url, got, tt.wantName)
			}
		})
	}
}
