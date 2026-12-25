// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	"net/netip"
	"testing"
)

func TestSystemResolverControlFallback(t *testing.T) {
	for _, server := range []string{"https://controlplane.tailscale.com", "https://login.tailscale.com/", "https://private.example", "https://controlplane.tailscale.com.attacker.example", "http://controlplane.tailscale.com"} {
		t.Run(server, func(t *testing.T) {
			calls := 0
			expected := netip.MustParseAddr("192.0.2.42")
			lookup := func(context.Context, string) ([]netip.Addr, error) { calls++; return []netip.Addr{expected}, nil }
			fallback := systemResolverControlFallback(server, lookup)
			public := server == "https://controlplane.tailscale.com" || server == "https://login.tailscale.com/"
			if !public {
				if fallback != nil || calls != 0 {
					t.Fatal("custom control gained public bootstrap permission")
				}
				return
			}
			for _, host := range []string{"controlplane.tailscale.com", "LOGIN.TAILSCALE.COM.", "private.example", "redirect.private.example", "controlplane.tailscale.com.attacker.example"} {
				before := calls
				ips, err := fallback(t.Context(), host)
				allowed := host == "controlplane.tailscale.com" || host == "LOGIN.TAILSCALE.COM."
				if allowed {
					if err != nil || len(ips) != 1 || ips[0] != expected || calls != before+1 {
						t.Fatal("default public bootstrap lost", ips, err)
					}
				} else if err == nil || len(ips) != 0 || calls != before {
					t.Fatal("private redirect reached public bootstrap", host, ips, err)
				}
			}
		})
	}
}
