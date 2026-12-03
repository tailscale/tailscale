// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"tailscale.com/ipn"
)

// systemResolverControlFallback retains native bootstrap for the two public
// default control names. A custom resolver's private control and redirect names
// must never reach the process-wide public bootstrap service.
func systemResolverControlFallback(serverURL string, lookup func(context.Context, string) ([]netip.Addr, error)) func(context.Context, string) ([]netip.Addr, error) {
	if lookup == nil || !ipn.IsLoginServerSynonym(strings.TrimRight(serverURL, "/")) {
		return nil
	}
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		switch strings.TrimSuffix(strings.ToLower(host), ".") {
		case "controlplane.tailscale.com", "login.tailscale.com":
			return lookup(ctx, host)
		default:
			return nil, errors.New("public DNS fallback is restricted to default Tailscale control hosts")
		}
	}
}
