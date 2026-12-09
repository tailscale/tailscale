// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"strings"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
)

// normalizeFunnelHost lowercases host and trims a trailing dot.
func normalizeFunnelHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// funnelServiceForHost returns the Tailscale Service that the node serves
// over Funnel at host, a MagicDNS name, or "" if host is not a Service
// configured in sc.
func (b *LocalBackend) funnelServiceForHost(sc ipn.ServeConfigView, host string) tailcfg.ServiceName {
	label, suffix, ok := strings.Cut(normalizeFunnelHost(host), ".")
	if !ok || !sc.Valid() {
		return ""
	}
	if suffix != normalizeFunnelHost(b.currentNode().NetMap().MagicDNSSuffix()) {
		return ""
	}
	svc := tailcfg.ServiceName("svc:" + label)
	if _, ok := sc.Services().GetOk(svc); !ok {
		return ""
	}
	return svc
}

// canFunnelService reports whether control allows the node to serve the
// Tailscale Service svc over Funnel.
func (b *LocalBackend) canFunnelService(svc tailcfg.ServiceName) bool {
	self := b.currentNode().Self()
	if !self.Valid() {
		return false
	}
	svcs, err := tailcfg.UnmarshalNodeCapViewJSON[tailcfg.FunnelServiceConfig](self.CapMap(), nodecap.FunnelServices)
	if err != nil {
		return false
	}
	for _, s := range svcs {
		if s.Name == svc {
			return true
		}
	}
	return false
}
