// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"testing"

	"tailscale.com/ipn/ipnstate"
)

func TestProtocolLabel(t *testing.T) {
	tests := []struct {
		protocol string
		want     string
	}{
		{"", ""},
		{ipnstate.ProtocolWireGuardV1, ""},
		{ipnstate.ProtocolWireGuardV1TSPQHybridV1, "hybrid-pq"},
		{"wg-v2", "wg-v2"},
	}
	for _, tt := range tests {
		if got := protocolLabel(tt.protocol); got != tt.want {
			t.Errorf("protocolLabel(%q) = %q, want %q", tt.protocol, got, tt.want)
		}
	}
}
