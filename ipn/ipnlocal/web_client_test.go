// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && !ts_omit_webclient

package ipnlocal

import (
	"context"
	"net/netip"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/util/mak"
)

func TestWebClientListenersClosedWhenDisabled(t *testing.T) {
	b := newTestLocalBackend(t)
	if _, err := b.EditPrefs(&ipn.MaskedPrefs{RunWebClientSet: true, Prefs: ipn.Prefs{RunWebClient: true}}); err != nil {
		t.Fatal(err)
	}

	// Stand in for the listener that kernel networking mode opens on each Tailscale IP.
	ap := netip.MustParseAddrPort("100.64.0.1:5252")
	ln := b.newWebClientListener(context.Background(), ap, t.Logf)
	b.mu.Lock()
	mak.Set(&b.webClientListeners, ap, ln)
	b.mu.Unlock()

	if _, err := b.EditPrefs(&ipn.MaskedPrefs{RunWebClientSet: true}); err != nil {
		t.Fatal(err)
	}

	b.mu.Lock()
	n := len(b.webClientListeners)
	b.mu.Unlock()
	if n != 0 {
		t.Errorf("%d web client listeners left after disabling the web client, want 0", n)
	}
	if ln.ctx.Err() == nil {
		t.Error("web client listener not closed after disabling the web client")
	}
}
