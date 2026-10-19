// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package consent holds the feature-independent parts of asking this device's
// owner to approve something a peer wants to do.
//
// A feature that needs consent embeds [Request] in its own request type and
// adds whatever context its prompt needs; see
// [tailscale.com/feature/taildrop/taildroptype.ConsentRequest], the first
// consumer. Embedding keeps the JSON shape flat, so a feature's request
// serializes as one object over the LocalAPI and the IPN bus.
package consent

import (
	"time"

	"tailscale.com/tailcfg"
)

// Request is one peer action awaiting the device owner's approval.
type Request struct {
	// RequestID identifies this request. It is passed back to the LocalAPI
	// to approve or deny, and is not reused.
	RequestID string

	// PeerID is the stable node ID of the requesting node.
	PeerID tailcfg.StableNodeID

	// PeerName is the requesting node's display name, for showing to the user.
	PeerName string

	// Requested is when consent was requested.
	Requested time.Time

	// Expires is when this request stops being actionable. Responding after
	// this point has no effect and the peer must ask again.
	Expires time.Time
}
