// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package taildroptype holds Taildrop types shared by the feature, notifications,
// and the LocalAPI client.
package taildroptype

import (
	"tailscale.com/types/consent"
)

// ConsentRequest is an inbound Taildrop file awaiting the device owner's
// approval. Each file has its own request and consent token.
//
// It is [consent.Request] — the generic "a peer is asking for something"
// prompt — plus the only context a Taildrop prompt needs, the file itself.
type ConsentRequest struct {
	consent.Request

	// File is the file the peer wants to send.
	File ConsentFile
}

// ConsentFile describes the file in a [ConsentRequest].
type ConsentFile struct {
	Name string // the filename as it will be written to disk i.e. "image.jpg"
	Size int64  // declared size in bytes
}
