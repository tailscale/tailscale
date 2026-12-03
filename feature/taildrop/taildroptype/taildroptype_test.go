// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildroptype

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"
	"time"

	"tailscale.com/types/consent"
)

// TestConsentRequestJSONIsFlat guards the shape that LocalAPI clients and IPN
// bus watchers see: embedding [consent.Request] must keep its fields inlined
// alongside File, not nested under a "Request" key.
func TestConsentRequestJSONIsFlat(t *testing.T) {
	b, err := json.Marshal(ConsentRequest{
		Request: consent.Request{
			RequestID: "abc123",
			PeerID:    "nAAAAAAACNTRL",
			PeerName:  "peer-a",
			Requested: time.Unix(1, 0).UTC(),
			Expires:   time.Unix(2, 0).UTC(),
		},
		File: ConsentFile{Name: "image.jpg", Size: 42},
	})
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	keys := slices.Sorted(maps.Keys(got))
	want := []string{"Expires", "File", "PeerID", "PeerName", "RequestID", "Requested"}
	if !slices.Equal(keys, want) {
		t.Errorf("JSON keys = %q; want %q\ngot: %s", keys, want, b)
	}
}
