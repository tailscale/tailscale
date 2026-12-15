// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

func TestMemoryNotifyPeerViewsWire(t *testing.T) {
	for _, count := range []int{0, 3} {
		legacy := memoryNotifyFixtures(count)["changed"]
		candidate := *legacy
		candidate.PeersChanged = nil
		candidate.PeersChangedViews = make([]tailcfg.NodeView, 0, count)
		for _, p := range legacy.PeersChanged {
			candidate.PeersChangedViews = append(candidate.PeersChangedViews, p.View())
		}
		var want, got bytes.Buffer
		if err := json.NewEncoder(&want).Encode(legacy); err != nil {
			t.Fatal(err)
		}
		if err := encodeWatchNotification(&got, &candidate); err != nil {
			t.Fatal(err)
		}
		var a, b any
		if err := json.Unmarshal(want.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(got.Bytes(), &b); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("view JSON differs for %d peers", count)
		}
		if count != 0 && bytes.Count(got.Bytes(), []byte(`"PeersChanged":`)) != 1 {
			t.Fatal("duplicate or missing wire field")
		}
		if bytes.Contains(got.Bytes(), []byte("PeersChangedViews")) {
			t.Fatal("internal field leaked")
		}
	}
	n := &ipn.Notify{PeersChangedViews: []tailcfg.NodeView{(&tailcfg.Node{ID: 1}).View()}, PeersChanged: []*tailcfg.Node{{ID: 2}}}
	var out bytes.Buffer
	if err := encodeWatchNotification(&out, n); err != nil {
		t.Fatal(err)
	}
	var decoded ipn.Notify
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.PeersChanged) != 2 || decoded.PeersChanged[0].ID != 1 || decoded.PeersChanged[1].ID != 2 {
		t.Fatal("mixed view and promoted entries lost or reordered")
	}
	wantErr := errors.New("view write failed")
	if err := encodeWatchNotification(memoryFailWriter{wantErr}, n); !errors.Is(err, wantErr) {
		t.Fatalf("got %v, want write error", err)
	}
}
