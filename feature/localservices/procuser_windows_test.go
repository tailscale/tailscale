// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localservices

import (
	"os/user"
	"testing"

	"tailscale.com/ipn/ipnauth"
	"tailscale.com/tstest"
)

// TestProcessUserID checks that the user that tailscaled runs as
// is found, and that a LocalAPI client of that user administers the device.
func TestProcessUserID(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, err := currentProcessUserID()
	if err != nil || string(uid) != u.Uid {
		t.Fatalf("currentProcessUserID = %q, %v; want %q", uid, err, u.Uid)
	}
	tstest.Replace(t, &writeAccessIsPrivileged, false)
	if !administersDevice(&ipnauth.TestActor{UID: uid}) {
		t.Error("a client of the user that the process runs as does not administer the device")
	}
}
