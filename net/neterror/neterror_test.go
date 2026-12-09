// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package neterror

import (
	"fmt"
	"net"
	"testing"
)

func TestTreatAsLostUDPStalled(t *testing.T) {
	if !TreatAsLostUDP(ErrUDPSendStalled) {
		t.Error("TreatAsLostUDP(ErrUDPSendStalled) = false; want true")
	}
	wrapped := &net.OpError{Op: "write", Err: fmt.Errorf("%w: no buffer space", ErrUDPSendStalled)}
	if !TreatAsLostUDP(wrapped) {
		t.Errorf("TreatAsLostUDP(%v) = false; want true", wrapped)
	}
}
