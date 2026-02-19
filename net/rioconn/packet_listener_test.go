// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn_test

import (
	"context"
	"testing"

	"tailscale.com/net/rioconn"
)

func TestPacketListener(t *testing.T) {
	pl, err := rioconn.NewPacketListener()
	if err != nil {
		t.Fatalf("NewPacketListener: %v", err)
	}

	pc, err := pl.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	// Listening on the same address again must fail and return a nil [net.PacketConn].
	pc2, err := pl.ListenPacket(context.Background(), "udp4", pc.LocalAddr().String())
	if err == nil {
		pc2.Close()
		t.Fatal("ListenPacket on an address in use: got nil error")
	}
	if pc2 != nil {
		t.Errorf("ListenPacket on an address in use: got %#v; want nil", pc2)
	}
}
