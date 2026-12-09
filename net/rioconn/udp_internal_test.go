// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
	"tailscale.com/net/packet"
)

func TestUDPDisableUSOIfRejected(t *testing.T) {
	conn, err := ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, USO(true))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer conn.Close()
	tx := &conn.udpTx
	if !conn.Config().USO().Enabled() {
		t.Skip("USO is not supported")
	}

	buffs := make([][]byte, 8)
	for i := range buffs {
		buffs[i] = []byte("hello")
	}
	// write sends buffs and returns the number of requests it used.
	write := func(dst netip.AddrPort) uint32 {
		t.Helper()
		tx.mu.Lock()
		for tx.requests.Len() != 0 { // wait for the previous sends to complete
			tx.processCompletionsLocked(nil)
		}
		tx.mu.Unlock()
		if err := conn.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo: %v", err)
		}
		tx.mu.Lock()
		defer tx.mu.Unlock()
		return tx.requests.Len()
	}
	dst := conn.LocalAddrPort()
	if got := write(dst); got != 1 {
		t.Fatalf("requests used with USO = %d; want 1", got)
	}

	tx.mu.Lock()
	if tx.disableUSOIfRejectedLocked(windows.WSAEHOSTUNREACH) {
		t.Error("USO disabled by an unrelated error")
	}
	if !tx.disableUSOIfRejectedLocked(windows.WSAEINVAL) {
		t.Error("USO not disabled by WSAEINVAL")
	}
	if tx.disableUSOIfRejectedLocked(windows.WSAEINVAL) {
		t.Error("USO reported as disabled again")
	}
	tx.mu.Unlock()

	if got, want := write(dst), uint32(len(buffs)); got != want {
		t.Fatalf("requests used without USO = %d; want %d", got, want)
	}
}
