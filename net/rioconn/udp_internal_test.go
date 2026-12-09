// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"tailscale.com/net/neterror"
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

func TestUDPWriteDropsWhenStalled(t *testing.T) {
	const numRequests = 4
	conn, err := ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		TxMaxPayloadLen(64), TxMemoryLimit(requestStride(64)*numRequests))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer conn.Close()
	tx := &conn.udpTx

	// Pretend that all send requests are in flight and none completes,
	// as is the case while the system keeps one of the sends pending.
	tx.mu.Lock()
	for !tx.requests.IsFull() {
		tx.requests.Peek()
		tx.requests.Advance()
	}
	tx.mu.Unlock()

	dst := conn.LocalAddrPort()
	_, err = conn.WriteToUDPAddrPort([]byte("x"), dst)
	if !errors.Is(err, neterror.ErrUDPSendStalled) || !errors.Is(err, windows.WSAENOBUFS) {
		t.Fatalf("WriteToUDPAddrPort: got %v; want ErrUDPSendStalled and WSAENOBUFS", err)
	}
	// The writes that follow must fail without waiting.
	start := time.Now()
	for range 100 {
		if _, err := conn.WriteToUDPAddrPort([]byte("x"), dst); !errors.Is(err, windows.WSAENOBUFS) {
			t.Fatalf("WriteToUDPAddrPort: got %v; want WSAENOBUFS", err)
		}
	}
	if d := time.Since(start); d >= txStallTimeout {
		t.Errorf("100 writes took %v; want less than %v", d, txStallTimeout)
	}

	// Writes must succeed again once requests are available.
	tx.mu.Lock()
	for tx.requests.Len() != 0 {
		tx.requests.Release(tx.requests.at(tx.requests.head))
	}
	tx.mu.Unlock()
	if _, err := conn.WriteToUDPAddrPort([]byte("x"), dst); err != nil {
		t.Fatalf("WriteToUDPAddrPort: %v", err)
	}
}
