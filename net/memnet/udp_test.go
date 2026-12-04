// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package memnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestListenPacket(t *testing.T) {
	var nw Network
	ctx := context.Background()
	a, err := nw.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := nw.ListenPacket(ctx, "udp4", "127.0.0.1:5000")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	if got, want := a.LocalAddr().String(), "127.0.0.1:33000"; got != want {
		t.Errorf("a.LocalAddr = %v; want %v", got, want)
	}
	if _, err := nw.ListenPacket(ctx, "udp4", "127.0.0.1:5000"); err == nil {
		t.Errorf("ListenPacket on in-use address succeeded")
	}

	if _, err := a.WriteTo([]byte("hello"), b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// A packet to nowhere is dropped without error.
	if _, err := a.WriteTo([]byte("lost"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:1"))); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	n, src, err := b.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "hello" || src.String() != a.LocalAddr().String() {
		t.Errorf("ReadFrom = %q from %v; want %q from %v", buf[:n], src, "hello", a.LocalAddr())
	}

	// A v4-mapped destination reaches the v4 socket.
	mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), 5000)
	if _, err := a.(*packetConn).WriteToUDPAddrPort([]byte("mapped"), mapped); err != nil {
		t.Fatal(err)
	}
	if n, _, err := b.ReadFrom(buf); err != nil || string(buf[:n]) != "mapped" {
		t.Errorf("ReadFrom = %q, %v; want %q", buf[:n], err, "mapped")
	}

	// A v4-mapped listen address binds the v4 address.
	m, err := nw.ListenPacket(ctx, "udp6", "[::ffff:127.0.0.1]:5001")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if got, want := m.LocalAddr().String(), "127.0.0.1:5001"; got != want {
		t.Errorf("m.LocalAddr = %v; want %v", got, want)
	}
	if _, err := a.WriteTo([]byte("to-mapped"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:5001"))); err != nil {
		t.Fatal(err)
	}
	m.SetReadDeadline(time.Now().Add(time.Second)) // in case it was dropped
	if n, _, err := m.ReadFrom(buf); err != nil || string(buf[:n]) != "to-mapped" {
		t.Errorf("ReadFrom = %q, %v; want %q", buf[:n], err, "to-mapped")
	}

	b6, err := nw.ListenPacket(ctx, "udp6", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer b6.Close()
	if got, want := b6.LocalAddr().String(), "[::1]:33001"; got != want { // next in rotation
		t.Errorf("b6.LocalAddr = %v; want %v", got, want)
	}

	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Errorf("ReadFrom after Close = %v; want net.ErrClosed", err)
	}
	if b2, err := nw.ListenPacket(ctx, "udp4", "127.0.0.1:5000"); err != nil {
		t.Errorf("ListenPacket on same address after close failed: %v", err)
	} else {
		b2.Close()
	}

	// A freed ephemeral port isn't reused right away.
	freed := a.LocalAddr().String()
	a.Close()
	a2, err := nw.ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	if got := a2.LocalAddr().String(); got == freed {
		t.Errorf("ephemeral port %v reused right after close", got)
	}
}

func TestPacketConnDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var nw Network
		pc, err := nw.ListenPacket(t.Context(), "udp4", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		buf := make([]byte, 10)

		t0 := time.Now()
		pc.SetReadDeadline(t0.Add(time.Second))
		if _, _, err := pc.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ReadFrom = %v; want os.ErrDeadlineExceeded", err)
		}
		if d := time.Since(t0); d != time.Second {
			t.Errorf("ReadFrom returned after %v; want 1s", d)
		}

		// Moving the deadline into the past wakes a blocked reader.
		pc.SetReadDeadline(time.Time{})
		errc := make(chan error, 1)
		go func() {
			_, _, err := pc.ReadFrom(buf)
			errc <- err
		}()
		synctest.Wait()
		pc.SetReadDeadline(time.Now())
		if err := <-errc; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("ReadFrom = %v; want os.ErrDeadlineExceeded", err)
		}

		// Close wakes a blocked reader.
		pc.SetReadDeadline(time.Time{})
		go func() {
			_, _, err := pc.ReadFrom(buf)
			errc <- err
		}()
		synctest.Wait()
		pc.Close()
		if err := <-errc; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ReadFrom = %v; want net.ErrClosed", err)
		}
	})
}
