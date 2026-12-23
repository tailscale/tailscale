// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin || freebsd || openbsd || windows

package pktinfo

import (
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

func TestRoundTripAndZeroAllocs(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	oob4 := AppendSrc(nil, v4)
	if len(oob4) == 0 {
		t.Fatal("AppendSrc(v4) returned empty slice")
	}
	if got := Dst(oob4); got != v4 {
		t.Errorf("Dst(AppendSrc(v4)) = %v, want %v", got, v4)
	}
	oob6 := AppendSrc(nil, v6)
	if len(oob6) == 0 {
		t.Fatal("AppendSrc(v6) returned empty slice")
	}
	if got := Dst(oob6); got != v6 {
		t.Errorf("Dst(AppendSrc(v6)) = %v, want %v", got, v6)
	}
	// v4-in-v6 mapped address should be unmapped to IPv4.
	mapped := netip.AddrFrom16(v4.As16())
	oobMapped := AppendSrc(nil, mapped)
	if got := Dst(oobMapped); got != v4 {
		t.Errorf("Dst(AppendSrc(mapped)) = %v, want %v", got, v4)
	}

	for _, bad := range []netip.Addr{
		{},
		netip.IPv4Unspecified(),
		netip.IPv6Unspecified(),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("ff02::1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("255.255.255.255"),
	} {
		if got := AppendSrc(nil, bad); got != nil {
			t.Errorf("AppendSrc(%v) = %x, want nil", bad, got)
		}
	}

	var buf [64]byte
	if n := testing.AllocsPerRun(100, func() {
		if got := Dst(oob4); got != v4 {
			t.Fatalf("Dst(oob4) = %v, want %v", got, v4)
		}
	}); n != 0 {
		t.Errorf("Dst(v4) allocs = %v, want 0", n)
	}
	if n := testing.AllocsPerRun(100, func() {
		if got := Dst(oob6); got != v6 {
			t.Fatalf("Dst(oob6) = %v, want %v", got, v6)
		}
	}); n != 0 {
		t.Errorf("Dst(v6) allocs = %v, want 0", n)
	}
	if n := testing.AllocsPerRun(100, func() {
		_ = AppendSrc(buf[:0], v4)
	}); n != 0 {
		t.Errorf("AppendSrc(v4) allocs = %v, want 0", n)
	}
	if n := testing.AllocsPerRun(100, func() {
		_ = AppendSrc(buf[:0], v6)
	}); n != 0 {
		t.Errorf("AppendSrc(v6) allocs = %v, want 0", n)
	}
}

func TestEnableAndEchoLoopback(t *testing.T) {
	t.Run("udp4", func(t *testing.T) {
		srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		defer srv.Close()
		if err := Enable(srv); err != nil {
			t.Fatalf("Enable(udp4): %v", err)
		}
		srv.SetDeadline(time.Now().Add(5 * time.Second))
		port := uint16(srv.LocalAddr().(*net.UDPAddr).Port)

		// Find a pair (clientIP, targetIP) where targetIP != clientIP if
		// possible so we prove the reply uses targetIP rather than the
		// kernel's default source address.
		// - On Linux (and macOS/BSD with 127.0.0.2 aliased), 127.0.0.1 -> 127.0.0.2 works.
		// - On Windows, 127.0.0.2 is not in the IP_PKTINFO interface table, so
		//   prefer two IPv4 addresses on the same non-loopback NIC if present,
		//   falling back to 127.0.0.1 -> 127.0.0.1.
		clientIP := netip.MustParseAddr("127.0.0.1")
		targetIP := netip.MustParseAddr("127.0.0.1")
		if runtime.GOOS != "windows" {
			if probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}); err == nil {
				probe.Close()
				targetIP = netip.MustParseAddr("127.0.0.2")
			}
		} else {
			if cIP, tIP, ok := findTwoIPv4OnSameNIC(); ok {
				clientIP, targetIP = cIP, tIP
			}
		}
		targetAddr := netip.AddrPortFrom(targetIP, port)
		t.Logf("testing udp4 echo %v -> %v", clientIP, targetAddr)

		gotDst := make(chan netip.Addr, 1)
		errCh := make(chan error, 1)
		go func() {
			var buf, oob [1500]byte
			n, oobn, _, from, err := srv.ReadMsgUDPAddrPort(buf[:], oob[:])
			if err != nil {
				errCh <- err
				return
			}
			d := Dst(oob[:oobn])
			gotDst <- d
			_, _, err = srv.WriteMsgUDPAddrPort(buf[:n], AppendSrc(nil, d), from)
			errCh <- err
		}()

		cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: clientIP.AsSlice()})
		if err != nil {
			t.Fatalf("ListenUDP client: %v", err)
		}
		defer cli.Close()
		cli.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := cli.WriteToUDPAddrPort([]byte("hello-v4"), targetAddr); err != nil {
			t.Fatalf("WriteToUDPAddrPort: %v", err)
		}
		var buf [1500]byte
		n, from, err := cli.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			t.Fatalf("ReadFromUDPAddrPort: %v (srv err=%v)", err, <-errCh)
		}
		if srvErr := <-errCh; srvErr != nil {
			t.Fatalf("server WriteMsgUDPAddrPort: %v", srvErr)
		}
		if string(buf[:n]) != "hello-v4" {
			t.Errorf("reply = %q, want hello-v4", buf[:n])
		}
		if d := <-gotDst; d != targetIP {
			t.Errorf("Dst = %v, want %v", d, targetIP)
		}
		if from != targetAddr {
			t.Errorf("reply from = %v, want %v", from, targetAddr)
		}
	})

	t.Run("udp6", func(t *testing.T) {
		srv, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified})
		if err != nil {
			t.Skipf("IPv6 unavailable: %v", err)
		}
		defer srv.Close()
		if err := Enable(srv); err != nil {
			t.Fatalf("Enable(udp6): %v", err)
		}
		srv.SetDeadline(time.Now().Add(5 * time.Second))
		port := uint16(srv.LocalAddr().(*net.UDPAddr).Port)
		targetIP := netip.IPv6Loopback()
		targetAddr := netip.AddrPortFrom(targetIP, port)

		gotDst := make(chan netip.Addr, 1)
		errCh := make(chan error, 1)
		go func() {
			var buf, oob [1500]byte
			n, oobn, _, from, err := srv.ReadMsgUDPAddrPort(buf[:], oob[:])
			if err != nil {
				errCh <- err
				return
			}
			d := Dst(oob[:oobn])
			gotDst <- d
			_, _, err = srv.WriteMsgUDPAddrPort(buf[:n], AppendSrc(nil, d), from)
			errCh <- err
		}()

		cli, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Fatalf("ListenUDP client v6: %v", err)
		}
		defer cli.Close()
		cli.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := cli.WriteToUDPAddrPort([]byte("hello-v6"), targetAddr); err != nil {
			t.Fatalf("WriteToUDPAddrPort: %v", err)
		}
		var buf [1500]byte
		n, from, err := cli.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			t.Fatalf("ReadFromUDPAddrPort: %v (srv err=%v)", err, <-errCh)
		}
		if srvErr := <-errCh; srvErr != nil {
			t.Fatalf("server WriteMsgUDPAddrPort: %v", srvErr)
		}
		if string(buf[:n]) != "hello-v6" {
			t.Errorf("reply = %q, want hello-v6", buf[:n])
		}
		if d := <-gotDst; d != targetIP {
			t.Errorf("Dst = %v, want %v", d, targetIP)
		}
		if from != targetAddr {
			t.Errorf("reply from = %v, want %v", from, targetAddr)
		}
	})
}

func findTwoIPv4OnSameNIC() (a, b netip.Addr, ok bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		var v4s []netip.Addr
		for _, addr := range addrs {
			ipn, ok := addr.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			if ip, ok := netip.AddrFromSlice(ipn.IP.To4()); ok {
				v4s = append(v4s, ip)
			}
		}
		if len(v4s) >= 2 {
			return v4s[0], v4s[1], true
		}
	}
	return netip.Addr{}, netip.Addr{}, false
}
