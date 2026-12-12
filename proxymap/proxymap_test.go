// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package proxymap

import (
	"net"
	"net/netip"
	"testing"

	"tailscale.com/types/nettype"
)

type hookCloseConn struct {
	net.Conn
	localAddr    net.Addr
	onClose      func()
	closeWritten bool
}

func (c *hookCloseConn) LocalAddr() net.Addr { return c.localAddr }

func (c *hookCloseConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	return c.Conn.Close()
}

func (c *hookCloseConn) CloseWrite() error {
	c.closeWritten = true
	return nil
}

func TestRegisterConnUnregistersBeforeClose(t *testing.T) {
	var pm Mapper
	local := netip.MustParseAddrPort("127.0.0.1:42424")
	tsIP := netip.MustParseAddr("100.64.0.1")

	c1, c2 := net.Pipe()
	defer c2.Close()

	closeCalls := 0
	var mappedDuringClose bool
	hc := &hookCloseConn{
		Conn:      c1,
		localAddr: net.TCPAddrFromAddrPort(local),
		onClose: func() {
			closeCalls++
			pm.mu.Lock()
			_, mappedDuringClose = pm.m[mappingKey{"tcp", local}]
			pm.mu.Unlock()
		},
	}

	wrapped, err := pm.RegisterConn("tcp", hc, tsIP)
	if err != nil {
		t.Fatalf("RegisterConn: %v", err)
	}
	if got, ok := pm.WhoIsIPPort("tcp", local); !ok || got != tsIP {
		t.Fatalf("WhoIsIPPort(%v) = (%v, %v), want (%v, true)", local, got, ok, tsIP)
	}

	wc, ok := wrapped.(nettype.TCPWriteCloser)
	if !ok {
		t.Fatalf("wrapped conn %T does not implement nettype.TCPWriteCloser", wrapped)
	}
	if err := wc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if !hc.closeWritten {
		t.Fatal("CloseWrite was not forwarded to underlying conn")
	}

	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if mappedDuringClose {
		t.Fatal("mapping was still present when underlying Conn.Close ran")
	}
	if closeCalls != 1 {
		t.Fatalf("underlying Close called %d times, want 1", closeCalls)
	}

	// Re-registering the same port and calling Close a second time on the old
	// wrapper must not disturb the new registration.
	tsIP2 := netip.MustParseAddr("100.64.0.2")
	if err := pm.RegisterIPPortIdentity("tcp", local, tsIP2); err != nil {
		t.Fatalf("second RegisterIPPortIdentity: %v", err)
	}
	_ = wrapped.Close()
	if got, ok := pm.WhoIsIPPort("tcp", local); !ok || got != tsIP2 {
		t.Fatalf("after duplicate Close, WhoIsIPPort(%v) = (%v, %v), want (%v, true)", local, got, ok, tsIP2)
	}
}

func TestRegisterConnInvalidAddr(t *testing.T) {
	var pm Mapper
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	for _, tc := range []struct {
		name  string
		proto string
		addr  net.Addr
	}{
		{"zero_tcp", "tcp", &net.TCPAddr{}},
		{"port_zero", "tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}},
		{"proto_mismatch", "udp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}},
		{"non_ip", "tcp", c1.LocalAddr()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hc := &hookCloseConn{Conn: c1, localAddr: tc.addr}
			if _, err := pm.RegisterConn(tc.proto, hc, netip.MustParseAddr("100.64.0.1")); err == nil {
				t.Fatalf("RegisterConn(%q, %v) succeeded; want error", tc.proto, tc.addr)
			}
		})
	}
}
