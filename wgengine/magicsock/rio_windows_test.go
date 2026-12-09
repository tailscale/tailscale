// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows && !ts_omit_rioconn

package magicsock

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
	"golang.org/x/sys/windows"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/net/netaddr"
	"tailscale.com/net/rioconn"
	"tailscale.com/types/logger"
)

// rioLocalhostListener is like [localhostListener],
// but its sockets are the ones magicsock uses when [useRIO] is enabled.
type rioLocalhostListener struct{}

func (rioLocalhostListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	_, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	ip := net.IPv4(127, 0, 0, 1)
	if network == "udp6" {
		ip = net.IPv6loopback
	}
	pconn, err := listenRIO(logger.Discard, network, &net.UDPAddr{IP: ip, Port: port}, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return pconn.(net.PacketConn), nil
}

func TestTwoDevicePingRIO(t *testing.T) {
	for _, offloads := range []bool{false, true} {
		t.Run(fmt.Sprintf("offloads-%v", offloads), func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_DEBUG_MAGICSOCK_RIO", "true")
			disable := strconv.FormatBool(!offloads)
			envknob.SetenvForTest(t, "TS_DEBUG_DISABLE_UDP_GSO", disable)
			envknob.SetenvForTest(t, "TS_DEBUG_DISABLE_UDP_GRO", disable)
			if offloads {
				skipUnlessRIOOffloads(t)
			}

			ln, ip := localhostListener{}, netaddr.IPv4(127, 0, 0, 1)
			testTwoDevicePing(t, &devices{
				m1:     rioLocalhostListener{},
				m1IP:   ip,
				m2:     rioLocalhostListener{},
				m2IP:   ip,
				stun:   ln,
				stunIP: ip,
			})
		})
	}
}

// skipUnlessRIOOffloads skips the test if the sockets opened
// by [listenRIO] do not use USO and URO, which must be enabled.
func skipUnlessRIOOffloads(t *testing.T) {
	t.Helper()
	pconn, err := listenRIO(t.Logf, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil, nil, nil)
	if err != nil {
		t.Fatalf("listenRIO: %v", err)
	}
	defer pconn.Close()
	config := pconn.(*rioconn.UDPConn).Config()
	if !config.USO().Enabled() || !config.URO().Enabled() {
		t.Skipf("USO enabled = %v, URO enabled = %v; the system may not support them",
			config.USO().Enabled(), config.URO().Enabled())
	}
}

func TestRIOBatchSize(t *testing.T) {
	var b connBind
	if got := b.BatchSize(); got != 1 {
		t.Errorf("BatchSize without RIO = %d; want 1", got)
	}
	envknob.SetenvForTest(t, "TS_DEBUG_MAGICSOCK_RIO", "true")
	if got := b.BatchSize(); got != conn.IdealBatchSize {
		t.Errorf("BatchSize with RIO = %d; want %d", got, conn.IdealBatchSize)
	}
}

func TestRIOOffloads(t *testing.T) {
	disabledByControl := &controlknobs.Knobs{}
	disabledByControl.DisableUDPGSO.Store(true)
	disabledByControl.DisableUDPGRO.Store(true)

	tests := []struct {
		name       string
		disableEnv string // value of TS_DEBUG_DISABLE_UDP_{GSO,GRO}; "" means unset
		knobs      *controlknobs.Knobs
		want       bool // whether USO and URO are enabled
	}{
		{name: "default", want: false},
		{name: "disabled-by-env", disableEnv: "true", want: false},
		{name: "enabled-by-env", disableEnv: "false", want: true},
		{name: "enabled-by-env/zero-knobs", disableEnv: "false", knobs: &controlknobs.Knobs{}, want: true},
		{name: "enabled-by-env/disabled-by-control", disableEnv: "false", knobs: disabledByControl, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_DEBUG_DISABLE_UDP_GSO", tt.disableEnv)
			envknob.SetenvForTest(t, "TS_DEBUG_DISABLE_UDP_GRO", tt.disableEnv)

			pconn, err := listenRIO(t.Logf, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil, tt.knobs, nil)
			if err != nil {
				t.Fatalf("listenRIO: %v", err)
			}
			defer pconn.Close()
			rc, ok := pconn.(*rioconn.UDPConn)
			if !ok {
				t.Fatalf("listenRIO returned %T; want *rioconn.UDPConn", pconn)
			}
			gotUSO, gotURO := rc.Config().USO().Enabled(), rc.Config().URO().Enabled()
			if tt.want && (!gotUSO || !gotURO) {
				t.Skipf("USO enabled = %v, URO enabled = %v; the system may not support them", gotUSO, gotURO)
			}
			if gotUSO != tt.want {
				t.Errorf("USO enabled = %v; want %v", gotUSO, tt.want)
			}
			if gotURO != tt.want {
				t.Errorf("URO enabled = %v; want %v", gotURO, tt.want)
			}
		})
	}
}

func TestRIOUsesOffloadKnobs(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_MAGICSOCK_RIO", "true")
	if rioUsesOffloadKnobs() {
		t.Error("rioUsesOffloadKnobs with offloads disabled by default: got true")
	}
	if usesUDPOffloadKnobs() {
		t.Error("usesUDPOffloadKnobs with offloads disabled by default: got true")
	}
	envknob.SetenvForTest(t, "TS_DEBUG_DISABLE_UDP_GRO", "false")
	if !rioUsesOffloadKnobs() {
		t.Error("rioUsesOffloadKnobs with URO enabled: got false")
	}
	envknob.SetenvForTest(t, "TS_DEBUG_MAGICSOCK_RIO", "")
	if rioUsesOffloadKnobs() {
		t.Error("rioUsesOffloadKnobs without RIO: got true")
	}
}

func TestListenRIOError(t *testing.T) {
	pconn, err := listenRIO(t.Logf, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil, nil, nil)
	if err != nil {
		t.Fatalf("listenRIO: %v", err)
	}
	defer pconn.Close()

	// Listening on the same address again must fail and return a nil [nettype.PacketConn].
	pconn2, err := listenRIO(t.Logf, "udp4", pconn.LocalAddr().(*net.UDPAddr), nil, nil, nil)
	if err == nil {
		pconn2.Close()
		t.Fatal("listenRIO on an address in use: got nil error")
	}
	if pconn2 != nil {
		t.Errorf("listenRIO on an address in use: got %#v; want nil", pconn2)
	}
}

func TestNoteAsyncSendError(t *testing.T) {
	c := Conn{metrics: new(metrics)}
	dst4 := netip.MustParseAddrPort("192.0.2.1:9")
	dst6 := netip.MustParseAddrPort("[2001:db8::1]:9")
	note := func(dst netip.AddrPort) (counted int64) {
		before := metricSendUDPAsyncError.Value()
		c.noteAsyncSendError(dst, windows.WSAENETUNREACH)
		return metricSendUDPAsyncError.Value() - before
	}
	if got := note(dst4); got != 1 {
		t.Errorf("magicsock_send_udp_async_error grew by %d; want 1", got)
	}
	// Failures over an address family known not to work are not counted.
	c.noV4.Store(true)
	if got := note(dst4); got != 0 {
		t.Errorf("magicsock_send_udp_async_error grew by %d with no IPv4; want 0", got)
	}
	if got := note(dst6); got != 1 {
		t.Errorf("magicsock_send_udp_async_error grew by %d for IPv6; want 1", got)
	}
	if got := c.metrics.outboundPacketsDroppedErrors.Value(); got != 2 {
		t.Errorf("outbound packets dropped = %d; want 2", got)
	}
}
