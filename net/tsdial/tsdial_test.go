// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsdial

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"tailscale.com/net/netmon"
)

func TestUserDialPlan(t *testing.T) {
	tests := []struct {
		name           string
		addr           string
		routes         map[netip.Prefix]bool // nil means no routes configured
		useNetstackFor func(netip.Addr) bool // nil means not set
		wantVia        bool
		wantAddr       netip.AddrPort
	}{
		{
			name:     "loopback_no_routes",
			addr:     "127.0.0.1:8080",
			wantVia:  false,
			wantAddr: netip.MustParseAddrPort("127.0.0.1:8080"),
		},
		{
			name:     "loopback_v6_no_routes",
			addr:     "[::1]:8080",
			wantVia:  false,
			wantAddr: netip.MustParseAddrPort("[::1]:8080"),
		},
		{
			name: "tailscale_ip_in_routes",
			addr: "100.64.1.1:22",
			routes: map[netip.Prefix]bool{
				netip.MustParsePrefix("100.64.0.0/10"): true,
			},
			wantVia:  true,
			wantAddr: netip.MustParseAddrPort("100.64.1.1:22"),
		},
		{
			name: "non_tailscale_ip_in_local_routes",
			addr: "10.0.0.5:80",
			routes: map[netip.Prefix]bool{
				netip.MustParsePrefix("100.64.0.0/10"): true,
				netip.MustParsePrefix("10.0.0.0/8"):    false, // local route
			},
			wantVia:  false,
			wantAddr: netip.MustParseAddrPort("10.0.0.5:80"),
		},
		{
			name: "loopback_with_routes_configured",
			addr: "127.0.0.1:3000",
			routes: map[netip.Prefix]bool{
				netip.MustParsePrefix("100.64.0.0/10"): true,
			},
			wantVia:  false,
			wantAddr: netip.MustParseAddrPort("127.0.0.1:3000"),
		},
		{
			name: "netstack_for_ip",
			addr: "100.100.100.100:53",
			useNetstackFor: func(ip netip.Addr) bool {
				return ip == netip.MustParseAddr("100.100.100.100")
			},
			wantVia:  true,
			wantAddr: netip.MustParseAddrPort("100.100.100.100:53"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &Dialer{}
			if tt.routes != nil {
				rt := &bart.Table[bool]{}
				for pfx, v := range tt.routes {
					rt.Insert(pfx, v)
				}
				d.routes.Store(rt)
			}
			d.UseNetstackForIP = tt.useNetstackFor

			ipp, viaTailscale, err := d.userDialPlan(context.Background(), "tcp", tt.addr)
			if err != nil {
				t.Fatalf("UserDialPlan: %v", err)
			}
			if viaTailscale != tt.wantVia {
				t.Errorf("viaTailscale = %v, want %v", viaTailscale, tt.wantVia)
			}
			if ipp != tt.wantAddr {
				t.Errorf("addr = %v, want %v", ipp, tt.wantAddr)
			}
		})
	}
}

// TestRaceDialUserFallback covers the core happy-eyeballs scenario:
// the first family (e.g. AAAA via an IPv4-only exit node) fails to
// connect, and the second family succeeds. The fallback delay should
// not be required because the failing dial wakes the launcher via
// failBoost.
func TestRaceDialUserFallback(t *testing.T) {
	v6 := netip.MustParseAddrPort("[2001:db8::1]:80")
	v4 := netip.MustParseAddrPort("192.0.2.1:80")

	var v4Calls, v6Calls atomic.Int32
	d := &Dialer{
		UseNetstackForIP: func(netip.Addr) bool { return true },
		NetstackDialTCP: func(ctx context.Context, ipp netip.AddrPort) (net.Conn, error) {
			if ipp.Addr().Is6() {
				v6Calls.Add(1)
				return nil, errors.New("simulated v6 unreachable")
			}
			v4Calls.Add(1)
			c, _ := net.Pipe()
			return c, nil
		},
		NetstackDialUDP: func(context.Context, netip.AddrPort) (net.Conn, error) {
			t.Fatal("UDP dialer should not be called for TCP race")
			return nil, nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t0 := time.Now()
	c, err := d.raceDialUser(ctx, []netip.AddrPort{v6, v4})
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("raceDialUser: %v", err)
	}
	defer c.Close()

	if v6Calls.Load() != 1 {
		t.Errorf("v6 dial attempts = %d, want 1", v6Calls.Load())
	}
	if v4Calls.Load() != 1 {
		t.Errorf("v4 dial attempts = %d, want 1", v4Calls.Load())
	}
	// We allow up to the fallback delay; with failBoost the v4 attempt
	// should kick off as soon as v6 fails, well under the timer.
	if elapsed >= userDialFallbackDelay {
		t.Errorf("race took %v; expected failBoost to short-circuit the %v delay",
			elapsed, userDialFallbackDelay)
	}
}

// TestRaceDialUserAllFail verifies that when every candidate fails,
// raceDialUser returns the first error rather than hanging.
func TestRaceDialUserAllFail(t *testing.T) {
	ipps := []netip.AddrPort{
		netip.MustParseAddrPort("[2001:db8::1]:80"),
		netip.MustParseAddrPort("192.0.2.1:80"),
	}
	d := &Dialer{
		UseNetstackForIP: func(netip.Addr) bool { return true },
		NetstackDialTCP: func(_ context.Context, ipp netip.AddrPort) (net.Conn, error) {
			return nil, errors.New("nope: " + ipp.String())
		},
		NetstackDialUDP: func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, nil },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := d.raceDialUser(ctx, ipps)
	if err == nil {
		t.Fatal("raceDialUser returned nil error; want error")
	}
}

// TestRaceDialUserCancelsLosers verifies that once one dial succeeds,
// any other in-flight dial is cancelled and any conn it eventually
// produces is closed (rather than leaked).
func TestRaceDialUserCancelsLosers(t *testing.T) {
	v6 := netip.MustParseAddrPort("[2001:db8::1]:80")
	v4 := netip.MustParseAddrPort("192.0.2.1:80")

	// v6 blocks until its context is cancelled, then returns a conn we
	// must verify is closed.
	closed := make(chan struct{})
	d := &Dialer{
		UseNetstackForIP: func(netip.Addr) bool { return true },
		NetstackDialTCP: func(ctx context.Context, ipp netip.AddrPort) (net.Conn, error) {
			if ipp.Addr().Is6() {
				<-ctx.Done()
				a, b := net.Pipe()
				go func() {
					<-closed
					b.Close()
				}()
				return &closingPipeConn{Conn: a, closed: closed}, nil
			}
			c, _ := net.Pipe()
			return c, nil
		},
		NetstackDialUDP: func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, nil },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.raceDialUser(ctx, []netip.AddrPort{v6, v4})
	if err != nil {
		t.Fatalf("raceDialUser: %v", err)
	}
	defer c.Close()

	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("loser conn was not closed within 2s")
	}
}

type closingPipeConn struct {
	net.Conn
	closed chan struct{}
}

func (c *closingPipeConn) Close() error {
	select {
	case <-c.closed:
		// already closed
	default:
		close(c.closed)
	}
	return c.Conn.Close()
}

// This test verifies that in userspace-networking mode
// a user dial to an address that matches a Tailscale route
// but that no netstack peer claims it is refused.
func TestUserDialTailscaleRouteWithoutPeer(t *testing.T) {
	tests := []struct {
		name           string
		useNetstackFor func(netip.Addr) bool
		wantErr        bool
	}{
		{"userspace_refused", func(netip.Addr) bool { return false }, true},
		{"tun_uses_peer_dialer", nil, false},
	}
	// A loopback listener stands in for a destination reachable from the
	// host's network; the connect completes without an Accept.
	for _, laddr := range []string{"127.0.0.1:0", "[::1]:0"} {
		ln, err := net.Listen("tcp", laddr)
		if err != nil {
			t.Logf("skipping %v: %v", laddr, err)
			continue
		}
		defer ln.Close()
		for _, tt := range tests {
			t.Run(tt.name+"/"+laddr, func(t *testing.T) {
				d := &Dialer{UseNetstackForIP: tt.useNetstackFor}
				rt := &bart.Table[bool]{}
				rt.Insert(netip.MustParsePrefix("0.0.0.0/0"), true)
				rt.Insert(netip.MustParsePrefix("::/0"), true)
				d.routes.Store(rt)

				c, err := d.UserDial(context.Background(), "tcp", ln.Addr().String())
				if c != nil {
					c.Close()
				}
				if gotErr := err != nil; gotErr != tt.wantErr {
					t.Errorf("UserDial err = %v, wantErr %v", err, tt.wantErr)
				}
			})
		}
	}
}

// TestUserDialViaTailscale verifies that [Dialer.UserDialViaTailscale]
// only dials resolved addresses that go over Tailscale, never falling back
// to the host's network, and reports the first address otherwise.
// See tailscale/corp#39702.
func TestUserDialViaTailscale(t *testing.T) {
	tsIP := netip.MustParseAddr("100.64.0.99")
	lanIP := netip.MustParseAddr("192.168.1.5")
	loopIP := netip.MustParseAddr("127.0.0.1")
	errNetstack := errors.New("netstack dial refused")

	tests := []struct {
		name     string
		resolved []netip.Addr
		wantSelf netip.Addr // if valid, want a NotViaTailscaleError with this address
	}{
		{name: "tailscale_first", resolved: []netip.Addr{tsIP, loopIP}},
		{name: "tailscale_second", resolved: []netip.Addr{loopIP, tsIP}},
		{name: "none_tailscale", resolved: []netip.Addr{lanIP, loopIP}, wantSelf: lanIP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &Dialer{
				UseNetstackForIP: func(ip netip.Addr) bool { return ip == tsIP },
				NetstackDialTCP: func(ctx context.Context, ipp netip.AddrPort) (net.Conn, error) {
					return nil, errNetstack
				},
				NetstackDialUDP: func(ctx context.Context, ipp netip.AddrPort) (net.Conn, error) {
					return nil, errNetstack
				},
			}
			rt := &bart.Table[bool]{}
			rt.Insert(netip.MustParsePrefix("100.64.0.0/10"), true)
			d.routes.Store(rt)
			var sysDials atomic.Int32
			d.SetSystemDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				sysDials.Add(1)
				return nil, errors.New("system dial refused")
			})
			d.SetUserDialResolver(func(ctx context.Context, network, host string, port uint16) ([]netip.AddrPort, error) {
				var out []netip.AddrPort
				for _, ip := range tt.resolved {
					out = append(out, netip.AddrPortFrom(ip, port))
				}
				return out, nil
			})

			c, err := d.UserDialViaTailscale(t.Context(), "tcp", "mixed.example.com:80")
			if c != nil {
				c.Close()
			}
			if tt.wantSelf.IsValid() {
				nve, ok := errors.AsType[*NotViaTailscaleError](err)
				if !ok {
					t.Fatalf("err = %v; want *NotViaTailscaleError", err)
				}
				if want := netip.AddrPortFrom(tt.wantSelf, 80); nve.Addr != want {
					t.Errorf("NotViaTailscaleError.Addr = %v; want %v", nve.Addr, want)
				}
			} else if !errors.Is(err, errNetstack) {
				t.Errorf("err = %v; want %v", err, errNetstack)
			}
			if n := sysDials.Load(); n != 0 {
				t.Errorf("SystemDial called %d times; want 0", n)
			}
		})
	}
}

type fakeAddrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c fakeAddrConn) LocalAddr() net.Addr  { return c.local }
func (c fakeAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestChangeAffectsConnLoopback(t *testing.T) {
	deltas := []struct {
		name  string
		delta *netmon.ChangeDelta
	}{
		{"default_if_changed", &netmon.ChangeDelta{DefaultInterfaceChanged: true, DefaultRouteInterface: "eth0"}},
		{"pac_changed", &netmon.ChangeDelta{HasPACOrProxyConfigChanged: true, DefaultRouteInterface: "eth0"}},
		{"no_default_route", &netmon.ChangeDelta{DefaultRouteInterface: ""}},
	}
	conns := []struct {
		name  string
		local string
		dst   string
		want  bool
	}{
		{"ipv4_loopback", "127.0.0.1:40000", "127.0.0.1:8080", false},
		{"ipv6_loopback", "[::1]:40000", "[::1]:8080", false},
		{"non_loopback", "192.0.2.1:40000", "198.51.100.1:443", true},
	}
	for _, dt := range deltas {
		for _, ct := range conns {
			c := fakeAddrConn{
				local:  net.TCPAddrFromAddrPort(netip.MustParseAddrPort(ct.local)),
				remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(ct.dst)),
			}
			if got := changeAffectsConn(dt.delta, c); got != ct.want {
				t.Errorf("changeAffectsConn(%s, %s) = %v, want %v", dt.name, ct.name, got, ct.want)
			}
		}
	}
}
