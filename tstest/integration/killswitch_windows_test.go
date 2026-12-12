// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package integration

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"tailscale.com/tstest"
	"tailscale.com/wf"
)

// TestKillswitchPermitsRouterAdvertisements verifies that the killswitch
// lets in Router Advertisements from a link-local router,
// by delivering them to an interface that stands in for the LAN,
// and waiting for the addresses Windows configures from them.
func TestKillswitchPermitsRouterAdvertisements(t *testing.T) {
	if !*runWindowsServiceTests {
		t.Skip("creating network interfaces requires admin rights (re-run with --run-windows-service-tests)")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stageWintun(t, filepath.Dir(exe))

	lan := newTestTUN(t, "tstest-lan")
	ts := newTestTUN(t, "tstest-ts")

	// Without the killswitch, to tell a broken test from a blocked advertisement.
	awaitAutoconfiguredAddr(t, lan, netip.MustParsePrefix("2001:db8:1::/64"))

	fw, err := wf.New(ts.LUID())
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	// Let everything but link-local traffic through, so as not to cut off the host.
	if err := fw.UpdatePermittedRoutes([]netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("2000::/3"),
		netip.MustParsePrefix("fc00::/7"),
	}); err != nil {
		t.Fatal(err)
	}
	awaitAutoconfiguredAddr(t, lan, netip.MustParsePrefix("2001:db8:2::/64"))
}

func newTestTUN(t *testing.T, name string) *tun.NativeTun {
	t.Helper()
	// Not CreateTUN, which requests the GUID of the Tailscale interface.
	dev, err := tun.CreateTUNWithRequestedGUID(name, nil, 1280)
	if err != nil {
		t.Fatalf("creating %s: %v", name, err)
	}
	t.Cleanup(func() { dev.Close() })
	return dev.(*tun.NativeTun)
}

// awaitAutoconfiguredAddr delivers Router Advertisements for pfx to dev,
// and waits for its interface to get an address in pfx.
func awaitAutoconfiguredAddr(t *testing.T, dev *tun.NativeTun, pfx netip.Prefix) {
	t.Helper()
	name, err := dev.Name()
	if err != nil {
		t.Fatal(err)
	}
	ra := routerAdvertisement(t, netip.MustParseAddr("fe80::1"), pfx)
	if err := tstest.WaitFor(10*time.Second, func() error {
		if _, err := dev.Write([][]byte{ra}, 0); err != nil {
			return err
		}
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return err
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok && pfx.Contains(ip) {
					return nil
				}
			}
		}
		return fmt.Errorf("%s has no address in %v, has %v", name, pfx, addrs)
	}); err != nil {
		t.Fatal(err)
	}
}

// routerAdvertisement returns an IPv6 packet with a Router Advertisement
// from the router src, which offers pfx for address autoconfiguration.
func routerAdvertisement(t *testing.T, src netip.Addr, pfx netip.Prefix) []byte {
	t.Helper()
	dst := netip.MustParseAddr("ff02::1") // all nodes

	body := make([]byte, 12+32)
	body[0] = 64                               // current hop limit
	binary.BigEndian.PutUint16(body[2:], 1800) // router lifetime, in seconds
	opt := body[12:]                           // prefix information option
	opt[0], opt[1] = 3, 4                      // type, length in units of 8 bytes
	opt[2] = uint8(pfx.Bits())                 // prefix length
	opt[3] = 0xc0                              // on-link, autonomous address configuration
	binary.BigEndian.PutUint32(opt[4:], 3600)  // valid lifetime, in seconds
	binary.BigEndian.PutUint32(opt[8:], 1800)  // preferred lifetime, in seconds
	copy(opt[16:], pfx.Addr().AsSlice())

	msg := icmp.Message{Type: ipv6.ICMPTypeRouterAdvertisement, Body: &icmp.RawBody{Data: body}}
	b, err := msg.Marshal(icmp.IPv6PseudoHeader(src.AsSlice(), dst.AsSlice()))
	if err != nil {
		t.Fatal(err)
	}

	hdr := make([]byte, ipv6.HeaderLen)
	hdr[0] = 6 << 4                                     // version
	binary.BigEndian.PutUint16(hdr[4:], uint16(len(b))) // payload length
	hdr[6] = 58                                         // next header: ICMPv6
	hdr[7] = 255                                        // hop limit, as NDP requires
	copy(hdr[8:], src.AsSlice())
	copy(hdr[24:], dst.AsSlice())
	return append(hdr, b...)
}
