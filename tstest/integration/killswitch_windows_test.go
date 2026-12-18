// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package integration

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"go4.org/netipx"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/syncs"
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

// TestKillswitchPermitsServiceOfSameUser verifies that the killswitch lets out
// traffic of the current executable when it is run by the user who enabled
// the killswitch, and not when it is run by another user.
func TestKillswitchPermitsServiceOfSameUser(t *testing.T) {
	if !*runWindowsServiceTests {
		t.Skip("creating network interfaces requires admin rights (re-run with --run-windows-service-tests)")
	}

	// The traffic to lan is subject to the killswitch, and that to ts is not.
	lan := newTestTUN(t, "tstest-lan")
	ts := newTestTUN(t, "tstest-ts")
	lanPfx := netip.MustParsePrefix("198.51.100.1/24")
	setTestTUNAddr(t, lan, lanPfx)
	setTestTUNAddr(t, ts, netip.MustParsePrefix("192.0.2.1/24"))
	const lanDst, tsDst = "198.51.100.2:9", "192.0.2.2:9"
	sentToLAN := captureUDP(lan)
	sentToTS := captureUDP(ts)

	fw, err := wf.New(ts.LUID())
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	// Let everything but the traffic to lan through, so as not to cut off the host.
	var b netipx.IPSetBuilder
	b.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	b.AddPrefix(netip.MustParsePrefix("::/0"))
	b.RemovePrefix(lanPfx.Masked())
	routes, err := b.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	if err := fw.UpdatePermittedRoutes(routes.Prefixes()); err != nil {
		t.Fatal(err)
	}

	sendUDP(t, lanDst, "same-user")
	if !sentToLAN("same-user") {
		t.Fatal("the killswitch blocked the executable run by the current user")
	}

	// A socket belongs to the user that the thread impersonates when it creates it.
	func() {
		defer impersonateAnonymous(t)()
		sendUDP(t, lanDst, "other-user")
		sendUDP(t, tsDst, "other-user-on-ts")
	}()

	if !sentToTS("other-user-on-ts") {
		t.Fatal("nothing was sent as another user")
	}
	if sentToLAN("other-user") {
		t.Error("the killswitch let out the executable run by another user")
	}
}

var procImpersonateAnonymousToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateAnonymousToken")

// impersonateAnonymous makes the calling goroutine impersonate the anonymous user,
// which stands in for any other user, until the returned function is called.
func impersonateAnonymous(t *testing.T) (revert func()) {
	t.Helper()
	runtime.LockOSThread()
	if r, _, err := procImpersonateAnonymousToken.Call(uintptr(windows.CurrentThread())); r == 0 {
		runtime.UnlockOSThread()
		t.Fatalf("ImpersonateAnonymousToken: %v", err)
	}
	return func() {
		t.Helper()
		if err := windows.RevertToSelf(); err != nil {
			panic(err)
		}
		runtime.UnlockOSThread()
	}
}

func sendUDP(t *testing.T, addr, payload string) {
	t.Helper()
	c, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// The error is not checked, as a blocked datagram may fail to send.
	c.Write([]byte(payload))
}

// captureUDP returns a function that reports whether a UDP datagram
// with the given payload is sent out through dev within a few seconds.
func captureUDP(dev *tun.NativeTun) (sent func(payload string) bool) {
	var seen syncs.Map[string, bool]
	go func() {
		slab := make([]byte, 1<<20)
		pkts := make([]tun.ReadPacket, dev.BatchSize())
		for {
			n, err := dev.Read(slab, pkts)
			if err != nil {
				return
			}
			for _, p := range pkts[:n] {
				b := slab[p.Offset : p.Offset+p.Size]
				const hdrLen = ipv4.HeaderLen + 8
				if len(b) > hdrLen && b[0] == 0x45 && b[9] == 17 { // IPv4 without options, UDP
					seen.Store(string(b[hdrLen:]), true)
				}
			}
		}
	}()
	return func(payload string) bool {
		return tstest.WaitFor(3*time.Second, func() error {
			if _, ok := seen.Load(payload); !ok {
				return errors.New("not sent")
			}
			return nil
		}) == nil
	}
}

func setTestTUNAddr(t *testing.T, dev *tun.NativeTun, addr netip.Prefix) {
	t.Helper()
	if err := winipcfg.LUID(dev.LUID()).SetIPAddresses([]netip.Prefix{addr}); err != nil {
		t.Fatal(err)
	}
}

// stageWintunOnce puts wintun.dll next to the test executable,
// which cannot replace it once it is loaded.
var stageWintunOnce sync.Once

func newTestTUN(t *testing.T, name string) *tun.NativeTun {
	t.Helper()
	stageWintunOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		stageWintun(t, filepath.Dir(exe))
	})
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
	body[0] = 64 // current hop limit
	// The router lifetime stays zero, so that src does not become a default router.
	opt := body[12:]                          // prefix information option
	opt[0], opt[1] = 3, 4                     // type, length in units of 8 bytes
	opt[2] = uint8(pfx.Bits())                // prefix length
	opt[3] = 0xc0                             // on-link, autonomous address configuration
	binary.BigEndian.PutUint32(opt[4:], 3600) // valid lifetime, in seconds
	binary.BigEndian.PutUint32(opt[8:], 1800) // preferred lifetime, in seconds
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
