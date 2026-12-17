// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package rdp

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine"
)

func newTestBackend(t *testing.T) (*ipnlocal.LocalBackend, *extension) {
	t.Helper()
	sys := tsd.NewSystem()
	sys.Set(new(mem.Store))
	eng, err := wgengine.NewFakeUserspaceEngine(logger.Discard, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
	if err != nil {
		t.Fatalf("NewFakeUserspaceEngine: %v", err)
	}
	t.Cleanup(eng.Close)
	sys.Set(eng)

	b, err := ipnlocal.NewLocalBackend(t.Logf, logid.PublicID{}, sys, 0)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(b.Shutdown)
	b.SetVarRoot(t.TempDir())
	b.ForTest().InitExtensions()

	ext, ok := ipnlocal.GetExt[*extension](b)
	if !ok {
		t.Fatal("rdp extension not registered on LocalBackend")
	}
	return b, ext
}

func makeNode(id tailcfg.NodeID, user tailcfg.UserID, tags []string, addrs ...string) tailcfg.NodeView {
	var pfxs []netip.Prefix
	for _, s := range addrs {
		pfxs = append(pfxs, netip.MustParsePrefix(s))
	}
	return (&tailcfg.Node{
		ID:        id,
		Key:       key.NewNode().Public(),
		User:      user,
		Tags:      tags,
		Addresses: pfxs,
	}).View()
}

func TestShouldInterceptTCP(t *testing.T) {
	b, ext := newTestBackend(t)

	selfV4 := netip.MustParseAddr("100.64.0.1")
	selfDstRDP := netip.AddrPortFrom(selfV4, rdpPort)
	selfDstOther := netip.AddrPortFrom(selfV4, 3390)

	sameUserV4 := netip.MustParseAddr("100.64.0.2")
	sameUserV6 := netip.MustParseAddr("fd7a:115c:a1e0::2")
	otherUserV4 := netip.MustParseAddr("100.64.0.3")
	taggedSameUserV4 := netip.MustParseAddr("100.64.0.4")
	unknownV4 := netip.MustParseAddr("100.64.0.99")

	peers := []tailcfg.NodeView{
		makeNode(2, 100, nil, sameUserV4.String()+"/32", sameUserV6.String()+"/128"),
		makeNode(3, 200, nil, otherUserV4.String()+"/32"),
		makeNode(4, 100, []string{"tag:server"}, taggedSameUserV4.String()+"/32"),
	}

	setNetMap := func(self tailcfg.NodeView) {
		var nm *netmap.NetworkMap
		if self.Valid() {
			nm = &netmap.NetworkMap{
				SelfNode: self,
				Peers:    peers,
			}
		}
		b.ForTest().SetNetMap(nm)
		ext.onNetMapToggle(nm)
		ext.onSelfChange(self)
		ext.onPeerUpdate()
	}

	check := func(t *testing.T, desc string, src netip.Addr, dst netip.AddrPort, want bool) {
		t.Helper()
		if got := b.ShouldInterceptTCP(src, dst.Port()); got != want {
			t.Errorf("%s: ShouldInterceptTCP(%v, %d) = %v, want %v", desc, src, dst.Port(), got, want)
		}
		h, _ := b.TCPHandlerForDst(netip.AddrPortFrom(src, 54321), dst)
		if got := h != nil; got != want {
			t.Errorf("%s: TCPHandlerForDst(%v -> %v) non-nil = %v, want %v", desc, src, dst, got, want)
		}
	}

	// Human (untagged) self with RunRDP disabled.
	humanSelf := makeNode(1, 100, nil, selfV4.String()+"/32")
	setNetMap(humanSelf)
	b.ForTest().SetPrefs(&ipn.Prefs{RunRDP: false})
	check(t, "disabled/same-user", sameUserV4, selfDstRDP, false)

	// Enable RunRDP on human self: only same-user non-tagged peers are intercepted.
	b.ForTest().SetPrefs(&ipn.Prefs{RunRDP: true})
	check(t, "human/same-user-v4", sameUserV4, selfDstRDP, true)
	check(t, "human/same-user-v6", sameUserV6, selfDstRDP, true)
	check(t, "human/same-user-other-port", sameUserV4, selfDstOther, false)
	check(t, "human/other-user", otherUserV4, selfDstRDP, false)
	check(t, "human/tagged-peer-same-user", taggedSameUserV4, selfDstRDP, false)
	check(t, "human/unknown-ip", unknownV4, selfDstRDP, false)

	// Tagged self with RunRDP enabled: any peer permitted by packet filter is intercepted.
	taggedSelf := makeNode(1, 100, []string{"tag:kiosk"}, selfV4.String()+"/32")
	setNetMap(taggedSelf)
	check(t, "tagged/same-user-v4", sameUserV4, selfDstRDP, true)
	check(t, "tagged/other-user", otherUserV4, selfDstRDP, true)
	check(t, "tagged/tagged-peer", taggedSameUserV4, selfDstRDP, true)
	check(t, "tagged/unknown-ip", unknownV4, selfDstRDP, true)
	check(t, "tagged/other-port", otherUserV4, selfDstOther, false)

	// Disabling RunRDP stops interception immediately.
	b.ForTest().SetPrefs(&ipn.Prefs{RunRDP: false})
	check(t, "tagged-disabled/other-user", otherUserV4, selfDstRDP, false)

	// Re-enabling and clearing netmap stops interception.
	b.ForTest().SetPrefs(&ipn.Prefs{RunRDP: true})
	check(t, "tagged-reenabled/other-user", otherUserV4, selfDstRDP, true)
	setNetMap(tailcfg.NodeView{})
	check(t, "no-netmap/other-user", otherUserV4, selfDstRDP, false)
}

func TestLoadOrCreateSelfSignedCert(t *testing.T) {
	dir := t.TempDir()
	c1, err := loadOrCreateSelfSignedCert(dir)
	if err != nil {
		t.Fatalf("first loadOrCreateSelfSignedCert: %v", err)
	}
	if c1.Leaf == nil {
		t.Fatal("first cert has nil Leaf")
	}
	c2, err := loadOrCreateSelfSignedCert(dir)
	if err != nil {
		t.Fatalf("second loadOrCreateSelfSignedCert: %v", err)
	}
	if c2.Leaf == nil {
		t.Fatal("second cert has nil Leaf")
	}
	if c1.Leaf.SerialNumber.Cmp(c2.Leaf.SerialNumber) != 0 {
		t.Fatalf("reloaded cert serial %v != original %v", c2.Leaf.SerialNumber, c1.Leaf.SerialNumber)
	}
}

func TestHandleConnTLSHandshake(t *testing.T) {
	b, ext := newTestBackend(t)
	selfV4 := netip.MustParseAddr("100.64.0.1")
	peerV4 := netip.MustParseAddr("100.64.0.2")

	nm := &netmap.NetworkMap{
		SelfNode: makeNode(1, 100, nil, selfV4.String()+"/32"),
		Peers:    []tailcfg.NodeView{makeNode(2, 100, nil, peerV4.String()+"/32")},
	}
	b.ForTest().SetNetMap(nm)
	b.ForTest().SetPrefs(&ipn.Prefs{RunRDP: true})
	ext.onPeerUpdate()

	src := netip.AddrPortFrom(peerV4, 54321)
	dst := netip.AddrPortFrom(selfV4, rdpPort)
	h, _ := b.TCPHandlerForDst(src, dst)
	if h == nil {
		t.Fatal("expected non-nil RDP handler")
	}

	clientConn, serverConn := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- h(serverConn)
	}()

	// Send an X.224 Connection Request offering PROTOCOL_SSL (0x1).
	x224Req := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT header (length 19)
		0x0e,       // X.224 LI (14)
		0xe0,       // X.224 CR
		0x00, 0x00, // DST-REF
		0x00, 0x00, // SRC-REF
		0x00,                   // class 0
		0x01, 0x00, 0x08, 0x00, // RDP_NEG_REQ, flags=0, len=8
		0x01, 0x00, 0x00, 0x00, // PROTOCOL_SSL
	}
	if _, err := clientConn.Write(x224Req); err != nil {
		t.Fatalf("write X.224 CR: %v", err)
	}

	// Read X.224 Connection Confirm (TPKT header + body).
	var hdr [4]byte
	if _, err := io.ReadFull(clientConn, hdr[:]); err != nil {
		t.Fatalf("read TPKT header: %v", err)
	}
	pktLen := int(binary.BigEndian.Uint16(hdr[2:]))
	body := make([]byte, pktLen-4)
	if _, err := io.ReadFull(clientConn, body); err != nil {
		t.Fatalf("read X.224 CC: %v", err)
	}
	if len(body) < 15 || body[1] != 0xD0 || body[7] != 0x02 {
		t.Fatalf("unexpected X.224 CC: %x", body)
	}
	if proto := binary.LittleEndian.Uint32(body[11:15]); proto != 1 {
		t.Fatalf("selected protocol = %d, want 1 (PROTOCOL_SSL)", proto)
	}

	// Complete the TLS handshake with the server's self-signed cert.
	tc := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	if len(tc.ConnectionState().PeerCertificates) == 0 {
		t.Fatal("expected server TLS certificate")
	}
	tc.Close()
	<-done
}
