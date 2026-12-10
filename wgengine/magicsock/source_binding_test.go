// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin || freebsd || openbsd || windows

package magicsock

import (
	"bytes"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/disco"
	"tailscale.com/net/batching"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/packet"
	"tailscale.com/net/stun"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/mak"
	"tailscale.com/util/usermetric"
)

// TestSourceBindingLoopback verifies that magicsock:
//  1. Replies to a disco ping received on targetIP (127.0.0.2 when available,
//     else 127.0.0.1) with a disco pong whose source IP is explicitly targetIP
//     (rather than 127.0.0.1 chosen by routing to the 127.0.0.1 client).
//  2. Records targetIP as the endpoint's local source address and sends
//     subsequent WireGuard packets to that peer from targetIP.
//  3. Gracefully falls back to kernel source selection and clears the pinned
//     local address if the pinned source IP is no longer valid on the host.
func TestSourceBindingLoopback(t *testing.T) {
	// Disable netns so sockets are not bound to a non-loopback interface,
	// which would drop loopback packets.
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })

	bus := eventbustest.NewBus(t)
	nm := netmon.NewStatic()
	c, err := NewConn(Options{
		Logf:     t.Logf,
		NetMon:   nm,
		EventBus: bus,
		Metrics:  new(usermetric.Registry),
	})
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}

	nodePriv := key.NewNode()
	c.SetPrivateKey(nodePriv)

	peerPriv := key.NewNode()
	peerDiscoPriv := key.NewDisco()
	c.SetNetworkMap(tailcfg.NodeView{}, []tailcfg.NodeView{
		(&tailcfg.Node{
			ID:       1,
			Key:      peerPriv.Public(),
			DiscoKey: peerDiscoPriv.Public(),
		}).View(),
	})

	// Start the receive loops that drive Conn.receiveIP.
	rxFuncs, _, err := c.bind.Open(0)
	if err != nil {
		c.Close()
		t.Fatalf("Open: %v", err)
	}
	var rxWG sync.WaitGroup
	for _, fn := range rxFuncs {
		rxWG.Add(1)
		go func(rf conn.ReceiveFunc) {
			defer rxWG.Done()
			slab := make([]byte, batching.ReadSlabMultiple)
			pkts := make([]conn.ReceivedPacket, batching.MinimumReadBatchSize)
			for {
				if _, err := rf(slab, pkts); err != nil {
					return
				}
			}
		}(fn)
	}
	t.Cleanup(func() {
		c.bind.Close()
		c.Close()
		rxWG.Wait()
	})

	msPort := c.LocalPort()
	clientIP := netip.MustParseAddr("127.0.0.1")
	targetIP := netip.MustParseAddr("127.0.0.1")
	if runtime.GOOS != "windows" {
		if probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}); err == nil {
			probe.Close()
			targetIP = netip.MustParseAddr("127.0.0.2")
		}
	} else if cIP, tIP, ok := findTwoIPv4OnSameNIC(); ok {
		clientIP, targetIP = cIP, tIP
	}
	targetAddr := netip.AddrPortFrom(targetIP, msPort)
	t.Logf("testing magicsock source binding %v -> %v", clientIP, targetAddr)

	// Client binds clientIP and sends a disco ping to targetIP:<msPort>.
	// When targetIP != clientIP (e.g. 127.0.0.2), without pktinfo source
	// binding the wildcard 0.0.0.0 socket replies from 127.0.0.1.
	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: clientIP.AsSlice()})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer cli.Close()
	cliAddr := cli.LocalAddr().(*net.UDPAddr).AddrPort()
	cli.SetDeadline(time.Now().Add(5 * time.Second))

	sharedKey := peerDiscoPriv.Shared(c.DiscoPublicKey())
	txid := stun.NewTxID()
	pingMsg := &disco.Ping{
		TxID:    txid,
		NodeKey: peerPriv.Public(),
	}
	var pingPkt []byte
	pingPkt = append(pingPkt, disco.Magic...)
	pingPkt = peerDiscoPriv.Public().AppendTo(pingPkt)
	pingPkt = append(pingPkt, sharedKey.Seal(pingMsg.AppendMarshal(nil))...)

	if _, err := cli.WriteToUDPAddrPort(pingPkt, targetAddr); err != nil {
		t.Fatalf("client write disco ping: %v", err)
	}

	// 1. Verify the disco pong arrives from targetIP:<msPort>.
	buf := make([]byte, 1500)
	n, from, err := cli.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read disco pong: %v", err)
	}
	if from != targetAddr {
		t.Fatalf("disco pong came from %v, want %v", from, targetAddr)
	}
	raw := buf[:n]
	if !bytes.HasPrefix(raw, []byte(disco.Magic)) {
		t.Fatalf("expected disco magic, got %x", raw[:min(len(raw), 16)])
	}
	plain, ok := sharedKey.Open(raw[discoHeaderLen:])
	if !ok {
		t.Fatal("failed to decrypt disco pong")
	}
	dm, err := disco.Parse(plain)
	if err != nil {
		t.Fatalf("disco.Parse: %v", err)
	}
	pong, ok := dm.(*disco.Pong)
	if !ok {
		t.Fatalf("got disco message %T, want *disco.Pong", dm)
	}
	if pong.TxID != txid {
		t.Errorf("pong TxID = %x, want %x", pong.TxID, txid)
	}
	if pong.Src != cliAddr {
		t.Errorf("pong Src = %v, want %v", pong.Src, cliAddr)
	}

	// 2. Verify candidate endpointState recorded localAddr == targetIP and
	// that WireGuard packets sent via ep.send() also originate from targetIP.
	c.mu.Lock()
	ep, ok := c.peerMap.endpointForNodeKey(peerPriv.Public())
	c.mu.Unlock()
	if !ok {
		t.Fatal("peer endpoint not found in peerMap")
	}

	ep.mu.Lock()
	st := ep.endpointState[cliAddr]
	var gotCandLocal netip.Addr
	if st != nil {
		gotCandLocal = st.localAddr
	}
	// Promote cliAddr with localAddr = targetIP as bestAddr to test ep.send().
	ep.setBestAddrLocked(addrQuality{
		epAddr:    epAddr{ap: cliAddr},
		localAddr: targetIP,
	})
	ep.trustBestAddrUntil = mono.Now().Add(time.Minute)
	ep.mu.Unlock()

	if gotCandLocal != targetIP {
		t.Fatalf("endpointState[%v].localAddr = %v, want %v", cliAddr, gotCandLocal, targetIP)
	}

	wgPayload := make([]byte, packet.GeneveFixedHeaderLength+32)
	wgPayload[packet.GeneveFixedHeaderLength] = 0x04 // WireGuard transport type
	copy(wgPayload[packet.GeneveFixedHeaderLength+4:], []byte("wireguard-test-payload"))
	if err := ep.send(0, [][]byte{wgPayload}, packet.GeneveFixedHeaderLength, false); err != nil {
		t.Fatalf("ep.send with valid localAddr: %v", err)
	}
	n, from, err = cli.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read WG packet: %v", err)
	}
	if from != targetAddr {
		t.Fatalf("WG packet came from %v, want %v", from, targetAddr)
	}
	if !bytes.Equal(buf[:n], wgPayload[packet.GeneveFixedHeaderLength:]) {
		t.Errorf("WG payload mismatch")
	}

	// 3. Verify graceful fallback when a pinned localAddr is no longer valid on
	// the host: ep.send() retries unpinned, delivers the packet, and clears the
	// stale localAddr.
	// Note: Darwin's XNU kernel does not reject a non-local ipi_spec_dst with
	// EINVAL on loopback (it transmits with the requested source IP); on Darwin
	// stale addresses are cleared via noteConnectivityChange on link changes.
	if runtime.GOOS == "darwin" {
		return
	}
	bogusLocal := netip.MustParseAddr("192.0.2.99")
	ep.mu.Lock()
	ep.bestAddr.localAddr = bogusLocal
	if ep.endpointState[cliAddr] != nil {
		ep.endpointState[cliAddr].localAddr = bogusLocal
	}
	ep.mu.Unlock()

	if err := ep.send(0, [][]byte{wgPayload}, packet.GeneveFixedHeaderLength, false); err != nil {
		t.Fatalf("ep.send with stale localAddr should fall back cleanly, got: %v", err)
	}
	_, from, err = cli.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read fallback WG packet: %v", err)
	}
	wantFallbackFrom := netip.AddrPortFrom(clientIP, msPort)
	if from != wantFallbackFrom {
		t.Errorf("fallback WG packet came from %v, want %v", from, wantFallbackFrom)
	}

	ep.mu.Lock()
	afterBestLocal := ep.bestAddr.localAddr
	var afterCandLocal netip.Addr
	if ep.endpointState[cliAddr] != nil {
		afterCandLocal = ep.endpointState[cliAddr].localAddr
	}
	ep.mu.Unlock()
	if afterBestLocal.IsValid() {
		t.Errorf("bestAddr.localAddr = %v after fallback, want zero", afterBestLocal)
	}
	if afterCandLocal.IsValid() {
		t.Errorf("endpointState.localAddr = %v after fallback, want zero", afterCandLocal)
	}

	// 4. Verify *lazyEndpoint TX also falls back cleanly on a bogus localAddr.
	le := &lazyEndpoint{
		c:         c,
		src:       epAddr{ap: cliAddr},
		localAddr: bogusLocal,
	}
	if err := c.SendTo(0, [][]byte{wgPayload}, le, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatalf("SendTo(lazyEndpoint) with stale localAddr should fall back cleanly, got: %v", err)
	}
	_, from, err = cli.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("client read lazyEndpoint fallback packet: %v", err)
	}
	if from != wantFallbackFrom {
		t.Errorf("lazyEndpoint fallback packet came from %v, want %v", from, wantFallbackFrom)
	}
}

// TestSourceBindingSecurityAndStateMachine tests invariants around localAddr
// mutation:
//   - Unauthenticated non-disco packets in receiveIP cannot poison bestAddr or
//     endpointState localAddr.
//   - Duplicate pings in addCandidateEndpoint do not mutate localAddr/lastPing.
//   - One-way inbound pings do not hijack a live trusted bestAddr's localAddr.
//   - Alternating local IPs on an untrusted candidate do not bypass
//     discoPingInterval by resetting lastPing.
//   - discoPingTimeout clears stale localAddr when untrusted (or non-best), and
//     invalidateDiscoPathLocked clears localAddr.
//   - handlePongConnLocked ignores cross-family localAddr and preserves
//     existing bestAddr.localAddr on MTU upgrades with invalid localAddr.
func TestSourceBindingSecurityAndStateMachine(t *testing.T) {
	c, _ := newTestConnAndRegistry(t)
	nodePriv := key.NewNode()
	c.SetPrivateKey(nodePriv)

	peerPriv := key.NewNode()
	peerDiscoPriv := key.NewDisco()
	remoteAP := netip.MustParseAddrPort("198.51.100.10:41641")
	localA := netip.MustParseAddr("192.0.2.1")
	localB := netip.MustParseAddr("192.0.2.2")
	localV6 := netip.MustParseAddr("2001:db8::1")

	c.SetNetworkMap(tailcfg.NodeView{}, []tailcfg.NodeView{
		(&tailcfg.Node{
			ID:        1,
			Key:       peerPriv.Public(),
			DiscoKey:  peerDiscoPriv.Public(),
			Endpoints: []netip.AddrPort{remoteAP},
		}).View(),
	})

	c.mu.Lock()
	ep, ok := c.peerMap.endpointForNodeKey(peerPriv.Public())
	if !ok {
		c.mu.Unlock()
		t.Fatal("peer endpoint not found")
	}
	c.peerMap.setNodeKeyForEpAddr(epAddr{ap: remoteAP}, peerPriv.Public())
	di := c.discoInfoForKnownPeerLocked(peerDiscoPriv.Public())
	c.mu.Unlock()

	now := mono.Now()
	ep.mu.Lock()
	ep.setBestAddrLocked(addrQuality{
		epAddr:    epAddr{ap: remoteAP},
		localAddr: localA,
		latency:   10 * time.Millisecond,
		wireMTU:   tstun.SafeWireMTU(),
	})
	ep.trustBestAddrUntil = now.Add(time.Minute)
	ep.endpointState[remoteAP].localAddr = localA
	ep.endpointState[remoteAP].lastPing = now
	ep.mu.Unlock()

	// 1. Unauthenticated spoofed WireGuard-looking packet on localB must NOT
	// poison bestAddr.localAddr or endpointState.localAddr.
	var cache epAddrEndpointCache
	rp := conn.ReceivedPacket{Size: 32}
	spoofWG := make([]byte, 32)
	spoofWG[0] = 0x04
	c.receiveIP(spoofWG, remoteAP, localB, &cache, &rp)

	ep.mu.Lock()
	if ep.bestAddr.localAddr != localA {
		t.Errorf("unauthenticated receiveIP poisoned bestAddr.localAddr = %v, want %v", ep.bestAddr.localAddr, localA)
	}
	if ep.endpointState[remoteAP].localAddr != localA {
		t.Errorf("unauthenticated receiveIP poisoned endpointState.localAddr = %v, want %v", ep.endpointState[remoteAP].localAddr, localA)
	}
	ep.mu.Unlock()

	// 2. One-way inbound ping on localB while bestAddr is live & trusted on
	// (remoteAP, localA) must NOT overwrite bestAddr.localAddr or st.localAddr.
	tx1 := stun.NewTxID()
	if dup := ep.addCandidateEndpoint(remoteAP, localB, tx1); dup {
		t.Fatal("tx1 unexpectedly reported as duplicate")
	}
	ep.mu.Lock()
	if ep.bestAddr.localAddr != localA {
		t.Errorf("one-way ping overwrote trusted bestAddr.localAddr = %v, want %v", ep.bestAddr.localAddr, localA)
	}
	if ep.endpointState[remoteAP].localAddr != localA {
		t.Errorf("one-way ping overwrote trusted endpointState.localAddr = %v, want %v", ep.endpointState[remoteAP].localAddr, localA)
	}
	// Expire trust and test duplicate ping + unset->set vs flip transitions.
	ep.trustBestAddrUntil = now.Add(-time.Second)
	ep.endpointState[remoteAP].localAddr = netip.Addr{}
	ep.endpointState[remoteAP].lastPing = now
	ep.mu.Unlock()

	// 3. Duplicate tx1 must return true and leave localAddr & lastPing untouched.
	if dup := ep.addCandidateEndpoint(remoteAP, localB, tx1); !dup {
		t.Fatal("duplicate tx1 not detected")
	}
	ep.mu.Lock()
	if ep.endpointState[remoteAP].localAddr.IsValid() {
		t.Errorf("duplicate ping set localAddr = %v, want zero", ep.endpointState[remoteAP].localAddr)
	}
	if ep.endpointState[remoteAP].lastPing != now {
		t.Errorf("duplicate ping modified lastPing")
	}
	ep.mu.Unlock()

	// 4. First valid localAddr transition (unset -> localA) resets lastPing=0;
	// subsequent flip (localA -> localB) updates localAddr WITHOUT resetting lastPing.
	tx2 := stun.NewTxID()
	ep.addCandidateEndpoint(remoteAP, localA, tx2)
	ep.mu.Lock()
	if ep.endpointState[remoteAP].localAddr != localA || !ep.endpointState[remoteAP].lastPing.IsZero() {
		t.Errorf("unset->localA: got local=%v lastPing=%v, want %v / zero", ep.endpointState[remoteAP].localAddr, ep.endpointState[remoteAP].lastPing, localA)
	}
	ep.endpointState[remoteAP].lastPing = now
	ep.mu.Unlock()

	tx3 := stun.NewTxID()
	ep.addCandidateEndpoint(remoteAP, localB, tx3)
	ep.mu.Lock()
	if ep.endpointState[remoteAP].localAddr != localB {
		t.Errorf("localA->localB: got local=%v, want %v", ep.endpointState[remoteAP].localAddr, localB)
	}
	if ep.endpointState[remoteAP].lastPing != now {
		t.Errorf("localA->localB unexpectedly reset lastPing (rate-limit bypass)")
	}
	ep.mu.Unlock()

	// 5. discoPingTimeout preserves localAddr when a smaller probe from the
	// same MTU probe batch already got a pong (e.g. routine 8000B jumbo probe
	// timeout), but clears stale localAddr when no pong arrived at/after sp.at.
	ep.mu.Lock()
	ep.endpointState[remoteAP].localAddr = localB
	ep.endpointState[remoteAP].addPongReplyLocked(pongReply{
		latency: 5 * time.Millisecond,
		pongAt:  now.Add(5 * time.Millisecond),
		from:    remoteAP,
	})
	txJumbo := stun.NewTxID()
	mak.Set(&ep.sentPing, txJumbo, sentPing{
		to:        epAddr{ap: remoteAP},
		localAddr: localB,
		at:        now,
		timer:     time.AfterFunc(time.Hour, func() {}),
		purpose:   pingDiscovery,
		size:      8000,
	})
	ep.mu.Unlock()
	ep.discoPingTimeout(txJumbo)
	ep.mu.Lock()
	if ep.endpointState[remoteAP].localAddr != localB {
		t.Errorf("jumbo MTU probe timeout cleared working localAddr = %v, want %v", ep.endpointState[remoteAP].localAddr, localB)
	}
	txTimeout := stun.NewTxID()
	mak.Set(&ep.sentPing, txTimeout, sentPing{
		to:        epAddr{ap: remoteAP},
		localAddr: localB,
		at:        now.Add(time.Second), // after last pong
		timer:     time.AfterFunc(time.Hour, func() {}),
		purpose:   pingDiscovery,
	})
	ep.mu.Unlock()
	ep.discoPingTimeout(txTimeout)
	ep.mu.Lock()
	if ep.endpointState[remoteAP].localAddr.IsValid() {
		t.Errorf("discoPingTimeout left stale localAddr = %v, want zero", ep.endpointState[remoteAP].localAddr)
	}
	ep.endpointState[remoteAP].localAddr = localA
	ep.invalidateDiscoPathLocked()
	if ep.endpointState[remoteAP].localAddr.IsValid() {
		t.Errorf("invalidateDiscoPathLocked left localAddr = %v, want zero", ep.endpointState[remoteAP].localAddr)
	}
	ep.mu.Unlock()

	// 5b. Raw disco winning the race (empty localAddr) followed by the UDP
	// socket copy (valid localAddr) with the same TxID must upgrade localAddr
	// once and not drop the UDP copy as a duplicate, while a third copy IS
	// dropped as a duplicate.
	txRawRace := stun.NewTxID()
	if dup := ep.addCandidateEndpoint(remoteAP, netip.Addr{}, txRawRace); dup {
		t.Fatal("raw-socket first copy unexpectedly marked duplicate")
	}
	if dup := ep.addCandidateEndpoint(remoteAP, localB, txRawRace); dup {
		t.Fatal("UDP-socket copy with localAddr after raw-socket copy unexpectedly marked duplicate")
	}
	ep.mu.Lock()
	if ep.endpointState[remoteAP].localAddr != localB {
		t.Errorf("raw->UDP race localAddr = %v, want %v", ep.endpointState[remoteAP].localAddr, localB)
	}
	ep.mu.Unlock()
	if dup := ep.addCandidateEndpoint(remoteAP, localA, txRawRace); !dup {
		t.Fatal("third copy of txRawRace not detected as duplicate")
	}
	ep.mu.Lock()
	if ep.endpointState[remoteAP].localAddr != localB {
		t.Errorf("third duplicate copy overwrote localAddr = %v, want %v", ep.endpointState[remoteAP].localAddr, localB)
	}
	ep.mu.Unlock()

	// 6. handlePongConnLocked rejects cross-family localAddr and preserves
	// existing bestAddr.localAddr on MTU upgrade when pong has no localAddr.
	txPong := stun.NewTxID()
	ep.mu.Lock()
	ep.setBestAddrLocked(addrQuality{
		epAddr:    epAddr{ap: remoteAP},
		localAddr: localA,
		latency:   10 * time.Millisecond,
		wireMTU:   tstun.SafeWireMTU(),
	})
	ep.trustBestAddrUntil = mono.Now().Add(time.Minute)
	mak.Set(&ep.sentPing, txPong, sentPing{
		to:      epAddr{ap: remoteAP},
		at:      mono.Now(),
		timer:   time.AfterFunc(time.Hour, func() {}),
		purpose: pingDiscovery,
		size:    pktLenToPingSize(tstun.SafeWireMTU()+100, false),
	})
	ep.mu.Unlock()

	c.mu.Lock()
	okPong := ep.handlePongConnLocked(&disco.Pong{TxID: txPong, Src: remoteAP}, di, epAddr{ap: remoteAP}, localV6)
	c.mu.Unlock()
	if !okPong {
		t.Fatal("handlePongConnLocked returned false")
	}
	ep.mu.Lock()
	if ep.bestAddr.localAddr != localA {
		t.Errorf("handlePongConnLocked with cross-family localAddr set bestAddr.localAddr = %v, want preserved %v", ep.bestAddr.localAddr, localA)
	}
	ep.mu.Unlock()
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
