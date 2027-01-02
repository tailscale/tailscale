// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derpserver

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/axiomhq/hyperloglog"
	qt "github.com/frankban/quicktest"
	"go4.org/mem"
	"golang.org/x/time/rate"
	"tailscale.com/derp"
	"tailscale.com/derp/derpconst"
	"tailscale.com/tstest/tlstest"
	"tailscale.com/tstime"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/set"
)

const testMeshKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestSetMeshKey(t *testing.T) {
	for name, tt := range map[string]struct {
		key     string
		want    key.DERPMesh
		wantErr bool
	}{
		"clobber": {
			key:     testMeshKey,
			wantErr: false,
		},
		"invalid": {
			key:     "badf00d",
			wantErr: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := &Server{}

			err := s.SetMeshKey(tt.key)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected err")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}

			want, err := key.ParseDERPMesh(tt.key)
			if err != nil {
				t.Fatal(err)
			}
			if !s.meshKey.Equal(want) {
				t.Fatalf("got %v, want %v", s.meshKey, want)
			}
		})
	}
}

func TestIsMeshPeer(t *testing.T) {
	s := &Server{}
	err := s.SetMeshKey(testMeshKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		want       bool
		meshKey    string
		wantAllocs float64
	}{
		"nil": {
			want:       false,
			wantAllocs: 0,
		},
		"mismatch": {
			meshKey:    "6d529e9d4ef632d22d4a4214cb49da8f1ba1b72697061fb24e312984c35ec8d8",
			want:       false,
			wantAllocs: 1,
		},
		"match": {
			meshKey:    testMeshKey,
			want:       true,
			wantAllocs: 0,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var got bool
			var mKey key.DERPMesh
			if tt.meshKey != "" {
				mKey, err = key.ParseDERPMesh(tt.meshKey)
				if err != nil {
					t.Fatalf("ParseDERPMesh(%q) failed: %v", tt.meshKey, err)
				}
			}

			info := derp.ClientInfo{
				MeshKey: mKey,
			}
			allocs := testing.AllocsPerRun(1, func() {
				got = s.isMeshPeer(&info)
			})
			if got != tt.want {
				t.Fatalf("got %t, want %t: info = %#v", got, tt.want, info)
			}

			if allocs != tt.wantAllocs && tt.want {
				t.Errorf("%f allocations, want %f", allocs, tt.wantAllocs)
			}
		})
	}
}

func TestVerifyClientDisallowedAppNames(t *testing.T) {
	ctx := t.Context()
	s := &Server{}
	if err := s.SetMeshKey(testMeshKey); err != nil {
		t.Fatal(err)
	}
	s.SetDisallowedAppNames([]string{"badapp", "worseapp"})

	k := key.NewNode().Public()
	ip := netip.MustParseAddr("2.3.4.5")

	if err := s.verifyClient(ctx, k, &derp.ClientInfo{AppName: "badapp"}, ip); err == nil {
		t.Error("disallowed app name: got nil error; want error")
	}
	if err := s.verifyClient(ctx, k, &derp.ClientInfo{AppName: "goodapp"}, ip); err != nil {
		t.Errorf("allowed app name: unexpected error: %v", err)
	}
	if err := s.verifyClient(ctx, k, &derp.ClientInfo{}, ip); err != nil {
		t.Errorf("empty app name: unexpected error: %v", err)
	}

	// Trusted mesh peers are exempt.
	mk, err := key.ParseDERPMesh(testMeshKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.verifyClient(ctx, k, &derp.ClientInfo{AppName: "badapp", MeshKey: mk}, ip); err != nil {
		t.Errorf("mesh peer with disallowed app name: unexpected error: %v", err)
	}
}

func TestRecvClientKeyAppName(t *testing.T) {
	serverPriv := key.NewNode()
	s := New(serverPriv, t.Logf)
	defer s.Close()

	tests := []struct {
		appName string
		wantErr bool
	}{
		{"some-client", false},
		{"", false},
		{strings.Repeat("x", derp.MaxAppNameLen+1), true},
		{"new\nline", true},
	}
	for _, tt := range tests {
		clientPriv := key.NewNode()
		msg, err := json.Marshal(derp.ClientInfo{AppName: tt.appName})
		if err != nil {
			t.Fatal(err)
		}
		payload := clientPriv.Public().AppendTo(nil)
		payload = append(payload, clientPriv.SealTo(serverPriv.Public(), msg)...)

		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		if err := derp.WriteFrame(bw, derp.FrameClientInfo, payload); err != nil {
			t.Fatal(err)
		}
		_, _, err = s.recvClientKey(bufio.NewReader(&buf))
		if gotErr := err != nil; gotErr != tt.wantErr {
			t.Errorf("recvClientKey with AppName %.40q: err = %v; wantErr = %v", tt.appName, err, tt.wantErr)
		}
	}
}

// TestRecvClientKeyLowOrder verifies that [Server.recvClientKey] rejects zero
// and low-order client keys with an error instead of panicking.
func TestRecvClientKeyLowOrder(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	lowOrder := key.NodePublicFromRaw32(mem.B([]byte{0: 0x01, 31: 0x00}))
	for _, clientKey := range []key.NodePublic{{}, lowOrder} {
		payload := clientKey.AppendTo(nil)
		payload = append(payload, make([]byte, derp.NonceLen+16)...)

		var buf bytes.Buffer
		bw := bufio.NewWriter(&buf)
		if err := derp.WriteFrame(bw, derp.FrameClientInfo, payload); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.recvClientKey(bufio.NewReader(&buf)); err == nil {
			t.Errorf("recvClientKey succeeded with low-order client key %v", clientKey)
		}
	}
}

type testFwd int

func (testFwd) ForwardPacket(key.NodePublic, key.NodePublic, derp.LoanedBytes) error {
	panic("not called in tests")
}
func (testFwd) String() string {
	panic("not called in tests")
}

func pubAll(b byte) (ret key.NodePublic) {
	var bs [32]byte
	for i := range bs {
		bs[i] = b
	}
	return key.NodePublicFromRaw32(mem.B(bs[:]))
}

func TestForwarderRegistration(t *testing.T) {
	s := &Server{
		clientsMesh: map[key.NodePublic]PacketForwarder{},
	}
	want := func(want map[key.NodePublic]PacketForwarder) {
		t.Helper()
		if got := s.clientsMesh; !reflect.DeepEqual(got, want) {
			t.Fatalf("mismatch\n got: %v\nwant: %v\n", got, want)
		}
	}
	wantCounter := func(c *expvar.Int, want int) {
		t.Helper()
		if got := c.Value(); got != int64(want) {
			t.Errorf("counter = %v; want %v", got, want)
		}
	}
	singleClient := func(c *sclient) *clientSet {
		cs := &clientSet{}
		cs.activeClient.Store(c)
		return cs
	}

	u1 := pubAll(1)
	u2 := pubAll(2)
	u3 := pubAll(3)

	s.AddPacketForwarder(u1, testFwd(1))
	s.AddPacketForwarder(u2, testFwd(2))
	want(map[key.NodePublic]PacketForwarder{
		u1: testFwd(1),
		u2: testFwd(2),
	})

	// Verify a remove of non-registered forwarder is no-op.
	s.RemovePacketForwarder(u2, testFwd(999))
	want(map[key.NodePublic]PacketForwarder{
		u1: testFwd(1),
		u2: testFwd(2),
	})

	// Verify a remove of non-registered user is no-op.
	s.RemovePacketForwarder(u3, testFwd(1))
	want(map[key.NodePublic]PacketForwarder{
		u1: testFwd(1),
		u2: testFwd(2),
	})

	// Actual removal.
	s.RemovePacketForwarder(u2, testFwd(2))
	want(map[key.NodePublic]PacketForwarder{
		u1: testFwd(1),
	})

	// Adding a dup for a user.
	wantCounter(&s.multiForwarderCreated, 0)
	s.AddPacketForwarder(u1, testFwd(100))
	s.AddPacketForwarder(u1, testFwd(100)) // dup to trigger dup path
	want(map[key.NodePublic]PacketForwarder{
		u1: newMultiForwarder(testFwd(1), testFwd(100)),
	})
	wantCounter(&s.multiForwarderCreated, 1)

	// Removing a forwarder in a multi set that doesn't exist; does nothing.
	s.RemovePacketForwarder(u1, testFwd(55))
	want(map[key.NodePublic]PacketForwarder{
		u1: newMultiForwarder(testFwd(1), testFwd(100)),
	})

	// Removing a forwarder in a multi set that does exist should collapse it away
	// from being a multiForwarder.
	wantCounter(&s.multiForwarderDeleted, 0)
	s.RemovePacketForwarder(u1, testFwd(1))
	want(map[key.NodePublic]PacketForwarder{
		u1: testFwd(100),
	})
	wantCounter(&s.multiForwarderDeleted, 1)

	// Removing an entry for a client that's still connected locally should result
	// in a nil forwarder.
	u1c := &sclient{
		key:  u1,
		logf: logger.Discard,
	}
	s.clients.Store(u1, singleClient(u1c))
	s.RemovePacketForwarder(u1, testFwd(100))
	want(map[key.NodePublic]PacketForwarder{
		u1: nil,
	})

	// But once that client disconnects, it should go away.
	s.unregisterClient(u1c)
	want(map[key.NodePublic]PacketForwarder{})

	// But if it already has a forwarder, it's not removed.
	s.AddPacketForwarder(u1, testFwd(2))
	s.unregisterClient(u1c)
	want(map[key.NodePublic]PacketForwarder{
		u1: testFwd(2),
	})

	// Now pretend u1 was already connected locally (so clientsMesh[u1] is nil), and then we heard
	// that they're also connected to a peer of ours. That shouldn't transition the forwarder
	// from nil to the new one, not a multiForwarder.
	s.clients.Store(u1, singleClient(u1c))
	s.clientsMesh[u1] = nil
	want(map[key.NodePublic]PacketForwarder{
		u1: nil,
	})
	s.AddPacketForwarder(u1, testFwd(3))
	want(map[key.NodePublic]PacketForwarder{
		u1: testFwd(3),
	})
}

type channelFwd struct {
	// id is to ensure that different instances that reference the
	// same channel are not equal, as they are used as keys in the
	// multiForwarder map.
	id int
	c  chan []byte
}

func (f channelFwd) String() string { return "" }
func (f channelFwd) ForwardPacket(_ key.NodePublic, _ key.NodePublic, packet derp.LoanedBytes) error {
	f.c <- packet.Clone()
	return nil
}

func TestMultiForwarder(t *testing.T) {
	received := 0
	var wg sync.WaitGroup
	ch := make(chan []byte)
	ctx, cancel := context.WithCancel(context.Background())

	s := &Server{
		clientsMesh: map[key.NodePublic]PacketForwarder{},
	}
	u := pubAll(1)
	s.AddPacketForwarder(u, channelFwd{1, ch})

	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ch:
				received += 1
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			s.AddPacketForwarder(u, channelFwd{2, ch})
			s.AddPacketForwarder(u, channelFwd{3, ch})
			s.RemovePacketForwarder(u, channelFwd{2, ch})
			s.RemovePacketForwarder(u, channelFwd{1, ch})
			s.AddPacketForwarder(u, channelFwd{1, ch})
			s.RemovePacketForwarder(u, channelFwd{3, ch})
			if ctx.Err() != nil {
				return
			}
		}
	}()

	// Number of messages is chosen arbitrarily, just for this loop to
	// run long enough concurrently with {Add,Remove}PacketForwarder loop above.
	numMsgs := 5000
	var fwd PacketForwarder
	for i := range numMsgs {
		s.mu.Lock()
		fwd = s.clientsMesh[u]
		s.mu.Unlock()
		fwd.ForwardPacket(u, u, derp.LoanBytes([]byte(strconv.Itoa(i))))
	}

	cancel()
	wg.Wait()
	if received != numMsgs {
		t.Errorf("expected %d messages to be forwarded; got %d", numMsgs, received)
	}
}
func TestMetaCert(t *testing.T) {
	priv := key.NewNode()
	pub := priv.Public()
	s := New(priv, t.Logf)

	certBytes := s.MetaCert()
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		log.Fatal(err)
	}
	if fmt.Sprint(cert.SerialNumber) != fmt.Sprint(derp.ProtocolVersion) {
		t.Errorf("serial = %v; want %v", cert.SerialNumber, derp.ProtocolVersion)
	}
	if g, w := cert.Subject.CommonName, derpconst.MetaCertCommonNamePrefix+pub.UntypedHexString(); g != w {
		t.Errorf("CommonName = %q; want %q", g, w)
	}
	// See [Server.initMetacert] for why the meta cert must not be Ed25519.
	if cert.PublicKeyAlgorithm != x509.ECDSA {
		t.Errorf("PublicKeyAlgorithm = %v; want %v", cert.PublicKeyAlgorithm, x509.ECDSA)
	}
	if ecPub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Errorf("PublicKey = %T; want *ecdsa.PublicKey", cert.PublicKey)
	} else if ecPub.Curve != elliptic.P384() {
		t.Errorf("PublicKey curve = %v; want P-384", ecPub.Curve.Params().Name)
	}
	if n := len(cert.Extensions); n != 1 {
		t.Fatalf("got %d extensions; want 1", n)
	}

	// oidExtensionBasicConstraints is the Basic Constraints ID copied
	// from the x509 package.
	oidExtensionBasicConstraints := asn1.ObjectIdentifier{2, 5, 29, 19}

	if id := cert.Extensions[0].Id; !id.Equal(oidExtensionBasicConstraints) {
		t.Errorf("extension ID = %v; want %v", id, oidExtensionBasicConstraints)
	}
}

// TestModifyTLSConfigToAddMetaCert verifies that the wrapped GetCertificate
// appends the meta cert to a copy of the provider's chain without mutating
// the shared *tls.Certificate returned by the underlying provider (issue
// 20352). Cert providers such as autocert cache and return the same
// *tls.Certificate for concurrent handshakes, so appending to its
// Certificate slice in place is both a data race and unbounded growth of
// the served chain.
func TestModifyTLSConfigToAddMetaCert(t *testing.T) {
	s := New(key.NewNode(), t.Logf)

	// Give the shared chain slice spare capacity so that a regression to a
	// plain append (rather than a copy into a freshly allocated slice)
	// writes into the shared backing array. Concurrent goroutines doing so
	// is a write-write race caught by the race detector, and the write
	// itself is caught by the backing-array check after wg.Wait below.
	chain := make([][]byte, 1, 2)
	chain[0] = []byte{1, 2, 3}
	shared := &tls.Certificate{
		Certificate: chain,
	}
	c := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return shared, nil
		},
	}
	s.ModifyTLSConfigToAddMetaCert(c)

	var wg sync.WaitGroup
	// The goroutine count and iteration count are arbitrary: correctness is
	// checked deterministically by the assertions below; the concurrency
	// exists only to give the race detector overlapping calls to observe.
	for range 10 {
		wg.Go(func() {
			for range 10 {
				cert, err := c.GetCertificate(&tls.ClientHelloInfo{})
				if err != nil {
					t.Errorf("GetCertificate: %v", err)
					return
				}
				if len(cert.Certificate) != 2 {
					t.Errorf("chain length = %d; want 2", len(cert.Certificate))
					return
				}
				if !bytes.Equal(cert.Certificate[0], []byte{1, 2, 3}) {
					t.Errorf("chain[0] = %v; want provider's leaf cert %v", cert.Certificate[0], []byte{1, 2, 3})
					return
				}
				if !bytes.Equal(cert.Certificate[1], s.MetaCert()) {
					t.Errorf("chain[1] = %v; want meta cert", cert.Certificate[1])
					return
				}
			}
		})
	}
	wg.Wait()

	if len(shared.Certificate) != 1 {
		t.Errorf("shared cert chain length = %d; want 1 (must not be mutated)", len(shared.Certificate))
	}
	if got := chain[:cap(chain)][1]; got != nil {
		t.Errorf("shared cert backing array was written: %v", got)
	}
}

func TestServerDupClients(t *testing.T) {
	serverPriv := key.NewNode()
	var s *Server

	clientPriv := key.NewNode()
	clientPub := clientPriv.Public()

	var c1, c2, c3 *sclient
	var clientName map[*sclient]string

	// run starts a new test case and resets clients back to their zero values.
	run := func(name string, dupPolicy dupPolicy, f func(t *testing.T)) {
		s = New(serverPriv, t.Logf)
		s.dupPolicy = dupPolicy
		c1 = &sclient{key: clientPub, logf: logger.WithPrefix(t.Logf, "c1: ")}
		c2 = &sclient{key: clientPub, logf: logger.WithPrefix(t.Logf, "c2: ")}
		c3 = &sclient{key: clientPub, logf: logger.WithPrefix(t.Logf, "c3: ")}
		clientName = map[*sclient]string{
			c1: "c1",
			c2: "c2",
			c3: "c3",
		}
		t.Run(name, f)
	}
	runBothWays := func(name string, f func(t *testing.T)) {
		run(name+"_disablefighters", disableFighters, f)
		run(name+"_lastwriteractive", lastWriterIsActive, f)
	}
	wantSingleClient := func(t *testing.T, want *sclient) {
		t.Helper()
		got, ok := s.clients.Load(want.key)
		if !ok {
			t.Error("no clients for key")
			return
		}
		if got.dup != nil {
			t.Errorf("unexpected dup set for single client")
		}
		cur := got.activeClient.Load()
		if cur != want {
			t.Errorf("active client = %q; want %q", clientName[cur], clientName[want])
		}
		if cur != nil {
			if cur.isDup.Load() {
				t.Errorf("unexpected isDup on singleClient")
			}
			if cur.isDisabled.Load() {
				t.Errorf("unexpected isDisabled on singleClient")
			}
		}
	}
	wantNoClient := func(t *testing.T) {
		t.Helper()
		_, ok := s.clients.Load(clientPub)
		if !ok {
			// Good
			return
		}
		t.Errorf("got client; want empty")
	}
	wantDupSet := func(t *testing.T) *dupClientSet {
		t.Helper()
		cs, ok := s.clients.Load(clientPub)
		if !ok {
			t.Fatal("no set for key; want dup set")
			return nil
		}
		if cs.dup != nil {
			return cs.dup
		}
		t.Fatalf("no dup set for key; want dup set")
		return nil
	}
	wantActive := func(t *testing.T, want *sclient) {
		t.Helper()
		set, ok := s.clients.Load(clientPub)
		if !ok {
			t.Error("no set for key")
			return
		}
		got := set.activeClient.Load()
		if got != want {
			t.Errorf("active client = %q; want %q", clientName[got], clientName[want])
		}
	}
	checkDup := func(t *testing.T, c *sclient, want bool) {
		t.Helper()
		if got := c.isDup.Load(); got != want {
			t.Errorf("client %q isDup = %v; want %v", clientName[c], got, want)
		}
	}
	checkDisabled := func(t *testing.T, c *sclient, want bool) {
		t.Helper()
		if got := c.isDisabled.Load(); got != want {
			t.Errorf("client %q isDisabled = %v; want %v", clientName[c], got, want)
		}
	}
	wantDupConns := func(t *testing.T, want int) {
		t.Helper()
		if got := s.dupClientConns.Value(); got != int64(want) {
			t.Errorf("dupClientConns = %v; want %v", got, want)
		}
	}
	wantDupKeys := func(t *testing.T, want int) {
		t.Helper()
		if got := s.dupClientKeys.Value(); got != int64(want) {
			t.Errorf("dupClientKeys = %v; want %v", got, want)
		}
	}

	// Common case: a single client comes and goes, with no dups.
	runBothWays("one_comes_and_goes", func(t *testing.T) {
		wantNoClient(t)
		s.registerClient(c1)
		wantSingleClient(t, c1)
		s.unregisterClient(c1)
		wantNoClient(t)
	})

	// A still somewhat common case: a single client was
	// connected and then their wifi dies or laptop closes
	// or they switch networks and connect from a
	// different network. They have two connections but
	// it's not very bad. Only their new one is
	// active. The last one, being dead, doesn't send and
	// thus the new one doesn't get disabled.
	runBothWays("small_overlap_replacement", func(t *testing.T) {
		wantNoClient(t)
		s.registerClient(c1)
		wantSingleClient(t, c1)
		wantActive(t, c1)
		wantDupKeys(t, 0)
		wantDupKeys(t, 0)

		s.registerClient(c2) // wifi dies; c2 replacement connects
		wantDupSet(t)
		wantDupConns(t, 2)
		wantDupKeys(t, 1)
		checkDup(t, c1, true)
		checkDup(t, c2, true)
		checkDisabled(t, c1, false)
		checkDisabled(t, c2, false)
		wantActive(t, c2) // sends go to the replacement

		s.unregisterClient(c1) // c1 finally times out
		wantSingleClient(t, c2)
		checkDup(t, c2, false) // c2 is longer a dup
		wantActive(t, c2)
		wantDupConns(t, 0)
		wantDupKeys(t, 0)
	})

	// Key cloning situation with concurrent clients, both trying
	// to write.
	run("concurrent_dups_get_disabled", disableFighters, func(t *testing.T) {
		wantNoClient(t)
		s.registerClient(c1)
		wantSingleClient(t, c1)
		wantActive(t, c1)
		s.registerClient(c2)
		wantDupSet(t)
		wantDupKeys(t, 1)
		wantDupConns(t, 2)
		wantActive(t, c2)
		checkDup(t, c1, true)
		checkDup(t, c2, true)
		checkDisabled(t, c1, false)
		checkDisabled(t, c2, false)

		s.noteClientActivity(c2)
		checkDisabled(t, c1, false)
		checkDisabled(t, c2, false)
		s.noteClientActivity(c1)
		checkDisabled(t, c1, true)
		checkDisabled(t, c2, true)
		wantActive(t, nil)

		s.registerClient(c3)
		wantActive(t, c3)
		checkDisabled(t, c3, false)
		wantDupKeys(t, 1)
		wantDupConns(t, 3)

		s.unregisterClient(c3)
		wantActive(t, nil)
		wantDupKeys(t, 1)
		wantDupConns(t, 2)

		s.unregisterClient(c2)
		wantSingleClient(t, c1)
		wantDupKeys(t, 0)
		wantDupConns(t, 0)
	})

	// Key cloning with an A->B->C->A series instead.
	run("concurrent_dups_three_parties", disableFighters, func(t *testing.T) {
		wantNoClient(t)
		s.registerClient(c1)
		s.registerClient(c2)
		s.registerClient(c3)
		s.noteClientActivity(c1)
		checkDisabled(t, c1, true)
		checkDisabled(t, c2, true)
		checkDisabled(t, c3, true)
		wantActive(t, nil)
	})

	run("activity_promotes_primary_when_nil", disableFighters, func(t *testing.T) {
		wantNoClient(t)

		// Last registered client is the active one...
		s.registerClient(c1)
		wantActive(t, c1)
		s.registerClient(c2)
		wantActive(t, c2)
		s.registerClient(c3)
		s.noteClientActivity(c2)
		wantActive(t, c3)

		// But if the last one goes away, the one with the
		// most recent activity wins.
		s.unregisterClient(c3)
		wantActive(t, c2)
	})

	run("concurrent_dups_three_parties_last_writer", lastWriterIsActive, func(t *testing.T) {
		wantNoClient(t)

		s.registerClient(c1)
		wantActive(t, c1)
		s.registerClient(c2)
		wantActive(t, c2)

		s.noteClientActivity(c1)
		checkDisabled(t, c1, false)
		checkDisabled(t, c2, false)
		wantActive(t, c1)

		s.noteClientActivity(c2)
		checkDisabled(t, c1, false)
		checkDisabled(t, c2, false)
		wantActive(t, c2)

		s.unregisterClient(c2)
		checkDisabled(t, c1, false)
		wantActive(t, c1)
	})
}

// TestServerDupClientSendHistoryBounded verifies that a dup client set's
// sendHistory does not grow without bound when two connections sharing a
// key take turns sending frames. See the sendHistory field comment.
func TestServerDupClientSendHistoryBounded(t *testing.T) {
	clientPub := key.NewNode().Public()

	newClient := func(name string) *sclient {
		return &sclient{key: clientPub, logf: logger.WithPrefix(t.Logf, name+": ")}
	}

	t.Run("last_writer_active", func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		s.dupPolicy = lastWriterIsActive
		c1, c2 := newClient("c1"), newClient("c2")
		s.registerClient(c1)
		s.registerClient(c2)

		cs, _ := s.clients.Load(clientPub)
		dup := cs.dup
		if dup == nil {
			t.Fatal("no dup set")
		}
		for range 5000 {
			s.noteClientActivity(c1)
			s.noteClientActivity(c2)
		}
		if got := len(dup.sendHistory); got > len(dup.set) {
			t.Fatalf("sendHistory len = %d; want <= %d (set size)", got, len(dup.set))
		}
		// The clients must remain active and undisabled, and the last
		// one to send is the active one.
		if c1.isDisabled.Load() || c2.isDisabled.Load() {
			t.Fatal("client disabled under lastWriterIsActive; want none disabled")
		}
		if got := cs.activeClient.Load(); got != c2 {
			t.Fatalf("active client = %p; want c2 %p", got, c2)
		}

		// When the active connection drops, the surviving one must
		// still be picked up from the recorded history.
		s.unregisterClient(c2)
		if got, _ := s.clients.Load(clientPub); got.activeClient.Load() != c1 {
			t.Fatalf("after dropping c2, active = %p; want c1 %p", got.activeClient.Load(), c1)
		}
	})

	t.Run("disable_fighters", func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		s.dupPolicy = disableFighters
		c1, c2 := newClient("c1"), newClient("c2")
		s.registerClient(c1)
		s.registerClient(c2)

		cs, _ := s.clients.Load(clientPub)
		dup := cs.dup
		if dup == nil {
			t.Fatal("no dup set")
		}
		for range 5000 {
			s.noteClientActivity(c1)
			s.noteClientActivity(c2)
		}
		if got := len(dup.sendHistory); got > len(dup.set) {
			t.Fatalf("sendHistory len = %d; want <= %d (set size)", got, len(dup.set))
		}
		// Fighting connections must be disabled.
		if !c1.isDisabled.Load() || !c2.isDisabled.Load() {
			t.Fatal("fighting clients not disabled; want both disabled")
		}
	})
}

func TestLimiter(t *testing.T) {
	rl := rate.NewLimiter(rate.Every(time.Minute), 100)
	for i := range 200 {
		r := rl.Reserve()
		d := r.Delay()
		t.Logf("i=%d, allow=%v, d=%v", i, r.OK(), d)
	}
}

// BenchmarkConcurrentStreams exercises mutex contention on a
// single Server instance with multiple concurrent client flows.
func BenchmarkConcurrentStreams(b *testing.B) {
	serverPrivateKey := key.NewNode()
	s := New(serverPrivateKey, logger.Discard)
	defer s.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}

	ctx := b.Context()

	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			connIn, err := ln.Accept()
			if err != nil {
				return
			}
			brwServer := bufio.NewReadWriter(bufio.NewReader(connIn), bufio.NewWriter(connIn))
			go s.Accept(ctx, connIn, brwServer, "test-client")
		}
	}()

	newClient := func(t testing.TB) *derp.Client {
		t.Helper()
		connOut, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		t.Cleanup(func() { connOut.Close() })

		k := key.NewNode()

		brw := bufio.NewReadWriter(bufio.NewReader(connOut), bufio.NewWriter(connOut))
		client, err := derp.NewClient(k, connOut, brw, logger.Discard)
		if err != nil {
			b.Fatalf("client: %v", err)
		}
		return client
	}

	b.RunParallel(func(pb *testing.PB) {
		c1, c2 := newClient(b), newClient(b)
		const packetSize = 100
		msg := make([]byte, packetSize)
		for pb.Next() {
			if err := c1.Send(c2.PublicKey(), msg); err != nil {
				b.Fatal(err)
			}
			_, err := c2.Recv()
			if err != nil {
				return
			}
		}
	})

	ln.Close()
	<-acceptDone
}

func BenchmarkSendRecv(b *testing.B) {
	for _, size := range []int{10, 100, 1000, 10000} {
		b.Run(fmt.Sprintf("msgsize=%d", size), func(b *testing.B) { benchmarkSendRecvSize(b, size) })
	}
}

func benchmarkSendRecvSize(b *testing.B, packetSize int) {
	serverPrivateKey := key.NewNode()
	s := New(serverPrivateKey, logger.Discard)
	defer s.Close()

	k := key.NewNode()
	clientKey := k.Public()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	connOut, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer connOut.Close()

	connIn, err := ln.Accept()
	if err != nil {
		b.Fatal(err)
	}
	defer connIn.Close()

	brwServer := bufio.NewReadWriter(bufio.NewReader(connIn), bufio.NewWriter(connIn))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Accept(ctx, connIn, brwServer, "test-client")

	brw := bufio.NewReadWriter(bufio.NewReader(connOut), bufio.NewWriter(connOut))
	client, err := derp.NewClient(k, connOut, brw, logger.Discard)
	if err != nil {
		b.Fatalf("client: %v", err)
	}

	go func() {
		for {
			_, err := client.Recv()
			if err != nil {
				return
			}
		}
	}()

	msg := make([]byte, packetSize)
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := client.Send(clientKey, msg); err != nil {
			b.Fatal(err)
		}
	}
}

// writeCountingConn wraps a net.Conn and counts Write calls, which on
// an unwrapped TCP connection is the number of write(2) syscalls.
type writeCountingConn struct {
	net.Conn
	writes atomic.Int64
}

func (c *writeCountingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

// BenchmarkForwardPacket measures a mesh peer forwarding packets into a
// Server with derp.Client.ForwardPacket from many goroutines at once,
// as derper's reader goroutines do for every packet whose destination
// is on another node in the region. An op is complete once the Server
// has read the forwarded frame, so ns/op is end-to-end throughput
// rather than just the caller's cost. writes/op is the number of
// write(2) calls on the mesh connection per forwarded packet; the
// closer to zero, the more frames are being batched per syscall. The
// call-* metrics are percentiles of how long ForwardPacket itself
// takes, which is how long a derper reader goroutine stalls per
// forward.
//
// Packets are spread over several destination clients so that
// delivering them isn't the bottleneck; dstdrops/op reports how many
// the Server still dropped at a destination's queue, which should be
// zero, since a dropped packet skips the delivery work and would make
// a run that drops more look cheaper. allocs/op counts the whole
// process, mesh client and Server, so it's a bound on the forward
// path's own allocations rather than a measure of them.
func BenchmarkForwardPacket(b *testing.B) {
	for _, size := range []int{100, 700, 1300, derp.MaxPacketSize} {
		b.Run(fmt.Sprintf("msgsize=%d", size), func(b *testing.B) { benchmarkForwardPacketSize(b, size) })
	}
}

func benchmarkForwardPacketSize(b *testing.B, packetSize int) {
	env := newForwardTestEnv(b, runtime.GOMAXPROCS(0), false)
	srcKey := key.NewNode().Public()

	msg := make([]byte, packetSize)
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	env.meshConn.writes.Store(0)
	before := env.s.packetsForwardedIn.Value()
	dropsBefore := queueHeadDrops()
	b.ResetTimer()

	// Per-call latency of ForwardPacket as its callers see it, which
	// is how long a derper reader goroutine would stall per forward.
	var latMu sync.Mutex
	var lats []time.Duration
	var next atomic.Int64
	b.RunParallel(func(pb *testing.PB) {
		mine := make([]time.Duration, 0, 1024)
		dstKey := env.dstKeys[int(next.Add(1))%len(env.dstKeys)]
		for pb.Next() {
			t0 := time.Now()
			err := env.mesh.ForwardPacket(srcKey, dstKey, derp.LoanBytes(msg))
			mine = append(mine, time.Since(t0))
			if err != nil {
				b.Error(err)
				return
			}
		}
		latMu.Lock()
		lats = append(lats, mine...)
		latMu.Unlock()
	})

	// The op isn't done until the server has read the frame.
	want := before + int64(b.N)
	deadline := time.Now().Add(30 * time.Second)
	for env.s.packetsForwardedIn.Value() < want {
		if time.Now().After(deadline) {
			b.Fatalf("server read %d of %d forwarded packets", env.s.packetsForwardedIn.Value()-before, b.N)
		}
		time.Sleep(50 * time.Microsecond)
	}
	b.StopTimer()
	b.ReportMetric(float64(env.meshConn.writes.Load())/float64(b.N), "writes/op")
	b.ReportMetric(float64(queueHeadDrops()-dropsBefore)/float64(b.N), "dstdrops/op")
	slices.Sort(lats)
	b.ReportMetric(float64(lats[len(lats)/2]), "call-p50-ns")
	b.ReportMetric(float64(lats[len(lats)*99/100]), "call-p99-ns")
	b.ReportMetric(float64(lats[len(lats)-1]), "call-max-ns")
}

// BenchmarkForwardPacketSerial measures a lone forward: one goroutine
// forwards a packet and blocks until the Server has read it before
// the next, so nothing is ever in flight alongside it and no batching
// is possible. ns/op is the latency from the call to the frame being
// read; call-ns/op is how long the call itself took. The waiter
// blocks on a channel the Server signals, as a derper reader blocks
// on its next read, so the flusher goroutine can run on the same P
// right away rather than after another P steals it.
func BenchmarkForwardPacketSerial(b *testing.B) {
	env := newForwardTestEnv(b, 1, false)
	srcKey := key.NewNode().Public()
	msg := make([]byte, 700)
	read := make(chan struct{}, 1)
	env.s.onForwardedInForTest = func() { read <- struct{}{} }
	env.meshConn.writes.Store(0)
	var callTotal time.Duration
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		t0 := time.Now()
		if err := env.mesh.ForwardPacket(srcKey, env.dstKeys[0], derp.LoanBytes(msg)); err != nil {
			b.Fatal(err)
		}
		callTotal += time.Since(t0)
		<-read
	}
	b.StopTimer()
	b.ReportMetric(float64(callTotal.Nanoseconds())/float64(b.N), "call-ns/op")
	b.ReportMetric(float64(env.meshConn.writes.Load())/float64(b.N), "writes/op")
}

// queueHeadDrops returns the process-wide count of non-disco packets
// the Server dropped from the head of a full destination queue.
func queueHeadDrops() int64 {
	return dropCount(dropReasonQueueHead)
}

// dropCount returns the process-wide count of non-disco packets the
// Server dropped for reason.
func dropCount(reason dropReason) int64 {
	v := packetsDropped.Get(dropReasonKindLabels{Reason: string(reason), Kind: string(packetKindOther)})
	if v == nil {
		return 0
	}
	var n int64
	fmt.Sscan(v.String(), &n)
	return n
}

// errFwd is a PacketForwarder whose ForwardPacket always fails.
type errFwd struct{ err error }

func (f errFwd) String() string { return "errFwd" }
func (f errFwd) ForwardPacket(key.NodePublic, key.NodePublic, derp.LoanedBytes) error {
	return f.err
}

// TestForwardPacketErrorRecordsDrop checks that a packet the mesh
// forwarder fails to accept is counted as dropped with the fwd_error
// reason, rather than vanishing after being counted as forwarded.
func TestForwardPacketErrorRecordsDrop(t *testing.T) {
	s := New(key.NewNode(), logger.Discard)
	defer s.Close()
	if err := s.SetMeshKey(testMeshKey); err != nil {
		t.Fatal(err)
	}
	dst := key.NewNode().Public()
	s.AddPacketForwarder(dst, errFwd{errors.New("peer gone")})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			connIn, err := ln.Accept()
			if err != nil {
				return
			}
			brw := bufio.NewReadWriter(bufio.NewReader(connIn), bufio.NewWriter(connIn))
			go s.Accept(ctx, connIn, brw, connIn.RemoteAddr().String())
		}
	}()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	brw := bufio.NewReadWriter(bufio.NewReader(nc), bufio.NewWriter(nc))
	c, err := derp.NewClient(key.NewNode(), nc, brw, logger.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Recv(); err != nil { // ServerInfo: registered
		t.Fatal(err)
	}

	drops0, fwdOut0 := dropCount(dropReasonForwardError), s.packetsForwardedOut.Value()
	const n = 5
	for range n {
		if err := c.Send(dst, []byte("to a dead peer")); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for s.packetsForwardedOut.Value() < fwdOut0+n {
		if time.Now().After(deadline) {
			t.Fatalf("server forwarded %d of %d packets", s.packetsForwardedOut.Value()-fwdOut0, n)
		}
		time.Sleep(time.Millisecond)
	}
	if got := dropCount(dropReasonForwardError) - drops0; got != n {
		t.Errorf("fwd_error drops = %d; want %d", got, n)
	}
}

// forwardTestEnv is a Server with a mesh peer connected to it, as a
// derper in a meshed region has, and destination clients for the mesh
// peer to forward packets to.
type forwardTestEnv struct {
	s        *Server
	mesh     *derp.Client             // connected with the mesh key
	meshConn *writeCountingConn       // mesh's connection to s
	dsts     []*derp.Client           // ordinary clients
	dstKeys  []key.NodePublic         // their keys
	dstRecv  chan derp.ReceivedPacket // packets the dsts received, with payloads cloned, if deliver was set
}

// newForwardTestEnv starts a Server and connects a mesh client and
// numDsts destination clients to it. Every client's incoming frames
// are drained; if deliver is set, packets the destinations receive are
// also copied onto dstRecv. The mesh client's connection counts its
// writes.
func newForwardTestEnv(tb testing.TB, numDsts int, deliver bool) *forwardTestEnv {
	tb.Helper()
	s := New(key.NewNode(), logger.Discard)
	tb.Cleanup(func() { s.Close() })
	if err := s.SetMeshKey(testMeshKey); err != nil {
		tb.Fatal(err)
	}
	// This exercises the mesh path, not the destination's overload
	// policy: a burst of forwards arrives at the server faster than
	// one destination's writer drains, and with the default depth
	// of 32 the server would drop the oldest queued packets.
	s.perClientSendQueueDepth = 4096

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { ln.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	tb.Cleanup(cancel)
	go func() {
		for {
			connIn, err := ln.Accept()
			if err != nil {
				return
			}
			brw := bufio.NewReadWriter(bufio.NewReader(connIn), bufio.NewWriter(connIn))
			go s.Accept(ctx, connIn, brw, connIn.RemoteAddr().String())
		}
	}()

	env := &forwardTestEnv{s: s}
	if deliver {
		env.dstRecv = make(chan derp.ReceivedPacket, 1024)
	}
	dial := func(opts ...derp.ClientOpt) (*derp.Client, *writeCountingConn) {
		tb.Helper()
		nc, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			tb.Fatal(err)
		}
		tb.Cleanup(func() { nc.Close() })
		cc := &writeCountingConn{Conn: nc}
		brw := bufio.NewReadWriter(bufio.NewReader(cc), bufio.NewWriter(cc))
		c, err := derp.NewClient(key.NewNode(), cc, brw, logger.Discard, opts...)
		if err != nil {
			tb.Fatal(err)
		}
		// The server sends ServerInfo only after registering the
		// client, so once it arrives the client can be a
		// destination; before that, packets for it would be dropped
		// as unknown and provoke peer gone frames to the sender.
		m, err := c.Recv()
		if err != nil {
			tb.Fatal(err)
		}
		if _, ok := m.(derp.ServerInfoMessage); !ok {
			tb.Fatalf("first message is %T; want ServerInfoMessage", m)
		}
		// Drain whatever the server sends (keepalives, peer gone
		// frames, packets) so its writer to this client never
		// stalls, delivering packets if asked.
		go func() {
			for {
				m, err := c.Recv()
				if err != nil {
					return
				}
				if p, ok := m.(derp.ReceivedPacket); ok && env.dstRecv != nil {
					p.Data = bytes.Clone(p.Data)
					env.dstRecv <- p
				}
			}
		}()
		return c, cc
	}

	meshKey, err := key.ParseDERPMesh(testMeshKey)
	if err != nil {
		tb.Fatal(err)
	}
	env.mesh, env.meshConn = dial(derp.MeshKey(meshKey))
	for range numDsts {
		c, _ := dial()
		env.dsts = append(env.dsts, c)
		env.dstKeys = append(env.dstKeys, c.PublicKey())
	}
	return env
}

// TestForwardPacketViaMesh checks that packets a mesh peer forwards
// with derp.Client.ForwardPacket, from many goroutines at once, all
// reach the destination client intact and attributed to their source,
// without any later call on the mesh client to flush them.
func TestForwardPacketViaMesh(t *testing.T) {
	env := newForwardTestEnv(t, 1, true)
	dstKey := env.dstKeys[0]
	srcKey := key.NewNode().Public()

	const n = 500
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A payload bigger than the destination's disco
			// sniffing could mistake, varying per packet.
			payload := binary.BigEndian.AppendUint32(bytes.Repeat([]byte{0xAB}, 100), uint32(i))
			if err := env.mesh.ForwardPacket(srcKey, dstKey, derp.LoanBytes(payload)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	seen := make([]bool, n)
	timeout := time.After(10 * time.Second)
	for got := 0; got < n; got++ {
		select {
		case p := <-env.dstRecv:
			if p.Source != srcKey {
				t.Fatalf("packet from %v; want %v", p.Source.ShortString(), srcKey.ShortString())
			}
			if len(p.Data) != 104 {
				t.Fatalf("payload len %d; want 104", len(p.Data))
			}
			i := binary.BigEndian.Uint32(p.Data[100:])
			if int(i) >= n || seen[i] {
				t.Fatalf("bad or duplicate packet index %d", i)
			}
			seen[i] = true
		case <-timeout:
			t.Fatalf("received %d of %d forwarded packets; server drops by reason: %s", got, n, dropsByReason())
		}
	}
	t.Logf("%d packets forwarded in %d writes on the mesh connection", n, env.meshConn.writes.Load())
}

// dropsByReason returns the process-wide derp_packets_dropped counters
// for non-disco packets, for test diagnostics.
func dropsByReason() string {
	var sb strings.Builder
	for _, r := range []dropReason{dropReasonUnknownDest, dropReasonUnknownDestOnFwd, dropReasonGoneDisconnected, dropReasonQueueHead, dropReasonQueueTail, dropReasonWriteError, dropReasonDupClient} {
		if v := packetsDropped.Get(dropReasonKindLabels{Reason: string(r), Kind: string(packetKindOther)}); v != nil {
			fmt.Fprintf(&sb, "%s=%s ", r, v.String())
		}
	}
	return sb.String()
}

func TestParseSSOutput(t *testing.T) {
	contents, err := os.ReadFile("testdata/example_ss.txt")
	if err != nil {
		t.Errorf("os.ReadFile(example_ss.txt) failed: %v", err)
	}
	seen := parseSSOutput(string(contents))
	if len(seen) == 0 {
		t.Errorf("parseSSOutput expected non-empty map")
	}
}

// Issue 7948: ss prints IPv4 peers of a dual-stack listener as IPv4-mapped
// IPv6 addresses, but Server.keyOfAddr is keyed by plain IPv4 addresses.
func TestParseSSOutputIPv4Mapped(t *testing.T) {
	const out = `ESTAB 0 0 [::ffff:192.0.2.1]:https [::ffff:192.0.2.2]:15727
	 cubic bytes_sent:10 bytes_received:20
ESTAB 0 0 [2001:db8::1]:https [2001:db8::2]:15728
	 cubic bytes_sent:30 bytes_received:40
`
	got := parseSSOutput(out)
	want := map[netip.AddrPort]BytesSentRecv{
		netip.MustParseAddrPort("192.0.2.2:15727"):     {Sent: 10, Recv: 20},
		netip.MustParseAddrPort("[2001:db8::2]:15728"): {Sent: 30, Recv: 40},
	}
	if !maps.Equal(got, want) {
		t.Errorf("parseSSOutput = %v; want %v", got, want)
	}
}

func TestServeDebugTrafficUniqueSenders(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	clientKey := key.NewNode().Public()
	c := &sclient{
		key:               clientKey,
		s:                 s,
		logf:              logger.Discard,
		senderCardinality: hyperloglog.New(),
	}

	for range 5 {
		c.senderCardinality.Insert(key.NewNode().Public().AppendTo(nil))
	}

	s.mu.Lock()
	cs := &clientSet{}
	cs.activeClient.Store(c)
	s.clients.Store(clientKey, cs)
	s.mu.Unlock()

	estimate := c.EstimatedUniqueSenders()
	t.Logf("Estimated unique senders: %d", estimate)
	if estimate < 4 || estimate > 6 {
		t.Errorf("EstimatedUniqueSenders() = %d, want ~5 (4-6 range)", estimate)
	}
}

func TestGetPerClientSendQueueDepth(t *testing.T) {
	c := qt.New(t)
	envKey := "TS_DEBUG_DERP_PER_CLIENT_SEND_QUEUE_DEPTH"

	testCases := []struct {
		envVal string
		want   int
	}{
		// Empty case, envknob treats empty as missing also.
		{
			"", defaultPerClientSendQueueDepth,
		},
		{
			"64", 64,
		},
		// Zero and negative values are treated as unset.
		{
			"0", defaultPerClientSendQueueDepth,
		},
		{
			"-5", defaultPerClientSendQueueDepth,
		},
	}

	for _, tc := range testCases {
		t.Run(cmp.Or(tc.envVal, "empty"), func(t *testing.T) {
			t.Setenv(envKey, tc.envVal)
			val := getPerClientSendQueueDepth()
			c.Assert(val, qt.Equals, tc.want)
		})
	}
}

func TestSenderCardinality(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	c := &sclient{
		key:  key.NewNode().Public(),
		s:    s,
		logf: logger.WithPrefix(t.Logf, "test client: "),
	}

	if got := c.EstimatedUniqueSenders(); got != 0 {
		t.Errorf("EstimatedUniqueSenders() before init = %d, want 0", got)
	}

	c.senderCardinality = hyperloglog.New()

	if got := c.EstimatedUniqueSenders(); got != 0 {
		t.Errorf("EstimatedUniqueSenders() with no senders = %d, want 0", got)
	}

	senders := make([]key.NodePublic, 10)
	for i := range senders {
		senders[i] = key.NewNode().Public()
		c.senderCardinality.Insert(senders[i].AppendTo(nil))
	}

	estimate := c.EstimatedUniqueSenders()
	t.Logf("Estimated unique senders after 10 inserts: %d", estimate)

	if estimate < 8 || estimate > 12 {
		t.Errorf("EstimatedUniqueSenders() = %d, want ~10 (8-12 range)", estimate)
	}

	for i := range 5 {
		c.senderCardinality.Insert(senders[i].AppendTo(nil))
	}

	estimate2 := c.EstimatedUniqueSenders()
	t.Logf("Estimated unique senders after duplicates: %d", estimate2)

	if estimate2 < 8 || estimate2 > 12 {
		t.Errorf("EstimatedUniqueSenders() after duplicates = %d, want ~10 (8-12 range)", estimate2)
	}
}

func TestSenderCardinality100(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	c := &sclient{
		key:               key.NewNode().Public(),
		s:                 s,
		logf:              logger.WithPrefix(t.Logf, "test client: "),
		senderCardinality: hyperloglog.New(),
	}

	numSenders := 100
	for range numSenders {
		c.senderCardinality.Insert(key.NewNode().Public().AppendTo(nil))
	}

	estimate := c.EstimatedUniqueSenders()
	t.Logf("Estimated unique senders for 100 actual senders: %d", estimate)

	if estimate < 85 || estimate > 115 {
		t.Errorf("EstimatedUniqueSenders() = %d, want ~100 (85-115 range)", estimate)
	}
}

func TestSenderCardinalityTracking(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	c := &sclient{
		key:               key.NewNode().Public(),
		s:                 s,
		logf:              logger.WithPrefix(t.Logf, "test client: "),
		senderCardinality: hyperloglog.New(),
	}

	zeroKey := key.NodePublic{}
	if zeroKey != (key.NodePublic{}) {
		c.senderCardinality.Insert(zeroKey.AppendTo(nil))
	}

	if estimate := c.EstimatedUniqueSenders(); estimate != 0 {
		t.Errorf("EstimatedUniqueSenders() after zero key = %d, want 0", estimate)
	}

	sender1 := key.NewNode().Public()
	sender2 := key.NewNode().Public()

	if sender1 != (key.NodePublic{}) {
		c.senderCardinality.Insert(sender1.AppendTo(nil))
	}
	if sender2 != (key.NodePublic{}) {
		c.senderCardinality.Insert(sender2.AppendTo(nil))
	}

	estimate := c.EstimatedUniqueSenders()
	t.Logf("Estimated unique senders after 2 senders: %d", estimate)

	if estimate < 1 || estimate > 3 {
		t.Errorf("EstimatedUniqueSenders() = %d, want ~2 (1-3 range)", estimate)
	}
}

func BenchmarkHyperLogLogInsert(b *testing.B) {
	hll := hyperloglog.New()
	sender := key.NewNode().Public()
	senderBytes := sender.AppendTo(nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hll.Insert(senderBytes)
	}
}

func BenchmarkHyperLogLogInsertUnique(b *testing.B) {
	hll := hyperloglog.New()

	b.ResetTimer()

	buf := make([]byte, 32)
	for i := 0; i < b.N; i++ {
		binary.LittleEndian.PutUint64(buf, uint64(i))
		hll.Insert(buf)
	}
}

func BenchmarkHyperLogLogEstimate(b *testing.B) {
	hll := hyperloglog.New()

	for range 100 {
		hll.Insert(key.NewNode().Public().AppendTo(nil))
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = hll.Estimate()
	}
}

func TestPerClientRateLimit(t *testing.T) {
	t.Run("throttled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			s := New(key.NewNode(), logger.Discard)
			defer s.Close()

			c := &sclient{
				ctx: ctx,
				s:   s,
			}
			lim := rate.NewLimiter(rate.Limit(minRateLimitTokenBucketSize), minRateLimitTokenBucketSize)
			c.recvLim.Store(lim)
			wantTokens := func(t *testing.T, wantTokens float64) {
				t.Helper()
				if lim.Tokens() != wantTokens {
					t.Fatalf("want tokens: %v got: %v", wantTokens, lim.Tokens())
				}
			}

			// First call within burst should not block.
			c.rateLimit(minRateLimitTokenBucketSize)

			wantTokens(t, 0)

			// Next call exceeds burst, should block until tokens replenish.
			done := make(chan error, 1)
			go func() {
				done <- c.rateLimit(minRateLimitTokenBucketSize)
			}()

			// After settling, the goroutine should be blocked (no result yet).
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("rateLimit should have blocked, but returned: %v", err)
			default:
			}

			// Advance time by 1 second, the goroutine should be unblocked
			time.Sleep(1 * time.Second)
			synctest.Wait()

			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("rateLimit after time advance: %v", err)
				}
			default:
				t.Fatal("rateLimit should have unblocked after 1s")
			}

			wantTokens(t, 0)

			// The second rateLimit call had to wait
			if got := s.rateLimitPerClientWaited.Value(); got != 1 {
				t.Fatalf("rateLimitPerClientWaited = %d, want 1", got)
			}
		})
	})

	t.Run("context_canceled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())

			s := New(key.NewNode(), logger.Discard)
			defer s.Close()

			c := &sclient{
				ctx: ctx,
				s:   s,
			}
			lim := rate.NewLimiter(rate.Limit(minRateLimitTokenBucketSize), minRateLimitTokenBucketSize)
			c.recvLim.Store(lim)

			// Exhaust burst.
			if err := c.rateLimit(minRateLimitTokenBucketSize); err != nil {
				t.Fatalf("rateLimit: %v", err)
			}

			done := make(chan error, 1)
			go func() {
				done <- c.rateLimit(minRateLimitTokenBucketSize)
			}()
			synctest.Wait()

			// Cancel the context; the blocked rateLimit should return an error.
			cancel()
			synctest.Wait()

			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected error from canceled context")
				}
			default:
				t.Fatal("rateLimit should have returned after context cancelation")
			}
		})
	})

	t.Run("mesh_peer_exempt", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		// Mesh peers have nil recvLim, so rate limiting is a no-op.
		c := &sclient{
			ctx:     ctx,
			canMesh: true,
		}

		if err := c.rateLimit(1000); err != nil {
			t.Fatalf("mesh peer rateLimit should be no-op: %v", err)
		}
	})

	t.Run("zero_config_no_limiter", func(t *testing.T) {
		s := New(key.NewNode(), logger.Discard)
		defer s.Close()
		if !reflect.DeepEqual(s.rateConfig, RateConfig{}) {
			t.Errorf("expected zero rate limit, got %+v", s.rateConfig)
		}
	})
}

// BenchmarkRateLimit measures the per-frame cost of [sclient.rateLimit], which
// is called on every received DERP frame.
func BenchmarkRateLimit(b *testing.B) {
	const frameSize = 1000
	b.Run("no_limiter", func(b *testing.B) {
		// Rate limiting disabled, mesh peer, or exempt address.
		c := &sclient{ctx: context.Background()}
		b.ReportAllocs()
		for b.Loop() {
			if err := c.rateLimit(frameSize); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("limiter_no_wait", func(b *testing.B) {
		s := New(key.NewNode(), logger.Discard)
		defer s.Close()
		c := &sclient{ctx: context.Background(), s: s}
		c.recvLim.Store(rate.NewLimiter(rate.Inf, minRateLimitTokenBucketSize))
		b.ReportAllocs()
		for b.Loop() {
			if err := c.rateLimit(frameSize); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// zeroTimer returns a timer that fires immediately.
func zeroTimer(_ time.Duration) (<-chan time.Time, func() bool) {
	t := time.NewTimer(0)
	return t.C, t.Stop
}

// neverTimer returns a timer that never fires.
func neverTimer(_ time.Duration) (<-chan time.Time, func() bool) {
	return make(chan time.Time), func() bool { return false }
}

func TestRateLimitWait(t *testing.T) {
	ctx := context.Background()

	t.Run("no_wait", func(t *testing.T) {
		lim := rate.NewLimiter(10, 10)
		waited, err := rateLimitWait(ctx, lim, 5, time.Now(), zeroTimer)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if waited != 0 {
			t.Fatalf("waited = %v, want 0", waited)
		}
	})

	t.Run("wait_for_tokens", func(t *testing.T) {
		lim := rate.NewLimiter(10, 10)
		now := time.Now()
		waited, err := rateLimitWait(ctx, lim, 10, now, zeroTimer) // exhaust all tokens
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if waited != 0 {
			t.Fatalf("waited = %v, want 0", waited)
		}
		waited, err = rateLimitWait(ctx, lim, 10, now, zeroTimer)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if waited == 0 {
			t.Fatal("waited = 0, want > 0")
		}
	})

	t.Run("context_canceled", func(t *testing.T) {
		lim := rate.NewLimiter(10, 10)
		now := time.Now()
		_, err := rateLimitWait(ctx, lim, 10, now, zeroTimer) // exhaust all tokens
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		canceled, cancel := context.WithCancel(ctx) // cancel context so the select picks ctx.Done()
		cancel()
		waited, err := rateLimitWait(canceled, lim, 10, now, neverTimer) // neverTimer to only unblock via context
		if err == nil {
			t.Fatal("expected error from canceled context")
		}
		if waited != 0 {
			t.Fatalf("waited = %v, want 0", waited)
		}
	})

	t.Run("n_exceeds_burst", func(t *testing.T) {
		lim := rate.NewLimiter(10, 5)
		waited, err := rateLimitWait(ctx, lim, 10, time.Now(), zeroTimer)
		if err == nil {
			t.Fatal("expected error when n > burst")
		}
		if waited != 0 {
			t.Fatalf("waited = %v, want 0", waited)
		}
	})
}

func verifyLimiter(t *testing.T, lim *rate.Limiter, wantRateConfig RateConfig) {
	t.Helper()
	if got := lim.Limit(); got != rate.Limit(wantRateConfig.PerClientRateLimitBytesPerSec) {
		t.Errorf("client rate limit = %v; want %d", got, wantRateConfig.PerClientRateLimitBytesPerSec)
	}
	if got := lim.Burst(); got != int(wantRateConfig.PerClientRateBurstBytes) {
		t.Errorf("client burst = %v; want %d", got, wantRateConfig.PerClientRateBurstBytes)
	}
}

func TestUpdateRateLimits(t *testing.T) {
	const (
		testClientBurst1 = minRateLimitTokenBucketSize + 1
		testClientRate1  = minRateLimitTokenBucketSize + 2
		testClientBurst2 = minRateLimitTokenBucketSize + 3
		testClientRate2  = minRateLimitTokenBucketSize + 4
	)

	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	// Create a non-mesh client with no initial limiter.
	clientKey := key.NewNode().Public()
	c := &sclient{
		key:     clientKey,
		s:       s,
		logf:    logger.Discard,
		canMesh: false,
	}
	cs := &clientSet{}
	cs.activeClient.Store(c)

	s.mu.Lock()
	s.clients.Store(clientKey, cs)
	s.mu.Unlock()

	rc := RateConfig{
		PerClientRateLimitBytesPerSec: testClientRate1,
		PerClientRateBurstBytes:       testClientBurst1,
	}
	s.UpdateRateLimits(rc)

	lim := c.recvLim.Load()
	if lim == nil {
		t.Fatal("expected non-nil limiter after update")
	}
	verifyLimiter(t, lim, rc)

	// Verify server fields updated.
	s.mu.Lock()
	if !reflect.DeepEqual(s.rateConfig, rc) {
		t.Errorf("s.rateConfig = %+v; want %+v", s.rateConfig, rc)
	}
	s.mu.Unlock()

	// Update again with different nonzero values.
	rc = RateConfig{
		PerClientRateLimitBytesPerSec: testClientRate2,
		PerClientRateBurstBytes:       testClientBurst2,
	}
	s.UpdateRateLimits(rc)
	lim = c.recvLim.Load()
	if lim == nil {
		t.Fatal("expected non-nil limiter")
	}
	verifyLimiter(t, lim, rc)

	// Disable rate limiting (set to 0).
	s.UpdateRateLimits(RateConfig{})

	if got := c.recvLim.Load(); got != nil {
		t.Errorf("expected nil limiter after disable, got limit=%v", got.Limit())
	}

	// Mesh peer should always have nil limiter regardless of update.
	meshKey := key.NewNode().Public()
	meshClient := &sclient{
		key:     meshKey,
		s:       s,
		logf:    logger.Discard,
		canMesh: true,
	}
	meshCS := &clientSet{}
	meshCS.activeClient.Store(meshClient)

	s.mu.Lock()
	s.clients.Store(meshKey, meshCS)
	s.mu.Unlock()

	rc = RateConfig{
		PerClientRateLimitBytesPerSec: testClientRate2,
		PerClientRateBurstBytes:       testClientBurst2,
	}
	s.UpdateRateLimits(rc)

	if got := meshClient.recvLim.Load(); got != nil {
		t.Errorf("mesh peer should have nil limiter, got limit=%v", got.Limit())
	}
	// Non-mesh client should be updated.
	lim = c.recvLim.Load()
	if lim == nil {
		t.Fatal("expected non-nil limiter for non-mesh client")
	}
	verifyLimiter(t, lim, rc)

	// Verify dup clients are also updated.
	dupKey := key.NewNode().Public()
	d1 := &sclient{key: dupKey, s: s, logf: logger.Discard}
	d2 := &sclient{key: dupKey, s: s, logf: logger.Discard}
	dupCS := &clientSet{}
	dupCS.activeClient.Store(d1)
	dupCS.dup = &dupClientSet{set: set.Of(d1, d2)}
	s.mu.Lock()
	s.clients.Store(dupKey, dupCS)
	s.mu.Unlock()

	rc = RateConfig{
		PerClientRateLimitBytesPerSec: testClientRate1,
		PerClientRateBurstBytes:       testClientBurst1,
	}
	s.UpdateRateLimits(rc)
	for i, d := range []*sclient{d1, d2} {
		dl := d.recvLim.Load()
		if dl == nil {
			t.Fatalf("dup client %d: expected non-nil limiter", i)
		}
		verifyLimiter(t, dl, rc)
	}
}

func TestRateLimitExemptAddrs(t *testing.T) {
	const (
		testRate  = minRateLimitTokenBucketSize + 1
		testBurst = minRateLimitTokenBucketSize + 2
	)
	wantLimited := func(t *testing.T, name string, c *sclient, limited bool) {
		t.Helper()
		lim := c.recvLim.Load()
		if limited && lim == nil {
			t.Errorf("%s: expected non-nil limiter", name)
		}
		if !limited && lim != nil {
			t.Errorf("%s: expected nil limiter (exempt), got limit=%v", name, lim.Limit())
		}
	}

	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	// Clients registered before any rate config is applied.
	v4 := addDebugTestClient(s, key.NewNode().Public(), "203.0.113.1:1234", derp.ClientInfo{})
	v6 := addDebugTestClient(s, key.NewNode().Public(), "[2001:db8::1]:1234", derp.ClientInfo{})
	mapped := addDebugTestClient(s, key.NewNode().Public(), "[::ffff:203.0.113.2]:1234", derp.ClientInfo{})
	other := addDebugTestClient(s, key.NewNode().Public(), "203.0.113.99:1234", derp.ClientInfo{})

	rc := RateConfig{
		PerClientRateLimitBytesPerSec: testRate,
		PerClientRateBurstBytes:       testBurst,
		ExemptAddrs: []netip.Addr{
			netip.MustParseAddr("203.0.113.1"),
			netip.MustParseAddr("2001:db8::1"),
			netip.MustParseAddr("203.0.113.2"),
			netip.MustParseAddr("::ffff:203.0.113.1"), // dup of 203.0.113.1 once unmapped
			{}, // invalid; ignored
		},
	}
	applied := s.UpdateRateLimits(rc)
	wantApplied := []netip.Addr{
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("203.0.113.2"),
	}
	if !reflect.DeepEqual(applied.ExemptAddrs, wantApplied) {
		t.Errorf("applied.ExemptAddrs = %v; want %v", applied.ExemptAddrs, wantApplied)
	}

	wantLimited(t, "v4", v4, false)
	wantLimited(t, "v6", v6, false)
	wantLimited(t, "v4-mapped", mapped, false)
	wantLimited(t, "other", other, true)
	verifyLimiter(t, other.recvLim.Load(), applied)

	// Exempt rateLimit calls are a no-op.
	v4.ctx = context.Background()
	if err := v4.rateLimit(minRateLimitTokenBucketSize * 10); err != nil {
		t.Fatalf("exempt rateLimit: %v", err)
	}

	// Clients registered after the config is applied honor the exemption.
	lateExempt := addDebugTestClient(s, key.NewNode().Public(), "[2001:db8::1]:5678", derp.ClientInfo{})
	lateOther := addDebugTestClient(s, key.NewNode().Public(), "[2001:db8::2]:5678", derp.ClientInfo{})
	wantLimited(t, "lateExempt", lateExempt, false)
	wantLimited(t, "lateOther", lateOther, true)

	// Removing an address from the exempt list applies the limit to it.
	rc.ExemptAddrs = []netip.Addr{netip.MustParseAddr("2001:db8::1")}
	s.UpdateRateLimits(rc)
	wantLimited(t, "v4", v4, true)
	wantLimited(t, "v6", v6, false)
	wantLimited(t, "v4-mapped", mapped, true)
	wantLimited(t, "lateExempt", lateExempt, false)

	// Disabling rate limiting clears the exempt list and all limiters.
	if got := s.UpdateRateLimits(RateConfig{ExemptAddrs: rc.ExemptAddrs}); !reflect.DeepEqual(got, RateConfig{}) {
		t.Errorf("applied = %+v; want zero", got)
	}
	if s.rateExemptAddrs.Len() != 0 {
		t.Errorf("rateExemptAddrs = %v; want empty", s.rateExemptAddrs)
	}
	for name, c := range map[string]*sclient{"v4": v4, "v6": v6, "other": other, "lateOther": lateOther} {
		wantLimited(t, name, c, false)
	}
}

func TestLoadRateConfig(t *testing.T) {
	for _, tt := range []struct {
		name           string
		json           string
		wantRateConfig RateConfig
	}{
		{"all_set", `{"PerClientRateLimitBytesPerSec": 1, "PerClientRateBurstBytes": 2}`, RateConfig{
			PerClientRateLimitBytesPerSec: 1,
			PerClientRateBurstBytes:       2,
		}},
		{"rate_only", `{"PerClientRateLimitBytesPerSec": 1}`, RateConfig{
			PerClientRateLimitBytesPerSec: 1,
		}},
		{"zeros", `{"PerClientRateLimitBytesPerSec": 0, "PerClientRateBurstBytes": 0}`, RateConfig{}},
		{"exempt_addrs", `{"PerClientRateLimitBytesPerSec": 1, "ExemptAddrs": ["192.0.2.1", "2001:db8::1"]}`, RateConfig{
			PerClientRateLimitBytesPerSec: 1,
			ExemptAddrs:                   []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
		}},
		{"empty_json", `{}`, RateConfig{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "rate.json")
			if err := os.WriteFile(f, []byte(tt.json), 0644); err != nil {
				t.Fatal(err)
			}
			rc, err := LoadRateConfig(f)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(rc, tt.wantRateConfig) {
				t.Errorf("rate config = %v want %v", rc, tt.wantRateConfig)
			}
		})
	}

	for _, tt := range []struct {
		name    string
		path    string
		content string // written to loaded path if non-empty; path used as-is if empty
	}{
		{"empty_path", "", ""},
		{"missing_file", filepath.Join(t.TempDir(), "nonexistent.json"), ""},
		{"invalid_json", "", "not json"},
		{"invalid_exempt_addr", "", `{"ExemptAddrs": ["not-an-ip"]}`},
		{"empty_exempt_addr", "", `{"ExemptAddrs": [""]}`},
		{"exempt_prefix_not_addr", "", `{"ExemptAddrs": ["192.0.2.0/24"]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path
			if tt.content != "" {
				path = filepath.Join(t.TempDir(), "rate.json")
				if err := os.WriteFile(path, []byte(tt.content), 0644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := LoadRateConfig(path)
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestLoadAndApplyRateConfig(t *testing.T) {
	writeConfig := func(t *testing.T, json string) string {
		t.Helper()
		f := filepath.Join(t.TempDir(), "rate.json")
		if err := os.WriteFile(f, []byte(json), 0644); err != nil {
			t.Fatal(err)
		}
		return f
	}

	t.Run("applies_and_updates_clients", func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		defer s.Close()

		clientKey := key.NewNode().Public()
		c := &sclient{key: clientKey, s: s, logf: logger.Discard}
		cs := &clientSet{}
		cs.activeClient.Store(c)
		s.mu.Lock()
		s.clients.Store(clientKey, cs)
		s.mu.Unlock()

		f := writeConfig(t, fmt.Sprintf(`{"PerClientRateLimitBytesPerSec": %d, "PerClientRateBurstBytes": %d}`,
			minRateLimitTokenBucketSize, minRateLimitTokenBucketSize+1))
		if err := s.LoadAndApplyRateConfig(f); err != nil {
			t.Fatalf("LoadAndApplyRateConfig: %v", err)
		}

		// Verify server fields.
		wantRateConfig := RateConfig{
			PerClientRateLimitBytesPerSec: minRateLimitTokenBucketSize,
			PerClientRateBurstBytes:       minRateLimitTokenBucketSize + 1,
		}
		s.mu.Lock()
		if !reflect.DeepEqual(s.rateConfig, wantRateConfig) {
			t.Errorf("s.rateConfig = %+v; want %+v", s.rateConfig, wantRateConfig)
		}
		s.mu.Unlock()

		// Verify client limiter.
		lim := c.recvLim.Load()
		if lim == nil {
			t.Fatal("expected non-nil limiter")
		}
		verifyLimiter(t, lim, wantRateConfig)
	})

	t.Run("burst_is_at_least_minRateLimitTokenBucketSize", func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		defer s.Close()

		f := writeConfig(t, `{"PerClientRateLimitBytesPerSec": 1250000, "PerClientRateBurstBytes": 10}`)
		if err := s.LoadAndApplyRateConfig(f); err != nil {
			t.Fatalf("LoadAndApplyRateConfig: %v", err)
		}

		s.mu.Lock()
		gotClientBurst := s.rateConfig.PerClientRateBurstBytes
		s.mu.Unlock()
		if gotClientBurst != minRateLimitTokenBucketSize {
			t.Errorf("client burst = %d; want %d", gotClientBurst, minRateLimitTokenBucketSize)
		}
	})

	t.Run("reload_disables_limiting", func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		defer s.Close()

		f := writeConfig(t, `{"PerClientRateLimitBytesPerSec": 1250000, "PerClientRateBurstBytes": 2500000}`)
		if err := s.LoadAndApplyRateConfig(f); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		if reflect.DeepEqual(s.rateConfig, RateConfig{}) {
			t.Error("s.rateConfig is zero val; want nonzero rates")
		}
		s.mu.Unlock()

		if err := os.WriteFile(f, []byte(`{}`), 0644); err != nil {
			t.Fatal(err)
		}
		if err := s.LoadAndApplyRateConfig(f); err != nil {
			t.Fatal(err)
		}

		s.mu.Lock()
		if !reflect.DeepEqual(s.rateConfig, RateConfig{}) {
			t.Errorf("s.rateConfig = %+v; want %+v", s.rateConfig, RateConfig{})
		}
		s.mu.Unlock()
	})

	t.Run("propagates_errors", func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		defer s.Close()

		if err := s.LoadAndApplyRateConfig(filepath.Join(t.TempDir(), "nonexistent.json")); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestLookupDestHashTrieFastPath(t *testing.T) {
	s := &Server{
		clientsMesh: map[key.NodePublic]PacketForwarder{},
		clock:       tstime.StdClock{},
	}
	src := pubAll(1)
	dst := pubAll(2)
	dstClient := &sclient{key: dst}
	cs := &clientSet{}
	cs.activeClient.Store(dstClient)
	s.clients.Store(dst, cs)

	c := &sclient{s: s, key: src}
	got, fwd, dstLen := c.lookupDest(dst)
	if got != dstClient || fwd != nil || dstLen != 1 {
		t.Fatalf("lookupDest = (%v, %v, %d), want (%v, nil, 1)", got, fwd, dstLen, dstClient)
	}

	// This must not deadlock while s.mu is held; the hashtrie fast path
	// should not acquire Server.mu.
	s.mu.Lock()
	got, _, _ = c.lookupDest(dst)
	s.mu.Unlock()
	if got != dstClient {
		t.Fatalf("lookupDest got %v, want %v", got, dstClient)
	}
}

func TestLookupDestHashTrieFallsBackForForwarder(t *testing.T) {
	s := &Server{
		clientsMesh: map[key.NodePublic]PacketForwarder{},
		clock:       tstime.StdClock{},
	}
	src := pubAll(1)
	dst := pubAll(2)
	c := &sclient{s: s, key: src}

	s.clientsMesh[dst] = testFwd(1)
	got, fwd, dstLen := c.lookupDest(dst)
	if got != nil || fwd != testFwd(1) || dstLen != 0 {
		t.Fatalf("lookupDest = (%v, %v, %d), want (nil, testFwd(1), 0)", got, fwd, dstLen)
	}
}

func TestLookupDestHashTrieIgnoresInactiveSet(t *testing.T) {
	s := &Server{
		clientsMesh: map[key.NodePublic]PacketForwarder{},
		clock:       tstime.StdClock{},
	}
	src := pubAll(1)
	dst := pubAll(2)
	c := &sclient{s: s, key: src}

	// A clientSet with no activeClient (a transient state during
	// register/unregister) must not be returned by the fast path.
	cs := &clientSet{}
	s.clients.Store(dst, cs)

	got, fwd, dstLen := c.lookupDest(dst)
	if got != nil || fwd != nil || dstLen != 0 {
		t.Fatalf("lookupDest with inactive set = (%v, %v, %d), want (nil, nil, 0)", got, fwd, dstLen)
	}

	// Setting activeClient on the same in-map entry must make the next
	// fast-path lookup observe it.
	newClient := &sclient{key: dst}
	cs.activeClient.Store(newClient)
	got, fwd, dstLen = c.lookupDest(dst)
	if got != newClient || fwd != nil || dstLen != 1 {
		t.Fatalf("lookupDest after activation = (%v, %v, %d), want (%v, nil, 1)", got, fwd, dstLen, newClient)
	}
}

func TestLookupDestHashTrieNoAlloc(t *testing.T) {
	s := &Server{
		clientsMesh: map[key.NodePublic]PacketForwarder{},
		clock:       tstime.StdClock{},
	}
	var dstKeys [4]key.NodePublic
	var dstClients [4]*sclient
	for i := range dstKeys {
		dstKeys[i] = pubAll(byte(i + 2))
		dstClients[i] = &sclient{key: dstKeys[i]}
		cs := &clientSet{}
		cs.activeClient.Store(dstClients[i])
		s.clients.Store(dstKeys[i], cs)
	}
	c := &sclient{s: s, key: pubAll(1)}

	var i int
	var got *sclient
	allocs := testing.AllocsPerRun(1000, func() {
		idx := i & (len(dstKeys) - 1)
		got, _, _ = c.lookupDest(dstKeys[idx])
		i++
	})
	if got == nil {
		t.Fatal("lookupDest returned nil")
	}
	if allocs != 0 {
		t.Fatalf("lookupDest allocated %v times per run, want 0", allocs)
	}
}

func BenchmarkLookupDestHashTrie(b *testing.B) {
	s := &Server{
		clientsMesh: map[key.NodePublic]PacketForwarder{},
		clock:       tstime.StdClock{},
	}
	var dstKeys [4]key.NodePublic
	var dstClients [4]*sclient
	for i := range dstKeys {
		dstKeys[i] = pubAll(byte(i + 2))
		dstClients[i] = &sclient{key: dstKeys[i]}
		cs := &clientSet{}
		cs.activeClient.Store(dstClients[i])
		s.clients.Store(dstKeys[i], cs)
	}

	b.ReportAllocs()
	b.SetParallelism(32)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		c := &sclient{s: s, key: pubAll(1)}
		var i int
		for pb.Next() {
			idx := i & (len(dstKeys) - 1)
			got, fwd, dstLen := c.lookupDest(dstKeys[idx])
			if got != dstClients[idx] || fwd != nil {
				b.Fatalf("lookupDest = (%v, %v, %d), want (%v, nil, _)", got, fwd, dstLen, dstClients[idx])
			}
			i++
		}
	})
}

func BenchmarkSenderCardinalityOverhead(b *testing.B) {
	hll := hyperloglog.New()
	sender := key.NewNode().Public()

	b.Run("WithTracking", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if hll != nil {
				hll.Insert(sender.AppendTo(nil))
			}
		}
	})

	b.Run("WithoutTracking", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = sender.AppendTo(nil)
		}
	})
}

func TestPktQueue(t *testing.T) {
	mkpkt := func(i int) pkt { return pkt{bs: []byte{byte(i)}} }
	src := key.NewNode().Public()

	t.Run("fifo_and_pool", func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		defer s.Close()
		s.perClientSendQueueDepth = 3

		var q pktQueue
		if _, more, ok := q.dequeue(s); ok || more {
			t.Fatal("dequeue on empty queue reported ok or more")
		}
		for i := range 3 {
			dropped, wasEmpty, ok := q.enqueue(s, mkpkt(i))
			if !ok || dropped.bs != nil {
				t.Fatalf("enqueue %d: ok=%v dropped=%v", i, ok, dropped.bs)
			}
			// Only the first enqueue finds the queue empty.
			if want := i == 0; wasEmpty != want {
				t.Errorf("enqueue %d: wasEmpty=%v, want %v", i, wasEmpty, want)
			}
		}
		if q.ring == nil {
			t.Fatal("ring not allocated after enqueue")
		}
		// Full: the head (0) is dropped to make room for 3.
		dropped, wasEmpty, ok := q.enqueue(s, mkpkt(3))
		if !ok || string(dropped.bs) != "\x00" {
			t.Fatalf("enqueue on full queue: ok=%v dropped=%q, want head 0 dropped", ok, dropped.bs)
		}
		if wasEmpty {
			t.Error("enqueue on full queue reported wasEmpty")
		}
		var got []byte
		for {
			p, more, ok := q.dequeue(s)
			if !ok {
				break
			}
			got = append(got, p.bs...)
			if wantMore := len(got) < 3; more != wantMore {
				t.Errorf("dequeue %d: more=%v, want %v", len(got), more, wantMore)
			}
		}
		if want := "\x01\x02\x03"; string(got) != want {
			t.Errorf("dequeued %q, want %q", got, want)
		}
		if q.ring != nil {
			t.Error("ring not released to the pool after draining")
		}
		// The ring should have gone back to the pool with no
		// packets still referenced from it.
		if ring, ok := s.sendQueueRingPool.Get().(*[]pkt); ok {
			for i, p := range *ring {
				if p.bs != nil {
					t.Errorf("pooled ring slot %d still holds a packet", i)
				}
			}
		}
	})

	t.Run("close", func(t *testing.T) {
		s := New(key.NewNode(), t.Logf)
		defer s.Close()
		s.perClientSendQueueDepth = 4

		var q pktQueue
		q.enqueue(s, pkt{bs: []byte("a"), src: src})
		q.enqueue(s, pkt{bs: []byte("b"), src: src})
		var dropped []string
		q.close(s, func(p pkt) { dropped = append(dropped, string(p.bs)) })
		if want := []string{"a", "b"}; !slices.Equal(dropped, want) {
			t.Errorf("close dropped %q, want %q", dropped, want)
		}
		if q.ring != nil {
			t.Error("ring not released on close")
		}
		if _, _, ok := q.enqueue(s, mkpkt(0)); ok {
			t.Error("enqueue after close succeeded")
		}
		if q.ring != nil {
			t.Error("enqueue after close allocated a ring")
		}
	})

	// A Server that didn't come from New (as some unit tests build)
	// has no configured queue depth and an unprimed pool. Enqueues must
	// fail cleanly rather than panic on a nil pool.Get result, and must
	// not allocate.
	t.Run("zero_server", func(t *testing.T) {
		s := &Server{}
		var q pktQueue
		if _, _, ok := q.enqueue(s, mkpkt(0)); ok {
			t.Error("enqueue on zero-depth queue succeeded")
		}
		if q.ring != nil {
			t.Error("zero-depth enqueue allocated a ring")
		}
		if _, _, ok := q.dequeue(s); ok {
			t.Error("dequeue on zero-depth queue reported ok")
		}
		q.close(s, func(pkt) { t.Error("close on empty queue dropped a packet") })
	})
}

// TestSendPktHeadDropAttribution checks that when a full queue drops
// its head packet to make room, the drop is attributed to that
// packet's sender, not to the sender of the packet that displaced it.
func TestSendPktHeadDropAttribution(t *testing.T) {
	var logMu sync.Mutex
	var logs []string
	s := New(key.NewNode(), func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		logs = append(logs, fmt.Sprintf(format, args...))
	})
	defer s.Close()
	s.perClientSendQueueDepth = 1

	dst := &sclient{s: s, key: key.NewNode().Public()}
	dst.writerState.Store(packWriterState(writerStopped, 0)) // no conn to write to; sendPkt's wake is a no-op
	first := &sclient{s: s, key: key.NewNode().Public()}
	second := &sclient{s: s, key: key.NewNode().Public()}

	// Drops to dst are logged verbosely, with the source key.
	verboseDropKeys[dst.key] = true
	defer delete(verboseDropKeys, dst.key)

	if err := first.sendPkt(dst, pkt{bs: []byte("first"), src: first.key}); err != nil {
		t.Fatal(err)
	}
	if err := second.sendPkt(dst, pkt{bs: []byte("second"), src: second.key}); err != nil {
		t.Fatal(err)
	}

	logMu.Lock()
	defer logMu.Unlock()
	want := fmt.Sprintf("drop (%s) %s -> %s", first.key.ShortString(), dropReasonQueueHead, dst.key.ShortString())
	if !slices.Contains(logs, want) {
		t.Errorf("logs = %q; want to contain %q", logs, want)
	}
}

// gatedConn is a derp.Conn whose Writes block until the test releases
// them, one at a time, so a test can hold the writer inside a Flush.
type gatedConn struct {
	writes chan int      // receives len(p) as each Write begins
	gate   chan struct{} // each Write completes on receiving from it
	closed chan struct{} // closed by Close
	once   sync.Once
}

func newGatedConn() *gatedConn {
	return &gatedConn{
		writes: make(chan int, 16),
		gate:   make(chan struct{}),
		closed: make(chan struct{}),
	}
}

func (c *gatedConn) Write(p []byte) (int, error) {
	c.writes <- len(p)
	select {
	case <-c.gate:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *gatedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *gatedConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *gatedConn) SetDeadline(time.Time) error      { return nil }
func (c *gatedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *gatedConn) SetWriteDeadline(time.Time) error { return nil }

// TestWriterBufferedWriteFrames checks that the bufferedWriteFrames
// histogram counts exactly the frames written per flush. In
// particular a writer pass that itself writes nothing must not
// inflate the count of the batch that follows it.
func TestWriterBufferedWriteFrames(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	conn := newGatedConn()
	c := &sclient{
		s:    s,
		key:  key.NewNode().Public(),
		nc:   conn,
		bw:   &lazyBufioWriter{w: conn},
		logf: t.Logf,
	}
	c.runWriterFunc = c.runWriter

	src := key.NewNode().Public()
	send := func(n int) {
		for range n {
			if err := c.sendPkt(c, pkt{bs: []byte("hello"), src: src}); err != nil {
				t.Fatalf("sendPkt: %v", err)
			}
		}
	}
	// awaitWrite waits for the writer to be blocked in a Write, which
	// happens only from Flush.
	awaitWrite := func() {
		t.Helper()
		select {
		case <-conn.writes:
		case <-time.After(10 * time.Second):
			t.Fatal("timeout waiting for the writer to flush")
		}
	}
	release := func() { conn.gate <- struct{}{} }

	// One packet: it wakes a writer, which writes it and blocks
	// flushing it.
	send(1)
	awaitWrite()

	// While it's blocked, queue a batch. Its wake sets a pending bit
	// on the running writer, so after the first flush's observation
	// the writer's park attempt fails and it drains again, without an
	// observation for the wake itself.
	const batch = 5
	send(batch)
	release()

	// The batch is drained in one pass and flushed.
	awaitWrite()
	release()

	// The writer has parked, or is about to. A pong wakes it again
	// for one more write and flush; once that Write has begun, the
	// batch's observation has been recorded.
	c.queuePong([8]byte{})
	awaitWrite()

	var h map[string]float64
	if err := json.Unmarshal([]byte(s.bufferedWriteFrames.String()), &h); err != nil {
		t.Fatal(err)
	}
	// The buckets are cumulative, so the number of observations of
	// exactly v is bucket[v] minus bucket[v-1].
	exactly := func(v int) float64 { return h[strconv.Itoa(v)] - h[strconv.Itoa(v-1)] }
	if h["count"] != 2 || exactly(1) != 1 || exactly(batch) != 1 {
		t.Errorf("histogram = %v; want exactly two observations, one of 1 and one of %d", h, batch)
	}

	release()
	c.stopWriter()
	if c.writeErr != nil {
		t.Errorf("writer: %v", c.writeErr)
	}
	if got := c.writerState.Load(); got.phase() != writerStopped {
		t.Errorf("writer phase = %d; want writerStopped (%d)", got.phase(), writerStopped)
	}
}

// TestSenderCardinalityEnv checks that the writer keeps a unique sender
// estimate only when TS_DERP_SENDER_CARDINALITY is set.
func TestSenderCardinalityEnv(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			envVal := ""
			if enabled {
				envVal = "1"
			}
			t.Setenv("TS_DERP_SENDER_CARDINALITY", envVal)
			s := New(key.NewNode(), t.Logf)
			defer s.Close()
			if s.trackSenderCardinality != enabled {
				t.Fatalf("trackSenderCardinality = %v; want %v", s.trackSenderCardinality, enabled)
			}

			conn := newGatedConn()
			c := &sclient{
				s:    s,
				key:  key.NewNode().Public(),
				nc:   conn,
				bw:   &lazyBufioWriter{w: conn},
				logf: t.Logf,
			}
			c.runWriterFunc = c.runWriter

			// Send one packet at a time from distinct sources, waiting
			// for each to reach the conn so its insert has happened.
			const numSenders = 10
			for range numSenders {
				if err := c.sendPkt(c, pkt{bs: []byte("hello"), src: key.NewNode().Public()}); err != nil {
					t.Fatalf("sendPkt: %v", err)
				}
				select {
				case <-conn.writes:
				case <-time.After(10 * time.Second):
					t.Fatal("timeout waiting for the writer to flush")
				}
				conn.gate <- struct{}{}
			}

			got := c.EstimatedUniqueSenders()
			if !enabled {
				if got != 0 {
					t.Errorf("EstimatedUniqueSenders() = %d; want 0 when disabled", got)
				}
			} else if got < numSenders-2 || got > numSenders+2 {
				t.Errorf("EstimatedUniqueSenders() = %d; want ~%d", got, numSenders)
			}

			c.stopWriter()
			if c.writeErr != nil {
				t.Errorf("writer: %v", c.writeErr)
			}
		})
	}
}

func TestPacketBufPool(t *testing.T) {
	s := &Server{}

	// smallestClass is the reference implementation of packetBufClass:
	// the index of the smallest power-of-two class that holds n bytes.
	smallestClass := func(n int) int {
		for i := range numPacketBufClasses {
			if n <= 1<<(packetBufMinClass+i) {
				return i
			}
		}
		t.Fatalf("no size class holds %d bytes", n)
		return -1
	}
	for n := 0; n <= derp.MaxPacketSize; n++ {
		got, ok := packetBufClass(n)
		if want := smallestClass(n); !ok || got != want {
			t.Fatalf("packetBufClass(%d) = %d, %v; want %d, true", n, got, ok, want)
		}
	}
	for _, n := range []int{-1, derp.MaxPacketSize + 1} {
		if _, ok := packetBufClass(n); ok {
			t.Errorf("packetBufClass(%d) ok = true; want false", n)
		}
	}

	// Exercise get/put at the bounds of every size class.
	for class := range numPacketBufClasses {
		size := 1 << (packetBufMinClass + class)
		lo := 0
		if class > 0 {
			lo = size/2 + 1
		}
		for _, n := range []int{lo, lo + 1, size - 1, size} {
			buf := s.getPacketBuf(n)
			if len(*buf) != n {
				t.Errorf("getPacketBuf(%d): len = %d", n, len(*buf))
			}
			if cap(*buf) != size {
				t.Errorf("getPacketBuf(%d): cap = %d; want class %d size %d", n, cap(*buf), class, size)
			}
			s.putPacketBuf(buf)
		}
	}
	s.putPacketBuf(nil) // no-op for pkts whose bs didn't come from the pool

	if allocs := testing.AllocsPerRun(1000, func() {
		s.putPacketBuf(s.getPacketBuf(700))
	}); allocs != 0 {
		t.Errorf("get/put cycle allocates %v times per run; want 0", allocs)
	}

	mustPanic := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: did not panic", name)
			}
		}()
		f()
	}
	mustPanic("getPacketBuf(-1)", func() { s.getPacketBuf(-1) })
	mustPanic("getPacketBuf(MaxPacketSize+1)", func() { s.getPacketBuf(derp.MaxPacketSize + 1) })
	for _, c := range []int{0, 3, 1<<packetBufMinClass - 1, 1<<packetBufMinClass + 1, 1500, 2 * derp.MaxPacketSize} {
		b := make([]byte, c)
		mustPanic(fmt.Sprintf("putPacketBuf(cap %d)", c), func() { s.putPacketBuf(&b) })
	}
}

// frameCountConn is a derp.Conn that parses the DERP frames written to
// it, counting packet frames and recording how many preceded the first
// pong. It is not safe for concurrent use.
type frameCountConn struct {
	onWrite       func() // if non-nil, called at the start of each Write
	partial       []byte // bytes of a frame not yet fully written
	packets       int    // packet frames written
	pongs         int    // pong frames written
	packetsAtPong int    // packets when the first pong was written
}

func (c *frameCountConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite()
	}
	c.partial = append(c.partial, p...)
	for len(c.partial) >= derp.FrameHeaderLen {
		ft := derp.FrameType(c.partial[0])
		fl := int(binary.BigEndian.Uint32(c.partial[1:derp.FrameHeaderLen]))
		if len(c.partial) < derp.FrameHeaderLen+fl {
			break
		}
		switch ft {
		case derp.FrameRecvPacket:
			c.packets++
		case derp.FramePong:
			if c.pongs == 0 {
				c.packetsAtPong = c.packets
			}
			c.pongs++
		}
		c.partial = c.partial[derp.FrameHeaderLen+fl:]
	}
	return len(p), nil
}

func (c *frameCountConn) Close() error                     { return nil }
func (c *frameCountConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *frameCountConn) SetDeadline(time.Time) error      { return nil }
func (c *frameCountConn) SetReadDeadline(time.Time) error  { return nil }
func (c *frameCountConn) SetWriteDeadline(time.Time) error { return nil }

// TestWriterFloodDoesNotStarveControlFrames checks that a sender
// keeping a client's send queue topped up can't hold the writer in its
// packet drain forever: a pong queued during the flood is written
// after at most a queue's depth worth of further packets.
//
// The test is single-threaded so that it is deterministic: it runs the
// writer inline, as [sclient.onKeepAliveTimer] does, and floods the
// queue and queues the pong from the fake connection's Write, which
// the writer calls in the middle of its drain. Earlier versions raced
// a flooding goroutine against a writer goroutine and were flaky under
// CPU load; see https://github.com/tailscale/tailscale/issues/22347
// and https://github.com/tailscale/tailscale/issues/22614.
func TestWriterFloodDoesNotStarveControlFrames(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()
	depth := s.perClientSendQueueDepth

	// Queue the pong at every point in a window of depth+1 packets,
	// once the flood is a full pass in. Whatever a pass's budget is, if
	// it is more than depth then one of these points is far enough
	// from the end of its pass for the pong to be late.
	for offset := range depth + 1 {
		pongAt := depth + offset
		got := floodWriterAndQueuePong(t, s, pongAt)
		if t.Failed() {
			return
		}
		// The pass in progress may finish its budget of depth
		// packets first, and then the pong goes out before the next
		// pass's packets, so at most depth more packets precede it.
		if got > depth {
			t.Fatalf("pong queued after %d packets was written after %d more; want at most %d (the queue depth)", pongAt, got, depth)
		}
	}
}

// floodWriterAndQueuePong runs the writer of a new client of s while
// keeping the client's send queue full, queues a pong once the writer
// has sent pongAt packets, and returns how many more packets the
// writer sent before the pong. It marks t failed if the writer did not
// behave as a flooded writer should.
func floodWriterAndQueuePong(t *testing.T, s *Server, pongAt int) (packetsBeforePong int) {
	t.Helper()
	depth := s.perClientSendQueueDepth
	conn := &frameCountConn{}
	c := &sclient{
		s:    s,
		key:  key.NewNode().Public(),
		nc:   conn,
		bw:   &lazyBufioWriter{w: conn},
		logf: t.Logf,
	}
	// The test runs the writer itself, below, once the queue is full,
	// so the goroutine the first sendPkt starts for it does nothing.
	c.runWriterFunc = func() {}

	// Each packet is as big as the writer's buffer, so that writing one
	// always reaches conn.Write and so calls the onWrite hook at least
	// once between any two dequeues.
	src := key.NewNode().Public()
	payload := make([]byte, bufioWriterSize)
	// fill tops the send queue back up to full. Enqueueing a whole
	// depth's worth does that however many packets the queue holds,
	// dropping the excess at the queue's head as a real flood would.
	fill := func() {
		for range depth {
			if err := c.sendPkt(c, pkt{bs: payload, src: src}); err != nil {
				t.Errorf("sendPkt: %v", err)
			}
		}
	}

	// maxSent bounds the flood so that a writer that starves the pong
	// fails the test rather than hanging it.
	maxSent := pongAt + 8*depth
	pongsBefore := s.sentPong.Value()
	pongQueued := false
	conn.onWrite = func() {
		sent := int(c.packetsSent.Load())
		if s.sentPong.Value() > pongsBefore || sent >= maxSent {
			// Stop flooding, so the writer catches up and parks.
			return
		}
		fill() // the queue is never empty when the writer dequeues
		if !pongQueued && sent >= pongAt {
			if sent != pongAt {
				t.Errorf("conn.Write not called between sending %d and %d packets", pongAt, sent)
			}
			pongQueued = true
			c.queuePong([8]byte{'p', 'o', 'n', 'g'})
		}
	}

	fill()
	if ph := c.writerState.Load().phase(); ph != writerRunning {
		t.Errorf("writer phase after filling the queue = %v; want writerRunning", ph)
		return 0
	}
	// The first sendPkt claimed the writer for us; run it until it
	// catches up and parks, which it does once the flood stops.
	c.runWriter()
	if ph := c.writerState.Load().phase(); ph != writerParked {
		t.Errorf("writer phase after runWriter = %v; want writerParked", ph)
		return 0
	}
	c.stopWriter()

	if !pongQueued {
		t.Errorf("pong never queued; writer parked after sending %d packets, before %d", c.packetsSent.Load(), pongAt)
	}
	if conn.pongs != 1 {
		t.Errorf("conn saw %d pongs; want 1", conn.pongs)
	}
	if sent := int(c.packetsSent.Load()); conn.packets != sent {
		t.Errorf("conn saw %d packets; writer sent %d", conn.packets, sent)
	}
	return conn.packetsAtPong - pongAt
}

// writerTestClient is a DERP client connected over TCP loopback to an
// in-process Server, for tests of the server's per-client writer.
type writerTestClient struct {
	c      *derp.Client
	nc     net.Conn
	key    key.NodePrivate
	cancel context.CancelFunc
}

// newWriterTestClient connects a new client to s. Its Accept goroutine
// is the connection's reader; the test's caller owns the client side.
func newWriterTestClient(t *testing.T, s *Server, ln net.Listener) *writerTestClient {
	t.Helper()
	connOut, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	connIn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	brwServer := bufio.NewReadWriter(bufio.NewReader(connIn), bufio.NewWriter(connIn))
	go s.Accept(ctx, connIn, brwServer, connIn.RemoteAddr().String())

	k := key.NewNode()
	brw := bufio.NewReadWriter(bufio.NewReader(connOut), bufio.NewWriter(connOut))
	c, err := derp.NewClient(k, connOut, brw, logger.Discard)
	if err != nil {
		cancel()
		t.Fatalf("client: %v", err)
	}
	return &writerTestClient{c: c, nc: connOut, key: k, cancel: cancel}
}

func (tc *writerTestClient) close() {
	tc.nc.Close()
	tc.cancel()
}

// sendToSelf sends a packet to the client itself and waits to receive
// it back, exercising the server's writer for that client.
func (tc *writerTestClient) sendToSelf(t *testing.T, payload []byte) {
	t.Helper()
	if err := tc.c.Send(tc.key.Public(), payload); err != nil {
		t.Fatalf("Send: %v", err)
	}
	for {
		tc.nc.SetReadDeadline(time.Now().Add(10 * time.Second))
		m, err := tc.c.Recv()
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		if rp, ok := m.(derp.ReceivedPacket); ok {
			if !bytes.Equal(rp.Data, payload) {
				t.Fatalf("got packet %q; want %q", rp.Data, payload)
			}
			return
		}
	}
}

// awaitGoroutines waits for the process's goroutine count to settle at
// want, tolerating transient goroutines such as timer callbacks.
func awaitGoroutines(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := runtime.NumGoroutine()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("goroutines = %d; want %d\n%s", got, want, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestWriterParksWhenIdle locks in that an idle connection costs the
// server exactly one goroutine, its reader, both when it has never
// been written to and after its writer has run and parked again.
func TestWriterParksWhenIdle(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	base := runtime.NumGoroutine()

	const numClients = 20
	var clients []*writerTestClient
	for range numClients {
		clients = append(clients, newWriterTestClient(t, s, ln))
	}
	defer func() {
		for _, tc := range clients {
			tc.close()
		}
	}()
	// Accepting a client also handed it its ServerInfo frame, so the
	// writer ran once already. It must have parked.
	awaitGoroutines(t, base+numClients)

	for i, tc := range clients {
		tc.sendToSelf(t, []byte(strconv.Itoa(i)))
	}
	awaitGoroutines(t, base+numClients)

	for _, tc := range clients {
		tc.close()
	}
	clients = nil
	awaitGoroutines(t, base)
}

// TestWriterWakeStress races the writer's park decision against
// producers on several goroutines and checks that nothing is lost:
// every packet, sent one at a time so the writer parks between them,
// and every peer gone request, which the writer must deliver exactly.
func TestWriterWakeStress(t *testing.T) {
	s := New(key.NewNode(), logger.Discard)
	defer s.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	tc := newWriterTestClient(t, s, ln)
	defer tc.close()

	var sc *sclient
	for deadline := time.Now().Add(10 * time.Second); sc == nil; {
		if set, ok := s.clients.Load(tc.key.Public()); ok {
			sc = set.activeClient.Load()
		}
		if time.Now().After(deadline) {
			t.Fatal("client never registered")
		}
	}

	const (
		producers      = 4
		gonePerProd    = 500
		packets        = 500
		wantGone       = producers * gonePerProd
		wantPacketData = "hi"
	)
	gonePeer := key.NewNode().Public()
	var wg sync.WaitGroup
	for range producers {
		wg.Go(func() {
			for range gonePerProd {
				sc.requestPeerGoneWrite(gonePeer, derp.PeerGoneReasonDisconnected)
			}
		})
	}

	gotGone, gotPackets := 0, 0
	sent := 0
	if err := tc.c.Send(tc.key.Public(), []byte(wantPacketData)); err != nil {
		t.Fatal(err)
	}
	sent++
	for gotGone < wantGone || gotPackets < packets {
		tc.nc.SetReadDeadline(time.Now().Add(30 * time.Second))
		m, err := tc.c.Recv()
		if err != nil {
			t.Fatalf("Recv after %d gone, %d packets: %v", gotGone, gotPackets, err)
		}
		switch m := m.(type) {
		case derp.PeerGoneMessage:
			if m.Peer != gonePeer {
				t.Fatalf("PeerGone for %v; want %v", m.Peer, gonePeer)
			}
			gotGone++
		case derp.ReceivedPacket:
			if string(m.Data) != wantPacketData {
				t.Fatalf("packet %q; want %q", m.Data, wantPacketData)
			}
			gotPackets++
			if sent < packets {
				// Each packet goes out only once the previous one
				// came back, so the writer had a chance to park in
				// between.
				if err := tc.c.Send(tc.key.Public(), []byte(wantPacketData)); err != nil {
					t.Fatal(err)
				}
				sent++
			}
		}
	}
	wg.Wait()
}

// TestUnknownFrameSizeLimit checks that the server discards small frames of
// unknown types, keeping the connection open, but closes the connection on
// an unknown frame whose declared length exceeds maxUnknownFrameLen. Without
// that bound, a client could make the server read far more from the socket
// than the per-client rate limiter charged it for.
func TestUnknownFrameSizeLimit(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// unknownFrameType is a frame type the server doesn't know.
	const unknownFrameType = derp.FrameType(0xfe)

	writeUnknownFrame := func(t *testing.T, tc *writerTestClient, declaredLen uint32, body []byte) {
		t.Helper()
		bw := bufio.NewWriter(tc.nc)
		if err := derp.WriteFrameHeader(bw, unknownFrameType, declaredLen); err != nil {
			t.Fatal(err)
		}
		if _, err := bw.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := bw.Flush(); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("small_is_discarded", func(t *testing.T) {
		tc := newWriterTestClient(t, s, ln)
		defer tc.close()

		body := bytes.Repeat([]byte{'x'}, maxUnknownFrameLen)
		writeUnknownFrame(t, tc, uint32(len(body)), body)

		// The connection must still work after the unknown frame.
		tc.sendToSelf(t, []byte("still here"))
	})

	t.Run("huge_closes_conn", func(t *testing.T) {
		tc := newWriterTestClient(t, s, ln)
		defer tc.close()

		// Declare a frame far larger than the server should read, but only
		// send a little of it. If the server tried to drain the declared
		// length, it would wait on the socket instead of closing.
		writeUnknownFrame(t, tc, math.MaxUint32, []byte("just a bit"))

		// Read the raw connection rather than using tc.c.Recv, which
		// resets the read deadline to its own much longer timeout.
		// The server should close the connection, giving us EOF.
		tc.nc.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.Copy(io.Discard, tc.nc); err != nil {
			t.Fatalf("server did not close the connection: %v", err)
		}
	})
}

func newBenchWriterClient(tb testing.TB, s *Server, useTLS bool) (*sclient, *writeCountingConn) {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	defer ln.Close()
	connOut, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { connOut.Close() })
	connIn, err := ln.Accept()
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { connIn.Close() })

	cc := &writeCountingConn{Conn: connOut}
	var nc derp.Conn = cc
	drain := connIn
	if useTLS {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(tlstest.TestRootCA())
		cli := tls.Client(connIn, &tls.Config{RootCAs: roots, ServerName: string(tlstest.Derper), MinVersion: tls.VersionTLS13})
		drain = cli // its first Read runs the client side of the handshake
		srv := tls.Server(cc, tlstest.Derper.ServerTLSConfig())
		go io.Copy(io.Discard, drain)
		if err := srv.Handshake(); err != nil {
			tb.Fatalf("TLS handshake: %v", err)
		}
		nc = srv
	} else {
		go io.Copy(io.Discard, drain)
	}

	c := &sclient{
		s:    s,
		key:  key.NewNode().Public(),
		nc:   nc,
		bw:   &lazyBufioWriter{w: nc},
		logf: logger.Discard,
	}
	c.runWriterFunc = c.runWriter
	return c, cc
}

// BenchmarkWriterBatch measures a client's writer draining a batch of
// queued packets in one pass, as [sclient.runWriter] does after a
// wake, over a loopback connection. Each op enqueues batch packets of
// msgsize bytes and runs the writer inline until it parks.
func BenchmarkWriterBatch(b *testing.B) {
	for _, transport := range []string{"tcp", "tls"} {
		for _, size := range []int{100, 1300} {
			for _, batch := range []int{1, 2, 4, 16} {
				name := fmt.Sprintf("transport=%s/msgsize=%d/batch=%d", transport, size, batch)
				b.Run(name, func(b *testing.B) { benchmarkWriterBatch(b, transport == "tls", size, batch) })
			}
		}
	}
}

func benchmarkWriterBatch(b *testing.B, useTLS bool, size, batch int) {
	s := New(key.NewNode(), logger.Discard)
	defer s.Close()
	if batch > s.perClientSendQueueDepth {
		b.Fatalf("batch %d exceeds the send queue depth %d; the queue would drop", batch, s.perClientSendQueueDepth)
	}

	c, conn := newBenchWriterClient(b, s, useTLS)

	src := key.NewNode().Public()
	payload := bytes.Repeat([]byte{'x'}, size)

	b.SetBytes(int64(batch * size))
	b.ReportAllocs()
	conn.writes.Store(0) // don't count the TLS handshake
	b.ResetTimer()
	for range b.N {
		for range batch {
			buf := s.getPacketBuf(size)
			copy(*buf, payload)
			p := pkt{bs: *buf, buf: buf, src: src, enqueuedAt: s.clock.Now()}
			if _, _, ok := c.sendQueue.enqueue(s, p); !ok {
				b.Fatal("enqueue failed")
			}
		}
		// Run the writer inline, as the keepalive timer does
		// ([sclient.onKeepAliveTimer]), so the pass is synchronous
		// and drains exactly this batch before parking.
		if !c.claimWriter(pendSendQueue) {
			b.Fatal("writer was not parked")
		}
		c.runWriter()
		if c.writeErr != nil {
			b.Fatal(c.writeErr)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(conn.writes.Load())/float64(b.N), "writes/op")
}

// deadlineRecordingConn records the write deadlines set on it and
// counts and discards writes. Nothing else may be called; the embedded
// Conn is nil.
type deadlineRecordingConn struct {
	derp.Conn
	deadlines []time.Time
	writes    int
}

func (c *deadlineRecordingConn) SetWriteDeadline(t time.Time) error {
	c.deadlines = append(c.deadlines, t)
	return nil
}

func (c *deadlineRecordingConn) Write(p []byte) (int, error) {
	c.writes++
	return len(p), nil
}

// TestWriteTimeout checks that each write to the connection, and
// nothing else, sets a write deadline of the client's timeout from
// now, however many frames the write carries; that a zero timeout sets
// no deadline; and that mesh peers get privilegedWriteTimeout.
func TestWriteTimeout(t *testing.T) {
	s := New(key.NewNode(), t.Logf)
	defer s.Close()
	const d = time.Hour
	s.tcpWriteTimeout = d

	// batch makes a client, writes frames keep-alive frames on it and
	// flushes them, then checks that they took at least minWrites
	// writes and that each write set a deadline timeout from now, give
	// or take the call's own duration, or none if timeout is zero.
	batch := func(what string, canMesh bool, frames, minWrites int, timeout time.Duration) {
		t.Helper()
		conn := &deadlineRecordingConn{}
		c := &sclient{
			s:       s,
			key:     key.NewNode().Public(),
			nc:      conn,
			bw:      &lazyBufioWriter{w: conn},
			canMesh: canMesh,
			logf:    t.Logf,
		}
		if err := c.bw.setWriteTimeout(conn, s.writeTimeout(canMesh)); err != nil {
			t.Fatal(err)
		}
		before := time.Now()
		for range frames {
			if err := c.sendKeepAlive(); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.bw.Flush(); err != nil {
			t.Fatal(err)
		}
		after := time.Now()
		if conn.writes < minWrites {
			t.Fatalf("%s: %d writes; want at least %d", what, conn.writes, minWrites)
		}
		want := conn.writes
		if timeout == 0 {
			want = 0
		}
		if len(conn.deadlines) != want {
			t.Fatalf("%s: set %d deadlines over %d writes; want %d", what, len(conn.deadlines), conn.writes, want)
		}
		for _, got := range conn.deadlines {
			if got.Before(before.Add(timeout)) || got.After(after.Add(timeout)) {
				t.Fatalf("%s: set deadline %v; want %v from now", what, got, timeout)
			}
		}
	}

	batch("one frame", false, 1, 1, d)
	batch("many frames", false, 100, 1, d)
	// A keep-alive frame is a 5 byte header, so this many overflow
	// the buffer at least once before the flush.
	batch("buffer overflow", false, bufioWriterSize/5+1, 2, d)
	batch("mesh peer", true, 1, 1, privilegedWriteTimeout)

	s.tcpWriteTimeout = 0
	batch("zero timeout", false, 1, 1, 0)
	batch("zero timeout, mesh peer", true, 1, 1, privilegedWriteTimeout)
}

// BenchmarkWriteTimeout measures what moving the write deadline from
// each frame to each flush saves: a batch of keep-alive frames written
// through a client's buffered writer and flushed to a TCP connection,
// setting the deadline once per frame (what the server did before) or
// once per flush (what [deadlineWriter] does). The frames fit one
// buffer, so both do one connection write per flush and differ only in
// deadline calls.
func BenchmarkWriteTimeout(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer nc.Close()
	drain, err := ln.Accept()
	if err != nil {
		b.Fatal(err)
	}
	defer drain.Close()
	go io.Copy(io.Discard, drain)

	s := New(key.NewNode(), logger.Discard)
	defer s.Close()

	for _, frames := range []int{1, 16, 128} {
		for _, perFrame := range []bool{true, false} {
			name := fmt.Sprintf("frames=%d/deadline=", frames)
			if perFrame {
				name += "per-frame"
			} else {
				name += "per-flush"
			}
			b.Run(name, func(b *testing.B) {
				c := &sclient{
					s:    s,
					key:  key.NewNode().Public(),
					nc:   nc,
					bw:   &lazyBufioWriter{w: nc},
					logf: logger.Discard,
				}
				timeout := s.writeTimeout(false)
				if !perFrame {
					if err := c.bw.setWriteTimeout(nc, timeout); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportAllocs()
				for range b.N {
					for range frames {
						if perFrame {
							nc.SetWriteDeadline(time.Now().Add(timeout))
						}
						if err := c.sendKeepAlive(); err != nil {
							b.Fatal(err)
						}
					}
					if err := c.bw.Flush(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
