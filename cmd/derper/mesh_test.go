// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"expvar"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/metrics"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netmon"
	"tailscale.com/tstest"
	"tailscale.com/tsweb/varz"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func labelMapIntValue(m *metrics.LabelMap, key string) int64 {
	v := m.Map.Get(key)
	if v == nil {
		return 0
	}
	return v.(*expvar.Int).Value()
}

const testMeshKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func activePeers(mm *meshManager) []meshPeer {
	mm.mu.Lock()
	defer mm.mu.Unlock()
	out := make([]meshPeer, 0, len(mm.active))
	for p := range mm.active {
		out = append(out, p)
	}
	slices.SortFunc(out, compareMeshPeer)
	return out
}

func TestParseLegacyMeshWith(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []meshPeer
		wantErr string
	}{
		{
			name:  "same_host_different_dial_hosts_preserved",
			input: "derp1.invalid,derp1.invalid/127.0.0.1",
			want: []meshPeer{
				{host: "derp1.invalid", dialHost: "derp1.invalid"},
				{host: "derp1.invalid", dialHost: "127.0.0.1"},
			},
		},
		{
			name:  "ipv6_zone_preserved_verbatim",
			input: "derp1.example.com/fe80::1%enP2p1s0",
			want: []meshPeer{
				{host: "derp1.example.com", dialHost: "fe80::1%enP2p1s0"},
			},
		},
		{
			name:    "too_many_slashes",
			input:   "a/b/c",
			wantErr: "too many components",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseLegacyMeshWith(tt.input)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseLegacyMeshWith(%q) error = %v; want substring %q", tt.input, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseLegacyMeshWith(%q) unexpected error: %v", tt.input, err)
			}
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(meshPeer{})); diff != "" {
				t.Errorf("parseLegacyMeshWith(%q) mismatch (-want +got):\n%s", tt.input, diff)
			}
		})
	}
}

func TestParseMeshWith(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []meshPeer
		wantErr string
	}{
		{
			name:  "empty",
			input: "",
			want:  nil,
		},
		{
			name:  "comments_and_blank_lines",
			input: "# header comment\n\n   # indented\n  \t \n",
			want:  nil,
		},
		{
			name:  "comma_separated",
			input: "derp1b.tailscale.com/10.1.0.2,derp1c.tailscale.com/derp1c-vpc.tailscale.com,derp1d.tailscale.com",
			want: []meshPeer{
				{host: "derp1b.tailscale.com", dialHost: "10.1.0.2"},
				{host: "derp1c.tailscale.com", dialHost: "derp1c-vpc.tailscale.com"},
				{host: "derp1d.tailscale.com", dialHost: "derp1d.tailscale.com"},
			},
		},
		{
			name: "newline_separated_with_comments",
			input: strings.Join([]string{
				"# region 202 staging",
				"derp202b-staging.tailscale.com/derp202b-staging-vpc.tailscale.com",
				"  derp202c-staging.tailscale.com/derp202c-staging-vpc.tailscale.com  # inline comment",
				"",
				"derp202d-staging.tailscale.com/derp202d-staging-vpc.tailscale.com,",
			}, "\n"),
			want: []meshPeer{
				{host: "derp202b-staging.tailscale.com", dialHost: "derp202b-staging-vpc.tailscale.com"},
				{host: "derp202c-staging.tailscale.com", dialHost: "derp202c-staging-vpc.tailscale.com"},
				{host: "derp202d-staging.tailscale.com", dialHost: "derp202d-staging-vpc.tailscale.com"},
			},
		},
		{
			name:  "duplicate_identical_deduped",
			input: "a.example.com/10.0.0.1\na.example.com/10.0.0.1\n",
			want: []meshPeer{
				{host: "a.example.com", dialHost: "10.0.0.1"},
			},
		},
		{
			name:  "case_and_trailing_dot_normalized_and_deduped",
			input: "derp1.example.com/10.0.0.1\nDERP1.example.com/10.0.0.1\nderp1.example.com./10.0.0.1\n",
			want: []meshPeer{
				{host: "derp1.example.com", dialHost: "10.0.0.1"},
			},
		},
		{
			name:  "ipv6_zone_preserves_case",
			input: "DERP1.example.com/FE80::1%enP2p1s0\n",
			want: []meshPeer{
				{host: "derp1.example.com", dialHost: "fe80::1%enP2p1s0"},
			},
		},
		{
			name:  "host_port_trailing_dot_normalized",
			input: "derpb.test.:8442/localhost\nDERPB.TEST:8442/LOCALHOST.\n",
			want: []meshPeer{
				{host: "derpb.test:8442", dialHost: "localhost"},
			},
		},
		{
			name:    "host_port_trailing_dot_conflict",
			input:   "derp1.example.com:8443/10.0.0.1,derp1.example.com.:8443/10.0.0.2",
			wantErr: "conflicting dial hosts",
		},
		{
			name:    "wrong_separator_semicolon",
			input:   "derp1.example.com;derp2.example.com",
			wantErr: "invalid hostname",
		},
		{
			name:    "dial_host_port_rejected",
			input:   "derp1.example.com/10.0.0.1:443",
			wantErr: "invalid dial host",
		},
		{
			name:    "conflicting_dial_hosts",
			input:   "a.example.com/10.0.0.1\na.example.com/10.0.0.2\n",
			wantErr: "conflicting dial hosts",
		},
		{
			name:    "conflicting_dial_hosts_case_insensitive",
			input:   "derp1.example.com/10.0.0.1\nDERP1.example.com/10.0.0.2\n",
			wantErr: "conflicting dial hosts",
		},
		{
			name:    "conflicting_dial_hosts_trailing_dot",
			input:   "derp1.example.com/10.0.0.1\nderp1.example.com./10.0.0.2\n",
			wantErr: "conflicting dial hosts",
		},
		{
			name:    "too_many_slashes",
			input:   "a.example.com/10.0.0.1/extra",
			wantErr: "too many components",
		},
		{
			name:    "empty_host",
			input:   "/10.0.0.1",
			wantErr: "empty address",
		},
		{
			name:    "dot_only_host",
			input:   "./10.0.0.1",
			wantErr: "empty host",
		},
		{
			name:    "empty_dial_host",
			input:   "a.example.com/",
			wantErr: "empty address",
		},
		{
			name:    "whitespace_in_host",
			input:   "a b.example.com/10.0.0.1",
			wantErr: "invalid whitespace",
		},
		{
			name:    "whitespace_in_dial_host",
			input:   "a.example.com/10.0.0.1 10.0.0.2",
			wantErr: "invalid whitespace",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseMeshWith(tt.input)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseMeshWith(%q) error = %v; want substring %q", tt.input, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseMeshWith(%q) unexpected error: %v", tt.input, err)
			}
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(meshPeer{})); diff != "" {
				t.Errorf("parseMeshWith(%q) mismatch (-want +got):\n%s", tt.input, diff)
			}
		})
	}
}

func TestStartMeshValidation(t *testing.T) {
	t.Run("mutually_exclusive_flags", func(t *testing.T) {
		s := derpserver.New(key.NewNode(), t.Logf)
		defer s.Close()
		p := filepath.Join(t.TempDir(), "mesh")
		if _, err := startMesh(t.Context(), s, "a.example.com", p); err == nil {
			t.Fatal("expected error when both --mesh-with and --mesh-with-file are set")
		}
	})

	t.Run("requires_mesh_key_for_non_empty_file", func(t *testing.T) {
		s := derpserver.New(key.NewNode(), t.Logf)
		defer s.Close()
		p := filepath.Join(t.TempDir(), "mesh-with")
		if err := os.WriteFile(p, []byte("a.example.com\n"), 0644); err != nil {
			t.Fatal(err)
		}
		_, err := startMesh(t.Context(), s, "", p)
		if err == nil || !strings.Contains(err.Error(), "--mesh-with-file") {
			t.Fatalf("startMesh err = %v; want error mentioning --mesh-with-file", err)
		}
	})

	t.Run("missing_file_requires_mesh_key", func(t *testing.T) {
		s := derpserver.New(key.NewNode(), t.Logf)
		defer s.Close()
		p := filepath.Join(t.TempDir(), "does-not-exist")
		_, err := startMesh(t.Context(), s, "", p)
		if err == nil || !strings.Contains(err.Error(), "--mesh-with-file") {
			t.Fatalf("startMesh(missing file, no mesh key) err = %v; want error mentioning --mesh-with-file", err)
		}
	})

	t.Run("empty_file_requires_mesh_key", func(t *testing.T) {
		s := derpserver.New(key.NewNode(), t.Logf)
		defer s.Close()
		p := filepath.Join(t.TempDir(), "mesh-with")
		if err := os.WriteFile(p, []byte("# no peers\n"), 0644); err != nil {
			t.Fatal(err)
		}
		_, err := startMesh(t.Context(), s, "", p)
		if err == nil || !strings.Contains(err.Error(), "--mesh-with-file") {
			t.Fatalf("startMesh(empty file, no mesh key) err = %v; want error mentioning --mesh-with-file", err)
		}
	})

	t.Run("missing_file_with_mesh_key_starts_with_zero_peers", func(t *testing.T) {
		s := derpserver.New(key.NewNode(), t.Logf)
		defer s.Close()
		if err := s.SetMeshKey(testMeshKey); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "does-not-exist")
		mm, err := startMesh(t.Context(), s, "", p)
		if err != nil {
			t.Fatalf("startMesh with missing file failed: %v", err)
		}
		defer mm.Close()
		if got := activePeers(mm); len(got) != 0 {
			t.Errorf("activePeers() = %v; want empty", got)
		}
	})

	t.Run("invalid_file_at_startup_fails_fast", func(t *testing.T) {
		s := derpserver.New(key.NewNode(), t.Logf)
		defer s.Close()
		if err := s.SetMeshKey(testMeshKey); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "mesh-with")
		if err := os.WriteFile(p, []byte("a/b/c\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := startMesh(t.Context(), s, "", p); err == nil {
			t.Fatal("expected error for malformed mesh-with file at startup")
		}
	})

	t.Run("empty_file_with_mesh_key_succeeds", func(t *testing.T) {
		s := derpserver.New(key.NewNode(), t.Logf)
		defer s.Close()
		if err := s.SetMeshKey(testMeshKey); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "mesh-with")
		if err := os.WriteFile(p, []byte("# no peers\n"), 0644); err != nil {
			t.Fatal(err)
		}
		mm, err := startMesh(t.Context(), s, "", p)
		if err != nil {
			t.Fatalf("startMesh with empty file failed: %v", err)
		}
		defer mm.Close()
		if got := activePeers(mm); len(got) != 0 {
			t.Errorf("activePeers() = %v; want empty", got)
		}
	})

	t.Run("legacy_mesh_with_accepts_same_host_different_dial_hosts", func(t *testing.T) {
		s := derpserver.New(key.NewNode(), t.Logf)
		defer s.Close()
		if err := s.SetMeshKey(testMeshKey); err != nil {
			t.Fatal(err)
		}
		mm, err := startMesh(t.Context(), s, "derp1.invalid,derp1.invalid/127.0.0.1", "")
		if err != nil {
			t.Fatalf("startMesh legacy --mesh-with failed: %v", err)
		}
		defer mm.Close()
		want := []meshPeer{
			{host: "derp1.invalid", dialHost: "127.0.0.1"},
			{host: "derp1.invalid", dialHost: "derp1.invalid"},
		}
		if !slices.Equal(activePeers(mm), want) {
			t.Fatalf("activePeers() = %+v; want %+v", activePeers(mm), want)
		}
	})
}

func TestDefaultNewClient(t *testing.T) {
	s := derpserver.New(key.NewNode(), t.Logf)
	defer s.Close()
	if err := s.SetMeshKey(testMeshKey); err != nil {
		t.Fatal(err)
	}
	mm := newMeshManager(t.Context(), s, t.Logf)

	t.Run("same_host_and_dial_host", func(t *testing.T) {
		c, err := mm.defaultNewClient(meshPeer{
			host:     "derp1.example.com",
			dialHost: "derp1.example.com",
		}, t.Logf)
		if err != nil {
			t.Fatalf("defaultNewClient: %v", err)
		}
		defer c.Close()
		if !c.MeshKey.Equal(s.MeshKey()) {
			t.Errorf("MeshKey mismatch")
		}
		if !c.WatchConnectionChanges {
			t.Errorf("WatchConnectionChanges = false; want true")
		}
	})

	t.Run("dial_host_override_dials_target_with_host_sni", func(t *testing.T) {
		peerSrv := derpserver.New(key.NewNode(), t.Logf)
		defer peerSrv.Close()
		if err := peerSrv.SetMeshKey(testMeshKey); err != nil {
			t.Fatal(err)
		}
		var gotSNI atomic.Value
		mux := http.NewServeMux()
		mux.Handle("/derp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil {
				gotSNI.Store(r.TLS.ServerName)
			}
			derpserver.Handler(peerSrv).ServeHTTP(w, r)
		}))
		hs := httptest.NewTLSServer(mux)
		defer hs.Close()

		_, port, err := net.SplitHostPort(hs.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}

		// Use "example.com" (which httptest.NewTLSServer's cert is valid for)
		// as host and 127.0.0.1 as dialHost so connecting only succeeds if
		// defaultNewClient's URLDialer override redirects the dial to dialHost
		// while preserving host for TLS SNI and certificate verification.
		const sniHost = "example.com"
		c, err := mm.defaultNewClient(meshPeer{
			host:     net.JoinHostPort(sniHost, port),
			dialHost: "127.0.0.1",
		}, t.Logf)
		if err != nil {
			t.Fatalf("defaultNewClient: %v", err)
		}
		defer c.Close()

		roots := x509.NewCertPool()
		roots.AddCert(hs.Certificate())
		c.TLSConfig = &tls.Config{RootCAs: roots}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := c.Connect(ctx); err != nil {
			t.Fatalf("Connect via dialHost override: %v", err)
		}
		if got, _ := gotSNI.Load().(string); got != sniHost {
			t.Errorf("server observed TLS SNI = %q; want %q", got, sniHost)
		}
	})
}

type testDERPNode struct {
	server    *derpserver.Server
	ln        *memnet.Listener
	httpsrv   *http.Server
	serverURL string
	serveDone chan struct{}
}

func newTestDERPNode(t *testing.T) *testDERPNode {
	t.Helper()
	s := derpserver.New(key.NewNode(), t.Logf)
	if err := s.SetMeshKey(testMeshKey); err != nil {
		s.Close()
		t.Fatal(err)
	}
	httpsrv := &http.Server{
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		Handler:      derpserver.Handler(s),
	}
	ln := memnet.Listen("localhost:0")
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		if err := httpsrv.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
			panic(err)
		}
	}()
	return &testDERPNode{
		server:    s,
		ln:        ln,
		httpsrv:   httpsrv,
		serverURL: "http://" + ln.Addr().String(),
		serveDone: serveDone,
	}
}

func (n *testDERPNode) Close() {
	n.httpsrv.Close()
	n.ln.Close()
	n.server.Close()
	<-n.serveDone
}

func connectTestClient(t *testing.T, node *testDERPNode) (*derphttp.Client, key.NodePublic) {
	t.Helper()
	priv := key.NewNode()
	c, err := derphttp.NewClient(priv, node.serverURL, t.Logf, netmon.NewStatic())
	if err != nil {
		t.Fatal(err)
	}
	c.SetURLDialer(node.ln.Dial)

	if err := c.Connect(t.Context()); err != nil {
		c.Close()
		t.Fatalf("Connect: %v", err)
	}
	m, err := c.Recv()
	if err != nil {
		c.Close()
		t.Fatalf("Recv initial: %v", err)
	}
	if _, ok := m.(derp.ServerInfoMessage); !ok {
		c.Close()
		t.Fatalf("first message = %T; want ServerInfoMessage", m)
	}
	return c, priv.Public()
}

func expectRelayDelivery(t *testing.T, from *derphttp.Client, to *derphttp.Client, toPub key.NodePublic, payload string) {
	t.Helper()
	if err := from.Send(toPub, []byte(payload)); err != nil {
		t.Fatalf("Send: %v", err)
	}
	got := make(chan error, 1)
	go func() {
		for {
			m, err := to.Recv()
			if err != nil {
				got <- fmt.Errorf("Recv while waiting for %q: %w", payload, err)
				return
			}
			if pkt, ok := m.(derp.ReceivedPacket); ok && string(pkt.Data) == payload {
				got <- nil
				return
			}
		}
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-timer.C:
		to.Close()
		<-got
		t.Fatalf("timed out waiting for relayed packet %q", payload)
	}
}

type testMeshEnv struct {
	nodeA   *testDERPNode
	nodeB   *testDERPNode
	nodeC   *testDERPNode
	ctx     context.Context
	cancel  context.CancelFunc
	mm      *meshManager
	creates map[string]*atomic.Int32
	logs    *tstest.MemLogger
}

func newTestMeshEnv(t *testing.T) *testMeshEnv {
	t.Helper()
	nodeA := newTestDERPNode(t)
	nodeB := newTestDERPNode(t)
	nodeC := newTestDERPNode(t)

	nodes := map[string]*testDERPNode{
		"derpb.example.com": nodeB,
		"derpc.example.com": nodeC,
	}
	creates := map[string]*atomic.Int32{
		"derpb.example.com": new(atomic.Int32),
		"derpc.example.com": new(atomic.Int32),
	}

	var logs tstest.MemLogger
	logf := func(format string, args ...any) {
		t.Logf(format, args...)
		logs.Logf(format, args...)
	}

	ctx, cancel := context.WithCancel(t.Context())
	mm := newMeshManager(ctx, nodeA.server, logf)
	mm.newClient = func(peer meshPeer, logf logger.Logf) (*derphttp.Client, error) {
		node, ok := nodes[peer.host]
		if !ok {
			return nil, fmt.Errorf("unknown test peer %q", peer.host)
		}
		creates[peer.host].Add(1)
		c, err := derphttp.NewClient(nodeA.server.PrivateKey(), node.serverURL, logf, netmon.NewStatic())
		if err != nil {
			return nil, err
		}
		c.SetURLDialer(node.ln.Dial)
		c.MeshKey = nodeA.server.MeshKey()
		c.WatchConnectionChanges = true
		return c, nil
	}
	return &testMeshEnv{
		nodeA:   nodeA,
		nodeB:   nodeB,
		nodeC:   nodeC,
		ctx:     ctx,
		cancel:  cancel,
		mm:      mm,
		creates: creates,
		logs:    &logs,
	}
}

func (e *testMeshEnv) Close() {
	e.cancel()
	e.mm.Close()
	e.nodeC.Close()
	e.nodeB.Close()
	e.nodeA.Close()
}

func TestMeshManagerReconcileAndForwarding(t *testing.T) {
	meshFile := filepath.Join(t.TempDir(), "mesh-with")

	synctest.Test(t, func(t *testing.T) {
		env := newTestMeshEnv(t)
		defer env.Close()

		clientA, _ := connectTestClient(t, env.nodeA)
		defer clientA.Close()
		clientB, pubB := connectTestClient(t, env.nodeB)
		defer clientB.Close()
		clientC, pubC := connectTestClient(t, env.nodeC)
		defer clientC.Close()

		// 1. Initial load: mesh A -> B.
		if err := os.WriteFile(meshFile, []byte("derpb.example.com/10.0.0.2\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := env.mm.ReloadFile(meshFile); err != nil {
			t.Fatalf("initial ReloadFile: %v", err)
		}
		synctest.Wait()
		expectRelayDelivery(t, clientA, clientB, pubB, "hello-b-1")
		if got := env.creates["derpb.example.com"].Load(); got != 1 {
			t.Fatalf("derpb create count = %d; want 1", got)
		}
		if got := env.mm.numActivePeers.Value(); got != 1 {
			t.Fatalf("numActivePeers = %d; want 1", got)
		}

		// 2. Add C while keeping B unchanged: B must NOT be recreated; C must start forwarding.
		if err := os.WriteFile(meshFile, []byte("derpb.example.com/10.0.0.2\nderpc.example.com/10.0.0.3\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := env.mm.ReloadFile(meshFile); err != nil {
			t.Fatalf("reload adding C: %v", err)
		}
		synctest.Wait()
		expectRelayDelivery(t, clientA, clientC, pubC, "hello-c-1")
		if got := env.creates["derpb.example.com"].Load(); got != 1 {
			t.Fatalf("derpb create count after adding C = %d; want 1 (unchanged peer disturbed)", got)
		}
		if got := env.creates["derpc.example.com"].Load(); got != 1 {
			t.Fatalf("derpc create count = %d; want 1", got)
		}
		if got := env.mm.numActivePeers.Value(); got != 2 {
			t.Fatalf("numActivePeers = %d; want 2", got)
		}

		// 3. Invalid file on reload: must fail and leave B & C active.
		if err := os.WriteFile(meshFile, []byte("bad/tuple/extra\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := env.mm.ReloadFile(meshFile); err == nil {
			t.Fatal("expected ReloadFile error for malformed file")
		}
		if got := len(activePeers(env.mm)); got != 2 {
			t.Fatalf("activePeers count after invalid reload = %d; want 2", got)
		}

		// 4. Deleted file on reload: must fail and leave B & C active.
		if err := os.Remove(meshFile); err != nil {
			t.Fatal(err)
		}
		if err := env.mm.ReloadFile(meshFile); err == nil {
			t.Fatal("expected ReloadFile error for missing file")
		}
		if got := len(activePeers(env.mm)); got != 2 {
			t.Fatalf("activePeers count after missing-file reload = %d; want 2", got)
		}

		// 5. Remove B, keep C: B must be removed, C untouched and still forwarding.
		if err := os.WriteFile(meshFile, []byte("derpc.example.com/10.0.0.3\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := env.mm.ReloadFile(meshFile); err != nil {
			t.Fatalf("reload removing B: %v", err)
		}
		synctest.Wait()
		wantOnlyC := []meshPeer{{host: "derpc.example.com", dialHost: "10.0.0.3"}}
		if !slices.Equal(activePeers(env.mm), wantOnlyC) {
			t.Fatalf("activePeers = %+v; want %+v", activePeers(env.mm), wantOnlyC)
		}
		if got := env.creates["derpc.example.com"].Load(); got != 1 {
			t.Fatalf("derpc create count = %d; want 1", got)
		}

		// Verify forwarding to B is actually stopped: send to B and confirm it
		// never arrives even after the bubble settles.
		gotUnexpectedB := make(chan string, 1)
		var bRecvWG sync.WaitGroup
		bRecvWG.Go(func() {
			for {
				m, err := clientB.Recv()
				if err != nil {
					return
				}
				if pkt, ok := m.(derp.ReceivedPacket); ok && string(pkt.Data) == "should-not-deliver-b" {
					gotUnexpectedB <- string(pkt.Data)
					return
				}
			}
		})
		if err := clientA.Send(pubB, []byte("should-not-deliver-b")); err != nil {
			t.Fatalf("Send to removed peer B: %v", err)
		}
		synctest.Wait()
		select {
		case msg := <-gotUnexpectedB:
			t.Fatalf("unexpectedly received packet %q on removed peer B", msg)
		default:
		}
		clientB.Close()
		bRecvWG.Wait()

		expectRelayDelivery(t, clientA, clientC, pubC, "hello-c-2")

		// 6. Change dialHost for C: C must be recreated with new dialHost.
		if err := os.WriteFile(meshFile, []byte("derpc.example.com/10.0.0.33\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := env.mm.ReloadFile(meshFile); err != nil {
			t.Fatalf("reload updating dialHost: %v", err)
		}
		synctest.Wait()
		if got := env.creates["derpc.example.com"].Load(); got != 2 {
			t.Fatalf("derpc create count after dialHost change = %d; want 2", got)
		}
		expectRelayDelivery(t, clientA, clientC, pubC, "hello-c-3")

		// 7. Empty file clears all peers cleanly.
		if err := os.WriteFile(meshFile, []byte(""), 0644); err != nil {
			t.Fatal(err)
		}
		if err := env.mm.ReloadFile(meshFile); err != nil {
			t.Fatalf("reload empty file: %v", err)
		}
		if got := activePeers(env.mm); len(got) != 0 {
			t.Fatalf("activePeers after empty reload = %+v; want empty", got)
		}
		if got := env.mm.numActivePeers.Value(); got != 0 {
			t.Fatalf("numActivePeers = %d; want 0", got)
		}
		var prom bytes.Buffer
		varz.WritePrometheusExpvar(&prom, expvar.KeyValue{Key: "derp_mesh", Value: env.mm.ExpVar()})
		if !strings.Contains(prom.String(), "# TYPE derp_mesh_active_peers gauge\nderp_mesh_active_peers 0\n") {
			t.Errorf("unexpected derp_mesh prometheus output:\n%s", prom.String())
		}

		// Verify generalized old/new mesh reconcile summary logs were emitted.
		logText := env.logs.String()
		for _, wantLine := range []string{
			"derper: mesh reconciled (added=1 removed=0): old=[] new=[derpb.example.com/10.0.0.2]",
			"derper: mesh reconciled (added=1 removed=0): old=[derpb.example.com/10.0.0.2] new=[derpb.example.com/10.0.0.2, derpc.example.com/10.0.0.3]",
			"derper: mesh reconciled (added=0 removed=1): old=[derpb.example.com/10.0.0.2, derpc.example.com/10.0.0.3] new=[derpc.example.com/10.0.0.3]",
			"derper: mesh reconciled (added=1 removed=1): old=[derpc.example.com/10.0.0.3] new=[derpc.example.com/10.0.0.33]",
			"derper: mesh reconciled (added=0 removed=1): old=[derpc.example.com/10.0.0.33] new=[]",
		} {
			if !strings.Contains(logText, wantLine) {
				t.Errorf("logs missing %q\nfull logs:\n%s", wantLine, logText)
			}
		}
	})
}

func TestWatchMeshWithFileSIGHUP(t *testing.T) {
	dir := t.TempDir()
	meshFile := filepath.Join(dir, "mesh-with")
	rateFile := filepath.Join(dir, "rate_config.json")
	if err := os.WriteFile(rateFile, []byte("{}\n"), 0644); err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		env := newTestMeshEnv(t)
		defer env.Close()

		meshReloadsBefore := labelMapIntValue(derpReloads, "mesh")
		meshErrorsBefore := labelMapIntValue(derpReloadErrors, "mesh")
		rateReloadsBefore := labelMapIntValue(derpReloads, "rate_limit")
		rateErrorsBefore := labelMapIntValue(derpReloadErrors, "rate_limit")

		sighup := make(chan os.Signal, 1)
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			watchSIGHUP(env.ctx, sighup, env.nodeA.server, rateFile, env.mm, meshFile)
		}()
		// Ensure watcher exits even if an assertion fails mid-test so the
		// synctest bubble never panics on leaked goroutines.
		defer func() {
			env.cancel()
			<-watchDone
		}()
		synctest.Wait()

		assertPeers := func(t *testing.T, want []string) {
			t.Helper()
			slices.Sort(want)
			peers := activePeers(env.mm)
			got := make([]string, len(peers))
			for i, p := range peers {
				got[i] = p.host
			}
			if !slices.Equal(got, want) {
				t.Fatalf("active peers = %v; want %v", got, want)
			}
		}

		// Write B and signal SIGHUP.
		if err := os.WriteFile(meshFile, []byte("derpb.example.com/10.0.0.2\n"), 0644); err != nil {
			t.Fatal(err)
		}
		sighup <- syscall.SIGHUP
		synctest.Wait()
		assertPeers(t, []string{"derpb.example.com"})

		// Verify live packet forwarding works over the SIGHUP-loaded peer.
		clientA, _ := connectTestClient(t, env.nodeA)
		defer clientA.Close()
		clientB, pubB := connectTestClient(t, env.nodeB)
		defer clientB.Close()
		synctest.Wait()
		expectRelayDelivery(t, clientA, clientB, pubB, "sighup-b")

		// Write invalid content to both files and signal SIGHUP: B must stay active.
		if err := os.WriteFile(meshFile, []byte("bad/peer/entry\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rateFile, []byte("not-json"), 0644); err != nil {
			t.Fatal(err)
		}
		sighup <- syscall.SIGHUP
		synctest.Wait()
		assertPeers(t, []string{"derpb.example.com"})

		// Replace mesh with C and restore valid rate config, then signal SIGHUP.
		if err := os.WriteFile(meshFile, []byte("derpc.example.com/10.0.0.3\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rateFile, []byte("{}\n"), 0644); err != nil {
			t.Fatal(err)
		}
		sighup <- syscall.SIGHUP
		synctest.Wait()
		assertPeers(t, []string{"derpc.example.com"})

		clientC, pubC := connectTestClient(t, env.nodeC)
		defer clientC.Close()
		synctest.Wait()
		expectRelayDelivery(t, clientA, clientC, pubC, "sighup-c")

		if got := labelMapIntValue(derpReloads, "mesh") - meshReloadsBefore; got != 2 {
			t.Errorf("derp_reloads{component=\"mesh\"} delta = %d; want 2", got)
		}
		if got := labelMapIntValue(derpReloadErrors, "mesh") - meshErrorsBefore; got != 1 {
			t.Errorf("derp_reload_errors{component=\"mesh\"} delta = %d; want 1", got)
		}
		if got := labelMapIntValue(derpReloads, "rate_limit") - rateReloadsBefore; got != 2 {
			t.Errorf("derp_reloads{component=\"rate_limit\"} delta = %d; want 2", got)
		}
		if got := labelMapIntValue(derpReloadErrors, "rate_limit") - rateErrorsBefore; got != 1 {
			t.Errorf("derp_reload_errors{component=\"rate_limit\"} delta = %d; want 1", got)
		}

		// Verify Prometheus exposition format matches derp_reloads / derp_reload_errors.
		var prom bytes.Buffer
		varz.WritePrometheusExpvar(&prom, expvar.KeyValue{Key: "counter_derp_reloads", Value: derpReloads})
		varz.WritePrometheusExpvar(&prom, expvar.KeyValue{Key: "counter_derp_reload_errors", Value: derpReloadErrors})
		for _, wantSub := range []string{
			"# TYPE derp_reloads counter\n",
			`derp_reloads{component="mesh"} `,
			`derp_reloads{component="rate_limit"} `,
			"# TYPE derp_reload_errors counter\n",
			`derp_reload_errors{component="mesh"} `,
			`derp_reload_errors{component="rate_limit"} `,
		} {
			if !strings.Contains(prom.String(), wantSub) {
				t.Errorf("prometheus output missing %q:\n%s", wantSub, prom.String())
			}
		}

		// Explicitly verify watcher exits promptly on context cancel.
		env.cancel()
		synctest.Wait()
		select {
		case <-watchDone:
		case <-time.After(time.Second):
			t.Fatal("watchSIGHUP did not exit on context cancel")
		}
	})
}

func TestWatchMeshWithFileSIGHUPDeletedFile(t *testing.T) {
	meshFile := filepath.Join(t.TempDir(), "mesh-with")
	if err := os.WriteFile(meshFile, []byte("derpb.example.com/10.0.0.2\n"), 0644); err != nil {
		t.Fatal(err)
	}

	synctest.Test(t, func(t *testing.T) {
		env := newTestMeshEnv(t)
		defer env.Close()

		meshErrorsBefore := labelMapIntValue(derpReloadErrors, "mesh")

		// Start with the file already present and loaded.
		peers, err := parseMeshWithFile(meshFile)
		if err != nil {
			t.Fatalf("parseMeshWithFile: %v", err)
		}
		if err := env.mm.Reconcile(peers); err != nil {
			t.Fatalf("initial Reconcile: %v", err)
		}
		synctest.Wait()

		sighup := make(chan os.Signal, 1)
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			watchSIGHUP(env.ctx, sighup, env.nodeA.server, "", env.mm, meshFile)
		}()
		defer func() {
			env.cancel()
			<-watchDone
		}()
		synctest.Wait()

		clientA, _ := connectTestClient(t, env.nodeA)
		defer clientA.Close()
		clientB, pubB := connectTestClient(t, env.nodeB)
		defer clientB.Close()
		synctest.Wait()
		expectRelayDelivery(t, clientA, clientB, pubB, "before-delete")

		// Delete the file and send SIGHUP: existing mesh peers and live
		// forwarding must remain untouched, and reload errors must increment.
		if err := os.Remove(meshFile); err != nil {
			t.Fatal(err)
		}
		sighup <- syscall.SIGHUP
		synctest.Wait()

		wantB := []meshPeer{{host: "derpb.example.com", dialHost: "10.0.0.2"}}
		if got := activePeers(env.mm); !slices.Equal(got, wantB) {
			t.Fatalf("activePeers after SIGHUP on deleted file = %+v; want %+v", got, wantB)
		}
		if got := env.creates["derpb.example.com"].Load(); got != 1 {
			t.Fatalf("derpb create count = %d; want 1 (peer connection disturbed)", got)
		}
		if got := env.mm.numActivePeers.Value(); got != 1 {
			t.Fatalf("numActivePeers = %d; want 1", got)
		}
		if got := labelMapIntValue(derpReloadErrors, "mesh") - meshErrorsBefore; got != 1 {
			t.Fatalf("derp_reload_errors{component=\"mesh\"} delta = %d; want 1", got)
		}
		if !strings.Contains(env.logs.String(), "mesh peers reload failed (keeping existing peers)") {
			t.Fatalf("expected reload failure warning in logs:\n%s", env.logs.String())
		}
		expectRelayDelivery(t, clientA, clientB, pubB, "after-delete-sighup")

		// Recreate the file with C and send SIGHUP to confirm recovery works.
		if err := os.WriteFile(meshFile, []byte("derpc.example.com/10.0.0.3\n"), 0644); err != nil {
			t.Fatal(err)
		}
		sighup <- syscall.SIGHUP
		synctest.Wait()

		wantC := []meshPeer{{host: "derpc.example.com", dialHost: "10.0.0.3"}}
		if got := activePeers(env.mm); !slices.Equal(got, wantC) {
			t.Fatalf("activePeers after recreating file = %+v; want %+v", got, wantC)
		}
		clientC, pubC := connectTestClient(t, env.nodeC)
		defer clientC.Close()
		synctest.Wait()
		expectRelayDelivery(t, clientA, clientC, pubC, "after-recreate-sighup")
	})
}

// TestMeshManagerReconcileStopTimeout exercises a wedged dial holding
// derphttp.Client.mu. It does not run inside synctest.Test because
// Client.Close blocks on sync.Mutex.Lock, which is not durably blocking in
// synctest and would prevent the fake clock from advancing.
func TestMeshManagerReconcileStopTimeout(t *testing.T) {
	s := derpserver.New(key.NewNode(), t.Logf)
	defer s.Close()
	if err := s.SetMeshKey(testMeshKey); err != nil {
		t.Fatal(err)
	}

	var logs tstest.MemLogger
	logf := func(format string, args ...any) {
		t.Logf(format, args...)
		logs.Logf(format, args...)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	mm := newMeshManager(ctx, s, logf)
	mm.stopTimeout = 25 * time.Millisecond
	defer mm.Close()

	dialStarted := make(chan struct{})
	signalDialStarted := sync.OnceFunc(func() { close(dialStarted) })
	unblockDial := make(chan struct{})
	dialExited := make(chan struct{})
	signalDialExited := sync.OnceFunc(func() { close(dialExited) })

	mm.newClient = func(peer meshPeer, peerLogf logger.Logf) (*derphttp.Client, error) {
		c, err := derphttp.NewClient(s.PrivateKey(), "http://"+peer.host+"/derp", peerLogf, netmon.NewStatic())
		if err != nil {
			return nil, err
		}
		c.MeshKey = s.MeshKey()
		c.WatchConnectionChanges = true
		c.SetURLDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			signalDialStarted()
			<-unblockDial
			signalDialExited()
			return nil, errors.New("wedged dial aborted")
		})
		return c, nil
	}

	if err := mm.Reconcile([]meshPeer{{host: "stuck.example.com", dialHost: "stuck.example.com"}}); err != nil {
		t.Fatalf("initial Reconcile: %v", err)
	}
	<-dialStarted

	mm.mu.Lock()
	peerDone := mm.active[meshPeer{host: "stuck.example.com", dialHost: "stuck.example.com"}].done
	mm.mu.Unlock()

	// Removing the peer while its dial ignores ctx must not block Reconcile
	// indefinitely: stopPeers should time out after stopTimeout and continue
	// teardown in the background.
	if err := mm.Reconcile(nil); err != nil {
		t.Fatalf("Reconcile(nil): %v", err)
	}
	if got := activePeers(mm); len(got) != 0 {
		t.Fatalf("activePeers = %+v; want empty", got)
	}
	if !strings.Contains(logs.String(), "timed out after 25ms waiting for 1 removed mesh peer(s) to stop") {
		t.Fatalf("missing timeout warning in logs:\n%s", logs.String())
	}

	// Unblock the wedged dial and verify background teardown completes cleanly.
	close(unblockDial)
	<-dialExited
	<-peerDone
}
