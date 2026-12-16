// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"cmp"
	"context"
	"errors"
	"expvar"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/metrics"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/util/set"
)

// meshPeer is a peer entry parsed from --mesh-with or --mesh-with-file.
// host is the TLS/HTTP hostname (with optional ":port") and dialHost is the
// address dialed when connecting (equal to host when no "/dialHost" suffix
// was given).
type meshPeer struct {
	host     string
	dialHost string
}

func (p meshPeer) String() string {
	if p.dialHost != p.host {
		return p.host + "/" + p.dialHost
	}
	return p.host
}

func compareMeshPeer(a, b meshPeer) int {
	return cmp.Or(cmp.Compare(a.host, b.host), cmp.Compare(a.dialHost, b.dialHost))
}

func formatMeshPeers(peers []meshPeer) string {
	sorted := slices.Clone(peers)
	slices.SortFunc(sorted, compareMeshPeer)
	strs := make([]string, len(sorted))
	for i, p := range sorted {
		strs[i] = p.String()
	}
	return strings.Join(strs, ", ")
}

// activeMeshPeer tracks a running RunWatchConnectionLoop goroutine and its
// underlying client for one meshPeer.
type activeMeshPeer struct {
	peer   meshPeer
	client *derphttp.Client
	cancel context.CancelFunc
	done   chan struct{}
}

// meshStopTimeout bounds how long Reconcile and Close wait for removed peer
// watchers to finish tearing down before logging and continuing in the
// background. It exceeds derphttp.Client's 10s connect timeout so normal
// teardowns complete synchronously while a wedged dial cannot stall SIGHUP
// reloads indefinitely.
const meshStopTimeout = 15 * time.Second

// meshManager manages the set of active outbound mesh connections for a
// derpserver.Server and supports live reconciliation without disturbing
// unchanged peer connections.
type meshManager struct {
	ctx         context.Context
	s           *derpserver.Server
	logf        logger.Logf
	stopTimeout time.Duration

	// newClient creates the derphttp.Client for a peer. Set to defaultNewClient
	// by newMeshManager and may be overridden in tests.
	newClient func(peer meshPeer, logf logger.Logf) (*derphttp.Client, error)

	numActivePeers expvar.Int

	// mu guards the following fields.
	mu     sync.Mutex
	closed bool
	active map[meshPeer]*activeMeshPeer
}

func newMeshManager(ctx context.Context, s *derpserver.Server, logf logger.Logf) *meshManager {
	mm := &meshManager{
		ctx:         ctx,
		s:           s,
		logf:        logf,
		stopTimeout: meshStopTimeout,
		active:      make(map[meshPeer]*activeMeshPeer),
	}
	mm.newClient = mm.defaultNewClient
	return mm
}

// ExpVar returns an expvar.Var exporting mesh peer count metrics.
func (m *meshManager) ExpVar() expvar.Var {
	s := new(metrics.Set)
	s.Set("gauge_active_peers", &m.numActivePeers)
	return s
}

func missingMeshKeyError(flagName string) error {
	return fmt.Errorf("%s requires a mesh key (--mesh-psk-file, --secrets-url, or %s in --dev mode)", flagName, meshKeyEnvVar)
}

// startMesh initializes a meshManager from either --mesh-with or
// --mesh-with-file (which are mutually exclusive). When --mesh-with-file does
// not exist yet at startup, startMesh logs a warning and returns an active
// manager with zero peers ready to reload on SIGHUP.
func startMesh(ctx context.Context, s *derpserver.Server, meshWithFlag, meshWithFileFlag string) (*meshManager, error) {
	if meshWithFlag != "" && meshWithFileFlag != "" {
		return nil, errors.New("--mesh-with and --mesh-with-file are mutually exclusive")
	}
	mm := newMeshManager(ctx, s, log.Printf)
	if meshWithFlag == "" && meshWithFileFlag == "" {
		return mm, nil
	}
	if !s.HasMeshKey() {
		if meshWithFileFlag != "" {
			return nil, missingMeshKeyError("--mesh-with-file")
		}
		return nil, missingMeshKeyError("--mesh-with")
	}

	var peers []meshPeer
	var err error
	switch {
	case meshWithFileFlag != "":
		peers, err = parseMeshWithFile(meshWithFileFlag)
		if errors.Is(err, os.ErrNotExist) {
			mm.logf("derper: mesh-with file %q does not exist yet; starting with no mesh peers (will reload on SIGHUP)", meshWithFileFlag)
			return mm, nil
		}
		if err != nil {
			return nil, fmt.Errorf("reading --mesh-with-file %q: %w", meshWithFileFlag, err)
		}
	case meshWithFlag != "":
		peers, err = parseLegacyMeshWith(meshWithFlag)
		if err != nil {
			return nil, err
		}
	}
	if err := mm.Reconcile(peers); err != nil {
		return nil, err
	}
	return mm, nil
}

// parseLegacyMeshWith parses the comma-separated --mesh-with flag preserving
// historical behavior: entries are split only on "," and "/" and passed
// verbatim without comment stripping, normalization, or duplicate-host
// rejection.
func parseLegacyMeshWith(s string) ([]meshPeer, error) {
	var peers []meshPeer
	for hostTuple := range strings.SplitSeq(s, ",") {
		hostParts := strings.Split(hostTuple, "/")
		if len(hostParts) > 2 {
			return nil, fmt.Errorf("too many components in host tuple %q", hostTuple)
		}
		host := hostParts[0]
		dialHost := host
		if len(hostParts) == 2 {
			dialHost = hostParts[1]
		}
		peers = append(peers, meshPeer{host: host, dialHost: dialHost})
	}
	return peers, nil
}

// parseMeshPeer parses and normalizes a single "host[:port]" or
// "host[:port]/dialHost" entry from a --mesh-with-file. DNS hostnames are
// lowercased with any trailing dot stripped; IPv6 zones preserve case.
func parseMeshPeer(hostTuple string) (meshPeer, error) {
	hostParts := strings.Split(hostTuple, "/")
	if len(hostParts) > 2 {
		return meshPeer{}, fmt.Errorf("too many components in host tuple %q", hostTuple)
	}
	host, err := normalizeMeshAddr(hostParts[0], true)
	if err != nil {
		return meshPeer{}, fmt.Errorf("invalid host in tuple %q: %w", hostTuple, err)
	}
	dialHost := host
	if len(hostParts) == 2 {
		dialHost, err = normalizeMeshAddr(hostParts[1], false)
		if err != nil {
			return meshPeer{}, fmt.Errorf("invalid dial host in tuple %q: %w", hostTuple, err)
		}
	}
	return meshPeer{host: host, dialHost: dialHost}, nil
}

// normalizeMeshAddr trims whitespace, validates, and normalizes a host or
// host:port string. Bare IP addresses (including IPv6 with case-sensitive
// zones) are canonicalized via netip.ParseAddr; DNS hostnames are lowercased
// with any trailing dot removed and validated as RFC 1123 labels.
func normalizeMeshAddr(raw string, allowPort bool) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty address")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("invalid whitespace in %q", s)
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String(), nil
	}
	if allowPort {
		if h, p, err := net.SplitHostPort(s); err == nil {
			portNum, err := strconv.ParseUint(p, 10, 16)
			if err != nil || portNum == 0 {
				return "", fmt.Errorf("invalid port %q", p)
			}
			normHost, err := normalizeMeshHostOnly(h)
			if err != nil {
				return "", err
			}
			return net.JoinHostPort(normHost, strconv.FormatUint(portNum, 10)), nil
		}
	}
	return normalizeMeshHostOnly(s)
}

func normalizeMeshHostOnly(s string) (string, error) {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String(), nil
	}
	host := strings.TrimSuffix(strings.ToLower(s), ".")
	if host == "" {
		return "", errors.New("empty host")
	}
	if len(host) > 253 {
		return "", fmt.Errorf("hostname %q exceeds 253 bytes", host)
	}
	for label := range strings.SplitSeq(host, ".") {
		if !isValidDNSLabel(label) {
			return "", fmt.Errorf("invalid hostname %q", s)
		}
	}
	return host, nil
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// parseMeshWith parses a comma- and/or newline-separated list of mesh peer
// tuples ("host[:port]" or "host[:port]/dialHost") for --mesh-with-file.
// Blank lines and '#' comments are ignored, hostnames are normalized, exact
// duplicates are deduplicated, and conflicting dialHosts for the same host
// return an error.
func parseMeshWith(s string) ([]meshPeer, error) {
	var peers []meshPeer
	seenHost := make(map[string]string)
	for line := range strings.SplitSeq(s, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for raw := range strings.SplitSeq(line, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			p, err := parseMeshPeer(raw)
			if err != nil {
				return nil, err
			}
			if prevDial, dup := seenHost[p.host]; dup {
				if prevDial != p.dialHost {
					return nil, fmt.Errorf("conflicting dial hosts for %q: %q and %q", p.host, prevDial, p.dialHost)
				}
				continue
			}
			seenHost[p.host] = p.dialHost
			peers = append(peers, p)
		}
	}
	return peers, nil
}

// parseMeshWithFile reads path and parses it with parseMeshWith.
func parseMeshWithFile(path string) ([]meshPeer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseMeshWith(string(b))
}

func (m *meshManager) defaultNewClient(peer meshPeer, logf logger.Logf) (*derphttp.Client, error) {
	netMon := netmon.NewStatic() // good enough for cmd/derper; no need for netns fanciness
	c, err := derphttp.NewClient(m.s.PrivateKey(), "https://"+peer.host+"/derp", logf, netMon)
	if err != nil {
		return nil, err
	}
	c.MeshKey = m.s.MeshKey()
	c.WatchConnectionChanges = true

	logf("will dial %q for %q", peer.dialHost, peer.host)
	if peer.dialHost != peer.host {
		var d net.Dialer
		c.SetURLDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				logf("failed to split %q: %v", addr, err)
				return nil, err
			}
			dialAddr := net.JoinHostPort(peer.dialHost, port)
			logf("dialing %q instead of %q", dialAddr, addr)
			return d.DialContext(ctx, network, dialAddr)
		})
	}
	return c, nil
}

// ReloadFile reads path and reconciles the active mesh peers to match it.
// On read or parse error, existing active mesh peers are left untouched.
func (m *meshManager) ReloadFile(path string) error {
	peers, err := parseMeshWithFile(path)
	if err != nil {
		return err
	}
	return m.Reconcile(peers)
}

type reconcileResult struct {
	toStop   []*activeMeshPeer
	oldPeers []meshPeer
	newPeers []meshPeer
	added    int
}

// Reconcile updates the active mesh peer watchers to match peers.
// Unchanged peers keep their existing connections; added peers are started in
// slice order; removed peers are closed and waited for (up to stopTimeout) to
// clear their packet forwarders.
func (m *meshManager) Reconcile(peers []meshPeer) error {
	if len(peers) > 0 && !m.s.HasMeshKey() {
		return missingMeshKeyError("meshing")
	}

	res, err := m.applyPeers(peers)
	if err != nil {
		return err
	}

	m.stopPeers(res.toStop)
	m.logf("derper: mesh reconciled (added=%d removed=%d): old=[%s] new=[%s]",
		res.added, len(res.toStop), formatMeshPeers(res.oldPeers), formatMeshPeers(res.newPeers))
	return nil
}

func (m *meshManager) stopPeers(toStop []*activeMeshPeer) {
	if len(toStop) == 0 {
		return
	}
	slices.SortFunc(toStop, func(a, b *activeMeshPeer) int {
		return compareMeshPeer(a.peer, b.peer)
	})
	for _, ap := range toStop {
		m.logf("derper: removing mesh peer %q (dial %q)", ap.peer.host, ap.peer.dialHost)
		ap.cancel()
	}

	var wg sync.WaitGroup
	for _, ap := range toStop {
		wg.Go(func() {
			ap.client.Close()
			<-ap.done
		})
	}

	allDone := make(chan struct{})
	go func() {
		defer close(allDone)
		wg.Wait()
	}()

	timer := time.NewTimer(m.stopTimeout)
	defer timer.Stop()
	select {
	case <-allDone:
		return
	case <-timer.C:
		m.logf("derper: timed out after %v waiting for %d removed mesh peer(s) to stop; continuing teardown in background", m.stopTimeout, len(toStop))
	}
}

func (m *meshManager) applyPeers(peers []meshPeer) (reconcileResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return reconcileResult{}, errors.New("mesh manager is closed")
	}

	oldPeers := make([]meshPeer, 0, len(m.active))
	for p := range m.active {
		oldPeers = append(oldPeers, p)
	}

	want := set.SetOf(peers)

	// Build all new clients in slice order before mutating active state so any
	// error leaves existing peers undisturbed.
	type pendingPeer struct {
		peer   meshPeer
		client *derphttp.Client
		logf   logger.Logf
	}
	var toAdd []pendingPeer
	added := make(set.Set[meshPeer], len(peers))
	for _, p := range peers {
		if _, exists := m.active[p]; exists || added.Contains(p) {
			continue
		}
		peerLogf := logger.WithPrefix(m.logf, fmt.Sprintf("mesh(%q): ", p.host))
		c, err := m.newClient(p, peerLogf)
		if err != nil {
			for _, pp := range toAdd {
				pp.client.Close()
			}
			return reconcileResult{}, err
		}
		added.Add(p)
		toAdd = append(toAdd, pendingPeer{peer: p, client: c, logf: peerLogf})
	}

	var toStop []*activeMeshPeer
	for p, ap := range m.active {
		if !want.Contains(p) {
			toStop = append(toStop, ap)
			delete(m.active, p)
		}
	}

	for _, pp := range toAdd {
		peerCtx, cancel := context.WithCancel(m.ctx)
		done := make(chan struct{})
		add := func(msg derp.PeerPresentMessage) { m.s.AddPacketForwarder(msg.Key, pp.client) }
		remove := func(msg derp.PeerGoneMessage) { m.s.RemovePacketForwarder(msg.Peer, pp.client) }
		m.active[pp.peer] = &activeMeshPeer{
			peer:   pp.peer,
			client: pp.client,
			cancel: cancel,
			done:   done,
		}
		m.logf("derper: adding mesh peer %q (dial %q)", pp.peer.host, pp.peer.dialHost)
		go func() {
			defer close(done)
			pp.client.RunWatchConnectionLoop(peerCtx, m.s.PublicKey(), pp.logf, add, remove, nil)
		}()
	}

	m.numActivePeers.Set(int64(len(m.active)))

	newPeers := make([]meshPeer, 0, len(m.active))
	for p := range m.active {
		newPeers = append(newPeers, p)
	}

	return reconcileResult{
		toStop:   toStop,
		oldPeers: oldPeers,
		newPeers: newPeers,
		added:    len(toAdd),
	}, nil
}

// Close stops all active mesh peer watchers and waits for them to exit.
func (m *meshManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	toStop := make([]*activeMeshPeer, 0, len(m.active))
	for _, ap := range m.active {
		toStop = append(toStop, ap)
	}
	clear(m.active)
	m.numActivePeers.Set(0)
	m.mu.Unlock()

	m.stopPeers(toStop)
}
