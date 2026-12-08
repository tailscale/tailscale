// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package rdp registers the Tailscale RDP server feature, which intercepts
// incoming Tailscale TCP connections on port 3389 when enabled via
// "tailscale set --rdp" and serves the local GUI desktop using yardparty.
package rdp

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/bradfitz/yardparty/rdp"
	"github.com/bradfitz/yardparty/synth"
	"tailscale.com/envknob"
	"tailscale.com/feature"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/ipset"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/util/mak"
)

const (
	featureName = "rdp"
	rdpPort     = 3389
)

var (
	debugRDP   = envknob.RegisterBool("TS_DEBUG_RDP")
	rdpBackend = envknob.RegisterString("TS_RDP_BACKEND")
)

func init() {
	if !feature.Register(featureName) {
		return
	}
	ipnext.RegisterExtension(featureName, newExtension)
	ipnlocal.HookTCPHandlerForDst.Add(tcpHandlerForDst)
	registerChildProc()
}

// allowAllIPs reports true for every IP address.
func allowAllIPs(netip.Addr) bool { return true }

type extension struct {
	logf    logger.Logf
	varRoot string
	host    ipnext.Host

	runRDP   atomic.Bool
	allowSrc syncs.AtomicValue[func(netip.Addr) bool]

	mu       sync.Mutex
	shutDown bool
	platform platformState
	certs    *certManager
	conns    map[net.Conn]struct{}

	wg sync.WaitGroup
}

func newExtension(logf logger.Logf, sb ipnext.SafeBackend) (ipnext.Extension, error) {
	ext := &extension{
		logf:    logger.WithPrefix(logf, "rdp: "),
		varRoot: sb.TailscaleVarRoot(),
	}
	ext.allowSrc.Store(ipset.FalseContainsIPFunc())
	return ext, nil
}

// Name implements [ipnext.Extension].
func (e *extension) Name() string { return featureName }

// Init implements [ipnext.Extension].
func (e *extension) Init(h ipnext.Host) error {
	e.host = h
	h.Hooks().ProfileStateChange.Add(e.onProfileStateChange)
	h.Hooks().OnSelfChange.Add(e.onSelfChange)
	h.Hooks().OnPeerUpdate.Add(e.onPeerUpdate)
	h.Hooks().OnNetMapToggle.Add(e.onNetMapToggle)
	h.Hooks().ShouldInterceptTCP.Add(e.shouldInterceptTCP)

	e.setRunRDP(h.Profiles().CurrentPrefs())
	return nil
}

// Shutdown implements [ipnext.Extension].
func (e *extension) Shutdown() error {
	e.mu.Lock()
	e.shutDown = true
	e.runRDP.Store(false)
	e.allowSrc.Store(ipset.FalseContainsIPFunc())
	conns := e.takeConnsLocked()
	stopPlatform := e.platform.detach()
	e.mu.Unlock()

	for _, c := range conns {
		c.Close()
	}
	if stopPlatform != nil {
		stopPlatform()
	}
	e.wg.Wait()
	return nil
}

func (e *extension) takeConnsLocked() []net.Conn {
	if len(e.conns) == 0 {
		return nil
	}
	out := make([]net.Conn, 0, len(e.conns))
	for c := range e.conns {
		out = append(out, c)
	}
	clear(e.conns)
	return out
}

func (e *extension) onProfileStateChange(_ ipn.LoginProfileView, prefs ipn.PrefsView, _ bool) {
	e.setRunRDP(prefs)
}

func (e *extension) onSelfChange(tailcfg.NodeView) {
	if !e.runRDP.Load() {
		return
	}
	e.rebuildAllowSrc()
}

func (e *extension) onPeerUpdate() {
	if !e.runRDP.Load() {
		return
	}
	e.rebuildAllowSrc()
}

func (e *extension) onNetMapToggle(*netmap.NetworkMap) {
	if !e.runRDP.Load() {
		return
	}
	e.rebuildAllowSrc()
}

func (e *extension) setRunRDP(prefs ipn.PrefsView) {
	want := prefs.Valid() && prefs.RunRDP()

	e.mu.Lock()
	if e.shutDown {
		want = false
	}
	prev := e.runRDP.Swap(want)
	var conns []net.Conn
	var stopPlatform func()
	if want && !prev {
		e.platform.start(e)
	} else if !want && prev {
		conns = e.takeConnsLocked()
		stopPlatform = e.platform.detach()
	}
	e.mu.Unlock()

	e.rebuildAllowSrc()

	if want && !prev {
		e.logf("RDP server enabled on port %d", rdpPort)
	} else if !want && prev {
		e.logf("RDP server disabled")
	}

	for _, c := range conns {
		c.Close()
	}
	if stopPlatform != nil {
		e.wg.Go(stopPlatform)
	}
}

// rebuildAllowSrc recomputes the lock-free source IP predicate used on the
// inbound packet hot path. Tagged nodes accept connections from any peer
// permitted by the tailnet packet filter. Untagged (human-owned) nodes only
// intercept connections from other untagged nodes owned by the same user.
func (e *extension) rebuildAllowSrc() {
	if !e.runRDP.Load() || e.host == nil {
		e.allowSrc.Store(ipset.FalseContainsIPFunc())
		return
	}
	nb := e.host.NodeBackend()
	if nb == nil {
		e.allowSrc.Store(ipset.FalseContainsIPFunc())
		return
	}
	self := nb.Self()
	if !self.Valid() {
		e.allowSrc.Store(ipset.FalseContainsIPFunc())
		return
	}
	if self.IsTagged() {
		e.allowSrc.Store(allowAllIPs)
		return
	}
	selfUser := self.User()
	if selfUser.IsZero() {
		e.allowSrc.Store(ipset.FalseContainsIPFunc())
		return
	}
	var prefixes []netip.Prefix
	for _, peer := range nb.Peers() {
		if !peer.Valid() || peer.IsTagged() || peer.User() != selfUser {
			continue
		}
		for _, pfx := range peer.Addresses().All() {
			if pfx.IsSingleIP() {
				prefixes = append(prefixes, pfx)
			}
		}
	}
	e.allowSrc.Store(ipset.NewContainsIPFunc(views.SliceOf(prefixes)))
}

func (e *extension) shouldInterceptTCP(src netip.Addr, dstPort uint16) bool {
	if dstPort != rdpPort || !e.runRDP.Load() {
		return false
	}
	return e.allowSrc.Load()(src.Unmap())
}

func tcpHandlerForDst(b *ipnlocal.LocalBackend, src, dst netip.AddrPort) func(net.Conn) error {
	if dst.Port() != rdpPort {
		return nil
	}
	e, ok := ipnlocal.GetExt[*extension](b)
	if !ok || !e.shouldInterceptTCP(src.Addr(), dst.Port()) {
		return nil
	}
	return func(c net.Conn) error {
		return e.handleConn(b, src, c)
	}
}

func (e *extension) handleConn(b *ipnlocal.LocalBackend, src netip.AddrPort, c net.Conn) error {
	e.mu.Lock()
	if e.shutDown || !e.runRDP.Load() {
		e.mu.Unlock()
		c.Close()
		return nil
	}
	mak.Set(&e.conns, c, struct{}{})
	cm := e.certManagerLocked()
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		delete(e.conns, c)
		e.mu.Unlock()
	}()

	if node, user, ok := b.WhoIs("tcp", src); ok {
		e.logf("accepted connection from %v (node %q, user %q)", src, strings.TrimSuffix(node.Name(), "."), user.LoginName)
	} else {
		e.logf("accepted connection from %v", src)
	}

	srv := &rdp.Server{
		TLSConfig: &tls.Config{
			GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
				return cm.getCertificate(b, hi)
			},
		},
		Logf:    e.logf,
		Verbose: debugRDP(),
		NewSession: func(ci *rdp.ConnInfo) (rdp.Desktop, error) {
			if !e.shouldInterceptTCP(src.Addr(), rdpPort) {
				return nil, errors.New("RDP access is not authorized")
			}
			if rdpBackend() == "synth" {
				return synth.New(1280, 800), nil
			}
			return e.platform.newDesktop(e)
		},
	}

	err := srv.ServeConn(c)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		e.logf("connection from %v ended with error: %v", src, err)
	} else {
		e.logf("connection from %v closed", src)
	}
	return err
}

func (e *extension) certManagerLocked() *certManager {
	if e.certs == nil {
		e.certs = newCertManager(e.logf, e.varRoot, &e.wg)
	}
	return e.certs
}
