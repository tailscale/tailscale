// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package mdnsrelay registers the mDNS relay feature, which makes link-local
// service discovery (mDNS, also known as Bonjour or Avahi) work between
// devices on a tailnet. It makes things like AirPrint, Time Machine, AirPlay
// targets and DNS-SD browsing see services on the other side of the tailnet,
// as if the two networks were one.
//
// # Using it
//
// Turn it on, on each device that should take part:
//
//	tailscale set --mdns-relay
//
// That is all. Devices that belong to the same user and have the feature on
// find each other automatically. Devices owned by other users, or tagged
// devices, take part when the ACL grants them the
// "tailscale.com/cap/mdns-relay" capability in both directions.
//
// A control plane that does not know that capability rejects it in an ACL
// ("capability name must not be in the tailscale.com domain"). The ACL can
// then grant a capability of its own, with a name in a domain of your choice,
//
//	"grants": [{
//	    "src": ["tag:a"], "dst": ["tag:b"],
//	    "app": {"example.com/cap/mdns-relay": [{}]}
//	}]
//
// (and the same from tag:b to tag:a), if every node that takes part has the
// name in the TS_MDNS_RELAY_CAP environment variable of its tailscaled, for
// example in /etc/default/tailscaled on Linux. Nodes accept both names.
//
// # How it works
//
// Tailscale carries IP unicast, and mDNS is link-local multicast, so a packet
// never crosses by itself. Each participating node therefore runs a small
// relay, in the style of an Avahi reflector or a router's mDNS repeater, but
// over the tailnet:
//
//   - It listens for mDNS on the node's physical LAN interfaces, next to the
//     host's own responder, and forwards each datagram to the other
//     participating nodes over PeerAPI.
//   - It multicasts the datagrams it receives from peers onto its own LAN
//     interfaces, where the host's mDNS responder and every other device on the
//     LAN hear them.
//
// A datagram travels exactly one hop, from the LAN where it was heard to the
// LAN where it is replayed, so there is no way for it to loop around the
// tailnet. Replaying involves a few details that matter in practice:
//
//   - A node's own LAN addresses in the records it forwards are replaced by
//     its Tailscale addresses, so a service hosted on a node can be reached
//     from wherever it is discovered. Addresses of other devices on the LAN
//     (a printer, say) are left alone: they are reachable if the node
//     advertises a subnet route that covers them.
//
//   - The "unicast response" (QU) bit is cleared on forwarded queries so
//     answers come back by multicast, where the relay can hear them.
//
//   - Datagrams we multicast ourselves are recognized when they loop back,
//     datagrams that a peer heard on a LAN we are on too are dropped, and
//     datagrams that carry our own Tailscale address (an echo of our own
//     announcement) are dropped.
//
//   - A node does not publish a peer's Tailscale address on a LAN the peer is
//     on. The peer's own responder holds its name there, with its LAN
//     address, and a second, different address for the same name is a name
//     conflict: the responder renames itself, announces the new name, and
//     is answered with the conflict again. A host with several networks (a
//     Docker bridge, a second card) announces its name on each, and its
//     relay replaces the address on every one with the same Tailscale
//     address, so a node on the host's LAN would put exactly that on it, for
//     all the announcements it did not hear there itself. A node learns
//     that a peer is on one of its LANs when something the peer had to
//     rewrite is something the node heard on that LAN too (which only a host
//     on it can have sent), and remembers it for that interface for five
//     minutes since the last time, or until the interface joins another
//     network. Meanwhile nothing the peer sends that carries its Tailscale
//     address is injected there; everything else is.
//
//     The tunnel is quicker than the LAN (Wi-Fi delays multicast for the
//     access point's beacon), so a peer's copy of what it said on a shared
//     LAN is here before the original is. So that this is not taken for a
//     peer that is somewhere else, a datagram in which the peer replaced
//     addresses of its own is held for a second before it is put on a LAN;
//     the original is heard meanwhile, which drops the copy and is the proof
//     the peer is on that LAN. That is only done for a peer that could be on
//     one of our LANs, going by the addresses where it says it can be
//     reached; everything else is put on the LAN at once.
//
//   - A "legacy" unicast query (RFC 6762 section 6.7), the kind a simple
//     resolver or a tool such as "drill -p 5353 @224.0.0.251" sends from a
//     port other than 5353, is relayed as the ordinary question it is, with
//     its ID zeroed. The relay remembers who asked and, when a peer's answer
//     to that question comes back, also sends the asker a direct reply from
//     port 5353: the asker's own ID and question, the matching records (the
//     rest as additional records) with their TTLs capped at 10 seconds and
//     the cache-flush bit cleared, as the RFC requires. Only a host on the
//     LAN the query came from is ever replied to.
//
//     A query is remembered for a few seconds, and for one more second after
//     its asker has been answered, for the answers other devices give a
//     moment later. So a host that makes lookup after lookup is answered
//     every time, and one that asks again from the same port with the same
//     ID, because the answer never reached it, is answered again. How many
//     queries are remembered, per asker and in all, and how many answers one
//     query gets, is bounded, and so is the rate at which answers are sent;
//     an answer that was not sent for that reason is still owed, and is sent
//     when the device repeats it. An answer a device repeats is not sent to
//     an asker twice, but is sent to every asker waiting for it, even though
//     its multicast copy is dropped as the duplicate it is on the LAN.
//
//     A legacy question is not mistaken for the multicast question of the
//     same text, in either direction, since its asker waits for an answer of
//     its own: it travels to peers marked as legacy (the "legacy" field of a
//     packet item, which nodes that predate it ignore and which exempts
//     nothing but a question), and is only collapsed with its own copies,
//     which two relays that share the asker's LAN forward together.
//
// Because the relay uses ordinary sockets on the physical interfaces, it does
// not depend on the Tailscale interface supporting multicast, which matters on
// macOS and iOS where mDNS responders ignore point-to-point interfaces.
//
// # Freshness
//
// mDNS is conversational, so a datagram that arrives late is worse than one
// that doesn't arrive. A datagram that waits more than a couple of seconds for
// a peer is dropped. Before a node sends anything to a peer it hasn't talked to
// lately, it first sends an empty probe, so that the (possibly slow) setup of
// the tunnel is spent on nothing that can go stale. Receivers remember what
// they heard on their own LAN for a little longer than the longest possible
// delivery delay, which is how nodes that share a LAN avoid putting duplicates
// of each other's traffic on it.
//
// # Limits
//
//   - Only mDNS is relayed, and a legacy query is answered only with what a
//     peer answers while the query is pending. Some legacy resolvers can't
//     take a reply from the responder at all, whoever it is, Avahi included:
//     dig since BIND 9.18 connect()s its UDP socket to the multicast group,
//     and the kernel then hands it nothing but datagrams from the group
//     address, which is not a source address; kdig drops any reply whose
//     source isn't the address it asked. That is a property of such a client
//     and not something a responder can fix. drill, dig before 9.18 and
//     anything else that doesn't check the source are not affected.
//   - A legacy query is multicast on the other LAN as the question it stands
//     for, and the relay there takes that question, for half a second, for
//     its own injection when it hears it back. A client on that LAN who asks
//     the same question, in the same words, in that half second is therefore
//     not relayed, but the client's next retransmission is (RFC 6762 section
//     5.2 has it wait a second between the first two questions), so it is
//     answered a second later and not never. Where two relays share the LAN
//     that the question is multicast on, the one that hears the other's copy
//     before it has heard of the legacy query forwards it back, once, and
//     the question is asked once more on the asker's LAN; nothing repeats it.
//   - Where the sockets that hear the LAN are bound to the multicast group
//     address, the reply to a legacy query is sent from a short-lived socket
//     instead of from one of them. A socket on port 5353 that can send to
//     anyone could also receive the unicast datagrams that belong to the
//     host's own mDNS responder (see multicastConn), so the short-lived one
//     connects to the asker before sending anything, which leaves it nothing
//     else to receive. Where a single wildcard socket does everything
//     (Windows, or wherever binding to the group isn't possible) that socket
//     sends the reply. Failures to reply are counted in the legacy_errors
//     statistic, and queries or answers that were not served (too many
//     pending, rate-limited, or not understood) in legacy_dropped.
//   - Other devices on a LAN, such as a printer, are reachable from the far
//     side only if their node advertises a subnet route that covers them.
//     That is deliberate: the relay only rewrites the addresses of the node
//     itself, and the peers are not meant to reach each other's networks
//     unless the tailnet's policy says so.
//   - What is relayed is replayed onto the physical LAN, so everything on that
//     LAN can see it. Turn the feature on only for nodes whose networks you
//     trust with that.
//   - macOS's private peer-to-peer interfaces (awdl, llw, ...) are never used,
//     and nor are the ports of Linux bridges and bonds (the bridge is).
//   - iOS and Android nodes don't take part. iOS only lets apps use multicast
//     with an entitlement that Apple grants per app, and Android only delivers
//     multicast to an app that holds a MulticastLock; neither can be arranged
//     from this package. (Interfaces are listed through netmon, so the Android
//     app's own interface getter is honored, should it add support.)
//   - Windows can't bind a socket to the multicast group address, so there a
//     single socket bound to the wildcard address is used, which the host's
//     responder shares the port with. See multicastConn.
package mdnsrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/feature"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/localapi"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/logger"
)

const (
	featureName = "mdnsrelay"

	// peerAPIPath is the PeerAPI endpoint peers POST their datagrams to.
	peerAPIPath = "/v0/mdns"

	// Limits on what a peer may send in one request.
	maxRequestBytes   = 1 << 20
	maxRequestPackets = 64

	peersCacheTT = 2 * time.Second
)

func init() {
	if !feature.Register(featureName) {
		return
	}
	ipnext.RegisterExtension(featureName, newExtension)
	ipnlocal.RegisterPeerAPIHandler(peerAPIPath, handlePeerAPI)
	localapi.Register("debug-mdns-relay", serveDebug)
}

// customCap is the value of the TS_MDNS_RELAY_CAP environment variable: the
// name of a capability, in addition to [peercap.MDNSRelay], that authorizes a
// node to relay mDNS with this one. See [relayCaps].
var customCap = envknob.RegisterString("TS_MDNS_RELAY_CAP")

// relayCaps returns the capabilities that authorize a tagged node, or a node
// of another user, to relay mDNS with this node, in both directions: the
// built-in [peercap.MDNSRelay], and the one named by TS_MDNS_RELAY_CAP, if
// that is set.
//
// A control plane accepts a capability in the tailscale.com domain in an ACL
// only if it knows it, so a tailnet whose control plane does not know the
// built-in one ("capability name must not be in the tailscale.com domain")
// grants a capability of its own instead, in a domain its owner chooses, such
// as "example.com/cap/mdns-relay", and the nodes are told its name through the
// variable. Nodes that don't set it ignore it, and every node must grant, and
// be granted, the same name for the two to relay with each other.
func relayCaps() []peercap.Cap {
	caps := []peercap.Cap{peercap.MDNSRelay}
	if c := peercap.Cap(strings.TrimSpace(customCap())); c != "" && c != peercap.MDNSRelay {
		caps = append(caps, c)
	}
	return caps
}

// hasAnyCap reports whether granted holds at least one of caps.
func hasAnyCap(granted tailcfg.PeerCapMap, caps []peercap.Cap) bool {
	for _, c := range caps {
		if granted.HasCapability(c) {
			return true
		}
	}
	return false
}

// batchMsg is the body of a PeerAPI request.
type batchMsg struct {
	Packets []packetItem `json:"packets"`
}

func newExtension(logf logger.Logf, sb ipnext.SafeBackend) (ipnext.Extension, error) {
	return &extension{
		logf: logger.WithPrefix(logf, featureName+": "),
		sb:   sb,
	}, nil
}

// extension is the [ipnext.Extension] that runs the relay while the user has
// the feature enabled and the node is connected to its tailnet.
type extension struct {
	logf logger.Logf
	sb   ipnext.SafeBackend
	host ipnext.Host

	mu       syncs.Mutex
	enabled  bool // the MDNSRelay pref
	running  bool // the backend is in the Running state
	shutdown bool
	ts4, ts6 netip.Addr // this node's Tailscale addresses
	r        *relay     // non-nil while running
	unregNM  func()     // unregisters the netmon callback

	pmu       syncs.Mutex // guards the peer cache
	peersAt   time.Time
	peersList []peerInfo

	self syncs.AtomicValue[*selfInfo]
}

// Name implements [ipnext.Extension].
func (e *extension) Name() string { return featureName }

// Init implements [ipnext.Extension].
func (e *extension) Init(host ipnext.Host) error {
	e.host = host
	_, prefs := host.Profiles().CurrentProfileState()
	e.mu.Lock()
	e.enabled = prefs.MDNSRelay()
	e.mu.Unlock()

	host.Hooks().ProfileStateChange.Add(e.profileStateChanged)
	host.Hooks().BackendStateChange.Add(e.backendStateChanged)
	host.Hooks().OnSelfChange.Add(e.selfChanged)
	if nm, ok := e.sb.Sys().NetMon.GetOK(); ok {
		unreg := nm.RegisterChangeCallback(e.networkChanged)
		e.mu.Lock()
		e.unregNM = unreg
		e.mu.Unlock()
	}
	return nil
}

// Shutdown implements [ipnext.Extension].
func (e *extension) Shutdown() error {
	e.mu.Lock()
	e.shutdown = true
	unreg := e.unregNM
	e.unregNM = nil
	e.reconcileLocked()
	e.mu.Unlock()
	if unreg != nil {
		unreg()
	}
	return nil
}

func (e *extension) profileStateChanged(_ ipn.LoginProfileView, prefs ipn.PrefsView, _ bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.enabled = prefs.MDNSRelay()
	e.reconcileLocked()
}

func (e *extension) backendStateChanged(st ipn.State) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.running = st == ipn.Running
	e.reconcileLocked()
}

func (e *extension) selfChanged(self tailcfg.NodeView) {
	var ts4, ts6 netip.Addr
	if self.Valid() {
		for i := range self.Addresses().Len() {
			a := self.Addresses().At(i).Addr()
			switch {
			case a.Is4() && tsaddr.IsTailscaleIP(a):
				ts4 = a
			case a.Is6() && tsaddr.IsTailscaleIP(a):
				ts6 = a
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ts4, e.ts6 = ts4, ts6
	e.refreshSelfLocked()
}

func (e *extension) networkChanged(*netmon.ChangeDelta) {
	e.mu.Lock()
	e.refreshSelfLocked()
	r := e.r
	e.mu.Unlock()
	if r != nil {
		r.syncLANs()
	}
}

// refreshSelfLocked recomputes the set of this host's own addresses.
func (e *extension) refreshSelfLocked() {
	e.self.Store(computeSelf(e.ts4, e.ts6))
}

func computeSelf(ts4, ts6 netip.Addr) *selfInfo {
	si := &selfInfo{local: make(map[netip.Addr]bool), ts4: ts4, ts6: ts6}
	ifs, err := listIfaces()
	if err != nil {
		return si
	}
	for _, i := range ifs {
		for _, p := range i.Addrs {
			a := p.Addr()
			if a.IsLoopback() || a.IsUnspecified() || tsaddr.IsTailscaleIP(a) {
				continue
			}
			si.local[a] = true
		}
	}
	return si
}

// reconcileLocked starts or stops the relay to match the desired state.
func (e *extension) reconcileLocked() {
	want := e.enabled && e.running && !e.shutdown
	switch {
	case want && e.r == nil:
		e.refreshSelfLocked()
		e.r = newRelay(e.logf, e.newDeps())
		e.r.start()
		e.logf("started")
		if caps := relayCaps(); len(caps) > 1 {
			e.logf("relaying with tagged nodes and nodes of other users that the ACL grants %q", caps[1])
		}
	case !want && e.r != nil:
		r := e.r
		e.r = nil
		// Closing waits for the relay's goroutines. Do it without blocking
		// the caller, which may be holding the LocalBackend lock.
		go r.close()
		e.logf("stopped")
	}
}

func (e *extension) newDeps() deps {
	var client *http.Client
	if d, ok := e.sb.Sys().Dialer.GetOK(); ok {
		client = &http.Client{Transport: d.PeerAPITransport()}
	}
	return deps{
		interfaces: listIfaces,
		openLAN:    openMulticastConn,
		peers:      e.peers,
		self:       e.self.Load,
		now:        e.sb.Clock().Now,
		holdoff:    peerHoldoff,
		send: func(ctx context.Context, p peerInfo, items []packetItem) error {
			if client == nil {
				return fmt.Errorf("no dialer")
			}
			return sendBatch(ctx, client, p, items)
		},
	}
}

// peers returns the nodes to relay to: the user's own untagged devices, plus
// any node the ACL grants the mDNS relay capability. It caches briefly because
// it is consulted for every datagram.
func (e *extension) peers() []peerInfo {
	e.pmu.Lock()
	defer e.pmu.Unlock()
	now := e.sb.Clock().Now()
	if now.Sub(e.peersAt) < peersCacheTT {
		return e.peersList
	}
	e.peersAt = now
	e.peersList = e.computePeers()
	return e.peersList
}

func (e *extension) computePeers() []peerInfo {
	nb := e.host.NodeBackend()
	self := nb.Self()
	if !self.Valid() {
		return nil
	}
	caps := relayCaps()
	matching := nb.AppendMatchingPeers(nil, func(p tailcfg.NodeView) bool {
		if !p.Valid() {
			return false
		}
		if online, ok := p.Online().GetOk(); ok && !online {
			return false
		}
		// Mobile operating systems can't take part, so don't probe them.
		if hi := p.Hostinfo(); hi.Valid() {
			switch hi.OS() {
			case "iOS", "tvOS", "android":
				return false
			}
		}
		if !self.IsTagged() && !p.IsTagged() && p.User() == self.User() {
			return true
		}
		for _, c := range caps {
			if nb.PeerHasCap(p, c) {
				return true
			}
		}
		return false
	})
	var ret []peerInfo
	for _, p := range matching {
		if base := nb.PeerAPIBase(p); base != "" {
			pi := peerInfo{ID: p.ID(), Name: p.ComputedName(), Base: base}
			for i := range p.Addresses().Len() {
				pi.Addrs = append(pi.Addrs, p.Addresses().At(i).Addr())
			}
			for i := range p.Endpoints().Len() {
				pi.Endpoints = append(pi.Endpoints, p.Endpoints().At(i).Addr().Unmap())
			}
			ret = append(ret, pi)
		}
	}
	return ret
}

// sendBatch POSTs items to p's PeerAPI, within ctx's deadline. With no items
// it is a probe: it exercises the path and the peer's authorization, and
// delivers nothing.
func sendBatch(ctx context.Context, client *http.Client, p peerInfo, items []packetItem) error {
	if items == nil {
		items = []packetItem{}
	}
	body, err := json.Marshal(batchMsg{Packets: items})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", p.Base+peerAPIPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusNotFound, http.StatusForbidden:
		return fmt.Errorf("%w (HTTP %d)", errPeerRefused, resp.StatusCode)
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode)
}

// peerAuth is what servePeer needs to know about the node that is calling.
// [ipnlocal.PeerAPIHandler] implements it.
type peerAuth interface {
	Peer() tailcfg.NodeView
	PeerCaps() tailcfg.PeerCapMap
	IsSelfUntagged() bool
}

func handlePeerAPI(h ipnlocal.PeerAPIHandler, w http.ResponseWriter, r *http.Request) {
	var e *extension
	if !h.LocalBackend().FindMatchingExtension(&e) {
		http.Error(w, "mDNS relay is not available", http.StatusNotFound)
		return
	}
	e.servePeer(h, w, r)
}

// servePeer handles a batch of datagrams that a peer wants relayed onto our
// LANs.
func (e *extension) servePeer(h peerAuth, w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !h.IsSelfUntagged() && !hasAnyCap(h.PeerCaps(), relayCaps()) {
		http.Error(w, "not allowed to relay mDNS to this node", http.StatusForbidden)
		return
	}
	e.mu.Lock()
	rl := e.r
	e.mu.Unlock()
	if rl == nil {
		http.Error(w, "mDNS relay is not enabled on this node", http.StatusNotFound)
		return
	}
	var msg batchMsg
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes)).Decode(&msg); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(msg.Packets) > maxRequestPackets {
		http.Error(w, "too many packets", http.StatusBadRequest)
		return
	}
	rl.fromPeer(h.Peer().ID(), msg.Packets)
	w.WriteHeader(http.StatusNoContent)
}

// serveDebug is the LocalAPI handler that reports the relay's state.
func serveDebug(h *localapi.Handler, w http.ResponseWriter, r *http.Request) {
	if !h.PermitWrite {
		http.Error(w, "mDNS relay debug access denied", http.StatusForbidden)
		return
	}
	if r.Method != "GET" {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	var e *extension
	if !h.LocalBackend().FindMatchingExtension(&e) {
		http.Error(w, "mDNS relay is not available", http.StatusNotFound)
		return
	}
	e.mu.Lock()
	rl := e.r
	enabled := e.enabled
	e.mu.Unlock()
	var out struct {
		Enabled bool    `json:"enabled"`
		Running bool    `json:"running"`
		Status  *status `json:"status,omitzero"`
	}
	out.Enabled = enabled
	if rl != nil {
		st := rl.status()
		out.Running, out.Status = true, &st
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
