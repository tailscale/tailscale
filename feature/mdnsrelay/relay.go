// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
)

const (
	// Dedup windows. They only need to cover the time a packet takes to loop
	// back to a socket on this machine (injectedTTL) and the time a packet
	// takes to cross the tailnet, possibly via DERP (capturedTTL).
	//
	// capturedTTL must outlast the longest a datagram can spend between being
	// captured by a sender and being checked by a receiver: up to maxQueueAge
	// waiting in the sender's queue, plus up to sendTimeout in flight, plus
	// some slack. If it didn't, a receiver sharing the sender's LAN would have
	// forgotten it heard the datagram, and would inject a duplicate onto that
	// LAN.
	injectedTTL = 2 * time.Second
	capturedTTL = 8 * time.Second
	seenMax     = 4096

	// maxQueueAge is how long a datagram may wait in a peer's queue before it
	// is dropped instead of sent. mDNS is conversational: a query nobody
	// answers within a second or two is retried by its sender, and responses
	// are re-announced. A datagram delayed longer is useless, and replaying it
	// into a LAN late does harm.
	maxQueueAge = 2 * time.Second

	// sendTimeout bounds delivering a batch over a path that is already up.
	// With maxQueueAge it bounds how old a delivered datagram can be, so
	// maxQueueAge + sendTimeout must stay below capturedTTL.
	sendTimeout = 3 * time.Second

	// probeTimeout bounds bringing up the path to a peer that we haven't
	// talked to for warmFor, and warmFor is how long after a success the path
	// is assumed to still be up.
	probeTimeout = 15 * time.Second
	warmFor      = 30 * time.Second

	// Per-peer send queue and batching.
	peerQueueLen = 128
	maxBatch     = 32
	workerIdle   = 2 * time.Minute

	// After a failed send, don't try that peer again for this long. A peer
	// that answers that it doesn't relay mDNS (404) or refuses us (403) is
	// re-probed rarely, so tailnets with many nodes that don't run the
	// feature aren't pestered.
	backoffTransient = 15 * time.Second
	backoffRefused   = 5 * time.Minute

	// sharedLANTTL is how long we go on believing that a peer is on one of our
	// LANs after we last had proof of it. The proof is a datagram of the
	// peer's own announcements, which a peer that is there produces all the
	// time, so this is generous: a peer that has left the LAN is taken for
	// being on it a little longer, which costs only the peer's announcements
	// on that LAN meanwhile. A peer that is on the LAN and wrongly forgotten
	// would have us publish a conflicting address for it.
	sharedLANTTL = 5 * time.Minute

	// peerHoldoff is how long a datagram that a peer forwarded waits before it
	// is put on our LANs.
	//
	// A peer that is on our LAN forwards what it said there, and the tunnel is
	// quicker than the LAN: Wi-Fi holds multicast back for the access point's
	// next beacon, a third of a second or more, so the forwarded copy, with the
	// peer's addresses replaced by its Tailscale addresses, is here before the
	// original is. Put on the LAN at once, it is a second address for a name
	// that the peer's own responder holds, which that responder takes for a
	// conflict, and answers by renaming itself. Waiting lets the original
	// arrive, which is both the reason to drop the copy and the proof that the
	// peer is on this LAN, which spares the peer's other copies (see
	// lansToSpare).
	//
	// It is only done where it can matter (see later): for a datagram in which
	// the peer replaced addresses of its own, from a peer that could be on one of
	// our LANs. Anything else is put on the LAN at once, which a client that has
	// just asked, and is waiting for the answer, needs: a one-shot lookup such as
	// "avahi-browse -t" gives up after about a second. What a legacy unicast
	// answer tells its asker is not held either.
	peerHoldoff = time.Second

	// resyncInterval is how often we reconcile sockets with the machine's
	// interfaces, as a backstop for missed network change events.
	resyncInterval = time.Minute
)

// errPeerRefused is returned by deps.send when the peer is reachable but does
// not take part (it doesn't run the feature, or doesn't authorize us).
var errPeerRefused = errors.New("peer does not accept mDNS relay")

// packetItem is one mDNS datagram carried between nodes.
type packetItem struct {
	// Data is the datagram, already prepared for the receiver: the sender's
	// own addresses are replaced by its Tailscale addresses.
	Data []byte `json:"data"`

	// Orig is the canonical hash (see canonHash) of the datagram as the sender
	// captured it from its LAN. A receiver that captured the identical datagram from its own LAN
	// knows it shares a LAN with the sender, and drops the copy.
	Orig uint64 `json:"orig"`

	// V6 is whether the sender captured it from the IPv6 group.
	V6 bool `json:"v6,omitzero"`

	// Legacy is whether the datagram is a legacy unicast query (RFC 6762
	// section 6.7) that the sender heard, turned into the multicast query it
	// stands for. Its asker is not listening for multicast, so the receiver
	// must not treat it as already seen on its LAN just because an identical
	// question was; see fromPeer. Peers that predate the flag ignore it,
	// and so go on suppressing such a question as a duplicate.
	Legacy bool `json:"legacy,omitzero"`
}

// peerInfo is a node we may relay to.
type peerInfo struct {
	ID   tailcfg.NodeID
	Name string
	Base string // PeerAPI base URL, like "http://100.64.0.2:12345"

	// Addrs are the peer's Tailscale addresses. They are what the peer puts
	// in place of its own LAN addresses in what it forwards to us.
	Addrs []netip.Addr

	// Endpoints are the addresses where the peer says it can be reached
	// directly, its own LAN addresses among them. A peer on one of our LANs has
	// one on that LAN's network. Empty if we are not told.
	Endpoints []netip.Addr
}

// selfInfo describes this host's own addresses.
type selfInfo struct {
	// local holds the addresses assigned to this host's real interfaces,
	// excluding loopback and Tailscale addresses.
	local map[netip.Addr]bool

	// ts4 and ts6 are this node's Tailscale addresses, if it has them.
	ts4, ts6 netip.Addr
}

// rewrite maps one of this host's own LAN addresses to the Tailscale address
// of the same family, which is the only address peers can reach.
//
// Only our own addresses are rewritten. Addresses of other LAN hosts, such as
// a printer, are left alone: they are reachable remotely only if this node
// advertises a subnet route covering them, and rewriting them to this node
// would point the remote at the wrong machine.
func (s *selfInfo) rewrite(a netip.Addr) (netip.Addr, bool) {
	if s == nil || !s.local[a] {
		return netip.Addr{}, false
	}
	switch {
	case a.Is4() && s.ts4.IsValid():
		return s.ts4, true
	case a.Is6() && s.ts6.IsValid():
		return s.ts6, true
	}
	return netip.Addr{}, false
}

// isOurTailscaleAddr reports whether a is one of this node's Tailscale
// addresses.
func (s *selfInfo) isOurTailscaleAddr(a netip.Addr) bool {
	return s != nil && a.IsValid() && (a == s.ts4 || a == s.ts6)
}

// deps are the relay's connections to the outside world, so that tests can
// replace them.
type deps struct {
	interfaces func() ([]ifaceInfo, error)
	openLAN    func(ifaceInfo, bool) (lanConn, error)
	peers      func() []peerInfo
	send       func(ctx context.Context, p peerInfo, items []packetItem) error
	self       func() *selfInfo
	now        func() time.Time

	// holdoff is how long a datagram from a peer waits before it is put on a
	// LAN (see peerHoldoff); zero puts it there at once. after runs f once d has
	// passed, and defaults to [time.AfterFunc].
	holdoff time.Duration
	after   func(d time.Duration, f func())
}

// stats are cumulative counters, exposed through the status endpoint.
type stats struct {
	LANRx           atomic.Int64 // datagrams read from LAN sockets
	LANLegacy       atomic.Int64 // heard from a port other than 5353: legacy queries
	LANInvalid      atomic.Int64 // dropped: not a valid mDNS message
	LANEcho         atomic.Int64 // dropped: heard our own injection
	LANLimited      atomic.Int64 // dropped: over the outbound rate limit
	Queued          atomic.Int64 // packets queued to peers
	Stale           atomic.Int64 // dropped: waited in a peer's queue too long
	QueueFull       atomic.Int64 // dropped: a peer's queue was full
	PeerBackedOff   atomic.Int64 // dropped: peer is in backoff
	Sent            atomic.Int64 // packets delivered to peers
	SendErrors      atomic.Int64 // failed batches
	PeerRx          atomic.Int64 // packets received from peers
	PeerInvalid     atomic.Int64 // dropped: not a valid mDNS message
	PeerLimited     atomic.Int64 // dropped: peer over its rate limit
	PeerSameLAN     atomic.Int64 // dropped: we are on the peer's LAN already
	PeerLANConflict atomic.Int64 // not injected on a LAN the peer is on, where it would conflict with the peer's own records
	PeerEcho        atomic.Int64 // dropped: loop, or carries our own address
	Injected        atomic.Int64 // packets multicast onto a LAN
	InjectErrors    atomic.Int64
	LANConnsOpened  atomic.Int64
	LegacyReplies   atomic.Int64 // unicast answers sent to legacy queriers
	LegacyDropped   atomic.Int64 // legacy queries not served (limits)
	LegacyErrors    atomic.Int64 // failed unicast answers
}

func (s *stats) snapshot() map[string]int64 {
	return map[string]int64{
		"lan_rx":            s.LANRx.Load(),
		"lan_legacy":        s.LANLegacy.Load(),
		"lan_invalid":       s.LANInvalid.Load(),
		"lan_echo":          s.LANEcho.Load(),
		"lan_limited":       s.LANLimited.Load(),
		"queued":            s.Queued.Load(),
		"stale":             s.Stale.Load(),
		"queue_full":        s.QueueFull.Load(),
		"peer_backed_off":   s.PeerBackedOff.Load(),
		"sent":              s.Sent.Load(),
		"send_errors":       s.SendErrors.Load(),
		"peer_rx":           s.PeerRx.Load(),
		"peer_invalid":      s.PeerInvalid.Load(),
		"peer_limited":      s.PeerLimited.Load(),
		"peer_same_lan":     s.PeerSameLAN.Load(),
		"peer_lan_conflict": s.PeerLANConflict.Load(),
		"peer_echo":         s.PeerEcho.Load(),
		"injected":          s.Injected.Load(),
		"inject_errors":     s.InjectErrors.Load(),
		"lan_conns":         s.LANConnsOpened.Load(),
		"legacy_replies":    s.LegacyReplies.Load(),
		"legacy_dropped":    s.LegacyDropped.Load(),
		"legacy_errors":     s.LegacyErrors.Load(),
	}
}

// connKey identifies one LAN socket.
type connKey struct {
	name  string
	index int
	v6    bool
}

// queuedItem is a packetItem waiting to be sent, and when it was queued.
type queuedItem struct {
	packetItem
	at time.Time
}

// peerWorker delivers queued packets to one peer.
type peerWorker struct {
	ch           chan queuedItem
	peer         peerInfo  // guarded by relay.mu
	backoffUntil time.Time // guarded by relay.mu
	warmUntil    time.Time // only used by the worker's own goroutine
}

// relay is the engine. It captures mDNS from the local LANs, forwards it to
// peers, and injects what peers send us onto the local LANs.
//
//	LAN ──capture──▶ rewrite own addrs ──▶ per-peer queue ──▶ peer
//	LAN ◀──inject─── clear QU, drop loops ◀── from peer
//
// A relay only forwards what it hears on a LAN, never what it received from a
// peer, so traffic can't bounce around the tailnet: it travels exactly one hop,
// sender LAN to receiver LAN.
type relay struct {
	logf   logger.Logf
	d      deps
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	stats    stats
	injected *seenSet      // datagrams we multicast; heard back on our own sockets
	legInj   *seenSet      // legacy questions we multicast; the same, for less time
	captured *seenSet      // datagrams captured from a LAN, by raw hash
	legSeen  *seenSet      // legacy questions peers forwarded, to collapse copies
	outLim   *rate.Limiter // LAN -> peers, all peers combined
	legLim   *rate.Limiter // unicast answers to legacy queriers

	mu      syncs.Mutex
	closed  bool
	conns   map[connKey]lanConn
	shared  map[tailcfg.NodeID]map[string]time.Time // peer -> our interface -> when we last had proof that it is on that LAN
	ifLAN   map[string]string                       // our interface -> which LAN it is on, as far as we can tell (see lanID)
	nets    []netip.Prefix                          // the networks of the interfaces we relay on (see mayBeOnOurLAN)
	held    map[uint64][]*heldItem                  // datagrams waiting out the holdoff, by the hash of the original
	lastErr map[connKey]string                      // last open error, to avoid log spam
	workers map[tailcfg.NodeID]*peerWorker
	inLim   map[tailcfg.NodeID]*rate.Limiter
	legacy  []*legacyEntry // legacy queries we're waiting for answers to
}

func newRelay(logf logger.Logf, d deps) *relay {
	ctx, cancel := context.WithCancel(context.Background())
	return &relay{
		logf:     logf,
		d:        d,
		ctx:      ctx,
		cancel:   cancel,
		injected: newSeenSet(injectedTTL, seenMax, d.now),
		legInj:   newSeenSet(legacyEchoTTL, seenMax, d.now),
		captured: newSeenSet(capturedTTL, seenMax, d.now),
		legSeen:  newSeenSet(legacyDupTTL, seenMax, d.now),
		outLim:   rate.NewLimiter(500, 1000),
		legLim:   rate.NewLimiter(50, 100),
		conns:    make(map[connKey]lanConn),
		shared:   make(map[tailcfg.NodeID]map[string]time.Time),
		held:     make(map[uint64][]*heldItem),
		lastErr:  make(map[connKey]string),
		workers:  make(map[tailcfg.NodeID]*peerWorker),
		inLim:    make(map[tailcfg.NodeID]*rate.Limiter),
	}
}

// start opens the LAN sockets and starts the background resync loop.
func (r *relay) start() {
	r.syncLANs()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		t := time.NewTicker(resyncInterval)
		defer t.Stop()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-t.C:
				r.syncLANs()
			}
		}
	}()
}

// close stops the relay and waits for its goroutines.
func (r *relay) close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.cancel()
	for k, c := range r.conns {
		c.close()
		delete(r.conns, k)
	}
	r.mu.Unlock()
	r.wg.Wait()
}

// syncLANs reconciles the open sockets with the machine's current interfaces.
func (r *relay) syncLANs() {
	ifs, err := r.d.interfaces()
	if err != nil {
		r.logf("listing interfaces: %v", err)
		return
	}
	want := make(map[connKey]ifaceInfo)
	for _, i := range ifs {
		v4, v6 := i.usable()
		if v4 {
			want[connKey{i.Name, i.Index, false}] = i
		}
		if v6 {
			want[connKey{i.Name, i.Index, true}] = i
		}
	}

	lans := make(map[string]string)
	for _, i := range ifs {
		lans[i.Name] = i.lanID()
	}
	var nets []netip.Prefix
	for _, i := range want {
		for _, p := range i.Addrs {
			if p = p.Masked(); !slices.Contains(nets, p) {
				nets = append(nets, p)
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.nets = nets
	// A laptop that moves from one Wi-Fi network to another keeps the name of
	// its interface, so what we learnt of who is on the LAN it was on goes
	// with it.
	for name, id := range r.ifLAN {
		if lans[name] != id {
			r.forgetSharedLocked(name)
		}
	}
	r.ifLAN = lans
	for k, c := range r.conns {
		if _, ok := want[k]; !ok {
			r.logf("leaving %s (ipv6=%v)", k.name, k.v6)
			r.forgetSharedLocked(k.name)
			c.close() // its read loop sees the error and exits
			delete(r.conns, k)
		}
	}
	for k := range r.lastErr {
		if _, ok := want[k]; !ok {
			delete(r.lastErr, k)
		}
	}
	for k, i := range want {
		if _, ok := r.conns[k]; ok {
			continue
		}
		c, err := r.d.openLAN(i, k.v6)
		if err != nil {
			if msg := err.Error(); r.lastErr[k] != msg {
				r.lastErr[k] = msg
				r.logf("cannot relay mDNS on %s (ipv6=%v): %v", k.name, k.v6, err)
			}
			continue
		}
		delete(r.lastErr, k)
		if w, ok := c.(interface{ wildcardBound() bool }); ok && w.wildcardBound() {
			r.logf("warning: on %s (ipv6=%v) the mDNS socket could not be bound to the multicast group address; "+
				"it may receive unicast replies meant for this machine's own mDNS responder", k.name, k.v6)
		}
		r.conns[k] = c
		r.stats.LANConnsOpened.Add(1)
		r.logf("relaying mDNS on %s (ipv6=%v)", k.name, k.v6)
		r.wg.Add(1)
		go r.readLoop(k, c)
	}
}

func (r *relay) readLoop(k connKey, c lanConn) {
	defer r.wg.Done()
	buf := make([]byte, maxPacket+1)
	for {
		n, src, err := c.read(buf)
		if err != nil {
			r.mu.Lock()
			if r.conns[k] == c {
				// Failed on its own, rather than being closed by syncLANs or
				// close. Forget it; the next sync reopens it if still wanted.
				delete(r.conns, k)
				c.close()
			}
			r.mu.Unlock()
			return
		}
		r.onLANPacket(c, buf[:n], src)
	}
}

// onLANPacket handles one datagram heard on a local LAN.
func (r *relay) onLANPacket(c lanConn, pkt []byte, src netip.AddrPort) {
	r.stats.LANRx.Add(1)
	legacy := src.Port() != mdnsPort
	if legacy {
		r.stats.LANLegacy.Add(1)
	}
	if !validMDNS(pkt) {
		r.stats.LANInvalid.Add(1)
		return
	}
	if legacy {
		// From a port other than 5353 only a query is of interest (RFC 6762
		// section 6.7). A response from there must be ignored (section 11).
		if h, _ := parseHeader(pkt); h.flags&flagResponse != 0 {
			return
		}
	}
	h := canonHash(pkt)
	// Everything we inject comes from the mDNS port, so a legacy query, from
	// some other port, can't be our injection looped back, however much it
	// looks like a question we injected a moment ago.
	if !legacy && (r.injected.has(h) || r.legInj.has(h)) {
		r.stats.LANEcho.Add(1) // our own injection, looped back
		return
	}
	self := r.d.self()
	if self.isOurTailscaleAddr(src.Addr()) {
		return
	}
	if legacy {
		// A legacy query is not the same thing as a multicast question of
		// the same text: its asker is waiting for an answer of its own, and
		// the devices on this LAN have given it theirs by unicast, which no
		// other LAN has heard. So it is remembered, and travels, under an
		// identity of its own, and is not taken for the multicast question,
		// either way round. In particular a client on another LAN who asks
		// the same question as a multicast one is never taken for a copy of
		// the legacy query.
		//
		// What this costs: where two relays share the LAN that the question
		// is turned into a multicast query on, the one that hears the other's
		// copy before it has heard of the legacy query forwards it back, and
		// it is repeated once on the asker's LAN. That is one redundant
		// question, which nothing repeats, whereas not repeating a real
		// question is a client that waits for its retransmissions.
		h = legacyHash(h)
	}
	// Remember it even if there is nobody to forward it to: a peer sharing
	// this LAN will forward the same datagram to us, and we recognize it by
	// this.
	r.captured.addTag(h, c.iface())
	r.noteHeldOriginal(h, c.iface())

	peers := r.d.peers()
	if len(peers) == 0 {
		return
	}
	if !r.outLim.AllowN(r.d.now(), 1) {
		r.stats.LANLimited.Add(1)
		return
	}
	out := slices.Clone(pkt)
	if legacy {
		// The query goes on as the multicast query it stands for, which
		// carry ID zero (RFC 6762 section 18.1). The asker's ID is kept
		// here, for the answer.
		if !r.noteLegacyQuery(c, pkt, src) {
			return
		}
		out[0], out[1] = 0, 0
	}
	if _, err := rewriteAddrs(out, self.rewrite); err != nil {
		r.stats.LANInvalid.Add(1)
		return
	}
	it := packetItem{Data: out, Orig: h, V6: c.v6(), Legacy: legacy}
	for _, p := range peers {
		r.enqueue(p, it)
	}
}

// noteLegacyQuery remembers that src, on c's LAN, is waiting for a unicast
// answer to the legacy query pkt. It reports false if the query isn't one we
// serve, or there are too many already.
func (r *relay) noteLegacyQuery(c lanConn, pkt []byte, src netip.AddrPort) bool {
	id, qs, ok := parseLegacyQuery(pkt)
	if !ok {
		r.stats.LegacyDropped.Add(1)
		return false
	}
	now := r.d.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.legacy = slices.DeleteFunc(r.legacy, func(e *legacyEntry) bool { return !now.Before(e.expires) })
	perSource := 0
	for _, e := range r.legacy {
		if e.same(c, src, id, qs) {
			// The asker asks again. Whatever it was sent didn't do, or it
			// wouldn't be asking: it is owed an answer, though it may be the
			// same one.
			e.expires = now.Add(legacyTTL)
			e.replies, e.sent = 0, nil
			return true
		}
		if e.src.Addr() == src.Addr() {
			perSource++
		}
	}
	if perSource >= maxLegacyPerSource || len(r.legacy) >= maxLegacyPending {
		r.stats.LegacyDropped.Add(1)
		return false
	}
	r.legacy = append(r.legacy, &legacyEntry{conn: c, src: src, id: id, qs: qs, expires: now.Add(legacyTTL)})
	return true
}

// answerLegacy sends the askers of the legacy queries we're waiting on the
// unicast answers they get from resp, a response that came from a peer.
func (r *relay) answerLegacy(resp []byte) {
	now := r.d.now()
	r.mu.Lock()
	if len(r.legacy) == 0 {
		r.mu.Unlock()
		return
	}
	r.legacy = slices.DeleteFunc(r.legacy, func(e *legacyEntry) bool { return !now.Before(e.expires) })
	waiting := slices.Clone(r.legacy)
	r.mu.Unlock()

	for _, e := range waiting {
		reply, ok := buildLegacyReply(e.id, e.qs, resp)
		if !ok {
			continue
		}
		rh := hashPacket(reply)
		r.mu.Lock()
		// The same answer arrives again when a device repeats itself, or
		// when two peers have it; an asker that has it has no use for another.
		if slices.Contains(e.sent, rh) {
			r.mu.Unlock()
			continue
		}
		// An answer we may not send now is not one we've sent: the asker
		// is still owed it, and has it when the device says it again.
		if e.replies >= maxLegacyReplies || !r.legLim.AllowN(now, 1) {
			r.mu.Unlock()
			r.stats.LegacyDropped.Add(1)
			continue
		}
		e.replies++
		e.sent = append(e.sent, rh)
		if t := now.Add(legacyAnsweredTTL); t.Before(e.expires) {
			e.expires = t
		}
		r.mu.Unlock()
		if err := e.conn.replyUnicast(e.src, reply); err != nil {
			r.stats.LegacyErrors.Add(1)
			continue
		}
		r.stats.LegacyReplies.Add(1)
	}
}

// enqueue queues it for delivery to p.
func (r *relay) enqueue(p peerInfo, it packetItem) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	w := r.workers[p.ID]
	if w == nil {
		w = &peerWorker{ch: make(chan queuedItem, peerQueueLen)}
		r.workers[p.ID] = w
		r.wg.Add(1)
		go r.runWorker(p.ID, w)
	}
	w.peer = p
	backedOff := r.d.now().Before(w.backoffUntil)
	r.mu.Unlock()

	if backedOff {
		r.stats.PeerBackedOff.Add(1)
		return
	}
	select {
	case w.ch <- queuedItem{it, r.d.now()}:
		r.stats.Queued.Add(1)
	default:
		r.stats.QueueFull.Add(1)
	}
}

func (r *relay) runWorker(id tailcfg.NodeID, w *peerWorker) {
	defer r.wg.Done()
	idle := time.NewTimer(workerIdle)
	defer idle.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-idle.C:
			r.mu.Lock()
			if len(w.ch) == 0 {
				delete(r.workers, id)
				r.mu.Unlock()
				return
			}
			r.mu.Unlock()
			idle.Reset(workerIdle)
		case first := <-w.ch:
			items := []queuedItem{first}
		drain:
			for len(items) < maxBatch {
				select {
				case it := <-w.ch:
					items = append(items, it)
				default:
					break drain
				}
			}
			r.mu.Lock()
			peer := w.peer
			r.mu.Unlock()

			// Bring up the path to a peer we haven't talked to lately before
			// spending datagrams on it. Setting up the tunnel can take many
			// seconds, far longer than a datagram stays worth delivering, and
			// a send that has to wait for it would deliver its datagrams late.
			// So the wait happens here, with nothing on the wire, and whatever
			// aged out meanwhile is dropped below.
			if !r.d.now().Before(w.warmUntil) {
				if !r.deliver(w, peer, nil, probeTimeout) {
					idle.Reset(workerIdle)
					continue
				}
				w.warmUntil = r.d.now().Add(warmFor)
			}

			now := r.d.now()
			batch := make([]packetItem, 0, len(items))
			for _, q := range items {
				if now.Sub(q.at) > maxQueueAge {
					r.stats.Stale.Add(1)
					continue
				}
				batch = append(batch, q.packetItem)
			}
			if len(batch) > 0 {
				if r.deliver(w, peer, batch, sendTimeout) {
					r.stats.Sent.Add(int64(len(batch)))
				} else {
					w.warmUntil = time.Time{} // probe again next time
				}
			}
			idle.Reset(workerIdle)
		}
	}
}

// deliver sends batch to peer, or with a nil batch just checks that the peer
// is reachable and willing. It reports success. On failure it records the
// error, puts the peer in backoff, and discards what's queued for it, because
// that is already stale or soon will be.
func (r *relay) deliver(w *peerWorker, peer peerInfo, batch []packetItem, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(r.ctx, timeout)
	defer cancel()
	err := r.d.send(ctx, peer, batch)
	if err == nil {
		return true
	}
	if r.ctx.Err() != nil {
		return false
	}
	r.stats.SendErrors.Add(1)
	backoff := backoffTransient
	if errors.Is(err, errPeerRefused) {
		backoff = backoffRefused
	}
	r.mu.Lock()
	w.backoffUntil = r.d.now().Add(backoff)
	r.mu.Unlock()
	r.logf("relaying to %s: %v (retrying in %v)", peer.Name, err, backoff)
	for len(w.ch) > 0 {
		<-w.ch
	}
	return false
}

// fromPeer handles datagrams that peer id forwarded to us, injecting the
// acceptable ones onto the local LANs.
func (r *relay) fromPeer(id tailcfg.NodeID, items []packetItem) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	lim := r.inLim[id]
	if lim == nil {
		lim = rate.NewLimiter(200, 400)
		r.inLim[id] = lim
	}
	r.mu.Unlock()

	self := r.d.self()
	for _, it := range items {
		r.stats.PeerRx.Add(1)
		if !lim.AllowN(r.d.now(), 1) {
			r.stats.PeerLimited.Add(1)
			continue
		}
		if !validMDNS(it.Data) {
			r.stats.PeerInvalid.Add(1)
			continue
		}
		if ifaces, ok := r.captured.tags(it.Orig); ok {
			r.heardOnOurLAN(id, it, ifaces)
			continue
		}
		out := slices.Clone(it.Data)
		if _, err := clearUnicastBit(out); err != nil {
			r.stats.PeerInvalid.Add(1)
			continue
		}
		// A record holding our own Tailscale address was produced by us, so
		// this is an echo of our own announcement relayed back by another
		// node that shares a LAN with a third node. Injecting it would
		// publish a conflicting address for ourselves on our own LAN.
		if echo, err := containsAddr(out, self.isOurTailscaleAddr); err != nil {
			r.stats.PeerInvalid.Add(1)
			continue
		} else if echo {
			r.stats.PeerEcho.Add(1)
			continue
		}
		h := hashPacket(out)
		if hd, _ := parseHeader(out); it.Legacy && hd.flags&flagResponse == 0 {
			// A legacy asker's question. Whether the same question was on
			// this LAN a moment ago says nothing about this asker, who is
			// not listening for multicast and is waiting for an answer to
			// this very question, so it is asked again; only copies that
			// reach us together, from two relays that share the asker's
			// LAN, are collapsed. It is marked as injected all the same, so
			// that it is recognized when it loops back, but only for as long
			// as that takes (legacyEchoTTL): a client on this LAN that asks
			// the same thing is owed its question, and must not be taken for
			// the echo for longer than the echo can be.
			r.legInj.add(h)
			if !r.legSeen.claim(h) {
				r.stats.PeerEcho.Add(1)
				continue
			}
			r.inject(out, it.V6, nil)
			continue
		}
		// Already on this LAN, either because another relay on this LAN put
		// it there (captured) or because we did (injected).
		dup := r.captured.has(h) || r.legInj.has(h) || r.injected.has(h)
		// That is all that makes it a duplicate on the LAN, where it was
		// multicast: a legacy asker on it wasn't listening, and is owed its
		// own, unicast, answer all the same.
		r.answerLegacy(out)
		if dup {
			r.stats.PeerEcho.Add(1)
			continue
		}
		r.later(id, it, func() { r.injectFromPeer(id, it, out, h) })
	}
}

// heardOnOurLAN handles a datagram from peer id that we heard ourselves, on
// our interfaces ifaces: the peer is on that LAN too, and everything on it
// already has the datagram.
func (r *relay) heardOnOurLAN(id tailcfg.NodeID, it packetItem, ifaces []string) {
	r.stats.PeerSameLAN.Add(1)
	if !it.Legacy && canonHash(it.Data) != it.Orig {
		// Not just a datagram that two LANs can have in common (a question
		// that every host asks): the peer had addresses of its own to replace
		// in it, and we heard them. Only a host on this LAN could have sent
		// those, so the peer is there.
		for _, iface := range ifaces {
			r.noteSharedLAN(id, iface)
		}
	}
}

// injectFromPeer puts out, the datagram it that peer id forwarded, onto the
// LANs, unless it turns out by now to be there already. h is the hash of out.
func (r *relay) injectFromPeer(id tailcfg.NodeID, it packetItem, out []byte, h uint64) {
	if ifaces, ok := r.captured.tags(it.Orig); ok {
		// The original reached us while this waited.
		r.heardOnOurLAN(id, it, ifaces)
		return
	}
	// Claiming h in the same step as testing it matters: two peers that heard
	// the same datagram forward it to us concurrently, and only one may inject
	// it.
	if r.captured.has(h) || r.legInj.has(h) || !r.injected.claim(h) {
		r.stats.PeerEcho.Add(1)
		return
	}
	r.inject(out, it.V6, r.lansToSpare(id, out))
}

// heldItem is a datagram from a peer that is waiting out the holdoff.
type heldItem struct {
	id        tailcfg.NodeID
	orig      uint64
	rewritten bool // the peer replaced addresses of its own in it
}

// later runs f, which handles it, a datagram that peer id forwarded, after the
// holdoff, unless the relay has closed by then. It runs f at once if there is
// no holdoff, or if waiting could not help: when the peer has put none of its
// own addresses in the datagram, it holds nothing that the peer's own responder
// could take for a conflict; and when the peer can't be on any of our LANs
// (mayBeOnOurLAN), there is no original to wait for. Waiting costs a second, on
// the answers that a client that has just asked is waiting for, so it is only
// done where it can matter.
func (r *relay) later(id tailcfg.NodeID, it packetItem, f func()) {
	rewritten := canonHash(it.Data) != it.Orig
	if r.d.holdoff <= 0 || !rewritten || !r.mayBeOnOurLAN(id) {
		f()
		return
	}
	hi := &heldItem{id: id, orig: it.Orig, rewritten: rewritten}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.held[hi.orig] = append(r.held[hi.orig], hi)
	r.mu.Unlock()

	after := r.d.after
	if after == nil {
		after = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
	}
	after(r.d.holdoff, func() {
		r.mu.Lock()
		held := r.held[hi.orig]
		if i := slices.Index(held, hi); i >= 0 {
			held = slices.Delete(held, i, i+1)
		}
		if len(held) == 0 {
			delete(r.held, hi.orig)
		} else {
			r.held[hi.orig] = held
		}
		closed := r.closed
		r.mu.Unlock()
		if !closed {
			f()
		}
	})
}

// mayBeOnOurLAN reports whether peer id could be on a LAN that we relay on, which
// it can if one of the addresses where it says it can be reached is on the
// network of one of our interfaces, or if it says nothing. A peer that is not
// is in another network, and no responder of its is on our LAN to take
// offence at what we publish there.
//
// That says no more than "could": two networks can use the same addresses (any
// number of homes use 192.168.1.0/24), so a yes is not a proof, and is not
// taken for one (see noteSharedLAN). And it can lag behind a peer that has just
// joined one of our LANs, until the peer's endpoints reach us; it is only used
// to spare other peers a wait.
func (r *relay) mayBeOnOurLAN(id tailcfg.NodeID) bool {
	var eps []netip.Addr
	for _, p := range r.d.peers() {
		if p.ID == id {
			eps = p.Endpoints
			break
		}
	}
	if len(eps) == 0 {
		return true
	}
	r.mu.Lock()
	nets := r.nets
	r.mu.Unlock()
	for _, ep := range eps {
		for _, n := range nets {
			if n.Contains(ep) {
				return true
			}
		}
	}
	return false
}

// noteHeldOriginal is told that we heard the datagram with hash h on our
// interface iface. If peers forwarded their copy of it, which they have by now
// (it is quicker than the LAN), and are waiting for it to be put on our LANs,
// then they are on this LAN, and what they forward next is dealt with
// accordingly, without waiting for their own copies' turns.
func (r *relay) noteHeldOriginal(h uint64, iface string) {
	if r.d.holdoff <= 0 {
		return
	}
	var ids []tailcfg.NodeID
	r.mu.Lock()
	for _, hi := range r.held[h] {
		if hi.rewritten {
			ids = append(ids, hi.id)
		}
	}
	r.mu.Unlock()
	for _, id := range ids {
		r.noteSharedLAN(id, iface)
	}
}

// forgetSharedLocked forgets which peers are on the LAN of our interface
// iface. r.mu must be held.
func (r *relay) forgetSharedLocked(iface string) {
	for p, m := range r.shared {
		delete(m, iface)
		if len(m) == 0 {
			delete(r.shared, p)
		}
	}
}

// noteSharedLAN records that peer id is on the LAN that our interface iface
// is on.
func (r *relay) noteSharedLAN(id tailcfg.NodeID, iface string) {
	now := r.d.now()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	for p, m := range r.shared {
		for i, t := range m {
			if now.Sub(t) >= sharedLANTTL {
				delete(m, i)
			}
		}
		if len(m) == 0 {
			delete(r.shared, p)
		}
	}
	m := r.shared[id]
	if m == nil {
		m = make(map[string]time.Time)
		r.shared[id] = m
	}
	_, known := m[iface]
	m[iface] = now
	r.mu.Unlock()

	if !known {
		name := fmt.Sprint(id)
		for _, p := range r.d.peers() {
			if p.ID == id {
				name = p.Name
			}
		}
		r.logf("%s is on the LAN of %s: not publishing its Tailscale address there, where it has its own", name, iface)
	}
}

// lansToSpare returns the interfaces that pkt, which peer id forwarded, must
// not be injected on: those whose LAN the peer is on, if pkt names the peer by
// one of its Tailscale addresses.
//
// A peer that is on a LAN has put its own addresses there, and the relay's
// copy would be a second, different address for the same name. Responders
// treat that as a name conflict, and rename themselves, again and again.
// Without this the relay makes that happen to a host that has more than one
// network (a Docker host, say) as soon as a laptop that runs the relay joins
// its LAN: the laptop has heard the host's announcements on that LAN, which are
// of no concern, but not those made on its other networks, which are, since
// they are rewritten to the same Tailscale address, and look to the host's own
// responder like someone else claiming its name.
//
// It reports nil for a peer that isn't known to be on any of our LANs, and for
// a packet that doesn't carry the peer's address.
func (r *relay) lansToSpare(id tailcfg.NodeID, pkt []byte) map[string]bool {
	now := r.d.now()
	var ret map[string]bool
	r.mu.Lock()
	for i, t := range r.shared[id] {
		if now.Sub(t) >= sharedLANTTL {
			continue
		}
		if ret == nil {
			ret = make(map[string]bool)
		}
		ret[i] = true
	}
	r.mu.Unlock()
	if ret == nil {
		return nil
	}
	var addrs []netip.Addr
	for _, p := range r.d.peers() {
		if p.ID == id {
			addrs = p.Addrs
		}
	}
	named, err := containsAddr(pkt, func(a netip.Addr) bool { return slices.Contains(addrs, a) })
	if err != nil || !named {
		return nil
	}
	return ret
}

// inject multicasts pkt onto the local LANs, preferring sockets of the family
// the packet was captured on, except on the interfaces in skip. The caller must
// already have claimed pkt's hash in r.injected, so that we recognize it when
// it loops back to our sockets.
func (r *relay) inject(pkt []byte, preferV6 bool, skip map[string]bool) {
	r.mu.Lock()
	conns := make([]lanConn, 0, len(r.conns))
	var spared bool
	for _, c := range r.conns {
		if skip[c.iface()] {
			spared = true
			continue
		}
		conns = append(conns, c)
	}
	r.mu.Unlock()
	if spared {
		r.stats.PeerLANConflict.Add(1)
	}

	var sent int
	for _, fam := range []bool{preferV6, !preferV6} {
		for _, c := range conns {
			if c.v6() != fam {
				continue
			}
			if err := c.inject(pkt); err != nil {
				r.stats.InjectErrors.Add(1)
				continue
			}
			sent++
			r.stats.Injected.Add(1)
		}
		if sent > 0 {
			return
		}
	}
}

// status is the debug view of the relay.
type status struct {
	Interfaces []string         `json:"interfaces"`
	Peers      []string         `json:"peers"`
	Stats      map[string]int64 `json:"stats"`
}

func (r *relay) status() status {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := status{Stats: r.stats.snapshot()}
	for k := range r.conns {
		name := k.name + "/ipv4"
		if k.v6 {
			name = k.name + "/ipv6"
		}
		st.Interfaces = append(st.Interfaces, name)
	}
	for _, w := range r.workers {
		st.Peers = append(st.Peers, w.peer.Name)
	}
	slices.Sort(st.Interfaces)
	slices.Sort(st.Peers)
	return st
}
