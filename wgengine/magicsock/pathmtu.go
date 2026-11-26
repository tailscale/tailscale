// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"math/rand/v2"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

const (
	// pathMTURetryMin is how long a path that lost a round of full-size probes waits before the next round, doubling with each further round lost up to pathMTURetryMax, see [pathMTUProbe.retryAfter]. Short enough that a path that hit a roam or a stall during its first check isn't kept off for long, long enough that one which keeps failing doesn't flap.
	pathMTURetryMin = time.Minute
	pathMTURetryMax = 30 * time.Minute

	// pathMTURoundMaxGap is how long a round can sit between tries, for example while the peer is idle, before it starts over rather than finishing on old evidence.
	pathMTURoundMaxGap = time.Minute

	// fullSizeProbeTries is how many tries a round sends, discoPingInterval apart, while they go unanswered.
	fullSizeProbeTries = 3

	// pathMTURecoverRounds is how many rounds in a row a path that stopped carrying full-size packets has to pass, at the retry back-off, before it's usable again; one lost round starts the count over. It keeps a path that only sometimes carries them from flapping. A path that has never been usable needs only one.
	pathMTURecoverRounds = 3

	// pathMTUHintMinInterval is the least time between hints that start a path size probe round early, see [endpoint.notePathMTUHintLocked].
	pathMTUHintMinInterval = 30 * time.Second

	// pathMTUProbeTimeout is how long a [pathMTUProbe] ping waits for its pong. It's longer than pingTimeoutDuration because cellular queues can hold packets for more than 2 s.
	pathMTUProbeTimeout = 8 * time.Second

	// pathMTUConfirmInterval is how often a usable path is probed again, so one that stops carrying full-size packets is noticed. It's CONFIRMATION_TIMER in RFC 8899, which protocols without acknowledgements like WireGuard need, and which has to be shorter than PMTU_RAISE_TIMER (600 s) and frequent enough while data flows not to black-hole much of it.
	pathMTUConfirmInterval = 2 * time.Minute
)

// pathMTUProbeEnabled reports whether [pathMTUProbe] runs: it measures what each path carries, logs and counts what it finds, and with [Conn.pathMTURequired], which implies it, acts on it. With peer MTU discovery also on, the probe's rounds carry peer MTU's per-size pings too; without the probe, peer MTU discovery works as before.
func (c *Conn) pathMTUProbeEnabled() bool {
	if c.pathMTURequired() {
		return true
	}
	if v, ok := debugPathMTUProbe().Get(); ok {
		return v
	}
	return c.controlKnobs != nil && c.controlKnobs.PathMTUProbe.Load()
}

// pathMTURequired reports whether magicsock acts on [pathMTUProbe]: a direct path is only used once it carries a full-size packet and stops being used when it no longer does, and relay binds and handshake pings are padded to full size. Without it the probe only measures, and logs what it would have done.
func (c *Conn) pathMTURequired() bool {
	if v, ok := debugPathMTURequire().Get(); ok {
		return v
	}
	return c.controlKnobs != nil && c.controlKnobs.PathMTURequire.Load()
}

/*
fullSizeProbeCopyOffsets are when each try's full-size pings go out, relative to the try and jittered by ±20%. The spacing outlasts common stalls on access links (Wi-Fi scans, AWDL, LTE handovers and Starlink loss events, all under about 130 ms), and a round is only lost when all of its pings are, so at 30% independent loss a working path loses a round about 0.002% of the time.
*/
var fullSizeProbeCopyOffsets = [...]time.Duration{0, 500 * time.Millisecond, 1500 * time.Millisecond}

// fullSizeProbeCopies is how many full-size pings each try sends.
const fullSizeProbeCopies = len(fullSizeProbeCopyOffsets)

// pathMTUPingKind tells [pathMTUProbe] pings apart from other disco pings.
type pathMTUPingKind uint8

const (
	notPathMTUPing pathMTUPingKind = iota
	pathMTUPing                    // measures whether the path carries a ping of this size
)

/*
pathMTUProbe measures the largest disco ping one path (direct, or the relay path in use) carries in our sending direction. path-mtu-require checks it for a full-size WireGuard packet (see [endpoint.fullSizeOKLocked]), and while it runs peer MTU discovery's search does too (see [endpoint.pathMTUProbeSizesLocked]); without it peer MTU discovery works as before.

It follows DPLPMTUD (RFC 8899) with a table search. A round's first try sends each size up to full size, and larger ones when peer MTU discovery is on; retries resend only the full-size ping, which alone decides whether the path is usable. A usable path is confirmed every [pathMTUConfirmInterval]; a round that loses every full-size ping makes it unusable, and a path that keeps failing backs off from [pathMTURetryMin] to [pathMTURetryMax]. Waits are jittered so rounds don't lock onto periodic link events (Starlink, AWDL).

Probes only follow pongs to the peer's own pings (see [endpoint.notePathMTUPongLocked]), so idle peers aren't probed or kept awake. Hints only make a round due early (see [endpoint.notePathMTUHintLocked]). While the probe runs, [addrQuality.wireMTU] follows the record (see [endpoint.recordWireMTULocked]); the tunnel MTU stays 1280.
*/
type pathMTUProbe struct {
	resetID    uint64      // changes whenever this state is reset; pongs to pings sent under an earlier one don't count
	round      uint64      // identifies the current round: pings record it, and their pongs and losses only count in that round
	sentAt     mono.Time   // last try sent
	tries      int         // tries in the current round, each [fullSizeProbeCopies] full-size pings
	gateSent   int         // full-size pings sent in the current round
	gateLost   int         // full-size pings of the current round lost
	roundLost  bool        // the current round lost every full-size ping, and was acted on
	answered   bool        // the current round's full-size ping was answered
	roundMax   int         // largest ping size answered in the current round
	searchLost map[int]int // copies lost in the current round of each size above full size
	verifiedAt mono.Time   // when the last full-size ping to be answered was sent
	verified   int         // largest ping size the path has carried since it was reset or lost a round (a small pong proves [discoPingSize]); 0 if nothing yet. The path is usable once it's at least [fullSizePingSize]
	failures   int         // rounds lost in a row, for the retry back-off
	recovering int         // rounds still to pass before a path that stopped carrying full-size packets is usable again, see [pathMTURecoverRounds]
	lostLogged bool        // a lost round on this unusable path was already logged at info level
	jitter     float64     // this round's factor for its waits, see [pathMTUJitter]; 0 means 1
	hinted     bool        // a hint asked for a round before the usual wait, see [endpoint.notePathMTUHintLocked]
	hintAt     mono.Time   // when the last hint was taken
}

// freshPathMTUProbe returns a reset [pathMTUProbe], so pongs to pings sent before now don't count.
func freshPathMTUProbe() pathMTUProbe {
	id := newPathMTUID()
	return pathMTUProbe{resetID: id, round: id}
}

// pathMTUIDs hands out [pathMTUProbe] reset and round IDs, unique across every path. They're counters rather than times because Windows' monotonic clock can give a ping and a reset or a new round the same reading.
var pathMTUIDs atomic.Uint64

func newPathMTUID() uint64 { return pathMTUIDs.Add(1) }

// pathMTUStateLocked returns ep's [pathMTUProbe]: its endpointState's for a direct path, or [endpoint.relayPathMTU] for the relay path in use. It's nil for any other path.
func (de *endpoint) pathMTUStateLocked(ep epAddr) *pathMTUProbe {
	if ep.vni.IsSet() {
		if ep == de.relayPathMTUAddr {
			return &de.relayPathMTU
		}
		return nil
	}
	if st, ok := de.endpointState[ep.ap]; ok {
		return &st.pathMTU
	}
	return nil
}

// pathMTUJitter returns a random factor within ±20%, for spreading a [pathMTUProbe]'s waits.
func pathMTUJitter() float64 { return 0.8 + 0.4*rand.Float64() }

// wait scales d by the round's jitter.
func (p *pathMTUProbe) wait(d time.Duration) time.Duration {
	if p.jitter == 0 {
		return d
	}
	return time.Duration(float64(d) * p.jitter)
}

// retryAfter is how long a path that lost its latest round waits for the next: [pathMTURetryMin], doubling with each round lost in a row up to [pathMTURetryMax].
func (p *pathMTUProbe) retryAfter() time.Duration {
	d := pathMTURetryMin
	for i := 1; i < p.failures && d < pathMTURetryMax; i++ {
		d *= 2
	}
	return min(d, pathMTURetryMax)
}

// inRound reports whether a round has unanswered tries left.
func (p *pathMTUProbe) inRound() bool {
	return !p.sentAt.IsZero() && !p.answered && p.tries < fullSizeProbeTries
}

// usable reports whether the path has carried a full-size ping, and so may carry full-size WireGuard packets.
func (p *pathMTUProbe) usable() bool { return p.verified >= fullSizePingSize() && p.recovering == 0 }

// confirmedRecently reports whether the path is usable and carried a full-size ping within the last two [pathMTUConfirmInterval]s. Paths other than de.bestAddr stop getting pongs, and so confirmations, once de.bestAddr is fast enough that full pings stop (see [endpoint.wantFullPingLocked]), so being usable alone can be long out of date.
func (p *pathMTUProbe) confirmedRecently(now mono.Time) bool {
	return p.usable() && !p.verifiedAt.IsZero() && now.Sub(p.verifiedAt) <= 2*pathMTUConfirmInterval
}

// abandonRound ends a round in progress, deciding nothing, when its pings were dropped without an answer or a timeout. The next pong starts a new one.
func (p *pathMTUProbe) abandonRound() {
	if !p.sentAt.IsZero() && !p.answered && !p.roundLost { // undecided, including a last try whose copies are still due
		p.round, p.sentAt, p.tries, p.gateSent, p.gateLost = newPathMTUID(), 0, 0, 0, 0
	}
}

// sent records a try sent at now and reports whether it starts a new round. The caller counts gateSent.
func (p *pathMTUProbe) sent(now mono.Time) (first bool) {
	stale := !p.sentAt.IsZero() && now.Sub(p.sentAt) > pathMTURoundMaxGap // the peer went idle mid-round
	if p.answered || p.tries >= fullSizeProbeTries || p.sentAt.IsZero() || stale {
		p.round, p.tries, p.answered, p.roundMax, p.gateSent, p.gateLost = newPathMTUID(), 0, false, 0, 0, 0
		p.jitter, p.hinted, p.roundLost, p.searchLost = pathMTUJitter(), false, false, nil
	}
	p.sentAt, p.tries = now, p.tries+1
	return p.tries == 1
}

// due reports whether to send another try.
// A new path is probed at once and a usable one again every [pathMTUConfirmInterval]. An unanswered try is retried every [discoPingInterval] up to [fullSizeProbeTries] times, and after a lost round the next starts after [pathMTUProbe.retryAfter]. A hint starts a round early, except during one. All waits are jittered.
func (p *pathMTUProbe) due(now mono.Time) bool {
	switch {
	case p.sentAt.IsZero():
		return true
	case p.inRound():
		return now.Sub(p.sentAt) >= p.wait(discoPingInterval)
	case p.hinted:
		return true
	case p.answered && p.recovering == 0:
		return now.Sub(p.sentAt) >= p.wait(pathMTUConfirmInterval)
	default: // lost its latest round, or still recovering from one
		return now.Sub(p.sentAt) >= p.wait(p.retryAfter())
	}
}

// answer records that a ping of size, sent at sentAt in round, was answered. Only pongs to pings of the current round count. One of at least full size answers the round.
func (p *pathMTUProbe) answer(size int, round uint64, sentAt mono.Time) {
	if round != p.round {
		return // from an earlier round
	}
	p.roundMax = max(p.roundMax, size)
	if size >= fullSizePingSize() {
		if !p.answered {
			metricPathMTURounds.Add(1) // rounds decided, passed or lost; with magicsock_path_mtu_probe_rounds_lost, a failure rate
			if p.recovering > 0 {
				p.recovering--
			}
		}
		if p.usable() {
			p.failures = 0 // a passed confirmation; a path that has only just become usable keeps its back-off, so one that carries full size only some of the time doesn't flap
		}
		p.answered, p.lostLogged, p.verifiedAt = true, false, sentAt
	}
	p.carried(size)
}

// carried records that the path delivered a ping of size. It only ever raises [pathMTUProbe.verified], so a small pong doesn't make a path look smaller; only losing a round does (see [endpoint.noteFullSizeProbeLostLocked]).
func (p *pathMTUProbe) carried(size int) { p.verified = max(p.verified, size) }

// pingSize is the size of the disco message sp sent: an unpadded ping is [discoPingSize], not the full-size packet that [pingSizeToPktLen] assumes for size 0.
func (sp sentPing) pingSize() int { return max(sp.size, discoPingSize) }

/*
noteFullSizeProbeLostLocked counts sp if it's a full-size probe that timed out or couldn't be sent, and acts when a path loses a whole round.

A usable path that loses a round stopped carrying full-size packets, so it becomes unusable. With [Conn.pathMTURequired] it also stops being de.bestAddr (a relay path gives way to another relay or DERP), and the peer's other usable direct paths verify again before one takes over, since they may share whatever broke; without it this is only logged and counted.
*/
func (de *endpoint) noteFullSizeProbeLostLocked(sp sentPing) {
	p := de.pathMTUStateLocked(sp.to)
	if p != nil && sp.probe == pathMTUPing && sp.size > fullSizePingSize() {
		// One of peer MTU's search sizes. Once every copy of it this round is lost (see [endpoint.startPathMTUProbeLocked]), the path doesn't carry it now, so the record comes down to what the round has shown. Whether the path is used depends on full size alone.
		if sp.pathMTURound != p.round || p.roundMax >= sp.size {
			return
		}
		if p.searchLost == nil {
			p.searchLost = map[int]int{}
		}
		p.searchLost[sp.size]++
		if p.searchLost[sp.size] >= fullSizeProbeCopies && p.usable() && sp.size <= p.verified {
			p.verified = max(fullSizePingSize(), p.roundMax)
			de.syncBestWireMTULocked()
		}
		return
	}
	if p == nil || sp.probe != pathMTUPing || sp.size != fullSizePingSize() {
		return
	}
	if sp.pathMTURound != p.round {
		return // from an earlier round
	}
	p.gateLost++
	if p.tries < fullSizeProbeTries || p.answered || p.roundLost || p.gateLost < p.gateSent {
		return
	}
	p.roundLost = true
	p.failures++
	metricPathMTURounds.Add(1)
	metricPathMTURoundsLost.Add(1)
	wasUsable, isBest := p.usable(), de.bestAddr.epAddr == sp.to
	if wasUsable || p.recovering > 0 {
		p.recovering = pathMTURecoverRounds // it stopped carrying them after being usable, so it has to show it's stable before it's used again
	}
	if isBest && (wasUsable || !p.lostLogged) {
		// What a rollout of path-mtu-probe alone needs to know: would the peer move to another direct path, or fall back to DERP or a relay? Once per failing path, not per retry.
		other := false
		for ap, o := range de.endpointState {
			other = other || (ap != sp.to.ap && o.pathMTU.confirmedRecently(sp.at))
		}
		if other {
			metricPathMTUBestLostToSibling.Add(1)
		} else {
			metricPathMTUBestLostToFallback.Add(1)
		}
	}
	required := de.c.pathMTURequired()
	action := "not using it"
	if !required {
		action = "would not use it (path-mtu-require is off)"
	}
	if wasUsable {
		p.verified = max(p.roundMax, discoPingSize) // what the failed round showed the path still carries; tries only start from pongs to pings below full size
	}
	carries := pingSizeToPktLen(max(p.roundMax, p.verified, discoPingSize), sp.to)
	switch {
	case wasUsable:
		de.c.logf("magicsock: disco: node %v %v: %v stopped carrying full-size pings (lost %d in a row, carries up to %v bytes), %s", de.publicKey.ShortString(), de.discoShort(), sp.to, p.gateLost, carries, action)
	case !p.lostLogged:
		de.c.logf("magicsock: disco: node %v %v: %v lost %d full-size pings in a row (carries up to %v bytes), %s", de.publicKey.ShortString(), de.discoShort(), sp.to, p.gateLost, carries, action)
	default:
		de.c.dlogf("[v1] magicsock: disco: node %v %v: %v still doesn't carry full-size pings (carries up to %v bytes)", de.publicKey.ShortString(), de.discoShort(), sp.to, carries)
	}
	p.lostLogged = true
	if !required || !isBest {
		de.syncBestWireMTULocked()
		return
	}
	if sp.to.vni.IsSet() {
		if de.droppedRelays == nil {
			de.droppedRelays = map[key.DiscoPublic]droppedRelay{}
		}
		de.droppedRelays[de.bestAddr.relayServerDisco] = droppedRelay{ep: sp.to, failures: p.failures, retryAt: sp.at.Add(p.wait(p.retryAfter()))}
		de.clearBestAddrLocked()
		return
	}
	de.clearBestAddrLocked()
	for ap, other := range de.endpointState {
		if ap != sp.to.ap && other.pathMTU.usable() {
			other.pathMTU = freshPathMTUProbe()
		}
	}
}

// isPathMTUHint reports whether a disco ping send that failed with err is a [endpoint.notePathMTUHintLocked] hint: one of ours is already a probe, and only sizes a usable path must carry count, since peer MTU discovery's larger pings are refused like this all the time.
func isPathMTUHint(probe pathMTUPingKind, size int, err error) bool {
	return probe == notPathMTUPing && isEMSGSIZE(err) && size <= fullSizePingSize()
}

/*
notePathMTUHintLocked takes a hint that the path ep may no longer carry what it was verified to, and makes its next [pathMTUProbe] round due at once rather than after the usual wait. Today the only hint is EMSGSIZE on a send, which needs DF, so peer MTU discovery on, on Linux and macOS; ICMP read from the sockets (#9480) could plug in through [Conn.notePathMTUHint].

A hint never marks a path good or bad: most of the time there is none (no DF, filtered or ignored PTBs, a relay's second leg), and a PTB can be forged or cover a whole destination IP, so the probe's own replies decide (RFC 8899 section 4.6). Hints are ignored for a path that isn't usable (it's on its own retry schedule), during a round, and within [pathMTUHintMinInterval] of the last one, so a burst starts one round.
*/
func (de *endpoint) notePathMTUHintLocked(ep epAddr, now mono.Time) {
	if !de.c.pathMTUProbeEnabled() {
		return
	}
	p := de.pathMTUStateLocked(ep)
	if p == nil || !p.usable() || p.inRound() || (!p.hintAt.IsZero() && now.Sub(p.hintAt) < pathMTUHintMinInterval) {
		return
	}
	p.hinted, p.hintAt = true, now
	de.c.dlogf("[v1] magicsock: disco: node %v %v: hint for %v, probing its size again", de.publicKey.ShortString(), de.discoShort(), ep)
}

// notePathMTUHint passes a hint about the remote address dst (see [endpoint.notePathMTUHintLocked]) to every path that sends there: the direct path to dst, and the relay path in use of any peer reached through a relay server at dst. It's for sources that only know the address, such as a failed send or an ICMP error, and takes c.mu and each endpoint's mu.
func (c *Conn) notePathMTUHint(dst netip.AddrPort) {
	if !c.pathMTUProbeEnabled() {
		return
	}
	now := mono.Now()
	last := c.pathMTUHintAt.Load()
	if mono.Time(last) != 0 && now.Sub(mono.Time(last)) < time.Second || !c.pathMTUHintAt.CompareAndSwap(last, int64(now)) {
		return // at most one a second across all addresses; each path also limits itself, see [pathMTUHintMinInterval]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.peerMap.forEachEndpoint(func(de *endpoint) {
		de.mu.Lock()
		defer de.mu.Unlock()
		if _, ok := de.endpointState[dst]; ok {
			de.notePathMTUHintLocked(epAddr{ap: dst}, now)
		}
		if de.bestAddr.vni.IsSet() && de.bestAddr.ap == dst {
			de.notePathMTUHintLocked(de.bestAddr.epAddr, now)
		}
	})
}

/*
startPathMTUProbeLocked sends the next try of the [pathMTUProbe] round p for ep, a direct path or the relay path in use.

The first try of a round sends every size from [endpoint.pathMTUProbeSizesLocked]; retries resend only the full-size ping. They go out as heartbeats, so they don't log like discovery pings.
*/
func (de *endpoint) startPathMTUProbeLocked(ep epAddr, p *pathMTUProbe, now mono.Time) {
	if runtime.GOOS == "js" || (debugNeverDirectUDP() && !ep.vni.IsSet()) {
		return
	}
	epDisco := de.disco.Load()
	if epDisco == nil {
		return
	}
	full := fullSizePingSize()
	sizes := []int{full}
	var search []int // sizes above full size, sent only on a round's first try
	if p.sent(now) {
		sizes = de.pathMTUProbeSizesLocked(ep)
		search = slices.DeleteFunc(slices.Clone(sizes), func(s int) bool { return s <= full })
	}
	p.gateSent++
	de.sendDiscoPingsOfSizesLocked(ep, epDisco, now, pingHeartbeat, sizes, nil, pathMTUPing)
	// More copies, spaced out because loss tends to come in bursts, so a lossy path that carries full-size packets rarely loses a whole round: of the full-size ping until it's answered, and of each larger size until it or a larger one is.
	round := p.round
	for _, off := range fullSizeProbeCopyOffsets[1:] {
		time.AfterFunc(time.Duration(float64(off)*pathMTUJitter()), func() {
			de.mu.Lock()
			defer de.mu.Unlock()
			epDisco := de.disco.Load()
			if de.c.closing.Load() || de.pathMTUStateLocked(ep) != p || p.round != round || p.roundLost || epDisco == nil || !de.c.pathMTUProbeEnabled() {
				return // the path or the round moved on (a reset or [endpoint.invalidateDiscoPathLocked] starts a new one), the round is lost, or the peer or Conn is gone
			}
			var copies []int
			if !p.answered {
				copies = append(copies, full)
				p.gateSent++
			}
			for _, s := range search {
				if s > p.roundMax {
					copies = append(copies, s)
				}
			}
			if len(copies) > 0 {
				de.sendDiscoPingsOfSizesLocked(ep, epDisco, mono.Now(), pingHeartbeat, copies, nil, pathMTUPing)
			}
		})
	}
}

/*
pathMTUProbeSizesLocked returns the ping sizes for the first try of a [pathMTUProbe] round on ep, ascending: one per [tstun.WireMTUsToProbe] size for ep's address family below [fullSizePingSize], then that, which gates use.

With peer MTU discovery on, it goes on through the larger sizes too, which is peer MTU's search. Only then, because only then is DF set: without it a larger ping can be fragmented on its way out and still be answered, so it says nothing about the path. Sizes above the interface MTU are refused locally and cost nothing. Relay paths stop at full size, since nothing sets DF on the relay's second leg.
*/
func (de *endpoint) pathMTUProbeSizesLocked(ep epAddr) []int {
	return pathMTUProbeSizes(ep, de.pathMTUSearchLocked(ep))
}

// pathMTUSearchLocked reports whether sizes above full size mean anything on ep: only with DF set, which peer MTU discovery does, and not on relay paths, where nothing sets DF on the second leg.
func (de *endpoint) pathMTUSearchLocked(ep epAddr) bool {
	return de.c.PeerMTUEnabled() && !ep.vni.IsSet()
}

// pathMTUProbeSizes returns [endpoint.pathMTUProbeSizesLocked]'s sizes, including those above full size if search.
func pathMTUProbeSizes(ep epAddr, search bool) []int {
	table := mtuProbePingSizesV4
	if ep.ap.Addr().Is6() {
		table = mtuProbePingSizesV6
	}
	return probeSizesFrom(table, ep, search, fullSizePingSize())
}

// probeSizesFrom picks [pathMTUProbeSizes]'s sizes from table, the ping sizes for [tstun.WireMTUsToProbe], given the full-size ping full. Sizes above [MaxDiscoPingSize] are left out: [endpoint.sendDiscoPing] would cut them down and the pong would be credited with a size that wasn't sent.
func probeSizesFrom(table []int, ep epAddr, search bool, full int) []int {
	sizes := []int{full}
	for _, s := range table {
		if ep.vni.IsSet() {
			s -= packet.GeneveFixedHeaderLength // so the step is that size on the wire to the relay too
		}
		if s > 0 && s <= MaxDiscoPingSize && (s < full || (search && s > full)) {
			sizes = append(sizes, s)
		}
	}
	slices.Sort(sizes)
	return sizes
}

// relayPathDroppedLocked reports whether ep, through the relay server with disco key server, is refused because that server's path was dropped for losing a round (with [Conn.pathMTURequired]) and is still waiting out its back-off, or ep is that dropped path itself. Keying by server rather than address means new handshakes, over either address family, don't skip it, and switching to other paths doesn't reset it.
func (de *endpoint) relayPathDroppedLocked(server key.DiscoPublic, ep epAddr, now mono.Time) bool {
	if !de.c.pathMTURequired() || !ep.vni.IsSet() || ep == de.bestAddr.epAddr {
		return false
	}
	for s, d := range de.droppedRelays {
		if (s == server || d.ep == ep) && now.Before(d.retryAt) {
			return true
		}
	}
	return false
}

// droppedRelay is a relay server whose path lost a round with [Conn.pathMTURequired] and was dropped: the path, the failure count it carries into its next path, and when that may be used.
type droppedRelay struct {
	ep       epAddr
	failures int
	retryAt  mono.Time
}

// fullSizeOKLocked reports whether ep may be used as de.bestAddr.
//
// A small pong shows a path is up, not that it carries full-size WireGuard packets; paths that drop large packets answer small pings and black-hole the rest (#21951). With [Conn.pathMTURequired] a direct path is only usable once its [pathMTUProbe] has carried a full-size ping, and small pongs on it neither promote it nor extend its trust. The ping goes out as data does, without DF unless peer MTU discovery sets it, so a path that delivers a full-size packet in fragments passes and one that drops the fragments fails. A path other than de.bestAddr also needs that to be recent (see [pathMTUProbe.confirmedRecently]): backup paths stop being confirmed while de.bestAddr is fast, so one may have broken since.
func (de *endpoint) fullSizeOKLocked(ep epAddr, now mono.Time) bool {
	if !de.c.pathMTURequired() {
		return true
	}
	if ep.vni.IsSet() {
		return !de.relayPathDroppedLocked(key.DiscoPublic{}, ep, now) // a late pong on the dropped path itself
	}
	if !ep.isDirect() {
		return true
	}
	st, ok := de.endpointState[ep.ap]
	if !ok {
		return false
	}
	if ep != de.bestAddr.epAddr {
		return st.pathMTU.confirmedRecently(now)
	}
	return st.pathMTU.usable()
}

/*
recordWireMTULocked returns the [addrQuality.wireMTU] ep's [pathMTUProbe] record gives, if wireMTU follows it: only with the probe and peer MTU discovery both on, since then the probe sends peer MTU's sizes. Until the path has carried full size it's the [tstun.SafeWireMTU] an unpadded pong has always been taken to allow.
*/
func (de *endpoint) recordWireMTULocked(ep epAddr) (_ tstun.WireMTU, ok bool) {
	p := de.pathMTUStateLocked(ep)
	if !de.c.pathMTUProbeEnabled() || !de.c.PeerMTUEnabled() || p == nil {
		return 0, false
	}
	if p.usable() {
		return pingSizeToPktLen(p.verified, ep), true
	}
	return pingSizeToPktLen(0, ep), true
}

// pongWireMTULocked returns the [addrQuality.wireMTU] to record for a pong to sp: from the path's record (see [endpoint.recordWireMTULocked]), or else as before, the size of the ping, where a probe's pong counts as the unpadded pong it followed.
func (de *endpoint) pongWireMTULocked(sp sentPing) tstun.WireMTU {
	if w, ok := de.recordWireMTULocked(sp.to); ok {
		return w
	}
	if sp.probe != notPathMTUPing {
		return pingSizeToPktLen(0, sp.to)
	}
	return pingSizeToPktLen(sp.size, sp.to)
}

// syncBestWireMTULocked keeps de.bestAddr.wireMTU in step with its path's record as that changes, when wireMTU follows it.
func (de *endpoint) syncBestWireMTULocked() {
	if !de.bestAddr.ap.IsValid() {
		return
	}
	w, ok := de.recordWireMTULocked(de.bestAddr.epAddr)
	if !ok {
		return
	}
	was := de.bestAddr.wireMTU
	de.bestAddr.wireMTU = w
	if w > was {
		de.c.logf("magicsock: disco: node %v %v now using %v mtu=%v", de.publicKey.ShortString(), de.discoShort(), de.bestAddr.epAddr, w) // as when a larger pong upgraded it before
	}
}

// notePathMTUPongLocked updates p, the [pathMTUProbe] for sp's path, for a pong to sp, and otherwise starts the next probe when one is due.
func (de *endpoint) notePathMTUPongLocked(p *pathMTUProbe, sp sentPing, now mono.Time) {
	wasUsable, was := p.usable(), p.verified
	switch {
	case sp.pathMTUReset != p.resetID:
		// Sent before the path's state was reset (a network change, say), so it says nothing about the path now.
	case sp.probe == pathMTUPing:
		p.answer(sp.pingSize(), sp.pathMTURound, sp.at)
	default:
		// Someone else's ping: a heartbeat, discovery or "tailscale ping". It shows the path is up, so check what it carries if a round is due, unless it already proves full size; then count it in the round.
		if sp.size < fullSizePingSize() && p.due(now) {
			de.startPathMTUProbeLocked(sp.to, p, now)
		}
		if sp.size == 0 {
			p.carried(discoPingSize)
			break
		}
		size := sp.size
		if size > fullSizePingSize() && !de.pathMTUSearchLocked(sp.to) {
			size = fullSizePingSize() // without DF a larger ping can be fragmented and still answered
		}
		p.answer(size, sp.pathMTURound, sp.at)
	}
	switch {
	case !wasUsable && p.usable() && de.c.pathMTURequired():
		de.c.logf("magicsock: disco: node %v %v: %v carries full-size disco pings", de.publicKey.ShortString(), de.discoShort(), sp.to)
	case !wasUsable && p.usable():
		de.c.dlogf("[v1] magicsock: disco: node %v %v: %v carries full-size disco pings", de.publicKey.ShortString(), de.discoShort(), sp.to)
	case p.verified != was:
		de.c.dlogf("[v1] magicsock: disco: node %v %v: %v carries disco pings up to %v bytes on the wire", de.publicKey.ShortString(), de.discoShort(), sp.to, pingSizeToPktLen(p.verified, sp.to))
	}
}

// fullSizePingSize is the disco ping size whose UDP payload matches a WireGuard packet carrying a full-size TUN packet, for either address family.
func fullSizePingSize() int {
	if v := fullSizePingSizeCache.Load(); v != 0 {
		return int(v)
	}
	v := min(pktLenToPingSize(tstun.DefaultWireMTU(), true), MaxDiscoPingSize)
	fullSizePingSizeCache.Store(int64(v))
	return v
}

// fullSizePingSizeCache holds [fullSizePingSize], or zero until it's computed. Tests that change the tunnel MTU reset it.
var fullSizePingSizeCache atomic.Int64

// abandonPathMTURoundsLocked abandons every [pathMTUProbe] round in progress for de, see [pathMTUProbe.abandonRound]. Their pings were just dropped, so the rounds could never be decided, and their pending copies (see [endpoint.startPathMTUProbeLocked]) see the new round and stop.
func (de *endpoint) abandonPathMTURoundsLocked() {
	for _, st := range de.endpointState {
		st.pathMTU.abandonRound()
	}
	de.relayPathMTU.abandonRound()
}
