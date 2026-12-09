// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localservices

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/util/httpm"
)

const (
	// peerAPIPath is the PeerAPI path that lists the local services
	// of a node that the calling peer may connect to.
	peerAPIPath = "/v0/local-services"

	// peersTimeout bounds the time spent asking all peers.
	peersTimeout = 5 * time.Second

	// resolveRetryDelay is the pause between two attempts
	// of [extension.resolve] to ask a peer.
	resolveRetryDelay = 250 * time.Millisecond

	// maxPeerQueries is the most peers asked at once.
	maxPeerQueries = 16

	// maxPeerServices is the most services kept of a peer's answer:
	// one for each protocol of as many names as a node can register.
	maxPeerServices = 2 * maxRegistrations

	// maxPeerResponseBytes is the largest PeerAPI response accepted.
	// It fits [maxPeerServices] services with the longest names
	// and descriptions, however JSON escapes those.
	maxPeerResponseBytes = 512 << 10

	// defaultPeerCacheTTL is how long the answer of a peer,
	// or the lack of one, is reused by [extension.peers].
	defaultPeerCacheTTL = 30 * time.Second
)

var (
	// peerQueryTimeout bounds the time spent asking one peer once.
	// It is short so that a slow peer does not hold up [extension.peers].
	// It is a variable for tests.
	peerQueryTimeout = 2 * time.Second

	// resolveTimeout bounds the time [extension.resolve] spends asking
	// a peer, however many attempts that takes.
	// It is a variable for tests.
	resolveTimeout = 10 * time.Second
)

// debugPeerCacheTTL overrides [defaultPeerCacheTTL].
var debugPeerCacheTTL = envknob.RegisterDuration("TS_DEBUG_LOCAL_SERVICES_PEER_CACHE_TTL")

var (
	// errUnknownPeer is returned by [extension.resolve]
	// if the peer is not a node of the tailnet.
	errUnknownPeer = errors.New("not a device in the tailnet")
	// errPeerUnreachable is returned by [extension.resolve]
	// if the peer could not be asked.
	errPeerUnreachable = errors.New("peer could not be asked")
	// errNoResponse is returned by [extension.queryPeer]
	// if the peer did not respond, as opposed to responding with an error.
	errNoResponse = errors.New("no response")
)

// peerServices is the response to a GET of [peerAPIPath].
type peerServices struct {
	Services []apitype.LocalService
}

// peerAnswer is what a peer answered when asked over PeerAPI
// for all the services it offers to this node.
// The services are nil if the peer could not be asked.
type peerAnswer struct {
	services []apitype.LocalService
	expires  time.Time
}

// peerRound is the outcome of a round of questions
// that [extension.peerAnswers] asked the peers.
type peerRound struct {
	byPeer map[tailcfg.StableNodeID]peerAnswer
	// abandoned is whether the callers that waited for the round
	// all left before it was over, which cut it short.
	abandoned bool
}

// peerAnswers are the answers of the peers of the node self
// to the last round of questions asked by [extension.peers].
// It is immutable: the next round replaces it.
type peerAnswers struct {
	self   tailcfg.StableNodeID
	byPeer map[tailcfg.StableNodeID]peerAnswer
}

// handlePeerAPILocalServices handles GET /v0/local-services?name=<name>.
// It responds with the active services that the calling peer may connect to,
// and so tells a peer nothing of the services it has no access to.
// Without a name, it lists all those the peer may connect to.
func handlePeerAPILocalServices(h ipnlocal.PeerAPIHandler, w http.ResponseWriter, r *http.Request) {
	if r.Method != httpm.GET {
		http.Error(w, "use GET", http.StatusMethodNotAllowed)
		return
	}
	ext, ok := ipnlocal.GetExt[*extension](h.LocalBackend())
	if !ok {
		http.Error(w, "misconfigured localservices extension", http.StatusInternalServerError)
		return
	}
	res := peerServices{Services: []apitype.LocalService{}}
	if services := ext.servicesFor(h.RemoteAddr().Addr(), r.FormValue("name")); services != nil {
		res.Services = services
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}

// newPeer returns n and the services it offers as an [apitype.LocalServicePeer].
func newPeer(n tailcfg.NodeView, isSelf bool, services []apitype.LocalService) apitype.LocalServicePeer {
	p := apitype.LocalServicePeer{
		StableID: n.StableID(),
		Name:     n.Name(),
		Online:   isSelf || n.Online().Get(),
		IsSelf:   isSelf,
		Services: services,
	}
	for _, pfx := range n.Addresses().All() {
		if pfx.IsSingleIP() {
			p.Addrs = append(p.Addrs, pfx.Addr())
		}
	}
	return p
}

// resolve asks the node with the given Tailscale IP address
// or stable node ID for the named service it offers to this node,
// and returns the node with the listeners of the service.
// Those are empty, but not nil, if the node does not offer the service
// to this node, which a node without the feature never does.
// The error is [errUnknownPeer] or [errPeerUnreachable],
// possibly wrapped, if there is no answer to return.
func (e *extension) resolve(ctx context.Context, name, peer string) (apitype.LocalServicePeer, error) {
	nb := e.host.NodeBackend()
	n, isSelf, ok := findNode(nb, peer)
	if !ok {
		return apitype.LocalServicePeer{}, fmt.Errorf("%q is %w", peer, errUnknownPeer)
	}
	var services []apitype.LocalService
	if isSelf {
		services = e.selfService(name)
	} else {
		base := nb.PeerAPIBase(n)
		// Asked whatever control says of it being online,
		// which control may not know or may be late to say.
		if base == "" {
			return apitype.LocalServicePeer{}, fmt.Errorf("%w: %s has no PeerAPI", errPeerUnreachable, n.Name())
		}
		var err error
		if services, err = e.queryPeerPatiently(ctx, n, base, name); err != nil {
			return apitype.LocalServicePeer{}, fmt.Errorf("%w: %w", errPeerUnreachable, err)
		}
	}
	if services == nil {
		services = []apitype.LocalService{}
	}
	return newPeer(n, isSelf, services), nil
}

// findNode returns the node, this one or a peer,
// with the given Tailscale IP address or stable node ID.
func findNode(nb ipnext.NodeBackend, peer string) (n tailcfg.NodeView, isSelf, ok bool) {
	self := nb.Self()
	if !self.Valid() {
		return n, false, false
	}
	if addr, err := netip.ParseAddr(peer); err == nil {
		id, ok := nb.NodeByAddr(addr)
		if !ok {
			return n, false, false
		}
		if n, ok = nb.NodeByID(id); !ok {
			return n, false, false
		}
		return n, n.ID() == self.ID(), true
	}
	if id := tailcfg.StableNodeID(peer); id == self.StableID() {
		return self, true, true
	} else if n, ok = nb.PeerByStableID(id); ok {
		return n, false, true
	}
	return n, false, false
}

// queryPeerPatiently is like [extension.queryPeer],
// but asks a peer that does not respond again, for up to [resolveTimeout].
// The first packets sent to a peer that the node has not talked to
// for a while wait for a path and a WireGuard session to it,
// which can take longer than [peerQueryTimeout].
func (e *extension) queryPeerPatiently(ctx context.Context, n tailcfg.NodeView, base, name string) ([]apitype.LocalService, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	// Each attempt is given twice the time of the one before,
	// so that a peer that is quick to respond once it can be reached
	// is asked again soon, and one that is slow to respond
	// still gets most of the time there is.
	for timeout := peerQueryTimeout; ; timeout *= 2 {
		services, err := e.queryPeer(ctx, n, base, name, timeout)
		if !errors.Is(err, errNoResponse) {
			return services, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(resolveRetryDelay):
		}
	}
}

// peers returns the nodes that offer the named service, ordered by name:
// this node, if it does, and those of its user's other nodes
// that answer so over PeerAPI.
// The nodes of other users and tagged nodes are not asked,
// as there is no telling which of them, if any, the node may connect to.
func (e *extension) peers(ctx context.Context, name string) []apitype.LocalServicePeer {
	nb := e.host.NodeBackend()
	out := []apitype.LocalServicePeer{}
	self := nb.Self()
	if !self.Valid() {
		return out
	}
	if services := e.selfService(name); len(services) != 0 {
		out = append(out, newPeer(self, true, services))
	}

	var peers []tailcfg.NodeView // those worth asking
	for _, p := range nb.Peers() {
		// A peer that control says is offline is not worth the wait,
		// but one it says nothing about may well answer.
		if online, known := p.Online().GetOk(); known && !online {
			continue
		}
		if sameUser(self, p) && nb.PeerHasPeerAPI(p) {
			peers = append(peers, p)
		}
	}
	answers := e.peerAnswers(ctx, nb, self.StableID(), peers)
	for _, p := range peers {
		var services []apitype.LocalService
		for _, s := range answers[p.StableID()].services {
			if s.Name == name {
				services = append(services, s)
			}
		}
		if len(services) != 0 {
			out = append(out, newPeer(p, false, services))
		}
	}

	slices.SortFunc(out, func(a, b apitype.LocalServicePeer) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.StableID, b.StableID))
	})
	return out
}

// peerAnswers returns what the given peers of the node self
// answered when asked for all the services they offer to it.
// It asks those with no answer that is fresh enough,
// and has no answer for those that did not get to respond in time.
//
// The peers are asked for all their services rather than for one by name,
// so that neither the questions asked nor the answers kept
// grow with the names that the LocalAPI clients come up with.
// Callers that need answers at the same time share one round of questions.
func (e *extension) peerAnswers(ctx context.Context, nb ipnext.NodeBackend, self tailcfg.StableNodeID, peers []tailcfg.NodeView) map[tailcfg.StableNodeID]peerAnswer {
	for {
		if c := e.peerCache.Load(); c != nil && c.self == self {
			now := e.sb.Clock().Now()
			stale := slices.ContainsFunc(peers, func(p tailcfg.NodeView) bool {
				a, ok := c.byPeer[p.StableID()]
				return !ok || !now.Before(a.expires)
			})
			if !stale {
				return c.byPeer
			}
		}
		// The round is not tied to the request of the caller that starts it:
		// it runs for as long as one of the callers that share it waits.
		// A caller that joins it gets the answers of the peers
		// that the first one asked about, which are the same but for
		// those that came or went in between.
		res := <-e.peerRounds.DoChanContext(ctx, self, func(ctx context.Context) (peerRound, error) {
			byPeer := e.askPeers(ctx, nb, self, peers)
			return peerRound{byPeer: byPeer, abandoned: ctx.Err() != nil}, nil
		})
		// A round stops asking when its last caller leaves,
		// and a caller may still join it until it is over.
		// The few answers it got by then are not what that caller,
		// if it still waits, gets: it asks again.
		if !res.Val.abandoned || ctx.Err() != nil {
			return res.Val.byPeer
		}
	}
}

// askPeers asks those of the given peers of the node self
// that have no fresh answer in e.peerCache, and returns the answers
// of all of them after replacing the cache with those.
// The cache so only ever holds one answer for each peer worth asking.
func (e *extension) askPeers(ctx context.Context, nb ipnext.NodeBackend, self tailcfg.StableNodeID, peers []tailcfg.NodeView) map[tailcfg.StableNodeID]peerAnswer {
	ctx, cancel := context.WithTimeout(ctx, peersTimeout)
	defer cancel()
	now := e.sb.Clock().Now()
	expires := now.Add(cmp.Or(debugPeerCacheTTL(), defaultPeerCacheTTL))
	var cached map[tailcfg.StableNodeID]peerAnswer
	if c := e.peerCache.Load(); c != nil && c.self == self {
		cached = c.byPeer
	}

	answers := make([]peerAnswer, len(peers))
	answered := make([]bool, len(peers))
	sem := syncs.NewSemaphore(maxPeerQueries)
	var wg sync.WaitGroup
	for i, p := range peers {
		if a, ok := cached[p.StableID()]; ok && now.Before(a.expires) {
			answers[i], answered[i] = a, true
			continue
		}
		wg.Go(func() {
			if !sem.AcquireContext(ctx) {
				return
			}
			defer sem.Release()
			services, err := e.queryPeer(ctx, p, nb.PeerAPIBase(p), "", peerQueryTimeout)
			if err != nil && ctx.Err() != nil {
				// Not kept, so that the next round asks the peers
				// this one did not get to.
				return
			}
			answers[i], answered[i] = peerAnswer{services: services, expires: expires}, true
		})
	}
	wg.Wait()

	byPeer := make(map[tailcfg.StableNodeID]peerAnswer, len(peers))
	for i, p := range peers {
		if answered[i] {
			byPeer[p.StableID()] = answers[i]
		}
	}
	e.peerCache.Store(&peerAnswers{self: self, byPeer: byPeer})
	return byPeer
}

// queryPeer asks the peer n, with the given PeerAPI base URL,
// for the named service, or for all the services it offers to this node
// if name is empty, and waits up to timeout for its response.
// It returns no services, and no error,
// if the peer does not offer the service to this node.
// The error wraps [errNoResponse] if the peer did not respond.
func (e *extension) queryPeer(ctx context.Context, n tailcfg.NodeView, base, name string, timeout time.Duration) ([]apitype.LocalService, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	u := base + peerAPIPath
	if name != "" {
		u += "?name=" + url.QueryEscape(name)
	}
	req, err := http.NewRequestWithContext(ctx, httpm.GET, u, nil)
	if err != nil {
		return nil, err
	}
	res, err := e.sb.Sys().Dialer.Get().PeerAPIHTTPClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNoResponse, err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		// The peer does not have the feature.
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected status %v", res.Status)
	}
	var ps peerServices
	if err := json.NewDecoder(io.LimitReader(res.Body, maxPeerResponseBytes)).Decode(&ps); err != nil {
		if ctx.Err() != nil {
			// The rest of the response did not arrive in time.
			err = fmt.Errorf("%w: %w", errNoResponse, err)
		}
		return nil, err
	}
	// The answer is only trusted as far as it is one to the question:
	// at most one service for each protocol of the name asked for,
	// or of each of a bounded number of valid names.
	type nameProto struct{ name, proto string }
	seen := make(map[nameProto]bool)
	services := slices.DeleteFunc(ps.Services, func(s apitype.LocalService) bool {
		if s.Port == 0 || len(s.Description) > maxDescriptionLen || len(seen) == maxPeerServices {
			return true
		}
		if s.Proto != "tcp" && s.Proto != "udp" {
			return true
		}
		if (name != "" && s.Name != name) || (name == "" && validateName(s.Name, true) != nil) {
			return true
		}
		k := nameProto{s.Name, s.Proto}
		if seen[k] {
			return true
		}
		seen[k] = true
		return false
	})
	// Nor is the peer trusted to send its callers to others:
	// a service is only reachable on the peer's own addresses.
	// One that names none of them is dropped rather than left without any,
	// which would stand for all of them.
	for i := range services {
		s := &services[i]
		if s.Addrs == nil {
			continue
		}
		s.Addrs = slices.DeleteFunc(s.Addrs, func(addr netip.Addr) bool {
			return !n.Addresses().ContainsFunc(func(pfx netip.Prefix) bool {
				return pfx.IsSingleIP() && pfx.Addr() == addr
			})
		})
	}
	return slices.DeleteFunc(services, func(s apitype.LocalService) bool {
		return s.Addrs != nil && len(s.Addrs) == 0
	}), nil
}
