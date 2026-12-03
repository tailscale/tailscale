// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"tailscale.com/net/dns"
)

var errHostInvalidBaseDNS = errors.New("no usable underlay DNS server for transport bootstrap")

// One discovery can be in flight even if the native context-free API stalls.
// Callers keep their own deadlines. Cached results never cross observed network
// epochs; explicit unusable configurations invalidate last-good state as well.
type hostBaseDNSCache struct {
	mu             sync.Mutex
	source         *hostTransportDNSConfig
	epoch          uint64
	next, lastGood time.Time
	servers        []netip.AddrPort
	err            error
	pending        bool
	done           chan struct{}
	now            func() time.Time // optional deterministic clock for tests
}

func (c *hostBaseDNSCache) timeNow() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (h *hostNetwork) baseDNSServers(ctx context.Context) ([]netip.AddrPort, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		source := h.transportDNS.Load()
		if source == nil {
			return nil, errors.New("underlay DNS configuration not ready")
		}
		epoch := h.baseDNSEpoch.Load()
		c := &h.baseDNSCache
		c.mu.Lock()
		if c.source != source || c.epoch != epoch {
			c.source, c.epoch = source, epoch
			c.servers, c.err = nil, nil
			c.next, c.lastGood = time.Time{}, time.Time{}
		}
		now := c.timeNow()
		if len(c.servers) != 0 && now.Sub(c.lastGood) > 5*time.Second {
			c.servers, c.err = nil, errors.New("last-good underlay DNS expired")
			c.next = time.Time{}
		}
		if now.Before(c.next) {
			servers, err := slices.Clone(c.servers), c.err
			c.mu.Unlock()
			if h.baseDNSEpoch.Load() != epoch || h.transportDNS.Load() != source {
				continue
			}
			return servers, err
		}
		if !c.pending {
			c.pending = true
			c.done = make(chan struct{})
			go h.refreshBaseDNS(source, epoch, c.done)
		}
		done := c.done
		// Refresh a recent known result in the background. Repeated transient
		// failures cannot extend the five-second last-good bound.
		if source.underlay == nil && len(c.servers) != 0 && now.Sub(c.lastGood) <= 5*time.Second {
			servers := slices.Clone(c.servers)
			c.mu.Unlock()
			if h.baseDNSEpoch.Load() != epoch || h.transportDNS.Load() != source {
				continue
			}
			return servers, nil
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-done:
		}
	}
}

func (h *hostNetwork) refreshBaseDNS(source *hostTransportDNSConfig, epoch uint64, done chan struct{}) {
	base := source.base
	var err error
	if source.underlay != nil {
		base, err = source.underlay()
	} else if source.configurator != nil {
		base, err = source.configurator.GetBaseConfig()
	}
	var servers []netip.AddrPort
	if err == nil {
		servers, err = h.baseDNSIPs(base)
	}
	c := &h.baseDNSCache
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pending = false
	defer close(done)
	// A late reply from a former underlay must not repopulate the new cache.
	if c.source != source || c.epoch != epoch || h.baseDNSEpoch.Load() != epoch || h.transportDNS.Load() != source {
		return
	}
	now := c.timeNow()
	if err == nil {
		c.servers, c.err = servers, nil
		c.lastGood, c.next = now, now.Add(time.Second)
		return
	}
	explicit := source.underlay != nil || errors.Is(err, errHostInvalidBaseDNS) || errors.Is(err, dns.ErrGetBaseConfigNotSupported)
	if explicit || len(c.servers) == 0 || now.Sub(c.lastGood) > 5*time.Second {
		c.servers, c.err = nil, err
		c.lastGood = time.Time{}
	}
	c.next = now.Add(250 * time.Millisecond)
}

func (h *hostNetwork) baseDNSIPs(base dns.OSConfig) ([]netip.AddrPort, error) {
	var servers []netip.AddrPort
	address := h.opts.DNSAddress
	if address == "" {
		address = "127.0.0.3:53"
	}
	self, _ := netip.ParseAddrPort(address)
	add := func(server netip.AddrPort) {
		server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
		if !server.IsValid() || server.Port() == 0 || server.Addr().IsUnspecified() || server.Addr().IsMulticast() {
			return
		}
		if server == self || server.Addr() == netip.MustParseAddr("100.100.100.100") || server.Addr() == netip.MustParseAddr("fd7a:115c:a1e0::53") {
			return
		}
		if !slices.Contains(servers, server) {
			servers = append(servers, server)
		}
	}
	for _, resolver := range base.Resolvers {
		if resolver != nil {
			if addr, ok := resolver.IPPort(); ok {
				add(addr)
			}
		}
	}
	if len(base.Resolvers) == 0 {
		for _, addr := range base.Nameservers {
			add(netip.AddrPortFrom(addr, 53))
		}
	}
	if len(servers) == 0 {
		return nil, errHostInvalidBaseDNS
	}
	return servers, nil
}
