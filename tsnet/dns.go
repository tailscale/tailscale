// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	dnsmessage "golang.org/x/net/dns/dnsmessage"

	"tailscale.com/feature/buildfeatures"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
)

var errNotLocalDNS = errors.New("not a local DNS name")

// LookupIP resolves host using the tailnet's DNS configuration: MagicDNS,
// ExtraRecords, search domains, split DNS routes, and global resolvers
// ("override local DNS" or an exit node's DNS proxy). Names with no
// configured upstream or local answer fall back to the host resolver.
//
// The network is "ip", "ip4", or "ip6". The "ip" network returns both
// address families, IPv4 first. IP literals bypass DNS.
//
// Single-label names try the tailnet search domains before the bare name.
// Dotted names are tried as absolute names before appending search domains.
// A trailing dot disables search expansion. Short peer names resolve through
// the MagicDNS search domain when MagicDNS is enabled.
//
// LookupIP starts the server if needed and waits for the backend to run,
// as in [Server.Dial]. It is safe for concurrent use. Each lookup uses the
// current DNS configuration.
func (s *Server) LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if err := s.Start(); err != nil {
		return nil, err
	}
	if err := s.awaitRunning(ctx); err != nil {
		return nil, err
	}
	return s.dnsResolver().lookupIP(ctx, network, host)
}

func (s *Server) dnsResolver() *dnsResolver {
	return s.dnsRes.Get(func() *dnsResolver {
		var (
			mu         sync.Mutex
			searchMap  *netmap.NetworkMap // immutable source of searchList
			searchList []dnsname.FQDN
		)
		return &dnsResolver{
			queryDNS: func(ctx context.Context, name dnsname.FQDN, qtype dnsmessage.Type) ([]byte, bool, error) {
				if s.hasConfiguredDNSRoute(name) {
					bs, _, err := s.lb.QueryDNS(ctx, name.WithoutTrailingDot(), qtype)
					return bs, true, err
				}
				return s.queryLocalDNS(name, qtype)
			},
			searchDomains: func() []dnsname.FQDN {
				nm := s.lb.NetMap()
				mu.Lock()
				defer mu.Unlock()
				if nm != searchMap {
					searchList = searchDomainsFromNetmap(nm)
					searchMap = nm
				}
				return searchList
			},
		}
	})
}

// queryLocalDNS resolves name against only the local MagicDNS/ExtraRecords
// zone, without forwarding to upstream or host resolvers. When the name is not
// answered locally, it returns errNotLocalDNS so [dnsResolver] can fall back to
// its own host resolver (which respects /etc/hosts and test overrides).
func (s *Server) queryLocalDNS(name dnsname.FQDN, qtype dnsmessage.Type) ([]byte, bool, error) {
	if !buildfeatures.HasDNS {
		return nil, false, errNotLocalDNS
	}
	dm, ok := s.sys.DNSManager.GetOK()
	if !ok || dm == nil {
		return nil, false, errNotLocalDNS
	}
	n, err := dnsmessage.NewName(name.WithTrailingDot())
	if err != nil {
		return nil, false, err
	}
	db := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		RecursionDesired: true,
	})
	db.StartQuestions()
	db.Question(dnsmessage.Question{
		Name:  n,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	})
	q, err := db.Finish()
	if err != nil {
		return nil, false, err
	}
	resp, ok, err := dm.Resolver().QueryLocal(q, "tcp")
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, errNotLocalDNS
	}
	return resp.Bs, false, nil
}

// hasConfiguredDNSRoute reports whether a configured split or global DNS
// route matches name, excluding ambient cloud-host fallback resolvers.
// It returns false if DNS is unavailable or the backend is not started.
func (s *Server) hasConfiguredDNSRoute(name dnsname.FQDN) bool {
	if !buildfeatures.HasDNS {
		return false
	}
	dm, ok := s.sys.DNSManager.GetOK()
	if !ok || dm == nil {
		return false
	}
	return dm.Resolver().HasConfiguredRouteFor(name)
}

// userDialResolve applies tailnet DNS policy to [Server.Dial].
func (s *Server) userDialResolve(ctx context.Context, network, host string, port uint16) ([]netip.AddrPort, error) {
	ips, err := s.LookupIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.AddrPort, 0, len(ips))
	for _, ip := range ips {
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	return out, nil
}
