# Composing independent tailnets in one process

`tsnet.Network` is an experimental userspace network layer for simultaneous,
independent Tailscale identities. It addresses part of
[tailscale/tailscale#183](https://github.com/tailscale/tailscale/issues/183).
It does not add simultaneous profiles to `tailscaled`, replace its host TUN,
or change the system resolver.

Each attached `tsnet.Server` owns its authentication, state store, control
connection, WireGuard engine, packet filter and native DNS resolver. The network
selects a server for an outbound connection; it never combines peer maps or
keys, forwards inbound traffic between identities, or grants access beyond an
individual server's ACLs.

## Using the network

Configure and authenticate each server independently, with separate state
directories. The caller owns their lifetime. `NewNetwork` starts servers but
does not wait for them to authenticate. Only userspace servers are supported.

```go
home := &tsnet.Server{Dir: "state/home", Hostname: "client-home"}
work := &tsnet.Server{Dir: "state/work", Hostname: "client-work"}
defer home.Close()
defer work.Close()

for _, server := range []*tsnet.Server{home, work} {
    if _, err := server.Up(ctx); err != nil {
        return err
    }
}

network, err := tsnet.NewNetwork(home, work)
if err != nil {
    return err
}
conn, err := network.Dial(ctx, "tcp", "server.work-tailnet.ts.net:443")
```

`Dial` supports TCP and UDP, including explicit IPv4 and IPv6. `LookupIP` returns
addresses, and `QueryDNS` returns native wire-format DNS replies for other record
types. Prefer `Dial` to resolving and then dialing an IP: the latter loses DNS
identity when addresses overlap.

## DNS and routing ownership

The first server owns default DNS. Its advertised filtering resolvers run
unchanged. Secondary default resolvers do not replace that policy. Split-DNS
routes, search domains, extra DNS records and MagicDNS suffixes come from each backend's current control-plane
configuration, without an additional domain list. Search domains come from the
same configuration. DNS policy is cached by immutable netmap identity rather
than rebuilding peer-sized host maps on every query.

The most specific suffix selects a tailnet. The primary wins equal claims and
owns its entire MagicDNS namespace. Equal claims between secondary tailnets
return `ErrAmbiguousTailnet`. Dotted names are absolute; short names try primary
search domains, then secondary search domains. Only an authoritative negative
answer advances the search. Transport failures, SERVFAIL and REFUSED do not
change identities, and no lookup falls back to the ambient host resolver.

Names retain their DNS-selected identity through dialing. Two tailnets can
therefore have different nodes at the same address without sending a named
connection to the wrong node. Literal IPs use the most specific accepted route;
equal claims return `ErrAmbiguousTailnet`. Call an individual server's `Dial`
when the desired identity is explicit. Secondary exit-node defaults do not
claim unrelated destinations.

Secondary application connections require an accepted non-default route. Native
peer HTTP DNS can trigger asynchronous app-connector route discovery, so dialing
waits briefly for that route. The final dial goes directly through that server's
netstack, preventing a route withdrawal from switching it to host networking.
Primary destinations use the primary server's normal dialing policy.

Stopping a server preserves its last observed DNS ownership and causes its
queries to fail. Other identities continue running. DNS replies are rejected if
their owner changes or stops while a query is in flight. To intentionally detach
a tailnet and release its DNS ownership, create a new network without it.
No successful authentication means no discoverable policy for that identity;
callers requiring known offline zones must first authenticate the server.

## Host integration boundary

An app-owned composition must call `ProfileNetwork.NotifyNetworkChange` after
publishing physical network changes, including network loss. Each identity has
an independent interface monitor; notifying only the primary leaves Android
secondaries waiting for the ten-minute fallback poll. When installing socket
protection or replacing a network without an interface/address change, call
`Rebind` as well. It refreshes sockets and starts endpoint discovery.

This layer can be tested without root, production credentials or network
namespaces. The integration fixtures run independent control servers, local
DERP/STUN, and real encrypted engines with overlapping IPv4 and IPv6 addresses.
Run `go test ./tsnet -run '^TestNetwork'` from the repository root.

A host client still needs a shared TUN/OS-router owner, identity selection for
ambiguous IP traffic, and shared DNS endpoint integration. A `tailscaled`
implementation also needs concurrent profile lifecycle, LocalAPI/CLI selection,
per-profile preferences and health reporting. Those responsibilities must use
one network coordinator rather than having independently configured backends
fight over the system DNS or firewall. This userspace implementation supplies
identity selection and test cases for that work; it does not enable it silently.

Homelab health probes, a reserved personal address pool, and an additional public
outage resolver remain site policy. They are not part of the generic network.
