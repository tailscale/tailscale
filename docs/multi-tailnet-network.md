# Composing independent tailnets in one process

`tsnet.Network` is an experimental userspace network layer for simultaneous,
independent Tailscale identities. It addresses part of
[tailscale/tailscale#183](https://github.com/tailscale/tailscale/issues/183).
The shared API supports userspace clients. An opt-in Linux daemon build also
provides profile TUN interfaces, system routing/DNS and CLI controls. This is
experimental code, not enabled by normal builds.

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
routes, search domains, extra DNS records and MagicDNS suffixes come from each
backend's current control-plane configuration, without an additional domain list.
DNS policy is cached by immutable netmap identity. Accepted route and DNS ownership
snapshots update on backend changes, independently of status or diagnostic calls.
Profiles with `--accept-dns=false` contribute no DNS zones, extra records or
search domains. Their accepted IP routes remain available.

"Primary" currently identifies the catalog/backend anchor, DNS policy owner and
initial IP-route preference; it does not merge identities or grant authority
over another tailnet's ACLs. Global DNS resolvers are not required. In host mode,
when the DNS policy owner has no default resolver, unrelated questions retain
the system's pre-VPN DNS while every accepted tailnet supplies its own native
names and split routes. Selecting a different IP preference does not select a
different default DNS provider.

The primary owns its explicit split-DNS zones, MagicDNS namespace and extra
records, including when a secondary advertises a more specific claim. The
cross-tailnet `ts.net` forwarding umbrella yields only to an explicitly attached
tailnet's native MagicDNS suffix; unrelated secondary claims remain under the
primary's policy. Outside those zones, the most specific secondary suffix selects a tailnet. Equal claims
between secondaries return `ErrAmbiguousTailnet`. Secondary public-suffix claims
and extra records outside that secondary's advertised zones are ignored.
Attaching a profile still trusts its administrator for the accepted split zones;
it does not make a hostile secondary DNS administrator trustworthy for arbitrary
public names explicitly routed to that profile. Search suffixes expand short
names. Ownership comes from DNS routes, MagicDNS, and exact records. The Linux
coordinator publishes a search suffix to the OS only when the profile already
routes that exact zone, because systemd-resolved also routes queries by search
suffix. Dotted names are absolute. Short names try primary search domains, then
secondary search domains covered by that profile's routes. Only an
authoritative negative answer advances the search. Transport failures, SERVFAIL and REFUSED do not
change identities, and no lookup falls back to the ambient host resolver.

Names retain their DNS-selected identity through dialing. Two tailnets can
therefore have different nodes at the same address without sending a named
connection to the wrong node. Literal IPs use accepted routes;
overlapping claims prefer the primary by default. `SetPreferredServer` selects
another attached identity. `IPRoute` reports all candidates and the selection;
`Overlaps` reports potential conflicts across the full accepted route sets.
PTR queries for owned addresses follow the same preference as literal IPs,
including retained offline claims. Both IPv4 and IPv6 use the selected tailnet's
native reverse resolver; negative or failed replies never try another identity.
Reverse queries for unowned addresses retain normal split/default DNS policy.
Preference does not affect forward DNS-bound connections. An offline preferred claim
fails rather than silently switching identity. Secondary exit-node defaults
do not claim unrelated destinations.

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

## Saved profile integration

`Server.NewProfileNetwork` attaches saved profiles from the primary's existing
catalog by ID. It does not ask the caller to configure another node or copy a
private key. The original state store remains the source of truth, with one
writer per active profile and serialized catalog updates. The state file must
be owned by this process; do not open it concurrently in another daemon.

```go
profiles, err := primary.NewProfileNetwork(ctx, workProfileID)
if err != nil {
    return err
}
defer profiles.Close()

// This changes conflicting literal-IP selection, preserving primary DNS.
if err := profiles.SetPreferred(workProfileID); err != nil {
    return err
}
status, err := profiles.Status() // attached profiles, states, and overlaps
```

This API currently supports Linux userspace networking. `Connect` and
`Disconnect` control individual secondaries. Disconnect cancels an attachment
still authenticating and waits for its state lease to be released. Membership
changes invalidate in-flight DNS results and new dials from the old composition.
`ProfileClient` returns a LocalAPI
client scoped to an attached profile, for status and preferences. The primary
keeps its node, connections, selected profile, and default DNS. Its identity is
held while the composed network exists, so closing the composed network is
required before switching the primary's profile.

Each secondary receives a singleton view of the saved catalog, its original
preferences and node key, and its own profile data directory. Runtime startup
does not apply the process's auth key, control URL, force-login setting, or
fresh-server preference overrides. An expired login must be reauthenticated
through the normal profile flow before attachment. A runtime cannot switch to
another profile, delete active profiles, reset shared authentication, or change
the shared machine key. Interactive reauthentication is rejected while an
authenticated profile is held;
detach its runtime or close the composed network before reauthenticating.
A registered profile is pinned by control realm and stable node ID. Tagging may
change that node's owner without changing its identity or interrupting control
updates. Blank and legacy default control URLs describe the same realm. A
managed control-server change stops the held member and reports a profile error;
release its hold before repairing its configuration. Pending selected accounts are protected from ordinary deletion or
switching until explicitly detached or the composed network closes.
Parent backend shutdown stops child runtimes before
closing the parent engine.

The coordinator attaches profiles saved by the same daemon. These profiles share
the daemon's machine key and retain their individual node keys.

DNS and route ownership for retained profiles survives membership changes,
including while a retained profile is stopped. Explicit disconnect releases DNS
ownership and persists the remaining selection.
Closing the manager stops secondary runtimes but keeps their saved selection.
Selections are keyed by the primary's catalog ID and creation time. An ordinary
account switch therefore opens that account's own selection; an account without
one runs alone. Returning to the original account restores its explicit group.
The legacy global selection migrates only when its original primary opens it.
Saved member claims also record catalog creation identity. If an unavailable ID
is reused for another login, restoration retains the old claims and refuses the
replacement until explicitly disconnected and selected again. Missing or reused
IDs remain visible as pending owners without borrowing the replacement's name.
Calling `NewProfileNetwork(ctx)` with no IDs restores the saved selection and
preferred profile after application restart. The selection stores profile IDs,
not authentication material. Host mode additionally saves public route and DNS
claims for the primary and secondaries, including default DNS authority and
native MagicDNS provenance. Restart guards do not depend on immediate
control-plane availability. An older record without primary default authority
fails closed until control supplies a replacement; an intentional primary stop
still releases default DNS authority.
Preference does not change the primary profile or its default DNS, and stopping
a preferred profile does not silently redirect its conflicting IPs to another
identity. Status exposes overlaps without serializing
server authentication configuration.

## Experimental Linux host mode

Build the daemon and CLI with `ts_experimental_multi_profile`, then opt in at runtime
with `--experimental-multi-profile`. Normal builds and normal daemon startup
keep their existing path. Use a separate test machine or the isolation harness;
do not share state or interfaces with another running Tailscale daemon.

```sh
go build -tags ts_experimental_multi_profile ./cmd/tailscaled
go build -tags ts_experimental_multi_profile ./cmd/tailscale

# On an isolated test system, with profiles already saved in this state file:
./tailscaled --experimental-multi-profile --encrypt-state=false \
  --state=/var/lib/tailscale/tailscaled.state \
  --statedir=/var/lib/tailscale --socket=/run/tailscale/tailscaled.sock

./tailscale network status
./tailscale network connect work
./tailscale status --profile work
./tailscale network prefer work
./tailscale network disconnect work
```

Commands accept an exact saved profile ID or an unambiguous profile name.
`network status` reports the primary, preferred and attached profiles and overlapping
address ranges, while `status --profile <id|name>` inspects an attached profile's
peers and connection status. The `network` endpoint uses the existing daemon's authenticated LocalAPI
and requires the same operator/root permissions as profile management.

Authenticate new profiles with `tailscale login` before attaching them, then
switch back to the intended primary with `tailscale switch`. Enable
`--accept-dns=true` for each profile whose split DNS should participate: saved
preferences are preserved, and disabling DNS also disables that profile's native
upstream resolver configuration. The coordinator uses the primary's preference
to decide whether to change system DNS; secondary profiles do not install their
own OS DNS configuration. The system socket and `network` commands use the primary
profile's operator/root permissions. Set `--operator` on each saved profile if
that user must also manage it after switching it to primary; it is not a separate authorization boundary for
attached profiles.

Use `tailscale ssh user@node.tailnet.ts.net` to connect to a peer on an attached
profile. The daemon resolves the name through the composed DNS policy, uses
that profile's advertised SSH host keys, and pins the connection to that peer.
Use the full name to distinguish peers with the same short name. Literal IPs
follow the preferred profile's overlap policy. This mode accepts direct
tailnet peers with advertised host keys. Use ordinary OpenSSH for subnet-routed
hosts or hosts whose keys are maintained separately. The proxy uses the selected
peer IP as the OpenSSH destination, so hostname-based SSH configuration does
not apply, and connection multiplexing is disabled.

Each profile has its own TUN and encrypted engine. A single coordinator assigns
addresses, installs accepted routes in table 5280 with explicit source addresses,
and applies preference before partitioning overlapping prefixes. Transport
sockets bypass that table. Replies use conntrack identity marks and private
per-profile tables, so a non-preferred peer's connection does not acquire the
preferred identity. Identical tuples from another profile fail closed.
Forwarding rules prevent these host-only interfaces
from bridging tailnets, even when Linux IP forwarding is enabled. Each engine
still enforces its own tailnet ACLs before packets reach the host. These are
network transit restrictions, not process isolation: host services listening on
all interfaces may be reachable from either tailnet if its ACLs permit them.
The system WhoIs endpoint selects an unambiguous profile and rejects overlapping
or offline addresses rather than returning the primary's user or capabilities.
Explicit `ProfileClient` handles remain scoped to their selected profile.
The host coordinator holds its primary identity even with no secondaries, so
primary-only restart guards and filtering remain durable. Change or
reauthenticate that primary through the normal profile flow before starting
host mode.

The client-only host mode drops all forwarding through profile TUNs. Docker,
Podman and libvirt forwarding, including published container ports and container
VPN egress, is unsupported. Host applications use the node's normal input/output
paths.

Kernel UDP traffic to or from overlapping remote addresses is refused. A
wildcard-bound UDP host service cannot reliably preserve the request's local
address when replying; routing preference alone cannot supply that missing
context. Userspace `Network.Dial` retains identity and remains available for
those destinations. Host TCP and kernel ICMP replies use pinned routing.

The coordinator tags and tracks its own firewall rules, rolls back partial
installation, and leaves pre-existing administrator rules untouched. The comment
`tailscale-multi-profile` and the `tsmp-` chain prefix are reserved for
coordinator-owned rules. A namespace-wide lock and recovery journal under `/run`
record reservations before mutation: policy rules, firewall hooks/chains, DNS
ownership, and the first original sysctl values. Reserved tables contain only
coordinator routes tagged with protocol 253. A replacement using the same state
path and state directory validates that journal before repairing a crashed run.
It keeps blackholes and their policy rules installed while rebuilding, so recovery
does not temporarily send claimed destinations through the main routing table.
Foreign routes, rules, chain contents, incompatible state, and unknown marks are
refused. State directories and the append-only identity allocation file must stay
together.

Explicit cleanup requires the tagged binary and the original state arguments:

```sh
sudo tailscaled --experimental-multi-profile --cleanup \
  --state=/var/lib/tailscale/tailscaled.state --statedir=/var/lib/tailscale
```

Cleanup restores native OS DNS and original sysctls, and removes verified owned
routing/firewall resources. It refuses to run alongside a live coordinator.
A tagged binary also handles ordinary `--cleanup` when it finds this journal;
service cleanup hooks must pass the same state arguments. The tagged cleanup
path honors systemd's `SERVICE_RESULT` and `EXIT_CODE`: failure hooks keep guards
and DNS capture for automatic restart. An orderly stop records its intent before
engine shutdown, so the hook retries an incomplete cleanup even if systemd reports
an exit error or stop timeout. Successful stop hooks also release them.
For an intentional manual release from a failure-hook environment, unset those
two variables before running cleanup. See [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#%24SERVICE_RESULT)
for the service result values. Normal builds of this
source refuse startup or cleanup while a recovery journal remains. Older stock
binaries cannot recognize this reservation, so clean it before switching binaries.
Unjournaled remnants from older prototypes require operator recovery.

Existing interfaces, unowned rule priorities, native Tailscale routing, and
unowned nonempty reserved tables cause startup to fail rather than being overwritten.
The feature reserves rule 5268, tables 6001–6127 and mark bits `0x7f000000` for
connection identity, in addition to the common route table and bypass rule.
Allocations bind catalog IDs to control-server/stable-node fingerprints and are
append-only in `multi-profile-host-identities.json` under the state directory.
Equivalent default control URLs retain one identity, including previously saved
legacy allocations. Conflicting historical allocations for both spellings are
refused rather than retiring either connection mark silently.
Keep that file with the daemon's state: mark meanings must not
change while kernel connections remain alive. A network-namespace manifest under
`/run` refuses incompatible state directories or unknown reserved conntrack marks.
TCP mark inheritance, marked-source validation and IPv4/IPv6 reply-mark reflection
are enabled while the coordinator runs, then restored on exit. IPv4-only kernels
skip IPv6 integration. Connections accepted on underlay interfaces retain
underlay reply routing; they do not acquire a profile's identity during restore.
Stopped profiles and profiles with a missing TUN retain blackhole ownership until
explicitly detached. Device-independent fallback guards
survive immediate TUN deletion, and the coordinator repairs deleted owned policy
rules, routes and addresses. Routing checks compare actual kernel state before
writing, avoiding idle IPv6 route notifications. Policy-rule deletion events
request immediate repair; a one-second inventory catches other route changes.
Owned firewall rules are inspected on forced repair and a thirty-second fallback
timer, without repeatedly spawning firewall commands for idle route checks.
Transient reconciliation failures retain installed guards, report `hostError` in
network status, and retry with bounded backoff. Primary DNS answers outside both
installed and current route claims continue after a kernel routing check, while
answers needing an incomplete ownership change fail closed. DNS repair requests
are coalesced per ownership/installation generation. A missing TUN is reported per
profile and remains blackholed until reconnected. Ownership conflicts stop the
coordinator and retain its journal for checked recovery.
Identity acceptance and connection-mark assignment use ordered private chains that are repaired atomically,
without flushing administrator chains. Periodic repair shares one inspection per
IPv4/IPv6 filter or mangle table instead of checking every rule separately.

Saved ownership is loaded before coordinated host routing and DNS are enabled,
even when the primary is stopped or cannot authenticate. Saved profiles restore
independently, with concurrent authentication attempts bounded to 30 seconds,
per-profile retry backoff from five seconds to five minutes, and
`restoreErrors` in network status. Their saved claims remain blackholed and their
DNS zones fail closed until restored or explicitly disconnected. Profiles needing
reauthentication or machine approval suspend automatic retries; repair their saved
login by cleanly stopping host mode, using ordinary mode to reauthenticate or
complete approval, then restarting host mode. If an older
catalog has no ownership inventory, new host connections are blocked until discovery
finishes. Daemon control, DERP and STUN use a separate underlay resolver, so
application DNS interception cannot prevent their bootstrap. LocalAPI on the
Unix socket can detach a failed profile without network access.
Fresh inbound underlay TCP management connections can still reply while that
guard is installed. A SYN whose source is already claimed by a profile cannot
acquire an underlay bypass. Only a new inbound TCP SYN from an unclaimed source
establishes this reply routing;
unsolicited UDP does not grant later application sends an underlay bypass.
Explicitly marked outbound transport saves its bypass provenance in conntrack;
only established reply-direction packets restore it before reverse-path checks.
This does not override the administrator's input firewall or permit unmarked
application egress through the unknown-ownership guard.

The coordinator owns one loopback DNS endpoint and uses Tailscale's OS DNS
configurator for installation and restoration. The primary's filtering and
negative answers remain authoritative. DNS validates against an immutable
installed ownership generation and the current kernel decision. It does not run
route/firewall reconciliation or wait on its mutex. Missing installed routes wake
a coalesced background pass with a bounded wait; unchanged ownership skips route
partitioning between periodic repair passes. In-flight replies fail if attachment or
preference changes during resolution. With a split-capable OS resolver and no
primary default resolvers, tailnet DNS suffixes are installed, including saved
zones and host records awaiting restoration. Unknown saved DNS ownership
requests catch-all routing. The coordinator rejects captured application
questions until ownership is known, with explicit control-server bootstrap
exceptions. Otherwise,
uncaught queries use pre-VPN resolvers only when the primary has no upstream or
native authority for the name. Transport and application fallback share native
base-resolver discovery with a one-second cache, invalidated on network-monitor
events. Transient discovery errors can retain the last good servers for at most
five seconds in the same observed network epoch. Explicit empty, recursive or
unsupported configuration clears that state. Discovery is coalesced and callers
retain their deadlines even if the native discovery API stalls. Transport bootstrap currently requires recoverable
IP-based underlay DNS servers. With systemd-resolved, the daemon reads DNS
endpoints from the physical default-route link over D-Bus. It supports
plaintext endpoints, including configured ports, and refuses strict or
opportunistic DNS-over-TLS, named endpoints, and system-wide resolved DNS
servers. It waits for a missing link or missing link DNS to recover. Once
resolved discovery needs refreshing, it does not keep using stale endpoints.
When capturing default DNS, it installs the catch-all alongside explicit tailnet
domains. systemd-resolved still applies longest-match routing across links.
A competing scope with an equal or more-specific matching domain can receive
the same question or win outright. Use this mode without competing scopes
for tailnet domains, and without other routing domains if full capture is
required during unknown-profile restoration.
A stopped local DNS helper must be restored or replaced in the base configuration
before starting this mode. The daemon does not silently substitute a public
resolver for these configurations. The default public Tailscale control names
retain native bootstrap fallback; custom control and redirect names never use
that public fallback. UDP and TCP underlay DNS bypass profile
routing; resolver addresses owned by a profile use that profile's netstack. Work DNS never
retries through primary or public resolvers. App-connector route waits share one
bounded budget per response; secondary queries cannot consume the primary's
reserved query capacity.
An intentional `tailscale down` on the primary releases its host DNS authority,
allowing unclaimed names to use the pre-VPN resolver while secondaries continue.
An unexpected primary outage retains its filtering policy and fails closed.
`--accept-dns=false` leaves system DNS unchanged, and stopping all profiles
releases the DNS configuration.

`--no-logs-no-support` and `TS_NO_LOGS_NO_SUPPORT=true` disable log upload for the
primary and attached runtimes, including creation of upload buffers.

Host applications carry destination IPs, not the DNS-selected identity retained
by `Network.Dial`. For conflicting addresses the host therefore follows the
preferred network. DNS suppresses addresses that would reach a different profile;
a nonconflicting address family can still resolve. Cached destination addresses
follow the preference for new connections; established TCP connections retain
their connection identity. Linux local-table routes
for addresses assigned to this host take precedence over the coordinator: a peer
that collides with another profile's local address cannot be selected by changing
preference. DNS suppresses such addresses, including address records in additional
sections and HTTPS/SVCB address hints, rather than exposing an answer that could
reach the wrong identity.
Checks include Ethernet and loopback local delivery and the kernel's actual
route decision. Host `network status` includes `localAddressConflicts` with the
address, local interfaces, any local profile IDs and coordinated route's profile
ID. Inspect these diagnostics before changing preference. Transparent access to
both meanings of a colliding local address would require translation or
applications in separate network namespaces; this shared-host mode does neither.

This host mode supports client peer and accepted subnet routes. Exit nodes,
subnet/exit-node advertisement, declarative daemon config, hardware-backed state,
BIRD, conn25 MagicIP integration and outbound-proxy flags are not supported.
Exit-node and advertisement preferences, automatic exit-node expressions, and
effective policy overrides are rejected before persistence. Unsupported saved or policy preferences block only the affected
member and appear in `hostErrors`, leaving the daemon available for repair.
Exhausting the append-only identity slots likewise blocks only new identities;
existing allocations and healthy members continue operating.
Cross-platform app integration remains separate work. Homelab probes and extra
outage resolvers are site policy.

## Isolated tests

Userspace fixtures use local controls, DERP/STUN and encrypted engines, with no
host TUN or system DNS changes:

```sh
go test ./tsnet -run '^Test(Network|ProfileNetwork)'
go test ./ipn/ipnlocal -run '^TestProfile'
```

The Linux host harness creates fresh user, mount, network and PID namespaces per
independent fixture, with private `/etc` and `/run`, and a veth uplink with no
connection to the host network.
All control servers and peers are synthetic fixtures inside that environment.
It exercises the actual tagged daemon and CLI, real kernel IPv4/IPv6 TCP and UDP,
ICMP, work split DNS through an overlapping resolver, primary filtering, conflict
preference, restart restoration, identity preservation, PTR ownership, local-address
collision guards, firewall cleanup, and IPv4/IPv6 forwarding isolation with a
positive control before enabling the firewall. It also exercises overlapping
inbound TCP/ICMP reply identity, ambiguous WhoIs rejection, LAN source spoofing,
policy-rule repair, peer removal during UDP traffic, log-upload opt-out and
UDP/TCP DNS bypass through a second private namespace:

```sh
CGO_ENABLED=0 go test -tags ts_experimental_multi_profile -c \
  -o /tmp/tailscale-host-tests ./tsnet
CGO_ENABLED=0 go build -tags ts_experimental_multi_profile \
  -o /tmp/tailscale-host-cli ./cmd/tailscale
CGO_ENABLED=0 go build -tags ts_experimental_multi_profile \
  -o /tmp/tailscale-host-daemon ./cmd/tailscaled
./tsnet/testdata/run-host-isolated.sh /tmp/tailscale-host-tests \
  /tmp/tailscale-host-cli /tmp/tailscale-host-daemon
```

The harness requires unprivileged user/network namespaces, TUN, kernel
conntrack/CONNMARK support, iproute2, iptables/ip6tables, util-linux and Bash.
Omit the final daemon argument to exercise
`ServeHost` in-process, including with a race-enabled test binary.
