# Current peer-backed Tailscale integration

Updated after operator clarification, 2026-10-06. This document describes current
code, not the earlier frozen or serialized adapters. Workload requirements and
benchmark/profile coverage are in [peerguard-performance.md](peerguard-performance.md);
architecture requirements are in [peerguard-design.md](peerguard-design.md).

## Selection and source state

There is ONE peerguard implementation: `wgengine/magicsock/PeerDatapath`, used by
`wgengine/wireguard_peer.go` and the magicsock packet harness. It supports live
configuration, lazy crypto activation and independent TX/RX transport execution.
There is no separate `LivePeerDatapath` or fixed-topology crypto implementation.

A `-tags=peerguard` binary defaults to Device; `TS_DEBUG_PEERGUARD=1` explicitly
selects peerguard. Non-tagged binaries reject that opt-in. Only the selected
backend owns wrapped TUN and Bind; never start competing readers on either.
Startup identifies selection with:

```text
peerguard: WireGuard backend selected (shared TX/RX/control)
```

The Tailscale integration is uncommitted on `5ac2cf845`; the local WireGuard peer
API is at `fb04ebb`. The topic go.work selects both worktrees without changing
portable module pins. Current available Tailscale main is `508d654dd`, with
WireGuard pinned at `417aef361226`. The modified workspace with Device selected
is not a substitute for clean current repo main in performance comparisons.

## Current execution and storage ownership

```text
TUN/netstack -> tstun polling/filter/NAT/GSO -> TUN reader -> slab handoff
  -> shared TX executor: destination lookup / descriptor grouping
     -> Transport.Send -> synchronous magicsock.SendToPeer -> UDP/DERP

shared IPv4/IPv6/DERP readers: magicsock framing/STUN/disco -> slab handoff
  -> shared RX executor: receiver-index lookup -> Transport.Receive
     -> authenticated endpoint feedback / IP length and source policy
     -> synchronous tstun.Write -> filter/NAT -> native TUN or netstack/GRO

TX/RX activity receipts -> shared control owner
  -> ApplyTransportBatch / handshake / configuration / maintenance
```

- Configured `PeerHandle` records belong to magicsock's existing peer registry.
  Their existence creates no crypto core, worker, queue or socket. Handles survive
  path/config changes; removal/key rotation retires them. Re-add creates a fresh
  lifetime, not a retargeted reference.
- Authorized traffic lazily creates a `livePeer`/WireGuard core. There are no
  per-peer workers in the current implementation. Previously activated records
  remain until removal/reset; idle execution-state retirement is not implemented.
- There is one node-wide TX executor, one RX executor and one control owner,
  plus readers and existing subsystem workers. These fixed global executors are
  a known scalability limitation, NOT the final architecture requirement.
- Each peerIO reader has datapathLaneBatch (4) reusable slabs. TX/RX retain
  those leases through synchronous sends/delivery, and an executor turn
  combines up to datapathLaneBatch currently-ready reader batches into wider
  crypto vectors. No fixed coalescing delay is applied; measured multi-flow
  loads respond to ingress depth, not added executor latency (see the
  performance notes for the rejected delay experiments).
- Adapter drops and send errors are exposed as daemon clientmetrics
  (`peerguard_pending_drops`, `peerguard_send_errors`, `peerguard_source_drops`,
  `peerguard_transport_dropped_rx`, `peerguard_control_tx`), summed node-wide.
  In matched multi-flow measurements every one of them stayed at zero.
- TX partitions reusable descriptors by peer without steady-state payload copies
  in this adapter. RX batches contiguous transport runs, validates/trims IP,
  enforces that peer's allowed source prefixes and accumulates TUN views. Existing
  tstun polling copies and netstack storage costs remain outside this claim.
- Pre-session plaintext is copied into bounded per-peer pending storage (128
  packets / 256 KiB). Node-wide activation handoffs are bounded, but a complete
  global cold-activation memory/admission budget remains open.
- Every valid activity receipt must be delivered reliably and reconciled in
  directional sequence. A full receipt channel blocks data execution. The owner
  batches currently-ready receipts and scans activated peers for deadlines.
- Active-peer policy/config changes park both global executors through crypto
  AND synchronous writes and drain receipts before acknowledgement. Strong
  revocation requires this drain, not just atomic handle retirement/publication.
- Existing UDP recvmmsg/sendmmsg, GRO/GSO splitting/coalescing, Geneve headroom
  and DERP paths are reused. Endpoint send locks, receiver-index RWMutex and
  destination/configuration callbacks remain migration seams. Preserving offload
  support does not prove effective batching under load.

## Intended resource model, not yet implemented

The operator requires scalability from mostly idle, memory-constrained iOS nodes
to busy, oversubscribed subnet routers. Do not allocate permanent three-worker
sets for idle peers. Equally, do not serialize all active peers on one global
executor as the response to that constraint. Active traffic must acquire the
uncontended execution/storage resources it needs on demand, with explicit
resource bounds, overload behavior and reclamation. Worker/shard policy remains
a design decision, not a fixed-count prescription.

Parallel work is adding TX queue support. Do not implement a competing queue
feature here; coordinate ownership, flow affinity, buffer lifetimes and drain
semantics at that boundary. Single-flow direct throughput must not substantially
regress, while the 32-peer subnet-router workload is the initial scaling target.
Neither has been established by the existing diagnostic harnesses.

## Functional reproduction

From the Tailscale worktree with the topic go.work active:

```sh
# Actual daemon direct/DERP packet flow and Device interoperability.
go test -race -tags=peerguard ./tstest/integration \
  -run '^TestPeerGuardPackets$' -count=1 -timeout=180s -v

# Current consolidated adapter, lifetime barriers and transport edges.
go test -race -tags=peerguard ./wgengine/magicsock \
  -run '^(TestPeerDatapath.*|TestMagicDatapath.*|TestDatapathIPBounds|TestPeerHandle.*)$' \
  -count=1 -timeout=180s

# Daemon lifecycle/configuration tests with peerguard explicitly selected.
TS_DEBUG_PEERGUARD=1 go test -race -tags=peerguard ./tstest/integration \
  -run '^(TestIncrementalMapUpdatePeerAllowedIPsReachability|TestIncrementalMapUpdatePeersRemoved|TestLogoutRemovesAllPeers)$' \
  -count=1 -timeout=180s -v
```

The harness propagates the build tag and race setting to actual daemon
subprocesses, uses disposable state and local control/DERP, and asserts backend
selection in peerguard packet tests. These commands are functional/race checks,
not performance measurements. No public control service or installed daemon is
needed. Performance reproduction and profile locations are in
[peerguard-performance.md](peerguard-performance.md).

## Evidence and open limits

Historical validation includes bidirectional IPv4/IPv6 TSMP/ICMP and byte-checked
TCP, direct UDP and DERP, mixed-peer vectors, Geneve framing, source-policy
changes, removal/re-add, logout/relogin, identity rotation, rekey/keepalive and
drained shutdown. Geneve tests are not a full peer-relay discovery deployment.

Public-ingress load/cookie/reply budgets, broad adversity, metrics parity,
idle-state retirement, active-peer fairness, native-TUN throughput, 32-peer
subnet routing and power/energy behavior remain unvalidated. Synchronous I/O,
small reader-credit pools, global directional execution and population scanning
are current architectural issues, not endorsed solutions.

Earlier numbers and profiles remain in the topic `.sessions/tailscale-integration/`
artifact directories. The regression and release-comparison documents are
explicitly historical; their target choices and thresholds are superseded. Do
not attribute old serialized/frozen-adapter results to today's consolidated code,
or attribute any historical comparison to current repo main.
