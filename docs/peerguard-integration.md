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

The Tailscale integration is committed on `raggi/peerguard`, rebased onto
current main `b2560c4de` (which introduces the multiqueue tstun wrapper); the
local WireGuard peer API is at `fb04ebb`, already containing the multiqueue
`tun.Queue`/`MultiQueueDevice` API that the new tstun wrapper builds on. The
topic go.work selects both worktrees without changing portable module pins;
main's own pin (`e61b6b78110b`) is an ancestor of our branch. Clean main with
Device is still the required comparison baseline.

## Current execution and storage ownership

```text
TUN/netstack -> per-queue tstun readers (incl. the injected-packet queue)
  -> filter/NAT/GSO -> slab handoff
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
- Each peerIO reader has datapathLaneBatch (4) reusable slabs, and one reader
goroutine runs per wrapper queue, including the injected-packet queue that
carries all locally-originated traffic. TX/RX retain those leases through
  synchronous sends/delivery, and an executor turn combines up to
  datapathLaneBatch currently-ready reader batches into wider crypto vectors.
  No fixed coalescing delay is applied; measured multi-flow loads respond to
  ingress depth, not added executor latency (see the performance notes for
  the rejected delay experiments). The injected-packet queue delivers exactly
  one packet per Read, so userspace-networking TX ingress is inherently
  singleton-based there; amortizing it is an executor responsibility, not a
  reader one.
- Adapter drops and send errors are exposed as daemon clientmetrics
  (`peerguard_pending_drops`, `peerguard_send_errors`, `peerguard_source_drops`,
  `peerguard_transport_dropped_rx`, `peerguard_control_tx`), summed node-wide.
  In matched multi-flow measurements every one of them stayed at zero.
- TX partitions reusable descriptors by peer without steady-state payload copies
  in this adapter. RX batches contiguous transport runs, validates/trims IP,
  enforces that peer's allowed source prefixes and accumulates TUN views. Existing
  netstack storage costs remain outside this claim.
- TX overload is shed at plaintext admission, never downstream of crypto: the
  bounded reader→crypto handoff tail-drops an incoming plaintext batch
  (`peerguard_ingress_drops`) and immediately recycles its slab, keeping queues
  and latency short under saturation. Everything admitted to the crypto stage is
  best-effort-to-completion — committed nonces make post-crypto loss
  unrecoverable at this layer. The pre-session pending queue and cold-activation
  handoffs obey the same plaintext-drop discipline; the ciphertext crypto→writer
  handoff (when stages split) must block, not drop. Inbound, the kernel socket
  buffer is the natural bounded-drop queue; post-authentication handoffs must
  not drop.
- RX overload is deliberately NOT shed inside the adapter: both inbound FIFOs
  (wire reader → crypto ingress, and the future decrypted → TUN-writer handoff)
  are bounded and BLOCKING, so backpressure terminates at the kernel UDP socket
  buffer — the front of the pipeline. Front shedding absorbs bursts in the
  kernel's buffer first and drops unauthenticated wire ciphertext, the cheapest
  thing to recover (the sender retransmits), with the kernel's own accounting
  (RcvbufErrors; host-wide drops are scraped by the harness). Dropping earlier
  or post-authentication would shed load at a point with worse recovery cost.
  The DERP ingress is bounded differently and correctly: the DERP reader hands
  frames through a depth-1 channel with a copy-completion handshake, so TCP
  flow control is its terminal bound — backpressure-delay rather than drop,
  inherent to DERP and identical for the device backend. Per-run acceptance
  checks read zero for RcvbufErrors and every adapter drop counter; nonzero
  values are overload evidence, not noise.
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
