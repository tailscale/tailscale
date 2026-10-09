# Historical PeerGuard regression investigation

**Historical evidence, not current strategy (clarified 2026-10-06).** The separate
frozen and serialized live adapters described below were removed; today there
is ONE PeerDatapath with shared independent TX/RX executors and a control owner.
Do not implement the former migration plan below as if it were still pending.

Current implementation: [peerguard-integration.md](peerguard-integration.md).
Authoritative workload/comparison/resource requirements and profile inventory:
[peerguard-performance.md](peerguard-performance.md). Compare current repo main
and our peerguard integration, not the historical release or modified-tree Device
controls. Reject permanent idle-peer workers AND a fixed global serialization
bottleneck; provide demand-driven resources to active traffic. Coordinate with,
rather than duplicate, parallel TX queue work. The results below preserve
observations and failed experiments, not approved worker/buffer policies.

## Where the work is

The WireGuard peer API is in `wireguard-go/peer`, unchanged during this
investigation. The Tailscale worktree contains two different adapters:

- `wgengine/magicsock/peer_datapath.go`: fixed configuration, independent TX/RX
  transport lanes and a separate control owner. This is the earlier faster
  packet-flow prototype, not a selectable live engine backend.
- `wgengine/magicsock/peer_live.go`: lazy activation and live configuration,
  selected through `wgengine/wireguard_peer.go`. It currently serializes crypto,
  control, socket sends and wrapped-TUN delivery on one shared owner.

`peer_handle.go` supplies configured magicsock lifetimes. `wireguard_backend.go`
separates engine control from device. Config/removal/key-rotation barriers and
owner-produced status are already implemented. These changes are currently
uncommitted in the topic Tailscale worktree; the WireGuard worktree is unchanged.

## The bridge introduced regressions, not a demonstrated crypto regression

Comparison of the code shows three material differences:

1. Live `Peer.Send/Receive` run on the control owner; the prototype uses
   concurrent `Transport.Send/Receive` plus activity reconciliation.
2. Live performs synchronous socket writes and `tstun.Write` on that same owner.
   The latter includes filtering/netstack/GRO delivery. Slow work in either
   direction delays the other direction and configuration servicing.
3. Live allocated TX group slices, ciphertext views, RX descriptor/result slices
   and TUN view slices during ordinary turns. The prototype reuses much of this
   storage outside its TX/RX loops.

No wireguard-go crypto code changed between the measured arrangements. This
makes adapter execution/batching the first investigation target, not assembly.
It does not prove the exact cause of the non-monotonic TCP flow-count effect.

## Batch collapse is now measured

Added opt-in `TS_DEBUG_DATAPATH_BATCH_METRICS=1` diagnostics at common Conn.Send
and tstun.Write boundaries, so both legacy and live are observed identically.
They record vector and singleton counts; packet totals already exist. Normal
operation does not increment the additional counters. No per-packet clock/log
was added. The performance test enables them with
`TS_PEERGUARD_PERF_TRACE_BATCHES=1` and emits batch ratios in its JSON.

Three 256-MiB, warmed, four-flow one-way daemon samples before optimization:

| Median | Legacy | Live |
|---|---:|---:|
| Send packets/vector | 13.5 | 3.6 |
| TUN packets/write | 21.8 | 4.8 |
| Send singleton-vector fraction | 29.7% | 52.6% |
| Delivered TCP Gbit/s | 3.06 | 0.94 |
| Both-daemon CPU seconds/payload GB | 8.12 | 19.97 |

These are averages over both daemons (including TCP ACKs), not a receive-GRO
histogram or per-flow latency measurement. This establishes loss of effective
batching in the live path; it does not distinguish cause from TCP feedback.
Kernel UDP receive-buffer error deltas were zero.

## Retained fix: executor-owned scratch storage

`peer_live_scratch.go` adds bounded, shared-executor storage for flat TX
partitioning, wire views, RX descriptors/results and TUN views. It creates no
configured-peer resources or per-peer workers. TX partitions descriptors in two
passes while preserving each peer's packet order and original slab regions.
All borrowed slab/endpoint/core references are cleared at turn completion.
Configuration and delivery remain on the same owner, so revocation semantics
are unchanged.

Five 500ms packet samples, 1280 bytes, one peer:

| Case | Before ns/delivered | Retained ns/delivered | Before allocs/packet | Retained allocs/packet |
|---|---:|---:|---:|---:|
| One-way/window1 | 17543 | 16551 | 7.000 | 4.000 |
| One-way/window16 | 4194 | 4157 | 2.188 | 1.188 |
| One-way/window64 | 3618 | 3514 | 1.594 | 1.219 |
| Duplex/window1 | 15141 | 14279 | 7.000 | 4.000 |
| Duplex/window16 | 3331 | 3129 | 2.406 | 1.344 |
| Duplex/window64 | 2149 | 2015 | 1.703 | 1.273 |

The common fake-TUN clone remains included. One-way/window64 allocated bytes
fell from ~1579 to ~1297 per packet. Duplex/window64 now approaches the original
legacy 1995 ns/packet measurement, but the duplex prototype was still faster at
1918 ns/packet. Cross-run differences are not confidence intervals.

The scratch-only four-flow traced experiment improved median TCP throughput
from 0.94 to 1.15 Gbit/s and CPU/GB from 19.97 to 16.69. It did not fix batching
or establish an across-the-board daemon throughput improvement.

## Rejected experiment: drain ready vectors on the shared owner

Tried combining at most two already-ready TX/RX slabs, with no intentional
waiting and preserved control flush boundaries. It improved some short samples
and batch sizes. Deterministic maximum-vector testing also exposed the existing
128-message transport bound; the experiment was corrected to split descriptors
without re-encryption before measuring the complete matrix.

The complete five-sample flow matrix exposed a severe regression: four-flow
one-way live median fell to **0.40 Gbit/s**, while legacy remained **2.99**.
Duplex four-flow live was **1.27**. Good samples were not enough. This experiment
was reverted; snapshots and all failed/worse measurements are retained. The
current code does NOT aggregate two reader slabs or intentionally delay flushes.

The lesson is not that coalescing cannot work: simple ready-queue draining on a
synchronous shared owner is not a proven flow-control/coalescing strategy.

## Final scratch-only daemon matrix

Five unprofiled samples per case, 256 MiB/direction, GOMAXPROCS=4, same VM and
methodology as `peerguard-performance.md`. WireGuard session count remains one
per daemon. These are separate runs, not paired confidence intervals.

| Traffic | Flows | Original live | Retained live | Same-experiment legacy baseline |
|---|---:|---:|---:|---:|
| One-way | 1 | 2.503 | 2.725 | 3.424 |
| One-way | 4 | 0.945 | 1.443 | 3.096 |
| One-way | 16 | 1.950 | 1.687 | 3.482 |
| Duplex aggregate | 1 each way | 2.466 | 2.663 | 3.709 |
| Duplex aggregate | 4 each way | 2.364 | 1.724 | 3.410 |
| Duplex aggregate | 16 each way | 2.168 | 2.365 | 3.879 |

Results remain mixed and slower than legacy. The allocation regression has a
concrete fix; the throughput regression does not yet. Do not claim a universal
speedup from this patch. Full raw ranges and CPU data are in the retained JSON.

## Concrete path to faster

Next implementation gate is restoring independent execution in the LIVE adapter,
not further tuning the static prototype:

```
TUN reader -> bounded TX work -> Transport.Send -> transport writer
socket readers -> bounded RX work -> Transport.Receive -> TUN/GRO writer
                          activity receipts -> shared control owner
```

- Default to a bounded number of shared executors, never workers per configured
  peer. Keep lazy activation and magicsock socket multiplexing.
- Publish active transport/policy lifetimes to lanes; do not put mutable map
  access or LocalBackend locks into them. Apply activity batches on the owner.
- Before acknowledging source-policy removal/PSK or identity changes, stop new
  dispatch for affected lifetimes and drain/reject lane and writer work. Include
  pending plaintext and queued receipts; an atomic pointer swap is not revocation.
- Keep leases until all writes finish. A slow writer must not monopolize the
  crypto/control owner. Writer-side ready batching should be measured separately
  from protocol execution, preserving control-message priority and batch bounds.
- Acceptance: current removal/reset/rotation/interop race suites, plus single-
  and many-flow throughput, CPU/GB, actual batch distributions, queue occupancy
  and ACK latency. The four-flow anomaly must remain a gate, not be averaged away.

The prototype proves the crypto API supports independent lanes. Its packet
results suggest headroom, not proof that this migration will beat legacy.

## Evidence and validation

Topic artifacts: `.sessions/tailscale-integration/regression/`:
`before-batches.txt`, `scratch-batches.txt`, `coalesced-batches.txt`, rejected
`after-flows.txt`/`after-packets.txt`, retained `retained-flows.txt`/
`retained-packets.txt`, `summary.json`, `summarize.py`, and source snapshots.

Retained code passes repeated race tests for full-vector scratch reuse across
slabs, cold/warm mixed-peer IPv4/IPv6 grouping, source-policy changes, removal,
reset and identity rotation. Actual daemon race packet/AllowedIPs/removal/logout
gates pass. Tagged package suites, default pinned-dependency engine/magicsock/
tstun tests, engine/integration vet and diff checks pass. The release tailscaled
artifact was rebuilt with the retained code.
