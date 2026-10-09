# Historical PeerGuard release comparison

**Superseded as a performance gate, 2026-10-06.** Retained for measurement
provenance and diagnostics only. Current acceptance compares **current repo main**
and **our peerguard integration**, on single-flow direct RX/TX/full-duplex and
upstream/subnet-router/32-direct-peer RX/TX/full-duplex workloads. See
[peerguard-performance.md](peerguard-performance.md) for the authoritative
requirements and current profile inventory. This report did not measure current
main or the 32-peer router workload; its ratios cannot answer those questions.
Earlier target choices and strategy below are not guidance for future work.

## Historical verdict

**BLOCKED: the current endpoint integration is not viably performant enough to
land on the strength of these tests.** This is an actual shipped-release versus
actual-daemon endpoint comparison, not a crypto or frozen-adapter microbenchmark.
The integration can match release under some traffic patterns, but repeatedly
collapses on several parallel-TCP workloads. Functional/race success is not a
substitute for this gate.

## Baselines, precisely

1. **Official stable Linux/amd64 Tailscale 1.102.5**, downloaded from
   `https://pkgs.tailscale.com/stable/tailscale_1.102.5_amd64.tgz`. The stable feed
   was saved and advertises 1.102.5. The tarball SHA256 matched the publisher's
   `.sha256`: `65e6d7f19ad7e1c87d20c2a21e92f38a96795cb897af54b04536590e1c148d12`.
   Its version output identifies Go 1.26.6 (tailscale/go 7275f792d4).
2. **Patched legacy Device**, built from the current topic worktree with the
   existing device backend selected. It shares current Tailscale development
   changes, dependencies, compiler and scaffolding with PeerGuard.
3. **Patched PeerGuard**, that same build selecting the ONE live PeerDatapath.
   No separate frozen or serialized peer implementation is used.

Two additional clean source controls were built with Go 1.27.1 and GOWORK=off:
`v1.102.5` at `5fb2a81b…`, and `v1.104.0` at `c8125a977…`, with their pinned
modules. Their worktrees remained clean. **v1.104.0 is tagged but its Linux stable
package was not published at measurement time.** Earlier v1.104.0 source data is
an additional control, not the current shipped-release baseline.

The official build has different compiler/stack versions. The clean v1.102.5
Go-1.27.1 control reproduced approximately 4.29/4.18/3.34 Gbit/s one-way at
1/4/16 flows, close to the official package. This makes compiler version alone
an inadequate explanation of the integration's severe multi-flow losses.

## End-to-end method

- Two actual tailscaled subprocesses per mode, userspace-networking endpoints,
  local control and DERP fixtures, identical policy and 1280-byte tunnel MTU.
- Real TCP payload from LocalAPI UserDial, through endpoint TCP/netstack, TUN
  wrapper/filter/NAT, WireGuard crypto and magicsock UDP, through the destination
  endpoint/netstack, to a host sink. Sink acknowledges the exact delivered byte
  count. Timing is not source socket acceptance.
- TCP connections and crypto warmed before timing. 256 MiB per direction per
  sample, divided across 1/4/16 flows. Duplex is independent streams each way.
  All streams use one WireGuard peer/session per daemon.
- Direct loopback UDP is asserted; interface advertisements are suppressed to
  prevent lo/ENI path drift. No DERP transmit deltas in timed samples.
- Four-vCPU Xeon 6975P-C KVM guest, GOMAXPROCS=4, no affinity. Both daemons and
  test/sink/control share the VM. CPU is user+system process time of BOTH daemons,
  excluding sink/test/control. /proc clock tick resolution is 100 Hz.
- Two unprofiled cohorts, five samples per case each. Cohort B reverses backend
  AND workload order. Profiles/offload/CC diagnostics are separate and excluded
  from throughput medians. All slow samples remain in the evidence.

This is a real endpoint path in userspace-networking mode. It is not proof of
native kernel-TUN, external-link/hardware, large-tailnet or energy performance.
Those additional gates remain open; the measured failure already blocks landing.

## How much it regressed against shipped release

Pooled medians from ten samples per case, delivered TCP payload Gbit/s. These are
descriptive medians/ranges, not independent-machine confidence intervals.

| Traffic | Flows | Shipped 1.102.5 | Patched Device | PeerGuard | PeerGuard vs shipped |
|---|---:|---:|---:|---:|---:|
| One-way | 1 | 4.124 | 3.541 | 3.123 | -24.3% |
| One-way | 4 | 4.040 | 2.418 | 0.652 | **-83.9%** |
| One-way | 16 | 3.380 | 3.419 | 1.159 | **-65.7%** |
| Duplex aggregate | 1 each way | 4.040 | 3.342 | 3.186 | -21.1% |
| Duplex aggregate | 4 each way | 4.089 | 3.518 | 2.147 | **-47.5%** |
| Duplex aggregate | 16 each way | 3.750 | 3.879 | 3.865 | +3.1% |

CPU seconds per delivered decimal payload GB, both daemons:

| Case | Shipped | PeerGuard | Interpretation |
|---|---:|---:|---|
| One-way/1 | 6.817 | 7.767 | +14% CPU/byte |
| One-way/4 | 7.004 | 22.370 | **3.19x CPU/byte** |
| One-way/16 | 8.326 | 13.635 | +64% CPU/byte |
| Duplex/1 each | 7.004 | 7.637 | +9% CPU/byte |
| Duplex/4 each | 7.041 | 9.863 | +40% CPU/byte |
| Duplex/16 each | 7.842 | 7.078 | -10% CPU/byte |

The cohort medians also show regime/order dependence. PeerGuard one-way/4 was
0.744 then 0.481 Gbit/s, one-way/16 1.695 then 0.851, duplex/4 1.978 then 2.573.
This is not a small uniform overhead and must not be averaged away using the
healthy 16-stream duplex result. All raw values/ranges are in summary.json.

## Where it regressed: measured localization

### Shared development tree versus release

Patched Device already loses roughly 14% one-way/1, 17% duplex/1 and 14% duplex/4
versus official release. Therefore not every release delta is caused by the new
peer API. The current stack changed gVisor and changed its congestion control
from released **Reno** to **CUBIC**; dependencies and broader frontend changes
also differ. This control prevents blaming the whole delta on WireGuard crypto.
It does not fully attribute that shared-tree cost to a particular commit.

### Additional PeerGuard loss: TCP recovery and packet delivery/batching

In the same binary/tree, PeerGuard adds the severe parallel-flow loss. The slow
regime has many TCP retransmissions/loss-recovery episodes, shrinking effective
vectors and increasing CPU cost per useful byte. New diagnostics read gVisor's
TCP counters from EACH real daemon's debug metrics, not Linux's unrelated proxy
TCP counters.

A separate 512-MiB, four-flow diagnostic run recorded:

- Patched Device: median 3.44 Gbit/s, **17 TCP retransmits** per transfer;
  ~25 packets/TUN write and ~15 packets/send vector.
- PeerGuard: median 0.422 Gbit/s, **14,368 retransmits**;
  ~3.5 packets/TUN write and ~3.1 packets/send vector, ~51% singleton sends.
- Zero TCP checksum errors, segment-send errors and host UDP receive-buffer
  errors in those samples. This does NOT rule out other drops/reordering or
  scheduling/ACK delays.

The official primary cohorts had zero retransmits in their median samples;
PeerGuard's median was 2,385/5,940 one-way/4 retransmits in A/B, and 1,228/5,797
one-way/16. Patched Device sometimes entered recovery too (notably cohort B
one-way/4), but much less severely. A tagged v1.104.0 source control also had an
occasional poor four-flow regime. These counterexamples are retained.

### CPU profile location

Profiles of actual source and destination endpoints, not the packet harness,
show PeerGuard RX encompassing crypto AND synchronous wrapped-TUN/GRO delivery.
In the regressing 16-flow current-build profile:

- destination RX executor: ~42% cumulative endpoint CPU;
- `flushRXWrites → tstun.Write`: ~24%, including filtering;
- netstack/GRO enqueue: ~18%;
- Transport.Receive/AEAD open: ~16%.

Source profiles show outbound grouping/transport send/socket writes, syscall
and scheduler/select costs. The control owner itself is not the dominant CPU
consumer. Thus the measured bottleneck is the endpoint integration's delivery,
batching and TCP-feedback regime, not evidence of a slower ChaCha primitive.
Percentages are inclusive CPU stack shares, not summed costs or packet latency.

## Controlled diagnostics, without pretending they fixed the gate

- **UDP GSO/GRO disabled for both controls:** release 2.23/2.04 Gbit/s at one-way
  4/16, PeerGuard 0.88/1.48. The regression persists without UDP offloads;
  it is not solely a UDP GSO/GRO issue. Retransmits decline but do not disappear.
- **Reno on the current tree**, via an opt-in diagnostic knob (default unchanged):
  patched Device ~3.36/3.61, PeerGuard ~1.25/2.47 at one-way 4/16. Changing
  congestion control reduces some amplification but does not restore parity.
  Merely setting Reno is not an acceptable claim that PeerGuard is fixed.
- **Profiles:** separate 2-GiB transfers with five-second collection. Profiled
  throughput is not pooled into the unprofiled comparison. Different delivered
  amounts during profile windows mean raw CPU sample totals cannot be compared
  as CPU/byte. Both source-tag and official-release profiles are retained.

Exact causality between queue/lease pacing, native delivery/GRO boundaries,
reordering and ACK/RACK timing is not completely isolated yet. The evidence is
sufficient to reject landing; it is not sufficient to prescribe an assembly
optimization or claim a particular line is the sole cause.

## Landing decision

**Do not land the early WireGuard work on a claim of end-to-end performance
viability yet.** The endpoint regresses by 24% on one flow, 66–84% on several
one-way patterns, and 48% on four streams each way, with up to 3.2x CPU per byte.
The healthy duplex16 case does not satisfy the gate.

The previously suggested numerical threshold was not operator-approved and is
withdrawn. The clarified requirement is no substantial single-flow throughput
regression and an improvement goal for multi-flow/many-peer performance; the
acceptance envelope is not yet numerically specified. Native-TUN, 32-peer router
and adversity results cannot be claimed from this same-host single-session
experiment.

## Evidence/reproduce

Artifacts: topic `.sessions/tailscale-integration/release-comparison/`:

- `official/stable-feed.json`, official tarball, publisher checksum, binaries;
- `official-matrix-a.txt`, `official-matrix-b.txt`: primary unprofiled comparison;
- `summary.json`, `summarize.py`: pooled/cohort summaries and all raw samples;
- `source1025-control.txt`, `initial-matrix.txt`: clean source controls;
- `tcp-diagnostics.txt`, `no-udp-offload.txt`, `reno-control.txt`;
- `official-profiles/`, `profiles/` plus separately labeled profile logs.

From the topic Tailscale worktree, OUT refers to that artifact directory:

```sh
GOMAXPROCS=4 TS_PEERGUARD_PERF=1 TS_PEERGUARD_PERF_SAMPLES=5 \
TS_PEERGUARD_PERF_MIB=256 \
TS_PEERGUARD_RELEASE_DAEMON="$OUT/official/tailscale_1.102.5_amd64/tailscaled" \
TS_PEERGUARD_RELEASE_CLI="$OUT/official/tailscale_1.102.5_amd64/tailscale" \
go test -tags=peerguard ./tstest/integration \
  -run '^TestPeerGuardFlowPerformance$' -count=1 -timeout=600s -v

# Reverse both backend and workload order for the second cohort:
# TS_PEERGUARD_PERF_MODE_ORDER=PeerGuard,Device,Release
# TS_PEERGUARD_PERF_REVERSE_CASES=1
# Diagnostic-only: TS_PEERGUARD_PERF_TRACE_BATCHES=1
# Diagnostic-only CC control: TS_DEBUG_NETSTACK_CONGESTION_CONTROL=reno
```

The official baseline is never rebuilt, modified or installed as a system
service. Clean source baseline worktrees remain clean. Only one PeerGuard
implementation is present; Release/Device/PeerGuard are comparison selections,
not three new integrations. No production optimization was mixed into the
primary measurement; added CC control preserves normal CUBIC by default.
