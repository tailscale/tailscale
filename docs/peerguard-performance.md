# PeerGuard performance requirements, reproduction and evidence

Updated after operator clarification, 2026-10-06. This opening section is the
current performance guidance. The older measurement report below is retained as
historical evidence, not current architecture or acceptance strategy.

## The two initial end-to-end workloads

| Workload | Required measurements | Existing coverage |
|---|---|---|
| `tailscaled <-> tailscaled`, direct connection, single flow | RX, TX, full duplex relative to a declared node under test | Partial: real two-daemon TCP, userspace-networking, same-host direct loopback UDP; one-way node1->node2 and duplex. No separate reversed one-way run. |
| `some-upstream <-> tailscaled subnet router <-> 32x tailscaled`, direct peer connections | Router RX, TX, full duplex, 32 concurrently active peers | Not implemented. The eight-peer packet working-set benchmark and 16 TCP streams over ONE peer are not substitutes. |

The existing duplex fixture uses two independent TCP connections, one stream
in each direction, not one bidirectional TCP connection. Whether the required
single-flow full-duplex workload should use one bidirectional connection must be
clarified rather than treating the existing fixture as equivalent.

For router TX, declare peer-bound traffic as upstream->router->32 peers; router
RX is 32 peers->router->upstream. Full duplex runs both together. Always record
both interfaces/directions so naming cannot hide forwarding asymmetry. The exact
upstream topology, native-TUN versus userspace mode, physical/virtual testbed,
transport protocol and streams per peer require agreement before implementing
the representative fixture. TCP is what the existing diagnostic fixture measures,
not a silently imposed final workload choice.

Compare only **current repo main** and **our peerguard integration**. Current
available Tailscale main is `b2560c4de` (multiqueue tstun) with pinned WireGuard
`e61b6b78110b`; the integration is the committed `raggi/peerguard` branch rebased
onto that main, with local WireGuard `fb04ebb` (an ancestor of which is main's
pin). Record exact refs, binaries and toolchain. Build clean main with its own
pinned dependencies, not the topic go.work substituting WireGuard.
Modified-tree Device results are internal diagnostics, not measurements of main.
The historical release controls are not the acceptance baseline either.

Single-flow throughput must not substantially regress. Multi-flow/many-peer
performance is an improvement goal. No numerical regression threshold is agreed;
do not invent one. Record delivered throughput, directional/per-peer throughput,
CPU/delivered byte, fairness and latency, retransmissions/drops, effective batching
and queue/credit stalls. Separate throughput runs from profiles. Keep the testbed,
policies, MTU, offload settings and transport paths comparable without forcing
equal achieved batch sizes. CPU utilization alone is not efficiency.

The resource requirement spans mostly idle, memory-constrained iOS nodes through
high-demand, oversubscribed subnet routers: no permanent idle-peer worker sets,
no global serial bottleneck for active peers. Allocate uncontended execution and
storage resources on demand, with explicit bounds, reclamation and overload
behavior. Worker/shard topology is not prescribed. Measure idle footprint and
active resource growth as well as throughput. Parallel TX queue work is not
landed; coordinate with it, do not implement competing TX queue support here.

## 2026-10-09 matched diagnostics: single-flow parity, multi-flow bistability

Same-session matched daemon runs (identical build, same host window, five
256 MiB samples per case). Absolute values shift between host windows;
re-run before citing.

**Single-flow direct, one-way:** Device medians 2.67–3.43 Gbit/s across the
day's clean windows; PeerGuard 3.01–3.31, zero retransmissions. The earlier
~27% one-way single-flow gap does not reproduce in same-session runs; there
is no single-flow regression signal in matched comparison.

**Multi-flow (4/16 one-way, duplex): bistable, not tunable.**

- Fast mode: netstack TCP emits ~13–18 KiB segments, ~20k segments per
  256 MiB, few retransmissions, ~3.1–3.4 Gbit/s. PeerGuard reached it in
  several runs (including a stable 3.15 Gbit/s 5-sample f4 run).
- Slow mode: netstack TCP emits ~3.8 KiB segments, 60–70k segments per
  256 MiB, 1–13k retransmissions (RACK/spurious dominant), 0.05–1.3 Gbit/s.
- Daemons use ≤ ~2 of 4 vCPUs in slow mode: a latency equilibrium, not CPU
  saturation and not loss.
- **Zero adapter drops in every run**: `peerguard_pending_drops`,
  `peerguard_send_errors`, `peerguard_source_drops`,
  `peerguard_transport_dropped_rx` all remained 0, host UDP RcvbufErrors 0.
- Device also showed multi-flow variance today (d1/f4 medians 2.16–3.06,
  retransmissions up to ~1.1k) but never entered the PeerGuard slow mode.

**Root cause (measured):** the TX ingress is 4 slab credits (~4 reader
batches, ≲0.5 MiB) deep. A momentary executor stall back-pressures readTUN,
fills the kernel TUN queue and stalls netstack's TCP segmenter mid-burst; it
then emits ~3.8 KiB segments, which starve vector batching, so per-turn fixed
costs gate throughput and the system stays in slow mode. Device's staged
per-peer queues (1024 packets) plus the kernel TUN queue absorb the same
bursts without stalling its reader, so its segmenter stays in fast mode.
**Deep, bounded TX queueing is the missing stabilization — the parallel
TX-queue workstream's seam, deliberately not reimplemented here.**

**Rejected experiment (recorded so it is not retried blindly):** fixed
coalescing delays in the executors (250 µs and 50 µs, packet thresholds 64
and 32, TX-only and TX+RX variants). TX+RX 50 µs/32 fixed one-way/f4 solidly
(3.23 Gbit/s, zero retransmissions, five samples) but collapsed f16 and
duplex to 0.05–1.3 Gbit/s with retransmit storms: the added per-exchange
latency floor amplifies spurious RACK retransmissions under ACK-clocked
loads. No fixed-delay configuration was stable across the matrix; all were
reverted. Effective batching follows ingress depth, not added delay.

**Measurement hazard:** two of today's runs were contaminated by an
unrelated concurrent `go test -race` session on this shared 4-vCPU host
(e.g. Device one-flow at 0.43 Gbit/s mid-contention). Always wait for a quiet
host (the topic `.sessions` scripts do this) and treat any sample taken
during background compile/test activity as invalid.

**2026-10-10: handoff-primitive costs, measured (microbench + f16 profiles).**

The Go-toolchain microbenchmarks (1.27.2, 4 Ps) for our exact patterns: bare
buffered send+recv pair 31ns; select with 2 cases +57ns; with 5 cases +100ns;
1-case+default compiles to a primitive (+1ns). A blocking select is worse than
the tight-loop figure: selectgo enqueues a sudog on EVERY channel in the
select and dequeues from the others on wake (~9-10 hchan lock cycles for a
5-case park vs 2 for a bare receive). In the retained f16 one-way profiles,
`selectgo` is 7.6% of PeerGuard's on-CPU time vs 2.7% for Device, and the
scheduler machinery (`schedule`/`findRunnable`/`park_m`/`wakep`/`futex`) is
~37% vs ~17%. Per wire packet: ~9µs CPU, of which ~3.3µs scheduler and
~0.7µs selectgo.

Consequences for the executor design:

- The dominant term is the park/wake economy (packets served per wake), not
  the queue op. Hand-rolled rings do not touch it: a Vyukov ring + notify
  channel measured SLOWER than channels (180 vs 75 ns/item) because the
  notify re-adds a park/wake cycle. Rings remain rejected until a profile
  shows `selectgo`/`lock2` as the binding line item, which today it is not.
- Reduce select case counts on hot loops: fold wake/activation signaling
  into the work channel as tagged messages (5-case inner selects → ~3).
- Deliver activity receipts per executor turn, not per crypto vector: one
  chansend and one potential control-owner wake per turn, order preserved,
  consumed by the existing ApplyTransportBatch.
- Stage instrumentation must record wakes and packets-per-wake alongside
  turn duration, so pipeline splits are judged on hops-per-packet in trickle
  mode, not just throughput.

**2026-10-10: event loops landed; the targets are met. Measured after
`f513fa06d` (typed lane event loops + per-turn receipt chunks + stage
metrics), Go 1.27.2, same host, quiet, GOMAXPROCS=4.**

CPU profiles, same harness and case family as the retained baseline (f4
one-way was used for comparability; the baseline shares were from f16 —
both are slow-mode trickle-in-burst workloads with identical signature):

| share of on-CPU samples (cum, both nodes) | before (f16, 3 samples) | after (f4, event loops) |
|---|---:|---:|
| selectgo | 7.6% | **2.7–3.6% (0.32s/6.71s, 0.23s/8.66s)** |
| schedule+findRunnable+park_m+wakep+futex | ~37% | **~10–18% (node1: 8.8+7.9+1.9+0.75+1.94 ≈ 19%; node2: 4.6+3.8+1.96+0.9+1.96 ≈ 10%)** |
| systemstack | 12.0% | 11.6%/12.2% |

`selectgo` is back in Device's measured band (2.7%), and the flat profile is
now dominated by crypto (`chacha20Poly1305Seal/Open` 19–22% flat) and UDP
syscalls (15–16% flat), i.e. the queue/select machinery stopped being a
line item. Fresh profiles retained under
`.sessions/2026-10-10-event-loops/` (topic workspace).

Packet pipeline (fake vector TUN, one peer, 1280B, window 64, 3 samples,
ns/delivered): **Peer 3146–3183 vs Device 3629–3679** — the integration is
now ~13% faster than Device on this harness at window 64 (previously 3618
vs 3710, ~2%). Window 1: 23406–23622 vs Device 24367–24614.

Wake economy (stage metrics, TS_DEBUG_PEERGUARD_STAGE_METRICS, f4 one-way,
both daemons summed, 2 samples): **TX ≈ 20.1–20.5 packets/wake, RX ≈
41.5–41.9 packets/wake**; average turn ≈ 48µs (TX), ≈ 113µs (RX).
Trickle mode (test stack, warm session, singleton packets at 10ms
cadence): **~1.0 wakes/packet in each direction** — the writer split's
judgment baseline is now directly measurable; a split must reduce TX
wakes/packet below 1 in trickle without degrading the fast-mode
packets/wake above.

Matched throughput (two serial quiet-host cohorts, 5 samples each, pooled):

| case | Device pooled median (range, slow-mode samples) | PeerGuard pooled median (range, slow-mode samples) |
|---|---|---|
| d1/f1 | 3.54 (2.79–3.67, 0/10) | 3.33 (2.72–3.41, 0/10) |
| d1/f4 | 3.12 (1.33–3.26, **2/10**) | 3.22 (3.10–3.24, **0/10**) |
| d1/f16 | 3.15–3.58 (0/3 same-session) | 0.83–0.91 (**3/3, slow mode**) |

PeerGuard f4 stayed in the FAST mode in all 10 matched samples (prior
sessions: 0.84–1.81 roulette) while Device entered its own slow mode twice.
CPU per payload GB: PeerGuard 7.19–7.79 vs Device 7.41–8.05 (f1/f4).
**f16 still collapses** to the documented slow mode with ~2.4x the CPU
cost — the root cause remains the TX ingress depth (4 slab credits, the
parallel TX-queue workstream's seam), which the event loops do not change.
Single-flow parity holds within VM variance.

**2026-10-10 full matrix (event loops, `f513fa06d`+, quiet serial host, 5
samples per case, 256 MiB, GOMAXPROCS=4; device-order cohort, no reversing
cohort this time).** Medians with min–max:

| Case | Device | PeerGuard | slow-mode signature (PeerGuard) |
|---|---:|---:|---|
| d1/f1 | 3.48 (2.60–3.74) | 3.34 (2.77–3.40) | none |
| d1/f4 | 3.13 (3.05–3.25) | **3.16 (3.15–3.17)** | none (6 retransmits total) |
| d1/f16 | 3.48 (3.14–3.63) | 1.71 (1.03–1.82) | yes: 290k segments, ~14k retransmits |
| d2/f1 | 3.22 (3.19–3.34) | **3.95 (3.34–4.09)** | none |
| d2/f4 | 3.58 (3.22–3.65) | 1.62 (1.53–1.83) | yes: 414k segments, ~12k retransmits |
| d2/f16 | 3.79 (3.57–3.97) | 1.87 (1.74–2.08) | yes |

Read this WITH the prior post-rebase matrix above: single-flow both improved
(d2/f1 PeerGuard now clearly ahead at 3.95 vs 3.22), and d1/f4's roulette is
gone in every cohort this session (10/10 fast across three runs) — but d2/f4,
previously fast at 3.78, collapsed this session. The bistability did not
shrink; it MOVED from one-way to duplex f4. This is exactly the documented
behavior: with zero-RTT loopback, TCP congestion control closes around the
datapath's own queueing delay, and any case that tips netstack's segmenter
into ~3.8 KiB segments collapses (~2x CPU per wire packet, 12.4 s/GB) until
the ingress is deep enough to ride out the stall. The event loops fixed the
CPU/wake economy and the d1/f4 trigger; the ingress-depth root cause and the
zero-RTT amplifier are unchanged and remain the TX-queue workstream's and
the RTT-parameterized acceptance measurement's to resolve.

**Writer-split judgment (step 4 of the recorded sequence), now measurable:**
trickle-mode TX is ~1.0 wakes/packet, but the ingress itself is the
structural floor: under the multiqueue wrapper, locally-originated traffic
arrives on the injected-packet queue with exactly one packet per Read, so
every delivered packet costs at least one reader wake. An executor-side
writer split cannot reduce TX hops-per-packet below that floor; its value
is confined to the inbound TUN-write decoupling and duplex scheduling. The
deep, bounded TX queueing owned by the parallel workstream raises the
ingress floor itself (more packets per admitted batch). Defer the split
until that lands and the stage metrics re-measure the floor; judge it on
inbound wake counts, not TX trickle hops.

**Post-rebase matrix (after 2026-10-09 rebase onto multiqueue main
`b2560c4de`, per-queue TUN readers including the injection queue):**

| Case | Device | PeerGuard |
|---|---:|---:|
| d1/f1 | 3.49 | 3.33 |
| d1/f4 | 3.25 | 1.22 (0.84–1.81) |
| d1/f16 | 3.45 | 1.03 |
| d2/f1 | 3.23 | 3.29 |
| d2/f4 | 3.46 | **3.78 (3.57–3.88)** |
| d2/f16 | 3.89 | 2.05 (1.16–3.22) |

The multiqueue rebase removed the tstun polling copy and gave every TUN
queue its own reader. Duplex/f4 now exceeds Device; one-way multi-flow still
enters the slow mode. New structural fact: under the new wrapper, ALL
locally-originated traffic (netstack, i.e. the entire payload in
userspace-networking mode) arrives on the injected-packet queue, which
delivers exactly one packet per Read — the TX ingress is inherently
singleton-based there, and the old pollVector's multiplexed multi-packet
reads are gone. Amortizing singleton ingress is an executor responsibility
(deeper demand-driven turns / lanes), not a reader or delay problem.

**2026-10-10: the zero-RTT medium is the amplifier (netem experiment).**

Loopback delivery is effectively instant, so base RTT ≈ 0 and TCP's
congestion control closes around the datapath's own queueing delay as the
entire network. With a 5ms-per-way netem delay on `lo` (10ms RTT, wired
with `tc`, harness first-ping budget raised via
TS_PEERGUARD_PERF_PING_TIMEOUT), the same committed code measures:

| one-way case | Device @ 0ms | PeerGuard @ 0ms | Device @ 10ms | PeerGuard @ 10ms |
|---|---:|---:|---:|---:|
| f1 | 3.49 | 3.33 | 2.56 | 2.51 |
| f4 | 3.25 | 0.62–1.22 roulette | 1.57 | 1.27 |
| f16 | 3.45 | ~1.0–1.2 | 0.88 | 0.66 |

The 3–4x multi-flow gap collapses to ~15–25% at every point, and the slow-
mode signature disappears entirely: PeerGuard f16 segments 18–25k (Device
15–28k) with 31–140 retransmissions, versus 60–113k segments and thousands
of retransmissions at zero RTT. At real RTT both backends degrade with flow
count (Device f16 = 0.88): netstack TCP itself becomes the limiter.

Implications:

- **The multi-flow "collapse" is substantially an instant-delivery
  artifact.** Zero-RTT loopback is the maximally adversarial corner for a
  fair FIFO serial pipeline, not a representative network. Acceptance
  measurement must therefore parameterize base RTT (e.g. 10ms and a
  higher WAN-like value) and report zero-RTT as a stress corner only.
- Single-flow parity holds at both RTT points (2.51 vs 2.56 at 10ms;
  3.33 vs 3.49 at 0ms).
- A real ~15–25% multi-flow gap remains at 10ms and still needs the
  executor parallelization (measured elsewhere: ~1 core used vs Device's
  ~3.2 concurrent cores), for CPU efficiency and the 32-peer scaling goal
  rather than as a zero-RTT throughput emergency.
- The harness ping-budget fix is committed
  (TS_PEERGUARD_PERF_PING_TIMEOUT); delayed testbeds otherwise false-fail
  during establishment.

## Reproducible diagnostics available now

These commands run the current integration ONLY; none measures clean main or
claims to complete the two workloads above. From the Tailscale worktree, using
the topic go.work, Linux/amd64 and Go 1.27.1 in the existing environment:

```sh
cd /home/ubuntu/wf/topics/peerguard/tailscale/peerguard

# Actual daemons: one TCP stream, one-way and one stream EACH WAY concurrently.
# The fixture sets daemon GOMAXPROCS=4, warms sessions/connections, asserts a
# direct loopback UDP path, and requires destination byte-count acknowledgement.
GOMAXPROCS=4 TS_PEERGUARD_PERF=1 TS_PEERGUARD_PERF_MODE_ORDER=PeerGuard \
TS_PEERGUARD_PERF_SAMPLES=5 TS_PEERGUARD_PERF_MIB=256 \
go test -tags=peerguard ./tstest/integration \
  -run '^TestPeerGuardFlowPerformance$/^PeerGuard$/^directions=[12]$/^flows=1$' \
  -count=1 -timeout=600s -v

# Packet pipeline diagnostics: current PeerDatapath, fake vector TUN,
# sequence-checked submit/drain, one peer, 1280-byte packets, vector64.
GOMAXPROCS=4 go test -tags=peerguard ./wgengine/magicsock -run '^$' \
  -bench '^BenchmarkMagicDatapath$/^Peer$/^bytes=1280$/^window=64$/^peers=1$' \
  -benchmem -benchtime=500ms -count=5 -cpu=4 -timeout=180s
GOMAXPROCS=4 go test -tags=peerguard ./wgengine/magicsock -run '^$' \
  -bench '^BenchmarkMagicDatapathDuplex$/^Peer$/^bytes=1280$/^window=64$' \
  -benchmem -benchtime=500ms -count=5 -cpu=4 -timeout=180s

# Reproduce the previously profiled four-stream diagnostic, NOT a new target.
# Saves a separate five-second CPU profile for each actual daemon.
OUT=/tmp/peerguard-diagnostic-profiles
GOMAXPROCS=4 TS_PEERGUARD_PERF=1 TS_PEERGUARD_PERF_MODE_ORDER=PeerGuard \
TS_PEERGUARD_PERF_SAMPLES=1 TS_PEERGUARD_PERF_MIB=2048 \
TS_PEERGUARD_PERF_PROFILE_DIR="$OUT" \
go test -tags=peerguard ./tstest/integration \
  -run '^TestPeerGuardFlowPerformance$/^PeerGuard$/^directions=1$/^flows=4$' \
  -count=1 -timeout=600s -v

go tool pprof -top "$OUT/PeerGuard-d1-f4-s1-node1.cpu"
go tool pprof -top -cum "$OUT/PeerGuard-d1-f4-s1-node2.cpu"
```

The harness builds actual tagged daemon subprocesses automatically and uses local
control/DERP fixtures, not an installed service. `Peer` and `PeerGuard` above are
existing code selectors for the SAME implementation at different test boundaries,
not separate integration targets. Do not enable external-release variables or
interpret the default Device selection as main. No race instrumentation is used.
Profile start is asynchronous and the five-second window need not span the full
transfer; do not normalize raw profile totals as if they covered all payload.
The exact commands above were checked against current selectors; no new throughput
measurement was performed during this documentation update.

## Profiles already retained

Yes: there are actual-daemon CPU profiles of the consolidated independent-TX/RX
integration, not just core microbenchmarks or the removed serialized adapter.
Latest retained run: 2026-10-06 around 03:00 UTC, five-second source and destination
profiles for 4 and 16 one-way TCP streams over ONE WireGuard peer, 2 GiB transfers.
Both endpoints and the sink/control share a four-vCPU VM, userspace networking.

Artifact paths are relative to the topic workspace, not this repository:

```text
.sessions/tailscale-integration/release-comparison/official-profiles/
  PeerGuard-d1-f4-s1-node1.cpu    # source/TX-dominant endpoint
  PeerGuard-d1-f4-s1-node2.cpu    # destination/RX-dominant endpoint
  PeerGuard-d1-f16-s1-node1.cpu
  PeerGuard-d1-f16-s1-node2.cpu
  PeerGuard-*-top.txt            # flat CPU summaries
  PeerGuard-*-cum.txt            # cumulative CPU summaries
```

The artifact directory retains its historical name for provenance; it is NOT
an endorsed target name. The four datapath sources (`peer_datapath.go`,
`peer_datapath_lanes.go`, `peer_datapath_scratch.go`, `peer_io.go`) match the saved
`release-comparison/datapath-source.sha256` fingerprints checked in this update.
This confirms those source files, not a fresh build or whole-tree identity.
The retained tagged daemon binary is `release-comparison/release-tailscaled`.
Older `performance/profiles/Live-*.cpu` and top-level `Peer-*.cpu` predate
consolidation; do not present them as current-integration profiles.

To inspect retained profiles from the topic workspace:

```sh
go tool pprof -top \
  .sessions/tailscale-integration/release-comparison/official-profiles/PeerGuard-d1-f4-s1-node1.cpu
go tool pprof -top -cum \
  .sessions/tailscale-integration/release-comparison/official-profiles/PeerGuard-d1-f16-s1-node2.cpu
```

In these specific profiles, four-stream source TX/send work is visible alongside
socket syscalls and runtime scheduling. Sixteen-stream destination RX includes
~25% cumulative CPU in tstun.Write, ~19% in netstack/GRO enqueue and ~13% in
Transport.Receive. These are overlapping inclusive stack shares, not additive
costs, stall times or proof of the TCP-recovery trigger. No profiles yet establish
the separate reversed-TX/RX single-flow or 32-peer subnet-router workloads, or
clean current-main comparison on either workload.

## Historical initial live-adapter measurement report (superseded)

Everything below retains the original serialized-live/duplex-prototype report.
Its architecture descriptions and commands are historical, not descriptions of
current code. Subsequent diagnostics are in [peerguard-regression.md](peerguard-regression.md)
and [peerguard-release-gate.md](peerguard-release-gate.md), also marked historical.
Their target choices and any invented acceptance thresholds are superseded by
the operator requirements above.

Measured on the current local worktrees, Go 1.27.1, Linux/amd64, Xeon 6975P-C
KVM guest with four vCPUs (two cores, SMT), GOMAXPROCS=4. No CPU affinity was
applied. Runs were serial: throughput, packet benchmarks, repeat, then profiles.
No race instrumentation or profiling was used for the reported throughput
medians. Five samples per case; ranges and raw data are retained. These are
same-host loopback measurements, not native-TUN/network-link limits, energy
measurements or universal performance claims.

Artifacts: topic workspace `.sessions/tailscale-integration/performance/`.
`summary.json` contains every median/min/max and the raw daemon samples;
`summarize.py` regenerates it. Source changes for this measurement are test-only.

## 1. Matched packet pipeline

`BenchmarkMagicDatapath` now compares all three execution arrangements:

- **Device:** legacy wireguard-go device.
- **Peer:** original fixed-topology, independent TX/RX/control prototype.
- **Live:** the shared-owner adapter selected by the new daemon backend.

Both ends use the selected arrangement, real magicsock UDP, identical wrapped
vector TUN, source policy/filter/routes and warmed sessions. The test checks each
unique sequence at delivery. Payload storage/copies and test TUN delivery are
shared costs. Each turn submits then drains a vector; this is not open-loop
saturation. `window` is the TUN input vector, not forced socket GRO aggregation.

Median **wall-clock microseconds per delivered 1280-byte packet**, one peer:

| Direction | Window | Device | Duplex peer prototype | Live PeerGuard |
|---|---:|---:|---:|---:|
| One-way | 1 | 19.244 | 14.430 | 17.543 |
| One-way | 16 | 4.862 | 4.304 | 4.194 |
| One-way | 64 | 3.710 | 3.433 | 3.618 |
| Full duplex | 1 | 10.743 | 10.892 | 15.141 |
| Full duplex | 16 | 2.496 | 2.272 | 3.331 |
| Full duplex | 64 | 1.995 | 1.918 | 2.149 |

These are amortized delivered-packet costs, **not individual packet RTTs or CPU
nanoseconds**. Full-duplex denominator includes packets delivered in both
simultaneous directions. At window64, one-way goodput is 2.760/2.983/2.830 Gbit/s
for Device/Peer/Live; full-duplex aggregate is 5.134/5.339/4.765 Gbit/s.

For the one-way/window64 case, ns/packet ranges were Device 3680–3734, prototype
3420–3479, live 3557–3642. The live duplex/window64 range was 2134–2162 versus
1971–2003 for device.

The live arrangement loses about **41%, 33%, 8%** on duplex packet cost at
windows1/16/64 respectively. Its one-way packet path is slightly faster than
legacy in this particular submit/drain harness. That does NOT predict the live
TCP flow result below.

Median allocations per delivered packet:

| Case | Device | Duplex peer prototype | Live PeerGuard |
|---|---:|---:|---:|
| One-way/window1 | 4.000 | 4.000 | 7.000 |
| One-way/window64 | 1.203 | 1.172 | 1.594 |
| Duplex/window64 | 1.305 | 1.242 | 1.703 |

One-way/window64 allocated bytes/packet: 1408/1291/1579. Most payload-sized
allocation is the common fake-TUN delivery clone. The live adapter nevertheless
adds meaningful descriptor/group/result allocation overhead; these numbers are
not a zero-allocation crypto-core test or a daemon heap measurement.

Eight-peer round-robin/window64 medians were 3658/3376/3485 ns/packet. This rotates
an active working set, **not eight independently saturated peer sessions**. Raw
results also cover 64-byte packets and all window/peer combinations.

## 2. Actual tailscaled TCP flows

`TestPeerGuardFlowPerformance` launches two real, release-built daemons against
local control/DERP, verifies backend selection and a direct UDP path, and carries
TCP payload through the actual engine/netstack/magicsock/crypto path to a host
sink. Both daemons use Device or both use Live. No duplex-prototype daemon exists.

Connections and crypto are established and warmed before timing. Each timed
sample sends **256 MiB per direction**, divided across the indicated parallel
flows. Completion requires a destination acknowledgement of the exact received
byte count, not merely successful source socket writes. Duplex uses independent
TCP streams in each direction. All timed samples used direct UDP; measured DERP
transmit deltas were zero.

Median delivered TCP payload **Gbit/s**, five samples:

| Traffic | Parallel TCP flows | Device | Live PeerGuard | Live range |
|---|---:|---:|---:|---:|
| One-way | 1 | 3.445 | 2.503 | 2.139–2.576 |
| One-way | 4 | 3.025 | 0.945 | 0.886–0.962 |
| One-way | 16 | 3.361 | 1.950 | 1.756–2.089 |
| Duplex aggregate | 1 each way | 3.775 | 2.466 | 2.239–2.503 |
| Duplex aggregate | 4 each way | 3.304 | 2.364 | 2.047–2.400 |
| Duplex aggregate | 16 each way | 3.810 | 2.168 | 1.993–2.220 |

These flows share **one WireGuard peer/session per daemon**, not 16 remote
nodes. Both endpoints, the test/sink and control server share the four-vCPU host.
There is visible VM/run variability; medians/ranges are descriptive, not a
confidence interval or an external-link throughput ceiling.

### CPU cost

CPU is summed user+system process time of **both daemons** from `/proc`, using
`getconf CLK_TCK` (100 Hz here). It excludes sink/test/control CPU and CPU outside
those processes. Wire packet counts are summed magicsock transmit counter deltas
from both daemons: TCP data, ACKs, retransmissions and occasional WG maintenance.
They are **not fixed-size delivered application packet counts**.

| Case | Device CPU µs/wire packet | Live CPU µs/wire packet | Device CPU s/payload GB | Live CPU s/payload GB |
|---|---:|---:|---:|---:|
| One-way/1 flow | 8.741 | 10.377 | 7.562 | 9.127 |
| One-way/4 flows | 9.517 | 20.484 | 8.307 | 20.191 |
| One-way/16 flows | 9.066 | 12.454 | 7.935 | 11.437 |
| Duplex/1 each way | 8.400 | 10.728 | 7.264 | 9.537 |
| Duplex/4 each way | 9.052 | 11.057 | 7.916 | 9.984 |
| Duplex/16 each way | 8.419 | 11.666 | 7.357 | 10.710 |

The live daemon uses fewer CPU cores per second in several cases, but also
moves fewer bytes: **lower utilization is not higher CPU efficiency**. One-flow
CPU cost per payload GB is about 21% worse; duplex16 about 46% worse.

### Four-flow anomaly/repeat

An independent five-sample four-flow one-way run confirmed poor performance,
but also variability: Device **2.954 Gbit/s** (1.125–3.059), Live **1.181 Gbit/s**
(0.878–1.449). Do not cherry-pick the profiled run's larger legacy result.
Host-wide IPv4+IPv6 UDP receive-buffer error deltas were **zero** in every repeat
and profiled sample. This does not prove there were no other drops, TCP
retransmissions or queueing stalls. The exact root cause of this non-monotonic
flow-count effect is not yet isolated.

## 3. Separate real-daemon CPU profiles

Profiles of both processes used four one-way flows, 2 GiB total payload, and
five-second CPU collection. `flows-profiled.txt` is explicitly marked profiled;
its timing is excluded from throughput medians. Profiles include different
amounts of delivered work during that fixed collection window, so raw total
sample time must not be compared as cost per byte.

Signals:

- Live source owner has ~49% cumulative process CPU; destination owner ~48%.
  The owner encompasses crypto AND synchronous send/delivery. Source outbound
  is ~38% cumulative; destination inbound ~38%.
- Live destination `tstun.Write` is ~22% cumulative, including inbound filtering
  and netstack/GRO delivery. This work is on the same owner as crypto.
- Combined flat syscall fraction is about **20% live vs 13% legacy** in these
  profiles. Runtime select/scheduling/GC costs remain visible. This suggests
  investigating effective batching and handoffs, not assuming assembly is the
  primary problem. CPU percentages alone do not establish syscall counts.

The measurements justify prioritizing independent live TX/RX execution with
configuration barriers, reusable descriptor/result storage, and actual UDP/TUN
batch-size/queue-latency instrumentation. They do not establish that those changes
alone fix the four-flow anomaly. No optimization was made during this measurement.

## Reproduce

From the Tailscale worktree with the topic go.work active:

```sh
GOMAXPROCS=4 go test -tags=peerguard ./wgengine/magicsock -run '^$' \
  -bench '^(BenchmarkMagicDatapath|BenchmarkMagicDatapathDuplex)$' \
  -benchmem -benchtime=500ms -count=5 -cpu=4 -timeout=600s

GOMAXPROCS=4 TS_PEERGUARD_PERF=1 TS_PEERGUARD_PERF_SAMPLES=5 \
TS_PEERGUARD_PERF_MIB=256 go test -tags=peerguard ./tstest/integration \
  -run '^TestPeerGuardFlowPerformance$' -count=1 -timeout=600s -v

# Separate profiles, not unprofiled performance samples. OUT must be absolute.
GOMAXPROCS=4 TS_PEERGUARD_PERF=1 TS_PEERGUARD_PERF_SAMPLES=1 \
TS_PEERGUARD_PERF_MIB=2048 TS_PEERGUARD_PERF_PROFILE_DIR="$OUT" \
go test -tags=peerguard ./tstest/integration \
  -run '^TestPeerGuardFlowPerformance$/(Device|Live)/directions=1/flows=4$' \
  -count=1 -timeout=180s -v
```

The expensive flow experiment is skipped without `TS_PEERGUARD_PERF=1`, and it
refuses race-instrumented performance measurement. Live packet benchmarks and
lifecycle tests pass a focused race smoke; engine integration tests vet passes.
