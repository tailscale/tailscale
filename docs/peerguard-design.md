# Peer-oriented Tailscale datapath: landscape and incremental design

Current working state (operator clarification, 2026-10-06): actual tailscaled
packet flow works with `-tags=peerguard` and `TS_DEBUG_PEERGUARD=1`, including live
configuration and lazy crypto activation. There is ONE implementation,
`magicsock.PeerDatapath`, used by both the daemon backend and packet harness.
It currently has one shared TX executor, one shared RX executor and one control
owner; those global executors are an implementation limitation, not the intended
scalable architecture. Device remains the default. This is not production acceptance.
See [peerguard-integration.md](peerguard-integration.md) for current implementation
and [peerguard-performance.md](peerguard-performance.md) for authoritative workload
requirements, benchmark coverage, profiles and reproduction commands.

The integration is committed on the `raggi/peerguard` worktree branch, rebased
onto current Tailscale main `b2560c4de` — which introduces the multiqueue tstun
wrapper (`Wrapper.Queues()`, per-queue reads, `WriteTo(flow, ...)`, and
removal of the polling-copy seam) — using local WireGuard `fb04ebb` through
the topic go.work; that branch already contains the wireguard-go multiqueue
`tun.Queue`/`MultiQueueDevice` API and device-side queue sharding the new
wrapper builds on. Record exact refs and dependency selection for
measurements; the modified tree running Device is not clean repo main.

## Operator requirements: performance and resource scaling

The two initial end-to-end workloads are:

1. `tailscaled <-> tailscaled`, direct connection, one flow: separately measure
   RX, TX and full duplex relative to a declared node under test.
2. `some-upstream <-> tailscaled subnet router <-> 32x tailscaled`, direct peer
   connections: separately measure router RX, TX and full duplex with all 32
   peers concurrently active. Declare the forwarding direction and upstream
   topology; 32 TCP streams to one peer are not this workload.

Compare only **current repo main** and **our peerguard integration**. Single-flow
throughput must not substantially regress; multi-flow/many-peer performance is
an improvement goal. No numerical regression threshold has been agreed.
Historical release comparisons and modified-tree Device controls are diagnostic
records, not the acceptance baseline.

The implementation must scale from mostly idle, memory-constrained iOS nodes to
high-throughput, oversubscribed subnet routers. Reject both permanent three-worker
sets per idle peer AND a single global executor that serializes active peers.
Configured peer existence must not create execution resources. Active traffic
must obtain the uncontended execution and storage resources it needs, on demand;
resource growth, reclamation and overload behavior must be explicit and measured.
Neither per-peer workers nor a fixed shard count is prescribed as the solution.

TX queue support is being developed in a parallel workstream and is not landed.
Do not implement a competing TX queue feature here. Define compatible ownership,
ordering, buffer lifetime and drain boundaries, and coordinate that integration.
Do not choose worker counts, slab credits or buffering delays from isolated good
samples. First establish service costs, contention, batching and backpressure in
the two workloads. Ask the operator about unspecified topology/protocol choices
rather than silently substituting a more convenient benchmark.

## Direction

Tailscale should own packet I/O, buffer lifetimes, topology and scheduling.
WireGuard supplies an endpoint-free, single-owner cryptographic session inside a
larger magicsock peer. Preserve UDP and TUN GRO/GSO throughout the migration.
Batch at peer encryption/transmission and at TUN delivery, with bounded latency
and memory. Replace cross-layer datapath callbacks with direct access to owned
state and immutable routing/configuration snapshots.

Start with a small vertical slice that flows real packets. Do not first rewrite
all discovery, routing, netstack or transport code. Likewise, do not implement a
new miniature `device.Device` with permanent idle-peer workers, timer callbacks
and intermediate encryption queues just to accommodate the new core. This does
not prohibit demand-driven execution resources for active peers.

## Current landscape

Paths below are relative to the repository root.

| Area | Current arrangement | Migration seam |
| --- | --- | --- |
| Engine | `wgengine/userspace.go` constructs `wgcfg.NewDevice(tstun.Wrapper, magicConn.Bind(), ...)`; device owns packet processing/lifecycle. | Alternative experimental datapath selected before workers start; never run two consumers against the same TUN/socket receive stream. |
| Magicsock peer | `wgengine/magicsock/endpoint.go` already owns peer keys, candidate endpoints, best-path trust, DERP fallback, relay/discovery state and activity; `peerInfo` primarily indexes it. | Evolve this existing peer-shaped object. Retain an endpoint adapter only for the legacy backend. |
| Shared topology | `magicsock/peermap.go` indexes node key/ID and source address under `Conn.mu`; disco-key membership has another lock. | Shared registry of stable peer handles, eventually read-mostly routing views. Mutable per-peer path decisions belong to owners. |
| UDP receive | `mkReceiveFunc` reads slabs via `RebindingUDPConn.ReadBatch`, classifies STUN/disco/Geneve/WireGuard, and creates/caches `conn.Endpoint` values. Source cache misses take `Conn.mu`. | Keep transport classification, but hand off packet descriptors plus ingress metadata rather than manufactured endpoint-interface objects. |
| UDP send | `endpoint.send` locks path state, updates discovery/activity, then calls `sendUDPBatch` and/or DERP. | Owner chooses a path for a batch; writer consumes a concrete send plan. Preserve intentional UDP+DERP duplication during discovery/fallback. |
| UDP offloads | `net/batching` implements recvmmsg/sendmmsg, UDP GRO splitting, UDP GSO scatter/gather coalescing, Geneve and GSO-failure fallback. Socket rebinding normally uses atomic handle loads. | Reuse these implementations; new crypto is not a reason to replace the offload layer. |
| TUN policy | `net/tstun/wrap.go` performs filters, capture, TSMP/interception, netstack delivery, jailed checks and NAT. Main now presents `Wrapper.Queues()` (kernel queues plus a one-packet-per-Read injected-packet queue) and `WriteTo(flow, ...)`; `Wrapper.Read`/`Write` are deprecated shims onto queue 0. | Preserve policy order; the adapter now reads every queue with one reader goroutine each. Locally-originated traffic arrives only on the injection queue as singletons. Later: write-side flow selection and demand-driven executors. |
| TUN offloads | wireguard-go `tun` supplies read-side GSO splitting and Linux write-side TCP/UDP GRO using scatter/gather Writev. Native queues have write-operation locks. | Retain `tun`, not `device`; later give each write queue a dedicated owner and examine remaining lock costs. |
| Mesh routing | `net/routemanager` already publishes immutable outbound BART tables; `PeerAllowedIPs` is a mutex-protected control lookup. `ipnlocal/resolve.go` serves destination/config callbacks to device. | Reuse route decisions/snapshots; publish peer config deltas to owners rather than querying LocalBackend per packet. |
| Tests | `magicsock_test.go`'s `magicStack`/`TestTwoDevicePing` connect real magicsock, wrapped ChannelTUN and device; batching and tstun have focused suites. | First replace one test stack's device with peer, keeping an unmodified device remote as the interoperability oracle. |

Important existing callback loops include destination-to-peer lookup, lazy peer
configuration, `PeerByKey`/`wgint` status access, session notifications,
establishment-priority TSMP messages, and `lazyEndpoint`'s initiation/confirmed
peer feedback. Some policy hooks are deliberate feature boundaries; do not
remove those indiscriminately along with device-induced callbacks.

## Target ownership and topology

There is a **global view of peers, not a global datapath execution lock**.

Conceptual structure (not proposed final exported types):

```text
Conn / node topology
  shared sockets, DERP connections, local identity generations
  node-ID/key -> stable peer handle
  immutable destination routes / peer configuration views
  receiver-index directory -> owning shard + peer/session handle

peer control-owner shard [one control context; many peers]
  magicsock peer
    node identity + current configuration revision
    candidate paths, best path, trust, disco/relay and activity state
    allowed source prefixes / per-peer route attributes
    WireGuard peer session (lazy where appropriate)
    bounded pending plaintext, outbound batch and maintenance intents
  ready peers + maintenance heap + shard-local counters

I/O edges
  socket/TUN readers -> bounded batch handoff to owner shards
  owner shards -> UDP/DERP writes and bounded TUN-writer handoff
  independent TX/RX executors -> crypto using published session/path views
  TUN writer/queue owners -> aggregate across peers, preserve flow affinity
```

The magicsock peer is the principal peer object. A WireGuard session is a member,
not the authoritative source of Tailscale topology. Netmap peers may exist
without live crypto sessions. Preserve lazy session creation for authorized
traffic instead of allocating every session on every netmap/status update.
A local-identity change is distinct from a remote node-key change: use exact
`LocalIdentity` generations for the former; retire old remote-key sessions and
handle in-flight work explicitly for the latter. Handles/config revisions must
prevent queued work from silently applying to a replacement same-key object.

### Ownership rules

- One control owner operates the WireGuard Peer's handshake, maintenance,
  configuration, status getters, `ApplyTransport` and Close. `Peer.Transport()`
  now provides one TX lane and one RX lane, concurrent with each other and the
  control owner. Use those lanes for independent datapaths; the original
  Peer.Send/Receive conveniences still belong to the control owner. No parallel
  receivers or same-direction concurrent callers are supported.
- Long-term, the same owner mutates that peer's magicsock path/discovery state.
  Discovery, netmap changes, relay results and I/O errors arrive as typed bounded
  commands/completions, rather than concurrently locking the peer object. Publish
  owner-built send plans and receive-policy views for independent TX/RX readers;
  lifting WireGuard's duplex restriction does not make existing endpoint fields
  safe for concurrent unsynchronized mutation.
- Allocate execution resources for active work, not configured-peer existence.
  Do not confuse bounded resource use with a fixed global serial executor, or
  prohibit active-peer workers by blanket rule. Worker/shard topology remains a
  design decision: demonstrate single-flow capacity, 32-peer parallelism,
  contention isolation, idle footprint, retirement and oversubscription behavior.
- Blocking reads and potentially slow writes must not monopolize an owner.
  Readers/writers can be separate I/O workers with explicit buffer handoff.
  DERP connection establishment and slow clients especially must stay off the
  crypto owner. A synchronous writer is acceptable in a bounded first harness,
  not evidence that production owner stalls are solved.
- Shared registries and cold control code may retain synchronization. First
  remove hot peer-state lock acquisition; then measure shared routing, queue,
  socket and policy costs. Channels, atomics and netpoll are not free either.
- TX and RX crypto can execute independently for one hot peer. Many-active-peer
  scaling remains the immediate target; measure shard skew, owner reconciliation
  and full-duplex cost rather than assuming concurrency implies a speedup. This
  does not support multiple encryption workers or replay writers per direction.
  Rebalancing still needs a drain/ownership-transfer protocol.

Existing `endpoint.mu`, `Conn.mu`, the prototype `peerindex` RWMutex, batching's
`readOpMu`, NativeTun's per-queue write lock and filter internals do not disappear
by adopting `peer`. Some become uncontended initially; removing them safely is a
later, measured step. The current tstun wrapper does not expose the underlying
multi-queue interface, so merely retaining NativeTun does not provide end-to-end
TUN queue sharding.

## Packet paths and batch boundaries

### Outbound

1. Read the existing TUN vector, retaining read-side GSO splitting. Process
   existing outbound filter/interceptor/capture semantics and SNAT ordering.
2. Resolve destinations using one immutable routing view for the batch. Group
   packet descriptors by peer/owner without cloning payloads. Maintain ordering
   within each peer; a mixed-peer input is not itself a WireGuard vector.
3. If no send session exists, record establishment demand and apply explicit
   handshake policy. A small bounded per-peer plaintext queue can bridge session
   establishment; define byte/packet/age limits and overflow drops. The new core
   never stages plaintext for us. Do not immediately requeue/spin on ErrNoSession.
4. On each ready peer, run `Send` over its vector, apply `Update`, and consume
   the committed prefix even when an error accompanies it. Select a path/send
   plan from owner-local state and submit wire packets to existing batch writers.
5. Release storage only when every selected path write has completed. Encryption
   commits nonce/state independently of socket success; never encrypt the same
   plaintext again merely to retry the already-produced ciphertext write.

Initially flush available batches at the end of an input/owner turn. Later
allow a measured, bounded delay/byte threshold to combine small peer writes.
Control traffic needs prompt flush; throughput batching must not starve it.

2026-10-09 measurement: fixed executor coalescing delays (50–250 µs, packet
thresholds 32–64, TX-only and TX+RX) were implemented and rejected. They
repair some multi-flow cases but collapse ACK-clocked loads into spurious
RACK retransmit storms (0.05–1.3 Gbit/s), because any fixed delay sets a
per-exchange latency floor. The measured multi-flow discriminator is ingress
depth: 4 slab credits cannot ride out bursts, so netstack's TCP segmenter
stalls mid-burst and shrinks to ~3.8 KiB segments, starving vector batching.
Effective batching follows queue depth, not added delay. Deep bounded TX
queueing (the parallel workstream) plus demand-driven executors remain the
mandated stabilization; see the performance notes for full data.

UDP GSO groups compatible datagrams for the same concrete socket/destination,
Geneve VNI/encapsulation and length constraints. It does **not** encrypt one large
super-packet or merge WireGuard authentication/replay boundaries. Reuse existing
short-tail, equal-tail workaround and GSO-disable fallback behavior.

### Inbound

1. Existing socket readers split UDP GRO into datagram descriptors. Classify
   STUN/disco and strip/interpret Geneve before parsing WireGuard framing. Keep
   source address, relay VNI or DERP source metadata alongside each descriptor.
2. Initiations pass MAC1/cookie/load admission before preparation. The owned
   `PreparedInitiation` selects a configured peer by remote-key hint and exact
   local generation; only successful `HandleInitiation` authenticates the peer.
   Responses/cookies/transport route by receiver index, not source address.
3. On the owner, process controls in arrival order and batch compatible transport
   runs through `Receive`. Do not reorder a key-establishing control behind data
   that depends on it. Update endpoint associations only on authenticated
   evidence; neither source caches, index lookup, preparation nor DERP metadata
   alone is a WireGuard authentication grant.
4. Suppress keepalives. Validate IPv4/IPv6 lengths, trim authenticated padding and
   enforce **this peer's allowed source prefixes** before TUN policy/delivery.
   Do not substitute the selected outbound route for source authorization;
   overlapping subnet advertisements and routing preference are different facts.
5. Run current inbound DNAT/filter/interception semantics. TUN writers can collect
   authorized packets from multiple peers and apply existing TCP/UDP GRO to
   compatible flows. Rejected packets never enter this coalescing boundary.

Batch handoffs must retain source metadata per slot: one crypto vector can
contain datagrams arriving on different paths. Admission/load policy and cookie
reply bandwidth budgets are explicit Tailscale responsibilities; define canonical
source bytes and source/checker affinity, including relay and DERP treatment.
Do not put expensive preparation on an unbounded public-ingress queue.

### Buffer adaptation without a mandatory copy

- `tun.ReadPacket` has offset/size and reserves 64 bytes between packets; assign
  the gap between the previous packet's padding/tag and the next packet's
  WireGuard/Geneve headroom. Validate the resulting writable regions in tests.
  Slice length must cover writes; capacity alone is insufficient. Start from
  actual `tun.ReadPacketSpacing`/protocol constants, not the demo's 24-byte prefix.
- Current magicsock UDP writes require an offset exactly equal to the **8-byte
  `packet.GeneveFixedHeaderLength`**. After encryption, create descriptor-only
  views beginning eight bytes before each WireGuard start, ending at the wire
  end; call the existing writer with offset eight. Reserve equivalent prefix
  space in control output storage, too.
- Receive can expose a view beginning 16 bytes before plaintext, with a common
  `tstun.WritePacketStartOffset` of 16. That headroom is the consumed WireGuard
  header. Clip views to assigned regions and trim the plaintext length first;
  TUN/GRO can mutate headers and must have exclusive storage until completion.
- Keep slab leases across peer grouping and writer handoffs. A mixed-peer slab
  cannot be recycled after the first group completes. A first bounded copy at a
  difficult ownership boundary is acceptable if explicit/measured, not hidden
  inside the crypto core. Owned admission/preparation already permits immediate
  reuse of the original handshake input storage.

## Scheduling, configuration and callbacks

### Lane event loops (chosen hot-path shape)

Measured on 2026-10-10 (see the performance notes): `selectgo` was 7.6% of
PeerGuard's on-CPU time vs 2.7% for Device, concentrated in multi-case
selects on the hot lanes; a blocking select enqueues a sudog on EVERY channel
in the select, so a 5-case park costs ~9-10 hchan lock cycles. The hot lanes
therefore converge on a single event channel with typed events rather than
multi-case selects:

**Landed 2026-10-10 (`f513fa06d`), one implementation note beyond the design:
controls bypass the event queue.** `receiveControl` hands its cloned command
directly to the owner's command channel: the lane itself blocks on the
command's completion, so queueing the command through the lane's own FIFO
self-deadlocks. While waiting, the lane still parks and acknowledges
eventPause barriers (preserving the barrier contract), and any work events
received while waiting are stashed in order and processed inline through the
turn's receipt accumulator before returning — admitted batches are never
dropped. The ordering contract is unchanged because receiveControl runs
inline in the arrival-order processing loop.
Measured outcome (see the performance notes): selectgo 7.6% → 2.7–3.6%,
scheduler machinery ~37% → ~10–19%, trickle-mode wake economy now directly
measurable via TS_DEBUG_PEERGUARD_STAGE_METRICS (~1 wake/packet/direction).

- One `laneEvent` channel per hot lane carrying `eventWork` (a reader batch,
  its admission tail-drop being the plaintext drop policy), `eventWake`,
  `eventCold` and `eventPause`, processed by a 2-case select (events +
  cancellation). No outer pause-poll select; pause is an event.
- Elements stay small and fixed-size (kind + payload pointer + pooled aux
  pointer; no interface boxing on the hot path) — the value copy costs
  ~5-8ns round trip, an order of magnitude below the removed select premium.
- Barrier semantics: pause is processed in queue order after already-admitted
  work, so park latency is bounded by `capacity x turn time` (sub-ms); pause
  sends from the control owner remain blocking and are never dropped. The
  quiesce-before-acknowledge contract is unchanged.
- Cancellation keeps its own select case — the loop's terminal form is 2-case,
  not bare-receive. Delivering shutdown as a quit event is implementable but
  every variant adds shutdown-path proof obligations: quit nbsends can drop on
  a full queue leaving a parked lane asleep (hangs Close, which waits on lane
  exit), fail() executes on a lane so cross-lane quit sends need
  deadlock-free broadcast helpers, and channel close panics straggling senders
  unless every producer is quiesced first — which itself needs ctx-selects on
  send paths. Keeping ctx.Done as the second case costs +26ns per event over
  a bare receive, amortized to ~0.26%/packet at trickle worst-case and 0 when
  parked-idle, and makes missed-shutdown-wakeup structurally impossible rather
  than conventionally prevented. A missed data wakeup costs throughput; a
  missed shutdown wakeup costs a hung Close in exactly the rotation/shutdown
  gates. Do not collapse to one case.
- Rejected-for-now: hand-rolled lock-free rings with notify channels (measured
  slower than channels: the notify re-adds a park/wake cycle), and direct
  gopark/goready via linkname (gVisor-style runtime internals — fragile across
  Go versions, and it does not touch the binding term, which is wake count x
  packets-per-wake, not queue-op cost). Trigger to revisit either: a post-
  batching profile that still shows sudog/hchan-lock costs as a binding line.

If Go itself could change, the two highest-leverage additions for this
pipeline class (2026-10-10 analysis, tied to the measured profile):

1. A runtime-owned bounded batch queue (sync.Queue[T]): Send/SendWait/
  SendBatch/RecvBatch/RecvBatchCtx/Close, waking only on empty->nonempty,
  parking against the queue's own semaphore (no sudog, no per-item locks), and
  Send-after-Close returning false instead of panicking — which would also
  make cancellation-as-event sound and remove the ctx select case. Userspace
  ring+notify cannot replicate it (measured slower: the notify re-enters
  channel-land and re-adds the park/wake cycle). A lane turn becomes one
  RecvBatch; this converts packets-per-wake and items-per-lock from manual
  amortization into API properties.
2. Handoff-preferred wake policy, opt-in per queue (the sync.Mutex
  starvation-mode precedent): wakes go to runnext, with direct switch when the
  waker blocks anyway. Cuts the cold park/wake cycle (~1-3us, the measured 37%
  per-packet scheduler share) toward ~0.2-0.4us for 3-4 hop trickle chains.
  Related half: stage-chain P affinity so wakes land via runnext instead of
  findRunnable/stealWork scans (10% of measured CPU).

Both are additive to this design: the lane event loops and per-turn receipts
  already implement the same amortization by hand on channels, and these
  primitives would delete that bookkeeping rather than change the topology.

Transport lanes return allocation-free owned activity receipts instead of a
maintenance snapshot. **Landed 2026-10-10 (`f513fa06d`): receipts are
amortized into 8-slot chunks with one handoff chansend and at most one
control-owner wake per executor turn, not per crypto vector; direction order
is preserved and consumed chunks are cleared.** Hand off every valid receipt promptly to the control owner,
in order within each direction; `ApplyTransport(controlNow, receipt)` reconciles
its effects and returns the authoritative `Update`, including on error paths.
For several currently-ready receipts on one peer, use `ApplyTransportBatch` to
reconcile an ordered prefix, perform cleanup once, and publish one final update.
Drain without waiting to fill the batch; bound owner-turn latency. Its `N` counts
consumed receipts (including stale generations); on error retry only the suffix.
The core also caches unchanged wake windows without freezing handshake advice.
Timer/confirmation effects linearize at application, not crypto completion, so
notify the owner rather than waiting for the old heap deadline. Receipt queues
must be bounded (they can retain retired key state, never packet buffers).
Cross-direction reconciliation order is chosen by the owner. A stale identity's
receipt cannot complete or restart the replacement generation's recovery.
Atomic session views and checked per-vector nonce reservations also permit
control-generated keepalives/confirmations alongside TX. In-flight crypto may
finish after rotation/Close: stop dispatch and drain lanes/writers for strong
revocation; Close itself is not a grace-period wait.

Maintain a shard-local maintenance heap from every returned `Update`, including
error paths. Choose a time inside the inclusive wake window; never extend a hard
key/index cleanup deadline. Compare the actual `Wake`, not the advancing
`Handshake.InitiateAt`. Backpressure must wait for storage/credit, not repeatedly
call `HandleWake` with insufficient buffers at an already-due timestamp.

Eventually schedule WireGuard, per-peer disco/path trust/heartbeat/probe work and
batch flush intents under Tailscale ownership. Not every existing timer has a
valid slack window: initially preserve exact discovery deadlines and migrate
one intent at a time. Different shards may coordinate wake policy later without
a global per-packet scheduler lock. No radio/power savings are established yet.

Keep compatibility callbacks at the engine/control boundary initially. Push
configuration revisions and owner-readable route/authorization views as the
replacement API matures. Do not move `LocalBackend` lookups/locks into every new
owner operation. Reuse `routemanager`'s policy and incremental changes rather than
building a second competing mesh-routing algorithm.

Specific behavior to preserve explicitly:

- Session state notifications and status/accounting: derive transitions and
  owner snapshots from operation results plus session/last-handshake state;
  external status reads must not directly inspect an owned mutable core.
- Establishment-priority TSMP disco-key advertisement: generate/send from owned
  peer/topology state at the appropriate confirmed-session transition instead
  of a WireGuard callback. A responder-derived unconfirmed key is not completion.
- `lazyEndpoint` feedback: replace with concrete authenticated peer + ingress
  metadata processing. Temporary adapters must not promote a preparation hint.
- Shutdown/rotation/removal: stop publication/dispatch, apply revocation at the
  owner, drain/reject in-flight work and release leases, then Close. Define when
  configuration acknowledgements become effective; publishing a new outbound
  route alone does not synchronously revoke queued inbound authorization.

## Incremental delivery plan

### 1. First packet-flow slice: experimental magicsock peer stack

**Historical initial slice, since consolidated:** the first `PeerDatapath`
harness used frozen configuration and independent TX/RX/control lanes. Its
functional coverage and measurements are retained as historical evidence.
The current `PeerDatapath` also supports live configuration and is the ONE daemon
and harness implementation; there is no separate fixed-topology backend. Native
kernel TUN performance and production load policy remain open.

The original slice plan was to add a sibling to `magicStack` in the magicsock integration tests. Keep current
netmap/disco/relay and tstun setup, but replace device on one side with a small
adapter using `peer.New`, admission/preparation, concurrent `Transport.Send` /
`Transport.Receive`, `ApplyTransportBatch` and `HandleWake`. Start the bounded
harness serially if convenient, but retain the independent lane and control
handoff seams. Remote side remains the existing device. Exercise both roles,
then peer-to-peer mode. No production backend switch in this first commit.

Temporarily reuse `Bind.Open` receive functions and `Conn.Send`/endpoint adapters
so the slice retains STUN/disco handling, rebinding, DERP and UDP offloads. These
are **migration scaffolding**, not the target API. Bind lifecycle must have one
owner and no device on the new side; shutdown must release blocked readers.
Bridge lazy endpoint feedback only after the appropriate authentication step.
Use a bounded byte/packet handoff and plaintext queue, with deterministic drains.

Acceptance: bidirectional IPv4/IPv6 via wrapped TUN and real magicsock, correct
source authorization/padding/filter behavior, one scheduled rekey/keepalive,
clean shutdown/index release, no overlapping same-direction transport or
control-owner calls, and reusable batch buffers. Exercise actual Geneve and DERP paths as follow-on tests before claiming
transport parity. A scalar functional ping is the earliest milestone, not the
GRO/GSO/performance gate; preserve and test vector plumbing in the same slice.

### 2. Opt-in userspace-engine backend

**Current consolidated slice:** `PeerDatapath` plus `wireguard_peer.go` are
selected only by `TS_DEBUG_PEERGUARD=1` in a tagged binary. Independent shared TX
and RX executors use Transport lanes; the control owner handles lazy activation,
configuration, handshakes, receipt reconciliation and scheduling. Both lanes are
parked through crypto and synchronous writes for configuration/revocation barriers.
Descriptor storage is reused. Actual daemon tests have passed under race for
IPv4/IPv6 TSMP/ICMP and byte-checked TCP over direct UDP and DERP, Device interop,
netmap deltas and logout/relogin. Adapter tests cover actual key rotation.

The former serialized live adapter has been removed. Current limitations include
global directional execution, two slab credits per reader, synchronous delivery,
mandatory receipt handoffs, active-population scans and no idle core retirement.
These are not endorsed as the final resource model. Complete relay, load/cookie,
metrics and offload fallback coverage before normal use. The adapter currently
enables automatic handshake rekey/retry/silence/keepalive establishment behavior.

Use a local workspace/modfile replacement while developing across repositories;
keep portable module pins until a publishable WireGuard revision is available.

### 3. Make the magicsock peer the real owner

Factor receive classification/send-plan execution out of Bind; adopt direct
batch descriptors plus metadata and concrete peer handles. Move path selection,
activity/disco events and maintenance under peer shards incrementally. Retire
lazy endpoints and hot destination/config callbacks as owner snapshots replace
them. Preserve legacy endpoint adapters until the fallback backend is retired.

### 4. Coalesce and scale the owned datapath

Design demand-driven execution/storage ownership across the operator's node
range. Aggregate TUN writes across peers; separate policy processing from final
TUN write so approved packets are not filtered twice. Coordinate queue-aware
tstun plumbing with the parallel TX queue workstream, without implementing a
competing feature here. Preserve flow affinity and reuse scatter/gather GRO. Remove the
polling-copy seam with explicit leases when justified. Measure before redesigning
index routing or per-socket read/write ownership; global immutable index copies
on every high-churn handshake may cost more than a sharded directory.

Acceptance: many-active-peer scaling, bounded fairness/queueing, no peer-state
locks on the owned fast path, maintained offloads and an explained synchronization
budget. Include one-hot-peer and asymmetric/full-duplex workloads to expose skew.

### 5. Matched performance and adversity gates

Compare current repo main with our peerguard integration on the two initial
workloads above, with equal policies, MTU, offloads and transports. Do not force
equal observed batch sizes: batching effectiveness is part of the outcome.
Measure delivered throughput (per direction and peer as well as aggregate),
CPU/delivered byte, allocations/copies, latency, drops, queue/credit occupancy,
and lock/block profiles. Measure idle and active resource footprints separately. Include subnet routing/exit-node NAT, mixed directions, loss,
reordering, roaming, key/config churn and slow DERP. Use permitted hardware
counters and actual energy/radio measurements separately. Crypto microbench
ceilings are not VPN throughput or proof of the original efficiency goal.

## Reconnaissance validation

Using an external temporary modfile replacing wireguard-go with this worktree:

- `go test ./net/batching ./net/tstun ./net/routemanager ./wgengine/wgcfg`: PASS.
- `go test ./wgengine/magicsock -run '^(TestTwoDevicePing|TestRebindingUDPConn|TestPriorityMessageForPeer)$' -count=1`: PASS.

These establish compatibility of inspected existing seams with `cf073da`, not
packet flow through the new API: the existing tests still instantiate device.
No production Go code, dependency pins or runtime defaults were changed during
this design pass.
