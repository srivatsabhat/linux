.. SPDX-License-Identifier: GPL-2.0-only

Owner-boot shared callbacks and cache diagnostics
=================================================

This describes the numeric-creator checkpoint and its flat cache
rendezvous. In elastic mode the cache callback is unchanged, but
stop-machine acknowledgements are sharded. See :doc:`cascaded-cpu-bringup`
for the elastic-mode completion counters and benchmark controls.

These are experimental additions to the admitted distributed-owner boot,
not replacements for CPU hotplug registration or cache initialization.
``cpuhp.owner_shared=1`` is optional and defaults off.  It enables only the
RCU node-worker reuse described below, and only during the actual owner
episode.  Trace events are independently disabled by default.  Selecting
the shared option or an event does not admit an otherwise ineligible boot.

Eligibility ledger
------------------

* RCU node-worker setup: active with the shared option during an admitted
  owner episode.  Each target still initializes its own RCU leaf state,
  runs its nocb setup and increments the online count.  The node's existing
  mutex still protects worker creation.  A release-published completion
  bit permits subsequent owners to reuse the node only after the expedited
  worker and, when configured, boost worker have both been set up.  A
  creation failure does not set that bit; the next preparation retries.
  Nodes and these workers outlive CPU offline/online cycles.  Ordinary
  hotplug and legacy boot retain their existing mutex-protected path.
  The original early-RCU scheduler-active guard precedes owner predicates;
  inactive-owner paths do not call the diagnostic trace-enabled helpers.
* Timer migration: diagnostics only.  The global hierarchy mutex, target
  leaf initialization, group registration and activation remain intact.
  Growing a root can require propagation from an already-active hierarchy,
  including a synchronous remote worker for a different hierarchy.  An
  immutable topology/reservation and activation protocol has not been
  established, so this payload neither batches attachments nor removes
  that exclusion.  Existing membership alone is not proof of safe reuse.
* Delayed x86 cache initialization in numeric mode: diagnostics only. All existing
  stop-machine states, acknowledgements, interrupt barriers, cache-disable
  exclusion, CR0/CR4/TLB operations, MTRR programming and PAT programming
  remain.  There is no alternative cache mechanism or ordering-equivalence
  claim.  In particular, runtime ``cache_ap_online()`` is not substituted
  for the delayed ``cache_aps_init()`` tail.  This does not resolve the
  measured cache-tail bottleneck or establish a sub-10-ms SMP candidate.

The actual-owner receipt remains available through the successful delayed
cache tail, but is false on legacy/declined paths and at ``SYSTEM_RUNNING``
or later.  SMP bringup runs at ``SYSTEM_SCHEDULING``, not necessarily
``SYSTEM_BOOTING``.  Shared reuse additionally requires the owner episode
itself to be active.  Runtime hotplug and resume do not activate it.

Callback trace ABI
------------------

The following events are opt-in and are emitted only for actual-owner
boot work.  The usual trace CPU/PID identify the task doing the work;
``target`` identifies the CPU being prepared, not necessarily that actor.
Keep scheduler events when interpreting off-CPU time.

``rcu:rcu_owner_node``
  ``target`` (unsigned int), ``node`` (int, index from the RCU root),
  ``edge`` (string), ``workers`` (unsigned int), ``shared`` and ``ready``
  (bool).  Worker bit 0 means the boost task exists; bit 1 means the
  expedited worker exists.  A boost task is required only with
  ``CONFIG_RCU_BOOST``.  Edges are ``wait``, ``locked``, ``boost_begin``,
  ``boost_end``, ``exp_begin``, ``exp_end``, ``reuse``, ``reuse_locked``,
  ``unlock`` and ``unlocked``.  Worker begin/end edges surround the setup
  calls, which can be no-ops when a worker already exists; they are not
  execution intervals of a grace-period worker.  ``ready`` observes the
  published completion bit.  A failed creation leaves it false.

``timer_migration:tmigr_owner_prepare``
  ``target`` (unsigned int), ``edge`` (string), ``result`` (int).  Edges
  are ``wait``, ``locked``, ``hierarchy_begin/end``, ``groups_begin/end``,
  ``root_begin/end``, ``remote_begin/end``, ``worker_begin/end``, ``unlock``,
  ``unlocked`` and ``reuse``.  Root/remote/worker pairs occur only when
  needed.  ``worker_begin/end`` run in the actual remote worker and carry
  the original target, rather than relabelling the caller's wait as work.

For both events, ``wait`` precedes mutex acquisition, ``locked`` follows
it, ``unlock`` precedes release and ``unlocked`` follows it.  These bracket
acquisition and holding; tracing overhead and scheduling are included.
Neither a callback's whole elapsed duration nor the sum of overlapping
callbacks is a measured mutex wait or recoverable wall time.

Deferred cache trace ABI
------------------------

``cpuhp_owner_cache:cpuhp_owner_cache_sample`` enables a bounded static
per-CPU timestamp record for the existing delayed boot rendezvous.  No
trace event, printing or allocation is added to its stopped/cache-disabled
sections: only NMI-safe raw-fast clock reads and stores to the records.
Records are emitted after every stopper callback has returned, with the
CPU hotplug read lock still held.  The trace event's CPU/PID and timestamp
therefore describe the emitter, not the sampled CPU or operation time.
The payload is the evidence.

The event contains unsigned ``cpu``, ``expected``, ``epoch``,
``stop_epoch``, ``cache_epoch``, ``flags``, ``control``, ``call_missing``,
``stop_missing`` and ``cache_missing``, signed ``ret`` and ``gate_ret``, and
three arrays of u64 nanosecond stamps.  Text output calls the epoch pair
``sample_epochs`` and the missing-mask triplet ``missing``.  ``expected``
includes CPU0.  ``control`` is ``memory_caching_control`` (MTRR bit 0,
PAT bit 1).  ``ret`` is the rendezvous result; ``gate_ret`` is zero unless
the diagnostic API declined and the standard rendezvous was used instead.

``call_ns[7]`` indices:
  0: call entry; 1: stop-cpus mutex request; 2: mutex acquired;
  3: dispatch begin; 4: all queue operations finished, before reenabling
  preemption on the dispatcher; 5: all stopper callbacks completed;
  6: call return, after releasing the stop-cpus mutex.

``stop_ns[8]`` indices:
  0: this CPU's queue begin; 1: queue return; 2: stopper arrival;
  3: PREPARE observed; 4: local/hard IRQ disable completed;
  5: RUN callback begin; 6: RUN callback end;
  7: EXIT observed and original local IRQ flags restored.

``cache_ns[9]`` indices:
  0: cache initializer entered with local IRQs saved;
  1: cache-disable lock request; 2: lock acquired, before modifying CR0;
  3: original cache-disable operations finished;
  4: MTRR state programming finished;
  5: cache-enable operations and lock release finished;
  6: PAT initialization begin; 7: PAT initialization end;
  8: initializer end, before restoring its saved local IRQ flags.

Indices 1--5 of ``cache_ns`` are inapplicable without MTRR control;
indices 6--7 are inapplicable without PAT control.  Their zeros are not
missing required operations.  Each missing mask identifies absent required
indices in its corresponding array.  Queue return is not ordered before
stopper arrival: a remote CPU can run while the dispatcher is returning
from queueing it.  Exit stamps can include pending interrupt handling
after flags are restored.  The MTRR lock interval is distinct from MTRR
programming and from all-CPU arrival/release intervals.

Flag bits are: 0 missing required stamps; 1 stale/mismatched epoch;
2 observed clock-order violation; 3 duplicate stamp; 4 stopper not queued;
5 diagnostic rendezvous not run; 6 cross-CPU clock not independently
qualified.  Bit 6 is always set: local consistency checks do not prove
clock validity across CPUs or a hypervisor transition.  The clock is
``ktime_get_raw_fast_ns()``, not the campaign's Hyper-V reference clock
and not necessarily the trace clock.  Do not numerically join those
domains without separate qualification.  Missing/stale/order-violating
payloads cannot support a duration conclusion.

The non-exported diagnostic stop-machine API rejects calls outside the
actual owner boot, after boot, or before stopper initialization with
``-EOPNOTSUPP``.  Its caller then runs the standard cache rendezvous and
reports the decline; it does not skip cache setup.  Diagnostic storage has
a trylocked single-call lifetime.  An ``-EBUSY`` diagnostic exclusion is
logged outside the rendezvous and uses the standard path without samples.

Required compiled-boot gates
---------------------------

Compilation and source checks do not qualify this for a large-system run.
Before freezing the combined payload, verify at least:

* The effective owner selector/admission receipt, shared option and event
  controls match the intended arm.  With no actual owner episode, shared
  selection does not change callbacks; with all events off, no timestamp
  collection or event emission occurs in the cache tail.
* Every prepared target retains leaf/nocb registration.  One successful
  setup is published per RCU node; contending and later owners reuse only
  after publication.  Injected worker-creation failure must leave the
  node retryable, including a partial boost/expedited creation.
* Exercise failure/rollback, repeated callback preparation and ordinary
  offline/online after boot, with RCU boost/nocb configurations as relevant.
  Normal hotplug must retain its old context, creation and registration
  behavior.  Validate timer hierarchy links and migrator/availability
  invariants; diagnostics do not waive those requirements.
* A traced successful cache call has exactly ``expected`` unique CPU
  records, matching epochs, zero ``ret``/``gate_ret``, no flags in bits
  0--5 and no missing required indices.  Independently qualify the clock
  before using cross-CPU intervals.  Verify that delayed cache setup
  completes before the unchanged SMP endpoint and that runtime hotplug
  and resume keep their ordinary, unsampled cache paths.

Use the combined kernel/configuration for those gates.  A VM can test
semantics and diagnostics, not establish large-system performance.  The
operator's clean SMP, last-full and incoming-init endpoints remain
separate; no component receives additive performance credit.
