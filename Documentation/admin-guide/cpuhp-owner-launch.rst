.. SPDX-License-Identifier: GPL-2.0-only

Boot-only CPU owners
===================

``cpuhp.owner_launch=1`` selects an experimental owner continuation of the
single-kick boot path. Its default is off. It does not change ordinary CPU
hotplug, native INIT/SIPI timing, required callbacks, or the all-CPUs-online
endpoint. It is not a claim of hardware qualification or a performance result.

This design note describes the fixed-pool prototype. Its A/B labels refer
to the original same-image experiment, not the four source checkpoints in
:doc:`cascaded-cpu-bringup`. For elastic (``auto``) mode, benchmark setup
and measured results, use that guide.

Selection and admission
-----------------------

The owner path requires the existing admitted discovery/publication setup::

    cpuhp.discovery=both cpuhp.ready=prep cpuhp.pipeline=1
    cpuhp.combined=1 cpuhp.pubflow=1 cpuhp.onekick=1
    cpuhp.ctrlprep=1 cpuhp.owner_launch=1
    cpuhp.stageflow=0 cpuhp.kthprio=0 cpuhp.rowflow=0

The historical helper-PREPARE control uses the same common selectors with
``cpuhp.owner_launch=0``. Its BP result consumption and sender requeue remain
unchanged. ``cpuhp.boot_creators=N`` is a separate, default-zero opt-in managed
by the boot creator implementation; ``cpuhp.owner_shared=1`` is another
default-off selector. Neither makes a declined owner run an owner treatment.

``cpuhp.kthread_ahead=1`` additionally selects rolling, target-specific private
thread/worker creation. It defaults off and requires an admitted owner boot
and, in the fixed-pool mode described here, a positive, validated numeric
creator pool. The fixed-pool candidate uses
``cpuhp.boot_creators=8`` and ``cpuhp.kthread_ahead=1``; its historical control
uses ``cpuhp.boot_creators=0 cpuhp.kthread_ahead=0 cpuhp.owner_launch=0``.
Numeric creator users without ahead retain their existing policy. A emits
neither ahead events nor ahead/handoff receipts.

Admission requires the reviewed CPUHP callback tables, fresh boot targets,
unambiguous own-primary SMT dependencies, one online boot CPU, native parallel
transport, and successful architecture and optional creator episode setup.
``x86_boot_owner_blocker()`` also checks the epoch-wide architectural resources.
In particular, fixed MTRRs on an unqualified platform are not bypassed.

The request readback is::

    CPUHP owner request: version=1 owner_launch=1 onekick=... ctrlprep=...
        stageflow=... kthprio=... owner_shared=... creators_requested=...

After both resource-begin interfaces return successfully, before staging or
any owner kick, the effective readback is::

    CPUHP owner admitted: version=1 owner_launch=1 owner_shared=...
        creators_requested=...

``creators_requested`` is a boolean, not the number of admitted creators. Use
the creator implementation's own receipt to prove that count and its actual
forks. On admission failure the reason is printed and the ready dispatcher
returns to ordinary bring-up, without trying another experimental dispatcher::

    CPUHP owner: version=1 admitted=0; using ordinary bring-up

An admission failure cannot satisfy the treatment's evidence contract. After
any owner target starts, no partially completed episode falls back or retries.

Ownership and lifetime
---------------------

The BP holds the real CPU writer across each epoch and the CPU maps mutex
across the whole episode. The existing first-SMT epoch and intervening
``arch_smt_update()`` writer drop remain. Architecture and creator episodes
start once, before that exception, and end only after the final owner drain.

Targets have durable one-time claims. A node-sharded locked list, rather than
a concurrently copied ready bitmap, publishes and removes eligible targets.
Owners prefer their own core's eligible sibling, then their node, then other
shards. The BP seeds only the initial primary eligibility and first SMT
exception, not per-target owners or successful continuations.

One bounded work item per FULL owner stages private assets, runs the standard
audited helper PREPARE walk, validates resources, binds the parked CPUHP
thread, prepares/arms the target, and issues its native request inline. The
same worker immediately claims again without waiting for its last AP to
become ONLINE. No target stage or sender is queued back to that owner. The
BP's initial worker runs inline, so progress does not require a separate
pinned CPU0 worker to run while PID1 is asleep.

Every post-seed eligibility publication is an actual FULL primary publishing
its own sibling. That newly FULL CPU registers useful owner work before
retiring its AP reference. Thus a worker that scans empty may exit permanently
without losing a later event: every later publication has its own new owner.
The initial FULL-owner set is snapshotted before work starts, so the BP cannot
prematurely enroll a new AP before that AP publishes its child. No idle polling
or all-to-all wakeup is required, and ``max_active=1`` does not create a
same-workqueue join dependency.

A seed reference covers initial enrollment. Queued/running workers register
before exposure, and both AP and sender references register before target
publication. AP terminal callbacks publish any successor work before dropping
their reference. An empty ready set alone is never quiescence. The final zero
reference observation closes recruitment; a workqueue flush also joins
callbacks still returning before rollback or free. Transport/AP kick references
are checked separately in the final reduction.

Pre-kick failures dispose private staging and journal standard PREPARE rollback
for the drained sink. Failed APs do not publish their siblings. Ordinary CPU
rollback runs only after all owner/AP/sender contributors drain and the
architecture episode ends. An uncertain native send or unresolved reference
timeout is fatal: neither is retried or treated as successful completion.

``cpuhp_owner_active()`` qualifies an actual admitted, successful owner boot
through the delayed cache tail, and becomes false at ``SYSTEM_RUNNING``.
SMP initialization actually runs in ``SYSTEM_SCHEDULING``, not exclusively in
``SYSTEM_BOOTING``. ``cpuhp_owner_shared()`` additionally requires its explicit
selector and the live owner episode, so later ordinary boot-time hotplug cannot
use the shared PREPARE optimization.

Trace ABI, version 1
--------------------

The event is ``cpuhp_owner:cpuhp_owner``. Its fields are unsigned 32-bit values
except signed 32-bit ``result``:

``epoch actor owner target role edge reason shard depth ready seq result``

``actor`` is the actual executing CPU; the normal trace PID identifies its
task. ``owner`` is the exclusive target owner, or ``nr_cpu_ids`` when no owner
is assigned. ``target=nr_cpu_ids`` denotes worker/epoch/drain events, not a
per-target dispatcher request. ``seq`` is actor-local and monotonic across
epochs, not a global ticket.

Roles are coordinator=1, worker=2, AP=3, sink=4. Edges 1 through 19 are,
respectively: EPOCH, ELIGIBLE, QUEUE, ENTER, CLAIM, STAGE, STAGED, PREPARE,
PREPARED, BIND, ARM, KICK, RETURN, FULL, FAILURE, EMPTY, EXIT, UNDO, DRAIN.
Reasons 0 through 13 are: NONE, FIRST_SMT, PRIMARY, PRIMARY_FULL, OWN_CORE,
LOCAL_NODE, STEAL, NO_READY, IDLE_FAILED, PREPARE_FAILED, RESOURCE_FAILED,
BIND_FAILED, ARCH_FAILED, AP_FAILED. Their definitions are in
``include/trace/events/cpuhp_owner.h``.

``depth`` is the exact shard-ready depth at ELIGIBLE/CLAIM, and ``UINT_MAX``
elsewhere. If tracing was enabled at admission, ``ready`` is the diagnostic
cross-shard unclaimed-ready count: an exact witness at each ELIGIBLE/CLAIM
update, sampled elsewhere. Otherwise it is ``UINT_MAX``. Its shared atomic
accounting is disabled on the clean path. EMPTY records a completed shard scan,
not an atomic assertion that every shard remains empty afterward.

For every successful target require a unique ELIGIBLE and CLAIM, followed by
PREPARE, successful PREPARED, BIND, ARM, KICK and successful RETURN with
``role=worker`` and the same ``actor=owner``. Join the actual standard
``cpuhp_enter/exit`` callbacks to that PREPARE interval. FULL must have
``role=AP`` and ``actor=target`` after KICK; it can precede sender RETURN.
A sibling's PRIMARY_FULL eligibility must follow its own primary's FULL.

Coordinator-role ARM/KICK/PREPARE events must be absent. BP worker-role claims
and launches are permitted and counted as ``bp_work``; do not confuse them
with the removed BP approval mechanism. B emits no legacy ``cpuhp_prep_link``
or ``cpuhp_ctrlprep`` consumption events. A retains those legacy proofs.

The two post-drain receipts start with ``CPUHP owner: version=1 admitted=1`` and
``CPUHP owner mechanisms:``. The first reports epochs, intended, claims,
stages, prepares, prepared, prep_failed, binds, armed, kicks, returns, full,
pre_failed, ap_failed, undo, unclaimed. The second reports workers, exits,
helpers, bp_work, own_core, local, stolen, bp_approvals, joins, requeues, refs,
ready. Helpers counts distinct claiming CPUs including the BP; workers counts
worker invocations including inline seeds. For a clean 640-CPU full boot,
the target counts must all be 639, failures/undo/unclaimed must be zero,
workers must equal exits, and refs/ready/approvals/joins/requeues must be zero.
``undo`` counts pre-kick PREPARE rollback. The subsequent ordinary single-kick
inspection/rollback summary must also complete; an owner receipt emitted before
that summary is not proof of completed post-kick failure rollback.
Receipts alone are not a substitute for complete native, callback, FULL,
resource, scheduler and fork evidence or for boot/runtime qualification.

Rolling private role inventory
------------------------------

Ahead does not run PREPARE callbacks early. Real, validated boot creator tasks
build at most one target bundle per supplier callback, using the existing
typed ``smpboot_prefetch_cpu()`` and ``wq_prefetch_cpu()`` lists with tagged
creation. Registrations, target masks, existing stores and real pool need
determine the required roles; the kernel contains no fixed role-count template.
Only speculative scratch sets ``writer_pinned_roles``: the ordered registration
catalogue is immutable under the BP's real writer for this epoch, with one
producer per target. The original seed/demand registration-lock path remains.

The first-SMT exception uses ordinary on-demand role preparation. No private
registration pointer or supplier callback spans its writer drop. In the main
epoch, initial eligibility is published before ``boot_kthread_supply_start()``;
owners may launch immediately, without a materialize-all barrier. Successful
supplier activation prints::

    CPUHP kthread ahead admitted: version=1 unadopted_limit=8

An unexpected supplier-admission failure after the seed is fatal rather than
silently switching a partially started treatment to another policy.

This revision eagerly seeds and validates the whole configured creator pool,
including its real clone-context probes, before the first exception. Dynamic
creator growth is not claimed. Eight is an experimental upper bound, not an
optimal-width result. Independently, at most eight supplier-owned unadopted
bundles may be BUILDING/READY or retained after a failed partial build,
including a claimed bundle still awaited by an owner. This bounds speculative
resources, not the number of FULL owners,
ordinary demand requests, helper workers or native startups. Durable per-target
metadata is allocated once; there is no new thread per AP.

READY-first claims search own core, local node and then other shards before
considering EMPTY demand and finally any remaining eligible target. The final
unfiltered pass is essential: a BUILDING-to-READY transition between filtered
scans must not cause an owner to exit with eligible work stranded. Publication,
one-time claims and the before-claim witness use the same target-shard lock.

A separate atomic count tracks eligible, unclaimed EMPTY slots. Publishing
eligibility increments it; a supplier reservation or owner demand claim
decrements it under that shard lock. Supplier wakes require both an EMPTY
budget and a free inventory credit, and a real producer reservation immediately
notifies one useful peer before construction. Empty callbacks check the budget
in O(1), without scanning shards or propagating wakes. This pairs with the
creator engine's coalesced wake hint; it is not a permanent global-empty latch,
a per-target BP check, or a claim that every configured task executes on a
different CPU. Races may still cause a bounded no-progress recheck.

An owner winning on EMPTY retains immediate, tagged demand creation. A
BUILDING target waits only for its own completion, outside all shard locks.
Creators fork their own speculative roles inline instead of self-queueing or
joining themselves; regular owner demand has priority in the creator engine.
READY lists transfer once into the already-initialized owner stage, before
``st->boot_assets`` is published for normal PREPARE. They are never erased by
another stage initialization or prefetched a second time. CSD, Hyper-V and
ring-buffer assets remain owner-staged, and all standard callbacks, bindings,
publication and the single native request retain their original ordering.

The owner ``cpuhp_ready_stage`` and six stage-part markers remain. Adoption or
target-specific NEED happens in part 0; a demand miss retains smpboot creation
in parts 0--1 and workqueue creation in parts 1--2. An adopter skips those two
prefetch calls, not the normal PREPARE callbacks. A negative prefetch status
never becomes READY or falls back to another producer: it wakes the target's
owner for pre-kick failure, and partial lists remain owned until disposal.

At owner/AP/sender quiescence, ``boot_kthread_supply_stop()`` separately seals
and joins all supplier callbacks and their child handoffs. Only then may the
sink stop/free unpublished roles, clear their catalogue authority, roll back
PREPARE, end architecture resources or release the writer. Thus an owner
failing before adoption cannot retire the lifetime of a still-building bundle.

Ahead trace and clean receipts
------------------------------

The additional event is ``cpuhp_owner:cpuhp_kthread_ahead``::

    version=1 epoch=%u target=%u edge=%u producer_cpu=%u producer_pid=%d threads=%u workers=%u before_claim=%u

The producer fields identify the original BUILD context, or the owner for
DEMAND. The actual event actor/consumer is the ordinary ftrace CPU/PID. This
revision keeps a creator bound throughout a callback, so BUILD and READY
also have the same actual producer CPU/PID; relocation occurs between callbacks.
Queue issuer for a speculative role is its producer, not its later launch
owner. Join typed target/kind/slot and child identity, including any explicit
creator-executor reassignment, rather than attributing every fork on that task
during its BUILD interval to this bundle.

Edges and field semantics are:

* BUILD=1: durable unique producer reservation; counts and before_claim are zero.
* READY=2: both prefetch APIs returned complete success; counts are actual typed
  list nodes. While holding the shard lock, before_claim latches ``!claimed``.
* NEED=3: that owner still observes BUILDING under the lock; counts and flag
  are zero. Only this edge contributes to waited, not every adoption.
* ADOPT=4: the whole lists have transferred to the same owner's stage; counts
  and the lock-protected flag follow READY. A READY-before-CLAIM hit needs no
  NEED event. NEED-to-ADOPT brackets the actual target role-availability wait,
  including wake/scheduling overhead, not invented off-CPU or elapsed time.
* DEMAND=5: the owner has created its own target's roles in the normal staging
  order; counts are actual lists and before_claim is zero. This includes seed.
* DROP=6: unpublished supplier lists were synchronously disposed after stop;
  counts describe the disposed lists and retain any READY flag. A dropped
  READY-before-claim bundle is not counted as an adopted before_claim hit.

The final receipt is exactly::

    CPUHP kthread ahead: version=1 intended=N built=N adopted=N before_claim=N waited=N demand=N discarded=N threads=N workers=N

Built counts complete supplier bundles, adopted/discarded their one-time
disposition, and demand counts targets whose owner created its own roles.
Thus built equals adopted plus discarded, and a successful full boot has
adopted plus demand equal intended. Before_claim counts only adopted complete
bundles whose READY publication preceded CLAIM under the shard lock. Threads
and workers sum actual created supplier and demand list nodes once, including
discarded bundles; adoption does not add them again. An incomplete role build
omits this success-format receipt and explicitly reports incomplete. No genuine
before_claim hit is an explicit hold, not a performance/supply success.

All ahead target stages, including seed and demand, set
``audit_kthread_handoff`` before formal PREPARE. Actual successful typed takes
emit the parent's raw ``cpuhp:cpuhp_kthread_take`` event with
``target kind slot child``. A take precedes an optional smpboot create hook,
or workqueue binding/start: require the actual callback to complete as well.
The stage's take/miss counters survive consumption and discard and are reduced
over all intended targets in a separate line::

    CPUHP kthread handoffs: threads=N workers=N slow_threads=N slow_workers=N

Both slow counts must be zero, and actual committed typed tasks must agree
with the required role profile in clean as well as traced B. Functional slow
fallback or an unaccounted prefetched role never quietly qualifies as a supply
hit. The fixed operator profile additionally requires its actual three smpboot
and two pool-worker takes per target, joined to tagged child creation and real
callback actors; these numbers are reader/profile constraints, not kernel role
constants. Scheduler/fork evidence remains necessary. Neither inventory counts
nor helper occupancy establishes a reduction in clean whole ``smp_init`` time.
