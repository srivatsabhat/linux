.. SPDX-License-Identifier: GPL-2.0-only

Boot-only CPU owners
===================

``cpuhp.owner_launch=1`` selects an experimental owner continuation of the
single-kick boot path. Its default is off. It does not change ordinary CPU
hotplug, native INIT/SIPI timing, required callbacks, or the all-CPUs-online
endpoint. It is not a claim of hardware qualification or a performance result.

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
