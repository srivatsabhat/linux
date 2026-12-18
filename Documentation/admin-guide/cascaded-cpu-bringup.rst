.. SPDX-License-Identifier: GPL-2.0-only

=====================
Cascaded CPU bring-up
=====================

During boot, newly online CPUs can help prepare and start other CPUs instead
of leaving that work to the boot CPU. Each secondary still goes through the
required CPU hotplug callbacks, and an SMT sibling waits for its own primary
to finish. The elastic variant overlaps idle-task preparation with startup,
lets online CPUs create the needed boot kthreads, and groups acknowledgements
for delayed x86 cache setup. It does not skip cache callbacks or change
ordinary runtime CPU hotplug.

The branch orders the companion patches first, then local integration
and cascaded bring-up. For the current full configuration see
`R3: full stack and contributor comparison`_. Historical checkpoints
come from the measurement archive, not from stripping options off the
reordered tree. The results apply to the stated guest, not to ordinary
runtime hotplug or other machines.

Where to try it
---------------

This is a prototype, not for production. Use a disposable machine or guest with
a recovery console. Keep a known-good kernel and initramfs as a separate boot
option, or a tested way to restore the guest, in case boot stalls.

C and D must pass the same narrow owner admission checks:

* x86-64 AMD (``AuthenticAMD``), using native CPUID. The kernel must
  identify the platform as native or as an ordinary Hyper-V child guest;
  plain KVM is not admitted. UV, Xen PV and guest memory encryption are
  excluded. Hyper-V publication needs the reviewed per-CPU input and
  VP-assist setup, with no parent partition, VTL mode, isolation or
  paravisor. If a Hyper-V synthetic timer callback is registered, only
  its direct-vector path is admitted, with the reviewed VP publication.
* Native INIT/SIPI with independent sends and APIC-ID-based startup on an
  integrated local APIC in physical destination mode (physical x2APIC or
  physical-flat xAPIC). Logical destination mode, alternate wakeup methods,
  APIC overrides and an overridden early per-CPU clock hook are excluded.
  Active AP microcode loading, shared AMD northbridge PMU constraints,
  ``TSC_ADJUST`` and a need for pairwise TSC synchronization also block it.
  Cache setup must be delayed until the boot join. Fixed MTRRs that need
  saving are allowed only on a conventional non-VTL Hyper-V child.
* SMT2 topology with an unrestricted SMT policy. The boot CPU must be a
  primary and initially the only online CPU. Targets must be fresh bootable
  CPUs with valid NUMA node assignments; each selected sibling needs a
  unique primary among the selected CPUs or the boot CPU. SMT1 and wider
  SMT topologies do not qualify for C or D.
* Build with ``CONFIG_X86_64``, ``CONFIG_SMP``, ``CONFIG_HOTPLUG_CPU``,
  ``CONFIG_HOTPLUG_PARALLEL``, ``CONFIG_HOTPLUG_CORE_SYNC_FULL``,
  ``CONFIG_HOTPLUG_SMT`` and ``CONFIG_CONTEXT_TRACKING_IDLE`` enabled, and
  without ``CONFIG_KGDB`` or ``CONFIG_PREEMPT_RT``. Keep parallel bring-up
  enabled at boot and set ``CONFIG_NR_CPUS`` high enough for the target.
  For Hyper-V use ``CONFIG_HYPERV=y`` without ``CONFIG_HYPERV_VTL_MODE``.
  Physical x2APIC requires ``CONFIG_X86_X2APIC=y``.
* Only reviewed PREPARE, STARTING and ONLINE callbacks and helper-safe
  smpboot create hooks are admitted. Unreviewed and multi-instance callbacks
  are rejected, apart from the reviewed trace ring-buffer PREPARE callback.
  D can retain early private roles across the first SMT transition only
  with boot-static smpboot providers; it revalidates the catalogue after
  that transition.

The kernel log decides whether the path ran. Do not spoof hardware or
topology, bypass the checks, or weaken mitigation or microcode policy to
get a run admitted.

Build and boot the checkpoints
------------------------------

The IDs below are in the historical full-source lineage included in the
separate measured-inputs bundle described below. Use them for the old
comparisons, not the corresponding local patches in this reordered
branch: those now also contain the entire companion prefix.

A and B use ordinary bring-up and have the same whole-``smp_init()`` timer;
the uninstrumented v7.3 base tag does not print that measurement.

* A (``2e8b187a1dcf``): baseline with the timer.
* B (``9f460828171f``): Saurabh Sengar's workqueue and per-CPU counter
  changes with the timer.
* C (``bd4ad16323dd``; historical ``f855055c7462``): combined owner bring-up,
  with eight boot kthread creators, preparation ahead of demand, shared RCU
  setup and on-demand idle-injection threads. The masked smpboot and
  idle-injection changes are based on Daniel Lezcano's series; their effect
  was not measured separately.
* D (``6abf392b0dd0``; historical ``9f198663d4c4``): elastic owner bring-up,
  with the ``auto`` creator policy rather than a fixed pool.
* E (``1046dacb4bc1``; historical ``e7b59eab2252``): distributed idle
  constructors, reduced preflight, and preparation/binding before permission
  to kick.
* F (``c25e9b142cb7``): batched task-structure storage and grouped
  publication of per-CPU roles. This is a prerequisite of the tested
  combination, not a standalone timing win over E.
* CPU-info split (``e6839723f9da``): cache identification reads on the
  eligible AMD AP before the global CPU-info lock, with a live identity
  guard and canonical fallback.
* Combined (``948776b1880b``): contains both the target-local softirq
  thread fork and the guarded direct RCU leaf-worker fork. Build this
  one image for all four configurations below.

Use a separate build directory for each checkpoint. For example, copy
the same known-good kernel configuration to ``out/.config`` in each
checkout. Use a distinct release suffix for each checkpoint so that its
modules and initramfs cannot overwrite another set. For example, for C::

    mkdir -p out
    cp /path/to/known-good.config out/.config
    make O=out LOCALVERSION=-cascade-c olddefconfig
    make O=out LOCALVERSION=-cascade-c -j4

Check for unintended config differences after ``olddefconfig``. Use the same
suffix throughout the build and installation of that checkpoint.

Keep ``CONFIG_NUMA=y`` for a NUMA comparison and ``CONFIG_IDLE_INJECT=y``
to exercise the idle-injection setting in C and D. Use your normal test-kernel
installation and boot process with distinct kernel releases, matching
modules and initramfs, and any signing it requires. See
``Documentation/admin-guide/quickly-build-trimmed-linux.rst``.

Use the same machine or guest, CPU target, SMT and NUMA layout, firmware,
initramfs recipe, toolchain and boot method throughout. Keep CPU limits
(``maxcpus=``, ``nr_cpus=``), NUMA options, mitigations and console settings
the same. In particular, ``numa=off`` is not a comparison with the same
NUMA layout. For clean timing leave boot tracing and ``initcall_debug`` off;
take separate boots for tracing. If using kexec, control or record the
outgoing kernel and boot order.

Start with your normal boot command line without any prototype options.
Append the following options once, before any ``--`` separator. A and B
use only this addition for the Hyper-V measurements::

    cpuhp.smp_clock=hv-ref

For C use this entire addition on one line::

    cpuhp.smp_clock=hv-ref cpuhp.ready=prep cpuhp.discovery=both cpuhp.pipeline=1 cpuhp.combined=1 cpuhp.pubflow=1 cpuhp.onekick=1 cpuhp.ctrlprep=1 cpuhp.stageflow=0 cpuhp.kthprio=0 cpuhp.owner_launch=1 cpuhp.boot_creators=8 cpuhp.owner_shared=1 cpuhp.kthread_ahead=1 idle_inject.on_demand=1

For D use the C line, replacing only ``cpuhp.boot_creators=8`` with
``cpuhp.boot_creators=auto``. Leave other experimental selectors unset.
Booting C or D with the selectors omitted is a same-image control, not
the full C or D treatment and not the A or B checkpoint.

Earlier RCU and target-fork experiment
--------------------------------------

For the combined kernel, the following is the complete additional option
line used on the measured guest (not a replacement for its stock boot
arguments)::

    cpuhp.ready=prep cpuhp.discovery=both cpuhp.pipeline=1 cpuhp.combined=1 cpuhp.pubflow=1 cpuhp.smp_clock=hv-ref cpuhp.onekick=1 cpuhp.ctrlprep=1 cpuhp.stageflow=0 cpuhp.kthprio=0 idle_inject.on_demand=1 cpuhp.owner_launch=1 cpuhp.boot_creators=auto cpuhp.owner_shared=1 cpuhp.kthread_ahead=1 cpuhp.idle_helpers=1 cpuhp.owner_fast_setup=1 cpuhp.early_prepare=1 cpuhp.bulk_prepare=1 cpuhp.cpuinfo_split=1 cpuhp.rcu_exp_direct=1 cpuhp.target_softirq=1

For the same-image base arm, omit the final two options. Add only
``cpuhp.rcu_exp_direct=1`` for the RCU arm, only
``cpuhp.target_softirq=1`` for the self arm, and both for the combined
arm. Keep the CPU-info split enabled in all four. Keep NUMA seeding and
per-target timing off. The experimental NUMA selector remains available
for diagnosis; enabling it is not part of the winning configuration.

Check ``CPUHP CPU-info split:`` for accepted targets and actual
substitutions, ``CPUHP RCU exp direct:`` for real expedited worker forks
and ready children, and ``CPUHP target softirq:`` for actual target
forks, publications and unparks. On the combined reference boots these
were 639 accepted APs, 39 ready RCU workers, and 639 target-created
``ksoftirqd`` instances, without fallback or failure. The two workqueue
workers are still prepared before kick. A target-created softirq thread
reduces pre-kick smpboot handoffs from three to two per secondary; it
does not reduce the total number of typed tasks created.

Read and check each boot
------------------------

Save the early kernel log (``dmesg`` or the boot console) and verify the
booted release, actual arguments and online CPU list
(``uname -r``, ``/proc/cmdline`` and
``/sys/devices/system/cpu/online``). Check that the boot log's
``Brought up ... CPUs`` count and the live CPU list match the intended
target before any userspace CPU hotplug. Record the visible core, sibling
and node layout as well as the count.

Read ``elapsed_ns`` from ``CPUHP SMP wall: clock=...`` for each boot
(divide by 1,000,000 for ms). It brackets ``smp_init()`` on the boot CPU,
from before idle-thread creation through ``smp_cpus_done()``, including the
delayed cache tail. The printk interval from ``Bringing up secondary CPUs``
to ``Brought up ... CPUs`` is narrower. The incoming kernel's
``Run /init as init process`` is a later handoff, not full kexec time;
none of these measures the outgoing shutdown or the entire transition.

``hv-ref`` reads the Hyper-V partition reference counter in 100 ns units.
It has no substitute on a boot without that counter. On an otherwise
eligible setup, replace ``cpuhp.smp_clock=hv-ref`` with
``cpuhp.smp_clock=test-mono`` in **all** legs for a same-system diagnostic
comparison. This uses the kernel's early monotonic clock, which can be
coarse. Do not pool clock domains or treat timings from another platform
as equivalent to the Hyper-V results. A missing or unresolved wall line
means there is no whole-``smp_init()`` sample.

For C and D, the command line and ``CPUHP owner request`` show intent, not
success. Check these receipts in the same boot:

* ``CPUHP owner admitted:`` with ``owner_shared=1``, then the final
  ``CPUHP owner:`` with ``admitted=1`` and no failures or unclaimed CPUs.
  In ``CPUHP owner mechanisms:``, workers must match exits with ``refs=0``
  and ``ready=0``.
  The final ``CPUHP onekick:`` must have ``intended``, ``kicked`` and
  ``full`` all equal to the online target minus the boot CPU, with
  ``failed=0 inspected=0``. Look for discovery ``mode=3`` and no
  mismatches. If idle injection is configured, check its boot census for
  ``demand=1``.
* In ``CPUHP kthread ahead:``, ``adopted`` plus ``demand`` must cover
  the secondaries and ``before_claim`` must be nonzero. Check actual
  ``CPUHP kthread handoffs:`` with both slow counts zero; an ahead
  ``held`` or ``incomplete`` message means coverage is missing. Role counts
  depend on the configuration. For C, require ``effective=8`` and use the
  final ``CPUHP boot creators:`` totals, not the size of the pool, to
  count real forks. For D, check ``CPUHP elastic jobs:`` launched the
  intended secondaries and ``CPUHP idle pipeline:`` consumed their idle
  tasks with no failures or fallback. In both modes require nonzero
  ``submitted=completed`` fork totals, no failures or cancellations,
  and zero ``pending``, ``inflight`` and ``active`` at drain.
* For D, ``CPUHP elastic forks:`` must also show ``rejected=0``. D's
  numeric creator request can say zero; ``actors`` counts the CPUs that
  actually forked. Only claim non-boot-CPU forking if ``remote_actors`` is
  nonzero.
* For D, ``CPUHP elastic cache rendezvous:`` must report
  ``policy=sharded``, ``ret=0``, ``fallback=0`` and ``status=ok``. Check
  ``requested``, ``participated``, ``callbacks`` and ``closed`` all equal the
  online count **including** the boot CPU, with matching nonzero ``buckets`` and
  ``closed_buckets``. The line is emitted after the timed interval. A flat
  fallback or no cache receipt does not demonstrate the sharded path.

Look for ``CPUHP owner declined before launch`` or ``admitted=0`` if
bring-up falls back. Report the reason, warnings, and any partial or failed
boots separately, even if they reached userspace. None is a clean sample
of the full treatment. Repeat successful boots and report per-boot times,
the median and spread, alongside the config, topology and matching receipts.

Reference observations
----------------------

On one AMD Hyper-V guest with 640 vCPUs, SMT2, physical x2APIC and 10 guest
NUMA nodes, five trace-off incoming kexec boots per checkpoint in repeated
A/B/C order gave median whole-``smp_init()`` times of 2015.348 ms (A),
897.223 ms (B) and 165.896 ms (C) using ``hv-ref``. C is a combined
result. All three printed the same Speculative Return Stack Overflow
advisory; record advisories on your setup and see
``Documentation/admin-guide/hw-vuln/srso.rst``.

A separate series of five clean Hyper-V D boots brought all 640 vCPUs
online. The comparison with the five historical C boots is unpaired.
Medians in ms (historical C, then D):

* Whole ``smp_init()`` (``hv-ref``): 165.896 vs 168.546.
* Secondary CPU printk window: 96.055 vs 107.507.
* Incoming kernel to ``/init`` handoff: 3042.326 vs 3113.464.

D's whole-``smp_init()`` median was 2.651 ms (1.60%) slower than C using
unrounded data. C followed B in its campaign; the first D followed the stock kernel
and the next four followed D. Across these separate campaigns the median
bring-up phase grew from 101.391 to 113.466 ms; the initial idle-task phase
fell from 8.412 to 0.004 ms as that work moved into bring-up. In D a target
must already have a prepared bundle and an idle task before it can be
claimed. Zero waits *after* claim does not mean zero time waiting to become
launchable. These are not measurements of individual feature savings.

Separate local KVM runs presenting the Hyper-V interface provide functional
evidence, not comparable timing. One 128-vCPU D boot recorded 128 cache
callbacks and closures and 635 completed boot forks across 11 CPUs.
These observations do not establish constant-time bring-up, a full kexec
speedup or performance on physical NUMA systems.

In the newer 640-vCPU same-image experiment, each four-boot block ran
every arm once; each arm occupied each position once over four blocks.
All 16 clean boots reached FULL on all 639 APs. Arm medians in ms:

============================ ========= ========= ========= =========
Measurement                       Base       RCU      Self      Both
============================ ========= ========= ========= =========
Secondary printk window        93.1975   77.8140   82.9395   70.6935
Secondary HV-ref               97.1498   81.9484   86.7786   75.3677
Whole smp_init                148.4143  132.6734  137.1334  123.2173
============================ ========= ========= ========= =========

Both together beat each of the other arms in every block on all three
endpoints. Against the older v7.3.0 checkpoint with Saurabh's three
patches, the secondary printk median fell from 813.056 to 70.6935 ms
(91.31%), whole ``smp_init()`` from 897.2228 to 123.2173 ms (86.27%),
and incoming-kernel-to-``/init`` handoff from 3.808062 to 3.067633 s
(19.44%). This last comparison uses five and four clean boots from
separate campaigns on the same VM; it is not a paired comparison or a
measurement of the outgoing kernel.

R3: full stack and contributor comparison
-----------------------------------------

The published r3 development checkpoint is ``b8786df5bb43``. The earlier CPU-info
split, direct expedited RCU fork, target-local ``ksoftirqd`` and optional
package-row batching predate this update. The 25 reported r3 boots used
source ``c9f01721e347``. This branch carries the same changes plus the
reviewed RCU pointer accessors in the boot idle-task fork path. It is not
the identical measured binary. In that checkpoint the first 20 patches
after v7.3 are companion imports; local adaptations and our optimizations
follow. Subsequent experiments do not rewrite that reference.
In particular, the deadline reset/accounting subset and the combined
cacheinfo registration/refresh path used in r3 include local integration.
The end of the signed companion prefix alone is not the measured C arm.

The reference was a 640-vCPU AMD EPYC 9965 Hyper-V guest, SMT2, 10 vNUMA
nodes, v7.3.0 with a common lean configuration. To expand the measured
configuration using the same toolchain (GCC 15.2)::

    make ARCH=x86 O=out cascaded_640_defconfig

For the full, expanded configuration, see
:download:`the exact full-arm .config <cascaded-640-r3.config>`. This
is a byte-for-byte copy from the full-stack image, including its
``CONFIG_LOCALVERSION="-gcb-nokgdb1-full58r3"``. Its SHA-256 is
``b0459e7264ffa7929a4c320d61ac4dc19992ba03c3f03d2c64faaf712f3426c7``.
To use it as a build input instead of the defconfig::

    mkdir -p out
    cp Documentation/admin-guide/cascaded-640-r3.config out/.config
    make ARCH=x86 O=out olddefconfig

The other four images differed only in their local-version suffix. The
common normalized ``.config`` (empty ``CONFIG_LOCALVERSION``) had SHA-256
``68ae59a920c05f542d7e164df6c82560eba1e5cc99b6df48525be6e8d401657a``.
Set a distinct local version for each test image before building; do not
install over a distro or previous experiment kernel. The reference uses
public Ubuntu certificate/revocation lists and signed modules. Supply your
normal trust material and toolchain dependencies; no keys are provided.
Record any config differences. This guest profile is not a recommendation
for an unrelated bare-metal system.

Keep the guest's normal root, crash reservation and console arguments
unchanged. For the full arm append exactly the following (one line)::

    cpuhp.ready=prep cpuhp.discovery=both cpuhp.pipeline=1 cpuhp.combined=1 cpuhp.pubflow=1 cpuhp.smp_clock=hv-ref cpuhp.onekick=1 cpuhp.ctrlprep=1 cpuhp.stageflow=0 cpuhp.kthprio=0 idle_inject.on_demand=1 cpuhp.owner_launch=1 cpuhp.boot_creators=auto cpuhp.owner_shared=1 cpuhp.kthread_ahead=1 cpuhp.idle_helpers=1 cpuhp.owner_fast_setup=1 cpuhp.early_prepare=1 cpuhp.bulk_prepare=1 cpuhp.cpuinfo_split=1 cpuhp.rcu_exp_direct=1 cpuhp.target_softirq=1 cpuhp.peer_bulk=1 cpuhp.cache_match=1

Launch order was mixed. The calibration-admission lane and the global,
stage-local and kick-only primary preferences are available for comparative
experiments, all off by default. Global/stage priority lost on the reference
guest; kick-only was not tested in r3. None is needed for these numbers.
Keep NUMA seeding and per-target tracing off for this comparison.

The full arm recorded 639 successful single kicks and fully online
secondaries per boot, 639 accepted private CPU-info snapshots without
fallback, 39 ready direct RCU workers, and 639 target-created softirq
threads. Of 639 package rows, 637 used the bulk path and two used the
singleton fallback. The delayed x86 cache check reported
``matched=640 online=640 path=matched`` on all five full boots. A mismatch
uses the original rendezvous, not a partially applied fast path. Do not
disable PAT or omit fallback samples to obtain an apparent win.

The five source arms (independent control trees, not successive checkouts
of this branch) were A: timed v7.3 (``42b39bb21483``), B: Saurabh's selected
patches (``5f04c0007e40``), O: other companions (``07bef067bd6c``),
C: both companion groups (``bab65019b045``), F: full. A/B/O used only
``cpuhp.smp_clock=hv-ref``; C also used ``cpuhp.cache_match=1``. Removing
selectors on the full image does not reconstruct these source controls.
The original order was ABOCF, BOFAC, OFCBA, FCAOB, CABFO. The publication
bundle contains only the review branch. To import the exact historical
trees from the separate measured-inputs archive into local refs::

    git fetch /path/to/cascaded-r3-measured-inputs-c9f01721e347.bundle \
      refs/heads/experiment/v73clock1:refs/r3/controls/base \
      refs/heads/experiment/attrib57-saurabh57:refs/r3/controls/saurabh \
      refs/heads/experiment/attrib57-others57:refs/r3/controls/others \
      refs/heads/experiment/attrib57-companions57:refs/r3/controls/companions \
      refs/heads/candidate/combined1:refs/r3/controls/full

The bundle requires the upstream v7.3 commit. Save the reference defconfig
from the canonical branch before checking out the older controls, which
predate that file. For each control, use a separate build directory, copy
the saved defconfig to its ``.config`` and run ``make O=out ARCH=x86
olddefconfig`` with the same build tools, then set the unique release suffix.

Elapsed times in ms, medians of five clean incoming boots per arm:

=========================== ========= ======== ========= ======== =========
Measurement                         A        B         O        C         F
=========================== ========= ======== ========= ======== =========
Secondary printk window      1929.775  820.500  1883.206  775.774    72.641
Entire smp_init              2034.510  899.028  1994.987  809.991    79.820
Incoming kernel to /init     5002.145 3474.295  4845.455 3443.468  2714.506
=========================== ========= ======== ========= ======== =========

For comparison with earlier reports, secondary means the interval between
the two SMP printk messages. The ``hv-ref`` argument is still required for
the separate whole-``smp_init()`` timer, which includes the delayed cache
tail. The first row is not a substitute for that timer. The handoff is not
an outgoing-kernel or full-kexec measurement.

As differences of arm medians, all companions together (A minus C) saved
1154.001 ms secondary, 1224.519 ms whole SMP and 1558.677 ms to handoff;
the cascaded stack (C minus F) saved a further 703.133, 730.170 and
728.962 ms. The two companion groups interact: a split between them must
specify the order or average their marginal savings in both orders. These
are configuration effects, not individual commit measurements.

Work-count experiments after r3
-------------------------------

The r3 table above does not include the following experiments. Leave all
three parameters unset to retain the r3 policies. Each can be selected
independently:

* ``cpuhp.group_scattered=1`` groups repeated queries in an ordinary x86
  scattered-feature walk on the current CPU after option parsing. It
  does not save the same queries again on a boot AP which already took
  the grouped discovery path. The verification path remains scalar.
* ``cpuhp.skip_empty_irq_scan=1`` extends the one-kick empty-scan check
  to ordinary CPU online. It saves descriptor visits only while the
  sparse IRQ code can prove that no managed descriptor has been
  published. A late managed IRQ must still be restored on re-online.
* ``workqueue.dedup_hotplug_pod=1`` uses Evangelos Petrongonas's
  matched-pool shortcut for unbound workqueues. Count calls to
  ``unbound_wq_update_pwq()`` during the same post-topology CPU hotplug
  cycle with and without the option. Initial SMP bring-up already skips
  this loop. Different pools and slots needing repair still get checked.

Compare operation counts for the same completed work: same CPUs, feature
bits, interrupt restoration, and workqueue affinity. A reduction in
operations is not a measured reduction in whole-boot time. Use separate
trace-off runs for timing; do not add these counts to the r3 results.
