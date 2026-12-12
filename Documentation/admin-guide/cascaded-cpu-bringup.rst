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

Of the four checkpoints on this branch, C has the lowest median
``smp_init()`` time on the reference guest. D is the follow-on experiment,
not a recommended upgrade for boot latency.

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

Build and boot the four checkpoints
-----------------------------------

Build these commits from ``prototype/cascaded-cpu-bring-up``. A and B use
ordinary bring-up and have the same whole-``smp_init()`` timer; the
uninstrumented v7.3 base tag does not print that measurement.

* A (``2e8b187a1dcf``): baseline with the timer.
* B (``390295c593da``): Saurabh Sengar's workqueue and per-CPU counter
  changes with the timer.
* C (``3f4c9813799b``): combined owner bring-up, with eight boot kthread
  creators, preparation ahead of demand, shared RCU setup and on-demand
  idle-injection threads. The masked smpboot and idle-injection changes are
  based on Daniel Lezcano's series; their effect was not measured separately.
* D (``14e9103755b7``): elastic owner bring-up, with the ``auto`` creator
  policy rather than a fixed pool.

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
