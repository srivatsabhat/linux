.. SPDX-License-Identifier: GPL-2.0-only

=================================
Kexec boot path on large machines
=================================

This branch speeds up the incoming kernel of a kexec on machines with many
CPUs, in the parts of the boot outside smp_init(). It is based directly on
the cascaded CPU bring-up branch, prototype/cascaded-cpu-bring-up at commit
b8786df5bb43 (see Documentation/admin-guide/cascaded-cpu-bringup.rst). The
results below were measured on top of that stack, so the two add up.

This is a prototype, not for production. The cascaded boot options and
their admission checks are unchanged: read cascaded-cpu-bringup.rst before
booting this branch, and keep a known-good kernel to fall back to.

Branch layout
-------------

On top of b8786df5bb43, in this order:

1. x86/boot: record TSC boot-transition stamps. Measurement only, not meant
   for upstream: it records the TSC at the kexec handover, around the
   decompressor and at kernel entry, and prints the values once.
2. mm/percpu: allocate the embedded first chunk without zeroing.
3. scsi: core: Allow LLDs to opt out of a default I/O scheduler.
4. scsi: storvsc: Share the tag set between hardware queues.
5. mm/ptdump: skip entries that cannot be W+X in W+X checks.
6. x86/mm: let the W+X check skip entries that cannot be W+X.
7. arm64: ptdump: let the W+X check skip entries that cannot be reported.
8. kobject: skip building uevents that nobody can receive.
9. tracing/osnoise: Do not call the hotplug callback for the online CPUs.
10. tracing/hwlat: Do not call the hotplug callback for the online CPUs.
11. leds: trigger: ledtrig-cpu: Initialize the online CPUs without cpuhp
    calls.
12. ACPI: processor: Start the online CPUs from the driver init function.
13. This documentation, the measured configuration and its defconfig.

What commits 2-12 remove:

* Early boot (2): the embedded per-CPU first chunk was zeroed although
  every part of it is overwritten with the static per-CPU data, returned to
  memblock, or cleared again by pcpu_alloc() before use.
* W+X check (5-7): the boot-time CONFIG_DEBUG_WX walk made up to three
  indirect calls for every page table entry. Entries that are empty,
  read-only or non-executable cannot make the check fail, and they are
  skipped together with everything below them.
* CPU hotplug handshakes at boot (9-12): cpuhp_setup_state() runs the
  online callback on each online CPU, one CPU at a time, through that
  CPU's hotplug thread. That is a cross-CPU wakeup and wait per CPU, about
  80 us each on the test guest. These four callbacks can safely be run for
  the online CPUs from the registering task instead.
* Uevents (8): before user space listens, kobject_uevent_env() still
  allocated and built every event in full, then found nobody to send it to.
* Storage (3-4): storvsc preallocated can_queue requests for every hardware
  queue, one queue per CPU, and with shared tags blk-mq would have picked
  mq-deadline for its disks. These two act when the root disk is probed,
  which happens after /init in an initramfs boot, so they do not show up in
  the measurements below.

Results
-------

The test machine is a 640-vCPU Hyper-V guest: AMD EPYC 9965, 10 NUMA nodes,
128 GB. In one session, each configuration was booted with five incoming
kexecs, in rotating order, never twice in a row. Medians in ms:

=========================== ======== ======== ========
Measurement                   v7.3.0        E        F
=========================== ======== ======== ========
Secondary printk window     1924.998   70.758   70.712
Entire smp_init                  n/a   79.570   79.228
Incoming kernel to /init    4512.456 2208.428 1633.064
=========================== ======== ======== ========

The three configurations are:

* v7.3.0: upstream v7.3 with the measurement commit (1) applied.
* E: commit 1 of this branch, which is the cascaded stack plus the
  measurement commit.
* F: commit 12, which adds the eleven optimizations.

F reaches /init 575.4 ms earlier than E, a 26.05% saving with a 95%
bootstrap interval of 511.7 to 699.3 ms. It is 2879.4 ms (63.81%) earlier
than v7.3.0.

Where F gains on E, by phase (dmesg anchors, medians in ms):

====================================== ======== ========
Phase                                         E        F
====================================== ======== ========
Kernel start to SMP bring-up              300.2    272.8
devtmpfs to the ACPI interpreter          451.7    425.4
Device and late initcalls                 732.2    479.9
W+X check                                 282.0     17.1
====================================== ======== ========

The measurements are defined as in cascaded-cpu-bringup.rst:

* Secondary printk window: the time between the two SMP printk messages.
* Entire smp_init: the cpuhp.smp_clock=hv-ref timer ("CPUHP SMP wall").
  The v7.3.0 kernel here does not have that timer.
* Incoming kernel to /init: the timestamp of "Run /init as init process" in
  the incoming kernel.

The outgoing kernel's shutdown is not included in any of them.

All three configurations used the configuration and command line below,
including the knobs that the cascaded r3 measurements did not use, so
these comparisons are like-for-like. Compared with those r3 measurements,
absolute times are lower: the cascaded full arm took 2714.5 ms to /init
there and 2208.4 ms (E) here. That is two sessions with different
configurations, so treat the difference as indicative only.

A prototype initcall_async= parameter that runs selected initcalls
concurrently was also measured on top of F. Its gain was not significant
(-18 and -44 ms), so it is not included in this branch.

Configuration
-------------

kexec-boot-path-640.config in this directory is the measured
configuration. It differs from cascaded-640-r3.config in only five options:

======================================  =========================  =================
Option                                  cascaded-640-r3            here
======================================  =========================  =================
CONFIG_LOCALVERSION                     "-gcb-nokgdb1-full58r3"    "-kbp-smp-ours"
CONFIG_DEFERRED_STRUCT_PAGE_INIT        not set                    y
Kernel compression                      CONFIG_KERNEL_ZSTD         CONFIG_KERNEL_LZ4
CONFIG_BLK_DEV_LOOP_MIN_COUNT           8                          0
CONFIG_SERIAL_8250_RUNTIME_UARTS        32                         4
======================================  =========================  =================

The certificate paths are the same as in cascaded-640-r3.config.
arch/x86/configs/kexec_boot_path_640_defconfig reproduces the
configuration with ``make kexec_boot_path_640_defconfig``, given the same
toolchain: GCC 15.2, plus Rust and bindgen for CONFIG_RUST.

Kernel command line
-------------------

E and F were booted with the stock command line of the guest followed by
``quiet`` and the cascaded full-arm options::

  quiet cpuhp.ready=prep cpuhp.discovery=both cpuhp.pipeline=1
  cpuhp.combined=1 cpuhp.pubflow=1 cpuhp.smp_clock=hv-ref cpuhp.onekick=1
  cpuhp.ctrlprep=1 cpuhp.stageflow=0 cpuhp.kthprio=0
  idle_inject.on_demand=1 cpuhp.owner_launch=1 cpuhp.boot_creators=auto
  cpuhp.owner_shared=1 cpuhp.kthread_ahead=1 cpuhp.idle_helpers=1
  cpuhp.owner_fast_setup=1 cpuhp.early_prepare=1 cpuhp.bulk_prepare=1
  cpuhp.cpuinfo_split=1 cpuhp.rcu_exp_direct=1 cpuhp.target_softirq=1
  cpuhp.peer_bulk=1 cpuhp.cache_match=1

v7.3.0 was booted with the stock command line followed by ``quiet``. The
optimizations in this branch have no boot options.
