/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_STOP_MACHINE_BOOT_H
#define _LINUX_STOP_MACHINE_BOOT_H

#include <linux/errno.h>
#include <linux/percpu.h>
#include <linux/stop_machine.h>
#include <linux/timekeeping.h>

enum stop_machine_boot_cpu_edge {
	SM_BOOT_QUEUE_BEGIN,
	SM_BOOT_QUEUE_END,
	SM_BOOT_ARRIVE,
	SM_BOOT_PREPARED,
	SM_BOOT_IRQ_OFF,
	SM_BOOT_FN_BEGIN,
	SM_BOOT_FN_END,
	SM_BOOT_EXIT,
	SM_BOOT_CPU_NR,
};

enum stop_machine_boot_call_edge {
	SM_BOOT_CALL_BEGIN,
	SM_BOOT_LOCK_WAIT,
	SM_BOOT_LOCKED,
	SM_BOOT_DISPATCH_BEGIN,
	SM_BOOT_DISPATCH_END,
	SM_BOOT_DONE,
	SM_BOOT_CALL_END,
	SM_BOOT_CALL_NR,
};

struct stop_machine_boot_cpu {
	u64 ns[SM_BOOT_CPU_NR];
	unsigned int epoch;
	bool queued;
	bool duplicate;
};

struct stop_machine_boot_trace {
	struct stop_machine_boot_cpu __percpu *cpu;
	u64 ns[SM_BOOT_CALL_NR];
	unsigned int epoch;
	bool ran;
};

/*
 * Account for the frozen online mask, stopper entries, completed callbacks
 * and IRQ restores, respectively. Bucket counts apply only to sharding.
 */
struct stop_machine_boot_result {
	unsigned int requested;
	unsigned int participated;
	unsigned int callbacks;
	unsigned int closed;
	unsigned int buckets;
	unsigned int closed_buckets;
	int fallback;	/* Pre-dispatch reason for using the flat path, if any. */
	bool ran;	/* Request accepted, even if dispatch or the callback failed. */
	bool verified;
};

/* No trace-buffer access, printing or allocation in the rendezvous. */
static __always_inline void
stop_machine_boot_cpu_stamp(struct stop_machine_boot_trace *trace, int cpu,
			    enum stop_machine_boot_cpu_edge edge)
{
	struct stop_machine_boot_cpu *sample;

	if (!trace)
		return;
	sample = per_cpu_ptr(trace->cpu, cpu);
	if (READ_ONCE(sample->epoch) != trace->epoch)
		return;
	if (sample->ns[edge]) {
		WRITE_ONCE(sample->duplicate, true);
		return;
	}
	sample->ns[edge] = ktime_get_raw_fast_ns();
}

static inline void
stop_machine_boot_call_stamp(struct stop_machine_boot_trace *trace,
			     enum stop_machine_boot_call_edge edge)
{
	if (trace)
		trace->ns[edge] = ktime_get_raw_fast_ns();
}

#ifdef CONFIG_SMP
int stop_machine_boot_cpuslocked(cpu_stop_fn_t fn, void *data,
				 struct stop_machine_boot_trace *trace,
				 struct stop_machine_boot_result *result);
#else
static inline int
stop_machine_boot_cpuslocked(cpu_stop_fn_t fn, void *data,
			    struct stop_machine_boot_trace *trace,
			    struct stop_machine_boot_result *result)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* _LINUX_STOP_MACHINE_BOOT_H */
