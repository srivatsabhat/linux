/* SPDX-License-Identifier: GPL-2.0-only */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM cpuhp_owner_cache

#ifndef _TRACE_CPUHP_OWNER_CACHE_TYPES
#define _TRACE_CPUHP_OWNER_CACHE_TYPES
#include <linux/stop_machine_boot.h>

enum cpuhp_owner_cache_edge {
	CACHE_BOOT_ENTER,
	CACHE_BOOT_LOCK_WAIT,
	CACHE_BOOT_LOCKED,
	CACHE_BOOT_DISABLED,
	CACHE_BOOT_MTRR_DONE,
	CACHE_BOOT_ENABLED,
	CACHE_BOOT_PAT_BEGIN,
	CACHE_BOOT_PAT_DONE,
	CACHE_BOOT_EXIT,
	CACHE_BOOT_NR,
};

enum cpuhp_owner_cache_flag {
	CACHE_BOOT_MISSING = 1U << 0,
	CACHE_BOOT_STALE = 1U << 1,
	CACHE_BOOT_CLOCK_ORDER = 1U << 2,
	CACHE_BOOT_DUPLICATE = 1U << 3,
	CACHE_BOOT_NOT_QUEUED = 1U << 4,
	CACHE_BOOT_NOT_RUN = 1U << 5,
	CACHE_BOOT_CLOCK_UNQUALIFIED = 1U << 6,
};

struct cpuhp_owner_cache_sample {
	u64 ns[CACHE_BOOT_NR];
	unsigned int epoch;
	bool duplicate;
};

struct cpuhp_owner_cache_report {
	unsigned int cpu;
	unsigned int expected;
	unsigned int flags;
	unsigned int control;
	unsigned int call_missing;
	unsigned int stop_missing;
	unsigned int cache_missing;
	int ret;
	int gate_ret;
};
#endif /* _TRACE_CPUHP_OWNER_CACHE_TYPES */

#if !defined(_TRACE_CPUHP_OWNER_CACHE_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_CPUHP_OWNER_CACHE_H

#include <linux/tracepoint.h>

TRACE_EVENT(cpuhp_owner_cache_sample,
	TP_PROTO(const struct cpuhp_owner_cache_report *report,
		 const struct stop_machine_boot_trace *call,
		 const struct cpuhp_owner_cache_sample *cache),
	TP_ARGS(report, call, cache),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, expected)
		__field(unsigned int, epoch)
		__field(unsigned int, stop_epoch)
		__field(unsigned int, cache_epoch)
		__field(unsigned int, flags)
		__field(unsigned int, control)
		__field(unsigned int, call_missing)
		__field(unsigned int, stop_missing)
		__field(unsigned int, cache_missing)
		__field(int, ret)
		__field(int, gate_ret)
		__array(u64, call_ns, SM_BOOT_CALL_NR)
		__array(u64, stop_ns, SM_BOOT_CPU_NR)
		__array(u64, cache_ns, CACHE_BOOT_NR)
	),
	TP_fast_assign(
		const struct stop_machine_boot_cpu *stop =
			per_cpu_ptr(call->cpu, report->cpu);

		__entry->cpu = report->cpu;
		__entry->expected = report->expected;
		__entry->epoch = call->epoch;
		__entry->stop_epoch = stop->epoch;
		__entry->cache_epoch = cache->epoch;
		__entry->flags = report->flags;
		__entry->control = report->control;
		__entry->call_missing = report->call_missing;
		__entry->stop_missing = report->stop_missing;
		__entry->cache_missing = report->cache_missing;
		__entry->ret = report->ret;
		__entry->gate_ret = report->gate_ret;
		memcpy(__entry->call_ns, call->ns, sizeof(__entry->call_ns));
		memcpy(__entry->stop_ns, stop->ns, sizeof(__entry->stop_ns));
		memcpy(__entry->cache_ns, cache->ns, sizeof(__entry->cache_ns));
	),
	TP_printk("cpu=%u epoch=%u expected=%u flags=%u control=%u ret=%d gate_ret=%d sample_epochs=%u,%u missing=%x,%x,%x clock=raw_fast_ns call_ns=%s stop_ns=%s cache_ns=%s",
		  __entry->cpu, __entry->epoch, __entry->expected, __entry->flags,
		  __entry->control, __entry->ret, __entry->gate_ret, __entry->stop_epoch,
		  __entry->cache_epoch, __entry->call_missing,
		  __entry->stop_missing, __entry->cache_missing,
		  __print_array(__entry->call_ns, SM_BOOT_CALL_NR, sizeof(u64)),
		  __print_array(__entry->stop_ns, SM_BOOT_CPU_NR, sizeof(u64)),
		  __print_array(__entry->cache_ns, CACHE_BOOT_NR, sizeof(u64)))
);

#endif /* _TRACE_CPUHP_OWNER_CACHE_H */

#include <trace/define_trace.h>
