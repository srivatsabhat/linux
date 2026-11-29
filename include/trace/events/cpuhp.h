/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM cpuhp

#if !defined(_TRACE_CPUHP_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_CPUHP_H

#include <linux/tracepoint.h>

TRACE_EVENT(cpuhp_enter,

	TP_PROTO(unsigned int cpu,
		 int target,
		 int idx,
		 int (*fun)(unsigned int)),

	TP_ARGS(cpu, target, idx, fun),

	TP_STRUCT__entry(
		__field( unsigned int,	cpu		)
		__field( int,		target		)
		__field( int,		idx		)
		__field( void *,	fun		)
	),

	TP_fast_assign(
		__entry->cpu	= cpu;
		__entry->target	= target;
		__entry->idx	= idx;
		__entry->fun	= fun;
	),

	TP_printk("cpu: %04u target: %3d step: %3d (%ps)",
		  __entry->cpu, __entry->target, __entry->idx, __entry->fun)
);

TRACE_EVENT(cpuhp_multi_enter,

	TP_PROTO(unsigned int cpu,
		 int target,
		 int idx,
		 int (*fun)(unsigned int, struct hlist_node *),
		 struct hlist_node *node),

	TP_ARGS(cpu, target, idx, fun, node),

	TP_STRUCT__entry(
		__field( unsigned int,	cpu		)
		__field( int,		target		)
		__field( int,		idx		)
		__field( void *,	fun		)
	),

	TP_fast_assign(
		__entry->cpu	= cpu;
		__entry->target	= target;
		__entry->idx	= idx;
		__entry->fun	= fun;
	),

	TP_printk("cpu: %04u target: %3d step: %3d (%ps)",
		  __entry->cpu, __entry->target, __entry->idx, __entry->fun)
);

TRACE_EVENT(cpuhp_exit,

	TP_PROTO(unsigned int cpu,
		 int state,
		 int idx,
		 int ret),

	TP_ARGS(cpu, state, idx, ret),

	TP_STRUCT__entry(
		__field( unsigned int,	cpu		)
		__field( int,		state		)
		__field( int,		idx		)
		__field( int,		ret		)
	),

	TP_fast_assign(
		__entry->cpu	= cpu;
		__entry->state	= state;
		__entry->idx	= idx;
		__entry->ret	= ret;
	),

	TP_printk(" cpu: %04u  state: %3d step: %3d ret: %d",
		  __entry->cpu, __entry->state, __entry->idx,  __entry->ret)
);

TRACE_EVENT(cpuhp_ready_send,
	TP_PROTO(unsigned int cpu, bool begin, int result),
	TP_ARGS(cpu, begin, result),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(bool, begin)
		__field(int, result)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->begin = begin;
		__entry->result = result;
	),
	TP_printk("target=%u begin=%u result=%d", __entry->cpu, __entry->begin, __entry->result)
);

TRACE_EVENT(cpuhp_ready_stage,
	TP_PROTO(unsigned int cpu, bool begin, unsigned int threads, unsigned int buffers,
		 unsigned int workers, unsigned int csd),
	TP_ARGS(cpu, begin, threads, buffers, workers, csd),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(bool, begin)
		__field(unsigned int, threads)
		__field(unsigned int, buffers)
		__field(unsigned int, workers)
		__field(unsigned int, csd)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->begin = begin;
		__entry->threads = threads;
		__entry->buffers = buffers;
		__entry->workers = workers;
		__entry->csd = csd;
	),
	TP_printk("target=%u begin=%u threads=%u buffers=%u workers=%u csd=%u",
		  __entry->cpu, __entry->begin, __entry->threads, __entry->buffers,
		  __entry->workers, __entry->csd)
);

#endif

/* This part must be outside protection */
#include <trace/define_trace.h>
