/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM cpuhp

#ifndef _TRACE_CPUHP_H
#include <linux/cpuhp-start-timing.h>
#include <linux/cpuhotplug.h>
#include <linux/types.h>

enum cpuhp_finish_edge {
	FT_ENTER, FT_IRQ_LOCKED, FT_GRANT, FT_IDLE_NOTIFY, FT_IDLE_SEEN, FT_IRQ_UNLOCKED,
	FT_WAKE, FT_RUN, FT_FIRST, FT_LAST, FT_ACK, FT_DONE,
	/* Upper bounds on publication; neither is ordered against the AP's response. */
	FT_GRANT_RET, FT_WAKE_RET, FT_NR,
};

struct cpuhp_finish_sample {
	u64 ns[FT_NR];
	unsigned int cpu, owner, attempts;
	int owner_pid, ap_pid, first_step, result;
	bool bad;
	u64 start_ns[ST_NR];
	unsigned int start_actor, start_seen;
	bool start_bad;
};
#endif

#if !defined(_TRACE_CPUHP_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_CPUHP_H

#include <linux/tracepoint.h>

TRACE_EVENT(cpuhp_smp_init,
	TP_PROTO(bool start),
	TP_ARGS(start),
	TP_STRUCT__entry(__field(bool, start)),
	TP_fast_assign(__entry->start = start;),
	TP_printk("phase: %s", __entry->start ? "start" : "done")
);

TRACE_EVENT(cpuhp_onekick,
	TP_PROTO(unsigned int cpu, unsigned int phase, int result, unsigned int seq),
	TP_ARGS(cpu, phase, result, seq),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, phase)
		__field(int, result)
		__field(unsigned int, seq)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->phase = phase;
		__entry->result = result;
		__entry->seq = seq;
	),
	TP_printk("target=%u phase=%u result=%d seq=%u", __entry->cpu, __entry->phase,
		  __entry->result, __entry->seq)
);

TRACE_EVENT(cpuhp_onekick_step,
	TP_PROTO(unsigned int cpu, unsigned int actor, unsigned int step, void *cb,
		 unsigned int enter, unsigned int exit, int result),
	TP_ARGS(cpu, actor, step, cb, enter, exit, result),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, actor)
		__field(unsigned int, step)
		__field(void *, cb)
		__field(unsigned int, enter)
		__field(unsigned int, exit)
		__field(int, result)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->actor = actor;
		__entry->step = step;
		__entry->cb = cb;
		__entry->enter = enter;
		__entry->exit = exit;
		__entry->result = result;
	),
	TP_printk("target=%u actor=%u step=%u cb=%ps enter=%u exit=%u result=%d",
		  __entry->cpu, __entry->actor, __entry->step, __entry->cb,
		  __entry->enter, __entry->exit, __entry->result)
);

TRACE_EVENT(cpuhp_kthprio,
	TP_PROTO(unsigned int target, unsigned int kind, unsigned int slot,
		 unsigned int fifo_target, unsigned int focus),
	TP_ARGS(target, kind, slot, fifo_target, focus),
	TP_STRUCT__entry(
		__field(unsigned int, target)
		__field(unsigned int, kind)
		__field(unsigned int, slot)
		__field(unsigned int, head)
		__field(unsigned int, focus)
	),
	TP_fast_assign(
		__entry->target = target;
		__entry->kind = kind;
		__entry->slot = slot;
		__entry->head = fifo_target;
		__entry->focus = focus;
	),
	TP_printk("target=%u kind=%u slot=%u head=%u focus=%u", __entry->target, __entry->kind,
		  __entry->slot, __entry->head, __entry->focus)
);

TRACE_EVENT(cpuhp_kthread,
	TP_PROTO(unsigned int target, unsigned int kind, unsigned int slot,
		 unsigned int edge, int child, int result),
	TP_ARGS(target, kind, slot, edge, child, result),
	TP_STRUCT__entry(
		__field(unsigned int, target)
		__field(unsigned int, kind)
		__field(unsigned int, slot)
		__field(unsigned int, edge)
		__field(int, child)
		__field(int, result)
	),
	TP_fast_assign(
		__entry->target = target;
		__entry->kind = kind;
		__entry->slot = slot;
		__entry->edge = edge;
		__entry->child = child;
		__entry->result = result;
	),
	TP_printk("target=%u kind=%u slot=%u edge=%u child=%d result=%d",
		  __entry->target, __entry->kind, __entry->slot, __entry->edge,
		  __entry->child, __entry->result)
);

TRACE_EVENT(cpuhp_kthread_take,
	TP_PROTO(unsigned int target, unsigned int kind, unsigned int slot, pid_t child),
	TP_ARGS(target, kind, slot, child),
	TP_STRUCT__entry(
		__field(unsigned int, target)
		__field(unsigned int, kind)
		__field(unsigned int, slot)
		__field(pid_t, child)
	),
	TP_fast_assign(
		__entry->target = target;
		__entry->kind = kind;
		__entry->slot = slot;
		__entry->child = child;
	),
	TP_printk("target=%u kind=%u slot=%u child=%d", __entry->target, __entry->kind,
		  __entry->slot, __entry->child)
);

TRACE_EVENT(cpuhp_prep_link,
	TP_PROTO(unsigned int cpu, unsigned int owner, unsigned int edge, unsigned int seq),
	TP_ARGS(cpu, owner, edge, seq),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, owner)
		__field(unsigned int, edge)
		__field(unsigned int, seq)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->owner = owner;
		__entry->edge = edge;
		__entry->seq = seq;
	),
	TP_printk("target=%u owner=%u edge=%u seq=%u", __entry->cpu, __entry->owner,
		  __entry->edge, __entry->seq)
);

TRACE_EVENT(cpuhp_ctrlprep,
	TP_PROTO(unsigned int cpu, unsigned int owner, unsigned int edge, int ret,
		 unsigned int seq),
	TP_ARGS(cpu, owner, edge, ret, seq),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, owner)
		__field(unsigned int, edge)
		__field(int, ret)
		__field(unsigned int, seq)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->owner = owner;
		__entry->edge = edge;
		__entry->ret = ret;
		__entry->seq = seq;
	),
	TP_printk("target=%u owner=%u edge=%u result=%d seq=%u", __entry->cpu,
		  __entry->owner, __entry->edge, __entry->ret, __entry->seq)
);

TRACE_EVENT_CONDITION(cpuhp_prep_cost,
	TP_PROTO(unsigned int cpu, unsigned int part, bool enter),
	TP_ARGS(cpu, part, enter),
	TP_CONDITION(cpuhp_in_boot_cohort(cpu)),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, part)
		__field(bool, enter)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->part = part;
		__entry->enter = enter;
	),
	TP_printk("target=%u part=%u enter=%u", __entry->cpu, __entry->part, __entry->enter)
);

TRACE_EVENT(cpuhp_stageflow,
	TP_PROTO(unsigned int cpu, unsigned int owner, unsigned int action, unsigned int seq),
	TP_ARGS(cpu, owner, action, seq),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, owner)
		__field(unsigned int, action)
		__field(unsigned int, seq)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->owner = owner;
		__entry->action = action;
		__entry->seq = seq;
	),
	TP_printk("target=%u owner=%u action=%u seq=%u", __entry->cpu, __entry->owner,
		  __entry->action, __entry->seq)
);

TRACE_EVENT(cpuhp_stage_part,
	TP_PROTO(unsigned int cpu, unsigned int boundary),
	TP_ARGS(cpu, boundary),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, boundary)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->boundary = boundary;
	),
	TP_printk("target=%u boundary=%u", __entry->cpu, __entry->boundary)
);

TRACE_EVENT(cpuhp_rowflow,
	TP_PROTO(unsigned int group, unsigned int cpu, unsigned int op,
		 unsigned int value, unsigned int seq),
	TP_ARGS(group, cpu, op, value, seq),
	TP_STRUCT__entry(
		__field(unsigned int, group)
		__field(unsigned int, cpu)
		__field(unsigned int, op)
		__field(unsigned int, value)
		__field(unsigned int, seq)
	),
	TP_fast_assign(
		__entry->group = group;
		__entry->cpu = cpu;
		__entry->op = op;
		__entry->value = value;
		__entry->seq = seq;
	),
	TP_printk("group=%u target=%u op=%u value=%u seq=%u",
		  __entry->group, __entry->cpu, __entry->op, __entry->value, __entry->seq)
);

/* Deferred BP dump; sequence numbers date the handoffs, not this event. */
TRACE_EVENT(cpuhp_pubflow,
	TP_PROTO(unsigned int cpu, unsigned int group, unsigned int actor,
		 int next, unsigned int flags, const unsigned int *seq),
	TP_ARGS(cpu, group, actor, next, flags, seq),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, group)
		__field(unsigned int, actor)
		__field(int, next)
		__field(unsigned int, flags)
		__array(unsigned int, seq, 7)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->group = group;
		__entry->actor = actor;
		__entry->next = next;
		__entry->flags = flags;
		memcpy(__entry->seq, seq, sizeof(__entry->seq));
	),
	TP_printk("target=%u group=%u actor=%u next=%d flags=%u local=%u,%u grant=%u ordered=%u,%u vp=%u,%u",
		  __entry->cpu, __entry->group, __entry->actor, __entry->next, __entry->flags,
		  __entry->seq[0], __entry->seq[1], __entry->seq[2], __entry->seq[3],
		  __entry->seq[4], __entry->seq[5], __entry->seq[6])
);

TRACE_EVENT(cpuhp_combined,
	TP_PROTO(unsigned int cpu, unsigned int group, int step, unsigned int edge,
		 unsigned int seq),
	TP_ARGS(cpu, group, step, edge, seq),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, group)
		__field(int, step)
		__field(unsigned int, edge)
		__field(unsigned int, seq)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->group = group;
		__entry->step = step;
		__entry->edge = edge;
		__entry->seq = seq;
	),
	TP_printk("target=%u group=%u step=%d edge=%u seq=%u",
		  __entry->cpu, __entry->group, __entry->step, __entry->edge, __entry->seq)
);

/* Deferred by the BP after ONLINE_IDLE: the AP need not have a live trace buffer. */
TRACE_EVENT(cpuhp_combined_prefix,
	TP_PROTO(unsigned int cpu, unsigned int actor, unsigned int group, int step,
		 unsigned int enter, unsigned int exit, unsigned int commit),
	TP_ARGS(cpu, actor, group, step, enter, exit, commit),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, actor)
		__field(unsigned int, group)
		__field(int, step)
		__field(unsigned int, enter)
		__field(unsigned int, exit)
		__field(unsigned int, commit)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->actor = actor;
		__entry->group = group;
		__entry->step = step;
		__entry->enter = enter;
		__entry->exit = exit;
		__entry->commit = commit;
	),
	TP_printk("target=%u actor=%u group=%u step=%d enter=%u exit=%u commit=%u",
		  __entry->cpu, __entry->actor, __entry->group, __entry->step,
		  __entry->enter, __entry->exit, __entry->commit)
);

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

/* BP snapshot: the AP sequence brackets only cpu_init() and FPU setup. */
TRACE_EVENT(cpuhp_pipeline_local,
	TP_PROTO(unsigned int cpu, unsigned int actor, unsigned int group,
		 unsigned int width, unsigned int enter, unsigned int exit),
	TP_ARGS(cpu, actor, group, width, enter, exit),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, actor)
		__field(unsigned int, group)
		__field(unsigned int, width)
		__field(unsigned int, enter)
		__field(unsigned int, exit)
	),
	TP_fast_assign(
		__entry->cpu = cpu;
		__entry->actor = actor;
		__entry->group = group;
		__entry->width = width;
		__entry->enter = enter;
		__entry->exit = exit;
	),
	TP_printk("target=%u actor=%u group=%u width=%u enter=%u exit=%u",
		  __entry->cpu, __entry->actor, __entry->group, __entry->width,
		  __entry->enter, __entry->exit)
);

/* Emitted after SMP initialization; the payload, not the trace timestamp, dates the handoffs. */
TRACE_EVENT(cpuhp_finish_sample,
	TP_PROTO(const struct cpuhp_finish_sample *s),
	TP_ARGS(s),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, owner)
		__field(int, owner_pid)
		__field(int, ap_pid)
		__field(int, first_step)
		__field(int, result)
		__field(unsigned int, attempts)
		__field(bool, bad)
		__array(u64, ns, FT_NR)
	),
	TP_fast_assign(
		__entry->cpu = s->cpu;
		__entry->owner = s->owner;
		__entry->owner_pid = s->owner_pid;
		__entry->ap_pid = s->ap_pid;
		__entry->first_step = s->first_step;
		__entry->result = s->result;
		__entry->attempts = s->attempts;
		__entry->bad = s->bad;
		memcpy(__entry->ns, s->ns, sizeof(__entry->ns));
	),
	TP_printk("target=%u owner=%u owner_pid=%d ap_pid=%d first=%d ret=%d attempts=%u bad=%u stamps=%s",
		  __entry->cpu, __entry->owner, __entry->owner_pid, __entry->ap_pid,
		  __entry->first_step, __entry->result, __entry->attempts, __entry->bad,
		  __print_array(__entry->ns, FT_NR, sizeof(u64)))
);

TRACE_EVENT(cpuhp_start_sample,
	TP_PROTO(const struct cpuhp_finish_sample *s),
	TP_ARGS(s),
	TP_STRUCT__entry(
		__field(unsigned int, cpu)
		__field(unsigned int, actor)
		__field(unsigned int, count)
		__field(bool, bad)
		__array(u64, ns, ST_NR)
	),
	TP_fast_assign(
		__entry->cpu = s->cpu;
		__entry->actor = s->start_actor;
		__entry->count = s->start_seen;
		__entry->bad = s->start_bad;
		memcpy(__entry->ns, s->start_ns, sizeof(__entry->ns));
	),
	TP_printk("target=%u actor=%u count=%u bad=%u stamps=%s",
		  __entry->cpu, __entry->actor, __entry->count, __entry->bad,
		  __print_array(__entry->ns, ST_NR, sizeof(u64)))
);

#endif

/* This part must be outside protection */
#include <trace/define_trace.h>
