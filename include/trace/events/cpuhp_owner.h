/* SPDX-License-Identifier: GPL-2.0-only */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM cpuhp_owner

#ifndef _TRACE_CPUHP_OWNER_H
enum cpuhp_owner_role {
	CPUHP_OWNER_COORDINATOR = 1,
	CPUHP_OWNER_WORKER,
	CPUHP_OWNER_AP,
	CPUHP_OWNER_SINK,
};

enum cpuhp_owner_edge {
	CPUHP_OWNER_EPOCH = 1,
	CPUHP_OWNER_ELIGIBLE,
	CPUHP_OWNER_QUEUE,
	CPUHP_OWNER_ENTER,
	CPUHP_OWNER_CLAIM,
	CPUHP_OWNER_STAGE,
	CPUHP_OWNER_STAGED,
	CPUHP_OWNER_PREPARE,
	CPUHP_OWNER_PREPARED,
	CPUHP_OWNER_BIND,
	CPUHP_OWNER_ARM,
	CPUHP_OWNER_KICK,
	CPUHP_OWNER_RETURN,
	CPUHP_OWNER_FULL,
	CPUHP_OWNER_FAILURE,
	CPUHP_OWNER_EMPTY,
	CPUHP_OWNER_EXIT,
	CPUHP_OWNER_UNDO,
	CPUHP_OWNER_DRAIN,
	CPUHP_OWNER_CANCEL,
};

enum cpuhp_owner_reason {
	CPUHP_OWNER_NONE,
	CPUHP_OWNER_FIRST_SMT,
	CPUHP_OWNER_PRIMARY,
	CPUHP_OWNER_PRIMARY_FULL,
	CPUHP_OWNER_OWN_CORE,
	CPUHP_OWNER_LOCAL_NODE,
	CPUHP_OWNER_STEAL,
	CPUHP_OWNER_NO_READY,
	CPUHP_OWNER_IDLE_FAILED,
	CPUHP_OWNER_PREPARE_FAILED,
	CPUHP_OWNER_RESOURCE_FAILED,
	CPUHP_OWNER_BIND_FAILED,
	CPUHP_OWNER_ARCH_FAILED,
	CPUHP_OWNER_AP_FAILED,
	CPUHP_OWNER_EARLY_DROP,
};

enum cpuhp_kthread_ahead_edge {
	CPUHP_AHEAD_BUILD = 1,
	CPUHP_AHEAD_READY,
	CPUHP_AHEAD_NEED,
	CPUHP_AHEAD_ADOPT,
	CPUHP_AHEAD_DEMAND,
	CPUHP_AHEAD_DROP,
};

enum cpuhp_wave_edge {
	CPUHP_WAVE_ELIGIBLE = 1,
	CPUHP_WAVE_IDLE_READY,
	CPUHP_WAVE_BUNDLE_READY,
	CPUHP_WAVE_RUNNABLE,
	CPUHP_WAVE_CLAIM,
	CPUHP_WAVE_KICK,
	CPUHP_WAVE_FULL,
	CPUHP_WAVE_PREPARE_BEGIN,
	CPUHP_WAVE_BIND_END,
};
#endif

#if !defined(_TRACE_CPUHP_OWNER_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_CPUHP_OWNER_H

#include <linux/tracepoint.h>

/*
 * Version 1: seq is actor-local; depth is exact at ELIGIBLE/CLAIM.
 * ready counts ELIGIBLE minus CLAIM/CANCEL, or is UINT_MAX if disabled.
 */
TRACE_EVENT(cpuhp_owner,
	TP_PROTO(unsigned int epoch, unsigned int actor, unsigned int owner,
		 unsigned int target, unsigned int role, unsigned int edge,
		 unsigned int reason, unsigned int shard, unsigned int depth,
		 unsigned int ready, unsigned int seq, int result),
	TP_ARGS(epoch, actor, owner, target, role, edge, reason, shard, depth, ready, seq, result),
	TP_STRUCT__entry(
		__field(unsigned int, epoch)
		__field(unsigned int, actor)
		__field(unsigned int, owner)
		__field(unsigned int, target)
		__field(unsigned int, role)
		__field(unsigned int, edge)
		__field(unsigned int, reason)
		__field(unsigned int, shard)
		__field(unsigned int, depth)
		__field(unsigned int, ready)
		__field(unsigned int, seq)
		__field(int, result)
	),
	TP_fast_assign(
		__entry->epoch = epoch;
		__entry->actor = actor;
		__entry->owner = owner;
		__entry->target = target;
		__entry->role = role;
		__entry->edge = edge;
		__entry->reason = reason;
		__entry->shard = shard;
		__entry->depth = depth;
		__entry->ready = ready;
		__entry->seq = seq;
		__entry->result = result;
	),
	TP_printk("version=1 epoch=%u actor=%u owner=%u target=%u role=%u edge=%u reason=%u shard=%u depth=%u ready=%u seq=%u result=%d",
		  __entry->epoch, __entry->actor, __entry->owner, __entry->target,
		  __entry->role, __entry->edge, __entry->reason, __entry->shard,
		  __entry->depth, __entry->ready, __entry->seq, __entry->result)
);

TRACE_EVENT(cpuhp_kthread_ahead,
	TP_PROTO(unsigned int epoch, unsigned int target, unsigned int edge,
		 unsigned int producer_cpu, int producer_pid, unsigned int threads,
		 unsigned int workers, unsigned int before_claim),
	TP_ARGS(epoch, target, edge, producer_cpu, producer_pid, threads, workers, before_claim),
	TP_STRUCT__entry(
		__field(unsigned int, epoch)
		__field(unsigned int, target)
		__field(unsigned int, edge)
		__field(unsigned int, producer_cpu)
		__field(int, producer_pid)
		__field(unsigned int, threads)
		__field(unsigned int, workers)
		__field(unsigned int, before_claim)
	),
	TP_fast_assign(
		__entry->epoch = epoch;
		__entry->target = target;
		__entry->edge = edge;
		__entry->producer_cpu = producer_cpu;
		__entry->producer_pid = producer_pid;
		__entry->threads = threads;
		__entry->workers = workers;
		__entry->before_claim = before_claim;
	),
	TP_printk("version=1 epoch=%u target=%u edge=%u producer_cpu=%u producer_pid=%d threads=%u workers=%u before_claim=%u",
		  __entry->epoch, __entry->target, __entry->edge, __entry->producer_cpu,
		  __entry->producer_pid, __entry->threads, __entry->workers, __entry->before_claim)
);

/* Original boot-clock reading at the transition, not the merged trace timestamp. */
TRACE_EVENT(cpuhp_wave_target,
	TP_PROTO(unsigned int target, unsigned int edge, u64 stamp),
	TP_ARGS(target, edge, stamp),
	TP_STRUCT__entry(
		__field(unsigned int, target)
		__field(unsigned int, edge)
		__field(u64, stamp)
	),
	TP_fast_assign(
		__entry->target = target;
		__entry->edge = edge;
		__entry->stamp = stamp;
	),
	TP_printk("target=%u edge=%u stamp_ns=%llu", __entry->target, __entry->edge, __entry->stamp)
);

#endif /* _TRACE_CPUHP_OWNER_H */

#include <trace/define_trace.h>
