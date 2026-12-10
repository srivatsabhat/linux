/* SPDX-License-Identifier: GPL-2.0-only */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM boot_kthread_creators

#include <linux/types.h>

#ifndef _BOOT_KTHREAD_CREATORS_TYPES_H
#define _BOOT_KTHREAD_CREATORS_TYPES_H

enum boot_creator_pool_edge {
	BCP_BEGIN = 1, BCP_CLOSE, BCP_DRAINED, BCP_END, BCP_REJECT,
};

enum boot_creator_task_edge {
	BCT_READY = 1, BCT_ASSIGN, BCT_BOUND, BCT_STOP,
};

enum boot_creator_request_edge {
	BCR_QUEUE = 1, BCR_PICK, BCR_FORK, BCR_CHILD, BCR_READY, BCR_DONE,
	BCR_PROBE, BCR_CANCEL,
};

enum boot_creator_supply_edge {
	BCS_START = 1, BCS_PULL, BCS_RETURN, BCS_STOP, BCS_DRAINED,
};

struct boot_creator_request_trace {
	unsigned int target, kind, slot, issuer_cpu, creator;
	int creator_cpu, node;
	pid_t issuer_pid, creator_pid, creator_parent;
};

struct boot_creator_pool_trace {
	unsigned int nr, placed, pending, inflight, active, peak;
	unsigned int submitted, completed, failed, cancelled, remote;
};

struct boot_creator_supply_trace {
	unsigned int nr, running, inflight, calls, progress, inline_forks, steals, errors;
	unsigned long generation;
};

#endif

#if !defined(_TRACE_BOOT_KTHREAD_CREATORS_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_BOOT_KTHREAD_CREATORS_H

#include <linux/sched.h>
#include <linux/tracepoint.h>

TRACE_EVENT(boot_kthread_pool,

	TP_PROTO(unsigned int edge, const struct boot_creator_pool_trace *pool,
		 int ret),

	TP_ARGS(edge, pool, ret),

	TP_STRUCT__entry(
		__field(unsigned int, edge)
		__field_struct(struct boot_creator_pool_trace, pool)
		__field(int, ret)
	),

	TP_fast_assign(
		__entry->edge = edge;
		__entry->pool = *pool;
		__entry->ret = ret;
	),

	TP_printk("edge=%u nr=%u placed=%u pending=%u inflight=%u active=%u peak=%u submitted=%u completed=%u failed=%u cancelled=%u remote=%u ret=%d",
		  __entry->edge, __entry->pool.nr, __entry->pool.placed,
		  __entry->pool.pending, __entry->pool.inflight,
		  __entry->pool.active, __entry->pool.peak,
		  __entry->pool.submitted, __entry->pool.completed,
		  __entry->pool.failed, __entry->pool.cancelled,
		  __entry->pool.remote, __entry->ret)
);

TRACE_EVENT(boot_kthread_creator,

	TP_PROTO(unsigned int edge, unsigned int slot, struct task_struct *task,
		 unsigned int requested_cpu, unsigned int requests,
		 unsigned int remote, int ret),

	TP_ARGS(edge, slot, task, requested_cpu, requests, remote, ret),

	TP_STRUCT__entry(
		__field(unsigned int, edge)
		__field(unsigned int, slot)
		__field(pid_t, pid)
		__field(pid_t, parent)
		__field(int, cpu)
		__field(unsigned int, requested_cpu)
		__field(unsigned int, requests)
		__field(unsigned int, remote)
		__field(int, ret)
	),

	TP_fast_assign(
		__entry->edge = edge;
		__entry->slot = slot;
		__entry->pid = task_pid_nr(task);
		__entry->parent = task_ppid_nr(task);
		__entry->cpu = task_cpu(task);
		__entry->requested_cpu = requested_cpu;
		__entry->requests = requests;
		__entry->remote = remote;
		__entry->ret = ret;
	),

	TP_printk("edge=%u slot=%u pid=%d parent=%d cpu=%d requested_cpu=%u requests=%u remote=%u ret=%d",
		  __entry->edge, __entry->slot, __entry->pid, __entry->parent,
		  __entry->cpu, __entry->requested_cpu, __entry->requests,
		  __entry->remote, __entry->ret)
);

TRACE_EVENT(boot_kthread_request,

	TP_PROTO(const struct boot_creator_request_trace *request,
		 unsigned int edge, int child, int child_parent, int hint,
		 bool affinity_ok, int ret),

	TP_ARGS(request, edge, child, child_parent, hint, affinity_ok, ret),

	TP_STRUCT__entry(
		__field_struct(struct boot_creator_request_trace, request)
		__field(unsigned int, edge)
		__field(pid_t, actor)
		__field(int, actor_cpu)
		__field(int, child)
		__field(int, child_parent)
		__field(int, hint)
		__field(bool, affinity_ok)
		__field(int, ret)
	),

	TP_fast_assign(
		__entry->request = *request;
		__entry->edge = edge;
		__entry->actor = task_pid_nr(current);
		__entry->actor_cpu = raw_smp_processor_id();
		__entry->child = child;
		__entry->child_parent = child_parent;
		__entry->hint = hint;
		__entry->affinity_ok = affinity_ok;
		__entry->ret = ret;
	),

	TP_printk("target=%u kind=%u slot=%u edge=%u issuer=%d issuer_cpu=%u creator=%u creator_pid=%d creator_cpu=%d creator_parent=%d actor=%d actor_cpu=%d child=%d child_parent=%d node=%d hint=%d affinity_ok=%u ret=%d",
		  __entry->request.target, __entry->request.kind,
		  __entry->request.slot, __entry->edge,
		  __entry->request.issuer_pid, __entry->request.issuer_cpu,
		  __entry->request.creator, __entry->request.creator_pid,
		  __entry->request.creator_cpu, __entry->request.creator_parent,
		  __entry->actor, __entry->actor_cpu, __entry->child,
		  __entry->child_parent, __entry->request.node, __entry->hint,
		  __entry->affinity_ok, __entry->ret)
);

TRACE_EVENT(boot_kthread_reassign,

	TP_PROTO(const struct boot_creator_request_trace *request,
		 unsigned int old_creator, pid_t old_pid),

	TP_ARGS(request, old_creator, old_pid),

	TP_STRUCT__entry(
		__field_struct(struct boot_creator_request_trace, request)
		__field(unsigned int, old_creator)
		__field(pid_t, old_pid)
	),

	TP_fast_assign(
		__entry->request = *request;
		__entry->old_creator = old_creator;
		__entry->old_pid = old_pid;
	),

	TP_printk("version=1 target=%u kind=%u slot=%u issuer=%d old_creator=%u old_pid=%d creator=%u creator_pid=%d creator_cpu=%d creator_parent=%d",
		  __entry->request.target, __entry->request.kind, __entry->request.slot,
		  __entry->request.issuer_pid, __entry->old_creator, __entry->old_pid,
		  __entry->request.creator, __entry->request.creator_pid,
		  __entry->request.creator_cpu, __entry->request.creator_parent)
);

TRACE_EVENT(boot_kthread_supply,

	TP_PROTO(unsigned int edge, const struct boot_creator_supply_trace *supply,
		 unsigned int slot, int ret),

	TP_ARGS(edge, supply, slot, ret),

	TP_STRUCT__entry(
		__field(unsigned int, edge)
		__field_struct(struct boot_creator_supply_trace, supply)
		__field(unsigned int, slot)
		__field(pid_t, actor)
		__field(int, actor_cpu)
		__field(int, ret)
	),

	TP_fast_assign(
		__entry->edge = edge;
		__entry->supply = *supply;
		__entry->slot = slot;
		__entry->actor = task_pid_nr(current);
		__entry->actor_cpu = raw_smp_processor_id();
		__entry->ret = ret;
	),

	TP_printk("version=1 edge=%u slot=%u actor=%d actor_cpu=%d nr=%u running=%u inflight=%u calls=%u progress=%u inline=%u steals=%u errors=%u generation=%lu ret=%d",
		  __entry->edge, __entry->slot, __entry->actor, __entry->actor_cpu,
		  __entry->supply.nr, __entry->supply.running, __entry->supply.inflight,
		  __entry->supply.calls, __entry->supply.progress,
		  __entry->supply.inline_forks, __entry->supply.steals,
		  __entry->supply.errors, __entry->supply.generation, __entry->ret)
);

#endif /* _TRACE_BOOT_KTHREAD_CREATORS_H */

#include <trace/define_trace.h>
