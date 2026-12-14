/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _KERNEL_BOOT_KTHREAD_H
#define _KERNEL_BOOT_KTHREAD_H

#include <linux/kthread.h>
#include <trace/events/cpuhp.h>

enum boot_kthread_kind { BKT_SMPBOOT = 1, BKT_WORKQUEUE, BKT_RCU_EXP, BKT_TARGET_SOFTIRQ };
enum boot_kthread_edge {
	BKT_ENQUEUE = 1, BKT_DEQUEUE, BKT_CLONED, BKT_CHILD, BKT_CREATED,
	BKT_BIND_BEGIN, BKT_BIND_END, BKT_PARK_BEGIN, BKT_PARK_END,
};

/* A boot stage owns one slot per request; no shared ticket or pointer ID. */
struct boot_kthread_key {
	unsigned int target, kind, slot;
	struct boot_role_wait *wait;
	struct boot_softirq *softirq;
};

static inline void boot_kthread_mark(const struct boot_kthread_key *key,
				     enum boot_kthread_edge edge, int child, int ret)
{
	if (key && key->kind)
		trace_cpuhp_kthread(key->target, key->kind, key->slot, edge, child, ret);
}

__printf(5, 6)
struct task_struct *boot_kthread_create_on_node(const struct boot_kthread_key *key,
						int (*fn)(void *), void *data, int node,
						const char namefmt[], ...);
struct task_struct *boot_kthread_create_on_cpu(const struct boot_kthread_key *key,
					       int (*fn)(void *), void *data,
					       unsigned int cpu, const char namefmt[]);
void boot_kthread_bind_mask(struct task_struct *p, const struct cpumask *mask,
			    const struct boot_kthread_key *key);

#endif
