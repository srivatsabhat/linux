/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _KERNEL_BOOT_RCU_H
#define _KERNEL_BOOT_RCU_H

#include "boot-prep.h"

enum boot_rcu_edge {
	BR_BEGIN, BR_ROOT_WANT, BR_ROOT_LOCK, BR_ROOT_DONE,
	BR_LEAF_WANT, BR_LEAF_LOCK, BR_LEAF_DONE,
	BR_MUTEX_WANT, BR_MUTEX_LOCK, BR_MUTEX_DONE,
	BR_NOCB_BEGIN, BR_GP_WANT, BR_GP_LOCK, BR_GP_DONE, BR_NOCB_END,
	BR_END, BR_COUNT,
};
enum boot_rcu_path { BR_INACTIVE, BR_REUSE, BR_LOCKED_REUSE, BR_SETUP };
enum boot_rcu_worker_id { BR_BOOST, BR_EXP, BR_NOCB_GP, BR_NOCB_CB, BR_WORKERS };

struct boot_fork_observation {
	u64 queued, picked, child;
	u64 direct_begin;
	int direct_cpu_plus_one;
};

struct boot_rcu_worker {
	u64 begin, returned, end;
	struct boot_fork_observation fork;
	int error;
};

struct boot_rcu_cost {
	u64 at[BR_COUNT];
	struct boot_rcu_worker work[BR_WORKERS];
	int leaf, group;
	enum boot_rcu_path path;
};

static inline void boot_rcu_mark(struct boot_rcu_cost *c, enum boot_rcu_edge edge)
{
	if (c)
		c->at[edge] = boot_wait_clock();
}

#ifdef HAVE_CPUHP_BOOT_PREFETCH
bool __init boot_rcu_exp_stage_bound(unsigned int cpu, unsigned int target);
struct boot_rcu_cost *boot_rcu_slot(unsigned int cpu);
struct task_struct *boot_rcu_create(struct boot_rcu_worker *w, int (*fn)(void *),
				    void *data, const char *fmt, ...) __printf(4, 5);
struct kthread_worker *boot_rcu_create_worker(unsigned int target, struct boot_rcu_worker *w,
					      const char *fmt, ...) __printf(3, 4);
#else
static inline struct boot_rcu_cost *boot_rcu_slot(unsigned int cpu) { return NULL; }
#define boot_rcu_create(w, fn, data, fmt, ...) \
	((void)(w), kthread_create(fn, data, fmt, ##__VA_ARGS__))
#define boot_rcu_create_worker(target, w, fmt, ...) \
	((void)(target), (void)(w), \
	 kthread_create_worker_on_node(0, NUMA_NO_NODE, fmt, ##__VA_ARGS__))
#endif

#endif
