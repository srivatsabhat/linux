/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _KERNEL_BOOT_BULK_H
#define _KERNEL_BOOT_BULK_H

#include <linux/errno.h>
#include <linux/init.h>
#include <linux/sched/task.h>

#include "boot-prep.h"

#if defined(HAVE_CPUHP_BOOT_PREFETCH) && defined(CONFIG_GENERIC_SMP_IDLE_THREAD)
#define HAVE_BOOT_BULK_FORK
/* Boot coordinator, before seed and after all fork issuers and children drain. */
int __init boot_bulk_fork_begin(const struct cpumask *intended);
void __init boot_bulk_fork_end(void);

bool boot_bulk_fork_active(void);
bool boot_bulk_fork_target(unsigned int cpu);
struct task_struct * __init boot_bulk_fork_idle(int cpu);
pid_t kernel_thread_boot(int (*fn)(void *), void *arg, const char *name,
			 unsigned long flags, unsigned int cpu, struct boot_role_wait *wait);
pid_t kernel_thread_boot_softirq(int (*fn)(void *), void *arg, const char *name,
				 unsigned long flags, unsigned int cpu, struct boot_role_wait *wait,
				 const struct cpumask *affinity);
void boot_bulk_fork_direct_count(unsigned int count);
#else
static inline int boot_bulk_fork_begin(const struct cpumask *intended)
{
	return -EOPNOTSUPP;
}

static inline void boot_bulk_fork_end(void) { }

static inline bool boot_bulk_fork_active(void)
{
	return false;
}

static inline bool boot_bulk_fork_target(unsigned int cpu)
{
	return false;
}

static inline struct task_struct *boot_bulk_fork_idle(int cpu)
{
	return fork_idle(cpu);
}

static inline void boot_bulk_fork_direct_count(unsigned int count) { }
#endif
#endif
