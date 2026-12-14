/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _KERNEL_BOOT_PREP_H
#define _KERNEL_BOOT_PREP_H

#include <linux/init.h>
#include <linux/list.h>

void __init smp_boot_group_stamps(u64 native, u64 publish, u64 rows, u64 end);
void __init smp_boot_row_span(bool watchdog, u64 start, u64 end);

struct smpboot_catalogue;

struct boot_role_wait {
	const char *name;
	u64 begin, end, runtime;
	u64 clone_begin, clone_end, join_begin, join_end, park_begin, park_end;
	u64 stock_request, stock_locked, refill_begin, refill_end;
};

struct boot_idle_wait {
	u64 posted, picked, begin, end;
	int creator;
};

struct boot_softirq {
	unsigned int slot;
	int actor_cpu, actor_pid, child_pid, child_cpu, child_ppid, error;
	bool published, unparked;
};

struct boot_prep_assets {
	struct list_head threads;
	struct list_head buffers;
	struct list_head workers;
	void __percpu *csd;
	unsigned int nthreads, nbuffers, nworkers, ncsd;
	unsigned int nhandoff_threads, nhandoff_workers, nmiss_threads, nmiss_workers;
	const struct smpboot_catalogue *catalogue;
	struct boot_softirq *softirq;
	struct boot_role_wait *role_waits;
	unsigned int nr_smp_roles;
	unsigned int catalogue_preps, catalogue_installs, installed_threads;
	unsigned int attach_groups, attached_workers, scalar_groups;
	bool tag_kthreads, audit_kthread_handoff, writer_pinned_roles;
};

#if defined(CONFIG_HOTPLUG_PARALLEL) && defined(CONFIG_X86_64) && \
	defined(CONFIG_HOTPLUG_CPU) && defined(CONFIG_HOTPLUG_CORE_SYNC_FULL)
#define HAVE_CPUHP_BOOT_PREFETCH
struct smpboot_catalogue *__init smpboot_snapshot_catalogue(unsigned int *roles);
u64 boot_wait_clock(void);
void __init boot_role_begin(struct boot_role_wait *r, const char *name);
void __init boot_role_end(struct boot_role_wait *r);
bool __init boot_elastic_fork_enter(unsigned int cpu);
void __init boot_elastic_fork_leave(unsigned int cpu);
bool __init boot_softirq_fork_enter(unsigned int cpu, struct boot_softirq *r);
void __init boot_softirq_fork_leave(unsigned int cpu);
bool boot_kthread_elastic_mode(void);
bool __init boot_kthprio_start(void);
void __init boot_kthprio_focus(unsigned int cpu);
void __init boot_kthprio_stop(void);
struct boot_prep_assets *cpuhp_boot_assets(unsigned int cpu);
struct boot_prep_assets *cpuhp_target_softirq_assets(unsigned int cpu);
bool cpuhp_target_softirq_actor(unsigned int cpu, const struct boot_softirq *r);
bool cpuhp_boot_wd_guard(unsigned int cpu);
void __init workqueue_boot_cohort_unadmit(unsigned int cpu);
int __init smpboot_prefetch_cpu(unsigned int cpu, struct boot_prep_assets *a);
void __init smpboot_discard_prefetch(struct boot_prep_assets *a);
int __init wq_prefetch_cpu(unsigned int cpu, struct boot_prep_assets *a);
void __init wq_discard_prefetch(struct boot_prep_assets *a);
void __init smpcfd_prefetch_cpu(unsigned int cpu, struct boot_prep_assets *a);
void __init smpcfd_discard_prefetch(struct boot_prep_assets *a);
#ifdef CONFIG_RING_BUFFER
unsigned long __init trace_rb_prefetch_pages(struct hlist_node *node);
void __init trace_rb_prefetch_cpu(unsigned int cpu, struct hlist_node *node, unsigned long pages,
				 struct boot_prep_assets *a);
void __init trace_rb_discard_prefetch(struct boot_prep_assets *a);
#endif
#else
static inline u64 boot_wait_clock(void) { return 0; }
static inline struct boot_prep_assets *cpuhp_boot_assets(unsigned int cpu) { return NULL; }
static inline bool cpuhp_boot_wd_guard(unsigned int cpu) { return false; }
#endif
#endif
