// SPDX-License-Identifier: GPL-2.0-only
/*
 * Common SMP CPU bringup/teardown functions
 */
#include <linux/atomic.h>
#include <linux/cpu.h>
#include <linux/err.h>
#include <linux/smp.h>
#include <linux/delay.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/percpu.h>
#include <linux/pid.h>
#include <linux/kthread.h>
#include <linux/smpboot.h>

#include "boot-kthread.h"
#include "boot-prep.h"
#include "smpboot.h"

#ifdef CONFIG_GENERIC_SMP_IDLE_THREAD
/*
 * For the hotplug case we keep the task structs around and reuse
 * them.
 */
static DEFINE_PER_CPU(struct task_struct *, idle_threads);

struct task_struct *idle_thread_get(unsigned int cpu)
{
	struct task_struct *tsk;

	/* Pairs with idle_init() for the target's completed fork. */
	tsk = smp_load_acquire(per_cpu_ptr(&idle_threads, cpu));
	if (!tsk)
		return ERR_PTR(-ENOMEM);
	return tsk;
}

void __init idle_thread_set_boot_cpu(void)
{
	per_cpu(idle_threads, smp_processor_id()) = current;
}

/**
 * idle_init - Initialize the idle thread for a cpu
 * @cpu:	The cpu for which the idle thread should be initialized
 *
 * Creates the thread if it does not exist.
 *
 * Return: 0 on success or a fork error.
 */
static int __init idle_init(unsigned int cpu)
{
	struct task_struct **slot = per_cpu_ptr(&idle_threads, cpu);
	struct task_struct *tsk;

	if (*slot)
		return 0;

	tsk = fork_idle(cpu);
	if (IS_ERR(tsk)) {
		pr_err("SMP: fork_idle() failed for CPU %u\n", cpu);
		return PTR_ERR(tsk);
	}
	/* Publish the idle task only after fork_idle() has initialized it. */
	smp_store_release(slot, tsk);
	return 0;
}

#ifdef HAVE_CPUHP_BOOT_PREFETCH
struct boot_idle_target {
	u64 start, end;
	enum { BOOT_IDLE_EMPTY, BOOT_IDLE_READY, BOOT_IDLE_TAKEN } state;
};

static struct {
	struct boot_idle_target *targets;
	struct task_struct *coordinator;
	u64 first_kick, first_full;
	unsigned int filled, failures;
	atomic_t bad;
	bool finished, fallback;
} boot_idle __initdata;

static bool __init boot_idle_pinned(void)
{
	unsigned int bp = get_boot_cpu_id();

	return task_pid_nr(current) == 1 && raw_smp_processor_id() == bp &&
		current->nr_cpus_allowed == 1 && cpumask_test_cpu(bp, current->cpus_ptr);
}

static bool __init boot_idle_defer(void)
{
	if (IS_ENABLED(CONFIG_KGDB) || IS_ENABLED(CONFIG_PREEMPT_RT) ||
	    !cpuhp_elastic_requested() || setup_max_cpus <= 1 ||
	    num_online_cpus() != 1 || num_present_cpus() <= 1 || !boot_idle_pinned())
		return false;

	boot_idle.targets = kvcalloc(nr_cpu_ids, sizeof(*boot_idle.targets), GFP_KERNEL);
	if (!boot_idle.targets)
		return false;
	boot_idle.coordinator = current;
	return true;
}

/* The PID1 coordinator must succeed here before releasing a launch target. */
int __init boot_idle_prepare_cpu(unsigned int cpu)
{
	struct boot_idle_target *t;
	int ret;

	if (WARN_ON_ONCE(cpu >= nr_cpu_ids || !cpu_possible(cpu))) {
		atomic_inc(&boot_idle.bad);
		return -EINVAL;
	}
	if (!boot_idle.targets)
		return PTR_ERR_OR_ZERO(idle_thread_get(cpu));
	if (WARN_ON_ONCE(current != boot_idle.coordinator || !boot_idle_pinned())) {
		atomic_inc(&boot_idle.bad);
		return -EINVAL;
	}

	t = &boot_idle.targets[cpu];
	if (cpu == get_boot_cpu_id() || READ_ONCE(t->state) != BOOT_IDLE_EMPTY)
		return 0;
	if (WARN_ON_ONCE(boot_idle.finished)) {
		atomic_inc(&boot_idle.bad);
		return -EINVAL;
	}

	t->start = smp_boot_stamp();
	ret = idle_init(cpu);
	if (ret) {
		boot_idle.failures++;
		return ret;
	}
	t->end = smp_boot_stamp();
	/* Publish the completed fork before the owner can look up its idle task. */
	smp_store_release(&t->state, BOOT_IDLE_READY);
	return 0;
}

void __init boot_idle_finish(void)
{
	unsigned int cpu;

	if (!boot_idle.targets || boot_idle.finished)
		return;
	if (WARN_ON_ONCE(current != boot_idle.coordinator || !boot_idle_pinned())) {
		atomic_inc(&boot_idle.bad);
		return;
	}

	boot_idle.finished = true;
	for_each_possible_cpu(cpu) {
		if (cpu == get_boot_cpu_id() || per_cpu(idle_threads, cpu))
			continue;
		if (idle_init(cpu))
			boot_idle.failures++;
		else
			boot_idle.filled++;
	}
}

void __init boot_idle_fallback(void)
{
	if (!boot_idle.targets)
		return;
	boot_idle.fallback = true;
	boot_idle_finish();
}

void __init boot_idle_launch_stamps(u64 first_kick, u64 first_full)
{
	if (!boot_idle.targets)
		return;
	boot_idle.first_kick = first_kick;
	boot_idle.first_full = first_full;
}

/* All owners are joined before smp_init() reports and frees this episode. */
void __init boot_idle_report(const char *clock)
{
	unsigned int cpu, prepared = 0, consumed = 0, overlap = 0;
	u64 kick = boot_idle.first_kick, full = boot_idle.first_full;

	if (!boot_idle.targets)
		return;
	for_each_possible_cpu(cpu) {
		struct boot_idle_target *t = &boot_idle.targets[cpu];

		if (t->state == BOOT_IDLE_EMPTY)
			continue;
		prepared++;
		if (t->state != BOOT_IDLE_TAKEN)
			continue;
		consumed++;
		if (kick && kick < full && t->start && t->start < t->end &&
		    t->start < full && kick < t->end)
			overlap++;
	}
	pr_info("CPUHP idle pipeline: version=1 deferred=1 pid=%d possible=%u prepared=%u consumed=%u filled=%u failures=%u bad=%d overlap=%u first_kick_ns=%llu first_full_ns=%llu fallback=%u clock=%s\n",
		task_pid_nr(boot_idle.coordinator), num_possible_cpus() - 1, prepared, consumed,
		boot_idle.filled, boot_idle.failures, atomic_read(&boot_idle.bad), overlap,
		kick, full, boot_idle.fallback, clock);
	kvfree(boot_idle.targets);
	boot_idle.targets = NULL;
}
#endif

/**
 * idle_threads_init - Initialize idle threads or defer them to the boot coordinator
 */
void __init idle_threads_init(void)
{
	unsigned int cpu, boot_cpu = smp_processor_id();

#ifdef HAVE_CPUHP_BOOT_PREFETCH
	if (boot_idle_defer())
		return;
#endif

	for_each_possible_cpu(cpu) {
		if (cpu != boot_cpu)
			idle_init(cpu);
	}
}
#endif

static LIST_HEAD(hotplug_threads);
static DEFINE_MUTEX(smpboot_threads_lock);

int __init boot_owner_idle_prepare(unsigned int cpu)
{
	struct task_struct *idle;

#if defined(CONFIG_GENERIC_SMP_IDLE_THREAD) && defined(HAVE_CPUHP_BOOT_PREFETCH)
	struct boot_idle_target *targets = READ_ONCE(boot_idle.targets);

	/* Never look up a deferred idle task before its per-target publication. */
	if (targets && WARN_ON_ONCE(cmpxchg_acquire(&targets[cpu].state, BOOT_IDLE_READY,
						  BOOT_IDLE_TAKEN) != BOOT_IDLE_READY)) {
		atomic_inc(&boot_idle.bad);
		return -EINVAL;
	}
#endif

	idle = idle_thread_get(cpu);
	return IS_ERR(idle) ? PTR_ERR(idle) : 0;
}

#ifdef HAVE_CPUHP_BOOT_PREFETCH
static unsigned long smpboot_catalogue_generation;

static void smpboot_catalogue_bump_generation(void)
{
	smpboot_catalogue_generation++;
}

static bool __init smpboot_catalogue_ok(bool require_boot_static)
{
	struct smp_hotplug_thread *ht;

	guard(mutex)(&smpboot_threads_lock);
	list_for_each_entry(ht, &hotplug_threads, list) {
		if (ht->create && !ht->helper_create)
			return false;
		if (require_boot_static && !ht->boot_static)
			return false;
	}
	return true;
}

bool __init smpboot_ctrlprep_supported(void)
{
	lockdep_assert_cpus_held();
	return smpboot_catalogue_ok(false);
}

/*
 * The coordinator keeps CPU maps pinned and joins all bundle constructors
 * before the first SMT writer drop. Only private, parked threads backed
 * by permanent providers may survive the gap. The registry can still gain
 * entries in the gap. Reacquire the writer before accessing the catalogue
 * again or adopting/discarding the threads.
 */
bool __init smpboot_elastic_catalogue_ok(void)
{
	if (system_state != SYSTEM_SCHEDULING)
		return false;
	lockdep_assert(lockdep_is_cpus_write_held());
	return smpboot_catalogue_ok(true);
}

unsigned long __init smpboot_elastic_generation(void)
{
	lockdep_assert(lockdep_is_cpus_write_held());
	return smpboot_catalogue_generation;
}
#else
static inline void smpboot_catalogue_bump_generation(void) { }
#endif

struct smpboot_thread_data {
	unsigned int			cpu;
	unsigned int			status;
	struct smp_hotplug_thread	*ht;
};

enum {
	HP_THREAD_NONE = 0,
	HP_THREAD_ACTIVE,
	HP_THREAD_PARKED,
};

/**
 * smpboot_thread_fn - percpu hotplug thread loop function
 * @data:	thread data pointer
 *
 * Checks for thread stop and park conditions. Calls the necessary
 * setup, cleanup, park and unpark functions for the registered
 * thread.
 *
 * Returns 1 when the thread should exit, 0 otherwise.
 */
static int smpboot_thread_fn(void *data)
{
	struct smpboot_thread_data *td = data;
	struct smp_hotplug_thread *ht = td->ht;

	while (1) {
		set_current_state(TASK_INTERRUPTIBLE);
		preempt_disable();
		if (kthread_should_stop()) {
			__set_current_state(TASK_RUNNING);
			preempt_enable();
			/* cleanup must mirror setup */
			if (ht->cleanup && td->status != HP_THREAD_NONE)
				ht->cleanup(td->cpu, cpu_online(td->cpu));
			kfree(td);
			return 0;
		}

		if (kthread_should_park()) {
			__set_current_state(TASK_RUNNING);
			preempt_enable();
			if (ht->park && td->status == HP_THREAD_ACTIVE) {
				BUG_ON(td->cpu != smp_processor_id());
				ht->park(td->cpu);
				td->status = HP_THREAD_PARKED;
			}
			kthread_parkme();
			/* We might have been woken for stop */
			continue;
		}

		BUG_ON(td->cpu != smp_processor_id());

		/* Check for state change setup */
		switch (td->status) {
		case HP_THREAD_NONE:
			__set_current_state(TASK_RUNNING);
			preempt_enable();
			if (ht->setup)
				ht->setup(td->cpu);
			td->status = HP_THREAD_ACTIVE;
			continue;

		case HP_THREAD_PARKED:
			__set_current_state(TASK_RUNNING);
			preempt_enable();
			if (ht->unpark)
				ht->unpark(td->cpu);
			td->status = HP_THREAD_ACTIVE;
			continue;
		}

		if (!ht->thread_should_run(td->cpu)) {
			preempt_enable_no_resched();
			schedule();
		} else {
			__set_current_state(TASK_RUNNING);
			preempt_enable();
			ht->thread_fn(td->cpu);
		}
	}
}

static void smpboot_stop_unpublished(struct task_struct *tsk)
{
	struct smpboot_thread_data *td = kthread_data(tsk);

	/* No need to rebind to the offline target just to exit. */
	kthread_set_per_cpu(tsk, -1);
	/*
	 * After parking, kthread() has passed its initial stop test.
	 * Unparking it for stop enters smpboot_thread_fn(), which frees td
	 * without calling ->cleanup. Only a stop before that test skips
	 * threadfn altogether and leaves td for us.
	 */
	if (kthread_stop_put(tsk) == -EINTR)
		kfree(td);
}

static struct task_struct *
smpboot_alloc_thread(struct smp_hotplug_thread *ht, unsigned int cpu,
		     const struct boot_kthread_key *key)
{
	struct smpboot_thread_data *td;
	struct task_struct *tsk;
	int ret;

	td = kzalloc_node(sizeof(*td), GFP_KERNEL, cpu_to_node(cpu));
	if (!td)
		return ERR_PTR(-ENOMEM);
	td->cpu = cpu;
	td->ht = ht;

	tsk = boot_kthread_create_on_cpu(key, smpboot_thread_fn, td, cpu, ht->thread_comm);
	if (IS_ERR(tsk)) {
		kfree(td);
		return tsk;
	}
	kthread_set_per_cpu(tsk, cpu);
	/*
	 * Park the thread so that it could start right on the CPU
	 * when it is available.
	 */
	get_task_struct(tsk);
	boot_kthread_mark(key, BKT_PARK_BEGIN, task_pid_nr(tsk), 0);
	ret = kthread_park(tsk);
	boot_kthread_mark(key, BKT_PARK_END, task_pid_nr(tsk), ret);
	if (ret) {
		smpboot_stop_unpublished(tsk);
		return ERR_PTR(ret);
	}
	return tsk;
}

struct smpboot_prefetch {
	struct list_head		list;
	struct smp_hotplug_thread	*ht;
	struct task_struct		*tsk;
	unsigned int			slot;
};

#ifdef HAVE_CPUHP_BOOT_PREFETCH
int __init smpboot_prefetch_cpu(unsigned int cpu, struct boot_prep_assets *a)
{
	struct boot_kthread_key key = { .target = cpu, .kind = BKT_SMPBOOT };
	struct smpboot_prefetch *p, *next;
	struct smp_hotplug_thread *ht;
	int ret = 0;
	LIST_HEAD(todo);

	/*
	 * Snapshot the missing registrations, not the tasks. The BP's CPU
	 * writer pins each ht (unregistration takes cpus_read_lock()) and
	 * excludes other publishers for this CPU. All ahead producers are
	 * joined before the writer is released. Only an admitted permanent
	 * catalogue can retain the private bundles across the first SMT
	 * writer drop. Other modes take the registry lock to snapshot roles.
	 * Neither path holds the registry mutex while creating threads.
	 */
	if (!a->writer_pinned_roles)
		mutex_lock(&smpboot_threads_lock);
	list_for_each_entry(ht, &hotplug_threads, list) {
		if (!cpumask_test_cpu(cpu, ht->cpumask) || *per_cpu_ptr(ht->store, cpu))
			continue;
		p = kmalloc_node(sizeof(*p), GFP_NOWAIT, cpu_to_node(cpu));
		if (!p) {
			ret = -ENOMEM;
			break;
		}
		p->ht = ht;
		list_add_tail(&p->list, &todo);
	}
	if (!a->writer_pinned_roles)
		mutex_unlock(&smpboot_threads_lock);

	list_for_each_entry_safe(p, next, &todo, list) {
		p->slot = ++key.slot;
		p->tsk = smpboot_alloc_thread(p->ht, cpu, a->tag_kthreads ? &key : NULL);
		if (IS_ERR(p->tsk)) {
			if (!ret)
				ret = PTR_ERR(p->tsk);
			list_del(&p->list);
			kfree(p);
			continue;
		}
		list_move_tail(&p->list, &a->threads);
		a->nthreads++;
	}
	return ret;
}

void __init smpboot_discard_prefetch(struct boot_prep_assets *a)
{
	struct smpboot_prefetch *p, *next;

	list_for_each_entry_safe(p, next, &a->threads, list) {
		list_del(&p->list);
		smpboot_stop_unpublished(p->tsk);
		kfree(p);
	}
}
#endif

static struct task_struct *
smpboot_take_prefetch(struct boot_prep_assets *a, struct smp_hotplug_thread *ht,
		      unsigned int *slot)
{
	struct smpboot_prefetch *p;

	list_for_each_entry(p, &a->threads, list) {
		struct task_struct *tsk = p->tsk;

		if (p->ht != ht)
			continue;
		list_del(&p->list);
		*slot = p->slot;
		kfree(p);
		return tsk;
	}
	return NULL;
}

static int
__smpboot_create_thread(struct smp_hotplug_thread *ht, unsigned int cpu,
			struct boot_prep_assets *a)
{
	struct task_struct *tsk;
	unsigned int slot = 0;

	if (!cpumask_test_cpu(cpu, ht->cpumask) || *per_cpu_ptr(ht->store, cpu))
		return 0;

	tsk = a ? smpboot_take_prefetch(a, ht, &slot) : NULL;
	if (!tsk) {
		if (a && a->audit_kthread_handoff)
			a->nmiss_threads++;
		tsk = smpboot_alloc_thread(ht, cpu, NULL);
		if (IS_ERR(tsk))
			return PTR_ERR(tsk);
	}
	*per_cpu_ptr(ht->store, cpu) = tsk;
	if (a && a->audit_kthread_handoff && slot) {
		a->nhandoff_threads++;
		trace_cpuhp_kthread_take(cpu, BKT_SMPBOOT, slot, task_pid_nr(tsk));
	}
	if (ht->create) {
		/*
		 * Make sure that the task has actually scheduled out
		 * into park position, before calling the create
		 * callback. At least the migration thread callback
		 * requires that the task is off the runqueue.
		 */
		if (!wait_task_inactive(tsk, TASK_PARKED))
			WARN_ON(1);
		else
			ht->create(cpu);
	}
	return 0;
}

int smpboot_create_threads(unsigned int cpu)
{
	struct boot_prep_assets *a = cpuhp_boot_assets(cpu);
	struct smp_hotplug_thread *cur;
	int ret = 0;

	mutex_lock(&smpboot_threads_lock);
	list_for_each_entry(cur, &hotplug_threads, list) {
		ret = __smpboot_create_thread(cur, cpu, a);
		if (ret)
			break;
	}
	mutex_unlock(&smpboot_threads_lock);
	return ret;
}

static void smpboot_unpark_thread(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	struct task_struct *tsk;

	if (!cpumask_test_cpu(cpu, ht->cpumask))
		return;
	tsk = *per_cpu_ptr(ht->store, cpu);
	if (!ht->selfparking)
		kthread_unpark(tsk);
}

int smpboot_unpark_threads(unsigned int cpu)
{
	struct smp_hotplug_thread *cur;
	bool grouped = cpuhp_in_boot_cohort(cpu);

	if (!grouped)
		mutex_lock(&smpboot_threads_lock);
	list_for_each_entry(cur, &hotplug_threads, list)
		smpboot_unpark_thread(cur, cpu);
	if (!grouped)
		mutex_unlock(&smpboot_threads_lock);
	return 0;
}

static void smpboot_park_thread(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	struct task_struct *tsk;

	if (!cpumask_test_cpu(cpu, ht->cpumask))
		return;
	tsk = *per_cpu_ptr(ht->store, cpu);
	if (tsk && !ht->selfparking)
		kthread_park(tsk);
}

int smpboot_park_threads(unsigned int cpu)
{
	struct smp_hotplug_thread *cur;

	mutex_lock(&smpboot_threads_lock);
	list_for_each_entry_reverse(cur, &hotplug_threads, list)
		smpboot_park_thread(cur, cpu);
	mutex_unlock(&smpboot_threads_lock);
	return 0;
}

static void smpboot_destroy_threads(struct smp_hotplug_thread *ht)
{
	unsigned int cpu;

	/* We need to destroy also the parked threads of offline cpus */
	for_each_cpu_and(cpu, cpu_possible_mask, ht->cpumask) {
		struct task_struct *tsk = *per_cpu_ptr(ht->store, cpu);

		if (tsk) {
			kthread_stop_put(tsk);
			*per_cpu_ptr(ht->store, cpu) = NULL;
		}
	}
}

/**
 * smpboot_register_percpu_thread - Register a per_cpu thread related
 * 					    to hotplug
 * @plug_thread:	Hotplug thread descriptor
 *
 * Creates and starts threads on the online CPUs in the descriptor's mask.
 * A NULL mask selects all possible CPUs.
 *
 * Return: 0 on success, -EBUSY for overlapping masks sharing the same store,
 * or a thread creation error.
 */
int smpboot_register_percpu_thread(struct smp_hotplug_thread *plug_thread)
{
	struct smp_hotplug_thread *ht;
	unsigned int cpu;
	int ret;

	if (!plug_thread->cpumask)
		plug_thread->cpumask = cpu_possible_mask;

	guard(cpus_read_lock)();
	guard(mutex)(&smpboot_threads_lock);
	list_for_each_entry(ht, &hotplug_threads, list) {
		if (ht->store != plug_thread->store)
			continue;
		if (WARN_ON_ONCE(cpumask_intersects(ht->cpumask, plug_thread->cpumask)))
			return -EBUSY;
	}

	for_each_online_cpu(cpu) {
		ret = __smpboot_create_thread(plug_thread, cpu, NULL);
		if (ret) {
			smpboot_destroy_threads(plug_thread);
			return ret;
		}
		smpboot_unpark_thread(plug_thread, cpu);
	}
	list_add(&plug_thread->list, &hotplug_threads);
	smpboot_catalogue_bump_generation();
	return 0;
}
EXPORT_SYMBOL_GPL(smpboot_register_percpu_thread);

/**
 * smpboot_unregister_percpu_thread - Unregister a per_cpu thread related to hotplug
 * @plug_thread:	Hotplug thread descriptor
 *
 * Stops all threads associated with this descriptor, including offline CPUs.
 * Boot-static descriptors must not be unregistered.
 */
void smpboot_unregister_percpu_thread(struct smp_hotplug_thread *plug_thread)
{
	if (WARN_ON_ONCE(plug_thread->boot_static))
		return;

	cpus_read_lock();
	mutex_lock(&smpboot_threads_lock);
	list_del(&plug_thread->list);
	smpboot_catalogue_bump_generation();
	smpboot_destroy_threads(plug_thread);
	mutex_unlock(&smpboot_threads_lock);
	cpus_read_unlock();
}
EXPORT_SYMBOL_GPL(smpboot_unregister_percpu_thread);
