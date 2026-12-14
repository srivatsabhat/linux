// SPDX-License-Identifier: GPL-2.0-only
/*
 * Common SMP CPU bringup/teardown functions
 */
#include <linux/atomic.h>
#include <linux/cgroup.h>
#include <linux/completion.h>
#include <linux/cpu.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs_struct.h>
#include <linux/smp.h>
#include <linux/delay.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/mempolicy.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/seccomp.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/exec_state.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/percpu.h>
#include <linux/pid.h>
#include <linux/kthread.h>
#include <linux/smpboot.h>

#ifdef CONFIG_X86_64
#include <asm/processor.h>
#include <asm/segment.h>
#endif

#include "boot-kthread.h"
#include "boot-bulk.h"
#include "boot-prep.h"
#include "smpboot.h"

static bool idle_helpers_requested __initdata;

static int __init idle_helpers_setup(char *arg)
{
	int ret = arg ? kstrtobool(arg, &idle_helpers_requested) : -EINVAL;

#if !defined(CONFIG_GENERIC_SMP_IDLE_THREAD) || !defined(HAVE_CPUHP_BOOT_PREFETCH)
	if (!ret && idle_helpers_requested)
		pr_info("CPUHP idle helpers declined: unsupported kernel configuration\n");
#endif
	return ret;
}
early_param("cpuhp.idle_helpers", idle_helpers_setup);

#ifdef CONFIG_GENERIC_SMP_IDLE_THREAD
/*
 * For the hotplug case we keep the task structs around and reuse
 * them.
 */
static DEFINE_PER_CPU(struct task_struct *, idle_threads);

struct task_struct *idle_thread_get(unsigned int cpu)
{
	struct task_struct *tsk;

	/* Pairs with idle_init_from() for the target's completed fork. */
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
 * idle_init_from - Initialize the idle thread for a cpu
 * @cpu:	The cpu for which the idle thread should be initialized
 * @leader:	PID1 for a constructor thread, NULL for an ordinary idle fork
 *
 * Creates the thread if it does not exist.
 *
 * Return: 0 on success or a fork error.
 */
static int __init idle_init_from(unsigned int cpu, struct task_struct *leader)
{
	struct task_struct **slot = per_cpu_ptr(&idle_threads, cpu);
	struct task_struct *tsk;

	if (READ_ONCE(*slot))
		return leader ? -EALREADY : 0;

#ifdef HAVE_CPUHP_BOOT_PREFETCH
	if (leader)
		tsk = fork_idle_helper(cpu, leader);
	else if (boot_bulk_fork_target(cpu))
		tsk = boot_bulk_fork_idle(cpu);
	else
		tsk = fork_idle(cpu);
#else
	tsk = fork_idle(cpu);
#endif
	if (IS_ERR(tsk)) {
		pr_err("SMP: fork_idle() failed for CPU %u\n", cpu);
		return PTR_ERR(tsk);
	}
	/* Publish the idle task only after fork_idle() has initialized it. */
	smp_store_release(slot, tsk);
	return 0;
}

static int __init idle_init(unsigned int cpu)
{
	return idle_init_from(cpu, NULL);
}

#ifdef HAVE_CPUHP_BOOT_PREFETCH
static bool __init boot_idle_actor_ok(unsigned int cpu);

struct boot_idle_target {
	u64 start, end;
	unsigned int begin_order, end_order;
	enum { BOOT_IDLE_EMPTY, BOOT_IDLE_BUILDING, BOOT_IDLE_READY, BOOT_IDLE_TAKEN } state;
	unsigned int creator;
	bool via_helper;
};

struct boot_idle_helper {
	struct list_head node;
	struct task_struct *task;
	struct completion ready, exiting;
	int startup_error;
	bool bootstrap;
};

struct boot_idle_job {
	struct list_head node;
	struct completion done;
	struct boot_idle_wait *wait;
	unsigned int target, actor;
	int error;
};

static struct {
	struct boot_idle_target *targets;
	struct task_struct *coordinator;
	struct list_head helpers, jobs;
	unsigned int nr_helpers, available, growing, queued, outstanding;
	u64 first_kick, first_full;
	unsigned int filled, failures;
	atomic_t bad, requests, helper_failures, context_bad, publication_bad;
	atomic_t construction_order, growth_failures;
	bool finished, fallback, admitted, stopping;
} boot_idle __initdata;

static __initdata DEFINE_MUTEX(boot_idle_helpers_lock);
static __initdata DECLARE_WAIT_QUEUE_HEAD(boot_idle_helpers_wait);

static bool __init boot_idle_pinned(void)
{
	unsigned int bp = get_boot_cpu_id();

	return task_pid_nr(current) == 1 && raw_smp_processor_id() == bp &&
		current->nr_cpus_allowed == 1 && cpumask_test_cpu(bp, current->cpus_ptr);
}

static bool __init boot_idle_arch_ok(struct task_struct *leader)
{
	struct thread_struct *t = &current->thread, *l = &leader->thread;
	unsigned short ds, es;

	current_save_fsgs();
	savesegment(ds, ds);
	savesegment(es, es);
	return !t->fsindex && !t->gsindex && !t->fsbase && !t->gsbase &&
	       !l->fsindex && !l->gsindex && !l->fsbase && !l->gsbase &&
	       !t->io_bitmap && !l->io_bitmap && !t->iopl_emul && !l->iopl_emul &&
	       (current == leader || (ds == READ_ONCE(l->ds) && es == READ_ONCE(l->es))) &&
	       !memcmp(t->tls_array, l->tls_array, sizeof(t->tls_array));
}

/* The real PID1 thread must still have the audited, pre-exec context. */
static bool __init boot_idle_context_ok(struct task_struct *leader)
{
	struct task_struct *tsk = current;

	if (system_state != SYSTEM_SCHEDULING || tsk->group_leader != leader ||
	    leader->group_leader != leader || !is_global_init(leader) ||
	    !cpumask_equal(leader->cpus_ptr, cpumask_of(get_boot_cpu_id())) ||
	    ((tsk->flags ^ READ_ONCE(leader->flags)) & ~(PF_SUPERPRIV | PF_NPROC_EXCEEDED)) ||
	    (tsk->flags & (PF_KTHREAD | PF_EXITING | PF_MEMALLOC | PF_WQ_WORKER |
			   PF_USER_WORKER | PF_IO_WORKER | PF_IDLE)) ||
	    tsk->mm || leader->mm || tsk->active_mm != &init_mm ||
	    tsk->nsproxy != &init_nsproxy || tsk->nsproxy != leader->nsproxy ||
	    task_active_pid_ns(tsk) != &init_pid_ns ||
	    tsk->fs != leader->fs || tsk->fs != tsk->real_fs ||
	    leader->fs != leader->real_fs || tsk->files != leader->files ||
	    tsk->signal != leader->signal || tsk->sighand != leader->sighand ||
	    tsk->ptrace || leader->ptrace || tsk->ptracer_cred || leader->ptracer_cred ||
	    tsk->jobctl || leader->jobctl ||
	    rcu_access_pointer(tsk->real_parent) != rcu_access_pointer(leader->real_parent) ||
	    rcu_access_pointer(leader->parent) != &init_task ||
	    rcu_access_pointer(tsk->parent) != &init_task ||
	    !sigequalsets(&tsk->blocked, &leader->blocked) ||
	    !sigequalsets(&tsk->real_blocked, &leader->real_blocked) ||
	    seccomp_mode(&tsk->seccomp) != SECCOMP_MODE_DISABLED ||
	    seccomp_mode(&leader->seccomp) != SECCOMP_MODE_DISABLED ||
	    tsk->cred != tsk->real_cred || tsk->cred != leader->cred ||
	    leader->cred != leader->real_cred ||
	    rcu_access_pointer(tsk->exec_state) != rcu_access_pointer(leader->exec_state) ||
	    tsk->io_context || leader->io_context || tsk->personality != leader->personality ||
	    tsk->timer_slack_ns != leader->timer_slack_ns ||
	    tsk->atomic_flags != leader->atomic_flags ||
	    tsk->policy != SCHED_NORMAL || tsk->policy != leader->policy ||
	    tsk->normal_prio != leader->normal_prio || tsk->static_prio != leader->static_prio ||
	    tsk->rt_priority || leader->rt_priority || tsk->sched_reset_on_fork ||
	    leader->sched_reset_on_fork || tsk->sched_class != leader->sched_class ||
	    tsk->se.custom_slice != leader->se.custom_slice ||
	    tsk->se.load.weight != leader->se.load.weight ||
	    tsk->cpus_ptr != &tsk->cpus_mask || leader->cpus_ptr != &leader->cpus_mask ||
	    tsk->user_cpus_ptr || leader->user_cpus_ptr || tsk->migration_disabled ||
	    !boot_idle_arch_ok(leader))
		return false;
#ifdef CONFIG_X86_MCE
	if (tsk->mce_count || READ_ONCE(leader->mce_count))
		return false;
#endif
#ifdef CONFIG_KEYS
	/* CLONE_THREAD shares the complete cred only without a thread keyring. */
	if (current_cred()->thread_keyring)
		return false;
#endif
#ifdef CONFIG_CPUSETS
	if (!nodes_equal(tsk->mems_allowed, leader->mems_allowed))
		return false;
#endif
#ifdef CONFIG_NUMA
	if (!mpol_equal(tsk->mempolicy, leader->mempolicy))
		return false;
#endif
#ifdef CONFIG_PERF_EVENTS
	if (tsk->perf_event_ctxp || leader->perf_event_ctxp)
		return false;
#endif
#ifdef CONFIG_AUDIT
	if (!uid_eq(tsk->loginuid, leader->loginuid) || tsk->sessionid != leader->sessionid)
		return false;
#endif
#ifdef CONFIG_IO_URING
	if (tsk->io_uring || leader->io_uring || tsk->io_uring_restrict ||
	    leader->io_uring_restrict)
		return false;
#endif
#ifdef CONFIG_UCLAMP_TASK
	if (memcmp(tsk->uclamp_req, leader->uclamp_req, sizeof(tsk->uclamp_req)))
		return false;
#endif
#ifdef CONFIG_SCHED_CORE
	if (tsk->core_cookie || leader->core_cookie)
		return false;
#endif
#ifdef CONFIG_CGROUPS
	if (tsk->no_cgroup_migration != leader->no_cgroup_migration ||
	    tsk->frozen || leader->frozen)
		return false;
	scoped_guard(rcu) {
		if (task_css_set(tsk) != &init_css_set || task_css_set(leader) != &init_css_set)
			return false;
	}
#endif
#ifdef CONFIG_X86_USER_SHADOW_STACK
	if (tsk->thread.features || leader->thread.features)
		return false;
#endif
	return !task_sigpending(tsk) && !task_sigpending(leader);
}

static int __init boot_idle_construct(unsigned int cpu, struct task_struct *leader)
{
	struct boot_idle_target *t = &boot_idle.targets[cpu];
	int ret;

	if (WARN_ON_ONCE(cpu_online(cpu) || cpu_active(cpu) ||
			 READ_ONCE(per_cpu(idle_threads, cpu)) ||
			 cmpxchg(&t->state, BOOT_IDLE_EMPTY, BOOT_IDLE_BUILDING) !=
			 BOOT_IDLE_EMPTY)) {
		atomic_inc(&boot_idle.publication_bad);
		atomic_inc(&boot_idle.bad);
		return -EBUSY;
	}
	t->start = smp_boot_stamp();
	t->creator = raw_smp_processor_id();
	if (boot_idle.admitted)
		t->begin_order = atomic_inc_return(&boot_idle.construction_order);
	ret = idle_init_from(cpu, leader);
	if (boot_idle.admitted)
		t->end_order = atomic_inc_return(&boot_idle.construction_order);
	if (ret) {
		/* Return the unpublished slot to the post-join fallback. */
		smp_store_release(&t->state, BOOT_IDLE_EMPTY);
		return ret;
	}
	t->end = smp_boot_stamp();
	t->via_helper = !!leader;
	/* Publish READY only after the PID-zero fork and init_idle() completed. */
	smp_store_release(&t->state, BOOT_IDLE_READY);
	return 0;
}

static int __init boot_idle_helper_thread(void *arg);

/* Constructors are real PID1 threads and can in turn clone another one. */
static struct boot_idle_helper * __init boot_idle_spawn(bool bootstrap)
{
	struct boot_idle_helper *h;
	struct task_struct *task;
	int ret;

	h = kzalloc_obj(*h);
	if (!h)
		return ERR_PTR(-ENOMEM);
	init_completion(&h->ready);
	init_completion(&h->exiting);
	h->bootstrap = bootstrap;
	task = boot_idle_fork_thread(boot_idle.coordinator, boot_idle_helper_thread, h);
	if (IS_ERR(task)) {
		ret = PTR_ERR(task);
		kfree(h);
		return ERR_PTR(ret);
	}
	h->task = get_task_struct(task);
	scoped_guard(mutex, &boot_idle_helpers_lock) {
		list_add_tail(&h->node, &boot_idle.helpers);
		boot_idle.nr_helpers++;
		boot_idle.available++;
	}
	wake_up_new_task(task);
	return h;
}

static bool __init boot_idle_supply(void)
{
	bool grow;

	scoped_guard(mutex, &boot_idle_helpers_lock) {
		grow = !boot_idle.stopping &&
			boot_idle.queued > boot_idle.available + boot_idle.growing;
		boot_idle.growing += grow;
	}
	if (!grow)
		return false;
	if (IS_ERR(boot_idle_spawn(false)))
		atomic_inc(&boot_idle.growth_failures);
	scoped_guard(mutex, &boot_idle_helpers_lock)
		boot_idle.growing--;
	return true;
}

static int __init boot_idle_helper_thread(void *arg)
{
	struct boot_idle_helper *h = arg;
	struct task_struct *leader = boot_idle.coordinator;

	current->flags |= PF_NO_SETAFFINITY;
	if (h->bootstrap) {
		h->startup_error = boot_idle_context_ok(leader) ? 0 : -EPERM;
		complete(&h->ready);
	}
	for (;;) {
		struct boot_idle_job *job;
		unsigned int cpu;
		bool grew = false;
		int ret;

		wait_event_idle_exclusive(boot_idle_helpers_wait,
			READ_ONCE(boot_idle.queued) || READ_ONCE(boot_idle.stopping));
		scoped_guard(mutex, &boot_idle_helpers_lock) {
			job = list_first_entry_or_null(&boot_idle.jobs, struct boot_idle_job, node);
			if (job) {
				if (job->wait)
					job->wait->picked = smp_boot_stamp();
				list_del(&job->node);
				WRITE_ONCE(boot_idle.queued, boot_idle.queued - 1);
				boot_idle.available--;
			} else if (boot_idle.stopping) {
				goto exit;
			}
		}
		/* Another woken constructor can take the last job before we lock. */
		if (!job)
			continue;
		cpu = job->actor;
		ret = set_cpus_allowed_ptr(current, cpumask_of(cpu));
		if (!ret && (raw_smp_processor_id() != cpu || !cpu_active(cpu) ||
			     !cpumask_equal(current->cpus_ptr, cpumask_of(cpu)) ||
			     !boot_idle_context_ok(leader)))
			ret = -EXDEV;
		if (!ret) {
			/* Add supply only for jobs already posted by FULL actors. */
			grew = boot_idle_supply();
			if (grew && unlikely(!boot_idle_context_ok(leader)))
				ret = -EXDEV;
		}
		if (ret)
			atomic_inc(&boot_idle.context_bad);
		job->error = ret ?: boot_idle_construct(job->target, leader);
		/* Also catch demand that arrived while a fork was in progress. */
		if (!grew && !ret && READ_ONCE(boot_idle.queued))
			boot_idle_supply();
		scoped_guard(mutex, &boot_idle_helpers_lock) {
			boot_idle.available++;
			WRITE_ONCE(boot_idle.outstanding, boot_idle.outstanding - 1);
		}
		complete(&job->done);
		if (unlikely(READ_ONCE(boot_idle.stopping)))
			wake_up_all(&boot_idle_helpers_wait);
	}
exit:
	complete(&h->exiting);
	do_exit(0);
}

static void __init boot_idle_helpers_stop(void)
{
	struct boot_idle_helper *h, *next;

	scoped_guard(mutex, &boot_idle_helpers_lock) {
		if (!boot_idle.nr_helpers || boot_idle.stopping)
			return;
		WRITE_ONCE(boot_idle.stopping, true);
	}
	wake_up_all(&boot_idle_helpers_wait);
	/* The CPU writer has joined its actors; also close the pool itself. */
	wait_event(boot_idle_helpers_wait, !READ_ONCE(boot_idle.outstanding));
	/* Every growth reservation belongs to a dequeued, outstanding job. */
	WARN_ON_ONCE(boot_idle.growing || boot_idle.queued ||
		     boot_idle.available != boot_idle.nr_helpers);
	list_for_each_entry_safe(h, next, &boot_idle.helpers, node) {
		wait_for_completion(&h->exiting);
		/* The completion precedes do_exit(); also wait for the last switch. */
		while (!wait_task_inactive(h->task, TASK_DEAD))
			schedule_timeout_uninterruptible(1);
		put_task_struct(h->task);
		list_del(&h->node);
		kfree(h);
	}
	if (WARN_ON_ONCE(READ_ONCE(boot_idle.coordinator->signal->nr_threads) != 1))
		atomic_inc(&boot_idle.context_bad);
}

static void __init boot_idle_helpers_start(void)
{
	struct boot_idle_helper *h;
	int ret;

	if (!idle_helpers_requested)
		return;
	if (!boot_idle_context_ok(current) || current->signal->nr_threads != 1) {
		pr_info("CPUHP idle helpers declined: unsupported pre-exec PID1 context\n");
		return;
	}
	INIT_LIST_HEAD(&boot_idle.helpers);
	INIT_LIST_HEAD(&boot_idle.jobs);
	h = boot_idle_spawn(true);
	ret = PTR_ERR_OR_ZERO(h);
	if (!ret) {
		wait_for_completion(&h->ready);
		ret = h->startup_error;
	}
	if (ret) {
		boot_idle_helpers_stop();
		pr_info("CPUHP idle helpers declined: constructor startup failed (%d)\n", ret);
		return;
	}
	WRITE_ONCE(boot_idle.admitted, true);
	pr_info("CPUHP idle helpers admitted: demand-driven PID1 constructors\n");
}

bool __init boot_idle_helpers_enabled(void)
{
	return READ_ONCE(boot_idle.admitted) && !READ_ONCE(boot_idle.stopping);
}

static bool __init boot_idle_defer(void)
{
	if (IS_ENABLED(CONFIG_KGDB) || IS_ENABLED(CONFIG_PREEMPT_RT) ||
	    !cpuhp_elastic_requested() || setup_max_cpus <= 1 ||
	    num_online_cpus() != 1 || num_present_cpus() <= 1 || !boot_idle_pinned()) {
		if (idle_helpers_requested)
			pr_info("CPUHP idle helpers declined: requires elastic auto and single-CPU pre-exec PID1\n");
		return false;
	}

	boot_idle.targets = kvcalloc(nr_cpu_ids, sizeof(*boot_idle.targets), GFP_KERNEL);
	if (!boot_idle.targets) {
		if (idle_helpers_requested)
			pr_info("CPUHP idle helpers declined: target inventory unavailable\n");
		return false;
	}
	boot_idle.coordinator = current;
	boot_idle_helpers_start();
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
	/* A retained, initialized slot may be visible across the SMT writer gap. */
	if (cpu == get_boot_cpu_id() || smp_load_acquire(&t->state) >= BOOT_IDLE_READY)
		return 0;
	if (WARN_ON_ONCE(boot_idle.finished)) {
		atomic_inc(&boot_idle.bad);
		return -EINVAL;
	}

	ret = boot_idle_construct(cpu, NULL);
	if (ret)
		boot_idle.failures++;
	return ret;
}

/* The caller owns the job and keeps the CPU writer pinned until it returns. */
int __init boot_idle_prepare_helper(unsigned int cpu, unsigned int actor_cpu,
				    struct boot_idle_wait *wait)
{
	struct boot_idle_job job = { .target = cpu, .actor = actor_cpu, .wait = wait };
	int ret;

	if (!boot_idle_helpers_enabled())
		return -EOPNOTSUPP;
	atomic_inc(&boot_idle.requests);
	if (WARN_ON_ONCE(cpu >= nr_cpu_ids || !cpu_possible(cpu) ||
			 actor_cpu >= nr_cpu_ids || actor_cpu != raw_smp_processor_id() ||
			 !cpu_online(actor_cpu) || !cpu_active(actor_cpu) ||
			 !boot_idle_actor_ok(actor_cpu) || !cpuhp_elastic_active() ||
			 !cpumask_equal(current->cpus_ptr, cpumask_of(actor_cpu)) ||
			 irqs_disabled() || in_atomic())) {
		atomic_inc(&boot_idle.context_bad);
		ret = -EINVAL;
		goto failed;
	}
	might_sleep();
	init_completion(&job.done);
	scoped_guard(mutex, &boot_idle_helpers_lock) {
		if (boot_idle.stopping) {
			ret = -ESHUTDOWN;
			goto failed;
		}
		if (wait)
			wait->posted = smp_boot_stamp();
		list_add_tail(&job.node, &boot_idle.jobs);
		WRITE_ONCE(boot_idle.queued, boot_idle.queued + 1);
		WRITE_ONCE(boot_idle.outstanding, boot_idle.outstanding + 1);
	}
	wake_up(&boot_idle_helpers_wait);
	wait_for_completion(&job.done);
	ret = job.error;
	if (!ret)
		return 0;
failed:
	atomic_inc(&boot_idle.helper_failures);
	return ret;
}

void __init boot_idle_get_wait(unsigned int cpu, struct boot_idle_wait *wait)
{
	struct boot_idle_target *t = &boot_idle.targets[cpu];

	wait->begin = t->start;
	wait->end = t->end;
	wait->creator = t->start ? (int)t->creator : -1;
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

	boot_idle_helpers_stop();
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

/* Reduce successful full-fork intervals; no wall clock or queue depth needed. */
static unsigned int __init boot_idle_peak(void)
{
	unsigned int cpu, i, peak = 0, edges = atomic_read(&boot_idle.construction_order);
	s8 *delta;
	int active = 0;

	if (!edges)
		return 0;
	delta = kvcalloc(edges + 1, sizeof(*delta), GFP_KERNEL);
	if (!delta)
		return UINT_MAX;
	for_each_possible_cpu(cpu) {
		struct boot_idle_target *t = &boot_idle.targets[cpu];

		if (t->state < BOOT_IDLE_READY)
			continue;
		if (WARN_ON_ONCE(!t->begin_order || t->begin_order >= t->end_order ||
				 t->end_order > edges)) {
			peak = UINT_MAX;
			goto out;
		}
		delta[t->begin_order] = 1;
		delta[t->end_order] = -1;
	}
	for (i = 1; i <= edges; i++) {
		active += delta[i];
		peak = max_t(unsigned int, peak, active);
	}
out:
	kvfree(delta);
	return peak;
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

		if (t->state < BOOT_IDLE_READY)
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
		boot_idle.filled, boot_idle.failures + atomic_read(&boot_idle.helper_failures),
		atomic_read(&boot_idle.bad), overlap,
		kick, full, boot_idle.fallback, clock);
	if (idle_helpers_requested) {
		static cpumask_t creators __initdata;
		unsigned int helper = 0, bp = 0, boot_cpu = get_boot_cpu_id();
		unsigned int peak = boot_idle_peak();
		int requests = atomic_read(&boot_idle.requests);
		int failures = atomic_read(&boot_idle.helper_failures);

		for_each_possible_cpu(cpu) {
			struct boot_idle_target *t = &boot_idle.targets[cpu];

			if (t->state < BOOT_IDLE_READY)
				continue;
			cpumask_set_cpu(t->creator, &creators);
			helper += t->via_helper;
			bp += t->creator == boot_cpu;
		}
		if (WARN_ON_ONCE(requests != helper + failures || boot_idle.outstanding ||
				 boot_idle.queued || boot_idle.growing))
			atomic_inc(&boot_idle.publication_bad);
		pr_info("CPUHP idle helpers: version=1 admitted=%u constructors=%u pid1=%u helper=%u boot_cpu_targets=%u nonboot_targets=%u create_cpus=%u peak=%u peak_valid=%u requests=%d failures=%d growth_failures=%d context_bad=%d publish_bad=%d filled=%u fallback=%u\n",
			boot_idle.admitted, boot_idle.nr_helpers, prepared - helper, helper,
			bp, prepared - bp, cpumask_weight(&creators), peak == UINT_MAX ? 0 : peak,
			peak != UINT_MAX, requests, failures,
			atomic_read(&boot_idle.growth_failures),
			atomic_read(&boot_idle.context_bad), atomic_read(&boot_idle.publication_bad),
			boot_idle.filled, boot_idle.fallback);
	}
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

struct smpboot_catalogue {
	unsigned int count;
	struct smp_hotplug_thread *roles[] __counted_by(count);
};

int __init boot_owner_idle_prepare(unsigned int cpu)
{
	struct task_struct *idle;

#if defined(CONFIG_GENERIC_SMP_IDLE_THREAD) && defined(HAVE_CPUHP_BOOT_PREFETCH)
	struct boot_idle_target *targets = READ_ONCE(boot_idle.targets);

	/* Never look up a deferred idle task before its per-target publication. */
	if (targets && WARN_ON_ONCE(cmpxchg_acquire(&targets[cpu].state, BOOT_IDLE_READY,
						  BOOT_IDLE_TAKEN) != BOOT_IDLE_READY)) {
		atomic_inc(&boot_idle.publication_bad);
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

unsigned int __init smpboot_softirq_slot(const struct smpboot_catalogue *c)
{
	unsigned int i;

	for (i = 0; i < c->count; i++)
		if (c->roles[i] == &softirq_threads)
			return i + 1;
	return 0;
}

struct smpboot_catalogue *__init smpboot_snapshot_catalogue(unsigned int *roles)
{
	struct smpboot_catalogue *c;
	struct smp_hotplug_thread *ht;
	unsigned int i = 0, count;

	lockdep_assert(lockdep_is_cpus_write_held());
	guard(mutex)(&smpboot_threads_lock);
	count = list_count_nodes(&hotplug_threads);
	if (!count)
		return ERR_PTR(-ENOENT);
	c = kmalloc(struct_size(c, roles, count), GFP_KERNEL);
	if (!c)
		return ERR_PTR(-ENOMEM);
	c->count = count;
	list_for_each_entry(ht, &hotplug_threads, list) {
		if (!ht->boot_static || (ht->create && !ht->parallel_create)) {
			kfree(c);
			return ERR_PTR(-EOPNOTSUPP);
		}
		c->roles[i++] = ht;
	}
	*roles = c->count;
	return c;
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

#if defined(CONFIG_GENERIC_SMP_IDLE_THREAD) && defined(HAVE_CPUHP_BOOT_PREFETCH)
static bool __init boot_idle_actor_ok(unsigned int cpu)
{
	struct smpboot_thread_data *td;

	if (!kthread_is_per_cpu(current) || kthread_func(current) != smpboot_thread_fn)
		return false;
	td = kthread_data(current);
	return td && td->cpu == cpu && td->status == HP_THREAD_ACTIVE &&
		current == READ_ONCE(*per_cpu_ptr(td->ht->store, cpu)) &&
		!strcmp(td->ht->thread_comm, "cpuhp/%u");
}
#endif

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

#ifdef HAVE_CPUHP_BOOT_PREFETCH
bool smpboot_is_softirq_request(int (*fn)(void *), void *data, unsigned int cpu)
{
	struct smpboot_thread_data *td = data;

	return fn == smpboot_thread_fn && td && td->cpu == cpu && td->ht == &softirq_threads;
}
#endif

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
	if (key && key->wait)
		key->wait->park_begin = boot_wait_clock();
	ret = kthread_park(tsk);
	if (key && key->wait)
		key->wait->park_end = boot_wait_clock();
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
static int __init smpboot_prefetch_catalogue(unsigned int cpu, struct boot_prep_assets *a)
{
	const struct smpboot_catalogue *c = a->catalogue;
	struct boot_kthread_key key = { .target = cpu, .kind = BKT_SMPBOOT };
	unsigned int i;

	a->catalogue_preps++;
	for (i = 0; i < c->count; i++) {
		struct smp_hotplug_thread *ht = c->roles[i];
		struct smpboot_prefetch *p;

		if (!cpumask_test_cpu(cpu, ht->cpumask) || *per_cpu_ptr(ht->store, cpu))
			continue;
		key.slot++;
		if (a->softirq && ht == &softirq_threads)
			continue;
		p = kmalloc_node(sizeof(*p), GFP_KERNEL, cpu_to_node(cpu));
		if (!p)
			return -ENOMEM;
		p->ht = ht;
		p->slot = key.slot;
		key.wait = a->role_waits ? &a->role_waits[i] : NULL;
		boot_role_begin(key.wait, ht->thread_comm);
		p->tsk = smpboot_alloc_thread(ht, cpu, &key);
		boot_role_end(key.wait);
		if (IS_ERR(p->tsk)) {
			int ret = PTR_ERR(p->tsk);

			kfree(p);
			return ret;
		}
		list_add_tail(&p->list, &a->threads);
		a->nthreads++;
	}
	return 0;
}

int __init smpboot_prefetch_cpu(unsigned int cpu, struct boot_prep_assets *a)
{
	struct boot_kthread_key key = { .target = cpu, .kind = BKT_SMPBOOT };
	struct smpboot_prefetch *p, *next;
	struct smp_hotplug_thread *ht;
	int ret = 0;
	LIST_HEAD(todo);

	if (a->catalogue)
		return smpboot_prefetch_catalogue(cpu, a);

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

	if (a && a->catalogue) {
		const struct smpboot_catalogue *c = a->catalogue;
		unsigned int i, before = a->nhandoff_threads;

		/* One preparer owns this target. Only parallel-safe hooks were admitted. */
		a->catalogue_installs++;
		for (i = 0; i < c->count; i++) {
			if (a->softirq && c->roles[i] == &softirq_threads)
				continue;
			ret = __smpboot_create_thread(c->roles[i], cpu, a);
			if (ret)
				break;
		}
		a->installed_threads += a->nhandoff_threads - before;
		return ret;
	}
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

#ifdef HAVE_CPUHP_BOOT_PREFETCH
/* The boot writer pins the catalogue; the new child needs no registry mutex. */
static int __ref smpboot_install_softirq(struct boot_prep_assets *a, unsigned int cpu)
{
	struct boot_softirq *r = a->softirq;
	struct boot_kthread_key key = {
		.kind = BKT_TARGET_SOFTIRQ, .target = cpu, .slot = r->slot, .softirq = r,
		.wait = a->role_waits ? &a->role_waits[r->slot - 1] : NULL,
	};
	struct task_struct **store = per_cpu_ptr(softirq_threads.store, cpu);
	struct task_struct *tsk;

	if (*store || !boot_softirq_fork_enter(cpu, r))
		return -EPERM;
	boot_role_begin(key.wait, softirq_threads.thread_comm);
	tsk = smpboot_alloc_thread(&softirq_threads, cpu, &key);
	boot_role_end(key.wait);
	boot_softirq_fork_leave(cpu);
	if (IS_ERR(tsk))
		return PTR_ERR(tsk);
	if (task_pid_nr(tsk) != r->child_pid || !kthread_is_per_cpu(tsk) ||
	    !cpumask_equal(tsk->cpus_ptr, cpumask_of(cpu))) {
		smpboot_stop_unpublished(tsk);
		return -EXDEV;
	}
	/*
	 * Non-RT IRQ exit runs pending work inline; a process-context raise
	 * may have found NULL, just as a wake of the original parked task did
	 * nothing. Unpark below always wakes the initialized local thread;
	 * its first should_run() tests the live pending bits before sleeping.
	 */
	smp_store_release(store, tsk);
	r->published = true;
	return 0;
}
#endif

int smpboot_unpark_threads(unsigned int cpu)
{
	struct smp_hotplug_thread *cur;
	bool grouped = cpuhp_in_boot_cohort(cpu);
#ifdef HAVE_CPUHP_BOOT_PREFETCH
	struct boot_prep_assets *a = grouped ? cpuhp_target_softirq_assets(cpu) : NULL;

	if (unlikely(a)) {
		int ret = smpboot_install_softirq(a, cpu);

		/* Do not unpark any role until all roles exist. */
		if (ret) {
			a->softirq->error = ret;
			return ret;
		}
	}
#endif

	if (!grouped)
		mutex_lock(&smpboot_threads_lock);
	list_for_each_entry(cur, &hotplug_threads, list) {
		smpboot_unpark_thread(cur, cpu);
#ifdef HAVE_CPUHP_BOOT_PREFETCH
		if (unlikely(a) && cur == &softirq_threads)
			a->softirq->unparked = true;
#endif
	}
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
