// SPDX-License-Identifier: GPL-2.0-only
/* Kernel thread helper functions.
 *   Copyright (C) 2004 IBM Corporation, Rusty Russell.
 *   Copyright (C) 2009 Red Hat, Inc.
 *
 * Normal creation is done via kthreadd for a clean environment even when
 * invoked from userspace. Private boot creators are seeded by kthreadd and
 * preserve that environment and real parent; ordinary creation stays FIFO.
 */
#include <uapi/linux/sched/types.h>
#include <linux/mm.h>
#include <linux/mmu_context.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/kthread.h>
#include <linux/cpu.h>
#include <linux/cpuhotplug.h>
#include <linux/completion.h>
#include <linux/err.h>
#include <linux/cgroup.h>
#include <linux/cpuset.h>
#include <linux/unistd.h>
#include <linux/file.h>
#include <linux/export.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/freezer.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>
#include <linux/numa.h>
#include <linux/sched/isolation.h>
#include <linux/cred.h>
#include <linux/pid_namespace.h>
#include <trace/events/sched.h>

#include "boot-bulk.h"
#include "boot-kthread.h"
#include "boot-prep.h"
#include "boot-rcu.h"
#include "smpboot.h"

#define CREATE_TRACE_POINTS
#include <trace/events/boot_kthread_creators.h>
#undef CREATE_TRACE_POINTS

static DEFINE_SPINLOCK(kthread_create_lock);
static LIST_HEAD(kthread_create_list);
struct task_struct *kthreadd_task;

static LIST_HEAD(kthread_affinity_list);
static DEFINE_MUTEX(kthread_affinity_lock);

struct boot_kthread_creator;

struct kthread_create_info
{
	/* Information passed to kthread() from kthreadd. */
	char *full_name;
	int (*threadfn)(void *data);
	void *data;
	int node;
	struct boot_kthread_key boot_key;
	struct boot_kthread_creator *creator;
	struct boot_creator_request_trace creator_trace;
	bool supply_request;
	bool bulk_direct;
	bool rcu_direct;
#ifdef HAVE_CPUHP_BOOT_PREFETCH
	/* Request-owned until completion, including killable-wait cancellation. */
	struct boot_fork_observation observed;
#endif

	/* Result passed back to kthread_create() from kthreadd. */
	struct task_struct *result;
	struct completion *done;

	struct list_head list;
};

#ifdef HAVE_CPUHP_BOOT_PREFETCH
struct kthprio_slot {
	struct kthread_create_info *only;
	unsigned int count;
};

struct kthprio_queue {
	unsigned int target, focuses, queued, dequeued, expedited, ordinary;
	struct kthprio_slot slots[];
};

/* Accessed only under kthread_create_lock. The normal list owns each request. */
static struct kthprio_queue *boot_queue __read_mostly;

bool __init boot_kthprio_start(void)
{
	struct kthread_create_info *create;
	struct kthprio_queue *q;

	q = kvzalloc(struct_size(q, slots, nr_cpu_ids), GFP_KERNEL);
	if (!q)
		return false;

	guard(spinlock)(&kthread_create_lock);
	/* No staging request has been submitted yet. Respect queued ordinary work. */
	list_for_each_entry(create, &kthread_create_list, list)
		q->ordinary++;
	boot_queue = q;
	return true;
}

void __init boot_kthprio_focus(unsigned int cpu)
{
	guard(spinlock)(&kthread_create_lock);
	boot_queue->target = cpu;
	boot_queue->focuses++;
	trace_cpuhp_kthprio(cpu, 0, 0, 0, boot_queue->focuses);
}

void __init boot_kthprio_stop(void)
{
	struct kthprio_queue *q;

	scoped_guard(spinlock, &kthread_create_lock) {
		q = boot_queue;
		boot_queue = NULL;
	}
	pr_info("CPUHP kthprio: focuses=%u queued=%u dequeued=%u expedited=%u pending=%u\n",
		q->focuses, q->queued, q->dequeued, q->expedited, q->queued - q->dequeued);
	kvfree(q);
}

static void kthprio_enqueue(struct kthread_create_info *create)
{
	struct kthprio_queue *q = boot_queue;
	struct kthprio_slot *s;

	if (likely(!q))
		return;
	if (!create->boot_key.kind) {
		q->ordinary++;
		return;
	}
	s = &q->slots[create->boot_key.target];
	/* Overlapping requests for one target (e.g. cancellation) stay FIFO. */
	s->only = s->count++ ? NULL : create;
	q->queued++;
}

static struct kthread_create_info *kthprio_pick(struct kthread_create_info *head)
{
	struct kthprio_queue *q = boot_queue;
	struct kthread_create_info *create = head;
	struct kthprio_slot *s;

	if (likely(!q))
		return head;
	if (!q->ordinary) {
		struct kthread_create_info *preferred = q->slots[q->target].only;

		if (preferred && preferred != head) {
			create = preferred;
			q->expedited++;
			trace_cpuhp_kthprio(q->target, create->boot_key.kind,
					    create->boot_key.slot, head->boot_key.target,
					    q->focuses);
		}
	}
	if (!create->boot_key.kind) {
		q->ordinary--;
		return create;
	}
	s = &q->slots[create->boot_key.target];
	s->only = NULL;
	s->count--;
	q->dequeued++;
	return create;
}
#else
static inline void kthprio_enqueue(struct kthread_create_info *create) { }
static inline struct kthread_create_info *kthprio_pick(struct kthread_create_info *head)
{
	return head;
}
#endif

struct kthread {
	unsigned long flags;
	unsigned int cpu;
	unsigned int node;
	int started;
	int result;
	int (*threadfn)(void *);
	void *data;
	struct completion parked;
	struct completion exited;
#ifdef CONFIG_BLK_CGROUP
	struct cgroup_subsys_state *blkcg_css;
#endif
	/* To store the full name if task comm is truncated. */
	char *full_name;
	struct task_struct *task;
	struct list_head affinity_node;
	struct cpumask *preferred_affinity;
};

enum KTHREAD_BITS {
	KTHREAD_IS_PER_CPU = 0,
	KTHREAD_SHOULD_STOP,
	KTHREAD_SHOULD_PARK,
	KTHREAD_BOOT_CREATOR,
	KTHREAD_BOOT_ELASTIC,
	KTHREAD_BOOT_SOFTIRQ,
};

static inline struct kthread *to_kthread(struct task_struct *k)
{
	WARN_ON(!(k->flags & PF_KTHREAD));
	return k->worker_private;
}

static void create_kthread(struct kthread_create_info *create);
static void kthread_create_failed(struct kthread_create_info *create, int error);

/* Inert until the owner epoch admits the pool; zero preserves the old FIFO. */
#define BOOT_KTHREAD_CREATORS_MAX 8

static unsigned int boot_creators_nr __ro_after_init;
static bool boot_creators_invalid __ro_after_init;
static bool boot_creators_auto __ro_after_init;

static int __init boot_creators_setup(char *arg)
{
	unsigned int nr = 0;
	int ret;

	boot_creators_auto = arg && !strcmp(arg, "auto");
	ret = boot_creators_auto ? 0 : (arg ? kstrtouint(arg, 0, &nr) : -EINVAL);
	boot_creators_invalid = ret || nr > BOOT_KTHREAD_CREATORS_MAX;
	boot_creators_nr = boot_creators_invalid ? 0 : nr;
	return boot_creators_invalid ? -EINVAL : 0;
}
early_param("cpuhp.boot_creators", boot_creators_setup);

bool boot_kthread_creators_requested(void)
{
	return boot_creators_nr || boot_creators_auto || boot_creators_invalid;
}

#ifdef HAVE_CPUHP_BOOT_PREFETCH
bool __init cpuhp_elastic_requested(void)
{
	return boot_creators_auto && !boot_creators_invalid;
}

bool boot_kthread_elastic_mode(void)
{
	return boot_creators_auto;
}

struct boot_kthread_pool {
	struct boot_creator_pool_trace stats;
	struct boot_creator_supply_trace supply;
	cpumask_var_t child_affinity;
	cpumask_var_t placed;
	unsigned int boot_cpu, cursor;
	unsigned long idle_mask, demand_mask;
	bool (*pull)(void *data);
	void *pull_data;
	bool supply_stopping, supply_hint;
	struct boot_kthread_creator *creators;
	wait_queue_head_t drained;
	atomic_t fork_active, fork_peak;
};

struct boot_creator_direct {
	spinlock_t lock;
	struct completion drained;
	struct completion rcu_drained;
	unsigned int submitted, inflight, failed, cancelled;
	unsigned int rcu_inflight, rcu_forked, rcu_ready, rcu_failed, rcu_cancelled;
};

struct boot_kthread_creator {
	struct boot_kthread_pool *pool;
	struct task_struct *task;
	struct list_head pending;
	struct completion ready;
	unsigned int id, cpu, bound_cpu, inflight, active, requests, remote;
	unsigned long supply_seen;
	bool supplying, supply_again;
	int error;
	int saved_fork_node;
	struct boot_creator_direct direct;
};

/* Publication and legacy queues/counters are protected by kthread_create_lock. */
static struct boot_kthread_pool *boot_creators __read_mostly;
static bool boot_rcu_exp_direct __ro_after_init;
static atomic_t boot_rcu_exp_requests = ATOMIC_INIT(0);

static int __init boot_rcu_exp_setup(char *arg)
{
	return arg ? kstrtobool(arg, &boot_rcu_exp_direct) : -EINVAL;
}
early_param("cpuhp.rcu_exp_direct", boot_rcu_exp_setup);

static bool boot_supply_ready(struct boot_kthread_creator *creator)
{
	struct boot_kthread_pool *pool = creator->pool;

	return pool->pull && !pool->demand_mask && !creator->error &&
		(creator->supply_again || pool->supply_hint);
}

/* Transfer one coalesced work hint, never a generation-wide empty-pull fanout. */
static struct task_struct *boot_supply_next(struct boot_kthread_pool *pool)
{
	unsigned long idle = pool->idle_mask;
	unsigned int id;

	if (!pool->pull || pool->demand_mask)
		return NULL;
	for_each_set_bit(id, &idle, pool->stats.nr) {
		struct boot_kthread_creator *creator = &pool->creators[id];

		if (!boot_supply_ready(creator))
			continue;
		if (!creator->supply_again) {
			pool->supply_hint = false;
			creator->supply_again = true;
		}
		__clear_bit(id, &pool->idle_mask);
		return get_task_struct(creator->task);
	}
	return NULL;
}

static void boot_creator_wake(struct task_struct *task)
{
	if (task) {
		wake_up_process(task);
		put_task_struct(task);
	}
}

static void boot_creator_drained(struct boot_kthread_pool *pool)
{
	if ((!pool->stats.inflight && !pool->stats.active) ||
	    (pool->supply_stopping && !pool->supply.running && !pool->supply.inflight))
		wake_up_all(&pool->drained);
}

static bool boot_creator_creds_ok(void)
{
	const struct cred *a = current_cred(), *b = get_task_cred(kthreadd_task);
	bool same;

	same = current->cred == current->real_cred &&
		uid_eq(a->uid, b->uid) && uid_eq(a->euid, b->euid) &&
		uid_eq(a->suid, b->suid) && uid_eq(a->fsuid, b->fsuid) &&
		gid_eq(a->gid, b->gid) && gid_eq(a->egid, b->egid) &&
		gid_eq(a->sgid, b->sgid) && gid_eq(a->fsgid, b->fsgid) &&
		a->user_ns == b->user_ns && a->group_info == b->group_info &&
		a->securebits == b->securebits &&
		cap_isidentical(a->cap_inheritable, b->cap_inheritable) &&
		cap_isidentical(a->cap_permitted, b->cap_permitted) &&
		cap_isidentical(a->cap_effective, b->cap_effective) &&
		cap_isidentical(a->cap_bset, b->cap_bset) &&
		cap_isidentical(a->cap_ambient, b->cap_ambient);
#ifdef CONFIG_KEYS
	same = same && a->session_keyring == b->session_keyring &&
		a->process_keyring == b->process_keyring &&
		a->thread_keyring == b->thread_keyring &&
		a->request_key_auth == b->request_key_auth;
#endif
	put_cred(b);
	return same;
}

static bool boot_creator_context_ok(bool bound_parent)
{
	struct sighand_struct *sighand;
	bool same;

	if (!(current->flags & PF_KTHREAD) || current->mm ||
	    rcu_access_pointer(current->real_parent) != kthreadd_task ||
	    rcu_access_pointer(current->parent) != kthreadd_task ||
	    current->group_leader != current ||
	    current->exit_signal != SIGCHLD || current->signal->nr_threads != 1 ||
	    (current->signal->flags & SIGNAL_UNKILLABLE) || current->signal->autoreap ||
	    current->fs != kthreadd_task->fs || current->files != kthreadd_task->files ||
	    current->nsproxy != kthreadd_task->nsproxy ||
	    task_active_pid_ns(current) != &init_pid_ns ||
	    !(current->flags & PF_NOFREEZE) ||
	    (current->flags & (PF_WQ_WORKER | PF_USER_WORKER)) ||
	    !boot_creator_creds_ok())
		return false;
	/*
	 * Only current changes its own sighand pointer. Each creator is
	 * a separate SIGCHLD group leader, never CLONE_THREAD.
	 */
	sighand = rcu_dereference_protected(current->sighand, true);
	scoped_guard(spinlock_irqsave, &sighand->siglock)
		same = sighand->action[SIGCHLD - 1].sa.sa_handler == SIG_IGN;
#ifdef CONFIG_CGROUPS
	scoped_guard(rcu)
		same = same && (current->no_cgroup_migration ||
				(bound_parent && (current->flags & PF_NO_SETAFFINITY))) &&
			task_css_set(current) == task_css_set(kthreadd_task);
#endif
#ifdef CONFIG_CPUSETS
	same = same && nodes_equal(current->mems_allowed, kthreadd_task->mems_allowed);
#endif
#ifdef CONFIG_NUMA
	/* A non-default daemon policy needs a separate inheritance audit. */
	same = same && !current->mempolicy && !kthreadd_task->mempolicy;
#endif
	return same;
}

static int boot_creator_child_context(struct boot_kthread_creator *creator, int node)
{
	struct boot_kthread_pool *pool = creator->pool;
	int hint = IS_ENABLED(CONFIG_NUMA) ? node : NUMA_NO_NODE;
	int ret;

	if (!boot_creator_context_ok(false) || to_kthread(current)->node != hint ||
	    (current->flags & PF_NO_SETAFFINITY))
		return -EPERM;
	/* Do not publish a child with its private creator's singleton affinity. */
	ret = set_cpus_allowed_ptr(current, pool->child_affinity);
	if (!ret && !cpumask_equal(current->cpus_ptr, pool->child_affinity))
		ret = -EXDEV;
	return ret;
}

static bool __init boot_actor_enter(unsigned int cpu, enum KTHREAD_BITS bit)
{
	struct boot_kthread_pool *pool = READ_ONCE(boot_creators);
	struct boot_kthread_creator *c;

	if (WARN_ON_ONCE(!pool || !boot_creators_auto || cpu != raw_smp_processor_id() ||
			 cpu >= nr_cpu_ids || (bit == KTHREAD_BOOT_ELASTIC && !cpu_active(cpu)) ||
			 !kthread_is_per_cpu(current) ||
			 !cpumask_equal(current->cpus_ptr, cpumask_of(cpu)) ||
			 !boot_creator_context_ok(true))) {
		if (pool) {
			scoped_guard(spinlock, &kthread_create_lock)
				pool->supply.errors++;
		}
		return false;
	}
	c = &pool->creators[cpu];
	if (!c->task) {
		if (boot_bulk_fork_active()) {
			spin_lock_init(&c->direct.lock);
			init_completion(&c->direct.drained);
			init_completion(&c->direct.rcu_drained);
		}
		c->pool = pool;
		c->cpu = cpu;
		c->id = cpu;
		c->task = current;
	} else if (WARN_ON_ONCE(c->task != current)) {
		return false;
	}
	/*
	 * Per-CPU actors cannot migrate cgroups. Preserve the inherited fork
	 * guard until their child has completed its own context checks.
	 */
	cgroup_init_kthreadd();
#ifdef CONFIG_NUMA
	c->saved_fork_node = current->pref_node_fork;
#endif
	set_bit(bit, &to_kthread(current)->flags);
	return true;
}

static void __init boot_actor_leave(unsigned int cpu, enum KTHREAD_BITS bit)
{
	clear_bit(bit, &to_kthread(current)->flags);
#ifdef CONFIG_NUMA
	current->pref_node_fork = boot_creators->creators[cpu].saved_fork_node;
#endif
	cgroup_kthread_ready();
}

bool __init boot_elastic_fork_enter(unsigned int cpu)
{
	return boot_actor_enter(cpu, KTHREAD_BOOT_ELASTIC);
}

void __init boot_elastic_fork_leave(unsigned int cpu)
{
	boot_actor_leave(cpu, KTHREAD_BOOT_ELASTIC);
}

bool __init boot_softirq_fork_enter(unsigned int cpu, struct boot_softirq *r)
{
	return cpuhp_target_softirq_actor(cpu, r) && boot_bulk_fork_target(cpu) &&
		boot_actor_enter(cpu, KTHREAD_BOOT_SOFTIRQ);
}

void __init boot_softirq_fork_leave(unsigned int cpu)
{
	boot_actor_leave(cpu, KTHREAD_BOOT_SOFTIRQ);
}

static void boot_creator_request_done(struct kthread_create_info *create,
				      int error, bool cancelled)
{
	struct boot_kthread_creator *creator = create->creator;
	struct boot_kthread_pool *pool;

	if (!creator)
		return;
	if (create->rcu_direct) {
		struct boot_creator_direct *d = &creator->direct;

		guard(spinlock)(&d->lock);
		d->rcu_ready += !error && !cancelled;
		d->rcu_failed += error && !cancelled;
		d->rcu_cancelled += cancelled;
		if (!--d->rcu_inflight)
			complete_all(&d->rcu_drained);
		return;
	}
	pool = creator->pool;
	trace_boot_kthread_request(&create->creator_trace, cancelled ? BCR_CANCEL : BCR_DONE,
				   cancelled || error ? 0 : task_pid_nr(current),
				   cancelled || error ? 0 : task_ppid_nr(current),
				   create->node, !error && !cancelled, error);
	if (create->bulk_direct) {
		struct boot_creator_direct *direct = &creator->direct;

		guard(spinlock)(&direct->lock);
		direct->cancelled += cancelled;
		direct->failed += error && !cancelled;
		if (!--direct->inflight)
			complete_all(&direct->drained);
		return;
	}
	guard(spinlock)(&kthread_create_lock);
	creator->inflight--;
	pool->stats.inflight--;
	pool->stats.completed++;
	pool->stats.cancelled += cancelled;
	pool->stats.failed += error && !cancelled;
	if (create->supply_request)
		pool->supply.inflight--;
	/* The last child must not use pool again after publishing its release. */
	boot_creator_drained(pool);
}

static bool boot_softirq_child_ok(struct kthread_create_info *create)
{
	struct boot_softirq *r = create->boot_key.softirq;
	const struct cpumask *mask = create->creator->pool->child_affinity;
	bool valid;

	/* Observe the initial context, before either restore or target bind. */
	r->child_cpu = get_cpu();
	valid = cpu_active(r->child_cpu) && cpumask_equal(current->cpus_ptr, mask);
	put_cpu();
	r->child_ppid = task_ppid_nr(current);
	return valid;
}

static int boot_creator_child_setup(struct kthread_create_info *create)
{
	int ret;

	if (!create->creator)
		return 0;
	if (create->rcu_direct)
		return current->migration_disabled ? -EXDEV :
			boot_creator_child_context(create->creator, create->node);
	trace_boot_kthread_request(&create->creator_trace, BCR_CHILD,
				   task_pid_nr(current), task_ppid_nr(current),
				   to_kthread(current)->node, false, 0);
	if (create->boot_key.kind == BKT_TARGET_SOFTIRQ && !boot_softirq_child_ok(create))
		ret = -EXDEV;
	else
		ret = boot_creator_child_context(create->creator, create->node);
	trace_boot_kthread_request(&create->creator_trace, BCR_READY,
				   task_pid_nr(current), task_ppid_nr(current),
				   to_kthread(current)->node, !ret, ret);
	return ret;
}

static bool boot_creator_key_valid(const struct boot_kthread_key *key)
{
	return system_state == SYSTEM_SCHEDULING && key->slot &&
		(key->kind == BKT_SMPBOOT ||
		 (key->kind == BKT_WORKQUEUE && key->slot <= 2)) &&
		key->target < nr_cpu_ids && cpu_possible(key->target) &&
		!cpu_online(key->target);
}

bool __init boot_rcu_exp_stage_bound(unsigned int cpu, unsigned int target)
{
	struct kthread *kt;

	if (!boot_rcu_exp_direct || system_state != SYSTEM_SCHEDULING ||
	    !cpuhp_owner_shared() || !boot_creators_auto || !boot_bulk_fork_target(target))
		return false;
	kt = tsk_is_kthread(current);
	return kt && test_bit(KTHREAD_BOOT_ELASTIC, &kt->flags) &&
		kthread_is_per_cpu(current) && (current->flags & PF_NO_SETAFFINITY) &&
		cpu == raw_smp_processor_id() && cpu_active(cpu) &&
		!current->migration_disabled && current->cpus_ptr == &current->cpus_mask &&
		!current->user_cpus_ptr && cpumask_equal(current->cpus_ptr, cpumask_of(cpu));
}

/*
 * An expedited RCU worker is unbound, not an inventory role for the target.
 * Only the already-enlisted FULL actor runs this ordinary kernel_thread()
 * fork. Leave the normal kthreadd route intact if the issuer isn't eligible.
 */
static bool boot_rcu_exp_fork(struct kthread_create_info *create, bool observe)
{
	struct boot_kthread_pool *pool = READ_ONCE(boot_creators);
	struct boot_kthread_creator *creator;
	struct kthread *kt = tsk_is_kthread(current);
	unsigned int cpu;

	if (!pool || !kt || !test_bit(KTHREAD_BOOT_ELASTIC, &kt->flags) ||
	    !kthread_is_per_cpu(current) || !boot_creators_auto ||
	    !boot_bulk_fork_target(create->boot_key.target))
		return false;
	cpu = raw_smp_processor_id();
	creator = &pool->creators[cpu];
	if (creator->task != current || !cpu_active(cpu) ||
	    current->migration_disabled || current->cpus_ptr != &current->cpus_mask ||
	    current->user_cpus_ptr ||
	    !cpumask_equal(current->cpus_ptr, cpumask_of(cpu)))
		return false;

	create->rcu_direct = true;
	create->creator = creator;
	scoped_guard(spinlock, &creator->direct.lock) {
		if (!creator->direct.rcu_inflight++)
			reinit_completion(&creator->direct.rcu_drained);
	}
	if (observe)
		create->observed.direct_cpu_plus_one = cpu + 1;
	create_kthread(create);
	return true;
}

static void boot_creator_trace_queue(struct boot_kthread_creator *creator,
				     struct kthread_create_info *create)
{
	const struct boot_kthread_key *key = &create->boot_key;

	create->creator_trace = (struct boot_creator_request_trace) {
		.target = key->target, .kind = key->kind, .slot = key->slot,
		.issuer_cpu = raw_smp_processor_id(), .issuer_pid = task_pid_nr(current),
		.creator = creator->id, .creator_pid = task_pid_nr(creator->task),
		.creator_cpu = -1, .node = create->node,
	};
	trace_boot_kthread_request(&create->creator_trace, BCR_QUEUE, 0, 0,
				   NUMA_NO_NODE, false, 0);
}

static void boot_creator_trace_pick(struct boot_kthread_creator *creator,
				    struct kthread_create_info *create, unsigned int cpu,
				    unsigned int old_id, pid_t old_pid)
{
	create->creator_trace.creator = creator->id;
	create->creator_trace.creator_pid = task_pid_nr(current);
	create->creator_trace.creator_cpu = cpu;
	create->creator_trace.creator_parent = task_ppid_nr(current);
	if (old_id != creator->id)
		trace_boot_kthread_reassign(&create->creator_trace, old_id, old_pid);
	boot_kthread_mark(&create->boot_key, BKT_DEQUEUE, 0, 0);
	trace_boot_kthread_request(&create->creator_trace, BCR_PICK, 0, 0,
				   create->node, false, creator->error);
}

static void boot_creator_fork_started(struct boot_kthread_pool *pool)
{
	int n = atomic_inc_return_relaxed(&pool->fork_active);
	int peak = atomic_read(&pool->fork_peak);

	/* Telemetry only; no routing or child lifetime depends on this counter. */
	while (n > peak && !atomic_try_cmpxchg_relaxed(&pool->fork_peak, &peak, n))
		;
}

static bool boot_creator_fork_direct(struct kthread_create_info *create)
{
	const struct boot_kthread_key *key = &create->boot_key;
	struct boot_kthread_pool *pool;
	struct boot_kthread_creator *creator;
	struct kthread *kt;
	bool self = key->kind == BKT_TARGET_SOFTIRQ;
	unsigned int cpu;

	if (!boot_creators_auto || !boot_bulk_fork_active())
		return false;
	kt = tsk_is_kthread(current);
	if (!kt || !boot_bulk_fork_target(key->target))
		return false;
	if (self) {
		if (!test_bit(KTHREAD_BOOT_SOFTIRQ, &kt->flags) || !key->softirq ||
		    !cpuhp_target_softirq_actor(key->target, key->softirq) ||
		    key->slot != key->softirq->slot ||
		    !smpboot_is_softirq_request(create->threadfn, create->data, key->target))
			return false;
	} else if (!test_bit(KTHREAD_BOOT_ELASTIC, &kt->flags) || !boot_creator_key_valid(key)) {
		return false;
	}

	/* Both kinds of actor are pinned; the coordinator joins them before close. */
	pool = READ_ONCE(boot_creators);
	if (WARN_ON_ONCE(!pool))
		return false;
	cpu = raw_smp_processor_id();
	creator = &pool->creators[cpu];
	if (WARN_ON_ONCE(creator->task != current))
		return false;

	create->creator = creator;
	create->bulk_direct = true;
	scoped_guard(spinlock, &creator->direct.lock) {
		if (!creator->direct.inflight++)
			reinit_completion(&creator->direct.drained);
	}
	creator->direct.submitted++;
	boot_creator_trace_queue(creator, create);
	boot_kthread_mark(key, BKT_ENQUEUE, 0, 0);
	boot_creator_fork_started(pool);
	boot_creator_trace_pick(creator, create, cpu, creator->id, 0);
	if (creator->error) {
		boot_kthread_mark(key, BKT_CLONED, 0, creator->error);
		kthread_create_failed(create, creator->error);
	} else {
		create_kthread(create);
	}
	atomic_dec(&pool->fork_active);
	return true;
}

static struct task_struct *boot_creator_enqueue(struct kthread_create_info *create,
						bool *inline_create)
{
	struct boot_kthread_pool *pool = boot_creators;
	struct boot_kthread_creator *creator = NULL;
	const struct boot_kthread_key *key = &create->boot_key;
	struct kthread *kt;
	unsigned int i;

	if (!pool || !boot_creator_key_valid(key))
		return NULL;
	kt = tsk_is_kthread(current);
	if (boot_creators_auto) {
		if (!kt || !test_bit(KTHREAD_BOOT_ELASTIC, &kt->flags))
			return ERR_PTR(-EPERM);
		creator = &pool->creators[raw_smp_processor_id()];
		if (WARN_ON_ONCE(creator->task != current))
			return ERR_PTR(-EPERM);
		*inline_create = true;
	}
	if (kt && test_bit(KTHREAD_BOOT_CREATOR, &kt->flags)) {
		struct boot_kthread_creator *self = kt->data;

		if (self->pool == pool && self->task == current && self->supplying) {
			creator = self;
			*inline_create = true;
			create->supply_request = true;
			pool->supply.inflight++;
		}
	}
	for (i = 0; !*inline_create && i < pool->stats.nr; i++) {
		struct boot_kthread_creator *c;

		c = &pool->creators[(pool->cursor + i) % pool->stats.nr];
		if (!creator || max(c->inflight, c->active) + c->supplying <
		    max(creator->inflight, creator->active) + creator->supplying ||
		    (max(c->inflight, c->active) + c->supplying ==
		     max(creator->inflight, creator->active) + creator->supplying &&
		     cpu_to_node(c->cpu) == create->node &&
		     cpu_to_node(creator->cpu) != create->node))
			creator = c;
	}
	if (!*inline_create)
		pool->cursor = (creator->id + 1) % pool->stats.nr;
	create->creator = creator;
	if (!*inline_create) {
		list_add_tail(&create->list, &creator->pending);
		__set_bit(creator->id, &pool->demand_mask);
		__clear_bit(creator->id, &pool->idle_mask);
	}
	creator->inflight++;
	pool->stats.pending++;
	pool->stats.inflight++;
	pool->stats.submitted++;
	boot_creator_trace_queue(creator, create);
	return get_task_struct(creator->task);
}

static void boot_creator_pick(struct boot_kthread_creator *creator,
			      struct kthread_create_info *create)
{
	struct boot_kthread_pool *pool = creator->pool;
	struct boot_kthread_creator *reserved = create->creator;
	unsigned int old_id = reserved->id;
	pid_t old_pid = task_pid_nr(reserved->task);
	unsigned int cpu = raw_smp_processor_id();

	if (reserved != creator) {
		reserved->inflight--;
		creator->inflight++;
		create->creator = creator;
		pool->supply.steals++;
	}
	pool->stats.pending--;
	creator->active = 1;
	pool->stats.active++;
	pool->stats.peak = max(pool->stats.peak, pool->stats.active);
	if (boot_creators_auto && boot_bulk_fork_active())
		boot_creator_fork_started(pool);
	creator->requests++;
	creator->remote += cpu != pool->boot_cpu;
	pool->stats.remote += cpu != pool->boot_cpu;
	boot_creator_trace_pick(creator, create, cpu, old_id, old_pid);
}

static struct kthread_create_info *boot_creator_demand(struct boot_kthread_creator *creator)
{
	struct boot_kthread_pool *pool = creator->pool;
	struct boot_kthread_creator *reserved = creator;
	struct kthread_create_info *create;

	if (list_empty(&reserved->pending)) {
		if (!(pool->pull || pool->supply_stopping) || !pool->demand_mask)
			return NULL;
		reserved = &pool->creators[__ffs(pool->demand_mask)];
	}
	create = list_first_entry(&reserved->pending, struct kthread_create_info, list);
	list_del_init(&create->list);
	if (list_empty(&reserved->pending))
		__clear_bit(reserved->id, &pool->demand_mask);
	boot_creator_pick(creator, create);
	return create;
}

static void boot_creator_execute(struct boot_kthread_creator *creator,
				 struct kthread_create_info *create)
{
	struct boot_kthread_pool *pool = creator->pool;
	struct task_struct *wake;

	if (creator->error) {
		boot_kthread_mark(&create->boot_key, BKT_CLONED, 0, creator->error);
		kthread_create_failed(create, creator->error);
	} else {
		create_kthread(create);
	}
	/* A child or the issuer may already have freed create. */
	scoped_guard(spinlock, &kthread_create_lock) {
		creator->active = 0;
		pool->stats.active--;
		if (boot_creators_auto && boot_bulk_fork_active())
			atomic_dec(&pool->fork_active);
		boot_creator_drained(pool);
		wake = boot_creators_auto ? NULL : boot_supply_next(pool);
	}
	boot_creator_wake(wake);
}

static void boot_creator_inline(struct kthread_create_info *create)
{
	struct boot_kthread_creator *creator = create->creator;
	struct boot_kthread_pool *pool = creator->pool;

	if (boot_creators_auto) {
		scoped_guard(spinlock, &kthread_create_lock)
			boot_creator_pick(creator, create);
		boot_creator_execute(creator, create);
		return;
	}
	for (;;) {
		struct kthread_create_info *urgent;

		scoped_guard(spinlock, &kthread_create_lock) {
			urgent = boot_creator_demand(creator);
			if (!urgent) {
				boot_creator_pick(creator, create);
				pool->supply.inline_forks++;
			}
		}
		if (!urgent)
			break;
		boot_creator_execute(creator, urgent);
	}
	boot_creator_execute(creator, create);
}

static void boot_supply_begin(struct boot_kthread_creator *creator)
{
	struct boot_kthread_pool *pool = creator->pool;

	if (!creator->supply_again)
		pool->supply_hint = false;
	creator->supply_seen = pool->supply.generation;
	creator->supply_again = false;
	creator->supplying = true;
	pool->supply.running++;
	pool->supply.calls++;
	trace_boot_kthread_supply(BCS_PULL, &pool->supply, creator->id, 0);
}

static void boot_supply_finish(struct boot_kthread_creator *creator, bool progress)
{
	struct boot_kthread_pool *pool = creator->pool;

	creator->supplying = false;
	creator->supply_again = pool->pull &&
		(progress || creator->supply_seen != pool->supply.generation);
	pool->supply.running--;
	pool->supply.progress += progress;
	trace_boot_kthread_supply(BCS_RETURN, &pool->supply, creator->id, progress);
	boot_creator_drained(pool);
}

struct boot_creator_probe {
	struct boot_kthread_creator *creator;
	struct task_struct *task;
	struct completion done;
	int node, result;
};

static int boot_creator_probe(void *data)
{
	struct boot_creator_probe *probe = data;
	struct boot_creator_request_trace sample = {
		.creator = probe->creator->id,
		.creator_pid = task_pid_nr(probe->creator->task),
		.creator_cpu = task_cpu(probe->creator->task),
		.creator_parent = task_ppid_nr(probe->creator->task),
		.node = probe->node,
	};

	probe->task = get_task_struct(current);
	probe->result = boot_creator_child_context(probe->creator, probe->node);
	trace_boot_kthread_request(&sample, BCR_PROBE, task_pid_nr(current),
				   task_ppid_nr(current), to_kthread(current)->node,
				   !probe->result, probe->result);
	complete(&probe->done);
	/* This is a kernel_thread() entry, not kthread()'s returning threadfn. */
	kthread_exit(0);
}

static int boot_creator_check(struct boot_kthread_creator *creator)
{
	struct boot_creator_probe probe = {
		.creator = creator,
		.node = cpu_to_node(creator->pool->boot_cpu),
	};
	int pid;

	if (!boot_creator_context_ok(false))
		return -EPERM;
	init_completion(&probe.done);
#ifdef CONFIG_NUMA
	current->pref_node_fork = probe.node;
#endif
	/* Same fork flags as the treatment, including copy_process()'s parent rule. */
	pid = kernel_thread(boot_creator_probe, &probe, "bootcrt/check",
			    CLONE_FS | CLONE_FILES | CLONE_PARENT | SIGCHLD);
	if (pid < 0)
		return pid;
	wait_for_completion(&probe.done);
	kthread_stop_put(probe.task);
	return probe.result;
}

static int boot_creator_thread(void *data)
{
	struct boot_kthread_creator *creator = data;
	struct boot_kthread_pool *pool = creator->pool;

	set_bit(KTHREAD_BOOT_CREATOR, &to_kthread(current)->flags);
	/* kthread() made us ready; this private daemon must remain in the root. */
	cgroup_init_kthreadd();
	creator->error = boot_creator_check(creator);
	trace_boot_kthread_creator(BCT_READY, creator->id, current, creator->cpu,
				   0, 0, creator->error);
	complete(&creator->ready);
	for (;;) {
		struct kthread_create_info *create;
		unsigned int cpu = READ_ONCE(creator->cpu);

		if (cpu != creator->bound_cpu && !creator->error) {
			creator->error = set_cpus_allowed_ptr(current, cpumask_of(cpu));
			if (!creator->error && raw_smp_processor_id() != cpu)
				creator->error = -EXDEV;
			if (!creator->error)
				creator->bound_cpu = cpu;
			trace_boot_kthread_creator(BCT_BOUND, creator->id, current, cpu,
						   creator->requests, creator->remote,
						   creator->error);
			if (creator->error) {
				guard(spinlock)(&kthread_create_lock);
				if (pool->pull || pool->supply_stopping)
					pool->supply.errors++;
			}
		}
		spin_lock(&kthread_create_lock);
		__clear_bit(creator->id, &pool->idle_mask);
		set_current_state(TASK_INTERRUPTIBLE);
		if (kthread_should_stop()) {
			__set_current_state(TASK_RUNNING);
			spin_unlock(&kthread_create_lock);
			break;
		}
		if (creator->cpu != creator->bound_cpu && !creator->error) {
			__set_current_state(TASK_RUNNING);
			spin_unlock(&kthread_create_lock);
			continue;
		}
		create = boot_creator_demand(creator);
		if (create) {
			__set_current_state(TASK_RUNNING);
			spin_unlock(&kthread_create_lock);
			boot_creator_execute(creator, create);
			continue;
		}
		if (boot_supply_ready(creator)) {
			bool (*pull)(void *) = pool->pull;
			void *data = pool->pull_data;
			bool progress;

			boot_supply_begin(creator);
			__set_current_state(TASK_RUNNING);
			spin_unlock(&kthread_create_lock);

			progress = pull(data);

			spin_lock(&kthread_create_lock);
			boot_supply_finish(creator, progress);
			spin_unlock(&kthread_create_lock);
			cond_resched();
			continue;
		}
		__set_bit(creator->id, &pool->idle_mask);
		spin_unlock(&kthread_create_lock);
		schedule();
		__set_current_state(TASK_RUNNING);
	}
	clear_bit(KTHREAD_BOOT_CREATOR, &to_kthread(current)->flags);
	trace_boot_kthread_creator(BCT_STOP, creator->id, current, creator->cpu,
				   creator->requests, creator->remote, creator->error);
	return 0;
}

/**
 * boot_kthread_supply_start - let validated boot creators build target bundles
 * @pull: sleeping callback, at most one bundle, true only on actual progress
 * @data: callback data, owned by the CPU writer until supply_stop() returns
 *
 * Start only after owner admission and the first-SMT drain, with initial work
 * already published. A zero return requires a real, healthy numeric pool.
 * A producer wakes peers just after a real reservation, before building it;
 * an empty pull never broadcasts another generation of speculative attempts.
 * This revision retains eager numeric seeding/probing (1..8), not lazy growth.
 */
int __init boot_kthread_supply_start(bool (*pull)(void *), void *data)
{
	struct boot_kthread_pool *pool;
	struct task_struct *wake;
	unsigned long generation;
	unsigned int i;

	if (!pull)
		return -EINVAL;
	lockdep_assert_cpus_held();
	if (system_state != SYSTEM_SCHEDULING || task_pid_nr(current) != 1 ||
	    cpumask_weight(current->cpus_ptr) != 1 ||
	    raw_smp_processor_id() != get_boot_cpu_id())
		return -EPERM;
	scoped_guard(spinlock, &kthread_create_lock) {
		pool = boot_creators;
		if (!pool)
			return -ENODEV;
		if (pool->pull || pool->supply_stopping ||
		    pool->supply.running || pool->supply.inflight)
			return -EBUSY;
		for (i = 0; i < pool->stats.nr; i++)
			if (pool->creators[i].error)
				return pool->creators[i].error;
		generation = pool->supply.generation + 1;
		pool->supply = (struct boot_creator_supply_trace) {
			.nr = pool->stats.nr, .generation = generation,
		};
		pool->pull_data = data;
		pool->pull = pull;
		pool->supply_hint = true;
		for (i = 0; i < pool->stats.nr; i++)
			pool->creators[i].supply_again = false;
		trace_boot_kthread_supply(BCS_START, &pool->supply, UINT_MAX, 0);
		wake = boot_supply_next(pool);
	}
	boot_creator_wake(wake);
	return 0;
}

/**
 * boot_kthread_supply_stop - synchronously exclude and drain all suppliers
 *
 * The CPU writer calls this outside target/shard locks before freeing callback
 * data or dropping the writer. Existing callbacks finish, including real child
 * completion even on cancellation; no callback may call start/stop itself.
 */
void __init boot_kthread_supply_stop(void)
{
	struct boot_kthread_pool *pool;
	struct boot_creator_supply_trace supply;

	lockdep_assert_cpus_held();
	scoped_guard(spinlock, &kthread_create_lock) {
		pool = boot_creators;
		if (!pool || (!pool->pull && !pool->supply_stopping))
			return;
		pool->pull = NULL;
		pool->supply_hint = false;
		pool->supply_stopping = true;
		trace_boot_kthread_supply(BCS_STOP, &pool->supply, UINT_MAX, 0);
	}
	wait_event(pool->drained, !READ_ONCE(pool->supply.running) &&
		   !READ_ONCE(pool->supply.inflight));
	scoped_guard(spinlock, &kthread_create_lock) {
		pool->pull_data = NULL;
		supply = pool->supply;
		trace_boot_kthread_supply(BCS_DRAINED, &supply, UINT_MAX,
					  supply.errors ? -EIO : 0);
		pool->supply_stopping = false;
	}
	pr_info("CPUHP boot kthread supply: creators=%u calls=%u progress=%u inline=%u steals=%u errors=%u running=%u inflight=%u eager=1\n",
		supply.nr, supply.calls, supply.progress, supply.inline_forks,
		supply.steals, supply.errors, supply.running, supply.inflight);
}

void boot_kthread_supply_wake(void)
{
	struct boot_kthread_pool *pool;
	struct task_struct *wake;

	scoped_guard(spinlock, &kthread_create_lock) {
		pool = boot_creators;
		if (!pool || !pool->pull)
			return;
		pool->supply.generation++;
		pool->supply_hint = true;
		wake = boot_supply_next(pool);
	}
	boot_creator_wake(wake);
}

void boot_kthread_creator_online(unsigned int cpu)
{
	struct boot_kthread_pool *pool;
	struct task_struct *task = NULL;
	unsigned int id;

	if (boot_creators_auto)
		return;
	/* This is a notification at real FULL, never a migration or a join on the AP. */
	scoped_guard(spinlock, &kthread_create_lock) {
		pool = boot_creators;
		if (!pool || cpu == pool->boot_cpu || !cpu_online(cpu) || !cpu_active(cpu) ||
		    !cpumask_test_cpu(cpu, pool->child_affinity) ||
		    cpumask_test_cpu(cpu, pool->placed) || pool->stats.placed == pool->stats.nr)
			return;
		id = pool->stats.placed++;
		cpumask_set_cpu(cpu, pool->placed);
		WRITE_ONCE(pool->creators[id].cpu, cpu);
		task = get_task_struct(pool->creators[id].task);
		trace_boot_kthread_creator(BCT_ASSIGN, id, task, cpu, 0, 0, 0);
	}
	wake_up_process(task);
	put_task_struct(task);
}

static void __init boot_creators_stop(struct boot_kthread_pool *pool)
{
	unsigned int i;

	if (!pool->creators)
		return;
	for (i = 0; i < pool->stats.nr; i++)
		if (pool->creators[i].task) {
			kthread_stop_put(pool->creators[i].task);
			pool->creators[i].task = NULL;
		}
}

static void __init boot_creators_dispose(struct boot_kthread_pool *pool)
{
	free_cpumask_var(pool->child_affinity);
	free_cpumask_var(pool->placed);
	kvfree(pool->creators);
	kfree(pool);
}

/**
 * boot_kthread_creators_begin - admit independent boot-only fork daemons
 *
 * The owner coordinator holds the CPU writer and is pinned to the boot CPU.
 * No stage may be submitted until this returns. A requested pool is admitted
 * only after every seed passes an actual CLONE_PARENT child-context probe.
 * A negative return must decline the treatment, not silently use FIFO instead.
 */
int __init boot_kthread_creators_begin(void)
{
	struct boot_kthread_pool *pool;
	unsigned int cpu, i;
	int ret = -ENOMEM;

	if (!boot_kthread_creators_requested())
		return 0;
	if (boot_creators_invalid)
		return -EINVAL;
	lockdep_assert_cpus_held();
	if (system_state != SYSTEM_SCHEDULING || task_pid_nr(current) != 1 ||
	    cpumask_weight(current->cpus_ptr) != 1 ||
	    raw_smp_processor_id() != get_boot_cpu_id())
		return -EPERM;
	scoped_guard(spinlock, &kthread_create_lock)
		if (boot_creators || boot_queue)
			return -EBUSY;
	pool = kzalloc_obj(*pool);
	if (!pool)
		return -ENOMEM;
	pool->stats.nr = boot_creators_nr;
	pool->boot_cpu = raw_smp_processor_id();
	init_waitqueue_head(&pool->drained);
	pool->creators = kvcalloc(boot_creators_auto ? nr_cpu_ids : pool->stats.nr,
				  sizeof(*pool->creators), GFP_KERNEL);
	if (!pool->creators)
		goto free_pool;
	if (!zalloc_cpumask_var(&pool->child_affinity, GFP_KERNEL) ||
	    !zalloc_cpumask_var(&pool->placed, GFP_KERNEL))
		goto free_pool;
	scoped_guard(raw_spinlock_irqsave, &kthreadd_task->pi_lock)
		cpumask_copy(pool->child_affinity, kthreadd_task->cpus_ptr);
	if (!cpumask_test_cpu(pool->boot_cpu, pool->child_affinity)) {
		ret = -EXDEV;
		goto free_pool;
	}
	for (i = 0; i < pool->stats.nr; i++) {
		struct boot_kthread_creator *c = &pool->creators[i];
		struct task_struct *task;

		c->pool = pool;
		c->id = i;
		c->cpu = pool->boot_cpu;
		c->bound_cpu = pool->boot_cpu;
		INIT_LIST_HEAD(&c->pending);
		init_completion(&c->ready);
		/* Untagged: only kthreadd may seed these clean, separate task groups. */
		task = kthread_create(boot_creator_thread, c, "bootcrt/%u", i);
		if (IS_ERR(task)) {
			ret = PTR_ERR(task);
			goto free_pool;
		}
		c->task = get_task_struct(task);
		kthread_bind(task, pool->boot_cpu);
		wake_up_process(task);
		wait_for_completion(&c->ready);
		if (c->error) {
			ret = c->error;
			goto free_pool;
		}
	}
	scoped_guard(spinlock, &kthread_create_lock) {
		boot_creators = pool;
		trace_boot_kthread_pool(BCP_BEGIN, &pool->stats, 0);
	}
	for_each_online_cpu(cpu)
		boot_kthread_creator_online(cpu);
	if (boot_creators_auto)
		return 0;
	pr_info("CPUHP boot creators: requested=%u effective=%u parent=%d boot_cpu=%u probes=%u\n",
		boot_creators_nr, pool->stats.nr, task_pid_nr(kthreadd_task),
		pool->boot_cpu, pool->stats.nr);
	return 0;
free_pool:
	trace_boot_kthread_pool(BCP_REJECT, &pool->stats, ret);
	boot_creators_stop(pool);
	boot_creators_dispose(pool);
	pr_info("CPUHP boot creators: declined before staging (%d)\n", ret);
	return ret;
}

static void __init boot_creator_direct_drain(struct boot_kthread_pool *pool)
{
	unsigned int cpu, submitted = 0;
	unsigned int forked = 0, child = 0, failed = 0, cancelled = 0, actors = 0;

	for_each_possible_cpu(cpu) {
		struct boot_kthread_creator *creator = &pool->creators[cpu];
		struct boot_creator_direct *direct = &creator->direct;

		if (direct->rcu_forked) {
			wait_for_completion(&direct->rcu_drained);
			guard(spinlock)(&direct->lock);
			WARN_ON_ONCE(direct->rcu_inflight);
			actors++;
			forked += direct->rcu_forked;
			child += direct->rcu_ready;
			failed += direct->rcu_failed;
			cancelled += direct->rcu_cancelled;
		}
		if (!direct->submitted)
			continue;
		wait_for_completion(&direct->drained);
		/* Pair with the last child before freeing the creator array. */
		guard(spinlock)(&direct->lock);
		WARN_ON_ONCE(direct->inflight);
		submitted += direct->submitted;
		pool->stats.submitted += direct->submitted;
		pool->stats.completed += direct->submitted;
		pool->stats.failed += direct->failed;
		pool->stats.cancelled += direct->cancelled;
		if (cpu != pool->boot_cpu)
			pool->stats.remote += direct->submitted;
	}
	WARN_ON_ONCE(atomic_read(&pool->fork_active));
	pool->stats.peak = atomic_read(&pool->fork_peak);
	boot_bulk_fork_direct_count(submitted);
	if (boot_rcu_exp_direct) {
		unsigned int requested = atomic_read(&boot_rcu_exp_requests);

		pr_info("CPUHP RCU exp direct: version=1 requests=%u forked=%u ready=%u fallback=%u failed=%u cancelled=%u actors=%u\n",
			requested, forked, child, requested - forked, failed, cancelled, actors);
	}
}

/**
 * boot_kthread_creators_end - close, drain and destroy the boot fork daemons
 *
 * The coordinator has joined and disposed every owner/stage and holds the CPU
 * writer on the boot CPU. CPU maps must remain pinned across any temporary
 * writer drop in the episode. No helper waits for an owner workqueue or takes
 * the CPU reader; closing drains both fork returns and child request references.
 */
void __init boot_kthread_creators_end(void)
{
	struct boot_kthread_pool *pool;

	boot_kthread_supply_stop();
	lockdep_assert_cpus_held();
	scoped_guard(spinlock, &kthread_create_lock) {
		pool = boot_creators;
		if (!pool)
			return;
		boot_creators = NULL;
		trace_boot_kthread_pool(BCP_CLOSE, &pool->stats, 0);
	}
	wait_event(pool->drained, !READ_ONCE(pool->stats.inflight) &&
		   !READ_ONCE(pool->stats.active) && !READ_ONCE(pool->stats.pending));
	if (boot_creators_auto && boot_bulk_fork_active())
		boot_creator_direct_drain(pool);
	scoped_guard(spinlock, &kthread_create_lock)
		trace_boot_kthread_pool(BCP_DRAINED, &pool->stats, 0);
	boot_creators_stop(pool);
	pr_info("CPUHP boot creators: submitted=%u completed=%u failed=%u cancelled=%u peak_active=%u remote=%u placed=%u pending=%u inflight=%u active=%u\n",
		pool->stats.submitted, pool->stats.completed, pool->stats.failed,
		pool->stats.cancelled, pool->stats.peak, pool->stats.remote,
		pool->stats.placed, pool->stats.pending, pool->stats.inflight,
		pool->stats.active);
	if (boot_creators_auto) {
		unsigned int actors = 0, remote = 0, cpu;

		for_each_possible_cpu(cpu) {
			if (pool->creators[cpu].requests || pool->creators[cpu].direct.submitted) {
				actors++;
				remote += cpu != pool->boot_cpu;
			}
		}
		pr_info("CPUHP elastic forks: actors=%u remote_actors=%u submitted=%u completed=%u failed=%u cancelled=%u peak=%u remote=%u rejected=%u\n",
			actors, remote, pool->stats.submitted, pool->stats.completed,
			pool->stats.failed, pool->stats.cancelled, pool->stats.peak,
			pool->stats.remote, pool->supply.errors);
	}
	trace_boot_kthread_pool(BCP_END, &pool->stats, 0);
	boot_creators_dispose(pool);
}
#else
int __init boot_kthread_creators_begin(void)
{
	return boot_kthread_creators_requested() ? -EOPNOTSUPP : 0;
}

void __init boot_kthread_creators_end(void) { }

void boot_kthread_creator_online(unsigned int cpu) { }

int __init boot_kthread_supply_start(bool (*pull)(void *), void *data)
{
	return -EOPNOTSUPP;
}

void __init boot_kthread_supply_stop(void) { }

void boot_kthread_supply_wake(void) { }

static struct task_struct *boot_creator_enqueue(struct kthread_create_info *create,
						bool *inline_create)
{
	return NULL;
}

static void boot_creator_inline(struct kthread_create_info *create) { }

static bool boot_creator_fork_direct(struct kthread_create_info *create) { return false; }

static void boot_creator_request_done(struct kthread_create_info *create,
				      int error, bool cancelled)
{
}

static int boot_creator_child_setup(struct kthread_create_info *create) { return 0; }
#endif /* HAVE_CPUHP_BOOT_PREFETCH */

void get_kthread_comm(char *buf, size_t buf_size, struct task_struct *tsk)
{
	struct kthread *kthread = to_kthread(tsk);

	if (!kthread || !kthread->full_name) {
		strscpy(buf, tsk->comm, buf_size);
		return;
	}

	strscpy_pad(buf, kthread->full_name, buf_size);
}

bool set_kthread_struct(struct task_struct *p)
{
	struct kthread *kthread;

	if (WARN_ON_ONCE(to_kthread(p)))
		return false;

	kthread = kzalloc_obj(*kthread);
	if (!kthread)
		return false;

	init_completion(&kthread->exited);
	init_completion(&kthread->parked);
	INIT_LIST_HEAD(&kthread->affinity_node);
	p->vfork_done = &kthread->exited;

	kthread->task = p;
	kthread->node = tsk_fork_get_node(current);
	p->worker_private = kthread;
	return true;
}

void free_kthread_struct(struct task_struct *k)
{
	struct kthread *kthread;

	/*
	 * Can be NULL if kmalloc() in set_kthread_struct() failed.
	 */
	kthread = to_kthread(k);
	if (!kthread)
		return;

#ifdef CONFIG_BLK_CGROUP
	WARN_ON_ONCE(kthread->blkcg_css);
#endif
	k->worker_private = NULL;
	kfree(kthread->full_name);
	kfree(kthread);
}

/**
 * kthread_should_stop - should this kthread return now?
 *
 * When someone calls kthread_stop() on your kthread, it will be woken
 * and this will return true.  You should then return, and your return
 * value will be passed through to kthread_stop().
 */
bool kthread_should_stop(void)
{
	return test_bit(KTHREAD_SHOULD_STOP, &to_kthread(current)->flags);
}
EXPORT_SYMBOL(kthread_should_stop);

static bool __kthread_should_park(struct task_struct *k)
{
	return test_bit(KTHREAD_SHOULD_PARK, &to_kthread(k)->flags);
}

/**
 * kthread_should_park - should this kthread park now?
 *
 * When someone calls kthread_park() on your kthread, it will be woken
 * and this will return true.  You should then do the necessary
 * cleanup and call kthread_parkme()
 *
 * Similar to kthread_should_stop(), but this keeps the thread alive
 * and in a park position. kthread_unpark() "restarts" the thread and
 * calls the thread function again.
 */
bool kthread_should_park(void)
{
	return __kthread_should_park(current);
}
EXPORT_SYMBOL_GPL(kthread_should_park);

bool kthread_should_stop_or_park(void)
{
	struct kthread *kthread = tsk_is_kthread(current);

	if (!kthread)
		return false;

	return kthread->flags & (BIT(KTHREAD_SHOULD_STOP) | BIT(KTHREAD_SHOULD_PARK));
}

/**
 * kthread_freezable_should_stop - should this freezable kthread return now?
 * @was_frozen: optional out parameter, indicates whether %current was frozen
 *
 * kthread_should_stop() for freezable kthreads, which will enter
 * refrigerator if necessary.  This function is safe from kthread_stop() /
 * freezer deadlock and freezable kthreads should use this function instead
 * of calling try_to_freeze() directly.
 */
bool kthread_freezable_should_stop(bool *was_frozen)
{
	bool frozen = false;

	might_sleep();

	if (unlikely(freezing(current)))
		frozen = __refrigerator(true);

	if (was_frozen)
		*was_frozen = frozen;

	return kthread_should_stop();
}
EXPORT_SYMBOL_GPL(kthread_freezable_should_stop);

/**
 * kthread_func - return the function specified on kthread creation
 * @task: kthread task in question
 *
 * Returns NULL if the task is not a kthread.
 */
void *kthread_func(struct task_struct *task)
{
	struct kthread *kthread = tsk_is_kthread(task);
	if (kthread)
		return kthread->threadfn;
	return NULL;
}
EXPORT_SYMBOL_GPL(kthread_func);

/**
 * kthread_data - return data value specified on kthread creation
 * @task: kthread task in question
 *
 * Return the data value specified when kthread @task was created.
 * The caller is responsible for ensuring the validity of @task when
 * calling this function.
 */
void *kthread_data(struct task_struct *task)
{
	return to_kthread(task)->data;
}
EXPORT_SYMBOL_GPL(kthread_data);

/**
 * kthread_probe_data - speculative version of kthread_data()
 * @task: possible kthread task in question
 *
 * @task could be a kthread task.  Return the data value specified when it
 * was created if accessible.  If @task isn't a kthread task or its data is
 * inaccessible for any reason, %NULL is returned.  This function requires
 * that @task itself is safe to dereference.
 */
void *kthread_probe_data(struct task_struct *task)
{
	struct kthread *kthread = tsk_is_kthread(task);
	void *data = NULL;

	if (kthread)
		copy_from_kernel_nofault(&data, &kthread->data, sizeof(data));
	return data;
}

static void __kthread_parkme(struct kthread *self)
{
	for (;;) {
		/*
		 * TASK_PARKED is a special state; we must serialize against
		 * possible pending wakeups to avoid store-store collisions on
		 * task->state.
		 *
		 * Such a collision might possibly result in the task state
		 * changin from TASK_PARKED and us failing the
		 * wait_task_inactive() in kthread_park().
		 */
		set_special_state(TASK_PARKED);
		if (!test_bit(KTHREAD_SHOULD_PARK, &self->flags))
			break;

		/*
		 * Thread is going to call schedule(), do not preempt it,
		 * or the caller of kthread_park() may spend more time in
		 * wait_task_inactive().
		 */
		preempt_disable();
		complete(&self->parked);
		schedule_preempt_disabled();
		preempt_enable();
	}
	__set_current_state(TASK_RUNNING);
}

void kthread_parkme(void)
{
	__kthread_parkme(to_kthread(current));
}
EXPORT_SYMBOL_GPL(kthread_parkme);

void kthread_do_exit(struct kthread *kthread, long result)
{
	kthread->result = result;
	if (!list_empty(&kthread->affinity_node)) {
		mutex_lock(&kthread_affinity_lock);
		list_del(&kthread->affinity_node);
		mutex_unlock(&kthread_affinity_lock);

		if (kthread->preferred_affinity) {
			kfree(kthread->preferred_affinity);
			kthread->preferred_affinity = NULL;
		}
	}
}

/**
 * kthread_complete_and_exit - Exit the current kthread.
 * @comp: Completion to complete
 * @code: The integer value to return to kthread_stop().
 *
 * If present, complete @comp and then return code to kthread_stop().
 *
 * A kernel thread whose module may be removed after the completion of
 * @comp can use this function to exit safely.
 *
 * Does not return.
 */
void __noreturn kthread_complete_and_exit(struct completion *comp, long code)
{
	if (comp)
		complete(comp);

	kthread_exit(code);
}
EXPORT_SYMBOL(kthread_complete_and_exit);

static void kthread_fetch_affinity(struct kthread *kthread, struct cpumask *cpumask)
{
	const struct cpumask *pref;

	guard(rcu)();

	if (kthread->preferred_affinity) {
		pref = kthread->preferred_affinity;
	} else {
		if (kthread->node == NUMA_NO_NODE)
			pref = housekeeping_cpumask(HK_TYPE_DOMAIN);
		else
			pref = cpumask_of_node(kthread->node);
	}

	cpumask_and(cpumask, pref, housekeeping_cpumask(HK_TYPE_DOMAIN));
	if (cpumask_empty(cpumask))
		cpumask_copy(cpumask, housekeeping_cpumask(HK_TYPE_DOMAIN));
}

static void kthread_affine_node(void)
{
	struct kthread *kthread = to_kthread(current);
	cpumask_var_t affinity;

	if (WARN_ON_ONCE(kthread_is_per_cpu(current)))
		return;

	if (!zalloc_cpumask_var(&affinity, GFP_KERNEL)) {
		WARN_ON_ONCE(1);
		return;
	}

	mutex_lock(&kthread_affinity_lock);
	WARN_ON_ONCE(!list_empty(&kthread->affinity_node));
	list_add_tail(&kthread->affinity_node, &kthread_affinity_list);
	/*
	 * The node cpumask is racy when read from kthread() but:
	 * - a racing CPU going down will either fail on the subsequent
	 *   call to set_cpus_allowed_ptr() or be migrated to housekeepers
	 *   afterwards by the scheduler.
	 * - a racing CPU going up will be handled by kthreads_online_cpu()
	 */
	kthread_fetch_affinity(kthread, affinity);
	set_cpus_allowed_ptr(current, affinity);
	mutex_unlock(&kthread_affinity_lock);

	free_cpumask_var(affinity);
}

static void kthread_create_failed(struct kthread_create_info *create, int error)
{
	struct completion *done = xchg(&create->done, NULL);

	boot_creator_request_done(create, error, !done);
	kfree(create->full_name);
	if (!done) {
		kfree(create);
		return;
	}
	create->result = ERR_PTR(error);
	complete(done);
}

static int kthread(void *_create)
{
	static const struct sched_param param = { .sched_priority = 0 };
	/* Copy data: it's on kthread's stack */
	struct kthread_create_info *create = _create;
	int (*threadfn)(void *data) = create->threadfn;
	void *data = create->data;
	struct completion *done;
	struct kthread *self;
	int ret;

#ifdef HAVE_CPUHP_BOOT_PREFETCH
	if (create->observed.queued || create->observed.direct_begin)
		create->observed.child = boot_wait_clock();
#endif
	boot_kthread_mark(&create->boot_key, BKT_CHILD, task_pid_nr(current), 0);
	self = to_kthread(current);
	ret = boot_creator_child_setup(create);
	if (ret) {
		kthread_create_failed(create, ret);
		kthread_exit(ret);
	}

	/* Release the structure when caller killed by a fatal signal. */
	done = xchg(&create->done, NULL);
	if (!done) {
		boot_creator_request_done(create, -EINTR, true);
		kfree(create->full_name);
		kfree(create);
		kthread_exit(-EINTR);
	}

	self->full_name = create->full_name;
	self->threadfn = threadfn;
	self->data = data;

	/*
	 * The new thread inherited kthreadd's priority and CPU mask. Reset
	 * back to default in case they have been changed.
	 */
	sched_setscheduler_nocheck(current, SCHED_NORMAL, &param);
	boot_creator_request_done(create, 0, false);

	/* OK, tell user we're spawned, wait for stop or wakeup */
	__set_current_state(TASK_UNINTERRUPTIBLE);
	create->result = current;
	/*
	 * Thread is going to call schedule(), do not preempt it,
	 * or the creator may spend more time in wait_task_inactive().
	 */
	preempt_disable();
	complete(done);
	schedule_preempt_disabled();
	preempt_enable();

	self->started = 1;

	/*
	 * Apply default node affinity if no call to kthread_bind[_mask]() nor
	 * kthread_affine_preferred() was issued before the first wake-up.
	 */
	if (!(current->flags & PF_NO_SETAFFINITY) && !self->preferred_affinity)
		kthread_affine_node();

	ret = -EINTR;
	if (!test_bit(KTHREAD_SHOULD_STOP, &self->flags)) {
		cgroup_kthread_ready();
		__kthread_parkme(self);
		ret = threadfn(data);
	}
	kthread_exit(ret);
}

/* called from kernel_clone() to get node information for about to be created task */
int tsk_fork_get_node(struct task_struct *tsk)
{
#ifdef CONFIG_NUMA
	struct kthread *kt = tsk_is_kthread(tsk);

	if (tsk == kthreadd_task || (kt && (test_bit(KTHREAD_BOOT_CREATOR, &kt->flags) ||
					   test_bit(KTHREAD_BOOT_ELASTIC, &kt->flags) ||
					   test_bit(KTHREAD_BOOT_SOFTIRQ, &kt->flags))))
		return tsk->pref_node_fork;
#endif
	return NUMA_NO_NODE;
}

static void create_kthread(struct kthread_create_info *create)
{
	/* The child can finish with create before kernel_thread() returns. */
	struct boot_kthread_key key = create->boot_key;
	struct boot_creator_request_trace sample;
	bool creator = create->creator;
	bool traced_creator = creator && !create->rcu_direct;
	unsigned long flags = CLONE_FS | CLONE_FILES | SIGCHLD;
	int pid;

	if (creator) {
		if (traced_creator)
			sample = create->creator_trace;
		/* The seeded creator's group leader has exit_signal == SIGCHLD. */
		flags |= CLONE_PARENT;
	}
#ifdef CONFIG_NUMA
	current->pref_node_fork = create->node;
#endif
#ifdef HAVE_CPUHP_BOOT_PREFETCH
	if (create->rcu_direct) {
		create->creator->direct.rcu_forked++;
		if (create->observed.direct_cpu_plus_one)
			create->observed.direct_begin = boot_wait_clock();
	}
#endif
	/* We want our own signal handler (we take no signals by default). */
	if (key.wait)
		key.wait->clone_begin = boot_wait_clock();
#ifdef HAVE_BOOT_BULK_FORK
	if (key.kind == BKT_TARGET_SOFTIRQ) {
		struct boot_softirq *r = key.softirq;

		/* Fail closed in the actual fork parent, never on a submitter's word. */
		pid = -EPERM;
		if (create->bulk_direct && creator && cpuhp_target_softirq_actor(key.target, r) &&
		    current == create->creator->task && boot_creator_context_ok(true)) {
			r->actor_cpu = raw_smp_processor_id();
			r->actor_pid = task_pid_nr(current);
			pid = kernel_thread_boot_softirq(kthread, create, create->full_name,
							 flags, key.target, key.wait,
							 create->creator->pool->child_affinity);
			r->child_pid = max(pid, 0);
		}
	} else if (create->bulk_direct)
		pid = kernel_thread_boot(kthread, create, create->full_name, flags,
					 key.target, key.wait);
	else
#endif
		pid = kernel_thread(kthread, create, create->full_name, flags);
	if (key.wait)
		key.wait->clone_end = boot_wait_clock();
	boot_kthread_mark(&key, BKT_CLONED, max(pid, 0), min(pid, 0));
	if (traced_creator)
		trace_boot_kthread_request(&sample, BCR_FORK, max(pid, 0), 0,
					   sample.node, false, min(pid, 0));
	if (pid < 0)
		kthread_create_failed(create, pid);
}

static __printf(4, 0)
struct task_struct *__kthread_create_on_node(int (*threadfn)(void *data),
						    void *data, int node,
						    const char namefmt[],
						    va_list args,
						    const struct boot_kthread_key *key,
						    struct boot_fork_observation *observe)
{
	DECLARE_COMPLETION_ONSTACK(done);
	struct task_struct *task;
	bool inline_create = false;
	struct kthread_create_info *create = kmalloc_obj(*create);

	if (!create)
		return ERR_PTR(-ENOMEM);
	create->threadfn = threadfn;
	create->data = data;
	create->node = node;
	create->creator = NULL;
	create->supply_request = false;
	create->bulk_direct = false;
	create->rcu_direct = false;
	create->done = &done;
#ifdef HAVE_CPUHP_BOOT_PREFETCH
	create->observed = (struct boot_fork_observation){};
#endif
	create->boot_key = key ? *key : (struct boot_kthread_key){};
	create->full_name = kvasprintf(GFP_KERNEL, namefmt, args);
	if (!create->full_name) {
		task = ERR_PTR(-ENOMEM);
		goto free_create;
	}

#ifdef HAVE_CPUHP_BOOT_PREFETCH
	if (key && key->kind == BKT_RCU_EXP) {
		atomic_inc(&boot_rcu_exp_requests);
		if (boot_rcu_exp_fork(create, !!observe))
			goto wait;
		/* Not an offline-role key on the fallback kthreadd queue. */
		create->boot_key = (struct boot_kthread_key){};
		key = NULL;
	}
#endif
	if (key && boot_creator_fork_direct(create))
		goto wait;
	/* A self request can never degrade into a successful kthreadd enqueue. */
	if (key && key->kind == BKT_TARGET_SOFTIRQ) {
		task = ERR_PTR(-EPERM);
		kfree(create->full_name);
		goto free_create;
	}

	spin_lock(&kthread_create_lock);
	task = boot_creator_enqueue(create, &inline_create);
	if (IS_ERR(task)) {
		spin_unlock(&kthread_create_lock);
		kfree(create->full_name);
		goto free_create;
	}
	if (!task) {
		list_add_tail(&create->list, &kthread_create_list);
		kthprio_enqueue(create);
#ifdef HAVE_CPUHP_BOOT_PREFETCH
		if (observe)
			create->observed.queued = boot_wait_clock();
#endif
	}
	boot_kthread_mark(key, BKT_ENQUEUE, 0, 0);
	spin_unlock(&kthread_create_lock);

	if (inline_create) {
		put_task_struct(task);
		boot_creator_inline(create);
	} else if (task) {
		wake_up_process(task);
		put_task_struct(task);
	} else {
		wake_up_process(kthreadd_task);
	}
wait:
	if (key && key->wait)
		key->wait->join_begin = boot_wait_clock();
	/*
	 * Wait for completion in killable state, for I might be chosen by
	 * the OOM killer while kthreadd is trying to allocate memory for
	 * new kernel thread.
	 */
	if (unlikely(wait_for_completion_killable(&done))) {
		/*
		 * If I was killed by a fatal signal before kthreadd (or new
		 * kernel thread) calls complete(), leave the cleanup of this
		 * structure to that thread.
		 */
		if (xchg(&create->done, NULL))
			return ERR_PTR(-EINTR);
		/*
		 * kthreadd (or new kernel thread) will call complete()
		 * shortly.
		 */
		wait_for_completion(&done);
	}
	task = create->result;
#ifdef HAVE_CPUHP_BOOT_PREFETCH
	if (observe)
		*observe = create->observed;
#endif
	if (key && key->wait)
		key->wait->join_end = boot_wait_clock();
free_create:
	kfree(create);
	return task;
}

/**
 * kthread_create_on_node - create a kthread.
 * @threadfn: the function to run until signal_pending(current).
 * @data: data ptr for @threadfn.
 * @node: task and thread structures for the thread are allocated on this node
 * @namefmt: printf-style name for the thread.
 *
 * Description: This helper function creates and names a kernel
 * thread.  The thread will be stopped: use wake_up_process() to start
 * it.  See also kthread_run().  The new thread has SCHED_NORMAL policy and
 * is affine to all CPUs.
 *
 * If thread is going to be bound on a particular cpu, give its node
 * in @node, to get NUMA affinity for kthread stack, or else give NUMA_NO_NODE.
 * When woken, the thread will run @threadfn() with @data as its
 * argument. @threadfn() can either return directly if it is a
 * standalone thread for which no one will call kthread_stop(), or
 * return when 'kthread_should_stop()' is true (which means
 * kthread_stop() has been called).  The return value should be zero
 * or a negative error number; it will be passed to kthread_stop().
 *
 * Returns a task_struct or ERR_PTR(-ENOMEM) or ERR_PTR(-EINTR).
 */
struct task_struct *kthread_create_on_node(int (*threadfn)(void *data),
					   void *data, int node,
					   const char namefmt[],
					   ...)
{
	struct task_struct *task;
	va_list args;

	va_start(args, namefmt);
	task = __kthread_create_on_node(threadfn, data, node, namefmt, args, NULL, NULL);
	va_end(args);

	return task;
}
EXPORT_SYMBOL(kthread_create_on_node);

struct task_struct *boot_kthread_create_on_node(const struct boot_kthread_key *key,
						int (*fn)(void *), void *data, int node,
						const char namefmt[], ...)
{
	struct task_struct *p;
	va_list args;

	va_start(args, namefmt);
	p = __kthread_create_on_node(fn, data, node, namefmt, args, key, NULL);
	va_end(args);
	if (key)
		boot_kthread_mark(key, BKT_CREATED, IS_ERR(p) ? 0 : task_pid_nr(p),
				  PTR_ERR_OR_ZERO(p));
	return p;
}

static bool __kthread_bind_mask(struct task_struct *p, const struct cpumask *mask,
				unsigned int state)
{
	if (!wait_task_inactive(p, state)) {
		WARN_ON(1);
		return false;
	}

	scoped_guard (raw_spinlock_irqsave, &p->pi_lock)
		set_cpus_allowed_force(p, mask);

	/* It's safe because the task is inactive. */
	p->flags |= PF_NO_SETAFFINITY;
	return true;
}

static void __kthread_bind(struct task_struct *p, unsigned int cpu, unsigned int state)
{
	__kthread_bind_mask(p, cpumask_of(cpu), state);
}

void boot_kthread_bind_mask(struct task_struct *p, const struct cpumask *mask,
			    const struct boot_kthread_key *key)
{
	struct kthread *kthread = to_kthread(p);
	bool bound;

	boot_kthread_mark(key, BKT_BIND_BEGIN, task_pid_nr(p), 0);
	bound = __kthread_bind_mask(p, mask, TASK_UNINTERRUPTIBLE);
	WARN_ON_ONCE(kthread->started);
	boot_kthread_mark(key, BKT_BIND_END, task_pid_nr(p), bound ? 0 : -EBUSY);
}

void kthread_bind_mask(struct task_struct *p, const struct cpumask *mask)
{
	boot_kthread_bind_mask(p, mask, NULL);
}

/**
 * kthread_bind - bind a just-created kthread to a cpu.
 * @p: thread created by kthread_create().
 * @cpu: cpu (might not be online, must be possible) for @k to run on.
 *
 * Description: This function is equivalent to set_cpus_allowed(),
 * except that @cpu doesn't need to be online, and the thread must be
 * stopped (i.e., just returned from kthread_create()).
 */
void kthread_bind(struct task_struct *p, unsigned int cpu)
{
	struct kthread *kthread = to_kthread(p);
	__kthread_bind(p, cpu, TASK_UNINTERRUPTIBLE);
	WARN_ON_ONCE(kthread->started);
}
EXPORT_SYMBOL(kthread_bind);

struct task_struct *boot_kthread_create_on_cpu(const struct boot_kthread_key *key,
					       int (*fn)(void *), void *data,
					       unsigned int cpu, const char namefmt[])
{
	struct task_struct *p;

	p = boot_kthread_create_on_node(key, fn, data, cpu_to_node(cpu), namefmt, cpu);
	if (IS_ERR(p))
		return p;
	boot_kthread_bind_mask(p, cpumask_of(cpu), key);
	/* CPU hotplug needs to bind again when unparking the thread. */
	to_kthread(p)->cpu = cpu;
	return p;
}

/**
 * kthread_create_on_cpu - Create a cpu bound kthread
 * @threadfn: the function to run until signal_pending(current).
 * @data: data ptr for @threadfn.
 * @cpu: The cpu on which the thread should be bound,
 * @namefmt: printf-style name for the thread. Format is restricted
 *	     to "name.*%u". Code fills in cpu number.
 *
 * Description: This helper function creates and names a kernel thread
 */
struct task_struct *kthread_create_on_cpu(int (*threadfn)(void *data),
					  void *data, unsigned int cpu,
					  const char *namefmt)
{
	return boot_kthread_create_on_cpu(NULL, threadfn, data, cpu, namefmt);
}
EXPORT_SYMBOL(kthread_create_on_cpu);

void kthread_set_per_cpu(struct task_struct *k, int cpu)
{
	struct kthread *kthread = to_kthread(k);
	if (!kthread)
		return;

	WARN_ON_ONCE(!(k->flags & PF_NO_SETAFFINITY));

	if (cpu < 0) {
		clear_bit(KTHREAD_IS_PER_CPU, &kthread->flags);
		return;
	}

	kthread->cpu = cpu;
	set_bit(KTHREAD_IS_PER_CPU, &kthread->flags);
}

bool kthread_is_per_cpu(struct task_struct *p)
{
	struct kthread *kthread = tsk_is_kthread(p);
	if (!kthread)
		return false;

	return test_bit(KTHREAD_IS_PER_CPU, &kthread->flags);
}

#ifdef CONFIG_HOTPLUG_PARALLEL
bool __init kthread_boot_bind_parked(struct task_struct *k, unsigned int cpu)
{
	struct kthread *kt = to_kthread(k);

	return kt->cpu == cpu && test_bit(KTHREAD_IS_PER_CPU, &kt->flags) &&
		test_bit(KTHREAD_SHOULD_PARK, &kt->flags) &&
		__kthread_bind_mask(k, cpumask_of(cpu), TASK_PARKED);
}

void kthread_boot_unpark_bound(struct task_struct *k)
{
	struct kthread *kt = to_kthread(k);

	if (kt->cpu != raw_smp_processor_id() ||
	    !test_and_clear_bit(KTHREAD_SHOULD_PARK, &kt->flags))
		panic("CPUHP: invalid prebound hotplug thread");
	wake_up_state(k, TASK_PARKED);
}
#endif

/**
 * kthread_unpark - unpark a thread created by kthread_create().
 * @k:		thread created by kthread_create().
 *
 * Sets kthread_should_park() for @k to return false, wakes it, and
 * waits for it to return. If the thread is marked percpu then its
 * bound to the cpu again.
 */
void kthread_unpark(struct task_struct *k)
{
	struct kthread *kthread = to_kthread(k);

	if (!test_bit(KTHREAD_SHOULD_PARK, &kthread->flags))
		return;
	/*
	 * Newly created kthread was parked when the CPU was offline.
	 * The binding was lost and we need to set it again.
	 */
	if (test_bit(KTHREAD_IS_PER_CPU, &kthread->flags))
		__kthread_bind(k, kthread->cpu, TASK_PARKED);

	clear_bit(KTHREAD_SHOULD_PARK, &kthread->flags);
	/*
	 * __kthread_parkme() will either see !SHOULD_PARK or get the wakeup.
	 */
	wake_up_state(k, TASK_PARKED);
}
EXPORT_SYMBOL_GPL(kthread_unpark);

/**
 * kthread_park - park a thread created by kthread_create().
 * @k: thread created by kthread_create().
 *
 * Sets kthread_should_park() for @k to return true, wakes it, and
 * waits for it to return. This can also be called after kthread_create()
 * instead of calling wake_up_process(): the thread will park without
 * calling threadfn().
 *
 * Returns 0 if the thread is parked, -ENOSYS if the thread exited.
 * If called by the kthread itself just the park bit is set.
 */
int kthread_park(struct task_struct *k)
{
	struct kthread *kthread = to_kthread(k);

	if (WARN_ON(k->flags & PF_EXITING))
		return -ENOSYS;

	if (WARN_ON_ONCE(test_bit(KTHREAD_SHOULD_PARK, &kthread->flags)))
		return -EBUSY;

	set_bit(KTHREAD_SHOULD_PARK, &kthread->flags);
	if (k != current) {
		wake_up_process(k);
		/*
		 * Wait for __kthread_parkme() to complete(), this means we
		 * _will_ have TASK_PARKED and are about to call schedule().
		 */
		wait_for_completion(&kthread->parked);
		/*
		 * Now wait for that schedule() to complete and the task to
		 * get scheduled out.
		 */
		WARN_ON_ONCE(!wait_task_inactive(k, TASK_PARKED));
	}

	return 0;
}
EXPORT_SYMBOL_GPL(kthread_park);

/**
 * kthread_stop - stop a thread created by kthread_create().
 * @k: thread created by kthread_create().
 *
 * Sets kthread_should_stop() for @k to return true, wakes it, and
 * waits for it to exit. This can also be called after kthread_create()
 * instead of calling wake_up_process(): the thread will exit without
 * calling threadfn().
 *
 * If threadfn() may call kthread_exit() itself, the caller must ensure
 * task_struct can't go away.
 *
 * Returns the result of threadfn(), or %-EINTR if wake_up_process()
 * was never called.
 */
int kthread_stop(struct task_struct *k)
{
	struct kthread *kthread;
	int ret;

	trace_sched_kthread_stop(k);

	get_task_struct(k);
	kthread = to_kthread(k);
	set_bit(KTHREAD_SHOULD_STOP, &kthread->flags);
	kthread_unpark(k);
	set_tsk_thread_flag(k, TIF_NOTIFY_SIGNAL);
	wake_up_process(k);
	wait_for_completion(&kthread->exited);
	ret = kthread->result;
	put_task_struct(k);

	trace_sched_kthread_stop_ret(ret);
	return ret;
}
EXPORT_SYMBOL(kthread_stop);

/**
 * kthread_stop_put - stop a thread and put its task struct
 * @k: thread created by kthread_create().
 *
 * Stops a thread created by kthread_create() and put its task_struct.
 * Only use when holding an extra task struct reference obtained by
 * calling get_task_struct().
 */
int kthread_stop_put(struct task_struct *k)
{
	int ret;

	ret = kthread_stop(k);
	put_task_struct(k);
	return ret;
}
EXPORT_SYMBOL(kthread_stop_put);

int kthreadd(void *unused)
{
	static const char comm[TASK_COMM_LEN] = "kthreadd";
	struct task_struct *tsk = current;

	/* Setup a clean context for our children to inherit. */
	set_task_comm(tsk, comm);
	ignore_signals(tsk);
	set_mems_allowed(node_states[N_MEMORY]);

	current->flags |= PF_NOFREEZE;
	cgroup_init_kthreadd();

	kthread_affine_node();

	for (;;) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (list_empty(&kthread_create_list))
			schedule();
		__set_current_state(TASK_RUNNING);

		spin_lock(&kthread_create_lock);
		while (!list_empty(&kthread_create_list)) {
			struct kthread_create_info *create;

			create = list_entry(kthread_create_list.next,
					    struct kthread_create_info, list);
			create = kthprio_pick(create);
#ifdef HAVE_CPUHP_BOOT_PREFETCH
			if (create->observed.queued)
				create->observed.picked = boot_wait_clock();
#endif
			list_del_init(&create->list);
			boot_kthread_mark(&create->boot_key, BKT_DEQUEUE, 0, 0);
			spin_unlock(&kthread_create_lock);

			create_kthread(create);

			spin_lock(&kthread_create_lock);
		}
		spin_unlock(&kthread_create_lock);
	}

	return 0;
}

/**
 * kthread_affine_preferred - Define a kthread's preferred affinity
 * @p: thread created by kthread_create().
 * @mask: preferred mask of CPUs (might not be online, must be possible) for @p
 *        to run on.
 *
 * Similar to kthread_bind_mask() except that the affinity is not a requirement
 * but rather a preference that can be constrained by CPU isolation or CPU hotplug.
 * Must be called before the first wakeup of the kthread.
 *
 * Returns 0 if the affinity has been applied.
 */
int kthread_affine_preferred(struct task_struct *p, const struct cpumask *mask)
{
	struct kthread *kthread = to_kthread(p);
	cpumask_var_t affinity;
	int ret = 0;

	if (!wait_task_inactive(p, TASK_UNINTERRUPTIBLE) || kthread->started) {
		WARN_ON(1);
		return -EINVAL;
	}

	WARN_ON_ONCE(kthread->preferred_affinity);

	if (!zalloc_cpumask_var(&affinity, GFP_KERNEL))
		return -ENOMEM;

	kthread->preferred_affinity = kzalloc_obj(struct cpumask);
	if (!kthread->preferred_affinity) {
		ret = -ENOMEM;
		goto out;
	}

	mutex_lock(&kthread_affinity_lock);
	cpumask_copy(kthread->preferred_affinity, mask);
	WARN_ON_ONCE(!list_empty(&kthread->affinity_node));
	list_add_tail(&kthread->affinity_node, &kthread_affinity_list);
	kthread_fetch_affinity(kthread, affinity);

	scoped_guard (raw_spinlock_irqsave, &p->pi_lock)
		set_cpus_allowed_force(p, affinity);

	mutex_unlock(&kthread_affinity_lock);
out:
	free_cpumask_var(affinity);

	return ret;
}
EXPORT_SYMBOL_GPL(kthread_affine_preferred);

static int kthreads_update_affinity(bool force)
{
	cpumask_var_t affinity;
	struct kthread *k;
	int ret;

	guard(mutex)(&kthread_affinity_lock);

	if (list_empty(&kthread_affinity_list))
		return 0;

	if (!zalloc_cpumask_var(&affinity, GFP_KERNEL))
		return -ENOMEM;

	ret = 0;

	list_for_each_entry(k, &kthread_affinity_list, affinity_node) {
		if (WARN_ON_ONCE((k->task->flags & PF_NO_SETAFFINITY) ||
				 kthread_is_per_cpu(k->task))) {
			ret = -EINVAL;
			continue;
		}

		/*
		 * Unbound kthreads without preferred affinity are already affine
		 * to housekeeping, whether those CPUs are online or not. So no need
		 * to handle newly online CPUs for them. However housekeeping changes
		 * have to be applied.
		 *
		 * But kthreads with a preferred affinity or node are different:
		 * if none of their preferred CPUs are online and part of
		 * housekeeping at the same time, they must be affine to housekeeping.
		 * But as soon as one of their preferred CPU becomes online, they must
		 * be affine to them.
		 */
		if (force || k->preferred_affinity || k->node != NUMA_NO_NODE) {
			kthread_fetch_affinity(k, affinity);
			set_cpus_allowed_ptr(k->task, affinity);
		}
	}

	free_cpumask_var(affinity);

	return ret;
}

/**
 * kthreads_update_housekeeping - Update kthreads affinity on cpuset change
 *
 * When cpuset changes a partition type to/from "isolated" or updates related
 * cpumasks, propagate the housekeeping cpumask change to preferred kthreads
 * affinity.
 *
 * Returns 0 if successful, -ENOMEM if temporary mask couldn't
 * be allocated or -EINVAL in case of internal error.
 */
int kthreads_update_housekeeping(void)
{
	return kthreads_update_affinity(true);
}

/*
 * Re-affine kthreads according to their preferences
 * and the newly online CPU. The CPU down part is handled
 * by select_fallback_rq() which default re-affines to
 * housekeepers from other nodes in case the preferred
 * affinity doesn't apply anymore.
 */
static int kthreads_online_cpu(unsigned int cpu)
{
	return kthreads_update_affinity(false);
}

static int __init kthreads_init(void)
{
	pr_info("CPUHP boot creators request: requested=%u invalid=%u effective=0\n",
		boot_creators_nr, boot_creators_invalid);
	return cpuhp_setup_state_boot(CPUHP_AP_KTHREADS_ONLINE, "kthreads:online", true,
				     kthreads_online_cpu, NULL, CPUHP_BULK_ONCE);
}
early_initcall(kthreads_init);

void __kthread_init_worker(struct kthread_worker *worker,
				const char *name,
				struct lock_class_key *key)
{
	memset(worker, 0, sizeof(struct kthread_worker));
	raw_spin_lock_init(&worker->lock);
	lockdep_set_class_and_name(&worker->lock, key, name);
	INIT_LIST_HEAD(&worker->work_list);
	INIT_LIST_HEAD(&worker->delayed_work_list);
}
EXPORT_SYMBOL_GPL(__kthread_init_worker);

/**
 * kthread_worker_fn - kthread function to process kthread_worker
 * @worker_ptr: pointer to initialized kthread_worker
 *
 * This function implements the main cycle of kthread worker. It processes
 * work_list until it is stopped with kthread_stop(). It sleeps when the queue
 * is empty.
 *
 * The works are not allowed to keep any locks, disable preemption or interrupts
 * when they finish. There is defined a safe point for freezing when one work
 * finishes and before a new one is started.
 *
 * Also the works must not be handled by more than one worker at the same time,
 * see also kthread_queue_work().
 */
int kthread_worker_fn(void *worker_ptr)
{
	struct kthread_worker *worker = worker_ptr;
	struct kthread_work *work;

	/*
	 * FIXME: Update the check and remove the assignment when all kthread
	 * worker users are created using kthread_create_worker*() functions.
	 */
	WARN_ON(worker->task && worker->task != current);
	worker->task = current;

	if (worker->flags & KTW_FREEZABLE)
		set_freezable();

repeat:
	set_current_state(TASK_INTERRUPTIBLE);	/* mb paired w/ kthread_stop */

	if (kthread_should_stop()) {
		__set_current_state(TASK_RUNNING);
		raw_spin_lock_irq(&worker->lock);
		worker->task = NULL;
		raw_spin_unlock_irq(&worker->lock);
		return 0;
	}

	work = NULL;
	raw_spin_lock_irq(&worker->lock);
	if (!list_empty(&worker->work_list)) {
		work = list_first_entry(&worker->work_list,
					struct kthread_work, node);
		list_del_init(&work->node);
	}
	worker->current_work = work;
	raw_spin_unlock_irq(&worker->lock);

	if (work) {
		kthread_work_func_t func = work->func;
		__set_current_state(TASK_RUNNING);
		trace_sched_kthread_work_execute_start(work);
		work->func(work);
		/*
		 * Avoid dereferencing work after this point.  The trace
		 * event only cares about the address.
		 */
		trace_sched_kthread_work_execute_end(work, func);
	} else if (!freezing(current)) {
		schedule();
	} else {
		/*
		 * Handle the case where the current remains
		 * TASK_INTERRUPTIBLE. try_to_freeze() expects
		 * the current to be TASK_RUNNING.
		 */
		__set_current_state(TASK_RUNNING);
	}

	try_to_freeze();
	cond_resched();
	goto repeat;
}
EXPORT_SYMBOL_GPL(kthread_worker_fn);

static __printf(3, 0) struct kthread_worker *
__kthread_create_worker_on_node(unsigned int flags, int node,
				const char namefmt[], va_list args,
				struct boot_fork_observation *observe,
				const struct boot_kthread_key *key)
{
	struct kthread_worker *worker;
	struct task_struct *task;

	worker = kzalloc_obj(*worker);
	if (!worker)
		return ERR_PTR(-ENOMEM);

	kthread_init_worker(worker);

	task = __kthread_create_on_node(kthread_worker_fn, worker,
					node, namefmt, args, key, observe);
	if (IS_ERR(task))
		goto fail_task;

	worker->flags = flags;
	worker->task = task;

	return worker;

fail_task:
	kfree(worker);
	return ERR_CAST(task);
}

/**
 * kthread_create_worker_on_node - create a kthread worker
 * @flags: flags modifying the default behavior of the worker
 * @node: task structure for the thread is allocated on this node
 * @namefmt: printf-style name for the kthread worker (task).
 *
 * Returns a pointer to the allocated worker on success, ERR_PTR(-ENOMEM)
 * when the needed structures could not get allocated, and ERR_PTR(-EINTR)
 * when the caller was killed by a fatal signal.
 */
struct kthread_worker *
kthread_create_worker_on_node(unsigned int flags, int node, const char namefmt[], ...)
{
	struct kthread_worker *worker;
	va_list args;

	va_start(args, namefmt);
	worker = __kthread_create_worker_on_node(flags, node, namefmt, args, NULL, NULL);
	va_end(args);

	return worker;
}
EXPORT_SYMBOL(kthread_create_worker_on_node);

#ifdef HAVE_CPUHP_BOOT_PREFETCH
/* Boost and nocb workers keep the ordinary untagged route. */
struct task_struct *boot_rcu_create(struct boot_rcu_worker *w, int (*fn)(void *),
				    void *data, const char *fmt, ...)
{
	struct task_struct *p;
	va_list args;

	va_start(args, fmt);
	if (w)
		w->begin = boot_wait_clock();
	p = __kthread_create_on_node(fn, data, NUMA_NO_NODE, fmt, args, NULL,
				     w ? &w->fork : NULL);
	if (w) {
		w->returned = boot_wait_clock();
		w->error = PTR_ERR_OR_ZERO(p);
	}
	va_end(args);
	return p;
}

struct kthread_worker *boot_rcu_create_worker(unsigned int target, struct boot_rcu_worker *w,
					      const char *fmt, ...)
{
	const struct boot_kthread_key key = { .kind = BKT_RCU_EXP, .target = target };
	bool attempt = boot_rcu_exp_direct && system_state == SYSTEM_SCHEDULING &&
		       cpuhp_owner_shared() && cpuhp_in_boot_cohort(target) &&
		       boot_bulk_fork_target(target) && !cpu_online(target);
	struct kthread_worker *worker;
	va_list args;

	va_start(args, fmt);
	if (w)
		w->begin = boot_wait_clock();
	worker = __kthread_create_worker_on_node(0, NUMA_NO_NODE, fmt, args,
						 w ? &w->fork : NULL, attempt ? &key : NULL);
	if (w) {
		w->returned = boot_wait_clock();
		w->error = PTR_ERR_OR_ZERO(worker);
	}
	va_end(args);
	return worker;
}
#endif

/**
 * kthread_create_worker_on_cpu - create a kthread worker and bind it
 *	to a given CPU and the associated NUMA node.
 * @cpu: CPU number
 * @flags: flags modifying the default behavior of the worker
 * @namefmt: printf-style name for the thread. Format is restricted
 *	     to "name.*%u". Code fills in cpu number.
 *
 * Use a valid CPU number if you want to bind the kthread worker
 * to the given CPU and the associated NUMA node.
 *
 * A good practice is to add the cpu number also into the worker name.
 * For example, use kthread_create_worker_on_cpu(cpu, "helper/%d", cpu).
 *
 * CPU hotplug:
 * The kthread worker API is simple and generic. It just provides a way
 * to create, use, and destroy workers.
 *
 * It is up to the API user how to handle CPU hotplug. They have to decide
 * how to handle pending work items, prevent queuing new ones, and
 * restore the functionality when the CPU goes off and on. There are a
 * few catches:
 *
 *    - CPU affinity gets lost when it is scheduled on an offline CPU.
 *
 *    - The worker might not exist when the CPU was off when the user
 *      created the workers.
 *
 * Good practice is to implement two CPU hotplug callbacks and to
 * destroy/create the worker when the CPU goes down/up.
 *
 * Return:
 * The pointer to the allocated worker on success, ERR_PTR(-ENOMEM)
 * when the needed structures could not get allocated, and ERR_PTR(-EINTR)
 * when the caller was killed by a fatal signal.
 */
struct kthread_worker *
kthread_create_worker_on_cpu(int cpu, unsigned int flags,
			     const char namefmt[])
{
	struct kthread_worker *worker;

	worker = kthread_create_worker_on_node(flags, cpu_to_node(cpu), namefmt, cpu);
	if (!IS_ERR(worker))
		kthread_bind(worker->task, cpu);

	return worker;
}
EXPORT_SYMBOL(kthread_create_worker_on_cpu);

/*
 * Returns true when the work could not be queued at the moment.
 * It happens when it is already pending in a worker list
 * or when it is being cancelled.
 */
static inline bool queuing_blocked(struct kthread_worker *worker,
				   struct kthread_work *work)
{
	lockdep_assert_held(&worker->lock);

	return !list_empty(&work->node) || work->canceling;
}

static void kthread_insert_work_sanity_check(struct kthread_worker *worker,
					     struct kthread_work *work)
{
	lockdep_assert_held(&worker->lock);
	WARN_ON_ONCE(!list_empty(&work->node));
	/* Do not use a work with >1 worker, see kthread_queue_work() */
	WARN_ON_ONCE(work->worker && work->worker != worker);
}

/* insert @work before @pos in @worker */
static void kthread_insert_work(struct kthread_worker *worker,
				struct kthread_work *work,
				struct list_head *pos)
{
	kthread_insert_work_sanity_check(worker, work);

	trace_sched_kthread_work_queue_work(worker, work);

	list_add_tail(&work->node, pos);
	work->worker = worker;
	if (!worker->current_work && likely(worker->task))
		wake_up_process(worker->task);
}

/**
 * kthread_queue_work - queue a kthread_work
 * @worker: target kthread_worker
 * @work: kthread_work to queue
 *
 * Queue @work to work processor @task for async execution.  @task
 * must have been created with kthread_create_worker().  Returns %true
 * if @work was successfully queued, %false if it was already pending.
 *
 * Reinitialize the work if it needs to be used by another worker.
 * For example, when the worker was stopped and started again.
 */
bool kthread_queue_work(struct kthread_worker *worker,
			struct kthread_work *work)
{
	bool ret = false;
	unsigned long flags;

	raw_spin_lock_irqsave(&worker->lock, flags);
	if (!queuing_blocked(worker, work)) {
		kthread_insert_work(worker, work, &worker->work_list);
		ret = true;
	}
	raw_spin_unlock_irqrestore(&worker->lock, flags);
	return ret;
}
EXPORT_SYMBOL_GPL(kthread_queue_work);

/**
 * kthread_delayed_work_timer_fn - callback that queues the associated kthread
 *	delayed work when the timer expires.
 * @t: pointer to the expired timer
 *
 * The format of the function is defined by struct timer_list.
 * It should have been called from irqsafe timer with irq already off.
 */
void kthread_delayed_work_timer_fn(struct timer_list *t)
{
	struct kthread_delayed_work *dwork = timer_container_of(dwork, t,
								timer);
	struct kthread_work *work = &dwork->work;
	struct kthread_worker *worker = work->worker;
	unsigned long flags;

	/*
	 * This might happen when a pending work is reinitialized.
	 * It means that it is used a wrong way.
	 */
	if (WARN_ON_ONCE(!worker))
		return;

	raw_spin_lock_irqsave(&worker->lock, flags);
	/* Work must not be used with >1 worker, see kthread_queue_work(). */
	WARN_ON_ONCE(work->worker != worker);

	/* Move the work from worker->delayed_work_list. */
	WARN_ON_ONCE(list_empty(&work->node));
	list_del_init(&work->node);
	if (!work->canceling)
		kthread_insert_work(worker, work, &worker->work_list);

	raw_spin_unlock_irqrestore(&worker->lock, flags);
}
EXPORT_SYMBOL(kthread_delayed_work_timer_fn);

static void __kthread_queue_delayed_work(struct kthread_worker *worker,
					 struct kthread_delayed_work *dwork,
					 unsigned long delay)
{
	struct timer_list *timer = &dwork->timer;
	struct kthread_work *work = &dwork->work;

	WARN_ON_ONCE(timer->function != kthread_delayed_work_timer_fn);

	/*
	 * If @delay is 0, queue @dwork->work immediately.  This is for
	 * both optimization and correctness.  The earliest @timer can
	 * expire is on the closest next tick and delayed_work users depend
	 * on that there's no such delay when @delay is 0.
	 */
	if (!delay) {
		kthread_insert_work(worker, work, &worker->work_list);
		return;
	}

	/* Be paranoid and try to detect possible races already now. */
	kthread_insert_work_sanity_check(worker, work);

	list_add(&work->node, &worker->delayed_work_list);
	work->worker = worker;
	timer->expires = jiffies + delay;
	add_timer(timer);
}

/**
 * kthread_queue_delayed_work - queue the associated kthread work
 *	after a delay.
 * @worker: target kthread_worker
 * @dwork: kthread_delayed_work to queue
 * @delay: number of jiffies to wait before queuing
 *
 * If the work has not been pending it starts a timer that will queue
 * the work after the given @delay. If @delay is zero, it queues the
 * work immediately.
 *
 * Return: %false if the @work has already been pending. It means that
 * either the timer was running or the work was queued. It returns %true
 * otherwise.
 */
bool kthread_queue_delayed_work(struct kthread_worker *worker,
				struct kthread_delayed_work *dwork,
				unsigned long delay)
{
	struct kthread_work *work = &dwork->work;
	unsigned long flags;
	bool ret = false;

	raw_spin_lock_irqsave(&worker->lock, flags);

	if (!queuing_blocked(worker, work)) {
		__kthread_queue_delayed_work(worker, dwork, delay);
		ret = true;
	}

	raw_spin_unlock_irqrestore(&worker->lock, flags);
	return ret;
}
EXPORT_SYMBOL_GPL(kthread_queue_delayed_work);

struct kthread_flush_work {
	struct kthread_work	work;
	struct completion	done;
};

static void kthread_flush_work_fn(struct kthread_work *work)
{
	struct kthread_flush_work *fwork =
		container_of(work, struct kthread_flush_work, work);
	complete(&fwork->done);
}

/**
 * kthread_flush_work - flush a kthread_work
 * @work: work to flush
 *
 * If @work is queued or executing, wait for it to finish execution.
 */
void kthread_flush_work(struct kthread_work *work)
{
	struct kthread_flush_work fwork = {
		KTHREAD_WORK_INIT(fwork.work, kthread_flush_work_fn),
		COMPLETION_INITIALIZER_ONSTACK(fwork.done),
	};
	struct kthread_worker *worker;
	bool noop = false;

	worker = work->worker;
	if (!worker)
		return;

	raw_spin_lock_irq(&worker->lock);
	/* Work must not be used with >1 worker, see kthread_queue_work(). */
	WARN_ON_ONCE(work->worker != worker);

	if (!list_empty(&work->node))
		kthread_insert_work(worker, &fwork.work, work->node.next);
	else if (worker->current_work == work)
		kthread_insert_work(worker, &fwork.work,
				    worker->work_list.next);
	else
		noop = true;

	raw_spin_unlock_irq(&worker->lock);

	if (!noop)
		wait_for_completion(&fwork.done);
}
EXPORT_SYMBOL_GPL(kthread_flush_work);

/*
 * Make sure that the timer is neither set nor running and could
 * not manipulate the work list_head any longer.
 *
 * The function is called under worker->lock. The lock is temporary
 * released but the timer can't be set again in the meantime.
 */
static void kthread_cancel_delayed_work_timer(struct kthread_work *work,
					      unsigned long *flags)
{
	struct kthread_delayed_work *dwork =
		container_of(work, struct kthread_delayed_work, work);
	struct kthread_worker *worker = work->worker;

	/*
	 * timer_delete_sync() must be called to make sure that the timer
	 * callback is not running. The lock must be temporary released
	 * to avoid a deadlock with the callback. In the meantime,
	 * any queuing is blocked by setting the canceling counter.
	 */
	work->canceling++;
	raw_spin_unlock_irqrestore(&worker->lock, *flags);
	timer_delete_sync(&dwork->timer);
	raw_spin_lock_irqsave(&worker->lock, *flags);
	work->canceling--;
}

/*
 * This function removes the work from the worker queue.
 *
 * It is called under worker->lock. The caller must make sure that
 * the timer used by delayed work is not running, e.g. by calling
 * kthread_cancel_delayed_work_timer().
 *
 * The work might still be in use when this function finishes. See the
 * current_work proceed by the worker.
 *
 * Return: %true if @work was pending and successfully canceled,
 *	%false if @work was not pending
 */
static bool __kthread_cancel_work(struct kthread_work *work)
{
	/*
	 * Try to remove the work from a worker list. It might either
	 * be from worker->work_list or from worker->delayed_work_list.
	 */
	if (!list_empty(&work->node)) {
		list_del_init(&work->node);
		return true;
	}

	return false;
}

/**
 * kthread_mod_delayed_work - modify delay of or queue a kthread delayed work
 * @worker: kthread worker to use
 * @dwork: kthread delayed work to queue
 * @delay: number of jiffies to wait before queuing
 *
 * If @dwork is idle, equivalent to kthread_queue_delayed_work(). Otherwise,
 * modify @dwork's timer so that it expires after @delay. If @delay is zero,
 * @work is guaranteed to be queued immediately.
 *
 * Return: %false if @dwork was idle and queued, %true otherwise.
 *
 * A special case is when the work is being canceled in parallel.
 * It might be caused either by the real kthread_cancel_delayed_work_sync()
 * or yet another kthread_mod_delayed_work() call. We let the other command
 * win and return %true here. The return value can be used for reference
 * counting and the number of queued works stays the same. Anyway, the caller
 * is supposed to synchronize these operations a reasonable way.
 *
 * This function is safe to call from any context including IRQ handler.
 * See __kthread_cancel_work() and kthread_delayed_work_timer_fn()
 * for details.
 */
bool kthread_mod_delayed_work(struct kthread_worker *worker,
			      struct kthread_delayed_work *dwork,
			      unsigned long delay)
{
	struct kthread_work *work = &dwork->work;
	unsigned long flags;
	int ret;

	raw_spin_lock_irqsave(&worker->lock, flags);

	/* Do not bother with canceling when never queued. */
	if (!work->worker) {
		ret = false;
		goto fast_queue;
	}

	/* Work must not be used with >1 worker, see kthread_queue_work() */
	WARN_ON_ONCE(work->worker != worker);

	/*
	 * Temporary cancel the work but do not fight with another command
	 * that is canceling the work as well.
	 *
	 * It is a bit tricky because of possible races with another
	 * mod_delayed_work() and cancel_delayed_work() callers.
	 *
	 * The timer must be canceled first because worker->lock is released
	 * when doing so. But the work can be removed from the queue (list)
	 * only when it can be queued again so that the return value can
	 * be used for reference counting.
	 */
	kthread_cancel_delayed_work_timer(work, &flags);
	if (work->canceling) {
		/* The number of works in the queue does not change. */
		ret = true;
		goto out;
	}
	ret = __kthread_cancel_work(work);

fast_queue:
	__kthread_queue_delayed_work(worker, dwork, delay);
out:
	raw_spin_unlock_irqrestore(&worker->lock, flags);
	return ret;
}
EXPORT_SYMBOL_GPL(kthread_mod_delayed_work);

static bool __kthread_cancel_work_sync(struct kthread_work *work, bool is_dwork)
{
	struct kthread_worker *worker = work->worker;
	unsigned long flags;
	int ret = false;

	if (!worker)
		goto out;

	raw_spin_lock_irqsave(&worker->lock, flags);
	/* Work must not be used with >1 worker, see kthread_queue_work(). */
	WARN_ON_ONCE(work->worker != worker);

	if (is_dwork)
		kthread_cancel_delayed_work_timer(work, &flags);

	ret = __kthread_cancel_work(work);

	if (worker->current_work != work)
		goto out_fast;

	/*
	 * The work is in progress and we need to wait with the lock released.
	 * In the meantime, block any queuing by setting the canceling counter.
	 */
	work->canceling++;
	raw_spin_unlock_irqrestore(&worker->lock, flags);
	kthread_flush_work(work);
	raw_spin_lock_irqsave(&worker->lock, flags);
	work->canceling--;

out_fast:
	raw_spin_unlock_irqrestore(&worker->lock, flags);
out:
	return ret;
}

/**
 * kthread_cancel_work_sync - cancel a kthread work and wait for it to finish
 * @work: the kthread work to cancel
 *
 * Cancel @work and wait for its execution to finish.  This function
 * can be used even if the work re-queues itself. On return from this
 * function, @work is guaranteed to be not pending or executing on any CPU.
 *
 * kthread_cancel_work_sync(&delayed_work->work) must not be used for
 * delayed_work's. Use kthread_cancel_delayed_work_sync() instead.
 *
 * The caller must ensure that the worker on which @work was last
 * queued can't be destroyed before this function returns.
 *
 * Return: %true if @work was pending, %false otherwise.
 */
bool kthread_cancel_work_sync(struct kthread_work *work)
{
	return __kthread_cancel_work_sync(work, false);
}
EXPORT_SYMBOL_GPL(kthread_cancel_work_sync);

/**
 * kthread_cancel_delayed_work_sync - cancel a kthread delayed work and
 *	wait for it to finish.
 * @dwork: the kthread delayed work to cancel
 *
 * This is kthread_cancel_work_sync() for delayed works.
 *
 * Return: %true if @dwork was pending, %false otherwise.
 */
bool kthread_cancel_delayed_work_sync(struct kthread_delayed_work *dwork)
{
	return __kthread_cancel_work_sync(&dwork->work, true);
}
EXPORT_SYMBOL_GPL(kthread_cancel_delayed_work_sync);

/**
 * kthread_flush_worker - flush all current works on a kthread_worker
 * @worker: worker to flush
 *
 * Wait until all currently executing or pending works on @worker are
 * finished.
 */
void kthread_flush_worker(struct kthread_worker *worker)
{
	struct kthread_flush_work fwork = {
		KTHREAD_WORK_INIT(fwork.work, kthread_flush_work_fn),
		COMPLETION_INITIALIZER_ONSTACK(fwork.done),
	};

	kthread_queue_work(worker, &fwork.work);
	wait_for_completion(&fwork.done);
}
EXPORT_SYMBOL_GPL(kthread_flush_worker);

/**
 * kthread_destroy_worker - destroy a kthread worker
 * @worker: worker to be destroyed
 *
 * Flush and destroy @worker.  The simple flush is enough because the kthread
 * worker API is used only in trivial scenarios.  There are no multi-step state
 * machines needed.
 *
 * Note that this function is not responsible for handling delayed work, so
 * caller should be responsible for queuing or canceling all delayed work items
 * before invoke this function.
 */
void kthread_destroy_worker(struct kthread_worker *worker)
{
	struct task_struct *task;

	task = worker->task;
	if (WARN_ON(!task))
		return;

	kthread_flush_worker(worker);
	kthread_stop(task);
	WARN_ON(!list_empty(&worker->delayed_work_list));
	WARN_ON(!list_empty(&worker->work_list));
	kfree(worker);
}
EXPORT_SYMBOL(kthread_destroy_worker);

/**
 * kthread_use_mm - make the calling kthread operate on an address space
 * @mm: address space to operate on
 */
void kthread_use_mm(struct mm_struct *mm)
{
	struct mm_struct *active_mm;
	struct task_struct *tsk = current;

	WARN_ON_ONCE(!(tsk->flags & PF_KTHREAD));
	WARN_ON_ONCE(tsk->mm);

	/*
	 * It is possible for mm to be the same as tsk->active_mm, but
	 * we must still mmgrab(mm) and mmdrop_lazy_tlb(active_mm),
	 * because these references are not equivalent.
	 */
	mmgrab(mm);

	task_lock(tsk);
	/* Hold off tlb flush IPIs while switching mm's */
	local_irq_disable();
	active_mm = tsk->active_mm;
	tsk->active_mm = mm;
	tsk->mm = mm;
	membarrier_update_current_mm(mm);
	switch_mm_irqs_off(active_mm, mm, tsk);
	local_irq_enable();
	task_unlock(tsk);
#ifdef finish_arch_post_lock_switch
	finish_arch_post_lock_switch();
#endif

	/*
	 * When a kthread starts operating on an address space, the loop
	 * in membarrier_{private,global}_expedited() may not observe
	 * that tsk->mm, and not issue an IPI. Membarrier requires a
	 * memory barrier after storing to tsk->mm, before accessing
	 * user-space memory. A full memory barrier for membarrier
	 * {PRIVATE,GLOBAL}_EXPEDITED is implicitly provided by
	 * mmdrop_lazy_tlb().
	 */
	mmdrop_lazy_tlb(active_mm);
}
EXPORT_SYMBOL_GPL(kthread_use_mm);

/**
 * kthread_unuse_mm - reverse the effect of kthread_use_mm()
 * @mm: address space to operate on
 */
void kthread_unuse_mm(struct mm_struct *mm)
{
	struct task_struct *tsk = current;

	WARN_ON_ONCE(!(tsk->flags & PF_KTHREAD));
	WARN_ON_ONCE(!tsk->mm);

	task_lock(tsk);
	/*
	 * When a kthread stops operating on an address space, the loop
	 * in membarrier_{private,global}_expedited() may not observe
	 * that tsk->mm, and not issue an IPI. Membarrier requires a
	 * memory barrier after accessing user-space memory, before
	 * clearing tsk->mm.
	 */
	smp_mb__after_spinlock();
	local_irq_disable();
	tsk->mm = NULL;
	membarrier_update_current_mm(NULL);
	mmgrab_lazy_tlb(mm);
	/* active_mm is still 'mm' */
	enter_lazy_tlb(mm, tsk);
	local_irq_enable();
	task_unlock(tsk);

	mmdrop(mm);
}
EXPORT_SYMBOL_GPL(kthread_unuse_mm);

#ifdef CONFIG_BLK_CGROUP
/**
 * kthread_associate_blkcg - associate blkcg to current kthread
 * @css: the cgroup info
 *
 * Current thread must be a kthread. The thread is running jobs on behalf of
 * other threads. In some cases, we expect the jobs attach cgroup info of
 * original threads instead of that of current thread. This function stores
 * original thread's cgroup info in current kthread context for later
 * retrieval.
 */
void kthread_associate_blkcg(struct cgroup_subsys_state *css)
{
	struct kthread *kthread;

	if (!(current->flags & PF_KTHREAD))
		return;
	kthread = to_kthread(current);
	if (!kthread)
		return;

	if (kthread->blkcg_css) {
		css_put(kthread->blkcg_css);
		kthread->blkcg_css = NULL;
	}
	if (css) {
		css_get(css);
		kthread->blkcg_css = css;
	}
}
EXPORT_SYMBOL(kthread_associate_blkcg);

/**
 * kthread_blkcg - get associated blkcg css of current kthread
 *
 * Current thread must be a kthread.
 */
struct cgroup_subsys_state *kthread_blkcg(void)
{
	struct kthread *kthread;

	if (current->flags & PF_KTHREAD) {
		kthread = to_kthread(current);
		if (kthread)
			return kthread->blkcg_css;
	}
	return NULL;
}
#endif
