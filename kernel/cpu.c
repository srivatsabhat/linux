// SPDX-License-Identifier: GPL-2.0
/* CPU control.
 * (C) 2001, 2002, 2003, 2004 Rusty Russell
 */
#include <linux/sched/mm.h>
#include <linux/sched/cputime.h>
#include <linux/proc_fs.h>
#include <linux/smp.h>
#include <linux/init.h>
#include <linux/notifier.h>
#include <linux/sched/signal.h>
#include <linux/sched/hotplug.h>
#include <linux/sched/isolation.h>
#include <linux/sched/task.h>
#include <linux/sched/smt.h>
#include <linux/unistd.h>
#include <linux/cpu.h>
#include <linux/cpuhp-start-timing.h>
#include <linux/oom.h>
#include <linux/rcupdate.h>
#include <linux/delay.h>
#include <linux/export.h>
#include <linux/bug.h>
#include <linux/kthread.h>
#include <linux/stop_machine.h>
#include <linux/mutex.h>
#include <linux/gfp.h>
#include <linux/suspend.h>
#include <linux/lockdep.h>
#include <linux/llist.h>
#include <linux/tick.h>
#include <linux/irq.h>
#include <linux/interrupt.h>
#include <linux/nmi.h>
#include <linux/smpboot.h>
#include <linux/relay.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/scs.h>
#include <linux/percpu-rwsem.h>
#include <linux/cpuset.h>
#include <linux/random.h>
#include <linux/cc_platform.h>
#include <linux/parser.h>
#include <linux/workqueue.h>
#include <linux/ring_buffer.h>
#include <linux/context_tracking.h>
#include <linux/debugfs.h>
#include <linux/seq_file.h>

#include <trace/events/power.h>
#define CREATE_TRACE_POINTS
#include <trace/events/cpuhp.h>

#include "smpboot.h"
#include "boot-prep.h"
#include "boot-bulk.h"
#include "boot-rcu.h"

#ifdef HAVE_CPUHP_BOOT_PREFETCH
#include <asm/boot-discovery.h>

struct boot_callback_cost {
	u64 total, longest, longest_begin;
	unsigned int count;
	char name[64];
};

struct boot_ap_cost {
	u64 entry, handoff, thread;
	u64 arch[AW_COUNT];
	struct boot_rcu_cost rcu;
	struct boot_callback_cost prep, starting, online;
};

/* The instrumented boot contexts drain before init memory is released. */
u64 __ref boot_wait_clock(void)
{
	return smp_boot_stamp();
}

void __init boot_role_begin(struct boot_role_wait *r, const char *name)
{
	if (r) {
		r->name = name;
		r->runtime = task_sched_runtime(current);
		r->begin = smp_boot_stamp();
	}
}

void __init boot_role_end(struct boot_role_wait *r)
{
	if (r) {
		r->end = smp_boot_stamp();
		r->runtime = task_sched_runtime(current) - r->runtime;
	}
}
#endif

#if defined(HAVE_CPUHP_FINISH_TIMING) && defined(CONFIG_HYPERV)
#include <asm/mshyperv.h>
#endif

#ifdef HAVE_X86_BOOT_DISCOVERY
#include <trace/events/cpuhp_owner.h>

struct onekick_step {
	unsigned int actor, enter, exit;
	int (*cb)(unsigned int cpu);
	int ret;
};

struct onekick_sample {
	unsigned int start;
	struct onekick_step steps[CPUHP_AP_ONLINE - CPUHP_AP_IDLE_DEAD];
};

static atomic_t onekick_seq = ATOMIC_INIT(0);

struct combined_prefix_sample {
	unsigned int actor;
	struct {
		unsigned int enter, exit, commit;
	} step[CPUHP_AP_ONLINE - CPUHP_AP_IDLE_DEAD];
};
#endif

/**
 * struct cpuhp_cpu_state - Per cpu hotplug state storage
 * @state:	The current cpu state
 * @target:	The target state
 * @cohort:	This CPU belongs to a combined boot group
 * @activation:	Scheduler activation has been prepared for this CPU's group
 * @prefix_running:	The AP is executing the target-local STARTING prefix
 * @row_timing:	Trace callback entry and exit during grouped ONLINE steps
 * @onekick:	This target is assigned to the single-kick boot path
 * @ctrlprep:	This target's staging owner is running its audited PREPARE walk
 * @boot_group:	Boot group identifier used in trace records
 * @prefix_limit:	Last STARTING state included in the target-local prefix
 * @boot_assets:	Resources staged for this CPU's PREPARE callbacks, or NULL
 * @boot_cost:	Optional per-target record of boot waits and callback timings
 * @wd_guard:	Serialize this CPU's hardlockup detector setup during boot
 * @row_notify:	Wake the row coordinator when this AP's posted work completes
 * @boot_parent_plus_one:	SMT primary CPU number plus one, or zero if none
 * @prefix_sample:	Optional trace record for prefix execution and ordered commit
 * @one_sample:	Optional STARTING trace sample for single-kick boot
 * @local:	Optional trace record for AP-local startup before the ordered grant
 * @local.actor:	CPU executing the local startup phase
 * @local.enter:	Sequence number at entry to the local phase
 * @local.exit:	Sequence number at the join before the ordered grant
 * @local.sample:	Record the entry and exit when local tracing is enabled
 * @fail:	Current CPU hotplug callback state
 * @thread:	Pointer to the hotplug thread
 * @should_run:	Thread should execute
 * @rollback:	Perform a rollback
 * @single:	Single callback invocation
 * @bringup:	Single callback bringup or teardown selector
 * @node:	Remote CPU node; for multi-instance, do a
 *		single entry callback for install/remove
 * @last:	For multi-instance rollback, remember how far we got
 * @cb_state:	The state for a single callback (install/uninstall)
 * @result:	Result of the operation
 * @ap_sync_state:	State for AP synchronization
 * @done_up:	Signal completion to the issuer of the task for cpu-up
 * @done_down:	Signal completion to the issuer of the task for cpu-down
 * @sample:	Optional stamp storage for one full ready-boot transaction
 */
struct cpuhp_cpu_state {
	enum cpuhp_state	state;
	enum cpuhp_state	target;
	enum cpuhp_state	fail;
#ifdef CONFIG_SMP
	struct task_struct	*thread;
	bool			should_run;
	bool			rollback;
	bool			single;
	bool			bringup;
	struct hlist_node	*node;
	struct hlist_node	*last;
	enum cpuhp_state	cb_state;
	int			result;
	atomic_t		ap_sync_state;
	struct completion	done_up;
	struct completion	done_down;
#ifdef CONFIG_HOTPLUG_PARALLEL
	bool cohort, activation, prefix_running, row_timing, onekick, ctrlprep;
	unsigned int boot_group;
	enum cpuhp_state prefix_limit;
#endif
#ifdef HAVE_CPUHP_BOOT_PREFETCH
	struct boot_prep_assets *boot_assets;
	struct boot_ap_cost *boot_cost;
	bool wd_guard, row_notify;
	unsigned int boot_parent_plus_one;
	struct combined_prefix_sample *prefix_sample;
	struct onekick_sample *one_sample;
	struct {
		unsigned int actor, enter, exit;
		bool sample;
	} local;
#endif
#ifdef HAVE_CPUHP_FINISH_TIMING
	struct cpuhp_finish_sample *sample;
#endif
#endif
};

static DEFINE_PER_CPU(struct cpuhp_cpu_state, cpuhp_state) = {
	.fail = CPUHP_INVALID,
};

#ifdef HAVE_CPUHP_BOOT_PREFETCH
struct boot_rcu_cost *boot_rcu_slot(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct boot_ap_cost *cost = READ_ONCE(st->boot_cost);

	return unlikely(cost) && st->ctrlprep ? &cost->rcu : NULL;
}

u64 *cpuhp_ap_wait_slot(unsigned int cpu)
{
	struct boot_ap_cost *cost = READ_ONCE(per_cpu(cpuhp_state, cpu).boot_cost);

	return cost ? cost->arch : NULL;
}

void __ref __cpuhp_ap_wait_mark(u64 *stamps, enum cpuhp_ap_wait_edge edge)
{
	stamps[edge] = smp_boot_stamp();
}
#endif

#ifdef HAVE_CPUHP_FINISH_TIMING
static enum { FT_OFF, FT_HV, FT_TEST } finish_clock __ro_after_init;
static struct cpuhp_finish_sample *finish_rows __initdata;
static bool finish_failed __initdata;
static bool start_detail __ro_after_init;

static int __init start_detail_setup(char *arg)
{
	return arg ? kstrtobool(arg, &start_detail) : -EINVAL;
}
early_param("cpuhp.start_detail", start_detail_setup);

static int __init finish_clock_setup(char *arg)
{
	if (arg && !strcmp(arg, "hv-ref"))
		finish_clock = FT_HV;
	else if (arg && !strcmp(arg, "test-ticks"))
		finish_clock = FT_TEST;
	else
		return -EINVAL;
	return 0;
}
early_param("cpuhp.finish_clock", finish_clock_setup);

static void __init finish_alloc(void)
{
	if (!finish_clock) {
		if (start_detail)
			pr_warn("CPUHP startup: requires cpuhp.finish_clock\n");
		return;
	}
#ifdef CONFIG_HYPERV
	if (finish_clock == FT_HV && !(ms_hyperv.features & HV_MSR_TIME_REF_COUNT_AVAILABLE)) {
#else
	if (finish_clock == FT_HV) {
#endif
		pr_warn("CPUHP finish: partition reference clock unavailable\n");
		return;
	}
	finish_rows = kcalloc(nr_cpu_ids, sizeof(*finish_rows), GFP_KERNEL);
}

static struct cpuhp_finish_sample *finish_slot(struct cpuhp_cpu_state *st)
{
	return READ_ONCE(st->sample);
}

static u64 finish_now(void)
{
#ifdef CONFIG_HYPERV
	if (finish_clock == FT_HV)
		return hv_read_reference_counter() * 100;
#endif
	/* A single shared tick for mechanism tests, not a latency clock. */
	return get_jiffies_64() * TICK_NSEC;
}

/* Look up only after RCU is watching. Only a full, admitted boot target has a slot. */
struct cpuhp_finish_sample *cpuhp_start_slot(void)
{
	if (unlikely(start_detail))
		return finish_slot(this_cpu_ptr(&cpuhp_state));
	return NULL;
}

void __cpuhp_start_mark(struct cpuhp_finish_sample *s, enum cpuhp_start_edge edge)
{
	unsigned int actor = raw_smp_processor_id();

	s->start_ns[edge] = finish_now();
	if (!s->start_seen)
		s->start_actor = actor;
	/* PF_IDLE is set only at cpu_startup_entry(), well after the first mark. */
	if (s->start_seen != edge || s->cpu != actor || current != idle_thread_get(actor))
		s->start_bad = true;
	s->start_seen++;
}

static void finish_store(struct cpuhp_cpu_state *st, struct cpuhp_finish_sample *s,
			 enum cpuhp_finish_edge e, u64 ns)
{
	unsigned int actor = raw_smp_processor_id();
	bool ap = e == FT_RUN || e == FT_FIRST || e == FT_LAST || e == FT_ACK;

	if (s->ns[e] || (ap && (actor != s->cpu || current != st->thread)) ||
	    (e == FT_IDLE_NOTIFY && (actor != s->cpu || !is_idle_task(current))) ||
	    (!ap && e != FT_IDLE_NOTIFY && (actor != s->owner || current->pid != s->owner_pid)))
		WRITE_ONCE(s->bad, true);
	s->ns[e] = ns;
	if (e == FT_RUN)
		s->ap_pid = current->pid;
}

static void __init finish_attach(struct cpuhp_cpu_state *st, unsigned int cpu)
{
	struct cpuhp_finish_sample *s;

	if (!finish_rows)
		return;
	s = &finish_rows[cpu];
	s->attempts++;
	s->cpu = cpu;
	s->owner = raw_smp_processor_id();
	s->owner_pid = current->pid;
	WRITE_ONCE(st->sample, s);
}

static void __init finish_detach(struct cpuhp_cpu_state *st, int result)
{
	struct cpuhp_finish_sample *s = finish_slot(st);

	if (s) {
		s->result = result;
		if (result)
			WRITE_ONCE(finish_failed, true);
		WRITE_ONCE(st->sample, NULL);
	}
}

static int __init finish_emit(void)
{
	unsigned int cpu, nr = 0;

	if (!finish_rows)
		return 0;
	/* On error a late AP may still hold a slot. Do not copy or free it. */
	if (finish_failed) {
		pr_warn("CPUHP finish: failed transaction; withholding samples\n");
		return 0;
	}
	for_each_possible_cpu(cpu) {
		if (!finish_rows[cpu].attempts)
			continue;
		trace_cpuhp_finish_sample(&finish_rows[cpu]);
		if (start_detail)
			trace_cpuhp_start_sample(&finish_rows[cpu]);
		nr++;
	}
	pr_info("CPUHP finish: clock=%s resolution_ns=%u targets=%u\n",
		finish_clock == FT_HV ? "hv-ref" : "test-ticks",
		finish_clock == FT_HV ? 100U : (unsigned int)TICK_NSEC, nr);
	if (start_detail)
		pr_info("CPUHP startup: edges=%u targets=%u\n", ST_NR, nr);
	kfree(finish_rows);
	return 0;
}
pure_initcall(finish_emit);
#else
static inline struct cpuhp_finish_sample *finish_slot(struct cpuhp_cpu_state *st) { return NULL; }
static inline u64 finish_now(void) { return 0; }
static inline void finish_store(struct cpuhp_cpu_state *st, struct cpuhp_finish_sample *s,
				enum cpuhp_finish_edge e, u64 ns) { }
static inline void finish_alloc(void) { }
static inline void finish_attach(struct cpuhp_cpu_state *st, unsigned int cpu) { }
static inline void finish_detach(struct cpuhp_cpu_state *st, int result) { }
#endif

static inline void finish_mark(struct cpuhp_cpu_state *st, enum cpuhp_finish_edge e)
{
	struct cpuhp_finish_sample *s = finish_slot(st);

	if (unlikely(s))
		finish_store(st, s, e, finish_now());
}

static inline void finish_first(struct cpuhp_cpu_state *st, enum cpuhp_state state, bool up)
{
	struct cpuhp_finish_sample *s;

	if (!up || state <= CPUHP_AP_ONLINE_IDLE)
		return;
	s = finish_slot(st);
	if (unlikely(s) && !s->ns[FT_FIRST]) {
		s->first_step = state;
		finish_store(st, s, FT_FIRST, finish_now());
	}
}

#ifdef CONFIG_SMP
cpumask_t cpus_booted_once_mask;
#endif

#if defined(CONFIG_LOCKDEP) && defined(CONFIG_SMP)
static struct lockdep_map cpuhp_state_up_map =
	STATIC_LOCKDEP_MAP_INIT("cpuhp_state-up", &cpuhp_state_up_map);
static struct lockdep_map cpuhp_state_down_map =
	STATIC_LOCKDEP_MAP_INIT("cpuhp_state-down", &cpuhp_state_down_map);


static inline void cpuhp_lock_acquire(bool bringup)
{
	lock_map_acquire(bringup ? &cpuhp_state_up_map : &cpuhp_state_down_map);
}

static inline void cpuhp_lock_release(bool bringup)
{
	lock_map_release(bringup ? &cpuhp_state_up_map : &cpuhp_state_down_map);
}
#else

static inline void cpuhp_lock_acquire(bool bringup) { }
static inline void cpuhp_lock_release(bool bringup) { }

#endif

/**
 * struct cpuhp_step - Hotplug state machine step
 * @name:	Name of the step
 * @startup:	Startup function of the step
 * @teardown:	Teardown function of the step
 * @cant_stop:	Bringup/teardown can't be stopped at this step
 * @multi_instance:	State has multiple instances which get added afterwards
 * @bulk:	Boot policy for executing this step in a group
 * @commit_prefix:	Optional ordered commit after the AP runs the local prefix
 */
struct cpuhp_step {
	const char		*name;
	union {
		int		(*single)(unsigned int cpu);
		int		(*multi)(unsigned int cpu,
					 struct hlist_node *node);
	} startup;
	union {
		int		(*single)(unsigned int cpu);
		int		(*multi)(unsigned int cpu,
					 struct hlist_node *node);
	} teardown;
	/* private: */
	struct hlist_head	list;
	/* public: */
	bool			cant_stop;
	bool			multi_instance;
	enum cpuhp_boot_policy	bulk;
	void			(*commit_prefix)(unsigned int cpu);
};

static DEFINE_MUTEX(cpuhp_state_mutex);
#ifdef CONFIG_HOTPLUG_PARALLEL
static bool combined_requested __initdata;

bool __init cpuhp_boot_starting_requested(void)
{
	return combined_requested;
}

bool cpuhp_in_boot_cohort(unsigned int cpu)
{
	return READ_ONCE(per_cpu(cpuhp_state, cpu).cohort);
}

bool cpuhp_in_boot_activation(unsigned int cpu)
{
	return READ_ONCE(per_cpu(cpuhp_state, cpu).activation);
}

bool cpuhp_in_onekick(unsigned int cpu)
{
	return READ_ONCE(per_cpu(cpuhp_state, cpu).onekick);
}

bool cpuhp_in_ctrlprep(unsigned int cpu)
{
	return READ_ONCE(per_cpu(cpuhp_state, cpu).ctrlprep);
}

bool cpuhp_in_starting_prefix(unsigned int cpu)
{
	return READ_ONCE(per_cpu(cpuhp_state, cpu).prefix_running);
}
#endif
static struct cpuhp_step cpuhp_hp_states[];

static struct cpuhp_step *cpuhp_get_step(enum cpuhp_state state)
{
	return cpuhp_hp_states + state;
}

static bool cpuhp_step_empty(bool bringup, struct cpuhp_step *step)
{
	return bringup ? !step->startup.single : !step->teardown.single;
}

/**
 * __cpuhp_invoke_callback - Invoke the callbacks for a given state
 * @cpu:	The cpu for which the callback should be invoked
 * @state:	The state to do callbacks for
 * @bringup:	True if the bringup callback should be invoked
 * @node:	For multi-instance, do a single entry callback for install/remove
 * @lastp:	For multi-instance rollback, remember how far we got
 *
 * Called from cpu hotplug and from the state register machinery.
 *
 * Return: %0 on success or a negative errno code
 */
static int __cpuhp_invoke_callback(unsigned int cpu, enum cpuhp_state state,
				 bool bringup, struct hlist_node *node,
				 struct hlist_node **lastp)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct cpuhp_step *step = cpuhp_get_step(state);
	int (*cbm)(unsigned int cpu, struct hlist_node *node);
	int (*cb)(unsigned int cpu);
	int ret, cnt, rollback_ret;

	if (st->fail == state) {
		st->fail = CPUHP_INVALID;
#if defined(HAVE_X86_BOOT_DISCOVERY) && defined(CONFIG_PROVE_LOCKING)
		if (st->onekick || st->ctrlprep) {
			trace_cpuhp_enter(cpu, st->target, state, step->startup.single);
			trace_cpuhp_exit(cpu, st->state, state, -EAGAIN);
		}
#endif
		return -EAGAIN;
	}

	if (cpuhp_step_empty(bringup, step)) {
		WARN_ON_ONCE(1);
		return 0;
	}

	if (!step->multi_instance) {
		WARN_ON_ONCE(lastp && *lastp);
		cb = bringup ? step->startup.single : step->teardown.single;

		finish_first(st, state, bringup);
		trace_cpuhp_enter(cpu, st->target, state, cb);
#ifdef HAVE_X86_BOOT_DISCOVERY
		if (unlikely(st->one_sample && bringup && state >= CPUHP_AP_IDLE_DEAD &&
			     state < CPUHP_AP_ONLINE)) {
			struct onekick_step *s = &st->one_sample->steps[state - CPUHP_AP_IDLE_DEAD];

			s->actor = raw_smp_processor_id();
			if (s->actor != cpu || current != idle_thread_get(cpu) || !irqs_disabled())
				panic("CPUHP onekick: invalid STARTING context on CPU%u", cpu);
			s->cb = cb;
			s->enter = atomic_inc_return(&onekick_seq);
			ret = cb(cpu);
			s->ret = ret;
			s->exit = atomic_inc_return(&onekick_seq);
		} else
#endif
			ret = cb(cpu);
		trace_cpuhp_exit(cpu, st->state, state, ret);
		if (state == CPUHP_AP_ACTIVE && bringup)
			finish_mark(st, FT_LAST);
		return ret;
	}
	cbm = bringup ? step->startup.multi : step->teardown.multi;

	/* Single invocation for instance add/remove */
	if (node) {
		WARN_ON_ONCE(lastp && *lastp);
		trace_cpuhp_multi_enter(cpu, st->target, state, cbm, node);
		ret = cbm(cpu, node);
		trace_cpuhp_exit(cpu, st->state, state, ret);
		return ret;
	}

	/* State transition. Invoke on all instances */
	cnt = 0;
	hlist_for_each(node, &step->list) {
		if (lastp && node == *lastp)
			break;

		finish_first(st, state, bringup);
		trace_cpuhp_multi_enter(cpu, st->target, state, cbm, node);
		ret = cbm(cpu, node);
		trace_cpuhp_exit(cpu, st->state, state, ret);
		if (ret) {
			if (!lastp)
				goto err;

			*lastp = node;
			return ret;
		}
		cnt++;
	}
	if (lastp)
		*lastp = NULL;
	return 0;
err:
	/* Rollback the instances if one failed */
	cbm = !bringup ? step->startup.multi : step->teardown.multi;
	if (!cbm)
		return ret;

	hlist_for_each(node, &step->list) {
		if (!cnt--)
			break;

		trace_cpuhp_multi_enter(cpu, st->target, state, cbm, node);
		rollback_ret = cbm(cpu, node);
		trace_cpuhp_exit(cpu, st->state, state, rollback_ret);
		/*
		 * Rollback must not fail,
		 */
		WARN_ON_ONCE(rollback_ret);
	}
	return ret;
}

static int cpuhp_invoke_callback(unsigned int cpu, enum cpuhp_state state,
				 bool bringup, struct hlist_node *node, struct hlist_node **lastp)
{
#ifdef HAVE_CPUHP_BOOT_PREFETCH
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct boot_ap_cost *cost = READ_ONCE(st->boot_cost);

	if (unlikely(cost) && bringup && (st->ctrlprep || st->onekick)) {
		struct boot_callback_cost *c = st->ctrlprep ? &cost->prep :
			state < CPUHP_AP_ONLINE ? &cost->starting : &cost->online;
		u64 start = boot_wait_clock(), end;
		int ret;

		ret = __cpuhp_invoke_callback(cpu, state, bringup, node, lastp);
		end = boot_wait_clock();
		if (start && end >= start) {
			u64 span = end - start;

			if (!c->count || span > c->longest) {
				c->longest = span;
				c->longest_begin = start;
				strscpy(c->name, cpuhp_get_step(state)->name ?: "unnamed");
			}
			c->total += span;
			c->count++;
		}
		return ret;
	}
#endif
	return __cpuhp_invoke_callback(cpu, state, bringup, node, lastp);
}

/*
 * The former STARTING/DYING states, ran with IRQs disabled and must not fail.
 */
static bool cpuhp_is_atomic_state(enum cpuhp_state state)
{
	return CPUHP_AP_IDLE_DEAD <= state && state < CPUHP_AP_ONLINE;
}

#ifdef CONFIG_SMP
static bool cpuhp_is_ap_state(enum cpuhp_state state)
{
	/*
	 * The extra check for CPUHP_TEARDOWN_CPU is only for documentation
	 * purposes as that state is handled explicitly in cpu_down.
	 */
	return state > CPUHP_BRINGUP_CPU && state != CPUHP_TEARDOWN_CPU;
}

static inline void wait_for_ap_thread(struct cpuhp_cpu_state *st, bool bringup)
{
	struct completion *done = bringup ? &st->done_up : &st->done_down;
	wait_for_completion(done);
}

static inline void complete_ap_thread(struct cpuhp_cpu_state *st, bool bringup)
{
	struct completion *done = bringup ? &st->done_up : &st->done_down;
	complete(done);
}

/* Synchronization state management */
enum cpuhp_sync_state {
	SYNC_STATE_DEAD,
	SYNC_STATE_KICKED,
	SYNC_STATE_SHOULD_DIE,
	SYNC_STATE_ALIVE,
	SYNC_STATE_SHOULD_ONLINE,
	SYNC_STATE_ONLINE,
	SYNC_STATE_BOOT_LOCAL,
};

#ifdef HAVE_X86_BOOT_DISCOVERY
bool cpuhp_boot_pipeline __read_mostly;
static atomic_t boot_local_seq = ATOMIC_INIT(0);
static atomic_t boot_callback_seq = ATOMIC_INIT(0);
static atomic_t pub_seq = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(row_wait);

struct stageflow {
	struct llist_head ready;
	/* Only the boot CPU assigns/releases staging slots and counts them. */
	struct cpumask busy;
	unsigned int posted, picked, remote, peak, max_posts;
	atomic_t seq;
};

struct ctrlprep {
	raw_spinlock_t lock;
	unsigned int started, prepared, remote, active, peak, failed, seq;
	/* Only the boot CPU journals and unwinds pre-kick failures. */
	struct cpumask undo;
};

struct boot_owner;

struct onekick_run {
	struct cpumask eligible, full, blocked, batch;
	struct cpumask caps, inputs, assists, mapped, enabled;
	struct cpumask stimer_registered;
	struct onekick_sample *samples;
	struct stageflow *flow;
	struct ctrlprep *prep;
	struct boot_owner *owner;
	atomic_t outstanding;
	unsigned int sent;
	bool hv, stimer, kthprio;
};

static struct onekick_run *one_run __read_mostly;
static DECLARE_WAIT_QUEUE_HEAD(onekick_wait);
static DEFINE_PER_CPU(struct boot_owner *, elastic_mailbox);

static void __ref owner_terminal(struct onekick_run *run, unsigned int cpu, int ret);
static void __ref elastic_dispatch(struct boot_owner *b, unsigned int cpu);

#ifdef CONFIG_HYPERV_TIMER
void cpuhp_onekick_stimer_registered(unsigned int cpu)
{
	/* Only the callback which actually returned from clockevents registration counts. */
	if (unlikely(cpuhp_in_onekick(cpu)))
		cpumask_set_cpu(cpu, &READ_ONCE(one_run)->stimer_registered);
}
#endif

enum onekick_phase {
	ONE_KICK = 1, ONE_START, ONE_RESOURCE, ONE_HANDOFF, ONE_FULL, ONE_ERROR, ONE_INSPECT,
};

static void onekick_event(unsigned int cpu, enum onekick_phase phase, int ret)
{
	if (trace_cpuhp_onekick_enabled())
		trace_cpuhp_onekick(cpu, phase, ret, atomic_inc_return(&onekick_seq));
}

static void onekick_retire_transport(struct x86_pub_target *p)
{
	/* Transport return and AP arrival can occur in either order. Neither waits. */
	if (atomic_dec_and_test(&p->kick_refs))
		arch_cpuhp_cleanup_kick_cpu(p->cpu);
}

void cpuhp_onekick_starting(unsigned int cpu)
{
	struct x86_pub_target *p = raw_cpu_read(x86_pub_target);
	struct onekick_sample *s = raw_cpu_read(cpuhp_state.one_sample);
	struct boot_ap_cost *cost = raw_cpu_read(cpuhp_state.boot_cost);

	if (cost)
		cost->entry = boot_wait_clock();
	if (s) {
		if (p->cpu != cpu || current != idle_thread_get(cpu) || !irqs_disabled())
			panic("CPUHP onekick: invalid native START context on CPU%u", cpu);
		s->start = atomic_inc_return(&onekick_seq);
	}
	onekick_retire_transport(p);
	x86_pub_prepare_local(p);
}

void cpuhp_onekick_trace_starting(unsigned int cpu)
{
	struct onekick_sample *s = raw_cpu_read(cpuhp_state.one_sample);
	unsigned int i;

	if (!s)
		return;
	/* Ordinary tracepoints intentionally suppress events from offline CPUs. */
	trace_cpuhp_onekick(cpu, ONE_START, 0, s->start);
	for (i = 0; i < ARRAY_SIZE(s->steps); i++) {
		struct onekick_step *step = &s->steps[i];

		if (step->enter)
			trace_cpuhp_onekick_step(cpu, step->actor, i + CPUHP_AP_IDLE_DEAD,
						 step->cb, step->enter, step->exit, step->ret);
	}
}

static void onekick_terminal(unsigned int cpu, struct cpuhp_cpu_state *st)
{
	struct x86_pub_target *p = raw_cpu_read(x86_pub_target);
	struct onekick_run *run = READ_ONCE(one_run);
	unsigned int child = p->child;
	int ret = st->result;
	bool notify = !ret && (run->flow || child < nr_cpu_ids);

	if (ret) {
		/* The failing single-instance step did not commit. Leave rollback to the BP. */
		st->state--;
		onekick_event(cpu, ONE_ERROR, ret);
	} else {
		if (!cpu_online(cpu) || !cpu_active(cpu) || st->state != CPUHP_ONLINE)
			panic("CPUHP onekick: CPU%u incomplete local activation", cpu);
		onekick_event(cpu, ONE_FULL, 0);
	}
	if (p->used)
		cpumask_set_cpu(cpu, &run->caps);
	if (run->hv) {
		if (p->made_input)
			cpumask_set_cpu(cpu, &run->inputs);
		if (p->made_assist)
			cpumask_set_cpu(cpu, &run->assists);
		if (p->hv_mapped)
			cpumask_set_cpu(cpu, &run->mapped);
		if (p->hv_done)
			cpumask_set_cpu(cpu, &run->enabled);
	}
	WRITE_ONCE(st->wd_guard, false);
	st->one_sample = NULL;
	WRITE_ONCE(st->cohort, false);
	WRITE_ONCE(st->onekick, false);
	raw_cpu_write(x86_pub_target, NULL);
	if (!ret && !run->owner) {
		/* Release the completed state before this AP can be selected as a helper. */
		smp_mb__before_atomic();
		cpumask_set_cpu(cpu, &run->full);
		if (child < nr_cpu_ids) {
			/* Publish the completed primary before exposing its SMT sibling. */
			smp_mb__before_atomic();
			cpumask_set_cpu(child, &run->eligible);
		}
	}
	if (run->owner)
		owner_terminal(run, cpu, ret);
	if (atomic_dec_and_test(&run->outstanding) || notify)
		wake_up(&onekick_wait);
}

bool cpuhp_boot_wd_guard(unsigned int cpu)
{
	return READ_ONCE(per_cpu(cpuhp_state, cpu).wd_guard);
}

void cpuhp_pub_mark(struct x86_pub_target *p, unsigned int edge)
{
	if (!p->sample)
		return;
	if (WARN_ON_ONCE(p->cpu != raw_smp_processor_id() || edge >= ARRAY_SIZE(p->edges) ||
			 p->edges[edge] || (edge < 5 && current != idle_thread_get(p->cpu)) ||
			 (edge >= 5 && current != per_cpu(cpuhp_state, p->cpu).thread)))
		panic("CPUHP publication: wrong actor/edge on CPU%u", p->cpu);
	p->actor = p->cpu;
	p->edges[edge] = atomic_inc_return(&pub_seq);
}

enum combined_edge {
	COMBINED_ENTER = 1, COMBINED_EXIT, COMBINED_KICK, COMBINED_DONE,
	COMBINED_SHARED,
};

static void combined_event(unsigned int cpu, unsigned int group, int step,
			   enum combined_edge edge)
{
	if (trace_cpuhp_combined_enabled())
		trace_cpuhp_combined(cpu, group, step, edge, atomic_inc_return(&boot_callback_seq));
}

static void combined_prefix(struct cpuhp_cpu_state *st)
{
	struct combined_prefix_sample *s = st->prefix_sample;
	unsigned int cpu = raw_smp_processor_id();
	enum cpuhp_state i;

	if (s) {
		if (current != idle_thread_get(cpu))
			panic("CPUHP combined: invalid STARTING actor on CPU%u", cpu);
		s->actor = cpu;
	}
	WRITE_ONCE(st->prefix_running, true);
	for (i = CPUHP_AP_IDLE_DEAD; i <= st->prefix_limit; i++) {
		struct cpuhp_step *step = cpuhp_get_step(i);
		unsigned int idx = i - CPUHP_AP_IDLE_DEAD;

		if (cpuhp_step_empty(true, step) || step->bulk == CPUHP_BULK_START_PMU_TAIL)
			continue;
		if (s)
			s->step[idx].enter = atomic_inc_return(&boot_callback_seq);
		if (step->startup.single(cpu))
			panic("CPUHP combined: CPU%u STARTING state %d failed", cpu, i);
		if (s)
			s->step[idx].exit = atomic_inc_return(&boot_callback_seq);
	}
	WRITE_ONCE(st->prefix_running, false);
}

/* Both edges precede RCU. No tracepoint, allocation, or timekeeper here. */
static noinstr void boot_local_wait(struct cpuhp_cpu_state *st)
{
	for (;;) {
		int state = raw_atomic_read_acquire(&st->ap_sync_state);

		if (state == SYNC_STATE_SHOULD_ONLINE)
			return;
		if (state == SYNC_STATE_BOOT_LOCAL) {
			if (st->local.sample) {
				st->local.actor = raw_smp_processor_id();
				st->local.enter = raw_atomic_inc_return(&boot_local_seq);
			}
			return;
		}
		cpu_relax();
	}
}

void noinstr cpuhp_boot_local_join(void)
{
	struct cpuhp_cpu_state *st = raw_cpu_ptr(&cpuhp_state);
	struct x86_pub_target *p;
	unsigned long flags = 0;
	bool prefix;

	if (raw_atomic_read(&st->ap_sync_state) != SYNC_STATE_BOOT_LOCAL)
		return;
	p = raw_cpu_read(x86_pub_target);
	if (st->local.sample)
		st->local.exit = raw_atomic_inc_return(&boot_local_seq);
	prefix = READ_ONCE(st->prefix_limit) > CPUHP_BRINGUP_CPU;
	if (prefix || p) {
		instrumentation_begin();
		rcutree_report_cpu_starting(raw_smp_processor_id());
		if (prefix)
			combined_prefix(st);
		if (p)
			x86_pub_prepare_local(p);
		flags = current->flags;
		current->flags |= PF_IDLE;
		instrumentation_end();
		ct_idle_enter();
	}
	raw_atomic_set_release(&st->ap_sync_state, SYNC_STATE_ALIVE);
	/* If registered with RCU, wait in EQS until ordered publication. */
	while (raw_atomic_read_acquire(&st->ap_sync_state) != SYNC_STATE_SHOULD_ONLINE)
		cpu_relax();
	if (p)
		while (!raw_atomic_read_acquire(&p->turn))
			cpu_relax();
	if (prefix || p) {
		ct_idle_exit();
		instrumentation_begin();
		current_restore_flags(flags, PF_IDLE);
		if (p)
			cpuhp_pub_mark(p, 3);
		instrumentation_end();
	}
}
#endif

#ifdef CONFIG_HOTPLUG_CORE_SYNC
/**
 * cpuhp_ap_update_sync_state - Update synchronization state during bringup/teardown
 * @state:	The synchronization state to set
 *
 * No synchronization point. Just update of the synchronization state, but implies
 * a full barrier so that the AP changes are visible before the control CPU proceeds.
 */
static inline void cpuhp_ap_update_sync_state(enum cpuhp_sync_state state)
{
	atomic_t *st = this_cpu_ptr(&cpuhp_state.ap_sync_state);

	(void)atomic_xchg(st, state);
}

void __weak arch_cpuhp_sync_state_poll(void) { cpu_relax(); }

static bool cpuhp_wait_for_sync_state(unsigned int cpu, enum cpuhp_sync_state state,
				      enum cpuhp_sync_state next_state)
{
	atomic_t *st = per_cpu_ptr(&cpuhp_state.ap_sync_state, cpu);
	ktime_t now, end, start = ktime_get();
	int sync;

	end = start + 10ULL * NSEC_PER_SEC;

	sync = atomic_read(st);
	while (1) {
		if (sync == state) {
			struct cpuhp_cpu_state *cs = per_cpu_ptr(&cpuhp_state, cpu);
			struct cpuhp_finish_sample *s = state == SYNC_STATE_ALIVE ?
							finish_slot(cs) : NULL;
			u64 before = unlikely(s) ? finish_now() : 0;

			if (!atomic_try_cmpxchg(st, &sync, next_state))
				continue;
			if (unlikely(s)) {
				u64 after = finish_now();

				finish_store(cs, s, FT_GRANT, before);
				finish_store(cs, s, FT_GRANT_RET, after);
			}
			return true;
		}

		now = ktime_get();
		if (now > end) {
			/* Timeout. Leave the state unchanged */
			return false;
		} else if (now - start < NSEC_PER_MSEC) {
			/* Poll for one millisecond */
			arch_cpuhp_sync_state_poll();
		} else {
			usleep_range(USEC_PER_MSEC, 2 * USEC_PER_MSEC);
		}
		sync = atomic_read(st);
	}
	return true;
}
#else  /* CONFIG_HOTPLUG_CORE_SYNC */
static inline void cpuhp_ap_update_sync_state(enum cpuhp_sync_state state) { }
#endif /* !CONFIG_HOTPLUG_CORE_SYNC */

#ifdef CONFIG_HOTPLUG_CORE_SYNC_DEAD
/**
 * cpuhp_ap_report_dead - Update synchronization state to DEAD
 *
 * No synchronization point. Just update of the synchronization state.
 */
void cpuhp_ap_report_dead(void)
{
	cpuhp_ap_update_sync_state(SYNC_STATE_DEAD);
}

void __weak arch_cpuhp_cleanup_dead_cpu(unsigned int cpu) { }

/*
 * Late CPU shutdown synchronization point. Cannot use cpuhp_state::done_down
 * because the AP cannot issue complete() at this stage.
 */
static void cpuhp_bp_sync_dead(unsigned int cpu)
{
	atomic_t *st = per_cpu_ptr(&cpuhp_state.ap_sync_state, cpu);
	int sync = atomic_read(st);

	do {
		/* CPU can have reported dead already. Don't overwrite that! */
		if (sync == SYNC_STATE_DEAD)
			break;
	} while (!atomic_try_cmpxchg(st, &sync, SYNC_STATE_SHOULD_DIE));

	if (cpuhp_wait_for_sync_state(cpu, SYNC_STATE_DEAD, SYNC_STATE_DEAD)) {
		/* CPU reached dead state. Invoke the cleanup function */
		arch_cpuhp_cleanup_dead_cpu(cpu);
		return;
	}

	/* No further action possible. Emit message and give up. */
	pr_err("CPU%u failed to report dead state\n", cpu);
}
#else /* CONFIG_HOTPLUG_CORE_SYNC_DEAD */
static inline void cpuhp_bp_sync_dead(unsigned int cpu) { }
#endif /* !CONFIG_HOTPLUG_CORE_SYNC_DEAD */

#ifdef CONFIG_HOTPLUG_CORE_SYNC_FULL
/**
 * cpuhp_ap_sync_alive - Synchronize AP with the control CPU once it is alive
 *
 * Updates the AP synchronization state to SYNC_STATE_ALIVE and waits
 * for the BP to release it.
 */
void cpuhp_ap_sync_alive(void)
{
	atomic_t *st = this_cpu_ptr(&cpuhp_state.ap_sync_state);

	cpuhp_ap_update_sync_state(SYNC_STATE_ALIVE);

#ifdef HAVE_X86_BOOT_DISCOVERY
	if (unlikely(READ_ONCE(x86_boot_id_active)))
		x86_boot_capture_identity(st, SYNC_STATE_ALIVE);
	if (unlikely(cpuhp_in_onekick(raw_smp_processor_id())))
		return;
	if (unlikely(READ_ONCE(cpuhp_boot_pipeline))) {
		boot_local_wait(raw_cpu_ptr(&cpuhp_state));
		return;
	}
#endif
	/* Wait for the control CPU to release it. */
	while (atomic_read(st) != SYNC_STATE_SHOULD_ONLINE)
		cpu_relax();
}

static bool cpuhp_can_boot_ap(unsigned int cpu)
{
	atomic_t *st = per_cpu_ptr(&cpuhp_state.ap_sync_state, cpu);
	int sync = atomic_read(st);

again:
	switch (sync) {
	case SYNC_STATE_DEAD:
		/* CPU is properly dead */
		break;
	case SYNC_STATE_KICKED:
		/* CPU did not come up in previous attempt */
		break;
	case SYNC_STATE_ALIVE:
		/* CPU is stuck cpuhp_ap_sync_alive(). */
		break;
	default:
		/* CPU failed to report online or dead and is in limbo state. */
		return false;
	}

	/* Prepare for booting */
	if (!atomic_try_cmpxchg(st, &sync, SYNC_STATE_KICKED))
		goto again;

	return true;
}

void __weak arch_cpuhp_cleanup_kick_cpu(unsigned int cpu) { }

/*
 * Early CPU bringup synchronization point. Cannot use cpuhp_state::done_up
 * because the AP cannot issue complete() so early in the bringup.
 */
static int cpuhp_bp_sync_alive(unsigned int cpu)
{
	int ret = 0;

	if (!IS_ENABLED(CONFIG_HOTPLUG_CORE_SYNC_FULL))
		return 0;

	if (!cpuhp_wait_for_sync_state(cpu, SYNC_STATE_ALIVE, SYNC_STATE_SHOULD_ONLINE)) {
		pr_err("CPU%u failed to report alive state\n", cpu);
		ret = -EIO;
	}

	/* Let the architecture cleanup the kick alive mechanics. */
	arch_cpuhp_cleanup_kick_cpu(cpu);
	return ret;
}
#else /* CONFIG_HOTPLUG_CORE_SYNC_FULL */
static inline int cpuhp_bp_sync_alive(unsigned int cpu) { return 0; }
static inline bool cpuhp_can_boot_ap(unsigned int cpu) { return true; }
#endif /* !CONFIG_HOTPLUG_CORE_SYNC_FULL */

/* Serializes the updates to cpu_online_mask, cpu_present_mask */
static DEFINE_MUTEX(cpu_add_remove_lock);
bool cpuhp_tasks_frozen;
EXPORT_SYMBOL_GPL(cpuhp_tasks_frozen);

/*
 * The following two APIs (cpu_maps_update_begin/done) must be used when
 * attempting to serialize the updates to cpu_online_mask & cpu_present_mask.
 */
void cpu_maps_update_begin(void)
{
	mutex_lock(&cpu_add_remove_lock);
}

void cpu_maps_update_done(void)
{
	mutex_unlock(&cpu_add_remove_lock);
}

/*
 * If set, cpu_up and cpu_down will return -EBUSY and do nothing.
 * Should always be manipulated under cpu_add_remove_lock
 */
static int cpu_hotplug_disabled;

#ifdef CONFIG_HOTPLUG_CPU

DEFINE_STATIC_PERCPU_RWSEM(cpu_hotplug_lock);

static bool cpu_hotplug_offline_disabled __ro_after_init;

void cpus_read_lock(void)
{
	percpu_down_read(&cpu_hotplug_lock);
}
EXPORT_SYMBOL_GPL(cpus_read_lock);

int cpus_read_trylock(void)
{
	return percpu_down_read_trylock(&cpu_hotplug_lock);
}
EXPORT_SYMBOL_GPL(cpus_read_trylock);

void cpus_read_unlock(void)
{
	percpu_up_read(&cpu_hotplug_lock);
}
EXPORT_SYMBOL_GPL(cpus_read_unlock);

void cpus_write_lock(void)
{
	percpu_down_write(&cpu_hotplug_lock);
}

void cpus_write_unlock(void)
{
	percpu_up_write(&cpu_hotplug_lock);
}

void lockdep_assert_cpus_held(void)
{
	/*
	 * We can't have hotplug operations before userspace starts running,
	 * and some init codepaths will knowingly not take the hotplug lock.
	 * This is all valid, so mute lockdep until it makes sense to report
	 * unheld locks.
	 */
	if (system_state < SYSTEM_RUNNING)
		return;

	percpu_rwsem_assert_held(&cpu_hotplug_lock);
}
EXPORT_SYMBOL_GPL(lockdep_assert_cpus_held);

#ifdef CONFIG_LOCKDEP
int lockdep_is_cpus_held(void)
{
	return percpu_rwsem_is_held(&cpu_hotplug_lock);
}

int lockdep_is_cpus_write_held(void)
{
	return percpu_rwsem_is_write_held(&cpu_hotplug_lock);
}
#endif

static void lockdep_acquire_cpus_lock(void)
{
	rwsem_acquire(&cpu_hotplug_lock.dep_map, 0, 0, _THIS_IP_);
}

static void lockdep_release_cpus_lock(void)
{
	rwsem_release(&cpu_hotplug_lock.dep_map, _THIS_IP_);
}

/* Declare CPU offlining not supported */
void cpu_hotplug_disable_offlining(void)
{
	cpu_maps_update_begin();
	cpu_hotplug_offline_disabled = true;
	cpu_maps_update_done();
}

/*
 * Wait for currently running CPU hotplug operations to complete (if any) and
 * disable future CPU hotplug (from sysfs). The 'cpu_add_remove_lock' protects
 * the 'cpu_hotplug_disabled' flag. The same lock is also acquired by the
 * hotplug path before performing hotplug operations. So acquiring that lock
 * guarantees mutual exclusion from any currently running hotplug operations.
 */
void cpu_hotplug_disable(void)
{
	cpu_maps_update_begin();
	cpu_hotplug_disabled++;
	cpu_maps_update_done();
}
EXPORT_SYMBOL_GPL(cpu_hotplug_disable);

static void __cpu_hotplug_enable(void)
{
	if (WARN_ONCE(!cpu_hotplug_disabled, "Unbalanced cpu hotplug enable\n"))
		return;
	cpu_hotplug_disabled--;
}

void cpu_hotplug_enable(void)
{
	cpu_maps_update_begin();
	__cpu_hotplug_enable();
	cpu_maps_update_done();
}
EXPORT_SYMBOL_GPL(cpu_hotplug_enable);

#else

static void lockdep_acquire_cpus_lock(void)
{
}

static void lockdep_release_cpus_lock(void)
{
}

#endif	/* CONFIG_HOTPLUG_CPU */

/*
 * Architectures that need SMT-specific errata handling during SMT hotplug
 * should override this.
 */
void __weak arch_smt_update(void) { }

#ifdef CONFIG_HOTPLUG_SMT

enum cpuhp_smt_control cpu_smt_control __read_mostly = CPU_SMT_ENABLED;
static unsigned int cpu_smt_max_threads __ro_after_init;
unsigned int cpu_smt_num_threads __read_mostly = UINT_MAX;

void __init cpu_smt_disable(bool force)
{
	if (!cpu_smt_possible())
		return;

	if (force) {
		pr_info("SMT: Force disabled\n");
		cpu_smt_control = CPU_SMT_FORCE_DISABLED;
	} else {
		pr_info("SMT: disabled\n");
		cpu_smt_control = CPU_SMT_DISABLED;
	}
	cpu_smt_num_threads = 1;
}

/*
 * The decision whether SMT is supported can only be done after the full
 * CPU identification. Called from architecture code.
 */
void __init cpu_smt_set_num_threads(unsigned int num_threads,
				    unsigned int max_threads)
{
	WARN_ON(!num_threads || (num_threads > max_threads));

	if (max_threads == 1)
		cpu_smt_control = CPU_SMT_NOT_SUPPORTED;

	cpu_smt_max_threads = max_threads;

	/*
	 * If SMT has been disabled via the kernel command line or SMT is
	 * not supported, set cpu_smt_num_threads to 1 for consistency.
	 * If enabled, take the architecture requested number of threads
	 * to bring up into account.
	 */
	if (cpu_smt_control != CPU_SMT_ENABLED)
		cpu_smt_num_threads = 1;
	else if (num_threads < cpu_smt_num_threads)
		cpu_smt_num_threads = num_threads;
}

static int __init smt_cmdline_disable(char *str)
{
	cpu_smt_disable(str && !strcmp(str, "force"));
	return 0;
}
early_param("nosmt", smt_cmdline_disable);

/*
 * For Archicture supporting partial SMT states check if the thread is allowed.
 * Otherwise this has already been checked through cpu_smt_max_threads when
 * setting the SMT level.
 */
static inline bool cpu_smt_thread_allowed(unsigned int cpu)
{
#ifdef CONFIG_SMT_NUM_THREADS_DYNAMIC
	return topology_smt_thread_allowed(cpu);
#else
	return true;
#endif
}

static inline bool cpu_bootable(unsigned int cpu)
{
	if (cpu_smt_control == CPU_SMT_ENABLED && cpu_smt_thread_allowed(cpu))
		return true;

	/* All CPUs are bootable if controls are not configured */
	if (cpu_smt_control == CPU_SMT_NOT_IMPLEMENTED)
		return true;

	/* All CPUs are bootable if CPU is not SMT capable */
	if (cpu_smt_control == CPU_SMT_NOT_SUPPORTED)
		return true;

	if (topology_is_primary_thread(cpu))
		return true;

	/*
	 * On x86 it's required to boot all logical CPUs at least once so
	 * that the init code can get a chance to set CR4.MCE on each
	 * CPU. Otherwise, a broadcasted MCE observing CR4.MCE=0b on any
	 * core will shutdown the machine.
	 */
	return !cpumask_test_cpu(cpu, &cpus_booted_once_mask);
}

/* Returns true if SMT is supported and not forcefully (irreversibly) disabled */
bool cpu_smt_possible(void)
{
	return cpu_smt_control != CPU_SMT_FORCE_DISABLED &&
		cpu_smt_control != CPU_SMT_NOT_SUPPORTED;
}
EXPORT_SYMBOL_GPL(cpu_smt_possible);

#else
static inline bool cpu_bootable(unsigned int cpu) { return true; }
#endif

static inline enum cpuhp_state
cpuhp_set_state(int cpu, struct cpuhp_cpu_state *st, enum cpuhp_state target)
{
	enum cpuhp_state prev_state = st->state;
	bool bringup = st->state < target;

	st->rollback = false;
	st->last = NULL;

	st->target = target;
	st->single = false;
	st->bringup = bringup;
	if (cpu_dying(cpu) != !bringup)
		set_cpu_dying(cpu, !bringup);

	return prev_state;
}

static inline void
cpuhp_reset_state(int cpu, struct cpuhp_cpu_state *st,
		  enum cpuhp_state prev_state)
{
	bool bringup = !st->bringup;

	st->target = prev_state;

	/*
	 * Already rolling back. No need invert the bringup value or to change
	 * the current state.
	 */
	if (st->rollback)
		return;

	st->rollback = true;

	/*
	 * If we have st->last we need to undo partial multi_instance of this
	 * state first. Otherwise start undo at the previous state.
	 */
	if (!st->last) {
		if (st->bringup)
			st->state--;
		else
			st->state++;
	}

	st->bringup = bringup;
	if (cpu_dying(cpu) != !bringup)
		set_cpu_dying(cpu, !bringup);
}

/* Regular hotplug invocation of the AP hotplug thread */
static void cpuhp_post_ap(struct cpuhp_cpu_state *st)
{
	st->result = 0;
	/*
	 * Make sure the above stores are visible before should_run becomes
	 * true. Paired with the mb() above in cpuhp_thread_fun()
	 */
	smp_mb();
	finish_mark(st, FT_WAKE);
	st->should_run = true;
	wake_up_process(st->thread);
	finish_mark(st, FT_WAKE_RET);
}

static void __cpuhp_kick_ap(struct cpuhp_cpu_state *st)
{
	if (!st->single && st->state == st->target)
		return;
	cpuhp_post_ap(st);
	wait_for_ap_thread(st, st->bringup);
}

static int cpuhp_kick_ap(int cpu, struct cpuhp_cpu_state *st,
			 enum cpuhp_state target)
{
	enum cpuhp_state prev_state;
	int ret;

	prev_state = cpuhp_set_state(cpu, st, target);
	__cpuhp_kick_ap(st);
	if ((ret = st->result)) {
		cpuhp_reset_state(cpu, st, prev_state);
		__cpuhp_kick_ap(st);
	}

	return ret;
}

static int bringup_wait_for_ap_online(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

	/* Wait for the CPU to reach CPUHP_AP_ONLINE_IDLE */
	wait_for_ap_thread(st, true);
	finish_mark(st, FT_IDLE_SEEN);
	if (WARN_ON_ONCE((!cpu_online(cpu))))
		return -ECANCELED;

	/* Unpark the hotplug thread of the target cpu */
	kthread_unpark(st->thread);

	/*
	 * SMT soft disabling on X86 requires to bring the CPU out of the
	 * BIOS 'wait for SIPI' state in order to set the CR4.MCE bit.  The
	 * CPU marked itself as booted_once in notify_cpu_starting() so the
	 * cpu_bootable() check will now return false if this is not the
	 * primary sibling.
	 */
	if (!cpu_bootable(cpu))
		return -ECANCELED;
	return 0;
}

#ifdef CONFIG_HOTPLUG_SPLIT_STARTUP
static bool boot_parent_ready(unsigned int cpu)
{
#ifdef HAVE_X86_BOOT_DISCOVERY
	unsigned int parent = per_cpu(cpuhp_state, cpu).boot_parent_plus_one;

	if (parent && READ_ONCE(cpuhp_boot_pipeline)) {
		parent--;
		return cpu_online(parent) && cpu_active(parent) &&
			per_cpu(cpuhp_state, parent).state == CPUHP_ONLINE;
	}
#endif
	return true;
}

static int cpuhp_kick_ap_alive(unsigned int cpu)
{
	if (!boot_parent_ready(cpu))
		return -EPERM;
	if (!cpuhp_can_boot_ap(cpu))
		return -EAGAIN;

	return arch_cpuhp_kick_ap_alive(cpu, idle_thread_get(cpu));
}

static int cpuhp_bringup_ap(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	int ret;

#ifdef HAVE_X86_BOOT_DISCOVERY
	/*
	 * The group owner issues the ALIVE grant after this CPUHP state walk
	 * returns. An already-running predecessor may pass the turn at any
	 * time; do not let the AP write st->state while the BP still uses it.
	 */
	if (unlikely(READ_ONCE(per_cpu(x86_pub_target, cpu))))
		return 0;
#endif
	/*
	 * Some architectures have to walk the irq descriptors to
	 * setup the vector space for the cpu which comes online.
	 * Prevent irq alloc/free across the bringup.
	 */
	finish_mark(st, FT_ENTER);
	irq_lock_sparse();
	finish_mark(st, FT_IRQ_LOCKED);

	ret = cpuhp_bp_sync_alive(cpu);
	if (ret)
		goto out_unlock;

	ret = bringup_wait_for_ap_online(cpu);
	if (ret)
		goto out_unlock;

	irq_unlock_sparse();
	finish_mark(st, FT_IRQ_UNLOCKED);

	if (st->target <= CPUHP_AP_ONLINE_IDLE)
		return 0;

	ret = cpuhp_kick_ap(cpu, st, st->target);
	finish_mark(st, FT_DONE);
	return ret;

out_unlock:
	irq_unlock_sparse();
	return ret;
}
#else
static int bringup_cpu(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct task_struct *idle = idle_thread_get(cpu);
	int ret;

	if (!cpuhp_can_boot_ap(cpu))
		return -EAGAIN;

	/*
	 * Some architectures have to walk the irq descriptors to
	 * setup the vector space for the cpu which comes online.
	 *
	 * Prevent irq alloc/free across the bringup by acquiring the
	 * sparse irq lock. Hold it until the upcoming CPU completes the
	 * startup in cpuhp_online_idle() which allows to avoid
	 * intermediate synchronization points in the architecture code.
	 */
	irq_lock_sparse();

	ret = __cpu_up(cpu, idle);
	if (ret)
		goto out_unlock;

	ret = cpuhp_bp_sync_alive(cpu);
	if (ret)
		goto out_unlock;

	ret = bringup_wait_for_ap_online(cpu);
	if (ret)
		goto out_unlock;

	irq_unlock_sparse();

	if (st->target <= CPUHP_AP_ONLINE_IDLE)
		return 0;

	return cpuhp_kick_ap(cpu, st, st->target);

out_unlock:
	irq_unlock_sparse();
	return ret;
}
#endif

static int finish_cpu(unsigned int cpu)
{
	struct task_struct *idle = idle_thread_get(cpu);
	struct mm_struct *mm = idle->active_mm;

	/*
	 * sched_force_init_mm() ensured the use of &init_mm,
	 * drop that refcount now that the CPU has stopped.
	 */
	WARN_ON(mm != &init_mm);
	idle->active_mm = NULL;
	mmdrop_lazy_tlb(mm);

	return 0;
}

/*
 * Hotplug state machine related functions
 */

/*
 * Get the next state to run. Empty ones will be skipped. Returns true if a
 * state must be run.
 *
 * st->state will be modified ahead of time, to match state_to_run, as if it
 * has already ran.
 */
static bool cpuhp_next_state(bool bringup,
			     enum cpuhp_state *state_to_run,
			     struct cpuhp_cpu_state *st,
			     enum cpuhp_state target)
{
	do {
		if (bringup) {
			if (st->state >= target)
				return false;

			*state_to_run = ++st->state;
		} else {
			if (st->state <= target)
				return false;

			*state_to_run = st->state--;
		}

		if (!cpuhp_step_empty(bringup, cpuhp_get_step(*state_to_run)))
			break;
	} while (true);

	return true;
}

static int __cpuhp_invoke_callback_range(bool bringup,
					 unsigned int cpu,
					 struct cpuhp_cpu_state *st,
					 enum cpuhp_state target,
					 bool nofail)
{
	enum cpuhp_state state;
	int ret = 0;

	while (cpuhp_next_state(bringup, &state, st, target)) {
		int err;

		err = cpuhp_invoke_callback(cpu, state, bringup, NULL, NULL);
		if (!err)
			continue;

		if (nofail) {
			pr_warn("CPU %u %s state %s (%d) failed (%d)\n",
				cpu, bringup ? "UP" : "DOWN",
				cpuhp_get_step(st->state)->name,
				st->state, err);
			ret = -1;
		} else {
			ret = err;
			break;
		}
	}

	return ret;
}

static inline int cpuhp_invoke_callback_range(bool bringup,
					      unsigned int cpu,
					      struct cpuhp_cpu_state *st,
					      enum cpuhp_state target)
{
	return __cpuhp_invoke_callback_range(bringup, cpu, st, target, false);
}

static inline void cpuhp_invoke_callback_range_nofail(bool bringup,
						      unsigned int cpu,
						      struct cpuhp_cpu_state *st,
						      enum cpuhp_state target)
{
	__cpuhp_invoke_callback_range(bringup, cpu, st, target, true);
}

static inline bool can_rollback_cpu(struct cpuhp_cpu_state *st)
{
	if (IS_ENABLED(CONFIG_HOTPLUG_CPU))
		return true;
	/*
	 * When CPU hotplug is disabled, then taking the CPU down is not
	 * possible because takedown_cpu() and the architecture and
	 * subsystem specific mechanisms are not available. So the CPU
	 * which would be completely unplugged again needs to stay around
	 * in the current state.
	 */
	return st->state <= CPUHP_BRINGUP_CPU;
}

static int cpuhp_up_callbacks(unsigned int cpu, struct cpuhp_cpu_state *st,
			      enum cpuhp_state target)
{
	enum cpuhp_state prev_state = st->state;
	int ret = 0;

	ret = cpuhp_invoke_callback_range(true, cpu, st, target);
	if (ret) {
		pr_debug("CPU UP failed (%d) CPU %u state %s (%d)\n",
			 ret, cpu, cpuhp_get_step(st->state)->name,
			 st->state);

		cpuhp_reset_state(cpu, st, prev_state);
		if (can_rollback_cpu(st))
			WARN_ON(cpuhp_invoke_callback_range(false, cpu, st,
							    prev_state));
	}
	return ret;
}

/*
 * The cpu hotplug threads manage the bringup and teardown of the cpus
 */
static int cpuhp_should_run(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = this_cpu_ptr(&cpuhp_state);

#ifdef HAVE_X86_BOOT_DISCOVERY
	if (unlikely(raw_cpu_read(elastic_mailbox)))
		return true;
#endif
	return st->should_run;
}

/*
 * Execute teardown/startup callbacks on the plugged cpu. Also used to invoke
 * callbacks when a state gets [un]installed at runtime.
 *
 * Each invocation of this function by the smpboot thread does a single AP
 * state callback.
 *
 * It has 3 modes of operation:
 *  - single: runs st->cb_state
 *  - up:     runs ++st->state, while st->state < st->target
 *  - down:   runs st->state--, while st->state > st->target
 *
 * When complete or on error, should_run is cleared and the completion is fired.
 */
static void cpuhp_thread_fun(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = this_cpu_ptr(&cpuhp_state);
	bool bringup = st->bringup;
	enum cpuhp_state state;

#ifdef HAVE_X86_BOOT_DISCOVERY
	if (unlikely(raw_cpu_read(elastic_mailbox))) {
		struct boot_owner *b = xchg(this_cpu_ptr(&elastic_mailbox), NULL);

		if (b)
			elastic_dispatch(b, cpu);
		return;
	}
#endif
	if (WARN_ON_ONCE(!st->should_run))
		return;

	/*
	 * ACQUIRE for the cpuhp_should_run() load of ->should_run. Ensures
	 * that if we see ->should_run we also see the rest of the state.
	 */
	smp_mb();
	if (st->state == CPUHP_AP_ONLINE_IDLE)
		finish_mark(st, FT_RUN);
#ifdef HAVE_CPUHP_BOOT_PREFETCH
	if (unlikely(st->boot_cost) && st->onekick && st->state == CPUHP_AP_ONLINE_IDLE &&
	    !st->boot_cost->thread)
		st->boot_cost->thread = boot_wait_clock();
#endif

	/*
	 * The BP holds the hotplug lock, but we're now running on the AP,
	 * ensure that anybody asserting the lock is held, will actually find
	 * it so.
	 */
	lockdep_acquire_cpus_lock();
	cpuhp_lock_acquire(bringup);

	if (st->single) {
		state = st->cb_state;
		st->should_run = false;
	} else {
		st->should_run = cpuhp_next_state(bringup, &state, st, st->target);
		if (!st->should_run)
			goto end;
	}

	WARN_ON_ONCE(!cpuhp_is_ap_state(state));

	if (cpuhp_is_atomic_state(state)) {
		local_irq_disable();
		st->result = cpuhp_invoke_callback(cpu, state, bringup, st->node, &st->last);
		local_irq_enable();

		/*
		 * STARTING/DYING must not fail!
		 */
		WARN_ON_ONCE(st->result);
	} else {
#ifdef HAVE_X86_BOOT_DISCOVERY
		if (unlikely(st->row_timing))
			combined_event(cpu, st->boot_group, state, COMBINED_ENTER);
#endif
		st->result = cpuhp_invoke_callback(cpu, state, bringup, st->node, &st->last);
#ifdef HAVE_X86_BOOT_DISCOVERY
		if (unlikely(st->row_timing))
			combined_event(cpu, st->boot_group, state, COMBINED_EXIT);
#endif
	}

	if (st->result) {
		/*
		 * If we fail on a rollback, we're up a creek without no
		 * paddle, no way forward, no way back. We loose, thanks for
		 * playing.
		 */
		WARN_ON_ONCE(st->rollback);
		st->should_run = false;
	}

end:
	cpuhp_lock_release(bringup);
	lockdep_release_cpus_lock();

	if (!st->should_run) {
#ifdef HAVE_X86_BOOT_DISCOVERY
		bool notify = READ_ONCE(st->row_notify);

		if (unlikely(READ_ONCE(st->onekick))) {
			onekick_terminal(cpu, st);
			return;
		}
#endif

		finish_mark(st, FT_ACK);
		complete_ap_thread(st, bringup);
#ifdef HAVE_X86_BOOT_DISCOVERY
		if (unlikely(notify) && wq_has_sleeper(&row_wait))
			wake_up(&row_wait);
#endif
	}
}

/* A single posted callback must be reaped before reusing this CPU's state. */
static void cpuhp_invoke_ap_callback_start(struct cpuhp_cpu_state *st,
					   enum cpuhp_state state, bool bringup,
					   struct hlist_node *node)
{
	st->rollback = false;
	st->last = NULL;

	st->node = node;
	st->bringup = bringup;
	st->cb_state = state;
	st->single = true;

	cpuhp_post_ap(st);
}

static int cpuhp_invoke_ap_callback_finish(struct cpuhp_cpu_state *st)
{
	int ret;

	wait_for_ap_thread(st, st->bringup);

	/*
	 * If we failed and did a partial, do a rollback.
	 */
	if ((ret = st->result) && st->last) {
		st->rollback = true;
		st->bringup = !st->bringup;

		__cpuhp_kick_ap(st);
	}

	/*
	 * Clean up the leftovers so the next hotplug operation wont use stale
	 * data.
	 */
	st->node = st->last = NULL;
	return ret;
}

static int cpuhp_invoke_ap_callback(int cpu, enum cpuhp_state state, bool bringup,
				    struct hlist_node *node)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

	if (!cpu_online(cpu))
		return 0;

	cpuhp_lock_acquire(false);
	cpuhp_lock_release(false);
	cpuhp_lock_acquire(true);
	cpuhp_lock_release(true);

	if (!st->thread)
		return cpuhp_invoke_callback(cpu, state, bringup, node, NULL);
	cpuhp_invoke_ap_callback_start(st, state, bringup, node);
	return cpuhp_invoke_ap_callback_finish(st);
}

static int cpuhp_kick_ap_work(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	enum cpuhp_state prev_state = st->state;
	int ret;

	cpuhp_lock_acquire(false);
	cpuhp_lock_release(false);

	cpuhp_lock_acquire(true);
	cpuhp_lock_release(true);

	trace_cpuhp_enter(cpu, st->target, prev_state, cpuhp_kick_ap_work);
	ret = cpuhp_kick_ap(cpu, st, st->target);
	trace_cpuhp_exit(cpu, st->state, prev_state, ret);

	return ret;
}

static struct smp_hotplug_thread cpuhp_threads = {
	.store			= &cpuhp_state.thread,
	.thread_should_run	= cpuhp_should_run,
	.thread_fn		= cpuhp_thread_fun,
	.thread_comm		= "cpuhp/%u",
	.selfparking		= true,
	.boot_static		= true,
};

static __init void cpuhp_init_state(void)
{
	struct cpuhp_cpu_state *st;
	int cpu;

	for_each_possible_cpu(cpu) {
		st = per_cpu_ptr(&cpuhp_state, cpu);
		init_completion(&st->done_up);
		init_completion(&st->done_down);
	}
}

void __init cpuhp_threads_init(void)
{
	cpuhp_init_state();
	BUG_ON(smpboot_register_percpu_thread(&cpuhp_threads));
	kthread_unpark(this_cpu_read(cpuhp_state.thread));
}

#ifdef CONFIG_HOTPLUG_CPU
#ifndef arch_clear_mm_cpumask_cpu
#define arch_clear_mm_cpumask_cpu(cpu, mm) cpumask_clear_cpu(cpu, mm_cpumask(mm))
#endif

/**
 * clear_tasks_mm_cpumask - Safely clear tasks' mm_cpumask for a CPU
 * @cpu: a CPU id
 *
 * This function walks all processes, finds a valid mm struct for each one and
 * then clears a corresponding bit in mm's cpumask.  While this all sounds
 * trivial, there are various non-obvious corner cases, which this function
 * tries to solve in a safe manner.
 *
 * Also note that the function uses a somewhat relaxed locking scheme, so it may
 * be called only for an already offlined CPU.
 */
void clear_tasks_mm_cpumask(int cpu)
{
	struct task_struct *p;

	/*
	 * This function is called after the cpu is taken down and marked
	 * offline, so its not like new tasks will ever get this cpu set in
	 * their mm mask. -- Peter Zijlstra
	 * Thus, we may use rcu_read_lock() here, instead of grabbing
	 * full-fledged tasklist_lock.
	 */
	WARN_ON(cpu_online(cpu));
	rcu_read_lock();
	for_each_process(p) {
		struct task_struct *t;

		/*
		 * Main thread might exit, but other threads may still have
		 * a valid mm. Find one.
		 */
		t = find_lock_task_mm(p);
		if (!t)
			continue;
		arch_clear_mm_cpumask_cpu(cpu, t->mm);
		task_unlock(t);
	}
	rcu_read_unlock();
}

/* Take this CPU down. */
static int take_cpu_down(void *_param)
{
	struct cpuhp_cpu_state *st = this_cpu_ptr(&cpuhp_state);
	enum cpuhp_state target = max((int)st->target, CPUHP_AP_OFFLINE);
	int err, cpu = smp_processor_id();

	/* Ensure this CPU doesn't handle any more interrupts. */
	err = __cpu_disable();
	if (err < 0)
		return err;

	/*
	 * Must be called from CPUHP_TEARDOWN_CPU, which means, as we are going
	 * down, that the current state is CPUHP_TEARDOWN_CPU - 1.
	 */
	WARN_ON(st->state != (CPUHP_TEARDOWN_CPU - 1));

	/*
	 * Invoke the former CPU_DYING callbacks. DYING must not fail!
	 */
	cpuhp_invoke_callback_range_nofail(false, cpu, st, target);

	/* Park the stopper thread */
	stop_machine_park(cpu);
	return 0;
}

static int takedown_cpu(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	int err;

	/* Park the smpboot threads */
	kthread_park(st->thread);

	/*
	 * Prevent irq alloc/free while the dying cpu reorganizes the
	 * interrupt affinities.
	 */
	irq_lock_sparse();

	err = stop_machine_cpuslocked(take_cpu_down, NULL, cpumask_of(cpu));
	if (err) {
		/* CPU refused to die */
		irq_unlock_sparse();
		/* Unpark the hotplug thread so we can rollback there */
		kthread_unpark(st->thread);
		return err;
	}
	BUG_ON(cpu_online(cpu));

	/*
	 * The teardown callback for CPUHP_AP_SCHED_STARTING will have removed
	 * all runnable tasks from the CPU, there's only the idle task left now
	 * that the migration thread is done doing the stop_machine thing.
	 *
	 * Wait for the stop thread to go away.
	 */
	wait_for_ap_thread(st, false);
	BUG_ON(st->state != CPUHP_AP_IDLE_DEAD);

	/* Interrupts are moved away from the dying cpu, reenable alloc/free */
	irq_unlock_sparse();

	hotplug_cpu__broadcast_tick_pull(cpu);
	/* This actually kills the CPU. */
	__cpu_die(cpu);

	cpuhp_bp_sync_dead(cpu);

	lockdep_cleanup_dead_cpu(cpu, idle_thread_get(cpu));

	/*
	 * Callbacks must be re-integrated right away to the RCU state machine.
	 * Otherwise an RCU callback could block a further teardown function
	 * waiting for its completion.
	 */
	rcutree_migrate_callbacks(cpu);

	return 0;
}

static void cpuhp_complete_idle_dead(void *arg)
{
	struct cpuhp_cpu_state *st = arg;

	complete_ap_thread(st, false);
}

void cpuhp_report_idle_dead(void)
{
	struct cpuhp_cpu_state *st = this_cpu_ptr(&cpuhp_state);

	BUG_ON(st->state != CPUHP_AP_OFFLINE);
	tick_assert_timekeeping_handover();
	rcutree_report_cpu_dead();
	st->state = CPUHP_AP_IDLE_DEAD;
	/*
	 * We cannot call complete after rcutree_report_cpu_dead() so we delegate it
	 * to an online cpu.
	 */
	smp_call_function_single(cpumask_first(cpu_online_mask),
				 cpuhp_complete_idle_dead, st, 0);
}

static int cpuhp_down_callbacks(unsigned int cpu, struct cpuhp_cpu_state *st,
				enum cpuhp_state target)
{
	enum cpuhp_state prev_state = st->state;
	int ret = 0;

	ret = cpuhp_invoke_callback_range(false, cpu, st, target);
	if (ret) {
		pr_debug("CPU DOWN failed (%d) CPU %u state %s (%d)\n",
			 ret, cpu, cpuhp_get_step(st->state)->name,
			 st->state);

		cpuhp_reset_state(cpu, st, prev_state);

		if (st->state < prev_state)
			WARN_ON(cpuhp_invoke_callback_range(true, cpu, st,
							    prev_state));
	}

	return ret;
}

/* Requires cpu_add_remove_lock to be held */
static int __ref _cpu_down(unsigned int cpu, int tasks_frozen,
			   enum cpuhp_state target)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	int prev_state, ret = 0;

	if (num_online_cpus() == 1)
		return -EBUSY;

	if (!cpu_present(cpu))
		return -EINVAL;

	cpus_write_lock();

	/*
	 * Keep at least one housekeeping cpu onlined to avoid generating
	 * an empty sched_domain span.
	 */
	if (cpumask_any_and(cpu_online_mask,
			    housekeeping_cpumask(HK_TYPE_DOMAIN)) >= nr_cpu_ids) {
		ret = -EBUSY;
		goto out;
	}

	cpuhp_tasks_frozen = tasks_frozen;

	prev_state = cpuhp_set_state(cpu, st, target);
	/*
	 * If the current CPU state is in the range of the AP hotplug thread,
	 * then we need to kick the thread.
	 */
	if (st->state > CPUHP_TEARDOWN_CPU) {
		st->target = max((int)target, CPUHP_TEARDOWN_CPU);
		ret = cpuhp_kick_ap_work(cpu);
		/*
		 * The AP side has done the error rollback already. Just
		 * return the error code..
		 */
		if (ret)
			goto out;

		/*
		 * We might have stopped still in the range of the AP hotplug
		 * thread. Nothing to do anymore.
		 */
		if (st->state > CPUHP_TEARDOWN_CPU)
			goto out;

		st->target = target;
	}
	/*
	 * The AP brought itself down to CPUHP_TEARDOWN_CPU. So we need
	 * to do the further cleanups.
	 */
	ret = cpuhp_down_callbacks(cpu, st, target);
	if (ret && st->state < prev_state) {
		if (st->state == CPUHP_TEARDOWN_CPU) {
			cpuhp_reset_state(cpu, st, prev_state);
			__cpuhp_kick_ap(st);
		} else {
			WARN(1, "DEAD callback error for CPU%d", cpu);
		}
	}

out:
	cpus_write_unlock();
	arch_smt_update();
	return ret;
}

static int cpu_down_maps_locked(unsigned int cpu, enum cpuhp_state target)
{
	/*
	 * If the platform does not support hotplug, report it explicitly to
	 * differentiate it from a transient offlining failure.
	 */
	if (cpu_hotplug_offline_disabled)
		return -EOPNOTSUPP;
	if (cpu_hotplug_disabled)
		return -EBUSY;
	return _cpu_down(cpu, 0, target);
}

static int cpu_down(unsigned int cpu, enum cpuhp_state target)
{
	int err;

	cpu_maps_update_begin();
	err = cpu_down_maps_locked(cpu, target);
	cpu_maps_update_done();
	return err;
}

/**
 * cpu_device_down - Bring down a cpu device
 * @dev: Pointer to the cpu device to offline
 *
 * This function is meant to be used by device core cpu subsystem only.
 *
 * Other subsystems should use remove_cpu() instead.
 *
 * Return: %0 on success or a negative errno code
 */
int cpu_device_down(struct device *dev)
{
	return cpu_down(dev->id, CPUHP_OFFLINE);
}

int remove_cpu(unsigned int cpu)
{
	int ret;

	lock_device_hotplug();
	ret = device_offline(get_cpu_device(cpu));
	unlock_device_hotplug();

	return ret;
}
EXPORT_SYMBOL_GPL(remove_cpu);

void smp_shutdown_nonboot_cpus(unsigned int primary_cpu)
{
	unsigned int cpu;
	int error;

	cpu_maps_update_begin();

	/*
	 * Make certain the cpu I'm about to reboot on is online.
	 *
	 * This is inline to what migrate_to_reboot_cpu() already do.
	 */
	if (!cpu_online(primary_cpu))
		primary_cpu = cpumask_first(cpu_online_mask);

	for_each_online_cpu(cpu) {
		if (cpu == primary_cpu)
			continue;

		error = cpu_down_maps_locked(cpu, CPUHP_OFFLINE);
		if (error) {
			pr_err("Failed to offline CPU%d - error=%d",
				cpu, error);
			break;
		}
	}

	/*
	 * Ensure all but the reboot CPU are offline.
	 */
	BUG_ON(num_online_cpus() > 1);

	/*
	 * Make sure the CPUs won't be enabled by someone else after this
	 * point. Kexec will reboot to a new kernel shortly resetting
	 * everything along the way.
	 */
	cpu_hotplug_disabled++;

	cpu_maps_update_done();
}

#else
#define takedown_cpu		NULL
#endif /*CONFIG_HOTPLUG_CPU*/

/**
 * notify_cpu_starting(cpu) - Invoke the callbacks on the starting CPU
 * @cpu: cpu that just started
 *
 * It must be called by the arch code on the new cpu, before the new cpu
 * enables interrupts and before the "boot" cpu returns from __cpu_up().
 */
void notify_cpu_starting(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	enum cpuhp_state target = min((int)st->target, CPUHP_AP_ONLINE);

	rcutree_report_cpu_starting(cpu);	/* Enables RCU usage on this CPU. */
	cpumask_set_cpu(cpu, &cpus_booted_once_mask);

#ifdef HAVE_X86_BOOT_DISCOVERY
	if (unlikely(st->prefix_limit > CPUHP_BRINGUP_CPU)) {
		enum cpuhp_state i, limit = st->prefix_limit;

		for (i = CPUHP_AP_IDLE_DEAD; i <= limit; i++) {
			struct cpuhp_step *step = cpuhp_get_step(i);

			if (cpuhp_step_empty(true, step))
				continue;
			st->state = i;
			if (step->bulk == CPUHP_BULK_START_PMU_TAIL) {
				if (cpuhp_invoke_callback(cpu, i, true, NULL, NULL))
					panic("CPUHP combined: CPU%u ordered STARTING failed", cpu);
			} else if (step->commit_prefix) {
				step->commit_prefix(cpu);
			}
			if (st->prefix_sample)
				st->prefix_sample->step[i - CPUHP_AP_IDLE_DEAD].commit =
					atomic_inc_return(&boot_callback_seq);
		}
		st->state = limit;
		st->prefix_limit = CPUHP_INVALID;
	}
#endif
	/*
	 * STARTING must not fail!
	 */
	cpuhp_invoke_callback_range_nofail(true, cpu, st, target);
}

/*
 * Called from the idle task. Wake up the controlling task which brings the
 * hotplug thread of the upcoming CPU up and then delegates the rest of the
 * online bringup to the hotplug thread.
 */
void cpuhp_online_idle(enum cpuhp_state state)
{
	struct cpuhp_cpu_state *st = this_cpu_ptr(&cpuhp_state);

	/* Happens for the boot cpu */
	if (state != CPUHP_AP_ONLINE_IDLE)
		return;

	cpuhp_start_mark(cpuhp_start_slot(), ST_IDLE_ENTRY);
	cpuhp_ap_update_sync_state(SYNC_STATE_ONLINE);

	/*
	 * Unpark the stopper thread before we start the idle loop (and start
	 * scheduling); this ensures the stopper task is always available.
	 */
	stop_machine_unpark(smp_processor_id());

	st->state = CPUHP_AP_ONLINE_IDLE;
	finish_mark(st, FT_IDLE_NOTIFY);
#ifdef HAVE_X86_BOOT_DISCOVERY
	if (unlikely(READ_ONCE(st->onekick))) {
		struct x86_pub_target *p = raw_cpu_read(x86_pub_target);
		unsigned int cpu = raw_smp_processor_id();

		/* The producer publishes the parked thread's final CPU binding. */
		while (!smp_load_acquire(&p->thread_ready))
			cpu_relax();
		onekick_event(cpu, ONE_RESOURCE, 0);
		onekick_event(cpu, ONE_HANDOFF, 0);
		if (st->boot_cost)
			st->boot_cost->handoff = boot_wait_clock();
		/* The hotplug thread must see ONLINE_IDLE before its first callback. */
		smp_store_release(&st->should_run, true);
		kthread_boot_unpark_bound(st->thread);
		return;
	}
	if (unlikely(raw_cpu_read(x86_pub_target))) {
		struct x86_pub_target *p = raw_cpu_read(x86_pub_target);

		/* Vector, clockevent, idle and stopper are valid before the next AP. */
		cpuhp_pub_mark(p, 4);
		if (p->next)
			raw_atomic_set_release(&p->next->turn, 1);
	}
#endif
	complete_ap_thread(st, true);
}

static int cpu_up_cpuslocked(unsigned int cpu, int tasks_frozen, enum cpuhp_state target)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct task_struct *idle;
	int ret = 0;

	if (!cpu_present(cpu)) {
		ret = -EINVAL;
		goto out;
	}

	/*
	 * The caller of cpu_up() might have raced with another
	 * caller. Nothing to do.
	 */
	if (st->state >= target)
		goto out;

	if (st->state == CPUHP_OFFLINE) {
		/* Let it fail before we try to bring the cpu up */
		idle = idle_thread_get(cpu);
		if (IS_ERR(idle)) {
			ret = PTR_ERR(idle);
			goto out;
		}

		/*
		 * Reset stale stack state from the last time this CPU was online.
		 */
		scs_task_reset(idle);
		kasan_unpoison_task_stack(idle);
	}

	cpuhp_tasks_frozen = tasks_frozen;

	cpuhp_set_state(cpu, st, target);
	/*
	 * If the current CPU state is in the range of the AP hotplug thread,
	 * then we need to kick the thread once more.
	 */
	if (st->state > CPUHP_BRINGUP_CPU) {
		ret = cpuhp_kick_ap_work(cpu);
		/*
		 * The AP side has done the error rollback already. Just
		 * return the error code..
		 */
		if (ret)
			goto out;
	}

	/*
	 * Try to reach the target state. We max out on the BP at
	 * CPUHP_BRINGUP_CPU. After that the AP hotplug thread is
	 * responsible for bringing it up to the target state.
	 */
	target = min((int)target, CPUHP_BRINGUP_CPU);
	ret = cpuhp_up_callbacks(cpu, st, target);
out:
	return ret;
}

/* Requires cpu_add_remove_lock to be held */
static int _cpu_up(unsigned int cpu, int tasks_frozen, enum cpuhp_state target)
{
	int ret;

	cpus_write_lock();
	ret = cpu_up_cpuslocked(cpu, tasks_frozen, target);
	cpus_write_unlock();
	arch_smt_update();
	return ret;
}

static int cpu_up(unsigned int cpu, enum cpuhp_state target)
{
	int err = 0;

	if (!cpu_possible(cpu)) {
		pr_err("can't online cpu %d because it is not configured as may-hotadd at boot time\n",
		       cpu);
		return -EINVAL;
	}

	err = try_online_node(cpu_to_node(cpu));
	if (err)
		return err;

	cpu_maps_update_begin();

	if (cpu_hotplug_disabled) {
		err = -EBUSY;
		goto out;
	}
	if (!cpu_bootable(cpu)) {
		err = -EPERM;
		goto out;
	}

	err = _cpu_up(cpu, 0, target);
out:
	cpu_maps_update_done();
	return err;
}

/**
 * cpu_device_up - Bring up a cpu device
 * @dev: Pointer to the cpu device to online
 *
 * This function is meant to be used by device core cpu subsystem only.
 *
 * Other subsystems should use add_cpu() instead.
 *
 * Return: %0 on success or a negative errno code
 */
int cpu_device_up(struct device *dev)
{
	return cpu_up(dev->id, CPUHP_ONLINE);
}

int add_cpu(unsigned int cpu)
{
	int ret;

	lock_device_hotplug();
	ret = device_online(get_cpu_device(cpu));
	unlock_device_hotplug();

	return ret;
}
EXPORT_SYMBOL_GPL(add_cpu);

/**
 * bringup_hibernate_cpu - Bring up the CPU that we hibernated on
 * @sleep_cpu: The cpu we hibernated on and should be brought up.
 *
 * On some architectures like arm64, we can hibernate on any CPU, but on
 * wake up the CPU we hibernated on might be offline as a side effect of
 * using maxcpus= for example.
 *
 * Return: %0 on success or a negative errno code
 */
int bringup_hibernate_cpu(unsigned int sleep_cpu)
{
	int ret;

	if (!cpu_online(sleep_cpu)) {
		pr_info("Hibernated on a CPU that is offline! Bringing CPU up.\n");
		ret = cpu_up(sleep_cpu, CPUHP_ONLINE);
		if (ret) {
			pr_err("Failed to bring hibernate-CPU up!\n");
			return ret;
		}
	}
	return 0;
}

static void __init cpuhp_bringup_mask(const struct cpumask *mask, unsigned int ncpus,
				      enum cpuhp_state target)
{
	unsigned int cpu;

	for_each_cpu(cpu, mask) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		if (cpu_up(cpu, target) && can_rollback_cpu(st)) {
			/*
			 * If this failed then cpu_up() might have only
			 * rolled back to CPUHP_BP_KICK_AP for the final
			 * online. Clean it up. NOOP if already rolled back.
			 */
			WARN_ON(cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE));
		}

		if (!--ncpus)
			break;
	}
}

#ifdef CONFIG_HOTPLUG_PARALLEL
static bool __cpuhp_parallel_bringup __ro_after_init = true;

static int __init parallel_bringup_parse_param(char *arg)
{
	return kstrtobool(arg, &__cpuhp_parallel_bringup);
}
early_param("cpuhp.parallel", parallel_bringup_parse_param);

#ifdef CONFIG_HOTPLUG_SMT
static inline bool cpuhp_smt_aware(void)
{
	return cpu_smt_max_threads > 1;
}

static inline const struct cpumask *cpuhp_get_primary_thread_mask(void)
{
	return cpu_primary_thread_mask;
}
#else
static inline bool cpuhp_smt_aware(void)
{
	return false;
}
static inline const struct cpumask *cpuhp_get_primary_thread_mask(void)
{
	return cpu_none_mask;
}
#endif

bool __weak arch_cpuhp_init_parallel_bringup(void)
{
	return true;
}

#if defined(CONFIG_X86_64) && defined(CONFIG_HOTPLUG_CPU) && defined(CONFIG_HOTPLUG_CORE_SYNC_FULL)
enum boot_ready_policy {
	BOOT_SWEEPS, BOOT_READY_BP, BOOT_READY_FINISH, BOOT_READY_SEND,
	BOOT_READY_LOCAL, BOOT_READY_HELP, BOOT_READY_ROLL, BOOT_READY_STAGE, BOOT_READY_PREP,
};
static enum boot_ready_policy boot_ready_policy __initdata;
static bool early_prepare_requested __initdata;
static bool early_prepare_declined __initdata;
static bool bulk_prepare_requested __initdata;
static bool bulk_prepare_declined __initdata;
static bool numa_seed_requested __initdata;
static enum {
	PRIMARY_FIRST_OFF, PRIMARY_FIRST_GLOBAL, PRIMARY_FIRST_STAGE, PRIMARY_FIRST_KICK,
} primary_first_policy __initdata;
static bool target_times_requested __initdata;
static bool target_softirq_requested __initdata;
static enum x86_cache_mode cpuinfo_split_mode __initdata;

static void __init owner_early_decline(const char *why)
{
	if (bulk_prepare_requested && !bulk_prepare_declined) {
		pr_info("CPUHP bulk prepare declined: %s\n", why);
		bulk_prepare_declined = true;
	}
	if (early_prepare_requested && !early_prepare_declined) {
		pr_info("CPUHP early prepare: version=1 admitted=0; %s\n", why);
		early_prepare_declined = true;
	}
}

struct boot_prep_assets *cpuhp_boot_assets(unsigned int cpu)
{
	return READ_ONCE(per_cpu(cpuhp_state, cpu).boot_assets);
}

static int __init cpuhp_ready_setup(char *arg)
{
	if (arg && !strcmp(arg, "bp"))
		boot_ready_policy = BOOT_READY_BP;
	else if (arg && !strcmp(arg, "help"))
		boot_ready_policy = BOOT_READY_HELP;
	else if (arg && !strcmp(arg, "roll"))
		boot_ready_policy = BOOT_READY_ROLL;
	else if (arg && !strcmp(arg, "stage"))
		boot_ready_policy = BOOT_READY_STAGE;
	else if (arg && !strcmp(arg, "prep"))
		boot_ready_policy = BOOT_READY_PREP;
	else if (arg && !strcmp(arg, "finish"))
		boot_ready_policy = BOOT_READY_FINISH;
	else if (arg && !strcmp(arg, "send"))
		boot_ready_policy = BOOT_READY_SEND;
	else if (arg && !strcmp(arg, "local"))
		boot_ready_policy = BOOT_READY_LOCAL;
	else
		return -EINVAL;
	return 0;
}
early_param("cpuhp.ready", cpuhp_ready_setup);

static bool pipeline_requested __initdata;

static int __init cpuhp_combined_setup(char *arg)
{
	return arg ? kstrtobool(arg, &combined_requested) : -EINVAL;
}
early_param("cpuhp.combined", cpuhp_combined_setup);

static bool pub_requested __initdata;

static int __init parse_pubflow(char *arg)
{
	return arg ? kstrtobool(arg, &pub_requested) : -EINVAL;
}
early_param("cpuhp.pubflow", parse_pubflow);

static bool row_requested __initdata;

static int __init parse_rowflow(char *arg)
{
	return arg ? kstrtobool(arg, &row_requested) : -EINVAL;
}
early_param("cpuhp.rowflow", parse_rowflow);

static bool onekick_requested __initdata;
static bool owner_launch_requested __initdata;
static bool kthread_ahead_requested __initdata;
static bool owner_fast_setup __initdata;
static bool owner_shared_requested __ro_after_init;
static bool owner_boot_active __ro_after_init;
static bool owner_episode_active __ro_after_init;

bool cpuhp_owner_active(void)
{
	return READ_ONCE(owner_boot_active) && READ_ONCE(system_state) < SYSTEM_RUNNING;
}

bool cpuhp_owner_shared(void)
{
	return owner_shared_requested && READ_ONCE(owner_episode_active) && cpuhp_owner_active();
}

bool cpuhp_elastic_active(void)
{
	return cpuhp_owner_active() && boot_kthread_elastic_mode();
}

static bool __init onekick_decline(const char *why)
{
	owner_early_decline(why);
	if (kthread_ahead_requested)
		pr_info("CPUHP kthread ahead declined: %s\n", why);
	if (owner_launch_requested)
		pr_info("CPUHP owner declined before launch: %s\n", why);
	else if (onekick_requested)
		pr_info("CPUHP onekick declined: %s\n", why);
	return false;
}

static int __init parse_onekick(char *arg)
{
	return arg ? kstrtobool(arg, &onekick_requested) : -EINVAL;
}
early_param("cpuhp.onekick", parse_onekick);

static int __init parse_owner_launch(char *arg)
{
	return arg ? kstrtobool(arg, &owner_launch_requested) : -EINVAL;
}
early_param("cpuhp.owner_launch", parse_owner_launch);

static int __init parse_owner_fast_setup(char *arg)
{
	return arg ? kstrtobool(arg, &owner_fast_setup) : -EINVAL;
}
early_param("cpuhp.owner_fast_setup", parse_owner_fast_setup);

static int __init parse_early_prepare(char *arg)
{
	return arg ? kstrtobool(arg, &early_prepare_requested) : -EINVAL;
}
early_param("cpuhp.early_prepare", parse_early_prepare);

static int __init parse_bulk_prepare(char *arg)
{
	return arg ? kstrtobool(arg, &bulk_prepare_requested) : -EINVAL;
}
early_param("cpuhp.bulk_prepare", parse_bulk_prepare);

static int __init parse_numa_seed(char *arg)
{
	return arg ? kstrtobool(arg, &numa_seed_requested) : -EINVAL;
}
early_param("cpuhp.numa_seed", parse_numa_seed);

static int __init parse_primary_first(char *arg)
{
	bool on;

	if (arg && !strcmp(arg, "stage"))
		primary_first_policy = PRIMARY_FIRST_STAGE;
	else if (arg && !strcmp(arg, "kick"))
		primary_first_policy = PRIMARY_FIRST_KICK;
	else if (arg && !kstrtobool(arg, &on))
		primary_first_policy = on ? PRIMARY_FIRST_GLOBAL : PRIMARY_FIRST_OFF;
	else
		return -EINVAL;
	return 0;
}
early_param("cpuhp.primary_first", parse_primary_first);

static int __init parse_target_times(char *arg)
{
	return arg ? kstrtobool(arg, &target_times_requested) : -EINVAL;
}
early_param("cpuhp.target_times", parse_target_times);

static int __init parse_target_softirq(char *arg)
{
	return arg ? kstrtobool(arg, &target_softirq_requested) : -EINVAL;
}
early_param("cpuhp.target_softirq", parse_target_softirq);

static int __init parse_cpuinfo_split(char *arg)
{
	bool on;

	if (arg && !kstrtobool(arg, &on))
		cpuinfo_split_mode = on ? CACHE_SPLIT : CACHE_OFF;
	else if (arg && IS_ENABLED(CONFIG_PROVE_LOCKING) && !strcmp(arg, "verify"))
		cpuinfo_split_mode = CACHE_VERIFY;
	else if (arg && IS_ENABLED(CONFIG_PROVE_LOCKING) && !strcmp(arg, "verify-fault"))
		cpuinfo_split_mode = CACHE_TEST_FAULT;
	else
		return -EINVAL;
	return 0;
}
early_param("cpuhp.cpuinfo_split", parse_cpuinfo_split);

static bool __init elastic_direct_setup(void)
{
	return owner_fast_setup && owner_launch_requested && onekick_requested &&
		cpuhp_elastic_requested();
}

static __always_inline void secondary_target_event(unsigned int cpu, unsigned int edge)
{
	if (trace_cpuhp_wave_target_enabled())
		trace_cpuhp_wave_target(cpu, edge, smp_boot_stamp());
}

static struct {
	u64 admitted, first_kick, first_full, main_release, drained;
	unsigned int targets;
} secondary_wave __initdata;

static struct {
	u64 last_kick, last_full, ready_max, tail_ready, tail_claim, tail_ap;
	unsigned int targets, tail_cpu;
} bulk_wave __initdata;

void __init cpuhp_secondary_wave_report(u64 entry, u64 end, const char *clock)
{
	u64 admitted = secondary_wave.admitted, kick = secondary_wave.first_kick;
	u64 full = secondary_wave.first_full, release = secondary_wave.main_release;
	u64 drained = secondary_wave.drained;

	if (!secondary_wave.targets)
		return;
	if (!entry || entry > admitted || admitted > kick || kick > full ||
	    full > release || release > drained || drained > end) {
		pr_warn("CPUHP secondary wave: unavailable clock or incomplete seed milestones\n");
		return;
	}
	pr_info("CPUHP secondary wave: version=1 clock=%s targets=%u admission_ns=%llu seed_prep_ns=%llu seed_ap_ns=%llu seed_join_ns=%llu main_wave_ns=%llu finish_ns=%llu total_ns=%llu\n",
		clock, secondary_wave.targets, admitted - entry, kick - admitted, full - kick,
		release - full, drained - release, end - drained, end - entry);
	if (bulk_wave.targets) {
		if (bulk_wave.targets + 1 != secondary_wave.targets ||
		    bulk_wave.last_kick < release || bulk_wave.last_full < bulk_wave.last_kick ||
		    bulk_wave.last_full > drained) {
			pr_warn("CPUHP bulk wave unavailable: inconsistent main wave stamps\n");
			return;
		}
		pr_info("CPUHP bulk wave: version=1 clock=%s main_targets=%u release_to_last_kick_ns=%llu last_kick_to_last_full_ns=%llu last_full_to_drain_ns=%llu drain_to_finish_ns=%llu ready_to_claim_max_ns=%llu tail_cpu=%u tail_ready_to_claim_ns=%llu tail_claim_to_kick_ns=%llu tail_kick_to_full_ns=%llu\n",
			clock, bulk_wave.targets, bulk_wave.last_kick - release,
			bulk_wave.last_full - bulk_wave.last_kick, drained - bulk_wave.last_full,
			end - drained, bulk_wave.ready_max, bulk_wave.tail_cpu,
			bulk_wave.tail_ready, bulk_wave.tail_claim, bulk_wave.tail_ap);
	}
}

static int __init parse_kthread_ahead(char *arg)
{
	return arg ? kstrtobool(arg, &kthread_ahead_requested) : -EINVAL;
}
early_param("cpuhp.kthread_ahead", parse_kthread_ahead);

static int __init parse_owner_shared(char *arg)
{
	return arg ? kstrtobool(arg, &owner_shared_requested) : -EINVAL;
}
early_param("cpuhp.owner_shared", parse_owner_shared);

static bool stageflow_requested __initdata;

static int __init parse_stageflow(char *arg)
{
	return arg ? kstrtobool(arg, &stageflow_requested) : -EINVAL;
}
early_param("cpuhp.stageflow", parse_stageflow);

static bool ctrlprep_requested __initdata;

static int __init parse_ctrlprep(char *arg)
{
	return arg ? kstrtobool(arg, &ctrlprep_requested) : -EINVAL;
}
early_param("cpuhp.ctrlprep", parse_ctrlprep);

static bool kthprio_requested __initdata;

static int __init parse_kthprio(char *arg)
{
	return arg ? kstrtobool(arg, &kthprio_requested) : -EINVAL;
}
early_param("cpuhp.kthprio", parse_kthprio);

#ifdef CONFIG_PROVE_LOCKING
static unsigned int one_fail_cpu __initdata = UINT_MAX;
static unsigned int prep_fail_cpu __initdata = UINT_MAX;
static unsigned int early_drop_cpu __initdata = UINT_MAX;

static int __init parse_early_drop(char *arg)
{
	return arg ? kstrtouint(arg, 0, &early_drop_cpu) : -EINVAL;
}
early_param("cpuhp.early_drop_test", parse_early_drop);

static int __init parse_prep_fail(char *arg)
{
	return arg ? kstrtouint(arg, 0, &prep_fail_cpu) : -EINVAL;
}
early_param("cpuhp.ctrlprep_test_fail", parse_prep_fail);

static int __init parse_one_fail(char *arg)
{
	return arg ? kstrtouint(arg, 0, &one_fail_cpu) : -EINVAL;
}
early_param("cpuhp.onekick_test_fail", parse_one_fail);

/* Exercise boot rollback after a complete group has passed ONLINE_IDLE. */
static bool pub_test_fail __initdata;

static int __init parse_pub_test_fail(char *arg)
{
	return arg ? kstrtobool(arg, &pub_test_fail) : -EINVAL;
}
early_param("cpuhp.pubflow_test_fail", parse_pub_test_fail);
#endif

static int __init cpuhp_pipeline_setup(char *arg)
{
	return arg ? kstrtobool(arg, &pipeline_requested) : -EINVAL;
}
early_param("cpuhp.pipeline", cpuhp_pipeline_setup);

struct boot_send {
	struct work_struct work;
	struct x86_boot_kick kick;
	unsigned int cpu, owner;
	int result;
	u64 end;
	bool queued, wrong_owner, combined, probe, completed;
};

#define BOOT_READY_BURST 4

struct boot_rb_shape {
	struct hlist_node *node;
	unsigned long pages;
};

struct boot_stage {
	struct work_struct work;
	struct llist_node ready;
	struct stageflow *flow;
	struct ctrlprep *ctrl;
	struct boot_owner *owned;
	int prep_ret;
	struct boot_prep_assets assets;
	struct x86_pub_target *pub;
	const struct boot_rb_shape *rings;
	unsigned int nr_rings, cpu, owner, helper_group, useful_seq;
	unsigned int *terminal;
	bool queued, useful, before_terminal, misplaced, prep_undo;
	bool roles_ready, early, prep_started;
};

struct boot_stage_stats {
	unsigned int targets, remote, threads, buffers, workers, csd;
};

struct boot_ready {
	struct boot_send *tx;
	struct workqueue_struct *send_wq;
	struct kthread_worker *worker;
	struct kthread_work work;
	struct completion done;
	unsigned int owner, target, helped, failures;
	struct boot_stage *stages;
	struct boot_stage_stats staged;
	unsigned int cursor;
	unsigned int small[BOOT_READY_BURST], *group, capacity;
	unsigned int nr_group, groups, local_targets, max_width;
	struct cpumask *waiting;
	struct combined_prefix_sample *prefix_samples;
	struct x86_pub_target *pub;
	unsigned int pub_groups, pub_targets, pub_caps, pub_vps;
	bool pub_group, pub_hv;
	unsigned int *group_end;
	struct cpumask *source, *selected;
	struct boot_rb_shape *stage_rings;
	unsigned int nr_rings;
	unsigned int wd[3], checks, max_posts, early_online, jobs, early_jobs;
	unsigned int native_checks, native_services;
	bool flow, native_look, local_pending;
	u64 local_start;
	unsigned int row_targets, sibling_checks, max_stages;
	bool combined, prefer_sibling;
	unsigned int early, direct_errors;
	bool busy, no_worker;
};

enum elastic_job {
	ELASTIC_KICK, ELASTIC_BUNDLE, ELASTIC_FORMAL, ELASTIC_IDLE, ELASTIC_NR_JOBS,
};

enum elastic_tier {
	ELASTIC_FIRST, ELASTIC_SIBLINGS, ELASTIC_NR_TIERS,
};

struct boot_owner_shard {
	raw_spinlock_t lock;
	struct boot_owner_target *node_seed;
	bool seed_prioritized;
	struct list_head ready;
	struct list_head jobs[ELASTIC_NR_TIERS][ELASTIC_NR_JOBS];
	unsigned int depth;
} ____cacheline_aligned_in_smp;

enum boot_owner_prepare_state {
	OWNER_PREP_NONE, OWNER_PREP_QUEUED, OWNER_PREP_ACTIVE,
	OWNER_PREP_BOUND, OWNER_PREP_FAILED,
};

struct boot_owner_target {
	struct list_head ready;
	struct list_head prep;
	struct list_head idle_job;
	unsigned int cpu, shard, parent, owner, failure;
	int idle_error, result;
	enum boot_owner_prepare_state prepare; /* target shard lock until drain */
	struct boot_softirq softirq;
	bool eligible, claimed, full, pre_failed, ap_failed, undone;
	bool idle_ready, idle_queued, idle_last, listed, planned;
	bool parent_last;
	u8 prep_tier, kick_tier;
	bool kicked, dropped, cancelled;
	bool prep_before_parent, bind_before_parent, prep_before_idle, bind_before_idle;
	u64 runnable_stamp, claim_stamp, kick_stamp, full_stamp;
};

enum boot_ahead_state {
	AHEAD_EMPTY, AHEAD_BUILDING, AHEAD_READY, AHEAD_FAILED,
	AHEAD_DEMAND, AHEAD_ADOPTED, AHEAD_DROPPED,
};

/* Bound speculative assets, not the number of owners or native requests. */
#define CPUHP_KTHREAD_AHEAD_MAX 8

struct boot_ahead {
	struct boot_prep_assets assets;
	struct completion done;
	enum boot_ahead_state state;
	unsigned int epoch, producer_cpu, threads, workers;
	int producer_pid, error;
	bool before_claim, built, adopted, waited, demand, discarded;
};

struct boot_owner_worker {
	struct work_struct work;
	struct boot_owner *boot;
	atomic_t enrolled;
	unsigned int cpu, seq;
	unsigned int entered, exited, claims, stages, prepares, prepared, prep_failed;
	unsigned int binds, armed, sent, returned, own_core, local, stolen;
	unsigned int prep_jobs, prep_local, prep_before_parent, prep_before_seed;
	unsigned int stage_jobs[ELASTIC_NR_JOBS];
	unsigned int kick_picks[ELASTIC_NR_TIERS], kick_ties;
} ____cacheline_aligned_in_smp;

struct boot_target_times {
	u64 eligible, build, bundle, idle, formal, bound, ready, claim, kick, full;
	u64 planned, idle_pick, formal_post, formal_pick, formal_end, send_return;
	struct boot_idle_wait idle_work;
	struct boot_ap_cost ap;
	struct x86_cache_receipt cache;
	struct boot_softirq softirq;
	const char *status;
	int node, parent, builder, preparer, sender, idle_issuer;
	bool smt_seed, node_seed;
};

static struct boot_target_times *saved_target_times __initdata;
static struct boot_role_wait *saved_role_waits __initdata;
static unsigned int wait_roles_per_cpu __ro_after_init;
static u64 wait_main_release __ro_after_init;
static u64 target_times_origin __ro_after_init;

struct boot_owner {
	struct x86_boot_cache *caches;
	struct boot_ready *ctx;
	struct onekick_run *run;
	struct boot_owner_shard *shards;
	struct boot_owner_worker *workers;
	struct boot_owner_target *targets;
	struct boot_ahead *ahead;
	struct smpboot_catalogue *catalogue;
	struct boot_target_times *times;
	struct boot_role_wait *roles;
	unsigned int nr_node_seeds;
	atomic_t next_seed_node;
	unsigned int nr_shards, epoch;
	atomic_t trace_ready, ahead_used, ahead_empty;
	bool arch, creators, diagnostic, supplying;
	bool elastic, idle_helpers, early_prepare, permanent, preseed_only, preseed_closed;
	unsigned int seed_cpu, first_cpu;
	unsigned int retained;
	unsigned long catalogue_generation;
	u64 first_kick, first_full;
	unsigned int nr_tiers;
	bool stage_priority, kick_priority;
	atomic_t pending[ELASTIC_NR_TIERS][ELASTIC_NR_JOBS];
};

static bool owner_early_target(struct boot_owner *b, struct boot_owner_target *t)
{
	return b->early_prepare && t->cpu != b->seed_cpu;
}

struct boot_prep_assets *cpuhp_target_softirq_assets(unsigned int cpu)
{
	struct onekick_run *run;
	struct boot_prep_assets *a;

	/* Only the live AP's startup callback can borrow its stage after PREPARE. */
	if (!cpuhp_in_onekick(cpu))
		return NULL;
	run = READ_ONCE(one_run);
	if (!run || !run->owner)
		return NULL;
	a = &run->owner->ctx->stages[cpu].assets;
	return a->softirq ? a : NULL;
}

bool cpuhp_target_softirq_actor(unsigned int cpu, const struct boot_softirq *r)
{
	struct cpuhp_cpu_state *st;
	struct boot_prep_assets *a;

	if (system_state != SYSTEM_SCHEDULING || cpu >= nr_cpu_ids ||
	    cpu != raw_smp_processor_id() || !cpu_online(cpu) || cpu_active(cpu) ||
	    cpu_dying(cpu) || in_interrupt() || irqs_disabled() || in_atomic())
		return false;
	st = per_cpu_ptr(&cpuhp_state, cpu);
	a = cpuhp_target_softirq_assets(cpu);
	return a && a->softirq == r && r->slot && current == st->thread &&
		(current->flags & PF_NO_SETAFFINITY) && kthread_is_per_cpu(current) &&
		current->cpus_ptr == &current->cpus_mask && !current->user_cpus_ptr &&
		!current->migration_disabled && cpumask_equal(current->cpus_ptr, cpumask_of(cpu)) &&
		st->cohort && st->bringup && !st->rollback && !st->single &&
		st->state == CPUHP_AP_SMPBOOT_THREADS && st->target == CPUHP_ONLINE &&
		!cpumask_test_cpu(cpu, &one_run->full);
}

static void owner_ahead_wake(struct boot_owner *b)
{
	if (READ_ONCE(b->supplying) && atomic_read(&b->ahead_empty) &&
	    atomic_read(&b->ahead_used) < CPUHP_KTHREAD_AHEAD_MAX)
		boot_kthread_supply_wake();
}

static void owner_event(struct boot_owner *b, unsigned int target, unsigned int owner,
			unsigned int role, unsigned int edge, unsigned int reason,
			unsigned int shard, unsigned int depth, int ret)
{
	struct boot_owner_worker *w;
	unsigned long flags;
	unsigned int actor, ready = UINT_MAX;

	/* Keep this optional cross-shard diagnostic cacheline off the clean path. */
	if (b->diagnostic) {
		if (edge == CPUHP_OWNER_ELIGIBLE)
			ready = atomic_inc_return(&b->trace_ready);
		else if (edge == CPUHP_OWNER_CLAIM ||
			 (edge == CPUHP_OWNER_CANCEL && b->targets[target].eligible))
			ready = atomic_dec_return(&b->trace_ready);
		else
			ready = atomic_read(&b->trace_ready);
	}
	if (!trace_cpuhp_owner_enabled())
		return;
	local_irq_save(flags);
	actor = raw_smp_processor_id();
	w = &b->workers[actor];
	trace_cpuhp_owner(b->epoch, actor, owner, target, role, edge, reason,
			  shard, depth, ready, ++w->seq, ret);
	local_irq_restore(flags);
}

static void owner_target_event(struct boot_owner *b, unsigned int cpu,
			       unsigned int role, unsigned int edge,
			       unsigned int reason, int ret)
{
	struct boot_owner_target *t = &b->targets[cpu];

	owner_event(b, cpu, t->owner, role, edge, reason, t->shard, UINT_MAX, ret);
}

static void __init owner_failed(struct boot_owner *b, struct boot_owner_target *t,
				unsigned int owner, unsigned int role, unsigned int reason,
				int ret)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, t->cpu);

	if (t->pre_failed)
		panic("CPUHP owner: duplicate pre-kick failure for CPU%u", t->cpu);
	WRITE_ONCE(st->cohort, false);
	st->result = ret;
	t->result = ret;
	t->pre_failed = true;
	t->failure = reason;
	owner_event(b, t->cpu, owner, role, CPUHP_OWNER_FAILURE, reason,
		    t->shard, UINT_MAX, ret);
}

static void owner_put(struct onekick_run *run)
{
	if (atomic_dec_and_test(&run->outstanding))
		wake_up(&onekick_wait);
}

static bool elastic_pending(struct boot_owner *b, enum elastic_job job)
{
	return atomic_read(&b->pending[ELASTIC_FIRST][job]) ||
		(b->nr_tiers > 1 && atomic_read(&b->pending[ELASTIC_SIBLINGS][job]));
}

static void __init elastic_enqueue(struct boot_owner *b, struct boot_owner_target *t,
				   enum elastic_job job, struct list_head *link)
{
	struct boot_owner_shard *s = &b->shards[t->shard];
	unsigned int tier = job == ELASTIC_KICK ? t->kick_tier : t->prep_tier;

	lockdep_assert_held(&s->lock);
	list_add_tail(link, &s->jobs[tier][job]);
	atomic_inc(&b->pending[tier][job]);
}

static void __init elastic_promote_idle(struct boot_owner *b, struct boot_owner_target *t)
{
	struct boot_owner_shard *s = &b->shards[t->shard];

	lockdep_assert_held(&s->lock);
	if (b->idle_helpers && !list_empty(&t->idle_job))
		list_move(&t->idle_job, &s->jobs[t->prep_tier][ELASTIC_IDLE]);
}

static bool owner_ready(struct boot_owner *b)
{
	unsigned int i;

	if (b->elastic)
		return elastic_pending(b, ELASTIC_KICK) || elastic_pending(b, ELASTIC_BUNDLE) ||
			(b->early_prepare && elastic_pending(b, ELASTIC_FORMAL)) ||
			(b->idle_helpers && !b->preseed_only && elastic_pending(b, ELASTIC_IDLE));
	for (i = 0; i < b->nr_shards; i++) {
		struct boot_owner_shard *s = &b->shards[i];
		unsigned long flags;
		bool ready;

		raw_spin_lock_irqsave(&s->lock, flags);
		ready = !list_empty(&s->ready);
		raw_spin_unlock_irqrestore(&s->lock, flags);
		if (ready)
			return true;
	}
	return false;
}

/* The bundle (or early bind), idle task and SMT permission arrive independently. */
static void __init elastic_make_launchable(struct boot_owner *b, struct boot_owner_target *t)
{
	struct boot_owner_shard *s = &b->shards[t->shard];
	struct boot_ahead *a = &b->ahead[t->cpu];

	lockdep_assert_held(&s->lock);
	if (!t->eligible || !t->idle_ready || t->claimed || t->listed)
		return;
	if (owner_early_target(b, t)) {
		if (t->prepare != OWNER_PREP_BOUND || t->idle_error)
			return;
	} else if (a->state != AHEAD_READY && a->state != AHEAD_FAILED) {
		return;
	}
	t->listed = true;
	if (b->catalogue)
		t->runnable_stamp = smp_boot_stamp();
	elastic_enqueue(b, t, ELASTIC_KICK, &t->ready);
	s->depth++;
	secondary_target_event(t->cpu, CPUHP_WAVE_RUNNABLE);
}

static void __init elastic_queue_formal(struct boot_owner *b, struct boot_owner_target *t,
				       unsigned int role)
{
	struct boot_owner_shard *s = &b->shards[t->shard];
	struct boot_ahead *a = &b->ahead[t->cpu];

	lockdep_assert_held(&s->lock);
	if (t->prepare != OWNER_PREP_NONE || !list_empty(&t->prep))
		panic("CPUHP early prepare: duplicate work for CPU%u", t->cpu);
	if (a->state == AHEAD_FAILED) {
		t->prepare = OWNER_PREP_FAILED;
		owner_failed(b, t, a->producer_cpu, role, CPUHP_OWNER_PREPARE_FAILED, a->error);
		return;
	}
	if (a->state != AHEAD_READY)
		panic("CPUHP early prepare: CPU%u lacks a complete bundle", t->cpu);
	t->prepare = OWNER_PREP_QUEUED;
	if (b->times)
		b->times[t->cpu].formal_post = smp_boot_stamp();
	elastic_enqueue(b, t, ELASTIC_FORMAL, &t->prep);
}

/* Order each measured formal edge against this target's idle and parent gates. */
static void __init owner_early_mark(struct boot_owner *b, struct boot_owner_target *t,
				   enum cpuhp_wave_edge edge)
{
	bool before_idle = !t->idle_ready || t->idle_error;
	bool before_parent = t->parent < nr_cpu_ids &&
		!cpumask_test_cpu(t->parent, &b->run->full);

	lockdep_assert_held(&b->shards[t->shard].lock);
	if (edge == CPUHP_WAVE_PREPARE_BEGIN) {
		if (b->times)
			b->times[t->cpu].formal = smp_boot_stamp();
		t->prep_before_idle = before_idle;
		t->prep_before_parent = before_parent;
	} else {
		if (b->times)
			b->times[t->cpu].bound = smp_boot_stamp();
		t->bind_before_idle = before_idle;
		t->bind_before_parent = before_parent;
	}
	secondary_target_event(t->cpu, edge);
}

static void __init elastic_idle_complete(struct boot_owner *b, unsigned int cpu, int ret)
{
	struct boot_owner_target *t = &b->targets[cpu];
	struct boot_owner_shard *s = &b->shards[t->shard];
	unsigned long flags;

	raw_spin_lock_irqsave(&s->lock, flags);
	if (b->idle_helpers && !ret)
		t->idle_last = t->eligible && (owner_early_target(b, t) ?
			t->prepare == OWNER_PREP_BOUND : b->ahead[cpu].state == AHEAD_READY);
	t->idle_error = ret;
	t->idle_ready = true;
	if (b->times && !ret)
		b->times[cpu].idle = smp_boot_stamp();
	if (!ret)
		secondary_target_event(cpu, CPUHP_WAVE_IDLE_READY);
	elastic_make_launchable(b, t);
	raw_spin_unlock_irqrestore(&s->lock, flags);
}

static void __init elastic_idle_ready(struct boot_owner *b, unsigned int cpu)
{
	if (b->times) {
		b->times[cpu].idle_pick = smp_boot_stamp();
		b->times[cpu].idle_issuer = raw_smp_processor_id();
	}
	elastic_idle_complete(b, cpu, boot_idle_prepare_cpu(cpu));
}

static void __init owner_publish(struct boot_owner *b, unsigned int cpu,
				 unsigned int role, unsigned int reason)
{
	struct boot_owner_target *t = &b->targets[cpu];
	struct boot_owner_shard *s = &b->shards[t->shard];
	unsigned long flags;

	raw_spin_lock_irqsave(&s->lock, flags);
	if (t->eligible || t->claimed)
		panic("CPUHP owner: duplicate eligibility for CPU%u", cpu);
	t->eligible = true;
	if (b->times)
		b->times[cpu].eligible = smp_boot_stamp();
	if (b->elastic) {
		secondary_target_event(cpu, CPUHP_WAVE_ELIGIBLE);
		elastic_make_launchable(b, t);
	} else {
		list_add_tail(&t->ready, &s->ready);
		s->depth++;
		if (b->ahead)
			atomic_inc(&b->ahead_empty);
	}
	owner_event(b, cpu, nr_cpu_ids, role, CPUHP_OWNER_ELIGIBLE, reason,
		    t->shard, s->depth, 0);
	raw_spin_unlock_irqrestore(&s->lock, flags);
	owner_ahead_wake(b);
}

/* A queued/running owner is a lifetime contributor before work is exposed. */
static bool owner_register(struct boot_owner *b, unsigned int cpu,
			   unsigned int role, unsigned int reason)
{
	struct boot_owner_worker *w = &b->workers[cpu];

	if (!owner_ready(b) || atomic_cmpxchg(&w->enrolled, 0, 1))
		return false;
	atomic_inc(&b->run->outstanding);
	owner_event(b, nr_cpu_ids, cpu, role, CPUHP_OWNER_QUEUE, reason,
		    cpu_to_node(cpu), UINT_MAX, 0);
	return true;
}

static void owner_recruit(struct boot_owner *b, unsigned int cpu)
{
	if (!owner_register(b, cpu, CPUHP_OWNER_AP, CPUHP_OWNER_PRIMARY_FULL))
		return;
	if (b->elastic) {
		if (cmpxchg(per_cpu_ptr(&elastic_mailbox, cpu), NULL, b))
			panic("CPUHP elastic: duplicate actor on CPU%u", cpu);
		wake_up_process(per_cpu(cpuhp_state, cpu).thread);
		return;
	}
	if (!queue_work_on(cpu, b->ctx->send_wq, &b->workers[cpu].work))
		panic("CPUHP owner: duplicate worker on CPU%u", cpu);
}

static void __ref owner_publish_full(struct onekick_run *run, unsigned int cpu)
{
	struct boot_owner *b = run->owner;
	unsigned int child = b->ctx->pub[cpu].child;
	struct boot_owner_shard *s = NULL;
	unsigned long flags;

	/* Serialize the parent's FULL edge with its sibling's measured edges. */
	if (b->early_prepare && child < nr_cpu_ids) {
		struct boot_owner_target *t = &b->targets[child];

		s = &b->shards[t->shard];
		raw_spin_lock_irqsave(&s->lock, flags);
		t->parent_last = t->prepare == OWNER_PREP_BOUND && t->idle_ready && !t->idle_error;
	}
	if (b->catalogue)
		b->targets[cpu].full_stamp = smp_boot_stamp();
	/* Publish the finished callback state before another actor uses FULL. */
	smp_mb__before_atomic();
	cpumask_set_cpu(cpu, &run->full);
	if (b->early_prepare)
		secondary_target_event(cpu, CPUHP_WAVE_FULL);
	if (s)
		raw_spin_unlock_irqrestore(&s->lock, flags);
}

/* Only a live boot episode can reach this from the permanent CPUHP thread. */
static void __ref owner_terminal(struct onekick_run *run, unsigned int cpu, int ret)
{
	struct boot_owner *b = run->owner;
	struct boot_owner_target *t = &b->targets[cpu];
	unsigned int child = b->ctx->pub[cpu].child;

	if (b->preseed_only && cpu == READ_ONCE(b->first_cpu))
		WRITE_ONCE(b->preseed_closed, true);
	if (ret) {
		t->ap_failed = true;
		owner_target_event(b, cpu, CPUHP_OWNER_AP, CPUHP_OWNER_FAILURE,
				   CPUHP_OWNER_AP_FAILED, ret);
		return;
	}
	owner_publish_full(run, cpu);
	t->full = true;
	if (b->elastic && READ_ONCE(b->first_cpu) == cpu)
		WRITE_ONCE(b->first_full, smp_boot_stamp());
	if (b->elastic && !b->early_prepare)
		secondary_target_event(cpu, CPUHP_WAVE_FULL);
	owner_target_event(b, cpu, CPUHP_OWNER_AP, CPUHP_OWNER_FULL, CPUHP_OWNER_NONE, 0);
	boot_kthread_creator_online(cpu);
	if (child < nr_cpu_ids)
		owner_publish(b, child, CPUHP_OWNER_AP, CPUHP_OWNER_PRIMARY_FULL);
	/*
	 * Every post-seed eligibility has its own newly FULL owner. Register
	 * that owner's work before dropping the AP reference: an empty-ready
	 * worker may retire permanently without losing a later publication.
	 */
	owner_recruit(b, cpu);
}

static void __init owner_prepare_mark(struct boot_stage *s, bool enter, int ret)
{
	struct boot_owner_worker *w = &s->owned->workers[s->owner];

	if (enter)
		w->prepares++;
	else if (ret)
		w->prep_failed++;
	else
		w->prepared++;
	owner_event(s->owned, s->cpu, s->owner, CPUHP_OWNER_WORKER,
		    enter ? CPUHP_OWNER_PREPARE : CPUHP_OWNER_PREPARED,
		    ret ? CPUHP_OWNER_PREPARE_FAILED : CPUHP_OWNER_NONE,
		    s->owned->targets[s->cpu].shard, UINT_MAX, ret);
}

static void owner_ahead_event(unsigned int cpu, unsigned int edge, struct boot_ahead *a)
{
	trace_cpuhp_kthread_ahead(a->epoch, cpu, edge, a->producer_cpu, a->producer_pid,
				 a->threads, a->workers, a->before_claim);
}

static void __init owner_build_bundle(struct boot_owner *b, struct boot_owner_target *t)
{
	struct boot_ahead *a = &b->ahead[t->cpu];
	unsigned long flags;
	int ret, workers_ret;

	a->assets.writer_pinned_roles = true;
	a->assets.catalogue = b->catalogue;
	ret = smpboot_prefetch_cpu(t->cpu, &a->assets);
	workers_ret = wq_prefetch_cpu(t->cpu, &a->assets);
	if (!ret)
		ret = workers_ret;
	raw_spin_lock_irqsave(&b->shards[t->shard].lock, flags);
	if (a->producer_cpu != raw_smp_processor_id() || a->producer_pid != task_pid_nr(current))
		panic("CPUHP kthread ahead: producer moved during CPU%u bundle", t->cpu);
	a->threads = list_count_nodes(&a->assets.threads);
	a->workers = list_count_nodes(&a->assets.workers);
	a->error = ret;
	if (ret) {
		a->state = AHEAD_FAILED;
	} else {
		a->built = true;
		a->before_claim = !t->claimed;
		a->state = AHEAD_READY;
		if (b->times)
			b->times[t->cpu].bundle = smp_boot_stamp();
		if (b->elastic)
			secondary_target_event(t->cpu, CPUHP_WAVE_BUNDLE_READY);
		owner_ahead_event(t->cpu, CPUHP_AHEAD_READY, a);
	}
	elastic_promote_idle(b, t);
	if (owner_early_target(b, t)) {
		if (!b->preseed_only)
			elastic_queue_formal(b, t, CPUHP_OWNER_WORKER);
	} else if (b->elastic) {
		elastic_make_launchable(b, t);
	}
	raw_spin_unlock_irqrestore(&b->shards[t->shard].lock, flags);
	complete(&a->done);
}

static bool __init owner_ahead_pull(void *data)
{
	struct boot_owner *b = data;
	struct boot_owner_target *t = NULL, *next;
	struct boot_ahead *a;
	unsigned int local = cpu_to_node(raw_smp_processor_id()), i;
	unsigned long flags;

	if (!atomic_read(&b->ahead_empty) ||
	    !atomic_add_unless(&b->ahead_used, 1, CPUHP_KTHREAD_AHEAD_MAX))
		return false;
	for (i = 0; i < b->nr_shards; i++) {
		struct boot_owner_shard *s = &b->shards[(local + i) % b->nr_shards];

		raw_spin_lock_irqsave(&s->lock, flags);
		list_for_each_entry(next, &s->ready, ready) {
			a = &b->ahead[next->cpu];
			if (a->state != AHEAD_EMPTY)
				continue;
			t = next;
			atomic_dec(&b->ahead_empty);
			a->state = AHEAD_BUILDING;
			a->epoch = b->epoch;
			a->producer_cpu = raw_smp_processor_id();
			a->producer_pid = task_pid_nr(current);
			owner_ahead_event(t->cpu, CPUHP_AHEAD_BUILD, a);
			break;
		}
		raw_spin_unlock_irqrestore(&s->lock, flags);
		if (t)
			break;
	}
	if (!t) {
		atomic_dec(&b->ahead_used);
		/* Publication may have observed this temporarily occupied credit. */
		owner_ahead_wake(b);
		return false;
	}
	/* Chain one useful peer after reserving, not after an empty callback. */
	owner_ahead_wake(b);
	owner_build_bundle(b, t);
	return true;
}

static int __init owner_ahead_get(struct boot_stage *s)
{
	struct boot_owner *b = s->owned;
	struct boot_owner_target *t = &b->targets[s->cpu];
	struct boot_ahead *a = &b->ahead[s->cpu];
	unsigned long flags;
	int ret;

again:
	raw_spin_lock_irqsave(&b->shards[t->shard].lock, flags);
	if (s->early && a->state != AHEAD_READY)
		panic("CPUHP early prepare: CPU%u lost its ready bundle", s->cpu);
	if (a->state == AHEAD_BUILDING) {
		if (a->waited)
			panic("CPUHP kthread ahead: repeated CPU%u role wait", s->cpu);
		a->waited = true;
		owner_ahead_event(s->cpu, CPUHP_AHEAD_NEED, a);
		raw_spin_unlock_irqrestore(&b->shards[t->shard].lock, flags);
		if (!wait_for_completion_timeout(&a->done, 30 * HZ))
			panic("CPUHP kthread ahead: CPU%u roles unconfirmed; not retrying", s->cpu);
		goto again;
	}
	if (a->state == AHEAD_DEMAND) {
		raw_spin_unlock_irqrestore(&b->shards[t->shard].lock, flags);
		return 0;
	}
	if (a->state == AHEAD_FAILED) {
		ret = a->error;
		raw_spin_unlock_irqrestore(&b->shards[t->shard].lock, flags);
		return ret;
	}
	if (a->state != AHEAD_READY || !list_empty(&s->assets.threads) ||
	    !list_empty(&s->assets.workers))
		panic("CPUHP kthread ahead: invalid CPU%u inventory adoption", s->cpu);
	list_splice_init(&a->assets.threads, &s->assets.threads);
	list_splice_init(&a->assets.workers, &s->assets.workers);
	s->assets.nthreads = a->threads;
	s->assets.nworkers = a->workers;
	s->roles_ready = true;
	a->adopted = true;
	a->state = AHEAD_ADOPTED;
	owner_ahead_event(s->cpu, CPUHP_AHEAD_ADOPT, a);
	atomic_dec(&b->ahead_used);
	raw_spin_unlock_irqrestore(&b->shards[t->shard].lock, flags);
	owner_ahead_wake(b);
	return 0;
}

static void __init owner_ahead_demand(struct boot_stage *s, int error)
{
	struct boot_owner *b = s->owned;
	struct boot_ahead *a = &b->ahead[s->cpu];
	unsigned long flags;

	raw_spin_lock_irqsave(&b->shards[b->targets[s->cpu].shard].lock, flags);
	a->threads = list_count_nodes(&s->assets.threads);
	a->workers = list_count_nodes(&s->assets.workers);
	a->demand = true;
	a->error = error;
	owner_ahead_event(s->cpu, CPUHP_AHEAD_DEMAND, a);
	raw_spin_unlock_irqrestore(&b->shards[b->targets[s->cpu].shard].lock, flags);
}

static void __init owner_ahead_stop(struct boot_owner *b, const struct cpumask *intended)
{
	unsigned int cpu;

	if (!b->ahead)
		return;
	if (READ_ONCE(b->supplying)) {
		WRITE_ONCE(b->supplying, false);
		boot_kthread_supply_stop();
	}
	/* Stop joins suppliers and their children, independently of owner refs. */
	for_each_cpu(cpu, intended) {
		struct boot_ahead *a = &b->ahead[cpu];

		if (a->state == AHEAD_BUILDING)
			panic("CPUHP kthread ahead: CPU%u supplier survived stop", cpu);
		if (a->state == AHEAD_READY || a->state == AHEAD_FAILED) {
			smpboot_discard_prefetch(&a->assets);
			wq_discard_prefetch(&a->assets);
			a->discarded = a->built;
			a->state = AHEAD_DROPPED;
			owner_ahead_event(cpu, CPUHP_AHEAD_DROP, a);
			atomic_dec(&b->ahead_used);
		}
		a->assets.writer_pinned_roles = false;
	}
	if (atomic_read(&b->ahead_used))
		panic("CPUHP kthread ahead: inventory references survived drain");
}

static void __init owner_ahead_finish(struct boot_owner *b, const struct cpumask *intended)
{
	struct {
		unsigned int built, adopted, before_claim, waited, demand, discarded;
		unsigned int threads, workers, taken_threads, taken_workers;
		unsigned int slow_threads, slow_workers;
		unsigned int expected_threads, expected_workers;
		bool incomplete;
	} c = {};
	unsigned int cpu;

	if (!b->ahead)
		return;
	for_each_cpu(cpu, intended) {
		struct boot_ahead *a = &b->ahead[cpu];
		struct boot_prep_assets *assets = &b->ctx->stages[cpu].assets;

		c.built += a->built;
		c.adopted += a->adopted;
		c.before_claim += a->adopted && a->before_claim;
		c.waited += a->waited;
		c.demand += a->demand;
		c.discarded += a->discarded;
		c.threads += a->threads;
		c.workers += a->workers;
		c.incomplete |= !!a->error;
		if (a->adopted || a->demand) {
			c.expected_threads += a->threads;
			c.expected_workers += a->workers;
		}
		c.taken_threads += assets->nhandoff_threads;
		c.taken_workers += assets->nhandoff_workers;
		c.slow_threads += assets->nmiss_threads;
		c.slow_workers += assets->nmiss_workers;
	}
	pr_info("CPUHP kthread handoffs: threads=%u workers=%u slow_threads=%u slow_workers=%u\n",
		c.taken_threads, c.taken_workers, c.slow_threads, c.slow_workers);
	if (c.incomplete) {
		pr_info("CPUHP kthread ahead incomplete: required role allocation failed\n");
		return;
	}
	if (c.built != c.adopted + c.discarded ||
	    (cpumask_weight(&b->run->full) == cpumask_weight(intended) + 1 &&
	     c.adopted + c.demand != cpumask_weight(intended)))
		panic("CPUHP kthread ahead: inconsistent target inventory reduction");
	pr_info("CPUHP kthread ahead: version=1 intended=%u built=%u adopted=%u before_claim=%u waited=%u demand=%u discarded=%u threads=%u workers=%u\n",
		cpumask_weight(intended), c.built, c.adopted, c.before_claim, c.waited,
		c.demand, c.discarded, c.threads, c.workers);
	if (!c.before_claim || c.slow_threads || c.slow_workers ||
	    c.taken_threads != c.expected_threads || c.taken_workers != c.expected_workers)
		pr_info("CPUHP kthread ahead held: advance or typed handoff proof incomplete\n");
}

enum row_action {
	ROW_SKIP = 1, ROW_LOCAL, ROW_GUARDED, ROW_POST, ROW_ONLINE,
	ROW_QUEUE, ROW_WORK, ROW_END, ROW_CHECK, ROW_NATIVE_CHECK, ROW_NATIVE_SERVICE,
};

static atomic_t row_seq __initdata = ATOMIC_INIT(0);

static unsigned int __init row_event(unsigned int group, unsigned int cpu,
				     enum row_action op, unsigned int value)
{
	unsigned int seq;

	if (!trace_cpuhp_rowflow_enabled())
		return 0;
	seq = atomic_inc_return(&row_seq);
	trace_cpuhp_rowflow(group, cpu, op, value, seq);
	return seq;
}

static int __init boot_ready_up(unsigned int cpu, enum cpuhp_state goal)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	bool deferred = st->cohort;
	int ret;

	if (deferred)
		WRITE_ONCE(st->cohort, false);
	if (goal == CPUHP_ONLINE)
		finish_attach(st, cpu);
	ret = cpu_up(cpu, goal);
	if (goal == CPUHP_ONLINE)
		finish_detach(st, ret);
	if (deferred) {
		cpus_write_lock();
		relay_boot_cohort_published(cpumask_of(cpu));
		page_alloc_boot_cohort_done();
		cpus_write_unlock();
	}

	if (ret) {
		/* Unlike the stock sweep, another controller may be in cpu_up(). */
		cpu_maps_update_begin();
		cpus_write_lock();
		if (can_rollback_cpu(st))
			WARN_ON(cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE));
		cpus_write_unlock();
		cpu_maps_update_done();
		pr_warn("CPUHP ready: CPU%u to state %d failed (%d)\n", cpu, goal, ret);
	}
	return ret;
}

static void __init boot_ready_finish(struct kthread_work *work)
{
	struct boot_ready *ctx = container_of(work, struct boot_ready, work);

	if (boot_ready_up(ctx->target, CPUHP_ONLINE))
		ctx->failures++;
	else
		ctx->helped++;
	complete(&ctx->done);
}

static bool __init boot_ready_delegate(struct boot_ready *ctx, unsigned int cpu)
{
	if (boot_ready_policy == BOOT_READY_BP || boot_ready_policy == BOOT_READY_SEND ||
	    ctx->owner >= nr_cpu_ids ||
	    ctx->no_worker || ctx->busy)
		return false;
	if (!ctx->worker) {
		ctx->worker = kthread_run_worker_on_cpu(ctx->owner, 0, "cpuhp-ready/%u");
		if (IS_ERR(ctx->worker)) {
			pr_warn("CPUHP ready: helper on CPU%u unavailable (%ld); using BP\n",
				ctx->owner, PTR_ERR(ctx->worker));
			ctx->worker = NULL;
			ctx->no_worker = true;
			return false;
		}
	}
	ctx->target = cpu;
	if (WARN_ON_ONCE(!kthread_queue_work(ctx->worker, &ctx->work)))
		return false;
	ctx->busy = true;
	return true;
}

static void __init boot_native_send(struct work_struct *work)
{
	struct boot_send *tx = container_of(work, struct boot_send, work);

	migrate_disable();
	tx->wrong_owner = raw_smp_processor_id() != tx->owner;
	if (!tx->wrong_owner) {
		if (tx->combined) {
			unsigned int parent = per_cpu(cpuhp_state, tx->cpu).boot_parent_plus_one;

			if (!boot_parent_ready(tx->cpu))
				panic("CPUHP combined: CPU%u has no completed primary", tx->cpu);
			combined_event(tx->cpu, 0, parent ? (int)parent - 1 : -1, COMBINED_KICK);
		}
		trace_cpuhp_ready_send(tx->cpu, true, 0);
		tx->result = x86_boot_send_kick(tx->cpu, &tx->kick);
		tx->end = ktime_get_ns();
		trace_cpuhp_ready_send(tx->cpu, false, tx->result);
	}
	migrate_enable();
	if (tx->probe)
		/* Hand the dispatcher this operation's result without waiting for other sends. */
		smp_store_release(&tx->completed, true);
}

static struct boot_rb_shape *__init boot_ring_shapes(unsigned int *nr)
{
#ifdef CONFIG_RING_BUFFER
	struct cpuhp_step *step = cpuhp_get_step(CPUHP_TRACE_RB_PREPARE);
	struct boot_rb_shape *rings;
	struct hlist_node *node;
	unsigned int count = 0;

	if (!step->multi_instance || step->startup.multi != trace_rb_cpu_prepare)
		return NULL;
	hlist_for_each(node, &step->list)
		count++;
	if (!count)
		return NULL;
	rings = kcalloc(count, sizeof(*rings), GFP_KERNEL);
	if (!rings)
		return NULL;	/* Ordinary CPUHP allocation remains authoritative. */
	hlist_for_each(node, &step->list) {
		unsigned long pages = trace_rb_prefetch_pages(node);

		if (!pages)
			continue;
		rings[*nr].node = node;
		rings[(*nr)++].pages = pages;
	}
	return rings;
#else
	return NULL;
#endif
}

enum stageflow_action { STAGE_POST = 1, STAGE_READY, STAGE_TAKE };

static void __init stageflow_event(struct boot_stage *s, enum stageflow_action action)
{
	if (trace_cpuhp_stageflow_enabled())
		trace_cpuhp_stageflow(s->cpu, s->owner, action, atomic_inc_return(&s->flow->seq));
}

enum ctrlprep_edge { CTRL_BEGIN = 1, CTRL_END, CTRL_CONSUME };

enum prep_link_edge { LINK_STAGED = 1, LINK_JOINED, LINK_ARMED, LINK_SEND };
static atomic_t prep_link_seq __initdata = ATOMIC_INIT(0);

static void __init prep_link(unsigned int cpu, unsigned int owner, enum prep_link_edge edge)
{
	struct onekick_run *run;
	unsigned long flags;

	if (!trace_cpuhp_prep_link_enabled())
		return;
	run = READ_ONCE(one_run);
	if (!run || run->flow || run->owner)
		return;
	/* Global ftrace timestamps can tie across the worker/BP handoffs. */
	local_irq_save(flags);
	trace_cpuhp_prep_link(cpu, owner, edge, atomic_inc_return(&prep_link_seq));
	local_irq_restore(flags);
}

static void __init ctrlprep_mark(struct boot_stage *s, enum ctrlprep_edge edge, int ret)
{
	struct ctrlprep *p = s->ctrl;
	unsigned long flags;

	raw_spin_lock_irqsave(&p->lock, flags);
	if (edge == CTRL_BEGIN) {
		p->started++;
		p->remote += s->owner != get_boot_cpu_id();
		p->active++;
		p->peak = max(p->peak, p->active);
	} else if (edge == CTRL_END) {
		p->active--;
		p->failed += !!ret;
		p->prepared += !ret;
	}
	if (trace_cpuhp_ctrlprep_enabled())
		trace_cpuhp_ctrlprep(s->cpu, s->owner, edge, ret, ++p->seq);
	raw_spin_unlock_irqrestore(&p->lock, flags);
}

static struct task_struct *cpuhp_reset_idle_stack(unsigned int cpu)
{
	struct task_struct *idle = idle_thread_get(cpu);

	if (!IS_ERR(idle)) {
		scs_task_reset(idle);
		kasan_unpoison_task_stack(idle);
	}
	return idle;
}

/* The boot CPU holds the writer. This helper exclusively owns one offline target. */
static void __init ctrlprep_target(struct boot_stage *s)
{
	unsigned int cpu = s->cpu;
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	enum cpuhp_state goal = CPUHP_BP_KICK_AP - 1;
	int ret;

	s->prep_started = true;
	if (s->owned)
		owner_prepare_mark(s, true, 0);
	else
		ctrlprep_mark(s, CTRL_BEGIN, 0);
	if (WARN_ON_ONCE(!cpu_present(cpu) || cpu_online(cpu) || st->state != CPUHP_OFFLINE)) {
		ret = -EINVAL;
		goto done;
	}
	if (!s->early) {
		ret = PTR_ERR_OR_ZERO(cpuhp_reset_idle_stack(cpu));
		if (ret)
			goto done;
	}
	WRITE_ONCE(st->boot_assets, &s->assets);
	WRITE_ONCE(st->cohort, true);
	WRITE_ONCE(st->ctrlprep, true);
	cpuhp_set_state(cpu, st, goal);
#ifdef CONFIG_PROVE_LOCKING
	if (cpu == prep_fail_cpu)
		st->fail = CPUHP_TIMERS_PREPARE;
#endif
	if (s->early) {
		struct boot_owner_target *t = &s->owned->targets[cpu];

		scoped_guard(raw_spinlock_irqsave, &s->owned->shards[t->shard].lock)
			owner_early_mark(s->owned, t, CPUHP_WAVE_PREPARE_BEGIN);
	} else if (s->owned && s->owned->times) {
		s->owned->times[cpu].formal = smp_boot_stamp();
	}
	ret = cpuhp_invoke_callback_range(true, cpu, st, goal);
	if (s->owned && s->owned->times)
		s->owned->times[cpu].formal_end = smp_boot_stamp();
	if (ret) {
		cpuhp_reset_state(cpu, st, CPUHP_OFFLINE);
		s->prep_undo = true;
	}
	WRITE_ONCE(st->ctrlprep, false);
	WRITE_ONCE(st->boot_assets, NULL);
done:
	s->prep_ret = ret;
	if (s->owned)
		owner_prepare_mark(s, false, ret);
	else
		ctrlprep_mark(s, CTRL_END, ret);
}

static void __init boot_stage_work(struct work_struct *work)
{
	struct boot_stage *s = container_of(work, struct boot_stage, work);
	struct boot_prep_assets *a = &s->assets;
	unsigned int cpu = s->cpu;
	bool ahead = s->owned && s->owned->ahead;
	bool bound = s->owned && s->ctrl && boot_rcu_exp_stage_bound(s->owner, cpu);
	int ret = 0, workers_ret = 0;

	/* A bound boot actor must not pass a temporary migration pin to a fork. */
	if (!bound)
		migrate_disable();
	if (raw_smp_processor_id() != s->owner) {
		s->misplaced = true;
		s->prep_ret = -EXDEV;
		goto out;
	}
	trace_cpuhp_ready_stage(cpu, true, 0, 0, 0, 0);
	trace_cpuhp_stage_part(cpu, 0);
	if (ahead) {
		ret = owner_ahead_get(s);
		if (ret)
			goto roles_failed;
	}
	if (!s->roles_ready)
		ret = smpboot_prefetch_cpu(cpu, a);
	trace_cpuhp_stage_part(cpu, 1);
	if (!s->roles_ready)
		workers_ret = wq_prefetch_cpu(cpu, a);
	trace_cpuhp_stage_part(cpu, 2);
	if (ahead && !s->roles_ready) {
		if (!ret)
			ret = workers_ret;
		owner_ahead_demand(s, ret);
		if (ret)
			goto roles_failed;
	}
	smpcfd_prefetch_cpu(cpu, a);
	trace_cpuhp_stage_part(cpu, 3);
#ifdef CONFIG_HYPERV
	if (s->pub)
		x86_hv_pub_prepare(s->pub);
#endif
	trace_cpuhp_stage_part(cpu, 4);
#ifdef CONFIG_RING_BUFFER
	for (unsigned int i = 0; i < s->nr_rings; i++)
		trace_rb_prefetch_cpu(cpu, s->rings[i].node, s->rings[i].pages, a);
#endif
	trace_cpuhp_stage_part(cpu, 5);
	trace_cpuhp_ready_stage(cpu, false, a->nthreads, a->nbuffers, a->nworkers, a->ncsd);
	prep_link(cpu, s->owner, LINK_STAGED);
	if (s->ctrl)
		ctrlprep_target(s);
	if (s->helper_group && (a->nthreads || a->nbuffers || a->nworkers || a->ncsd)) {
		s->useful = true;
		s->useful_seq = row_event(s->helper_group, cpu, ROW_WORK, s->owner);
		/* Read-only on remote CPUs. The BP closes this group's helper window once. */
		s->before_terminal = !smp_load_acquire(s->terminal);
	}
	goto out;
roles_failed:
	s->prep_ret = ret;
	trace_cpuhp_ready_stage(cpu, false, a->nthreads, a->nbuffers, a->nworkers, a->ncsd);
out:
	if (s->flow) {
		stageflow_event(s, STAGE_READY);
		/* Publish all private assets. No worker access to s after insertion. */
		if (llist_add(&s->ready, &s->flow->ready))
			wake_up(&onekick_wait);
	}
	if (!bound)
		migrate_enable();
}

static void __init boot_stage_discard(struct boot_stage *s)
{
	smpboot_discard_prefetch(&s->assets);
	wq_discard_prefetch(&s->assets);
	smpcfd_discard_prefetch(&s->assets);
#ifdef CONFIG_RING_BUFFER
	trace_rb_discard_prefetch(&s->assets);
#endif
}

/*
 * The BP pins registered instances with the real hotplug writer. Start the
 * remote allocations first; consume them at their usual callback positions.
 * Never let a scratch object or its registration pointer escape this window.
 */
static void __init boot_stage_init(struct boot_ready *ctx, struct boot_stage *s,
				   unsigned int cpu, unsigned int owner)
{
	*s = (struct boot_stage){ .cpu = cpu, .owner = owner,
				  .rings = ctx->stage_rings, .nr_rings = ctx->nr_rings,
				  .pub = ctx->pub_hv ? &ctx->pub[cpu] : NULL };
	if (s->pub)
		s->pub->cpu = cpu;
	INIT_LIST_HEAD(&s->assets.threads);
	INIT_LIST_HEAD(&s->assets.workers);
	INIT_LIST_HEAD(&s->assets.buffers);
}

static void __init boot_stage_queue(struct boot_ready *ctx, struct boot_stage *s)
{
	INIT_WORK(&s->work, boot_stage_work);
	s->queued = queue_work_on(s->owner, ctx->send_wq, &s->work);
	if (WARN_ON_ONCE(!s->queued))
		panic("CPUHP prep: duplicate helper work for CPU%u", s->cpu);
}

static struct boot_rb_shape *__init
boot_stage_start(struct boot_ready *ctx, const struct cpumask *launches,
		 const struct cpumask *owners, unsigned int width)
{
	static struct cpumask avail __initdata;
	struct boot_rb_shape *rings;
	unsigned int cpu, i = 0, nr_rings = 0;

	rings = boot_ring_shapes(&nr_rings);
	ctx->stage_rings = rings;
	ctx->nr_rings = nr_rings;
	cpumask_copy(&avail, owners);
	for_each_cpu(cpu, launches) {
		struct boot_stage *s = &ctx->stages[ctx->flow ? cpu : i];
		int node = cpu_to_node(cpu);
		unsigned int owner = nr_cpu_ids;

		if (cpumask_empty(&avail))
			cpumask_copy(&avail, owners);
		if (node != NUMA_NO_NODE)
			owner = cpumask_next_and_wrap(ctx->cursor, &avail, cpumask_of_node(node));
		if (owner >= nr_cpu_ids)
			owner = cpumask_next_wrap(ctx->cursor, &avail);
		ctx->cursor = owner;
		cpumask_clear_cpu(owner, &avail);
		boot_stage_init(ctx, s, cpu, owner);
		if (owner != get_boot_cpu_id() &&
		    per_cpu(cpuhp_state, cpu).state == CPUHP_OFFLINE &&
		    per_cpu(cpuhp_state, cpu).fail == CPUHP_INVALID &&
		    !cpu_hotplug_disabled && cpu_present(cpu) && cpu_bootable(cpu))
			boot_stage_queue(ctx, s);
		if (++i == width)
			break;
	}
	return rings;
}

/*
 * Permit only native register/mm/FPU setup. All members must return to the
 * pre-RCU gate before anyone can modify common CPU capabilities. No IRQ
 * descriptors, topology maps or hotplug callbacks are touched at this gate.
 */
static enum cpuhp_state __init combined_prefix_limit(void)
{
	enum cpuhp_state i, last = CPUHP_BRINGUP_CPU;
	bool deferred_pmu = false;

	if (!IS_ENABLED(CONFIG_CONTEXT_TRACKING_IDLE))
		return last;
	for (i = CPUHP_AP_IDLE_DEAD; i < CPUHP_AP_ONLINE; i++) {
		struct cpuhp_step *step = cpuhp_get_step(i);

		if (cpuhp_step_empty(true, step))
			continue;
		if (step->multi_instance)
			break;
		if (step->bulk == CPUHP_BULK_START_PMU_TAIL) {
			deferred_pmu = true;
			continue;
		}
		if (step->bulk != CPUHP_BULK_START_LOCAL ||
		    (deferred_pmu && (i != CPUHP_AP_HRTIMERS_DYING ||
				      step->commit_prefix != hrtimers_commit_starting_prefix)))
			break;
		last = i;
	}
	return last;
}

static void __init boot_local_start(struct boot_ready *ctx, struct cpumask *pending, bool rows)
{
	enum cpuhp_state limit = rows ? combined_prefix_limit() : CPUHP_INVALID;
	struct cpuhp_step *hv = cpuhp_get_step(CPUHP_AP_HYPERV_ONLINE);
	unsigned int cpu, i;

	ctx->nr_group = 0;
	ctx->pub_group = ctx->pub && rows;
	ctx->pub_hv = false;
	if (ctx->pub && !cpuhp_step_empty(true, hv)) {
#ifdef CONFIG_HYPERV
		ctx->pub_hv = !hv->multi_instance && x86_hv_pub_supported(hv->startup.single);
#endif
		if (!ctx->pub_hv)
			ctx->pub_group = false;
	}
	for_each_cpu(cpu, pending) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		if (atomic_read(&st->ap_sync_state) != SYNC_STATE_ALIVE)
			continue;
		if (cpu_hotplug_disabled || !cpu_present(cpu) || !cpu_bootable(cpu) ||
		    st->state != CPUHP_BP_KICK_AP || st->fail != CPUHP_INVALID)
			continue;
		/* Preserve the first SMT mitigation transition and its post-writer update. */
		if (ctx->combined && ctx->nr_group && cpuhp_smt_aware() && !sched_smt_active() &&
		    !topology_is_primary_thread(cpu))
			continue;
		st->prefix_limit = limit;
		st->prefix_sample = rows && ctx->prefix_samples ? &ctx->prefix_samples[cpu] : NULL;
		st->boot_group = ctx->groups + 1;
		st->local.sample = trace_cpuhp_pipeline_local_enabled();
		if (ctx->pub_group && (cpumask_test_cpu(cpu, &cpus_booted_once_mask) ||
		    (ctx->pub_hv && (!ctx->pub[cpu].hv_input || !ctx->pub[cpu].hv_assist))))
			ctx->pub_group = false;
		ctx->group[ctx->nr_group++] = cpu;
		cpumask_clear_cpu(cpu, pending);
		if (ctx->nr_group == ctx->capacity ||
		    (ctx->combined && cpuhp_smt_aware() && !sched_smt_active() &&
		     !topology_is_primary_thread(cpu)))
			break;
	}
	if (ctx->nr_group) {
		ctx->groups++;
		ctx->local_targets += ctx->nr_group;
		ctx->max_width = max(ctx->max_width, ctx->nr_group);
	}
	for (i = 0; i < ctx->nr_group; i++) {
		cpu = ctx->group[i];
		if (ctx->pub_group) {
			struct x86_pub_target *p = &ctx->pub[cpu];

			p->cpu = cpu;
			p->group = ctx->groups;
			p->sample = trace_cpuhp_pubflow_enabled();
			p->next = i + 1 < ctx->nr_group ? &ctx->pub[ctx->group[i + 1]] : NULL;
			raw_atomic_set(&p->turn, 0);
			WRITE_ONCE(per_cpu(x86_pub_target, cpu), p);
		}
		atomic_set_release(&per_cpu(cpuhp_state, cpu).ap_sync_state, SYNC_STATE_BOOT_LOCAL);
	}
}

static void __init boot_local_join(struct boot_ready *ctx)
{
	unsigned int i;

	for (i = 0; i < ctx->nr_group; i++) {
		unsigned int cpu = ctx->group[i];
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
		ktime_t end = ktime_add_ns(ktime_get(), 10ULL * NSEC_PER_SEC);

		while (atomic_read_acquire(&st->ap_sync_state) != SYNC_STATE_ALIVE) {
			if (ktime_after(ktime_get(), end))
				panic("CPUHP pipeline: CPU%u did not finish native setup", cpu);
			arch_cpuhp_sync_state_poll();
			cond_resched();
		}
		if (st->local.sample)
			trace_cpuhp_pipeline_local(cpu, st->local.actor, ctx->groups,
						   ctx->nr_group, st->local.enter, st->local.exit);
	}
}

/* Finish just one AP in this writer epoch; its ordinary SMT update follows unlock. */
static void __init boot_pipeline_finish_locked(struct boot_ready *ctx, unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	bool deferred = st->cohort;
	int ret;

	lockdep_assert_cpus_held();
	WRITE_ONCE(st->cohort, false);
	finish_attach(st, cpu);
	ret = cpu_up_cpuslocked(cpu, 0, CPUHP_ONLINE);
	finish_detach(st, ret);
	if (ret) {
		/* Do not retry an IPI to an AP parked with a live init_mm reference. */
		if (atomic_read(&st->ap_sync_state) == SYNC_STATE_ALIVE)
			panic("CPUHP pipeline: CPU%u lost its publication grant (%d)", cpu, ret);
		if (can_rollback_cpu(st))
			WARN_ON(cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE));
		pr_warn("CPUHP pipeline: CPU%u finish failed (%d)\n", cpu, ret);
		ctx->direct_errors++;
	}
	if (deferred) {
		relay_boot_cohort_published(cpumask_of(cpu));
		page_alloc_boot_cohort_done();
	}
	st->prefix_sample = NULL;
}

static bool __init combined_can_group(void)
{
	enum cpuhp_state i;

	for (i = CPUHP_AP_ONLINE_IDLE + 1; i < CPUHP_ONLINE; i++) {
		struct cpuhp_step *s = cpuhp_get_step(i);

		if (!cpuhp_step_empty(true, s) &&
		    (s->multi_instance || s->bulk == CPUHP_BULK_UNREVIEWED)) {
			pr_info_once("CPUHP combined: %ps requires ordinary full finish\n",
				     s->startup.single);
			return false;
		}
	}
	return true;
}

static void __init combined_shared(unsigned int cpu, enum cpuhp_state goal)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

	cpuhp_set_state(cpu, st, goal);
	st->state = goal;
	combined_event(cpu, st->boot_group, goal, COMBINED_SHARED);
}

static void __init combined_done(unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

	if (WARN_ON_ONCE(!cpu_active(cpu) || st->state != CPUHP_AP_ACTIVE))
		panic("CPUHP combined: CPU%u incomplete publication", cpu);
	st->state = st->target = CPUHP_ONLINE;
	combined_event(cpu, st->boot_group, CPUHP_ONLINE, COMBINED_DONE);
}

/* The next target's scratch is private; its normal KICK still owns publication. */
static void __init row_offer_helper(struct boot_ready *ctx, unsigned int owner)
{
	struct boot_stage *s;
	unsigned int cpu;

	if (!ctx->source || !ctx->selected)
		return;
	cpu = cpumask_first(ctx->source);
	if (cpu >= nr_cpu_ids && ctx->waiting && ctx->native_look) {
		for_each_cpu(cpu, ctx->waiting)
			if (boot_parent_ready(cpu))
				break;
	}
	if (cpu >= nr_cpu_ids || !cpu_present(cpu) || !cpu_bootable(cpu) ||
	    !boot_parent_ready(cpu) || per_cpu(cpuhp_state, cpu).state != CPUHP_OFFLINE ||
	    per_cpu(cpuhp_state, cpu).fail != CPUHP_INVALID)
		return;
	cpumask_clear_cpu(cpu, ctx->source);
	if (ctx->waiting)
		cpumask_clear_cpu(cpu, ctx->waiting);
	cpumask_set_cpu(cpu, ctx->selected);
	ctx->max_stages = max(ctx->max_stages, cpumask_weight(ctx->selected));
	s = &ctx->stages[cpu];
	boot_stage_init(ctx, s, cpu, owner);
	s->helper_group = ctx->groups;
	s->terminal = &ctx->group_end[ctx->groups];
	row_event(ctx->groups, cpu, ROW_QUEUE, owner);
	boot_stage_queue(ctx, s);
}

static bool __init row_has_ack(const struct cpumask *pending)
{
	unsigned int cpu;

	for_each_cpu(cpu, pending)
		if (completion_done(&per_cpu(cpuhp_state, cpu).done_up))
			return true;
	return false;
}

static void __init row_reap(struct boot_ready *ctx, struct cpumask *pending,
			    unsigned int posted, bool terminal, bool launching)
{
	unsigned int cpu;

	ctx->checks++;
	ctx->max_posts = max(ctx->max_posts, posted);
	row_event(ctx->groups, 0, ROW_CHECK, posted);
	for_each_cpu(cpu, pending) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		if (!try_wait_for_completion(&st->done_up))
			continue;
		cpumask_clear_cpu(cpu, pending);
		WRITE_ONCE(st->row_notify, false);
		if (!terminal || st->result)
			continue;
		combined_done(cpu);
		ctx->early_online += launching;
		row_event(ctx->groups, cpu, ROW_ONLINE, launching);
		row_offer_helper(ctx, cpu);
	}
}

/*
 * Fuse allowed watchdog timer setup with the target's next WQ callback only
 * when WQ has pinned its membership and no hard-backend registration can
 * acquire unrelated locks. The mask-wide WQ update still needs its join.
 */
static void __init row_dispatch(struct boot_ready *ctx, struct cpumask *members,
				struct cpumask *failed, enum cpuhp_state prev,
				enum cpuhp_state goal, bool watchdog, bool rebind)
{
	static struct cpumask pending __initdata;
	bool terminal = goal == CPUHP_AP_ACTIVE;
	unsigned int cpu, posts = 0, left = cpumask_weight(members);

	cpumask_clear(&pending);
	for_each_cpu(cpu, members) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		left--;
		if (watchdog) {
			int action = watchdog_boot_action(cpu);

			/* Do not elide a requested failure via a no-op commit. */
			if (!action && st->fail == CPUHP_AP_WATCHDOG_ONLINE)
				action = 1;
			ctx->wd[action]++;
			row_event(ctx->groups, cpu, ROW_SKIP + action, 0);
			WRITE_ONCE(st->wd_guard, action == 2);
			if (!action) {
				combined_shared(cpu, CPUHP_AP_WATCHDOG_ONLINE);
				if (goal == CPUHP_AP_WATCHDOG_ONLINE)
					continue;
			}
		}
		cpuhp_set_state(cpu, st, goal);
		cpumask_set_cpu(cpu, &pending);
		WRITE_ONCE(st->row_notify, true);
		if (terminal)
			row_event(ctx->groups, cpu, ROW_POST, 0);
		cpuhp_post_ap(st);
		if (++posts == BOOT_READY_BURST) {
			row_reap(ctx, &pending, posts, terminal, !!left);
			posts = 0;
		}
	}
	if (posts)
		row_reap(ctx, &pending, posts, terminal, false);
	while (!cpumask_empty(&pending)) {
		wait_event(row_wait, row_has_ack(&pending));
		row_reap(ctx, &pending, 0, terminal, false);
	}
	if (rebind) {
		static struct cpumask rebound __initdata;

		/* No callback can still be using the original cohort mask. */
		cpumask_copy(&rebound, members);
		for_each_cpu(cpu, members) {
			if (!per_cpu(cpuhp_state, cpu).result)
				continue;
			workqueue_boot_cohort_unadmit(cpu);
			cpumask_clear_cpu(cpu, &rebound);
		}
		workqueue_boot_cohort_done(&rebound);
	}
	for_each_cpu(cpu, members) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		WRITE_ONCE(st->wd_guard, false);
		if (st->result) {
			cpuhp_reset_state(cpu, st, prev);
			__cpuhp_kick_ap(st);
			cpumask_set_cpu(cpu, failed);
			cpumask_clear_cpu(cpu, members);
		}
	}
	if (terminal) {
		unsigned int seq = row_event(ctx->groups, 0, ROW_END, 0);

		/* Pair with the helper's read after real resource allocation. */
		smp_store_release(&ctx->group_end[ctx->groups], seq ? seq : 1);
	}
}

/*
 * The controller retains the writer. Each AP runs its callbacks on its own
 * hotplug thread. A successful shared update covers only this fixed mask.
 * Drain every outstanding invocation before rollback or releasing the mask.
 */
static void __init combined_online(struct boot_ready *ctx, struct cpumask *members,
				   struct cpumask *failed,
				   enum cpuhp_state boundary)
{
	enum cpuhp_state i;
	unsigned int cpu;

	for (i = boundary + 1; i < CPUHP_ONLINE && !cpumask_empty(members); i++) {
		struct cpuhp_step *s = cpuhp_get_step(i);
		enum cpuhp_boot_policy policy = s->bulk;
		enum cpuhp_state goal = i, prev;
		unsigned int elected = nr_cpu_ids;
		bool rebind = false;
		u64 watch = 0;

		if (cpuhp_step_empty(true, s))
			continue;
		prev = per_cpu(cpuhp_state, cpumask_first(members)).state;
		if (i == CPUHP_AP_WATCHDOG_ONLINE &&
		    s->startup.single == lockup_detector_online_cpu) {
			watch = smp_boot_stamp();
			if (ctx->flow && ctx->pub_group) {
				struct cpuhp_step *wq = cpuhp_get_step(CPUHP_AP_WORKQUEUE_ONLINE);
				bool can_fuse = !wq->multi_instance &&
					wq->startup.single == workqueue_online_cpu &&
					CPUHP_AP_WATCHDOG_ONLINE + 1 == CPUHP_AP_WORKQUEUE_ONLINE;

				for_each_cpu(cpu, members)
					if (watchdog_boot_action(cpu) == 2)
						can_fuse = false;
				if (can_fuse && workqueue_boot_cohort_begin(members)) {
					rebind = true;
					goal = CPUHP_AP_WORKQUEUE_ONLINE;
				}
				row_dispatch(ctx, members, failed, prev, goal, true, rebind);
				smp_boot_row_span(true, watch, smp_boot_stamp());
				i = goal;
				continue;
			}
		}
		if (i == CPUHP_AP_IRQ_AFFINITY_ONLINE && s->startup.single == irq_affinity_online_cpu) {
			irq_lock_sparse();
			if (!irq_may_have_managed_irqs()) {
				for_each_cpu(cpu, members)
					combined_shared(cpu, i);
				irq_unlock_sparse();
				continue;
			}
			irq_unlock_sparse();
		}
		if (i == CPUHP_AP_WORKQUEUE_ONLINE && s->startup.single == workqueue_online_cpu) {
			rebind = workqueue_boot_cohort_begin(members);
			if (rebind)
				policy = CPUHP_BULK_PARALLEL;
		}
		/* RNG resets the local IRQ pool; RCU independently adds its leaf bit. */
		if (i == CPUHP_AP_RANDOM_ONLINE && s->startup.single == random_online_cpu &&
		    cpuhp_get_step(CPUHP_AP_RCUTREE_ONLINE)->startup.single == rcutree_online_cpu &&
		    CPUHP_AP_RCUTREE_ONLINE == i + 1)
			goal = CPUHP_AP_RCUTREE_ONLINE;
		if (i == CPUHP_AP_ACTIVE && s->startup.single == sched_cpu_activate &&
		    sched_prepare_boot_activation(members)) {
			for_each_cpu(cpu, members)
				WRITE_ONCE(per_cpu(cpuhp_state, cpu).activation, true);
			policy = CPUHP_BULK_PARALLEL;
			if (ctx->flow && ctx->pub_group) {
				row_dispatch(ctx, members, failed, prev, goal, false, false);
				continue;
			}
		}
		for_each_cpu(cpu, members) {
			struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

			if (policy == CPUHP_BULK_ONCE && elected < nr_cpu_ids) {
				combined_shared(cpu, goal);
				continue;
			}
			if (policy == CPUHP_BULK_PARALLEL) {
				cpuhp_set_state(cpu, st, goal);
				cpuhp_post_ap(st);
			} else if (cpuhp_kick_ap(cpu, st, goal)) {
				cpumask_set_cpu(cpu, failed);
				cpumask_clear_cpu(cpu, members);
			} else if (policy == CPUHP_BULK_ONCE) {
				elected = cpu;
			}
		}
		if (policy == CPUHP_BULK_PARALLEL) {
			for_each_cpu(cpu, members)
				wait_for_ap_thread(per_cpu_ptr(&cpuhp_state, cpu), true);
			if (rebind)
				workqueue_boot_cohort_done(members);
			for_each_cpu(cpu, members) {
				struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

				if (st->result) {
					cpuhp_reset_state(cpu, st, prev);
					__cpuhp_kick_ap(st);
					cpumask_clear_cpu(cpu, members);
					cpumask_set_cpu(cpu, failed);
				}
			}
		}
		if (watch)
			smp_boot_row_span(true, watch, smp_boot_stamp());
		i = goal;
	}
	for_each_cpu(cpu, members) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		if (st->state != CPUHP_ONLINE)
			combined_done(cpu);
	}
}

static void __init combined_report_prefix(struct cpuhp_cpu_state *st, unsigned int cpu)
{
	struct combined_prefix_sample *s = st->prefix_sample;
	unsigned int j;

	if (!s)
		return;
	for (j = 0; j < ARRAY_SIZE(s->step); j++)
		if (s->step[j].enter || s->step[j].commit)
			trace_cpuhp_combined_prefix(cpu, s->actor, st->boot_group,
						    CPUHP_AP_IDLE_DEAD + j,
						    s->step[j].enter, s->step[j].exit,
						    s->step[j].commit);
	st->prefix_sample = NULL;
}

/*
 * The BP owns all three locks. The turn orders AP publication, not
 * private setup. Grant the next AP without waiting for its predecessor
 * to notify the BP; each AP passes the turn itself at ONLINE_IDLE.
 */
static void __init pubflow_publish(struct boot_ready *ctx, struct cpumask *members,
				   struct cpumask *published, struct cpumask *failed)
{
	unsigned int i, cpu;

	lockdep_assert_held(&cpu_add_remove_lock);
	lockdep_assert_cpus_held();
	irq_lock_sparse();
	for (i = 0; i < ctx->nr_group; i++) {
		struct cpuhp_cpu_state *st;
		struct x86_pub_target *p;

		cpu = ctx->group[i];
		st = per_cpu_ptr(&cpuhp_state, cpu);
		p = &ctx->pub[cpu];
		WRITE_ONCE(st->row_timing, trace_cpuhp_combined_enabled());
		if (cpu_up_cpuslocked(cpu, 0, CPUHP_AP_ONLINE_IDLE) ||
		    st->state != CPUHP_BRINGUP_CPU || st->target != CPUHP_AP_ONLINE_IDLE)
			panic("CPUHP publication: CPU%u lost its admitted CPUHP state", cpu);
		if (p->sample)
			p->edges[2] = atomic_inc_return(&pub_seq);
		if (!i)
			raw_atomic_set_release(&p->turn, 1);
		/* Normal ALIVE CAS and exactly one architecture kick cleanup. */
		if (cpuhp_bp_sync_alive(cpu))
			panic("CPUHP publication: CPU%u lost its ALIVE grant", cpu);
	}
	for (i = 0; i < ctx->nr_group; i++) {
		struct cpuhp_cpu_state *st;

		cpu = ctx->group[i];
		st = per_cpu_ptr(&cpuhp_state, cpu);
		if (bringup_wait_for_ap_online(cpu)) {
			cpumask_set_cpu(cpu, failed);
			continue;
		}
		if (WARN_ON_ONCE(st->state != CPUHP_AP_ONLINE_IDLE))
			panic("CPUHP publication: CPU%u missed ONLINE_IDLE", cpu);
		cpumask_set_cpu(cpu, published);
		cpumask_set_cpu(cpu, members);
		combined_report_prefix(st, cpu);
		if (ctx->pub_hv) {
			if (!ctx->pub[cpu].hv_mapped)
				panic("CPUHP publication: CPU%u missing VP mapping", cpu);
			/*
			 * Only the admitted local assist-page callback can run
			 * here. It neither takes sparse IRQ exclusion nor writes
			 * a shared VP mapping. Join it outside that exclusion.
			 */
			cpuhp_set_state(cpu, st, CPUHP_AP_HYPERV_ONLINE);
			cpuhp_post_ap(st);
		}
	}
	irq_unlock_sparse();
	if (ctx->pub_hv) {
		for_each_cpu(cpu, published) {
			struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

			wait_for_ap_thread(st, true);
			if (st->result) {
				cpuhp_reset_state(cpu, st, CPUHP_AP_ONLINE_IDLE);
				__cpuhp_kick_ap(st);
				cpumask_clear_cpu(cpu, members);
				cpumask_set_cpu(cpu, failed);
			}
		}
	}
	ctx->pub_groups++;
	ctx->pub_targets += ctx->nr_group;
	ctx->row_targets += cpumask_weight(members);
	for (i = 0; i < ctx->nr_group; i++) {
		struct x86_pub_target *p = &ctx->pub[ctx->group[i]];
		unsigned int flags = p->captured | (p->used << 1) |
				     (p->hv_mapped << 2) | (p->hv_done << 3);

		ctx->pub_caps += p->used;
		ctx->pub_vps += p->hv_done;
		if (p->sample)
			trace_cpuhp_pubflow(p->cpu, p->group, p->actor,
					    p->next ? (int)p->next->cpu : -1, flags, p->edges);
		WRITE_ONCE(per_cpu(x86_pub_target, p->cpu), NULL);
	}
}

static void __init combined_finish(struct boot_ready *ctx, struct cpumask *failed,
				   u64 native, u64 publish)
{
	static struct cpumask members __initdata, published __initdata;
	enum cpuhp_state boundary = CPUHP_AP_ONLINE_IDLE;
	unsigned int cpu, i;
	u64 rows;

	lockdep_assert_cpus_held();
	if (!cpuhp_step_empty(true, cpuhp_get_step(CPUHP_AP_HYPERV_ONLINE)))
		boundary = CPUHP_AP_HYPERV_ONLINE;
	cpumask_clear(&members);
	cpumask_clear(&published);
	if (ctx->pub_group) {
		pubflow_publish(ctx, &members, &published, failed);
		goto group_online;
	}
	for (i = 0; i < ctx->nr_group; i++) {
		struct cpuhp_cpu_state *st;
		int ret;

		cpu = ctx->group[i];
		st = per_cpu_ptr(&cpuhp_state, cpu);
		WRITE_ONCE(st->row_timing, trace_cpuhp_combined_enabled());
		ret = cpu_up_cpuslocked(cpu, 0, boundary);
		combined_report_prefix(st, cpu);
		if (ret) {
			if (atomic_read(&st->ap_sync_state) == SYNC_STATE_ALIVE)
				panic("CPUHP combined: CPU%u lost its native grant (%d)", cpu, ret);
			cpumask_set_cpu(cpu, failed);
			continue;
		}
		if (WARN_ON_ONCE(!cpu_online(cpu) || st->state != boundary))
			panic("CPUHP combined: CPU%u failed ordered publication", cpu);
		cpumask_set_cpu(cpu, &members);
		cpumask_set_cpu(cpu, &published);
		ctx->row_targets++;
	}
group_online:
	rows = smp_boot_stamp();
	relay_boot_cohort_published(&published);
	page_alloc_boot_cohort_done();
#ifdef CONFIG_PROVE_LOCKING
	if (pub_test_fail && ctx->pub_group && cpumask_weight(&members) > 1) {
		cpu = cpumask_last(&members);
		per_cpu(cpuhp_state, cpu).fail = ctx->flow ?
			CPUHP_AP_WATCHDOG_ONLINE : CPUHP_AP_RANDOM_ONLINE;
		pub_test_fail = false;
		pr_info("CPUHP publication test: injecting one ONLINE failure on CPU%u\n", cpu);
	}
#endif
	combined_online(ctx, &members, failed, boundary);
	for (i = 0; i < ctx->nr_group; i++) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, ctx->group[i]);

		st->prefix_sample = NULL;
		WRITE_ONCE(st->row_timing, false);
		WRITE_ONCE(st->activation, false);
		WRITE_ONCE(st->cohort, false);
	}
	smp_boot_group_stamps(native, publish, rows, smp_boot_stamp());
}

static void __init boot_collect_send(struct boot_ready *ctx, unsigned int cpu,
				     struct cpumask *pending, struct cpumask *senders,
				     u64 *last_send)
{
	struct boot_send *tx = &ctx->tx[cpu];

	if (tx->wrong_owner) {
		/* The worker did not touch the APIC. This is not a second IPI. */
		pr_warn_once("CPUHP ready: sender affinity unavailable; using BP\n");
		tx->owner = get_boot_cpu_id();
		boot_native_send(&tx->work);
	}
	if (tx->result || tx->wrong_owner)
		panic("CPUHP ready: CPU%u send unconfirmed (%d); no retry", cpu, tx->result);
	*last_send = max(*last_send, tx->end);
	cpumask_set_cpu(tx->owner, senders);
	per_cpu(cpuhp_state, cpu).state = CPUHP_BP_KICK_AP;
	cpumask_set_cpu(cpu, pending);
}

static void __init row_finish_ready(struct boot_ready *ctx, struct cpumask *failed, u64 *launch)
{
	if (!cpumask_empty(ctx->selected) || !cpumask_empty(ctx->source) ||
	    (ctx->waiting && !cpumask_empty(ctx->waiting)))
		ctx->early += ctx->nr_group;
	boot_local_join(ctx);
	combined_finish(ctx, failed, ctx->local_start, smp_boot_stamp());
	ctx->local_pending = false;
	*launch = smp_boot_stamp();
}

static void __init row_native_probe(struct boot_ready *ctx, struct cpumask *batch,
				    struct cpumask *pending, struct cpumask *senders,
				    struct cpumask *failed, struct cpumask *retire,
				    unsigned int posts, u64 *last_send, u64 *launch)
{
	unsigned int cpu;
	u64 start;

	ctx->native_checks++;
	ctx->max_posts = max(ctx->max_posts, posts);
	row_event(ctx->groups, 0, ROW_NATIVE_CHECK, posts);
	for_each_cpu(cpu, batch) {
		struct boot_send *tx = &ctx->tx[cpu];

		/* Observe the final result; join the worker before dropping the writer. */
		if (!smp_load_acquire(&tx->completed) || tx->wrong_owner)
			continue;
		boot_collect_send(ctx, cpu, pending, senders, last_send);
		cpumask_clear_cpu(cpu, batch);
		if (tx->queued)
			cpumask_set_cpu(cpu, retire);
	}
	if (!ctx->native_look || !cpumask_empty(failed))
		return;
	if (ctx->local_pending) {
		unsigned int i;

		for (i = 0; i < ctx->nr_group; i++)
			if (atomic_read_acquire(&per_cpu(cpuhp_state, ctx->group[i]).ap_sync_state)
			    != SYNC_STATE_ALIVE)
				return;
		row_finish_ready(ctx, failed, launch);
	}
	if (!cpumask_empty(failed) || cpumask_empty(pending))
		return;
	start = smp_boot_stamp();
	boot_local_start(ctx, pending, true);
	if (!ctx->nr_group)
		return;
	smp_boot_row_span(false, *launch, start);
	ctx->local_start = start;
	ctx->local_pending = true;
	ctx->native_services++;
	row_event(ctx->groups, 0, ROW_NATIVE_SERVICE, 0);
	/* Keep issuing sends. The native interval owns any overlapping launch time. */
}

/* Return with no ticket in flight and no provisional KICK visible to CPUHP. */
static void __init boot_ready_launch(struct boot_ready *ctx, struct cpumask *launches,
				     struct cpumask *pending, struct cpumask *retry,
				     struct cpumask *senders, u64 *last_send)
{
	static struct cpumask owners __initdata, batch __initdata;
	static struct cpumask selected __initdata;
	static struct cpumask failed __initdata;
	static struct cpumask retire __initdata;
	const struct cpumask *remaining = launches;
	unsigned int bp = get_boot_cpu_id(), cpu, n, owner;
	unsigned int index = 0, posts = 0;
	struct boot_rb_shape *rings = NULL;
	struct boot_send *tx;
	u64 native, launch;
	bool rows;

	cpu_maps_update_begin();
	cpus_write_lock();
	rows = ctx->combined && combined_can_group();
	cpumask_clear(&failed);
	cpumask_clear(&retire);
	ctx->source = ctx->selected = NULL;
	/* Publish the first SMT activation and arch_smt_update() in separate epochs. */
	ctx->native_look = ctx->flow && rows && (!cpuhp_smt_aware() || sched_smt_active());
	native = rows ? smp_boot_stamp() : 0;
	if (cpuhp_boot_pipeline)
		boot_local_start(ctx, pending, rows);
	cpumask_and(&owners, cpu_online_mask, cpu_active_mask);
	for_each_cpu(cpu, &owners)
		if (cpu != bp && per_cpu(cpuhp_state, cpu).state != CPUHP_ONLINE)
			cpumask_clear_cpu(cpu, &owners);
	/* Send from APs first; the BP can send while their work is in flight. */
	owner = cpumask_next_wrap(bp, &owners);
	n = max(4U, cpumask_weight(&owners));
	/* Recheck readiness after four launches, not after one per sender. */
	if (boot_ready_policy >= BOOT_READY_ROLL)
		n = BOOT_READY_BURST;
	if (ctx->combined) {
		const struct cpumask *primaries = cpuhp_get_primary_thread_mask();
		unsigned int left = min(ctx->capacity, max(BOOT_READY_BURST,
							  cpumask_weight(&owners)));

		/* Spread scratch over available owners; never tie native width to polling. */
		cpumask_clear(&selected);
		while (left-- && !cpumask_empty(launches)) {
			if (ctx->waiting && ctx->prefer_sibling)
				cpu = cpumask_first_andnot(launches, primaries);
			else
				cpu = cpumask_first_and(launches, primaries);
			if (cpu >= nr_cpu_ids)
				cpu = cpumask_first(launches);
			ctx->prefer_sibling = cpumask_test_cpu(cpu, primaries);
			cpumask_set_cpu(cpu, &selected);
			cpumask_clear_cpu(cpu, launches);
		}
		if (ctx->flow && rows) {
			ctx->source = launches;
			ctx->selected = &selected;
		}
		launches = &selected;
		n = cpumask_weight(launches);
	}
	if (ctx->stages && (!cpumask_empty(launches) ||
			    (ctx->source && ctx->waiting && !cpumask_empty(ctx->waiting)))) {
		ctx->max_stages = max(ctx->max_stages, min(n, cpumask_weight(launches)));
		rings = boot_stage_start(ctx, launches, &owners, n);
	}
	if (ctx->nr_group) {
		/* The writer pins stage snapshots until consume/discard below. */
		boot_local_join(ctx);
		if (!cpumask_empty(launches) || !cpumask_empty(remaining) ||
		    (ctx->waiting && !cpumask_empty(ctx->waiting)))
			ctx->early += rows ? ctx->nr_group : 1;
		if (rows)
			combined_finish(ctx, &failed, native, smp_boot_stamp());
		else
			boot_pipeline_finish_locked(ctx, ctx->group[0]);
	}
	launch = rows ? smp_boot_stamp() : 0;
	cpumask_clear(&batch);
launch_more:
	while (!cpumask_empty(launches) && (ctx->flow || n)) {
		struct cpuhp_cpu_state *st;
		struct boot_stage *s = NULL;
		int ret;

		cpu = cpumask_first(launches);
		if (!ctx->flow)
			n--;
		if (ctx->stages)
			s = &ctx->stages[ctx->flow ? cpu : index++];
		cpumask_clear_cpu(cpu, launches);
		st = per_cpu_ptr(&cpuhp_state, cpu);
		tx = &ctx->tx[cpu];
		if (s && s->queued)
			flush_work(&s->work);
		if (s && s->helper_group && s->useful) {
			ctx->jobs++;
			if (s->useful_seq)
				ctx->early_jobs += s->useful_seq < ctx->group_end[s->helper_group];
			else
				ctx->early_jobs += s->before_terminal;
		}
		if (cpu_hotplug_disabled || !cpu_present(cpu) || !cpu_bootable(cpu) ||
		    !boot_parent_ready(cpu) ||
		    st->state != CPUHP_OFFLINE || st->fail != CPUHP_INVALID) {
			if (s)
				boot_stage_discard(s);
			cpumask_set_cpu(cpu, retry);
			continue;
		}
		if (s) {
			if (WARN_ON_ONCE(s->cpu != cpu))
				panic("CPUHP prep: wrong ticket for CPU%u", cpu);
			if (s->owner == bp)
				boot_stage_work(&s->work);
			WRITE_ONCE(st->boot_assets, &s->assets);
		}
		WRITE_ONCE(st->cohort, ctx->combined);
		ret = cpu_up_cpuslocked(cpu, 0, CPUHP_BP_KICK_AP - 1);
		if (s) {
			struct boot_prep_assets *a = &s->assets;

			WRITE_ONCE(st->boot_assets, NULL);
			ctx->staged.targets++;
			ctx->staged.remote += s->queued && (a->nthreads || a->nbuffers ||
							    a->nworkers || a->ncsd);
			ctx->staged.threads += a->nthreads;
			ctx->staged.buffers += a->nbuffers;
			ctx->staged.workers += a->nworkers;
			ctx->staged.csd += a->ncsd;
			boot_stage_discard(s);
		}
		if (!ret && !cpuhp_can_boot_ap(cpu))
			ret = -EAGAIN;
		if (!ret)
			ret = x86_boot_prepare_kick(cpu, idle_thread_get(cpu), &tx->kick);
		if (ret) {
			pr_warn("CPUHP ready: CPU%u prepare failed (%d); no IPI\n", cpu, ret);
			if (ctx->combined) {
				relay_boot_cohort_published(cpumask_of(cpu));
				WRITE_ONCE(st->cohort, false);
			}
			cpuhp_set_state(cpu, st, CPUHP_OFFLINE);
			WARN_ON(cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE));
			cpumask_set_cpu(cpu, retry);
			continue;
		}
		cpuhp_set_state(cpu, st, CPUHP_BP_KICK_AP);
		x86_boot_discovery_arm(cpu);
		tx->cpu = cpu;
		tx->combined = ctx->combined;
		tx->probe = ctx->flow && rows;
		tx->completed = false;
		if (ctx->combined && st->boot_parent_plus_one)
			ctx->sibling_checks++;
		tx->owner = s ? s->owner : (boot_ready_policy == BOOT_READY_LOCAL ? bp : owner);
		owner = cpumask_next_wrap(owner, &owners);
		cpumask_set_cpu(cpu, &batch);
		if (tx->owner == bp) {
			boot_native_send(&tx->work);
		} else {
			INIT_WORK(&tx->work, boot_native_send);
			if (WARN_ON_ONCE(!queue_work_on(tx->owner, ctx->send_wq, &tx->work)))
				panic("CPUHP ready: duplicate send for CPU%u", cpu);
			tx->queued = true;
		}
		if (tx->probe && (++posts == BOOT_READY_BURST || cpumask_empty(launches))) {
			row_native_probe(ctx, &batch, pending, senders, &failed, &retire,
					 posts, last_send, &launch);
			posts = 0;
		}
	}
	if (ctx->local_pending) {
		/* No sends remain to issue. Drain before reusing group or stage storage. */
		row_finish_ready(ctx, &failed, &launch);
		if (!cpumask_empty(launches))
			goto launch_more;
	}
	for_each_cpu(cpu, &batch) {
		tx = &ctx->tx[cpu];
		if (tx->queued)
			flush_work(&tx->work);
		boot_collect_send(ctx, cpu, pending, senders, last_send);
	}
	for_each_cpu(cpu, &retire)
		flush_work(&ctx->tx[cpu].work);
	if (rows)
		smp_boot_row_span(false, launch, smp_boot_stamp());
	ctx->source = ctx->selected = NULL;
	ctx->stage_rings = NULL;
	ctx->nr_rings = 0;
	kfree(rings);
	cpus_write_unlock();
	arch_smt_update();
	/*
	 * Keep the map mutex until every locally initialized AP is committed.
	 * Drop the writer for each SMT update, with no stage jobs outstanding.
	 */
	for (index = 1; !rows && index < ctx->nr_group; index++) {
		ctx->early += !cpumask_empty(remaining) ||
			      (ctx->waiting && !cpumask_empty(ctx->waiting));
		cpus_write_lock();
		boot_pipeline_finish_locked(ctx, ctx->group[index]);
		cpus_write_unlock();
		arch_smt_update();
	}
	for_each_cpu(cpu, &failed) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		ctx->direct_errors++;
		pr_err("CPUHP combined: rolling back CPU%u at state %d\n", cpu, st->state);
		if (cpu_online(cpu)) {
			if (st->state < CPUHP_AP_ONLINE_IDLE || _cpu_down(cpu, 0, CPUHP_OFFLINE))
				panic("CPUHP combined: CPU%u rollback failed", cpu);
		} else {
			cpus_write_lock();
			cpuhp_set_state(cpu, st, CPUHP_OFFLINE);
			WARN_ON(cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE));
			cpus_write_unlock();
		}
		relay_boot_cohort_published(cpumask_of(cpu));
	}
	cpu_maps_update_done();
}

static bool __init boot_ready_mask(struct boot_ready *ctx, const struct cpumask *mask,
				   unsigned int budget)
{
	static struct cpumask launches __initdata, pending __initdata, retry __initdata;
	static struct cpumask senders __initdata;
	unsigned int cpu, i, nr, early = 0, slow = 0, failed = 0, helped = ctx->helped;
	unsigned int helper_errors = ctx->failures;
	unsigned int prev_groups = ctx->groups, prev_local = ctx->local_targets;
	unsigned long grace = jiffies;
	u64 start = ktime_get_ns(), last_send = start;
	unsigned int remote = 0;

	memset(&ctx->staged, 0, sizeof(ctx->staged));
	ctx->max_width = ctx->early = ctx->direct_errors = 0;
	cpumask_clear(&launches);
	cpumask_clear(&pending);
	cpumask_clear(&retry);
	cpumask_clear(&senders);
	for_each_cpu(cpu, mask) {
		if (!budget)
			break;
		budget--;
		if (!cpu_online(cpu))
			cpumask_set_cpu(cpu, &launches);
	}
	nr = cpumask_weight(&launches);
	if (ctx->tx) {
		for_each_cpu(cpu, &launches) {
			if (!cpu_possible(cpu) || try_online_node(cpu_to_node(cpu))) {
				cpumask_clear_cpu(cpu, &launches);
				cpumask_set_cpu(cpu, &retry);
			}
		}
	}
	if (ctx->waiting) {
		cpumask_clear(ctx->waiting);
		for_each_cpu(cpu, &launches) {
			if (!boot_parent_ready(cpu)) {
				cpumask_clear_cpu(cpu, &launches);
				cpumask_set_cpu(cpu, ctx->waiting);
			}
		}
	}
	while (!cpumask_empty(&launches) || !cpumask_empty(&pending) ||
	       (ctx->waiting && (!cpumask_empty(ctx->waiting) || !cpumask_empty(&retry)))) {
		if (cpuhp_boot_pipeline) {
			bool launching;

			if (ctx->waiting) {
				for_each_cpu(cpu, ctx->waiting) {
					if (boot_parent_ready(cpu)) {
						cpumask_clear_cpu(cpu, ctx->waiting);
						cpumask_set_cpu(cpu, &launches);
					}
				}
				if (cpumask_empty(&launches) && cpumask_empty(&pending)) {
					cpu = cpumask_first(&retry);
					if (cpu < nr_cpu_ids) {
						cpumask_clear_cpu(cpu, &retry);
						if (boot_ready_up(cpu, CPUHP_ONLINE))
							failed++;
						continue;
					}
					if (!cpumask_empty(ctx->waiting)) {
						failed += cpumask_weight(ctx->waiting);
						pr_err("CPUHP combined: no completed parent for %u targets\n",
						       cpumask_weight(ctx->waiting));
					}
					break;
				}
			}
			launching = !cpumask_empty(&launches);

			boot_ready_launch(ctx, &launches, &pending, &retry, &senders, &last_send);
			if (launching)
				grace = jiffies + msecs_to_jiffies(2);
			if (!ctx->nr_group && !launching && !cpumask_empty(&pending)) {
				if (time_before(jiffies, grace)) {
					usleep_range(50, 100);
				} else {
					cpu = cpumask_first(&pending);
					cpumask_clear_cpu(cpu, &pending);
					slow++;
					if (boot_ready_up(cpu, CPUHP_ONLINE))
						failed++;
				}
			}
			continue;
		}
		if (ctx->tx && !cpumask_empty(&launches)) {
			boot_ready_launch(ctx, &launches, &pending, &retry, &senders, &last_send);
			grace = jiffies + msecs_to_jiffies(2);
		}
		for (i = 0; !ctx->tx && i < 4 && !cpumask_empty(&launches); i++) {
			cpu = cpumask_first(&launches);
			cpumask_clear_cpu(cpu, &launches);
			if (boot_ready_up(cpu, CPUHP_BP_KICK_AP))
				cpumask_set_cpu(cpu, &retry);
			else
				cpumask_set_cpu(cpu, &pending);
			grace = jiffies + msecs_to_jiffies(2);
		}
		for (i = 0; i < 4 && !cpumask_empty(&pending); i++) {
			bool alive;

			if (ctx->busy && try_wait_for_completion(&ctx->done))
				ctx->busy = false;
			for_each_cpu(cpu, &pending)
				if (atomic_read(&per_cpu(cpuhp_state, cpu).ap_sync_state) ==
				    SYNC_STATE_ALIVE)
					break;
			alive = cpu < nr_cpu_ids;
			if (!alive) {
				if (!cpumask_empty(&launches))
					break;
				if (time_before(jiffies, grace)) {
					usleep_range(50, 100);
					break;
				}
				/* Keep the stock bounded ALIVE wait and kick cleanup. */
				cpu = cpumask_first(&pending);
				slow++;
			}
			cpumask_clear_cpu(cpu, &pending);
			early += !cpumask_empty(&launches);
			if (alive && (!cpumask_empty(&launches) || !cpumask_empty(&pending)) &&
			    boot_ready_delegate(ctx, cpu))
				continue;
			if (boot_ready_up(cpu, CPUHP_ONLINE))
				failed++;
			else if (ctx->owner >= nr_cpu_ids && cpu_active(cpu))
				ctx->owner = cpu;
		}
	}
	if (ctx->busy) {
		wait_for_completion(&ctx->done);
		ctx->busy = false;
	}
	/* The normal second sweep retries targets which failed the kick step. */
	for_each_cpu(cpu, &retry)
		if (boot_ready_up(cpu, CPUHP_ONLINE))
			failed++;
	if (cpuhp_boot_pipeline && nr) {
		early += ctx->early;
		failed += ctx->direct_errors;
		pr_info("CPUHP pipeline: targets=%u local=%u groups=%u max_width=%u slow=%u\n",
			nr, ctx->local_targets - prev_local, ctx->groups - prev_groups,
			ctx->max_width, slow);
	}
	if (nr)
		pr_info("CPUHP ready: %s targets=%u before_last_kick=%u helper_finishes=%u slow=%u failures=%u\n",
			boot_ready_policy == BOOT_READY_BP ? "bp" : "ready", nr, early,
			ctx->helped - helped, slow, failed + ctx->failures - helper_errors);
	if (ctx->tx && nr) {
		for_each_cpu(cpu, mask)
			if (ctx->tx[cpu].end && ctx->tx[cpu].owner != get_boot_cpu_id())
				remote++;
		pr_info("CPUHP ready: native targets=%u senders=%u remote_kicks=%u last_send_ns=%llu phase_ns=%llu\n",
			nr, cpumask_weight(&senders), remote, last_send - start,
			ktime_get_ns() - start);
	}
	if (ctx->stages && nr)
		pr_info("CPUHP prep: targets=%u remote=%u threads=%u buffers=%u workers=%u csd=%u quantum=%u\n",
			ctx->staged.targets, ctx->staged.remote, ctx->staged.threads,
			ctx->staged.buffers, ctx->staged.workers, ctx->staged.csd,
			BOOT_READY_BURST);
	return !failed && ctx->failures == helper_errors;
}

static void __init onekick_send(struct work_struct *work)
{
	struct boot_send *tx = container_of(work, struct boot_send, work);
	unsigned int cpu = tx->cpu;
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct x86_pub_target *p = READ_ONCE(per_cpu(x86_pub_target, cpu));
	struct onekick_run *run = READ_ONCE(one_run);
	int ret;

	migrate_disable();
	if (raw_smp_processor_id() != tx->owner)
		panic("CPUHP onekick: lost sender CPU%u for CPU%u", tx->owner, cpu);
	prep_link(cpu, tx->owner, LINK_SEND);
	onekick_event(cpu, ONE_KICK, 0);
	ret = x86_boot_send_kick(cpu, &tx->kick);
	if (ret)
		panic("CPUHP onekick: CPU%u unconfirmed native send (%d); not retrying", cpu, ret);
	onekick_retire_transport(p);
	/* Now overlap the parked thread's final affinity setup with real native startup. */
	if (!kthread_boot_bind_parked(st->thread, cpu))
		panic("CPUHP onekick: CPU%u has no parked hotplug thread", cpu);
	/* Publish the binding to the target idle task, not a phase grant. */
	smp_store_release(&p->thread_ready, true);
	migrate_enable();
	if (atomic_dec_and_test(&run->outstanding))
		wake_up(&onekick_wait);
}

static bool __init onekick_callbacks_ok(struct onekick_run *run)
{
	struct cpuhp_step *s;
	enum cpuhp_state i;

	for (i = CPUHP_AP_IDLE_DEAD; i < CPUHP_AP_ONLINE; i++) {
		s = cpuhp_get_step(i);
		if (cpuhp_step_empty(true, s))
			continue;
		if (s->multi_instance)
			goto reject;
#ifdef CONFIG_HYPERV_TIMER
		if (i == CPUHP_AP_HYPERV_TIMER_STARTING) {
			if (!hv_stimer_can_onekick(s->startup.single, s->teardown.single))
				goto reject;
			run->stimer = true;
			continue;
		}
#endif
		if (s->bulk != CPUHP_BULK_START_LOCAL && s->bulk != CPUHP_BULK_START_PMU_TAIL)
			goto reject;
	}
	for (i = CPUHP_AP_ONLINE_IDLE + 1; i < CPUHP_ONLINE; i++) {
		s = cpuhp_get_step(i);
		if (cpuhp_step_empty(true, s))
			continue;
		if (s->multi_instance || s->bulk == CPUHP_BULK_UNREVIEWED)
			goto reject;
		if (s->bulk != CPUHP_BULK_ORDERED)
			continue;
		switch (i) {
#ifdef CONFIG_HYPERV
		case CPUHP_AP_HYPERV_ONLINE:
			if (!x86_hv_pub_supported(s->startup.single))
				goto reject;
			run->hv = true;
			break;
#endif
		case CPUHP_AP_WATCHDOG_ONLINE:
			if (s->startup.single != lockup_detector_online_cpu)
				goto reject;
			break;
		case CPUHP_AP_IRQ_AFFINITY_ONLINE:
			if (s->startup.single != irq_affinity_online_cpu)
				goto reject;
			break;
		case CPUHP_AP_WORKQUEUE_ONLINE:
			if (s->startup.single != workqueue_online_cpu)
				goto reject;
			break;
		case CPUHP_AP_ACTIVE:
			if (s->startup.single != sched_cpu_activate)
				goto reject;
			break;
		default:
			goto reject;
		}
	}
	if (run->stimer && !run->hv)
		return onekick_decline("Hyper-V timer without reviewed VP publication");
	return true;
reject:
	pr_info("CPUHP onekick declined: state=%u name=%s callback=%ps policy=%u multi=%u\n",
		i, s->name, s->startup.single, s->bulk, s->multi_instance);
	return false;
}

static bool __init ctrlprep_callbacks_ok(void)
{
	enum cpuhp_state i;

	lockdep_assert_cpus_held();
	if (!smpboot_ctrlprep_supported()) {
		pr_info("CPUHP ctrlprep declined: unreviewed smpboot create hook\n");
		return false;
	}
	for (i = CPUHP_OFFLINE + 1; i < CPUHP_BP_KICK_AP; i++) {
		struct cpuhp_step *s = cpuhp_get_step(i);

		if (cpuhp_step_empty(true, s))
			continue;
#ifdef CONFIG_RING_BUFFER
		if (i == CPUHP_TRACE_RB_PREPARE && s->multi_instance &&
		    s->startup.multi == trace_rb_cpu_prepare && !s->teardown.multi)
			continue;
#endif
		if (!s->multi_instance && s->bulk == CPUHP_BULK_PREP_HELPER)
			continue;
		pr_info("CPUHP ctrlprep declined: state=%u name=%s callback=%ps\n",
			i, s->name, s->startup.single);
		return false;
	}
	return true;
}

static bool owner_ahead_matches(struct boot_owner *b, struct boot_owner_target *t,
				enum boot_ahead_state wanted)
{
	/* The final unfiltered pass cannot miss BUILDING -> READY transitions. */
	return !b->ahead || wanted == AHEAD_BUILDING || b->ahead[t->cpu].state == wanted;
}

static struct boot_owner_target *__init
elastic_kick_head(struct boot_owner_worker *w, struct boot_owner_shard *s, unsigned int tier)
{
	struct boot_owner *b = w->boot;
	struct boot_owner_target *t;

	lockdep_assert_held(&s->lock);
	t = list_first_entry_or_null(&s->jobs[tier][ELASTIC_KICK], struct boot_owner_target, ready);
	if (!t || !b->kick_priority || t->cpu == b->seed_cpu)
		return t;

	/* A primary may have become kickable since this worker's primary scan. */
	if (tier == ELASTIC_SIBLINGS && atomic_read(&b->pending[ELASTIC_FIRST][ELASTIC_KICK]))
		return NULL;
	w->kick_picks[tier]++;
	if (tier == ELASTIC_FIRST && atomic_read(&b->pending[ELASTIC_SIBLINGS][ELASTIC_KICK]))
		w->kick_ties++;
	return t;
}

static struct boot_owner_target *__init
owner_take(struct boot_owner_worker *w, unsigned int shard, unsigned int preferred,
	   enum boot_ahead_state wanted, unsigned int tier)
{
	struct boot_owner *b = w->boot;
	struct boot_owner_shard *s = &b->shards[shard];
	struct boot_owner_target *t = NULL, *next;
	unsigned int reason;
	unsigned long flags;

	raw_spin_lock_irqsave(&s->lock, flags);
	if (b->elastic) {
		t = elastic_kick_head(w, s, tier);
		if (t) {
			if (b->catalogue)
				t->claim_stamp = smp_boot_stamp();
			atomic_dec(&b->pending[tier][ELASTIC_KICK]);
			secondary_target_event(t->cpu, CPUHP_WAVE_CLAIM);
		}
	} else if (preferred < nr_cpu_ids) {
		if (b->targets[preferred].eligible &&
		    owner_ahead_matches(b, &b->targets[preferred], wanted))
			t = &b->targets[preferred];
	} else {
		list_for_each_entry(next, &s->ready, ready) {
			if (owner_ahead_matches(b, next, wanted)) {
				t = next;
				break;
			}
		}
	}
	if (t) {
		list_del_init(&t->ready);
		t->listed = false;
		t->eligible = false;
		t->claimed = true;
		t->owner = w->cpu;
		if (b->ahead) {
			struct boot_ahead *a = &b->ahead[t->cpu];

			/* The same lock publishes complete READY and commits CLAIM. */
			if (a->state != AHEAD_ADOPTED)
				a->before_claim = a->state == AHEAD_READY;
			if (a->state == AHEAD_EMPTY) {
				atomic_dec(&b->ahead_empty);
				a->state = AHEAD_DEMAND;
				a->epoch = b->epoch;
				a->producer_cpu = w->cpu;
				a->producer_pid = task_pid_nr(current);
			}
		}
		s->depth--;
		w->claims++;
		if (preferred < nr_cpu_ids) {
			reason = CPUHP_OWNER_OWN_CORE;
			w->own_core++;
		} else if (shard == cpu_to_node(w->cpu)) {
			reason = CPUHP_OWNER_LOCAL_NODE;
			w->local++;
		} else {
			reason = CPUHP_OWNER_STEAL;
			w->stolen++;
		}
		owner_event(b, t->cpu, w->cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_CLAIM,
			    reason, shard, s->depth, 0);
	}
	raw_spin_unlock_irqrestore(&s->lock, flags);
	return t;
}

static struct boot_owner_target *__init owner_claim(struct boot_owner_worker *w)
{
	static const enum boot_ahead_state priority[] = {
		AHEAD_READY, AHEAD_EMPTY, AHEAD_BUILDING,
	};
	struct boot_owner *b = w->boot;
	struct boot_owner_target *t;
	unsigned int child = b->ctx->pub[w->cpu].child;
	unsigned int local = cpu_to_node(w->cpu), i, pass;

	for (pass = 0; pass < (b->ahead ? ARRAY_SIZE(priority) : 1); pass++) {
		if (child < nr_cpu_ids) {
			t = owner_take(w, b->targets[child].shard, child, priority[pass],
				       ELASTIC_FIRST);
			if (t)
				return t;
		}
		for (i = 0; i < b->nr_shards; i++) {
			t = owner_take(w, (local + i) % b->nr_shards, nr_cpu_ids, priority[pass],
				       ELASTIC_FIRST);
			if (t)
				return t;
		}
	}
	owner_event(b, nr_cpu_ids, w->cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_EMPTY,
		    CPUHP_OWNER_NO_READY, local, UINT_MAX, 0);
	return NULL;
}

static void __init owner_stage_init(struct boot_owner_worker *w, struct boot_owner_target *t,
				    bool early)
{
	struct boot_owner *b = w->boot;
	struct boot_stage *s = &b->ctx->stages[t->cpu];

	boot_stage_init(b->ctx, s, t->cpu, w->cpu);
	s->ctrl = b->run->prep;
	s->owned = b;
	s->early = early;
	s->assets.tag_kthreads = boot_kthread_creators_requested() || trace_cpuhp_kthread_enabled();
	s->assets.audit_kthread_handoff = !!b->ahead;
	s->assets.catalogue = b->catalogue;
	s->assets.softirq = b->ahead ? b->ahead[t->cpu].assets.softirq : NULL;
	if (b->times) {
		if (!early)
			b->times[t->cpu].formal_pick = smp_boot_stamp();
		s->assets.role_waits = b->ahead[t->cpu].assets.role_waits;
		s->assets.nr_smp_roles = b->ahead[t->cpu].assets.nr_smp_roles;
	}
}

static int __init owner_stage(struct boot_owner_worker *w, struct boot_owner_target *t)
{
	struct boot_owner *b = w->boot;
	struct boot_stage *s = &b->ctx->stages[t->cpu];

	owner_event(b, t->cpu, w->cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_STAGE,
		    CPUHP_OWNER_NONE, t->shard, UINT_MAX, 0);
	boot_stage_work(&s->work);
	w->stages++;
	owner_event(b, t->cpu, w->cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_STAGED,
		    CPUHP_OWNER_NONE, t->shard, UINT_MAX, s->prep_ret);
	boot_stage_discard(s);
	return s->prep_ret;
}

static bool owner_has_resources(struct boot_owner *b, unsigned int cpu)
{
	struct x86_pub_target *p = &b->ctx->pub[cpu];

	return per_cpu(cpuhp_state, cpu).thread &&
		(!b->run->hv || (p->hv_input && p->hv_assist));
}

static void __init owner_prepare_early(struct boot_owner_worker *w,
				       struct boot_owner_target *t)
{
	struct boot_owner *b = w->boot;
	struct boot_owner_shard *s = &b->shards[t->shard];
	unsigned int cpu = t->cpu, reason = CPUHP_OWNER_PREPARE_FAILED;
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	unsigned long flags;
	int ret;

	owner_stage_init(w, t, true);
	ret = owner_stage(w, t);
	if (!ret && !owner_has_resources(b, cpu)) {
		ret = -ENOMEM;
		reason = CPUHP_OWNER_RESOURCE_FAILED;
	}
	if (!ret && !kthread_boot_bind_parked(st->thread, cpu)) {
		ret = -EINVAL;
		reason = CPUHP_OWNER_BIND_FAILED;
	}
	raw_spin_lock_irqsave(&s->lock, flags);
	if (t->prepare != OWNER_PREP_ACTIVE)
		panic("CPUHP early prepare: CPU%u lost its preparer", cpu);
	if (ret) {
		t->prepare = OWNER_PREP_FAILED;
		owner_failed(b, t, w->cpu, CPUHP_OWNER_WORKER, reason, ret);
	} else {
		owner_early_mark(b, t, CPUHP_WAVE_BIND_END);
		w->binds++;
		owner_event(b, cpu, w->cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_BIND,
			    CPUHP_OWNER_NONE, t->shard, UINT_MAX, 0);
		t->prepare = OWNER_PREP_BOUND;
		elastic_make_launchable(b, t);
	}
	raw_spin_unlock_irqrestore(&s->lock, flags);
}

static void __init owner_kick(struct boot_owner_worker *w, struct boot_owner_target *t)
{
	struct boot_owner *b = w->boot;
	struct onekick_run *run = b->run;
	unsigned int cpu = t->cpu;
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct x86_pub_target *p = &b->ctx->pub[cpu];
	struct boot_send *tx = &b->ctx->tx[cpu];
	int ret;

	cpuhp_set_state(cpu, st, CPUHP_ONLINE);
	st->state = CPUHP_BRINGUP_CPU;
	st->result = 0;
	st->one_sample = run->samples ? &run->samples[cpu] : NULL;
	p->cpu = cpu;
	p->onekick = true;
	atomic_set(&p->kick_refs, 2);
	tx->cpu = cpu;
	tx->owner = w->cpu;
	/* Register both the outgoing transport and AP before any publication. */
	atomic_add(2, &run->outstanding);
	x86_boot_discovery_arm(cpu);
	WRITE_ONCE(per_cpu(x86_pub_target, cpu), p);
	WRITE_ONCE(st->wd_guard, true);
	WRITE_ONCE(st->onekick, true);
#ifdef CONFIG_PROVE_LOCKING
	if (cpu == one_fail_cpu)
		st->fail = CPUHP_AP_RANDOM_ONLINE;
#endif
	w->armed++;
	owner_target_event(b, cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_ARM, CPUHP_OWNER_NONE, 0);
	w->sent++;
	if (b->early_prepare)
		t->kicked = true;
	if (b->elastic && READ_ONCE(b->first_cpu) == nr_cpu_ids &&
	    cmpxchg(&b->first_cpu, nr_cpu_ids, cpu) == nr_cpu_ids) {
		WRITE_ONCE(b->first_kick, smp_boot_stamp() ?: 1);
		wake_up(&onekick_wait);
	}
	owner_target_event(b, cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_KICK, CPUHP_OWNER_NONE, 0);
	onekick_event(cpu, ONE_KICK, 0);
	if (b->elastic)
		secondary_target_event(cpu, CPUHP_WAVE_KICK);
	if (b->catalogue)
		t->kick_stamp = smp_boot_stamp();
	ret = x86_boot_send_kick(cpu, &tx->kick);
	if (b->times)
		b->times[cpu].send_return = smp_boot_stamp();
	tx->result = ret;
	w->returned++;
	owner_target_event(b, cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_RETURN, CPUHP_OWNER_NONE, ret);
	if (ret)
		panic("CPUHP owner: CPU%u unconfirmed native send (%d); not retrying", cpu, ret);
	onekick_retire_transport(p);
	owner_put(run);
}

static void __init owner_check_parent(struct boot_owner *b, struct boot_owner_target *t)
{
	if (t->parent < nr_cpu_ids &&
	    (!cpumask_test_cpu(t->parent, &b->run->full) ||
	     !cpu_online(t->parent) || !cpu_active(t->parent) ||
	     per_cpu(cpuhp_state, t->parent).state != CPUHP_ONLINE))
		panic("CPUHP owner: CPU%u claimed before primary CPU%u FULL", t->cpu, t->parent);
}

/* Consume a successful early bind. This job never stages or walks PREPARE. */
static void __init owner_launch_early(struct boot_owner_worker *w, struct boot_owner_target *t)
{
	struct boot_owner *b = w->boot;
	struct boot_ready *ctx = b->ctx;
	unsigned int cpu = t->cpu, reason = CPUHP_OWNER_IDLE_FAILED;
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct x86_pub_target *p = &ctx->pub[cpu];
	struct task_struct *idle, *prev_current;
	int ret;

	owner_check_parent(b, t);
	if (t->prepare != OWNER_PREP_BOUND || !t->idle_ready || t->idle_error ||
	    st->state != CPUHP_BP_KICK_AP - 1)
		panic("CPUHP early prepare: CPU%u claimed before bind/idle", cpu);
#ifdef CONFIG_PROVE_LOCKING
	if (cpu == early_drop_cpu) {
		t->dropped = true;
		ret = -EAGAIN;
		reason = CPUHP_OWNER_EARLY_DROP;
		goto failed;
	}
#endif
	ret = boot_owner_idle_prepare(cpu);
	if (ret)
		goto failed;
	idle = cpuhp_reset_idle_stack(cpu);
	if (IS_ERR(idle)) {
		ret = PTR_ERR(idle);
		goto failed;
	}
	reason = CPUHP_OWNER_RESOURCE_FAILED;
	if (atomic_read(&st->ap_sync_state) != SYNC_STATE_DEAD)
		panic("CPUHP early prepare: CPU%u is not fresh before kick", cpu);
	if (!cpuhp_can_boot_ap(cpu)) {
		ret = -EBUSY;
		goto failed;
	}
	reason = CPUHP_OWNER_ARCH_FAILED;
	prev_current = per_cpu(current_task, cpu);
	ret = x86_boot_owner_prepare(cpu, idle, &ctx->tx[cpu].kick);
	if (ret) {
		/* Unpublished native setup failed; no AP can have observed it. */
		per_cpu(current_task, cpu) = prev_current;
		atomic_set(&st->ap_sync_state, SYNC_STATE_DEAD);
		goto failed;
	}
	/* Pairs with the target idle task's acquire in cpuhp_online_idle(). */
	smp_store_release(&p->thread_ready, true);
	owner_kick(w, t);
	return;

failed:
	owner_failed(b, t, w->cpu, CPUHP_OWNER_WORKER, reason, ret);
}

static void __init owner_launch(struct boot_owner_worker *w, struct boot_owner_target *t)
{
	struct boot_owner *b = w->boot;
	struct boot_ready *ctx = b->ctx;
	unsigned int cpu = t->cpu, reason = CPUHP_OWNER_IDLE_FAILED;
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct boot_stage *s = &ctx->stages[cpu];
	struct x86_pub_target *p = &ctx->pub[cpu];
	int ret;

	owner_stage_init(w, t, false);
	owner_check_parent(b, t);
	ret = t->idle_error ?: boot_owner_idle_prepare(cpu);
	if (ret)
		goto failed;
	reason = CPUHP_OWNER_PREPARE_FAILED;
	ret = owner_stage(w, t);
	if (ret)
		goto failed;
	reason = CPUHP_OWNER_RESOURCE_FAILED;
	if (!owner_has_resources(b, cpu)) {
		ret = -ENOMEM;
		goto undo;
	}
	if (!cpuhp_can_boot_ap(cpu)) {
		ret = -EBUSY;
		goto undo;
	}
	reason = CPUHP_OWNER_BIND_FAILED;
	if (!kthread_boot_bind_parked(st->thread, cpu)) {
		ret = -EINVAL;
		goto undo;
	}
	w->binds++;
	/* The target idle task acquires this before unpark, without a BP grant. */
	if (b->times)
		b->times[cpu].bound = smp_boot_stamp();
	smp_store_release(&p->thread_ready, true);
	owner_target_event(b, cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_BIND, CPUHP_OWNER_NONE, 0);
	reason = CPUHP_OWNER_ARCH_FAILED;
	ret = x86_boot_owner_prepare(cpu, idle_thread_get(cpu), &ctx->tx[cpu].kick);
	if (ret)
		goto undo;
	owner_kick(w, t);
	return;

undo:
	cpuhp_set_state(cpu, st, CPUHP_OFFLINE);
	s->prep_undo = true;
failed:
	owner_failed(b, t, w->cpu, CPUHP_OWNER_WORKER, reason, ret);
}

static void __init owner_work(struct work_struct *work)
{
	struct boot_owner_worker *w = container_of(work, struct boot_owner_worker, work);
	struct boot_owner *b = w->boot;
	struct onekick_run *run = b->run;
	struct boot_owner_target *t;

	migrate_disable();
	if (raw_smp_processor_id() != w->cpu || !cpu_active(w->cpu) ||
	    !cpumask_test_cpu(w->cpu, &run->full))
		panic("CPUHP owner: worker CPU%u is not a FULL owner", w->cpu);
	w->entered++;
	owner_event(b, nr_cpu_ids, w->cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_ENTER,
		    CPUHP_OWNER_NONE, cpu_to_node(w->cpu), UINT_MAX, 0);
	while ((t = owner_claim(w)))
		owner_launch(w, t);
	w->exited++;
	owner_event(b, nr_cpu_ids, w->cpu, CPUHP_OWNER_WORKER, CPUHP_OWNER_EXIT,
		    CPUHP_OWNER_NO_READY, cpu_to_node(w->cpu), UINT_MAX, 0);
	migrate_enable();
	owner_put(run);
}

static struct boot_owner_target *__init
elastic_prep_take(struct boot_owner *b, unsigned int id, unsigned int tier, bool seed_only)
{
	struct boot_owner_shard *s = &b->shards[id];
	struct boot_owner_target *t;
	struct boot_ahead *a;
	unsigned long flags;

	raw_spin_lock_irqsave(&s->lock, flags);
	if (seed_only) {
		t = s->node_seed;
		if (t && (!t->planned || b->ahead[t->cpu].state != AHEAD_EMPTY))
			t = NULL;
		if (t)
			s->seed_prioritized = true;
	} else {
		t = list_first_entry_or_null(&s->jobs[tier][ELASTIC_BUNDLE],
					     struct boot_owner_target, prep);
	}
	if (t) {
		list_del_init(&t->prep);
		a = &b->ahead[t->cpu];
		a->state = AHEAD_BUILDING;
		a->epoch = b->epoch;
		a->producer_cpu = raw_smp_processor_id();
		a->producer_pid = task_pid_nr(current);
		if (b->times)
			b->times[t->cpu].build = smp_boot_stamp();
		atomic_dec(&b->pending[tier][ELASTIC_BUNDLE]);
		atomic_inc(&b->ahead_used);
		/* A different FULL CPU can now build the idle task alongside this bundle. */
		elastic_promote_idle(b, t);
		owner_ahead_event(t->cpu, CPUHP_AHEAD_BUILD, a);
	}
	raw_spin_unlock_irqrestore(&s->lock, flags);
	return t;
}

static struct boot_owner_target *__init elastic_node_seed_take(struct boot_owner *b)
{
	struct boot_owner_target *t;
	unsigned int id;

	/* Never put a remote bundle ahead of the first SMT kick. */
	if (!b->nr_node_seeds || (b->preseed_only && !READ_ONCE(b->first_kick)) ||
	    atomic_read(&b->next_seed_node) >= b->nr_shards)
		return NULL;

	for (;;) {
		id = atomic_fetch_add_unless(&b->next_seed_node, 1, b->nr_shards);
		if (id >= b->nr_shards)
			return NULL;
		if (!b->shards[id].node_seed)
			continue;
		t = elastic_prep_take(b, id, ELASTIC_FIRST, true);
		if (t)
			return t;
	}
}

static bool __init elastic_do_formal(struct boot_owner_worker *w, unsigned int local,
				     unsigned int tier)
{
	struct boot_owner *b = w->boot;
	struct boot_owner_target *t;
	unsigned int i;

	if (!atomic_read(&b->pending[tier][ELASTIC_FORMAL]))
		return false;
	for (i = 0; i < b->nr_shards; i++) {
		struct boot_owner_shard *s = &b->shards[(local + i) % b->nr_shards];

		scoped_guard(raw_spinlock_irqsave, &s->lock) {
			t = list_first_entry_or_null(&s->jobs[tier][ELASTIC_FORMAL],
						     struct boot_owner_target, prep);
			if (t) {
				if (t->prepare != OWNER_PREP_QUEUED)
					panic("CPUHP early prepare: invalid queued CPU%u", t->cpu);
				list_del_init(&t->prep);
				t->prepare = OWNER_PREP_ACTIVE;
				if (b->times)
					b->times[t->cpu].formal_pick = smp_boot_stamp();
				atomic_dec(&b->pending[tier][ELASTIC_FORMAL]);
			}
		}
		if (!t)
			continue;
		owner_prepare_early(w, t);
		return true;
	}
	return false;
}

static struct boot_owner_target *__init
elastic_idle_take(struct boot_owner *b, unsigned int id, unsigned int tier, bool prep_pending)
{
	struct boot_owner_shard *s = &b->shards[id];
	struct boot_owner_target *t;
	unsigned long flags;

	raw_spin_lock_irqsave(&s->lock, flags);
	t = list_first_entry_or_null(&s->jobs[tier][ELASTIC_IDLE],
				     struct boot_owner_target, idle_job);
	if (t && prep_pending && b->ahead[t->cpu].state == AHEAD_EMPTY)
		t = NULL;
	if (t) {
		list_del_init(&t->idle_job);
		atomic_dec(&b->pending[tier][ELASTIC_IDLE]);
	}
	raw_spin_unlock_irqrestore(&s->lock, flags);
	return t;
}

static bool __init elastic_formal_in_tiers(struct boot_owner_worker *w, unsigned int local,
					  unsigned int first, unsigned int end)
{
	unsigned int tier;

	for (tier = first; tier < end; tier++)
		if (elastic_do_formal(w, local, tier))
			return true;
	return false;
}

static struct boot_owner_target *__init
elastic_take_kick(struct boot_owner_worker *w, unsigned int local, unsigned int first,
		  unsigned int end)
{
	struct boot_owner *b = w->boot;
	struct boot_owner_target *t;
	unsigned int tier, i;

	do {
		for (tier = first; tier < end; tier++) {
			if (!atomic_read(&b->pending[tier][ELASTIC_KICK]))
				continue;
			for (i = 0; i < b->nr_shards; i++) {
				t = owner_take(w, (local + i) % b->nr_shards, nr_cpu_ids,
					       AHEAD_READY, tier);
				if (t)
					return t;
			}
		}
	} while (b->kick_priority && elastic_pending(b, ELASTIC_KICK));
	return NULL;
}

static enum elastic_job __init elastic_dispatch_one(struct boot_owner_worker *w, unsigned int local,
						    unsigned int first, unsigned int end,
						    bool *prefer_idle)
{
	struct boot_owner *b = w->boot;
	struct boot_owner_target *t;
	bool early = b->early_prepare && !b->preseed_only;
	unsigned int tier, i;

	t = elastic_take_kick(w, local, first, b->kick_priority ? b->nr_tiers : end);
	if (t) {
		if (owner_early_target(b, t))
			owner_launch_early(w, t);
		else
			owner_launch(w, t);
		if (b->preseed_only && !READ_ONCE(b->first_kick))
			WRITE_ONCE(b->preseed_closed, true);
		return ELASTIC_KICK;
	}
	if (b->preseed_only && READ_ONCE(b->preseed_closed))
		return ELASTIC_NR_JOBS;
	if (early && !*prefer_idle && elastic_formal_in_tiers(w, local, first, end)) {
		*prefer_idle = true;
		return ELASTIC_FORMAL;
	}
	for (tier = first; b->idle_helpers && !b->preseed_only && tier < end; tier++) {
		bool prep_pending;

		if (!atomic_read(&b->pending[tier][ELASTIC_IDLE]))
			continue;
		prep_pending = atomic_read(&b->pending[tier][ELASTIC_BUNDLE]);
		for (i = 0; !t && i < b->nr_shards; i++)
			t = elastic_idle_take(b, (local + i) % b->nr_shards, tier, prep_pending);
		if (t) {
			struct boot_target_times *r = b->times ? &b->times[t->cpu] : NULL;
			int ret;

			if (r) {
				r->idle_pick = smp_boot_stamp();
				r->idle_issuer = w->cpu;
			}
			ret = boot_idle_prepare_helper(t->cpu, w->cpu, r ? &r->idle_work : NULL);
			elastic_idle_complete(b, t->cpu, ret);
			*prefer_idle = false;
			return ELASTIC_IDLE;
		}
	}
	if (early && *prefer_idle && elastic_formal_in_tiers(w, local, first, end))
		return ELASTIC_FORMAL;
	for (tier = first; !t && tier < end; tier++) {
		if (!atomic_read(&b->pending[tier][ELASTIC_BUNDLE]))
			continue;
		if (tier == ELASTIC_FIRST)
			t = elastic_node_seed_take(b);
		for (i = 0; !t && i < b->nr_shards; i++)
			t = elastic_prep_take(b, (local + i) % b->nr_shards, tier, false);
	}
	if (!t)
		return ELASTIC_NR_JOBS;
	w->prep_jobs++;
	w->prep_local += t->shard == local;
	if (b->preseed_only && t->cpu != b->seed_cpu && !READ_ONCE(b->first_full))
		w->prep_before_seed++;
	if (t->parent < nr_cpu_ids && !cpumask_test_cpu(t->parent, &b->run->full))
		w->prep_before_parent++;
	owner_build_bundle(b, t);
	return ELASTIC_BUNDLE;
}

static void __ref elastic_dispatch(struct boot_owner *b, unsigned int cpu)
{
	struct boot_owner_worker *w = &b->workers[cpu];
	unsigned int local = cpu_to_node(cpu), tier;
	unsigned int prep_tiers = b->kick_priority ? 1 : b->nr_tiers;
	unsigned int width = b->stage_priority ? prep_tiers : 1;
	bool prefer_idle[ELASTIC_NR_TIERS] = {};

	if (current != per_cpu(cpuhp_state, cpu).thread || cpu != raw_smp_processor_id() ||
	    !cpumask_test_cpu(cpu, &b->run->full) || !cpu_active(cpu))
		panic("CPUHP elastic: invalid CPU%u actor", cpu);
	w->entered++;
	if (!boot_elastic_fork_enter(cpu))
		panic("CPUHP elastic: unsafe fork context on CPU%u", cpu);
	for (;;) {
		for (tier = 0; tier < prep_tiers; tier += width) {
			enum elastic_job job;

			job = elastic_dispatch_one(w, local, tier, tier + width,
						   &prefer_idle[tier]);
			if (job != ELASTIC_NR_JOBS) {
				if (b->stage_priority)
					w->stage_jobs[job]++;
				break;
			}
		}
		if (tier == prep_tiers)
			break;
		cond_resched();
	}
	boot_elastic_fork_leave(cpu);
	w->exited++;
	atomic_set_release(&w->enrolled, 0);
	if (unlikely(!READ_ONCE(b->first_kick)))
		wake_up(&onekick_wait);
	owner_put(b->run);
}

static struct boot_owner *__init owner_alloc(struct boot_ready *ctx,
					    struct onekick_run *run,
					    const struct cpumask *intended)
{
	struct boot_owner *b;
	bool direct = elastic_direct_setup();
	unsigned int cpu, i, tier, job;

	b = kzalloc_obj(*b);
	if (!b)
		return NULL;
	b->ctx = ctx;
	b->run = run;
	b->nr_shards = nr_node_ids;
	b->nr_tiers = primary_first_policy && bulk_prepare_requested ? ELASTIC_NR_TIERS : 1;
	b->stage_priority = b->nr_tiers > 1 && primary_first_policy == PRIMARY_FIRST_STAGE;
	b->kick_priority = b->nr_tiers > 1 && primary_first_policy == PRIMARY_FIRST_KICK;
	b->elastic = cpuhp_elastic_requested();
	b->idle_helpers = b->elastic && boot_idle_helpers_enabled();
	b->early_prepare = early_prepare_requested;
	b->permanent = b->elastic && smpboot_elastic_catalogue_ok();
	if (b->permanent)
		b->catalogue_generation = smpboot_elastic_generation();
	b->first_cpu = nr_cpu_ids;
	b->seed_cpu = ctx->pub[get_boot_cpu_id()].child;
	b->diagnostic = trace_cpuhp_owner_enabled();
	atomic_set(&b->trace_ready, 0);
	b->shards = kcalloc(b->nr_shards, sizeof(*b->shards), GFP_KERNEL);
	b->workers = kcalloc(nr_cpu_ids, sizeof(*b->workers), GFP_KERNEL);
	b->targets = kcalloc(nr_cpu_ids, sizeof(*b->targets), GFP_KERNEL);
	if (!b->shards || !b->workers || !b->targets)
		goto failed;
	if (kthread_ahead_requested) {
		b->ahead = kcalloc(nr_cpu_ids, sizeof(*b->ahead), GFP_KERNEL);
		if (!b->ahead)
			goto failed;
		atomic_set(&b->ahead_used, 0);
		atomic_set(&b->ahead_empty, 0);
	}
	for (i = 0; i < b->nr_shards; i++) {
		raw_spin_lock_init(&b->shards[i].lock);
		INIT_LIST_HEAD(&b->shards[i].ready);
		for (tier = 0; tier < b->nr_tiers; tier++)
			for (job = 0; job < ELASTIC_NR_JOBS; job++)
				INIT_LIST_HEAD(&b->shards[i].jobs[tier][job]);
	}
	for (cpu = 0; cpu < nr_cpu_ids; cpu++) {
		struct boot_owner_worker *w = &b->workers[cpu];
		struct boot_owner_target *t = &b->targets[cpu];

		w->cpu = cpu;
		w->boot = b;
		atomic_set(&w->enrolled, 0);
		if (!direct)
			INIT_WORK(&w->work, owner_work);
		t->cpu = cpu;
		t->owner = nr_cpu_ids;
		t->parent = nr_cpu_ids;
		t->shard = cpu_to_node(cpu);
		INIT_LIST_HEAD(&t->ready);
		INIT_LIST_HEAD(&t->prep);
		INIT_LIST_HEAD(&t->idle_job);
		if (b->ahead) {
			struct boot_ahead *a = &b->ahead[cpu];

			INIT_LIST_HEAD(&a->assets.threads);
			INIT_LIST_HEAD(&a->assets.workers);
			INIT_LIST_HEAD(&a->assets.buffers);
			a->assets.tag_kthreads = true;
			init_completion(&a->done);
		}
		if (!direct && cpumask_test_cpu(cpu, intended) &&
		    !topology_is_primary_thread(cpu))
			t->parent = topology_get_primary_thread(cpu);
	}
	if (direct) {
		/* Invert the unique primary -> child links already validated under the writer. */
		for_each_cpu_or(cpu, intended, cpumask_of(get_boot_cpu_id())) {
			unsigned int child = ctx->pub[cpu].child;

			if (child < nr_cpu_ids) {
				b->targets[child].parent = cpu;
				/* The boot CPU's sibling is the mandatory first-SMT seed. */
				if (b->nr_tiers > 1 && child != b->seed_cpu) {
					b->targets[child].kick_tier = ELASTIC_SIBLINGS;
					if (!b->kick_priority)
						b->targets[child].prep_tier = ELASTIC_SIBLINGS;
				}
			}
		}
	}
	return b;
failed:
	kfree(b->ahead);
	kfree(b->targets);
	kfree(b->workers);
	kfree(b->shards);
	kfree(b);
	return NULL;
}

static void __init elastic_plan(struct boot_owner *b, unsigned int cpu)
{
	struct boot_owner_target *t = &b->targets[cpu];
	struct boot_owner_shard *s = &b->shards[t->shard];
	unsigned long flags;

	raw_spin_lock_irqsave(&s->lock, flags);
	t->planned = true;
	if (b->times)
		b->times[cpu].planned = smp_boot_stamp();
	elastic_enqueue(b, t, ELASTIC_BUNDLE, &t->prep);
	if (b->idle_helpers && !t->idle_ready && !t->idle_queued) {
		t->idle_queued = true;
		elastic_enqueue(b, t, ELASTIC_IDLE, &t->idle_job);
	}
	raw_spin_unlock_irqrestore(&s->lock, flags);
}

static void __init elastic_join(struct boot_owner *b)
{
	if (!wait_event_timeout(onekick_wait, !atomic_read_acquire(&b->run->outstanding),
				30 * HZ))
		panic("CPUHP elastic: owner work did not drain");
}

/*
 * No constructors are live at the SMT gate. Old roles are still permanent,
 * but a newly registered descriptor must not be missing from a future bundle.
 */
static void __init elastic_reset_catalogue(struct boot_owner *b,
					 const struct cpumask *intended)
{
	unsigned int cpu;

	owner_ahead_stop(b, intended);
	for_each_cpu(cpu, intended) {
		struct boot_owner_target *t = &b->targets[cpu];
		struct boot_ahead *a = &b->ahead[cpu];

		if (!t->planned || t->claimed || a->state == AHEAD_EMPTY)
			continue;
		a->state = AHEAD_EMPTY;
		a->error = 0;
		a->discarded = false;
		a->built = false;
		a->before_claim = false;
		a->threads = 0;
		a->workers = 0;
		a->assets.nthreads = 0;
		a->assets.nworkers = 0;
		reinit_completion(&a->done);
		elastic_plan(b, cpu);
	}
	b->permanent = false;
	pr_info("CPUHP elastic: catalogue changed at SMT gate; rebuilt private inventory\n");
}

static void __init owner_close_early(struct boot_owner *b, struct boot_owner_target *t)
{
	unsigned int cpu = t->cpu;
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct boot_stage *s = &b->ctx->stages[cpu];
	struct x86_pub_target *p = &b->ctx->pub[cpu];
	int ret;

	lockdep_assert(lockdep_is_cpus_write_held());
	if (t->kicked)
		return;
	if (t->prepare == OWNER_PREP_QUEUED || t->prepare == OWNER_PREP_ACTIVE ||
	    !list_empty(&t->ready) || t->listed || t->full || t->ap_failed)
		panic("CPUHP early prepare: CPU%u retained live work", cpu);
	if (t->eligible && t->prepare == OWNER_PREP_BOUND && t->idle_ready && !t->idle_error)
		panic("CPUHP early prepare: CPU%u lost a runnable kick", cpu);
	if (atomic_read(&p->kick_refs) || p->thread_ready || p->onekick || st->wd_guard ||
	    st->boot_assets || st->one_sample || st->ctrlprep || st->onekick ||
	    READ_ONCE(per_cpu(x86_pub_target, cpu)) ||
	    atomic_read(&st->ap_sync_state) != SYNC_STATE_DEAD)
		panic("CPUHP early prepare: CPU%u retained unpublished boot state", cpu);
	if (t->idle_error && !t->pre_failed)
		owner_failed(b, t, nr_cpu_ids, CPUHP_OWNER_SINK, CPUHP_OWNER_IDLE_FAILED,
			     t->idle_error);
	if (!t->claimed) {
		owner_target_event(b, cpu, CPUHP_OWNER_SINK, CPUHP_OWNER_CANCEL,
				   t->failure, t->result ?: -EHOSTDOWN);
		t->eligible = false;
		t->cancelled = true;
	}
	if (!s->prep_undo && st->state != CPUHP_OFFLINE) {
		/* The completed walk includes the last state, unlike a failed walk. */
		if (st->state != CPUHP_BP_KICK_AP - 1)
			panic("CPUHP early prepare: CPU%u has invalid state %d", cpu, st->state);
		cpuhp_set_state(cpu, st, CPUHP_OFFLINE);
		s->prep_undo = true;
	}
	if (s->prep_undo) {
		ret = cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE);
		if (ret)
			panic("CPUHP early prepare: CPU%u PREPARE rollback failed (%d)", cpu, ret);
		s->prep_undo = false;
		t->undone = true;
		owner_event(b, cpu, s->owner, CPUHP_OWNER_SINK, CPUHP_OWNER_UNDO,
			    t->failure, t->shard, UINT_MAX, t->result);
	}
	if (st->state != CPUHP_OFFLINE || st->target != CPUHP_OFFLINE ||
	    st->should_run || st->fail != CPUHP_INVALID)
		panic("CPUHP early prepare: CPU%u did not return to OFFLINE", cpu);
	/* Leave persistent, parked smpboot tasks and pool workers for ordinary online. */
	WRITE_ONCE(st->cohort, false);
	st->rollback = false;
	st->last = NULL;
	st->result = 0;
}

static void __init owner_close_early_targets(struct boot_owner *b, const struct cpumask *intended)
{
	unsigned int cpu;

	for_each_cpu(cpu, intended) {
		if (cpu != b->seed_cpu)
			owner_close_early(b, &b->targets[cpu]);
	}
}

static void __init elastic_epoch(struct boot_owner *b, const struct cpumask *intended)
{
	struct onekick_run *run = b->run;
	unsigned int bp = get_boot_cpu_id(), cpu, child = b->ctx->pub[bp].child;
	bool seed = child < nr_cpu_ids && cpumask_test_cpu(child, &run->eligible);
	unsigned int reason = seed ? CPUHP_OWNER_FIRST_SMT : CPUHP_OWNER_PRIMARY;

	b->epoch++;
	b->ctx->stage_rings = boot_ring_shapes(&b->ctx->nr_rings);
	atomic_inc(&run->outstanding);
	/*
	 * Start the seed's own bundle first. With permanent providers, the
	 * other targets may be prepared speculatively during the seed kick.
	 * Only completed private bundles may cross the first-SMT writer gap.
	 */
	b->preseed_only = seed && b->permanent;
	b->preseed_closed = false;
	if (b->times && !seed)
		wait_main_release = smp_boot_stamp();
	if (seed) {
		elastic_idle_ready(b, child);
		elastic_plan(b, child);
	}
	if (!seed || b->permanent) {
		for_each_cpu(cpu, intended) {
			struct boot_owner_target *t = &b->targets[cpu];
			enum boot_ahead_state state = b->ahead[cpu].state;

			if (!t->planned)
				elastic_plan(b, cpu);
			if (b->early_prepare && !seed && owner_early_target(b, t) &&
			    (state == AHEAD_READY || state == AHEAD_FAILED)) {
				scoped_guard(raw_spinlock_irqsave, &b->shards[t->shard].lock)
					elastic_queue_formal(b, t, CPUHP_OWNER_COORDINATOR);
			}
		}
	}
	for_each_cpu(cpu, &run->eligible)
		owner_publish(b, cpu, CPUHP_OWNER_COORDINATOR, reason);
	cpumask_clear(&run->eligible);
	/* Wake the existing bound CPUHP tasks directly; CPU0 stays available to PID1. */
	for_each_cpu(cpu, &run->full)
		owner_recruit(b, cpu);
	/* In the original pipeline PID1 constructs the idle tasks itself. */
	if (!b->idle_helpers && seed) {
		if (!wait_event_timeout(onekick_wait,
					READ_ONCE(b->first_kick) ||
					!atomic_read_acquire(&b->workers[bp].enrolled),
					30 * HZ))
			panic("CPUHP elastic: first launch did not progress");
		for_each_cpu(cpu, intended) {
			if (READ_ONCE(b->first_full) || READ_ONCE(b->preseed_closed))
				break;
			if (!b->targets[cpu].idle_ready)
				elastic_idle_ready(b, cpu);
			cond_resched();
		}
	}
	if (!b->idle_helpers && !seed) {
		for_each_cpu(cpu, intended) {
			if (b->targets[cpu].idle_ready)
				continue;
			elastic_idle_ready(b, cpu);
			if (elastic_pending(b, ELASTIC_KICK))
				owner_recruit(b, bp);
			cond_resched();
		}
	}
	owner_put(run);
	elastic_join(b);
	/* In the seed epoch unstarted preparation goes to the main wave. */
	if (!b->preseed_only && owner_ready(b)) {
		owner_recruit(b, bp);
		elastic_join(b);
	}
	if (elastic_pending(b, ELASTIC_KICK) || (!b->preseed_only && owner_ready(b)))
		panic("CPUHP elastic: stranded work after drain");
	if (b->preseed_only)
		b->retained = atomic_read(&b->ahead_used);
	else
		owner_ahead_stop(b, intended);
	/* Main-wave early PREPARE is unwound at the single owner finish. */
	for_each_cpu(cpu, intended) {
		struct boot_stage *s = &b->ctx->stages[cpu];
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		if (owner_early_target(b, &b->targets[cpu]))
			continue;
		if (!s->prep_undo)
			continue;
		if (cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE))
			panic("CPUHP elastic: CPU%u PREPARE rollback failed", cpu);
		s->prep_undo = false;
		b->targets[cpu].undone = true;
	}
	kfree(b->ctx->stage_rings);
	b->ctx->stage_rings = NULL;
	b->ctx->nr_rings = 0;
}

static void __init owner_epoch(struct boot_ready *ctx, struct onekick_run *run,
			       const struct cpumask *intended)
{
	struct boot_owner *b = run->owner;
	unsigned int bp = get_boot_cpu_id(), cpu;
	unsigned int child = ctx->pub[bp].child;
	unsigned int reason = child < nr_cpu_ids && cpumask_test_cpu(child, &run->eligible) ?
		CPUHP_OWNER_FIRST_SMT : CPUHP_OWNER_PRIMARY;

	b->epoch++;
	/* The seed reference prevents a transient empty episode during enrollment. */
	atomic_inc(&run->outstanding);
	ctx->stage_rings = boot_ring_shapes(&ctx->nr_rings);
	owner_event(b, nr_cpu_ids, nr_cpu_ids, CPUHP_OWNER_COORDINATOR, CPUHP_OWNER_EPOCH,
		    reason, cpu_to_node(bp), UINT_MAX, 0);
	/* This snapshot must not enroll a new AP before it publishes its child. */
	cpumask_copy(&run->batch, &run->full);
	for_each_cpu(cpu, &run->batch)
		atomic_set(&b->workers[cpu].enrolled, 0);
	for_each_cpu(cpu, &run->eligible)
		owner_publish(b, cpu, CPUHP_OWNER_COORDINATOR, reason);
	cpumask_clear(&run->eligible);
	if (b->ahead && reason != CPUHP_OWNER_FIRST_SMT) {
		int ret;

		if (!ctrlprep_callbacks_ok())
			panic("CPUHP kthread ahead: callback admission changed before main epoch");
		/* A creator may reserve its first target before start() returns. */
		WRITE_ONCE(b->supplying, true);
		ret = boot_kthread_supply_start(owner_ahead_pull, b);
		if (ret) {
			WRITE_ONCE(b->supplying, false);
			panic("CPUHP kthread ahead: supply admission failed (%d); not retrying",
			      ret);
		}
		pr_info("CPUHP kthread ahead admitted: version=1 unadopted_limit=%u\n",
			CPUHP_KTHREAD_AHEAD_MAX);
	}
	for_each_cpu(cpu, &run->batch) {
		if (cpu == bp || !owner_register(b, cpu, CPUHP_OWNER_COORDINATOR, reason))
			continue;
		if (!queue_work_on(cpu, ctx->send_wq, &b->workers[cpu].work))
			panic("CPUHP owner: duplicate seed worker on CPU%u", cpu);
	}
	/* CPU0 can seed progress even before another CPU can schedule a worker. */
	if (owner_register(b, bp, CPUHP_OWNER_COORDINATOR, reason))
		owner_work(&b->workers[bp].work);
	owner_put(run);
	if (!wait_event_timeout(onekick_wait, !atomic_read_acquire(&run->outstanding),
				30 * HZ)) {
		cpumask_andnot(&run->batch, intended, &run->full);
		panic("CPUHP owner: refs=%d unresolved CPUs %*pbl; refusing unsafe retry",
		      atomic_read(&run->outstanding), cpumask_pr_args(&run->batch));
	}
	/* Zero references closes recruitment; also join callbacks still returning. */
	flush_workqueue(ctx->send_wq);
	owner_ahead_stop(b, intended);
	if (owner_ready(b))
		panic("CPUHP owner: eligible work survived the final lifetime reference");
	if (b->ahead && atomic_read(&b->ahead_empty))
		panic("CPUHP kthread ahead: unassigned EMPTY roles survived drain");
	if (b->diagnostic && atomic_read(&b->trace_ready))
		panic("CPUHP owner: nonzero diagnostic ready count after drain");
	for_each_cpu(cpu, intended) {
		struct boot_stage *s = &ctx->stages[cpu];
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

		if (s->owned != b || !s->prep_undo)
			continue;
		if (cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE))
			panic("CPUHP owner: CPU%u PREPARE rollback failed", cpu);
		s->prep_undo = false;
		b->targets[cpu].undone = true;
		owner_target_event(b, cpu, CPUHP_OWNER_SINK, CPUHP_OWNER_UNDO,
				   b->targets[cpu].failure, st->result);
	}
	owner_event(b, nr_cpu_ids, nr_cpu_ids, CPUHP_OWNER_SINK, CPUHP_OWNER_DRAIN,
		    CPUHP_OWNER_NONE, cpu_to_node(bp), UINT_MAX, 0);
	kfree(ctx->stage_rings);
	ctx->stage_rings = NULL;
	ctx->nr_rings = 0;
}

static void __init owner_early_report(struct boot_owner *b, const struct cpumask *intended,
				     unsigned int prepares, unsigned int binds, unsigned int sent)
{
	struct {
		unsigned int targets, prepares, bound, primary_kicks, sibling_kicks;
		unsigned int prep_before_parent, bind_before_parent, parent_last;
		unsigned int prep_before_idle, bind_before_idle;
		unsigned int failed, rolled_back, cancelled, dropped;
	} c = {};
	unsigned int cpu, seed = b->seed_cpu < nr_cpu_ids;
	unsigned int seed_kicks = 0, seed_prepare = 0, seed_bind = 0;

	for_each_cpu(cpu, intended) {
		struct boot_owner_target *t = &b->targets[cpu];
		struct boot_stage *s = &b->ctx->stages[cpu];
		bool bound = t->prepare == OWNER_PREP_BOUND;

		if (cpu == b->seed_cpu) {
			seed_kicks = t->kicked;
			seed_prepare = s->prep_started;
			seed_bind = b->ctx->pub[cpu].thread_ready;
			continue;
		}
		if ((t->kicked && (!bound || !t->claimed || t->pre_failed || t->undone)) ||
		    (t->claimed && !t->kicked && !t->pre_failed) ||
		    (bound && (!s->prep_started || (!t->kicked && !t->undone))) ||
		    (t->dropped && (!bound || !t->pre_failed || !t->claimed)) ||
		    (t->bind_before_parent && !t->prep_before_parent) ||
		    (t->bind_before_idle && !t->prep_before_idle))
			panic("CPUHP early prepare: inconsistent result for CPU%u", cpu);
		c.targets++;
		c.prepares += s->prep_started;
		c.bound += bound;
		c.primary_kicks += t->kicked && t->parent >= nr_cpu_ids;
		c.sibling_kicks += t->kicked && t->parent < nr_cpu_ids;
		c.parent_last += t->kicked && t->parent_last;
		c.prep_before_parent += t->prep_before_parent;
		c.bind_before_parent += t->bind_before_parent;
		c.prep_before_idle += t->prep_before_idle;
		c.bind_before_idle += t->bind_before_idle;
		c.failed += t->pre_failed;
		c.rolled_back += t->undone;
		c.cancelled += t->cancelled && !t->pre_failed;
		c.dropped += t->dropped;
	}
	if (c.targets + seed != cpumask_weight(intended) ||
	    seed_kicks + c.primary_kicks + c.sibling_kicks != sent ||
	    c.primary_kicks + c.sibling_kicks + c.failed + c.cancelled != c.targets ||
	    c.bound + seed_bind != binds ||
	    c.prepares + seed_prepare != prepares)
		panic("CPUHP early prepare: inconsistent final job reduction");
	pr_info("CPUHP early prepare: version=1 admitted=1 targets=%u seed=%u seed_kicks=%u prepares=%u bound=%u primary_kicks=%u sibling_kicks=%u prep_before_parent=%u bind_before_parent=%u prep_before_idle=%u bind_before_idle=%u failed=%u rolled_back=%u cancelled=%u dropped=%u\n",
		c.targets, seed, seed_kicks, c.prepares, c.bound,
		c.primary_kicks, c.sibling_kicks, c.prep_before_parent, c.bind_before_parent,
		c.prep_before_idle, c.bind_before_idle, c.failed, c.rolled_back,
		c.cancelled, c.dropped);
	if (b->catalogue)
		pr_info("CPUHP primary first: enabled=%u primary_kicks=%u sibling_kicks=%u parent_last=%u\n",
			b->nr_tiers > 1, c.primary_kicks, c.sibling_kicks, c.parent_last);
}

static void __init owner_finish(struct boot_owner *b, const struct cpumask *intended)
{
	struct {
		unsigned int entered, exited, claims, stages, prepares, prepared, prep_failed;
		unsigned int binds, armed, sent, returned, pre_failed, ap_failed, undone, full;
		unsigned int helpers, own_core, local, stolen, claimed_failed, registered;
		unsigned int prep_jobs, prep_cpus, dual, prep_local, before_parent;
		unsigned int before_seed, discarded, idle_queued, idle_done;
		unsigned int idle_failed, idle_cancelled, idle_last;
		unsigned int stage_jobs[ELASTIC_NR_JOBS];
		unsigned int kick_primary, kick_sibling, kick_ties;
	} c = {};
	unsigned int cpu, job;

	for_each_possible_cpu(cpu) {
		struct boot_owner_worker *w = &b->workers[cpu];

		c.entered += w->entered;
		c.exited += w->exited;
		c.claims += w->claims;
		c.stages += w->stages;
		c.prepares += w->prepares;
		c.prepared += w->prepared;
		c.prep_failed += w->prep_failed;
		c.binds += w->binds;
		c.armed += w->armed;
		c.sent += w->sent;
		c.returned += w->returned;
		c.helpers += !!w->claims;
		c.own_core += w->own_core;
		c.local += w->local;
		c.stolen += w->stolen;
		c.prep_jobs += w->prep_jobs;
		c.prep_cpus += !!w->prep_jobs;
		c.dual += w->prep_jobs && w->claims;
		c.prep_local += w->prep_local;
		c.before_parent += w->prep_before_parent;
		c.before_seed += w->prep_before_seed;
		if (b->stage_priority)
			for (job = 0; job < ELASTIC_NR_JOBS; job++)
				c.stage_jobs[job] += w->stage_jobs[job];
		if (b->kick_priority) {
			c.kick_primary += w->kick_picks[ELASTIC_FIRST];
			c.kick_sibling += w->kick_picks[ELASTIC_SIBLINGS];
			c.kick_ties += w->kick_ties;
		}
	}
	for_each_cpu(cpu, intended) {
		struct boot_owner_target *t = &b->targets[cpu];

		c.full += b->targets[cpu].full;
		if (b->elastic)
			c.discarded += b->ahead[cpu].discarded;
		if (b->idle_helpers) {
			c.idle_queued += t->idle_queued;
			c.idle_last += t->idle_last;
			if (t->idle_queued && t->idle_ready) {
				c.idle_done++;
				c.idle_failed += !!t->idle_error;
			}
			/* No actor survives the join. A failed seed can leave unstarted jobs. */
			if (!list_empty(&t->idle_job)) {
				if (t->full || t->claimed)
					panic("CPUHP elastic: CPU%u has a live idle job", cpu);
				list_del_init(&t->idle_job);
				atomic_dec(&b->pending[t->prep_tier][ELASTIC_IDLE]);
				c.idle_cancelled++;
			}
		}
		c.ap_failed += b->targets[cpu].ap_failed;
		c.undone += b->targets[cpu].undone;
		c.pre_failed += t->pre_failed;
		c.claimed_failed += t->claimed && t->pre_failed;
		c.registered += t->claimed;
		if ((t->full || t->ap_failed) &&
		    (atomic_read(&b->ctx->pub[cpu].kick_refs) ||
		     READ_ONCE(per_cpu(x86_pub_target, cpu)) ||
		     READ_ONCE(per_cpu(cpuhp_state, cpu).onekick)))
			panic("CPUHP owner: CPU%u retained a retired AP/transport reference", cpu);
	}
	if (c.claims > cpumask_weight(intended) || c.entered != c.exited ||
	    c.claims != c.sent + c.claimed_failed || c.armed != c.sent ||
	    c.sent != c.returned || c.sent != c.full + c.ap_failed ||
	    c.prepares != c.prepared + c.prep_failed ||
	    (!b->early_prepare && c.claimed_failed != c.pre_failed) ||
	    (b->early_prepare && (elastic_pending(b, ELASTIC_FORMAL) ||
				  atomic_read(&b->trace_ready))) ||
	    c.registered != c.claims || c.full + 1 != cpumask_weight(&b->run->full))
		panic("CPUHP owner: inconsistent final owner/target reduction");
	b->run->sent = c.sent;
	if (b->kick_priority)
		pr_info("CPUHP kick priority: version=1 primary_claims=%u sibling_claims=%u primary_with_sibling=%u\n",
			c.kick_primary, c.kick_sibling, c.kick_ties);
	if (b->stage_priority)
		pr_info("CPUHP stage priority: version=1 kicks=%u formal=%u idle=%u bundles=%u\n",
			c.stage_jobs[ELASTIC_KICK], c.stage_jobs[ELASTIC_FORMAL],
			c.stage_jobs[ELASTIC_IDLE], c.stage_jobs[ELASTIC_BUNDLE]);
	if (b->early_prepare)
		owner_early_report(b, intended, c.prepares, c.binds, c.sent);
	pr_info("CPUHP owner: version=1 admitted=1 epochs=%u intended=%u claims=%u stages=%u prepares=%u prepared=%u prep_failed=%u binds=%u armed=%u kicks=%u returns=%u full=%u pre_failed=%u ap_failed=%u undo=%u unclaimed=%u\n",
		b->epoch, cpumask_weight(intended), c.claims, c.stages, c.prepares, c.prepared,
		c.prep_failed, c.binds, c.armed, c.sent, c.returned, c.full, c.pre_failed,
		c.ap_failed, c.undone, cpumask_weight(intended) - c.claims);
	pr_info("CPUHP owner mechanisms: workers=%u exits=%u helpers=%u bp_work=%u own_core=%u local=%u stolen=%u bp_approvals=0 joins=0 requeues=0 refs=%d ready=0\n",
		c.entered, c.exited, c.helpers, b->workers[get_boot_cpu_id()].claims,
		c.own_core, c.local, c.stolen, atomic_read(&b->run->outstanding));
	owner_ahead_finish(b, intended);
	if (b->idle_helpers) {
		if (elastic_pending(b, ELASTIC_IDLE) ||
		    c.idle_queued != c.idle_done + c.idle_cancelled)
			panic("CPUHP elastic: idle job accounting did not drain");
		pr_info("CPUHP idle gates: jobs=%u completed=%u failed=%u cancelled=%u pending=0 idle_last=%u\n",
			c.idle_queued, c.idle_done, c.idle_failed, c.idle_cancelled, c.idle_last);
	}
	if (b->elastic) {
		u64 start = smp_boot_start_stamp();

		boot_idle_launch_stamps(b->first_kick, b->first_full);
		pr_info("CPUHP elastic preseed: catalogue=%u before_seed_full=%u retained=%u discarded=%u\n",
			b->permanent, c.before_seed, b->retained, c.discarded);
		pr_info("CPUHP elastic jobs: intended=%u prepared=%u launched=%u prep_cpus=%u launch_cpus=%u dual_cpus=%u before_parent=%u local_prep=%u remote_prep=%u local_launch=%u remote_launch=%u queued=%u exits=%u\n",
			cpumask_weight(intended), c.prep_jobs, c.sent, c.prep_cpus, c.helpers,
			c.dual, c.before_parent, c.prep_local, c.prep_jobs - c.prep_local,
			c.local + c.own_core, c.stolen, c.entered, c.exited);
		pr_info("CPUHP elastic first: cpu=%u kick_ns=%llu full_ns=%llu\n",
			b->first_cpu, b->first_kick > start ? b->first_kick - start : 0,
			b->first_full > start ? b->first_full - start : 0);
	}
}

static void __init owner_init_node_seeds(struct boot_owner *b, const struct cpumask *intended,
					 unsigned int smp_roles)
{
	unsigned int bp = get_boot_cpu_id(), cpu;
	int home = cpu_to_node(bp);

	if (numa_seed_requested) {
		for_each_cpu_and(cpu, intended, cpuhp_get_primary_thread_mask()) {
			struct boot_owner_target *t = &b->targets[cpu];
			struct boot_owner_shard *s = &b->shards[t->shard];

			if (t->shard == home || s->node_seed)
				continue;
			s->node_seed = t;
			b->nr_node_seeds++;
		}
		atomic_set(&b->next_seed_node, 0);
	}

	if (!target_times_requested)
		goto cache;
	if (!IS_ENABLED(CONFIG_DEBUG_FS) || !smp_boot_start_stamp()) {
		pr_warn("CPUHP target times unavailable: need debugfs and a working SMP clock\n");
		goto cache;
	}
	b->times = kvcalloc(nr_cpu_ids, sizeof(*b->times), GFP_KERNEL | __GFP_NOWARN);
	/* The two threaded workqueue pools follow the actual smpboot catalogue. */
	if (!check_add_overflow(smp_roles, 2U, &wait_roles_per_cpu))
		b->roles = kvcalloc(array_size(nr_cpu_ids, wait_roles_per_cpu), sizeof(*b->roles),
				    GFP_KERNEL | __GFP_NOWARN);
	if (!b->times || !b->roles) {
		kvfree(b->times);
		b->times = NULL;
		pr_warn("CPUHP target times unavailable: no storage for %u CPUs\n", nr_cpu_ids);
		goto cache;
	}
	target_times_origin = smp_boot_start_stamp();
	b->times[bp] = (struct boot_target_times) {
		.status = "boot", .node = home, .parent = -1,
		.builder = -1, .preparer = -1, .sender = -1,
	};
	b->times[bp].idle_work.creator = -1;
	for_each_cpu(cpu, intended) {
		struct boot_prep_assets *a = &b->ahead[cpu].assets;

		a->role_waits = &b->roles[(size_t)cpu * wait_roles_per_cpu];
		a->nr_smp_roles = smp_roles;
		WRITE_ONCE(per_cpu(cpuhp_state, cpu).boot_cost, &b->times[cpu].ap);
	}
cache:
	if (!cpuinfo_split_mode && !b->times)
		return;
	b->caches = kvcalloc(nr_cpu_ids, sizeof(*b->caches), GFP_KERNEL | __GFP_NOWARN);
	if (!b->caches) {
		pr_warn("CPUHP CPU-info split unavailable: allocation failed, using live reads\n");
		return;
	}
	for_each_cpu(cpu, intended) {
		b->caches[cpu].count.mode = cpuinfo_split_mode;
		b->ctx->pub[cpu].cache = &b->caches[cpu];
	}
	WRITE_ONCE(x86_boot_cache_active, true);
	if (target_softirq_requested && cpuinfo_split_mode == CACHE_SPLIT && cpuhp_boot_pipeline &&
	    !numa_seed_requested && owner_shared_requested && x86_boot_native_cpuid() &&
	    boot_cpu_data.x86_vendor == X86_VENDOR_AMD && boot_cpu_data.x86 >= 0x17 &&
	    boot_cpu_has(X86_FEATURE_TOPOEXT) &&
	    !IS_ENABLED(CONFIG_PREEMPT_RT) && !force_irqthreads() &&
	    !IS_BUILTIN(CONFIG_RCU_TORTURE_TEST)) {
		unsigned int slot = smpboot_softirq_slot(b->catalogue);

		for_each_cpu(cpu, intended) {
			struct boot_softirq *r = &b->targets[cpu].softirq;

			if (slot && !per_cpu(ksoftirqd, cpu)) {
				r->slot = slot;
				b->ahead[cpu].assets.softirq = r;
			}
		}
	}
}

static void *target_times_start(struct seq_file *m, loff_t *pos)
{
	struct boot_target_times *rows = m->private;

	if (!*pos)
		return SEQ_START_TOKEN;
	return *pos <= nr_cpu_ids ? &rows[*pos - 1] : NULL;
}

static void *target_times_next(struct seq_file *m, void *v, loff_t *pos)
{
	++*pos;
	return target_times_start(m, pos);
}

static void target_times_stop(struct seq_file *m, void *v) { }

static void target_times_span(struct seq_file *m, u64 start, u64 end)
{
	seq_putc(m, ',');
	if (start && end >= start)
		seq_printf(m, "%llu", end - start);
}

static void target_times_cb(struct seq_file *m, const struct boot_callback_cost *c)
{
	seq_printf(m, ",%u,%llu,%llu", c->count, c->total, c->longest);
	target_times_span(m, target_times_origin, c->longest_begin);
	seq_putc(m, ',');
	seq_escape(m, c->name, ",\n\r\\");
}

static void target_times_rcu_header(struct seq_file *m)
{
	static const char * const work[] = { "boost", "exp", "nocb_gp", "nocb_cb" };
	unsigned int i;

	BUILD_BUG_ON(ARRAY_SIZE(work) != BR_WORKERS);
	seq_puts(m, ",rcu_leaf,rcu_path,rcu_nocb_group,rcu_begin_ns,");
	seq_puts(m, "rcu_root_want_ns,rcu_root_lock_ns,rcu_root_done_ns,");
	seq_puts(m, "rcu_leaf_want_ns,rcu_leaf_lock_ns,rcu_leaf_done_ns,");
	seq_puts(m, "rcu_mutex_want_ns,rcu_mutex_lock_ns,rcu_mutex_done_ns,rcu_nocb_begin_ns,");
	seq_puts(m, "rcu_gp_want_ns,rcu_gp_lock_ns,rcu_gp_done_ns,rcu_nocb_end_ns,rcu_end_ns");
	for (i = 0; i < ARRAY_SIZE(work); i++) {
		const char *w = work[i];

		seq_printf(m, ",%s_begin_ns,%s_queued_ns,%s_picked_ns,%s_child_ns", w, w, w, w);
		seq_printf(m, ",%s_returned_ns,%s_end_ns,%s_err", w, w, w);
	}
	seq_puts(m, ",rcu_exp_direct_cpu,rcu_exp_direct_begin_ns");
}

static void target_times_rcu(struct seq_file *m, const struct boot_rcu_cost *r)
{
	static const char * const paths[] = { "inactive", "reuse", "locked-reuse", "setup" };
	u64 base = target_times_origin;
	unsigned int i;

	if (r->at[BR_BEGIN])
		seq_printf(m, ",%d,%s,%d", r->leaf, paths[r->path], r->group);
	else
		seq_puts(m, ",,,");
	for (i = 0; i < BR_COUNT; i++)
		target_times_span(m, base, r->at[i]);
	for (i = 0; i < BR_WORKERS; i++) {
		const struct boot_rcu_worker *w = &r->work[i];

		target_times_span(m, base, w->begin);
		target_times_span(m, base, w->fork.queued);
		target_times_span(m, base, w->fork.picked);
		target_times_span(m, base, w->fork.child);
		target_times_span(m, base, w->returned);
		target_times_span(m, base, w->end);
		seq_putc(m, ',');
		if (w->returned)
			seq_printf(m, "%d", w->error);
	}
	seq_putc(m, ',');
	if (r->work[BR_EXP].fork.direct_cpu_plus_one)
		seq_printf(m, "%d", r->work[BR_EXP].fork.direct_cpu_plus_one - 1);
	target_times_span(m, base, r->work[BR_EXP].fork.direct_begin);
}

static int target_times_show(struct seq_file *m, void *v)
{
	struct boot_target_times *r = v, *rows = m->private;
	u64 base = target_times_origin;
	unsigned int i;

	if (v == SEQ_START_TOKEN) {
		seq_puts(m, "cpu,node,parent,smt_seed,node_seed,status,builder,preparer,sender,");
		seq_puts(m, "eligible_ns,build_ns,bundle_ns,idle_ns,prepare_ns,bind_ns,");
		seq_puts(m, "ready_ns,claim_ns,kick_ns,full_ns,ready_to_claim_ns,");
		seq_puts(m, "claim_to_kick_ns,kick_to_full_ns,main_release_ns,planned_ns,idle_pick_ns,");
		seq_puts(m, "idle_post_ns,idle_dequeue_ns,idle_begin_ns,idle_end_ns,idle_cpu,");
		seq_puts(m, "formal_post_ns,formal_pick_ns,formal_end_ns,ap_entry_ns,handoff_ns,");
		seq_puts(m, "hp_thread_ns,prep_count,prep_total_ns,prep_max_ns,prep_max_at_ns,prep_state,");
		seq_puts(m, "starting_count,starting_total_ns,starting_max_ns,starting_max_at_ns,");
		seq_puts(m, "starting_state,online_count,online_total_ns,online_max_ns,");
		seq_puts(m, "online_max_at_ns,online_state,idle_issuer,send_return_ns,");
		seq_puts(m, "info_want_ns,info_lock_ns,identified_ns,info_done_ns,");
		seq_puts(m, "tsc_begin_ns,tsc_done_ns,cal_want_ns,cal_lock_ns,cal_done_ns,");
		seq_puts(m, "irq_want_ns,irq_lock_ns,vector_lock_ns,vector_done_ns,");
		seq_puts(m, "cache_begin_ns,cache_end_ns,cache_mode,cache_status,cache_entered,");
		seq_puts(m, "cache_ready,cache_accepted,cache_private_count,cache_guard_count,");
		seq_puts(m, "cache_locked_count,cache_reused_count,cache_checked_count,cache_mismatch_count");
		target_times_rcu_header(m);
		seq_puts(m, ",softirq_selected,softirq_actor_cpu,softirq_actor_pid,softirq_child_pid,");
		seq_puts(m, "softirq_child_cpu,softirq_child_ppid,softirq_published,softirq_unparked,softirq_error\n");
		return 0;
	}
	if (!r->status)
		return 0;
	seq_printf(m, "%td,%d,%d,%d,%d,%s,%d,%d,%d", r - rows, r->node, r->parent,
		   r->smt_seed, r->node_seed, r->status, r->builder, r->preparer, r->sender);
	target_times_span(m, base, r->eligible);
	target_times_span(m, base, r->build);
	target_times_span(m, base, r->bundle);
	target_times_span(m, base, r->idle);
	target_times_span(m, base, r->formal);
	target_times_span(m, base, r->bound);
	target_times_span(m, base, r->ready);
	target_times_span(m, base, r->claim);
	target_times_span(m, base, r->kick);
	target_times_span(m, base, r->full);
	target_times_span(m, r->ready, r->claim);
	target_times_span(m, r->claim, r->kick);
	target_times_span(m, r->kick, r->full);
	target_times_span(m, base, wait_main_release);
	target_times_span(m, base, r->planned);
	target_times_span(m, base, r->idle_pick);
	target_times_span(m, base, r->idle_work.posted);
	target_times_span(m, base, r->idle_work.picked);
	target_times_span(m, base, r->idle_work.begin);
	target_times_span(m, base, r->idle_work.end);
	seq_printf(m, ",%d", r->idle_work.creator);
	target_times_span(m, base, r->formal_post);
	target_times_span(m, base, r->formal_pick);
	target_times_span(m, base, r->formal_end);
	target_times_span(m, base, r->ap.entry);
	target_times_span(m, base, r->ap.handoff);
	target_times_span(m, base, r->ap.thread);
	target_times_cb(m, &r->ap.prep);
	target_times_cb(m, &r->ap.starting);
	target_times_cb(m, &r->ap.online);
	seq_printf(m, ",%d", r->idle_pick ? r->idle_issuer : -1);
	target_times_span(m, base, r->send_return);
	for (i = 0; i < AW_COUNT; i++)
		target_times_span(m, base, r->ap.arch[i]);
	seq_printf(m, ",%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u",
		   r->cache.mode, r->cache.status, r->cache.entered, r->cache.ready,
		   r->cache.accepted, r->cache.private_reads, r->cache.guard_reads,
		   r->cache.locked_reads, r->cache.reused, r->cache.checked, r->cache.mismatches);
	target_times_rcu(m, &r->ap.rcu);
	seq_printf(m, ",%u,%d,%d,%d,%d,%d,%u,%u,%d\n", !!r->softirq.slot,
		   r->softirq.actor_pid ? r->softirq.actor_cpu : -1, r->softirq.actor_pid,
		   r->softirq.child_pid, r->softirq.child_ppid ? r->softirq.child_cpu : -1,
		   r->softirq.child_ppid, r->softirq.published, r->softirq.unparked,
		   r->softirq.error);
	return 0;
}

static const struct seq_operations target_times_sops = {
	.start = target_times_start, .next = target_times_next,
	.stop = target_times_stop, .show = target_times_show,
};
DEFINE_SEQ_ATTRIBUTE(target_times);

static void *target_roles_start(struct seq_file *m, loff_t *pos)
{
	struct boot_role_wait *rows = m->private;

	if (!*pos)
		return SEQ_START_TOKEN;
	return *pos <= (u64)nr_cpu_ids * wait_roles_per_cpu ? &rows[*pos - 1] : NULL;
}

static void *target_roles_next(struct seq_file *m, void *v, loff_t *pos)
{
	++*pos;
	return target_roles_start(m, pos);
}

static int target_roles_show(struct seq_file *m, void *v)
{
	struct boot_role_wait *r = v, *rows = m->private;
	u64 base = target_times_origin;

	if (v == SEQ_START_TOKEN) {
		seq_puts(m, "cpu,slot,role,begin_ns,end_ns,runtime_ns,clone_begin_ns,clone_end_ns,");
		seq_puts(m, "join_begin_ns,join_end_ns,park_begin_ns,park_end_ns,stock_request_ns,");
		seq_puts(m, "stock_locked_ns,refill_begin_ns,refill_end_ns\n");
		return 0;
	}
	if (!r->name)
		return 0;
	seq_printf(m, "%zu,%zu,", (size_t)(r - rows) / wait_roles_per_cpu,
		   (size_t)(r - rows) % wait_roles_per_cpu);
	seq_escape(m, r->name, ",\n\r\\");
	target_times_span(m, base, r->begin);
	target_times_span(m, base, r->end);
	seq_printf(m, ",%llu", r->runtime);
	target_times_span(m, base, r->clone_begin);
	target_times_span(m, base, r->clone_end);
	target_times_span(m, base, r->join_begin);
	target_times_span(m, base, r->join_end);
	target_times_span(m, base, r->park_begin);
	target_times_span(m, base, r->park_end);
	target_times_span(m, base, r->stock_request);
	target_times_span(m, base, r->stock_locked);
	target_times_span(m, base, r->refill_begin);
	target_times_span(m, base, r->refill_end);
	seq_putc(m, '\n');
	return 0;
}

static const struct seq_operations target_roles_sops = {
	.start = target_roles_start, .next = target_roles_next,
	.stop = target_times_stop, .show = target_roles_show,
};
DEFINE_SEQ_ATTRIBUTE(target_roles);

static int __init target_times_publish(void)
{
	struct dentry *file;

	if (!saved_target_times)
		return 0;
	file = debugfs_create_file("cpuhp_target_times", 0400, NULL,
				   saved_target_times, &target_times_fops);
	if (IS_ERR(file)) {
		pr_warn("CPUHP target times unavailable: debugfs: %pe\n", file);
		kvfree(saved_target_times);
		kvfree(saved_role_waits);
		return PTR_ERR(file);
	}
	file = debugfs_create_file("cpuhp_target_roles", 0400, NULL,
				   saved_role_waits, &target_roles_fops);
	if (IS_ERR(file)) {
		pr_warn("CPUHP target role diagnostics unavailable: debugfs: %pe\n", file);
		kvfree(saved_role_waits);
		return PTR_ERR(file);
	}
	return 0;
}
late_initcall(target_times_publish);

static void __init owner_finish_bulk(struct boot_owner *b, const struct cpumask *intended)
{
	unsigned int entered = 0, ready = 0, accepted = 0, fallback = 0, bad = 0;
	u64 private = 0, guards = 0, locked = 0, reused = 0, checked = 0;
	unsigned int preps = 0, installs = 0, threads = 0, groups = 0, workers = 0, scalar = 0;
	unsigned int priority_claims = 0, seed_full = 0;
	unsigned int selected = 0, forks = 0, published = 0, unparked = 0, failed = 0;
	unsigned int cpu, main = 0;
	bool valid = true;

	for_each_cpu(cpu, intended) {
		const struct x86_cache_receipt *cache = b->caches ? &b->caches[cpu].count : NULL;
		struct boot_owner_target *t = &b->targets[cpu];
		struct boot_prep_assets *a = &b->ctx->stages[cpu].assets;
		struct boot_owner_shard *s = &b->shards[t->shard];

		selected += !!t->softirq.slot;
		forks += t->softirq.child_pid > 0;
		published += t->softirq.published;
		unparked += t->softirq.unparked;
		failed += !!t->softirq.error;
		if (s->node_seed == t) {
			priority_claims += s->seed_prioritized;
			seed_full += t->full;
		}
		if (b->times) {
			struct boot_target_times *r = &b->times[cpu];

			if (cache)
				r->cache = *cache;
			r->softirq = t->softirq;
			r->node = t->shard;
			WRITE_ONCE(per_cpu(cpuhp_state, cpu).boot_cost, NULL);
			boot_idle_get_wait(cpu, &r->idle_work);
			r->parent = t->parent < nr_cpu_ids ? (int)t->parent : -1;
			r->smt_seed = cpu == b->seed_cpu;
			r->node_seed = s->node_seed == t;
			r->builder = r->build ? (int)b->ahead[cpu].producer_cpu : -1;
			r->preparer = r->formal ? (int)b->ctx->stages[cpu].owner : -1;
			r->sender = t->claimed ? (int)t->owner : -1;
			r->ready = t->runnable_stamp;
			r->claim = t->claim_stamp;
			r->kick = t->kick_stamp;
			r->full = t->full_stamp;
			r->status = t->full ? "full" : t->ap_failed ? "ap-failed" :
				    t->pre_failed ? "pre-failed" : "not-launched";
		}

		if (cache && cache->entered) {
			entered++;
			ready += cache->ready;
			accepted += cache->accepted;
			fallback += cache->status != CACHE_ACCEPTED;
			private += cache->private_reads;
			guards += cache->guard_reads;
			locked += cache->locked_reads;
			reused += cache->reused;
			checked += cache->checked;
			bad += cache->mismatches;
		}
		preps += b->ahead[cpu].assets.catalogue_preps + a->catalogue_preps;
		installs += a->catalogue_installs;
		threads += a->installed_threads;
		groups += a->attach_groups;
		workers += a->attached_workers;
		scalar += a->scalar_groups;
		if (cpu == b->seed_cpu)
			continue;
		if (!t->full || !t->runnable_stamp || t->claim_stamp < t->runnable_stamp ||
		    t->kick_stamp < t->claim_stamp || t->full_stamp < t->kick_stamp) {
			valid = false;
			continue;
		}
		main++;
		bulk_wave.last_kick = max(bulk_wave.last_kick, t->kick_stamp);
		bulk_wave.ready_max = max(bulk_wave.ready_max, t->claim_stamp - t->runnable_stamp);
		if (t->full_stamp <= bulk_wave.last_full)
			continue;
		bulk_wave.last_full = t->full_stamp;
		bulk_wave.tail_cpu = cpu;
		bulk_wave.tail_ready = t->claim_stamp - t->runnable_stamp;
		bulk_wave.tail_claim = t->kick_stamp - t->claim_stamp;
		bulk_wave.tail_ap = t->full_stamp - t->kick_stamp;
	}
	if (valid)
		bulk_wave.targets = main;
	WRITE_ONCE(x86_boot_cache_active, false);
	if (target_softirq_requested)
		pr_info("CPUHP target softirq: version=1 selected=%u self_forks=%u published=%u unparked=%u fallback=%u failed=%u\n",
			selected, forks, published, unparked, cpumask_weight(intended) - selected,
			failed);
	if (cpuinfo_split_mode)
		pr_info("CPUHP CPU-info split: version=1 mode=%u targets=%u ready=%u accepted=%u fallback=%u private_reads=%llu guard_reads=%llu locked_reads=%llu reused=%llu checked=%llu mismatches=%u\n",
			cpuinfo_split_mode, entered, ready, accepted, fallback, private, guards,
			locked, reused, checked, bad);
	/* All writers have joined. Only the value snapshot survives init. */
	saved_target_times = b->times;
	b->times = NULL;
	if (saved_target_times) {
		saved_role_waits = b->roles;
		b->roles = NULL;
	}
	if (numa_seed_requested)
		pr_info("CPUHP NUMA seeds: selected=%u priority_claims=%u full=%u\n",
			b->nr_node_seeds, priority_claims, seed_full);
	pr_info("CPUHP bulk roles: version=1 targets=%u snapshots=1 catalogue_preps=%u catalogue_installs=%u installed_threads=%u attach_groups=%u attached_workers=%u scalar_groups=%u\n",
		cpumask_weight(intended), preps, installs, threads, groups, workers, scalar);
}

static void __init owner_free(struct boot_owner *b)
{
	if (!b)
		return;
	kvfree(b->caches);
	kvfree(b->roles);
	kvfree(b->times);
	kfree(b->catalogue);
	kfree(b->ahead);
	kfree(b->targets);
	kfree(b->workers);
	kfree(b->shards);
	kfree(b);
}

static void __init onekick_launch(struct boot_ready *ctx, struct onekick_run *run,
				  unsigned int cpu)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
	struct boot_send *tx = &ctx->tx[cpu];
	struct boot_stage *s = &ctx->stages[cpu];
	struct x86_pub_target *p = &ctx->pub[cpu];
	int ret;

	if (run->kthprio)
		boot_kthprio_focus(cpu);
	if (!s->flow) {
		if (s->queued)
			flush_work(&s->work);
		else
			boot_stage_work(&s->work);
	} else if (s->misplaced) {
		/* Nothing was prepared or sent; leave this target for inspection. */
		st->result = -EXDEV;
		return;
	}
	prep_link(cpu, s->owner, LINK_JOINED);
	if (s->ctrl) {
		/* flush_work() above joins the complete PREPARE walk, not just staging. */
		ret = s->prep_ret;
		ctrlprep_mark(s, CTRL_CONSUME, ret);
	} else {
		WRITE_ONCE(st->boot_assets, &s->assets);
		WRITE_ONCE(st->cohort, true);
		ret = cpu_up_cpuslocked(cpu, 0, CPUHP_BP_KICK_AP - 1);
		WRITE_ONCE(st->boot_assets, NULL);
	}
	boot_stage_discard(s);
	if (!ret && (!st->thread || (run->hv && (!p->hv_input || !p->hv_assist))))
		ret = -ENOMEM;
	if (!ret && !cpuhp_can_boot_ap(cpu))
		ret = -EBUSY;
	if (!ret)
		ret = x86_boot_prepare_kick(cpu, idle_thread_get(cpu), &tx->kick);
	if (ret) {
		WRITE_ONCE(st->cohort, false);
		if (s->ctrl) {
			/* Never race unreviewed teardown-only callbacks with other helpers. */
			if (!s->prep_ret)
				cpuhp_set_state(cpu, st, CPUHP_OFFLINE);
			if (!s->prep_ret || s->prep_undo)
				cpumask_set_cpu(cpu, &s->ctrl->undo);
			st->result = ret;
			return;
		}
		cpuhp_set_state(cpu, st, CPUHP_OFFLINE);
		if (cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE))
			panic("CPUHP onekick: CPU%u PREPARE rollback failed", cpu);
		st->result = ret;
		return;
	}

	cpuhp_set_state(cpu, st, CPUHP_ONLINE);
	st->state = CPUHP_BRINGUP_CPU;
	st->result = 0;
	st->one_sample = run->samples ? &run->samples[cpu] : NULL;
	p->cpu = cpu;
	p->onekick = true;
	atomic_set(&p->kick_refs, 2);
	x86_boot_discovery_arm(cpu);
	WRITE_ONCE(per_cpu(x86_pub_target, cpu), p);
	WRITE_ONCE(st->wd_guard, true);
	WRITE_ONCE(st->onekick, true);
#ifdef CONFIG_PROVE_LOCKING
	if (cpu == one_fail_cpu)
		st->fail = CPUHP_AP_RANDOM_ONLINE;
#endif
	tx->cpu = cpu;
	tx->owner = s->owner;
	run->sent++;
	atomic_add(2, &run->outstanding);
	prep_link(cpu, tx->owner, LINK_ARMED);
	if (tx->owner == get_boot_cpu_id()) {
		onekick_send(&tx->work);
	} else {
		INIT_WORK(&tx->work, onekick_send);
		if (!queue_work_on(tx->owner, ctx->send_wq, &tx->work))
			panic("CPUHP onekick: duplicate native request for CPU%u", cpu);
	}
}

static void __init stageflow_dispatch(struct boot_ready *ctx, struct onekick_run *run,
				      const struct cpumask *intended)
{
	struct stageflow *f = run->flow;
	unsigned int bp = get_boot_cpu_id(), cursor = bp;
	struct llist_node *next = NULL;

	for (;;) {
		unsigned int picks, posts;

		/* Drain a slice of the completion stream, not the next logical CPU. */
		for (picks = 0; picks < BOOT_READY_BURST; picks++) {
			struct boot_stage *s;

			if (!next) {
				next = llist_reverse_order(llist_del_all(&f->ready));
				if (!next)
					break;
			}
			s = llist_entry(next, struct boot_stage, ready);
			next = next->next;
			stageflow_event(s, STAGE_TAKE);
			onekick_launch(ctx, run, s->cpu);
			cpumask_clear_cpu(s->owner, &f->busy);
			f->picked++;
		}

		/* Recheck after four posts; each full CPU can have a stage in flight. */
		for (posts = 0; posts < BOOT_READY_BURST; posts++) {
			struct boot_stage *s;
			unsigned int cpu, owner;

			cpu = cpumask_first(&run->eligible);
			if (cpu >= nr_cpu_ids)
				break;
			cpumask_andnot(&run->batch, &run->full, &f->busy);
			owner = cpumask_next_wrap(cursor, &run->batch);
			if (owner >= nr_cpu_ids)
				break;
			/* Pairs with the primary's release of sibling eligibility. */
			if (WARN_ON_ONCE(!cpumask_test_and_clear_cpu(cpu, &run->eligible)))
				break;
			cursor = owner;
			cpumask_set_cpu(owner, &f->busy);
			s = &ctx->stages[cpu];
			boot_stage_init(ctx, s, cpu, owner);
			s->flow = f;
			f->posted++;
			f->peak = max(f->peak, f->posted - f->picked);
			f->remote += owner != bp;
			stageflow_event(s, STAGE_POST);
			boot_stage_queue(ctx, s);
		}
		f->max_posts = max(f->max_posts, posts);
		if (posts || picks)
			continue;
		if (f->picked == f->posted && !atomic_read_acquire(&run->outstanding) &&
		    cpumask_empty(&run->eligible))
			break;
		if (!wait_event_timeout(onekick_wait,
					!llist_empty(&f->ready) ||
					(!cpumask_empty(&run->eligible) &&
					 !cpumask_subset(&run->full, &f->busy)) ||
					(f->picked == f->posted &&
					 !atomic_read_acquire(&run->outstanding)), 10 * HZ)) {
			/* A slow, sleepable allocator was not a fatal timeout in batch mode. */
			if (f->picked != f->posted) {
				pr_info_ratelimited("CPUHP stageflow: waiting for %u private stages\n",
						    f->posted - f->picked);
				continue;
			}
			cpumask_andnot(&run->batch, intended, &run->full);
			panic("CPUHP stageflow: unresolved CPUs %*pbl; refusing unsafe retry",
			      cpumask_pr_args(&run->batch));
		}
	}
}

static void __init onekick_epoch(struct boot_ready *ctx, struct onekick_run *run,
				 const struct cpumask *intended)
{
	unsigned int bp = get_boot_cpu_id(), cpu, width, owner = bp;
	struct ctrlprep *prep = run->prep;

	if (run->owner) {
		if (run->owner->elastic)
			elastic_epoch(run->owner, intended);
		else
			owner_epoch(ctx, run, intended);
		return;
	}
	if (prep && !ctrlprep_callbacks_ok())
		prep = NULL;
	ctx->stage_rings = boot_ring_shapes(&ctx->nr_rings);
	if (run->flow) {
		stageflow_dispatch(ctx, run, intended);
		goto drain;
	}
	for (;;) {
		if (cpumask_empty(&run->eligible)) {
			/* The final decrement publishes each target's terminal status. */
			if (!atomic_read_acquire(&run->outstanding) &&
			    cpumask_empty(&run->eligible))
				break;
			if (!wait_event_timeout(onekick_wait, !cpumask_empty(&run->eligible) ||
						!atomic_read_acquire(&run->outstanding), 10 * HZ)) {
				cpumask_andnot(&run->batch, intended, &run->full);
				panic("CPUHP onekick: unresolved CPUs %*pbl; refusing unsafe retry",
				      cpumask_pr_args(&run->batch));
			}
			continue;
		}
		width = max(4U, cpumask_weight(&run->full));
		cpumask_clear(&run->batch);
		for_each_cpu(cpu, &run->eligible) {
			if (!cpumask_test_and_clear_cpu(cpu, &run->eligible))
				continue;
			if (run->hv)
				ctx->pub[cpu].cpu = cpu;
			owner = cpumask_next_wrap(owner, &run->full);
			boot_stage_init(ctx, &ctx->stages[cpu], cpu, owner);
			ctx->stages[cpu].ctrl = prep;
			ctx->stages[cpu].assets.tag_kthreads =
				run->kthprio || trace_cpuhp_kthread_enabled();
			if (owner != bp)
				boot_stage_queue(ctx, &ctx->stages[cpu]);
			cpumask_set_cpu(cpu, &run->batch);
			if (!--width)
				break;
		}
		for_each_cpu(cpu, &run->batch)
			onekick_launch(ctx, run, cpu);
	}
drain:
	/* Worker callbacks may be returning, but no new requests can appear. */
	flush_workqueue(ctx->send_wq);
	if (prep) {
		for_each_cpu(cpu, &prep->undo) {
			struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);

			if (cpuhp_invoke_callback_range(false, cpu, st, CPUHP_OFFLINE))
				panic("CPUHP ctrlprep: CPU%u PREPARE rollback failed", cpu);
		}
		cpumask_clear(&prep->undo);
	}
	kfree(ctx->stage_rings);
	ctx->stage_rings = NULL;
	ctx->nr_rings = 0;
}

static bool __init onekick_boot(struct boot_ready *ctx, unsigned int max_cpus)
{
	static struct cpumask intended __initdata;
	static nodemask_t checked_nodes __initdata;
	const struct cpumask *primary = cpuhp_get_primary_thread_mask();
	unsigned int bp = get_boot_cpu_id(), left, cpu, first_sibling, inspected = 0;
	struct onekick_run *run;
	const char *why;
	bool handled = false;
	bool direct = elastic_direct_setup();

	if (primary_first_policy && !bulk_prepare_requested)
		pr_info("CPUHP primary first not enabled: need cpuhp.bulk_prepare=1\n");
	if ((numa_seed_requested || target_times_requested) && !bulk_prepare_requested)
		pr_info("CPUHP NUMA seeds/target times not enabled: need cpuhp.bulk_prepare=1\n");
	if (bulk_prepare_requested && !early_prepare_requested)
		return onekick_decline("bulk preparation requires early PREPARE");
	if (early_prepare_requested &&
	    (!direct || !kthread_ahead_requested || !boot_idle_helpers_enabled()))
		return onekick_decline("requires elastic fast setup and admitted idle helpers");
	if (owner_launch_requested)
		pr_info("CPUHP owner request: version=1 owner_launch=1 onekick=%u ctrlprep=%u stageflow=%u kthprio=%u owner_shared=%u creators_requested=%u\n",
			onekick_requested, ctrlprep_requested, stageflow_requested,
			kthprio_requested, owner_shared_requested,
			boot_kthread_creators_requested());
	if (kthread_ahead_requested &&
	    (!owner_launch_requested || !boot_kthread_creators_requested())) {
		pr_info("CPUHP kthread ahead declined: requires owner launch and positive creator pool\n");
		return false;
	}
	if (cpuhp_elastic_requested() && (!kthread_ahead_requested || !owner_launch_requested))
		return onekick_decline("elastic requires owner-driven typed preparation");
	if (!onekick_requested) {
		if (owner_launch_requested)
			onekick_decline("owner launch requires single-kick");
		return false;
	}
	if (owner_launch_requested &&
	    (!ctrlprep_requested || stageflow_requested || kthprio_requested ||
	     boot_ready_policy != BOOT_READY_PREP || !ctx->combined))
		return onekick_decline("owner requires combined prep, ctrlprep=1 and FIFO");
	if (!ctx->pub)
		return onekick_decline("publication policy, discovery or allocation unavailable");
	if (ctx->flow)
		return onekick_decline("rowflow selected");
	if (ctrlprep_requested && stageflow_requested)
		return onekick_decline("ctrlprep requires batched single-kick");
	if (kthprio_requested && (ctrlprep_requested || stageflow_requested))
		return onekick_decline("kthprio requires batched single-kick with BP PREPARE");
	if (!cpuhp_smt_aware() || !topology_is_primary_thread(bp))
		return onekick_decline("unsupported boot CPU or SMT topology");
	why = x86_boot_onekick_blocker();
	if (why)
		return onekick_decline(why);
	left = max_cpus - min(max_cpus, num_online_cpus());
	if (!left)
		return onekick_decline("no secondary CPUs requested");
	run = kzalloc_obj(*run);
	if (!run)
		return onekick_decline("run allocation failed");
	if (ctrlprep_requested) {
		run->prep = kzalloc_obj(*run->prep);
		if (!run->prep) {
			pr_info("CPUHP ctrlprep declined: controller allocation failed\n");
			goto free;
		}
		raw_spin_lock_init(&run->prep->lock);
	}
	if (stageflow_requested) {
		run->flow = kzalloc_obj(*run->flow);
		if (!run->flow) {
			onekick_decline("rolling staging allocation failed");
			goto free;
		}
	}
	if (trace_cpuhp_onekick_enabled() && trace_cpuhp_onekick_step_enabled()) {
		run->samples = kvcalloc(nr_cpu_ids, sizeof(*run->samples), GFP_KERNEL);
		if (!run->samples) {
			onekick_decline("STARTING trace allocation failed");
			goto free;
		}
	}
	cpumask_clear(&intended);
	for_each_cpu_and(cpu, cpu_present_mask, primary) {
		if (cpu == bp)
			continue;
		cpumask_set_cpu(cpu, &intended);
		if (!--left)
			break;
	}
	if (left) {
		for_each_cpu_andnot(cpu, cpu_present_mask, primary) {
			cpumask_set_cpu(cpu, &intended);
			if (!--left)
				break;
		}
	}
	if (direct)
		nodes_clear(checked_nodes);
	for_each_cpu(cpu, &intended) {
		int nid;

		if (!cpu_possible(cpu)) {
			onekick_decline("target CPU not possible");
			goto free;
		}
		nid = cpu_to_node(cpu);
		if (direct && (nid < 0 || nid >= nr_node_ids)) {
			onekick_decline("invalid target NUMA node");
			goto free;
		}
		if ((!direct || !node_isset(nid, checked_nodes)) && try_online_node(nid)) {
			pr_info("CPUHP onekick declined: CPU%u or its node unavailable\n", cpu);
			goto free;
		}
		if (direct)
			node_set(nid, checked_nodes);
		ctx->pub[cpu].child = nr_cpu_ids;
	}
	ctx->pub[bp].child = nr_cpu_ids;
	cpu_maps_update_begin();
	cpus_write_lock();
	if (cpu_hotplug_disabled || num_online_cpus() != 1) {
		onekick_decline("hotplug disabled or not exclusively on the boot CPU");
		goto unlock;
	}
	if (direct && !nodes_subset(checked_nodes, node_online_map)) {
		onekick_decline("target nodes changed before admission");
		goto unlock;
	}
	if (!onekick_callbacks_ok(run))
		goto unlock;
	if (owner_launch_requested && !ctrlprep_callbacks_ok())
		goto unlock;
	for_each_cpu(cpu, &intended) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
		int parent;

		if (!cpu_bootable(cpu) || st->state != CPUHP_OFFLINE || st->fail != CPUHP_INVALID ||
		    cpumask_test_cpu(cpu, &cpus_booted_once_mask)) {
			pr_info("CPUHP onekick declined: CPU%u not fresh/bootable, state=%d fail=%d\n",
				cpu, st->state, st->fail);
			goto unlock;
		}
		if (early_prepare_requested && atomic_read(&st->ap_sync_state) != SYNC_STATE_DEAD) {
			pr_info("CPUHP early prepare: CPU%u is not in AP sync DEAD\n", cpu);
			goto unlock;
		}
		if (owner_launch_requested &&
		    (cpu_to_node(cpu) < 0 || cpu_to_node(cpu) >= nr_node_ids)) {
			onekick_decline("owner target has no valid NUMA shard");
			goto unlock;
		}
		if (direct && !node_isset(cpu_to_node(cpu), checked_nodes)) {
			onekick_decline("target node changed before admission");
			goto unlock;
		}
		if (cpumask_test_cpu(cpu, primary))
			continue;
		parent = topology_get_primary_thread(cpu);
		if (parent < 0 || parent >= nr_cpu_ids || !cpumask_test_cpu(parent, primary) ||
		    (parent != bp && !cpumask_test_cpu(parent, &intended)) ||
		    ctx->pub[parent].child != nr_cpu_ids) {
			pr_info("CPUHP onekick declined: CPU%u invalid or duplicate SMT parent %d\n",
				cpu, parent);
			goto unlock;
		}
		ctx->pub[parent].child = cpu;
	}
#ifdef CONFIG_PROVE_LOCKING
	if (early_prepare_requested && early_drop_cpu != UINT_MAX &&
	    (early_drop_cpu >= nr_cpu_ids || !cpumask_test_cpu(early_drop_cpu, &intended) ||
	     early_drop_cpu == ctx->pub[bp].child)) {
		onekick_decline("early drop test requires a selected non-seed target");
		goto unlock;
	}
#endif
	if (kthprio_requested) {
		if (!boot_kthprio_start()) {
			onekick_decline("kthread queue index unavailable");
			goto unlock;
		}
		run->kthprio = true;
	}
	if (owner_launch_requested) {
		int ret;

		why = x86_boot_owner_blocker();
		if (why) {
			onekick_decline(why);
			goto unlock;
		}
		if (cpu_to_node(bp) < 0 || cpu_to_node(bp) >= nr_node_ids) {
			onekick_decline("boot owner has no valid NUMA shard");
			goto unlock;
		}
		run->owner = owner_alloc(ctx, run, &intended);
		if (!run->owner) {
			onekick_decline("owner allocation failed");
			goto unlock;
		}
		ret = x86_boot_owner_begin();
		if (ret) {
			onekick_decline("architecture owner episode unavailable");
			goto unlock;
		}
		run->owner->arch = true;
		ret = boot_kthread_creators_begin();
		if (ret) {
			onekick_decline("boot kthread creator episode unavailable");
			goto unlock;
		}
		run->owner->creators = true;
		if (bulk_prepare_requested) {
			struct boot_owner *b = run->owner;
			struct smpboot_catalogue *c;
			unsigned int nr_roles;

			if (!b->permanent) {
				onekick_decline("bulk smpboot roles are not boot-static");
				goto unlock;
			}
			c = smpboot_snapshot_catalogue(&nr_roles);
			if (IS_ERR(c)) {
				pr_info("CPUHP bulk catalogue unavailable: %pe\n", c);
				onekick_decline("parallel smpboot catalogue unavailable");
				goto unlock;
			}
			ret = boot_bulk_fork_begin(&intended);
			if (ret) {
				kfree(c);
				pr_info("CPUHP bulk fork inventory unavailable: %d\n", ret);
				onekick_decline("bulk fork inventory unavailable");
				goto unlock;
			}
			b->catalogue = c;
			owner_init_node_seeds(b, &intended, nr_roles);
		}
		WRITE_ONCE(owner_boot_active, true);
		WRITE_ONCE(owner_episode_active, true);
		if (direct) {
			secondary_wave.admitted = smp_boot_stamp();
			pr_info("CPUHP owner fast setup: nodes=%u targets=%u sender_wq=0\n",
				nodes_weight(checked_nodes), cpumask_weight(&intended));
		}
		pr_info("CPUHP owner admitted: version=1 owner_launch=1 owner_shared=%u creators_requested=%u\n",
			cpuhp_owner_shared(), boot_kthread_creators_requested());
	}
	cpumask_set_cpu(bp, &run->full);
	if (run->prep)
		cpuhp_tasks_frozen = 0;
	ctx->pub_hv = run->hv;
	WRITE_ONCE(one_run, run);
	first_sibling = ctx->pub[bp].child;
	if (first_sibling < nr_cpu_ids) {
		/* First SMT activation changes live mitigations outside the CPU writer. */
		cpumask_set_cpu(first_sibling, &run->eligible);
		onekick_epoch(ctx, run, &intended);
		cpus_write_unlock();
		arch_smt_update();
		cpus_write_lock();
		if (!cpumask_test_cpu(first_sibling, &run->full)) {
			if (run->owner && run->owner->preseed_only)
				owner_ahead_stop(run->owner, &intended);
			goto finish;
		}
		if (run->owner && run->owner->early_prepare && !ctrlprep_callbacks_ok()) {
			owner_ahead_stop(run->owner, &intended);
			pr_warn("CPUHP early prepare: unsupported PREPARE callback after SMT gate; closing epoch\n");
			goto finish;
		}
		if (run->owner && run->owner->permanent &&
		    run->owner->catalogue_generation != smpboot_elastic_generation()) {
			if (run->owner->catalogue) {
				owner_ahead_stop(run->owner, &intended);
				pr_info("CPUHP bulk prepare: catalogue changed at SMT gate; closing episode\n");
				goto finish;
			}
			elastic_reset_catalogue(run->owner, &intended);
			if (!run->owner->early_prepare && !ctrlprep_callbacks_ok()) {
				pr_warn("CPUHP elastic: new unsupported PREPARE provider; closing epoch\n");
				goto finish;
			}
		}
	}
	cpumask_and(&run->eligible, primary, &intended);
	if (direct && first_sibling < nr_cpu_ids)
		secondary_wave.main_release = smp_boot_stamp();
	onekick_epoch(ctx, run, &intended);
	if (direct && first_sibling < nr_cpu_ids) {
		secondary_wave.drained = smp_boot_stamp();
		secondary_wave.first_kick = READ_ONCE(run->owner->first_kick);
		secondary_wave.first_full = READ_ONCE(run->owner->first_full);
		if (cpumask_subset(&intended, &run->full))
			secondary_wave.targets = cpumask_weight(&intended);
	}
finish:
	if (run->kthprio)
		boot_kthprio_stop();
	if (run->owner) {
		if (run->owner->early_prepare)
			owner_close_early_targets(run->owner, &intended);
		owner_finish(run->owner, &intended);
		boot_kthread_creators_end();
		run->owner->creators = false;
		if (run->owner->catalogue) {
			owner_finish_bulk(run->owner, &intended);
			boot_bulk_fork_end();
		}
		x86_boot_owner_end();
		run->owner->arch = false;
		WRITE_ONCE(owner_episode_active, false);
	}
	relay_boot_cohort_published(&intended);
	page_alloc_boot_cohort_done();
	sched_finish_onekick();
	cpumask_andnot(&run->blocked, &intended, &run->full);
	if (run->owner && !cpumask_empty(&run->blocked))
		WRITE_ONCE(owner_boot_active, false);
	cpus_write_unlock();
	for_each_cpu(cpu, &run->blocked) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
		struct x86_pub_target *p = &ctx->pub[cpu];
		struct boot_owner *b = run->owner;
		int result = st->result;

		inspected++;
		if (b && owner_early_target(b, &b->targets[cpu]) && !b->targets[cpu].kicked)
			result = b->targets[cpu].result;
		onekick_event(cpu, ONE_INSPECT, result ?: -EHOSTDOWN);
		if (cpu_online(cpu) && _cpu_down(cpu, 0, CPUHP_OFFLINE))
			panic("CPUHP onekick: CPU%u could not roll back", cpu);
		kfree(p->hv_input);
		vfree(p->hv_assist);
	}
	arch_smt_update();
	cpus_write_lock();
	pr_info("CPUHP onekick: intended=%u kicked=%u full=%u failed=%u inspected=%u\n",
		cpumask_weight(&intended), run->sent, cpumask_weight(&run->full) - 1,
		cpumask_weight(&run->blocked), inspected);
	pr_info("CPUHP onekick assets: caps=%u inputs=%u assists=%u mapped=%u enabled=%u\n",
		cpumask_weight(&run->caps), cpumask_weight(&run->inputs),
		cpumask_weight(&run->assists), cpumask_weight(&run->mapped),
		cpumask_weight(&run->enabled));
	pr_info("CPUHP onekick stimer: admitted=%u registered=%u\n",
		run->stimer, cpumask_weight(&run->stimer_registered));
	if (run->prep && !run->owner) {
		struct ctrlprep *p = run->prep;

		pr_info("CPUHP ctrlprep: started=%u prepared=%u remote=%u peak=%u failed=%u\n",
			p->started, p->prepared, p->remote, p->peak, p->failed);
	}
	if (run->flow) {
		struct stageflow *f = run->flow;

		pr_info("CPUHP stageflow: posted=%u picked=%u remote=%u peak=%u max_posts=%u\n",
			f->posted, f->picked, f->remote, f->peak, f->max_posts);
	}
	WRITE_ONCE(one_run, NULL);
	handled = true;
unlock:
	if (run->owner && run->owner->creators)
		boot_kthread_creators_end();
	if (run->owner && run->owner->arch)
		x86_boot_owner_end();
	cpus_write_unlock();
	cpu_maps_update_done();
free:
	if (!handled)
		owner_early_decline("single-kick owner admission failed");
	owner_free(run->owner);
	kfree(run->prep);
	kfree(run->flow);
	kvfree(run->samples);
	kfree(run);
	return handled;
}

static bool __init cpuhp_ready_boot(unsigned int max_cpus)
{
	struct boot_ready ctx = { .owner = nr_cpu_ids };
	static struct cpumask mask __initdata, waiting __initdata;
	unsigned int cpu, left;
	bool handled = true;
	bool direct = elastic_direct_setup();

	if (!boot_ready_policy)
		return onekick_decline("ready preparation not selected");
	if (!cpumask_equal(current->cpus_ptr, cpumask_of(get_boot_cpu_id()))) {
		pr_info("CPUHP ready: coordinator not pinned; using stock bring-up\n");
		return onekick_decline("coordinator not pinned");
	}
#ifdef CONFIG_HOTPLUG_SMT
	if (cpu_smt_control != CPU_SMT_ENABLED && cpu_smt_control != CPU_SMT_NOT_SUPPORTED) {
		pr_info("CPUHP ready: restricted SMT policy; using stock bring-up\n");
		return onekick_decline("restricted SMT policy");
	}
#endif
	if (boot_ready_policy >= BOOT_READY_SEND) {
		if (!x86_boot_has_parallel_senders()) {
			pr_info("CPUHP ready: unsupported native kick transport; using stock bring-up\n");
			return onekick_decline("unsupported native kick transport");
		}
		ctx.tx = kcalloc(nr_cpu_ids, sizeof(*ctx.tx), GFP_KERNEL);
		if (!ctx.tx)
			return onekick_decline("native send allocation failed");
		/* Elastic owners dispatch via their bound CPUHP task, never this workqueue. */
		if (!direct) {
			ctx.send_wq = alloc_workqueue("cpuhp_send", WQ_PERCPU, 1);
			if (!ctx.send_wq) {
				kfree(ctx.tx);
				return onekick_decline("sender workqueue allocation failed");
			}
		}
	}
	if (boot_ready_policy >= BOOT_READY_STAGE) {
		ctx.group = ctx.small;
		ctx.capacity = BOOT_READY_BURST;
		ctx.combined = combined_requested && pipeline_requested &&
			boot_ready_policy == BOOT_READY_PREP && x86_boot_can_pipeline();
		if (ctx.combined && direct) {
			ctx.capacity = nr_cpu_ids;
		} else if (ctx.combined) {
			ctx.group = kcalloc(nr_cpu_ids, sizeof(*ctx.group), GFP_KERNEL);
			if (!ctx.group) {
				pr_warn("CPUHP combined: group allocation failed; retaining pipeline\n");
				ctx.combined = false;
				ctx.group = ctx.small;
			} else {
				ctx.capacity = nr_cpu_ids;
			}
		}
		ctx.stages = kcalloc(ctx.capacity, sizeof(*ctx.stages), GFP_KERNEL);
		if (!ctx.stages) {
			if (ctx.group != ctx.small)
				kfree(ctx.group);
			if (ctx.send_wq)
				destroy_workqueue(ctx.send_wq);
			kfree(ctx.tx);
			return onekick_decline("private stage allocation failed");
		}
		ctx.cursor = get_boot_cpu_id();
	}
	init_completion(&ctx.done);
	if (boot_ready_policy == BOOT_READY_PREP) {
		if (!ctx.combined)
			finish_alloc();
		else {
			pr_info("CPUHP combined: group callback protocol; using combined events\n");
			if (trace_cpuhp_combined_enabled() && trace_cpuhp_combined_prefix_enabled()) {
				ctx.prefix_samples = kvcalloc(nr_cpu_ids, sizeof(*ctx.prefix_samples),
							      GFP_KERNEL);
				if (!ctx.prefix_samples)
					pr_warn("CPUHP combined: no STARTING sample storage\n");
			}
		}
		x86_boot_discovery_begin();
		if (ctx.combined && pub_requested && x86_boot_id_active && x86_boot_can_pubflow())
			ctx.pub = kvcalloc(nr_cpu_ids, sizeof(*ctx.pub), GFP_KERNEL);
		if (ctx.pub && row_requested && IS_ENABLED(CONFIG_SOFTLOCKUP_DETECTOR)) {
			ctx.group_end = kcalloc(nr_cpu_ids + 1, sizeof(*ctx.group_end), GFP_KERNEL);
			ctx.flow = !!ctx.group_end;
		}
		if (pipeline_requested && x86_boot_can_pipeline())
			WRITE_ONCE(cpuhp_boot_pipeline, true);
		else if (pipeline_requested)
			pr_info("CPUHP pipeline: unsupported native setup; retaining prep\n");
	}
	kthread_init_work(&ctx.work, boot_ready_finish);
	handled = onekick_boot(&ctx, max_cpus);
	if (handled || owner_launch_requested || kthread_ahead_requested ||
	    cpuhp_elastic_requested() || early_prepare_requested || bulk_prepare_requested) {
		if (!handled)
			pr_info("CPUHP owner: version=1 admitted=0; using ordinary bring-up\n");
		WRITE_ONCE(cpuhp_boot_pipeline, false);
		kvfree(ctx.pub);
		kvfree(ctx.prefix_samples);
		if (ctx.group != ctx.small)
			kfree(ctx.group);
		kfree(ctx.group_end);
		goto free_workers;
	}
	handled = true;
	if (ctx.combined && cpuhp_smt_aware() && x86_boot_can_mix_threads() &&
	    topology_is_primary_thread(get_boot_cpu_id())) {
		const struct cpumask *primary = cpuhp_get_primary_thread_mask();
		bool ok = true;

		/* Match the stock maxcpus selection even though execution order differs. */
		left = max_cpus - min(max_cpus, num_online_cpus());
		cpumask_clear(&mask);
		for_each_cpu_and(cpu, cpu_present_mask, primary) {
			if (!left)
				break;
			if (cpu_online(cpu))
				continue;
			cpumask_set_cpu(cpu, &mask);
			left--;
		}
		for_each_cpu_andnot(cpu, cpu_present_mask, primary) {
			int parent;

			if (!left)
				break;
			if (cpu_online(cpu))
				continue;
			parent = topology_get_primary_thread(cpu);
			if (parent < 0 || parent >= nr_cpu_ids || parent == cpu ||
			    !cpumask_test_cpu(parent, primary) ||
			    !(cpu_online(parent) || cpumask_test_cpu(parent, &mask))) {
				ok = false;
				break;
			}
			per_cpu(cpuhp_state, cpu).boot_parent_plus_one = parent + 1;
			cpumask_set_cpu(cpu, &mask);
			left--;
		}
		if (ok) {
			ctx.waiting = &waiting;
			boot_ready_mask(&ctx, &mask, nr_cpu_ids);
			goto done;
		}
		for_each_possible_cpu(cpu)
			per_cpu(cpuhp_state, cpu).boot_parent_plus_one = 0;
		pr_info("CPUHP combined: ambiguous SMT topology; retaining SMT rounds\n");
	}
	if (cpuhp_smt_aware()) {
		cpumask_and(&mask, cpu_present_mask, cpuhp_get_primary_thread_mask());
		if (!boot_ready_mask(&ctx, &mask, max_cpus)) {
			pr_err("CPUHP ready: incomplete primary mask; not kicking SMT siblings\n");
			goto done;
		}
		if (num_online_cpus() < max_cpus) {
			cpumask_andnot(&mask, cpu_present_mask, cpuhp_get_primary_thread_mask());
			boot_ready_mask(&ctx, &mask, max_cpus - num_online_cpus());
		}
	} else {
		boot_ready_mask(&ctx, cpu_present_mask, max_cpus);
	}
done:
	WRITE_ONCE(cpuhp_boot_pipeline, false);
	if (ctx.flow) {
		pr_info("CPUHP rowflow: targets=%u skipped=%u local=%u guarded=%u quantum=%u checks=%u max_posts=%u early_online=%u helper_jobs=%u early_helpers=%u native_checks=%u native_services=%u\n",
			ctx.wd[0] + ctx.wd[1] + ctx.wd[2], ctx.wd[0], ctx.wd[1], ctx.wd[2],
			BOOT_READY_BURST, ctx.checks, ctx.max_posts, ctx.early_online,
			ctx.jobs, ctx.early_jobs, ctx.native_checks, ctx.native_services);
		kfree(ctx.group_end);
	} else if (row_requested) {
		pr_info("CPUHP rowflow: unavailable; retaining existing policy\n");
	}
	if (ctx.pub) {
		unsigned int inputs = 0, assists = 0, mapped = 0, enabled = 0;
		unsigned int free_inputs = 0, free_assists = 0;

		pr_info("CPUHP publication: groups=%u targets=%u caps=%u vps=%u\n",
			ctx.pub_groups, ctx.pub_targets, ctx.pub_caps, ctx.pub_vps);
		for_each_possible_cpu(cpu) {
			struct x86_pub_target *p = &ctx.pub[cpu];

			/* Pointers consumed by Hyper-V were cleared at ownership transfer. */
			inputs += p->made_input;
			assists += p->made_assist;
			mapped += p->hv_mapped;
			enabled += p->hv_done;
			free_inputs += !!p->hv_input;
			free_assists += !!p->hv_assist;
			kfree(p->hv_input);
			vfree(p->hv_assist);
		}
		kvfree(ctx.pub);
		pr_info("CPUHP publication assets: inputs=%u assists=%u mapped=%u enabled=%u free_inputs=%u free_assists=%u\n",
			inputs, assists, mapped, enabled, free_inputs, free_assists);
	} else if (pub_requested) {
		pr_info("CPUHP publication: unavailable; retaining existing policy\n");
	}
	if (ctx.combined) {
		pr_info("CPUHP combined: grouped=%u checked_siblings=%u max_stages=%u per_core=%u\n",
			ctx.row_targets, ctx.sibling_checks, ctx.max_stages, !!ctx.waiting);
		for_each_possible_cpu(cpu)
			per_cpu(cpuhp_state, cpu).boot_parent_plus_one = 0;
		kvfree(ctx.prefix_samples);
		kfree(ctx.group);
	}
free_workers:
	if (ctx.worker)
		kthread_destroy_worker(ctx.worker);
	if (ctx.send_wq)
		destroy_workqueue(ctx.send_wq);
	if (boot_ready_policy == BOOT_READY_PREP)
		x86_boot_discovery_end();
	kfree(ctx.stages);
	kfree(ctx.tx);
	return handled;
}
#else
static inline bool cpuhp_ready_boot(unsigned int max_cpus) { return false; }
static inline bool onekick_decline(const char *why) { return false; }
#endif

/*
 * On architectures which have enabled parallel bringup this invokes all BP
 * prepare states for each of the to be onlined APs first. The last state
 * sends the startup IPI to the APs. The APs proceed through the low level
 * bringup code in parallel and then wait for the control CPU to release
 * them one by one for the final onlining procedure.
 *
 * This avoids waiting for each AP to respond to the startup IPI in
 * CPUHP_BRINGUP_CPU.
 */
static bool __init cpuhp_bringup_cpus_parallel(unsigned int ncpus)
{
	const struct cpumask *mask = cpu_present_mask;

	if (__cpuhp_parallel_bringup)
		__cpuhp_parallel_bringup = arch_cpuhp_init_parallel_bringup();
	if (!__cpuhp_parallel_bringup)
		return onekick_decline("parallel bringup disabled or unavailable");
	if (cpuhp_ready_boot(ncpus))
		return true;

	boot_idle_fallback();
	if (cpuhp_smt_aware()) {
		const struct cpumask *pmask = cpuhp_get_primary_thread_mask();
		static struct cpumask tmp_mask __initdata;

		/*
		 * X86 requires to prevent that SMT siblings stopped while
		 * the primary thread does a microcode update for various
		 * reasons. Bring the primary threads up first.
		 */
		cpumask_and(&tmp_mask, mask, pmask);
		cpuhp_bringup_mask(&tmp_mask, ncpus, CPUHP_BP_KICK_AP);
		cpuhp_bringup_mask(&tmp_mask, ncpus, CPUHP_ONLINE);
		/* Account for the online CPUs */
		ncpus -= num_online_cpus();
		if (!ncpus)
			return true;
		/* Create the mask for secondary CPUs */
		cpumask_andnot(&tmp_mask, mask, pmask);
		mask = &tmp_mask;
	}

	/* Bring the not-yet started CPUs up */
	cpuhp_bringup_mask(mask, ncpus, CPUHP_BP_KICK_AP);
	cpuhp_bringup_mask(mask, ncpus, CPUHP_ONLINE);
	return true;
}
#else
static inline bool cpuhp_bringup_cpus_parallel(unsigned int ncpus) { return false; }
#endif /* CONFIG_HOTPLUG_PARALLEL */

void __init bringup_nonboot_cpus(unsigned int max_cpus)
{
	if (!max_cpus)
		return;

	/* Try parallel bringup optimization if enabled */
	if (cpuhp_bringup_cpus_parallel(max_cpus))
		return;

	boot_idle_fallback();
	/* Full per CPU serialized bringup */
	cpuhp_bringup_mask(cpu_present_mask, max_cpus, CPUHP_ONLINE);
}

#ifdef CONFIG_PM_SLEEP_SMP
static cpumask_var_t frozen_cpus;

int freeze_secondary_cpus(int primary)
{
	int cpu, error = 0;

	cpu_maps_update_begin();
	if (primary == -1) {
		primary = cpumask_first(cpu_online_mask);
		if (!housekeeping_cpu(primary, HK_TYPE_TIMER))
			primary = housekeeping_any_cpu(HK_TYPE_TIMER);
	} else {
		if (!cpu_online(primary))
			primary = cpumask_first(cpu_online_mask);
	}

	/*
	 * We take down all of the non-boot CPUs in one shot to avoid races
	 * with the userspace trying to use the CPU hotplug at the same time
	 */
	cpumask_clear(frozen_cpus);

	pr_info("Disabling non-boot CPUs ...\n");
	for (cpu = nr_cpu_ids - 1; cpu >= 0; cpu--) {
		if (!cpu_online(cpu) || cpu == primary)
			continue;

		if (pm_wakeup_pending()) {
			pr_info("Wakeup pending. Abort CPU freeze\n");
			error = -EBUSY;
			break;
		}

		trace_suspend_resume(TPS("CPU_OFF"), cpu, true);
		error = _cpu_down(cpu, 1, CPUHP_OFFLINE);
		trace_suspend_resume(TPS("CPU_OFF"), cpu, false);
		if (!error)
			cpumask_set_cpu(cpu, frozen_cpus);
		else {
			pr_err("Error taking CPU%d down: %d\n", cpu, error);
			break;
		}
	}

	if (!error)
		BUG_ON(num_online_cpus() > 1);
	else
		pr_err("Non-boot CPUs are not disabled\n");

	/*
	 * Make sure the CPUs won't be enabled by someone else. We need to do
	 * this even in case of failure as all freeze_secondary_cpus() users are
	 * supposed to do thaw_secondary_cpus() on the failure path.
	 */
	cpu_hotplug_disabled++;

	cpu_maps_update_done();
	return error;
}

void __weak arch_thaw_secondary_cpus_begin(void)
{
}

void __weak arch_thaw_secondary_cpus_end(void)
{
}

void thaw_secondary_cpus(void)
{
	int cpu, error;

	/* Allow everyone to use the CPU hotplug again */
	cpu_maps_update_begin();
	__cpu_hotplug_enable();
	if (cpumask_empty(frozen_cpus))
		goto out;

	pr_info("Enabling non-boot CPUs ...\n");

	arch_thaw_secondary_cpus_begin();

	for_each_cpu(cpu, frozen_cpus) {
		trace_suspend_resume(TPS("CPU_ON"), cpu, true);
		error = _cpu_up(cpu, 1, CPUHP_ONLINE);
		trace_suspend_resume(TPS("CPU_ON"), cpu, false);
		if (!error) {
			pr_info("CPU%d is up\n", cpu);
			continue;
		}
		pr_warn("Error taking CPU%d up: %d\n", cpu, error);
	}

	arch_thaw_secondary_cpus_end();

	cpumask_clear(frozen_cpus);
out:
	cpu_maps_update_done();
}

static int __init alloc_frozen_cpus(void)
{
	if (!alloc_cpumask_var(&frozen_cpus, GFP_KERNEL|__GFP_ZERO))
		return -ENOMEM;
	return 0;
}
core_initcall(alloc_frozen_cpus);

/*
 * When callbacks for CPU hotplug notifications are being executed, we must
 * ensure that the state of the system with respect to the tasks being frozen
 * or not, as reported by the notification, remains unchanged *throughout the
 * duration* of the execution of the callbacks.
 * Hence we need to prevent the freezer from racing with regular CPU hotplug.
 *
 * This synchronization is implemented by mutually excluding regular CPU
 * hotplug and Suspend/Hibernate call paths by hooking onto the Suspend/
 * Hibernate notifications.
 */
static int
cpu_hotplug_pm_callback(struct notifier_block *nb,
			unsigned long action, void *ptr)
{
	switch (action) {

	case PM_SUSPEND_PREPARE:
	case PM_HIBERNATION_PREPARE:
		cpu_hotplug_disable();
		break;

	case PM_POST_SUSPEND:
	case PM_POST_HIBERNATION:
		cpu_hotplug_enable();
		break;

	default:
		return NOTIFY_DONE;
	}

	return NOTIFY_OK;
}


static int __init cpu_hotplug_pm_sync_init(void)
{
	/*
	 * cpu_hotplug_pm_callback has higher priority than x86
	 * bsp_pm_callback which depends on cpu_hotplug_pm_callback
	 * to disable cpu hotplug to avoid cpu hotplug race.
	 */
	pm_notifier(cpu_hotplug_pm_callback, 0);
	return 0;
}
core_initcall(cpu_hotplug_pm_sync_init);

#endif /* CONFIG_PM_SLEEP_SMP */

int __boot_cpu_id;

#endif /* CONFIG_SMP */

/* Boot processor state steps */
static struct cpuhp_step cpuhp_hp_states[] = {
	[CPUHP_OFFLINE] = {
		.name			= "offline",
		.startup.single		= NULL,
		.teardown.single	= NULL,
	},
#ifdef CONFIG_SMP
	[CPUHP_CREATE_THREADS]= {
		.name			= "threads:prepare",
		.bulk			= CPUHP_BULK_PREP_HELPER,
		.startup.single		= smpboot_create_threads,
		.teardown.single	= NULL,
		.cant_stop		= true,
	},
	[CPUHP_RANDOM_PREPARE] = {
		.name			= "random:prepare",
		.bulk			= CPUHP_BULK_PREP_HELPER,
		.startup.single		= random_prepare_cpu,
		.teardown.single	= NULL,
	},
	[CPUHP_WORKQUEUE_PREP] = {
		.name			= "workqueue:prepare",
		.bulk			= CPUHP_BULK_PREP_HELPER,
		.startup.single		= workqueue_prepare_cpu,
		.teardown.single	= NULL,
	},
	[CPUHP_HRTIMERS_PREPARE] = {
		.name			= "hrtimers:prepare",
		.bulk			= CPUHP_BULK_PREP_HELPER,
		.startup.single		= hrtimers_prepare_cpu,
		.teardown.single	= NULL,
	},
	[CPUHP_SMPCFD_PREPARE] = {
		.name			= "smpcfd:prepare",
		.bulk			= CPUHP_BULK_PREP_HELPER,
		.startup.single		= smpcfd_prepare_cpu,
		.teardown.single	= smpcfd_dead_cpu,
	},
	[CPUHP_RELAY_PREPARE] = {
		.name			= "relay:prepare",
		.bulk			= CPUHP_BULK_PREP_HELPER,
		.startup.single		= relay_prepare_cpu,
		.teardown.single	= NULL,
	},
	[CPUHP_RCUTREE_PREP] = {
		.name			= "RCU/tree:prepare",
		.bulk			= CPUHP_BULK_PREP_HELPER,
		.startup.single		= rcutree_prepare_cpu,
		.teardown.single	= rcutree_dead_cpu,
	},
	/*
	 * On the tear-down path, timers_dead_cpu() must be invoked
	 * before blk_mq_queue_reinit_notify() from notify_dead(),
	 * otherwise a RCU stall occurs.
	 */
	[CPUHP_TIMERS_PREPARE] = {
		.name			= "timers:prepare",
		.bulk			= CPUHP_BULK_PREP_HELPER,
		.startup.single		= timers_prepare_cpu,
		.teardown.single	= timers_dead_cpu,
	},

#ifdef CONFIG_HOTPLUG_SPLIT_STARTUP
	/*
	 * Kicks the AP alive. AP will wait in cpuhp_ap_sync_alive() until
	 * the next step will release it.
	 */
	[CPUHP_BP_KICK_AP] = {
		.name			= "cpu:kick_ap",
		.startup.single		= cpuhp_kick_ap_alive,
	},

	/*
	 * Waits for the AP to reach cpuhp_ap_sync_alive() and then
	 * releases it for the complete bringup.
	 */
	[CPUHP_BRINGUP_CPU] = {
		.name			= "cpu:bringup",
		.startup.single		= cpuhp_bringup_ap,
		.teardown.single	= finish_cpu,
		.cant_stop		= true,
	},
#else
	/*
	 * All-in-one CPU bringup state which includes the kick alive.
	 */
	[CPUHP_BRINGUP_CPU] = {
		.name			= "cpu:bringup",
		.startup.single		= bringup_cpu,
		.teardown.single	= finish_cpu,
		.cant_stop		= true,
	},
#endif
	/* Final state before CPU kills itself */
	[CPUHP_AP_IDLE_DEAD] = {
		.name			= "idle:dead",
	},
	/*
	 * Last state before CPU enters the idle loop to die. Transient state
	 * for synchronization.
	 */
	[CPUHP_AP_OFFLINE] = {
		.name			= "ap:offline",
		.cant_stop		= true,
	},
	/* First state is scheduler control. Interrupts are disabled */
	[CPUHP_AP_SCHED_STARTING] = {
		.name			= "sched:starting",
#ifdef CONFIG_HOTPLUG_PARALLEL
		.bulk			= CPUHP_BULK_START_LOCAL,
		.commit_prefix		= sched_commit_starting_prefix,
#endif
		.startup.single		= sched_cpu_starting,
		.teardown.single	= sched_cpu_dying,
	},
	[CPUHP_AP_RCUTREE_DYING] = {
		.name			= "RCU/tree:dying",
		.startup.single		= NULL,
		.teardown.single	= rcutree_dying_cpu,
	},
	[CPUHP_AP_SMPCFD_DYING] = {
		.name			= "smpcfd:dying",
		.startup.single		= NULL,
		.teardown.single	= smpcfd_dying_cpu,
	},
	[CPUHP_AP_HRTIMERS_DYING] = {
		.name			= "hrtimers:dying",
#ifdef CONFIG_HOTPLUG_PARALLEL
		.bulk			= CPUHP_BULK_START_LOCAL,
		.commit_prefix		= hrtimers_commit_starting_prefix,
#endif
		.startup.single		= hrtimers_cpu_starting,
		.teardown.single	= hrtimers_cpu_dying,
	},
	[CPUHP_AP_TICK_DYING] = {
		.name			= "tick:dying",
		.startup.single		= NULL,
		.teardown.single	= tick_cpu_dying,
	},
	/* Entry state on starting. Interrupts enabled from here on. Transient
	 * state for synchronsization */
	[CPUHP_AP_ONLINE] = {
		.name			= "ap:online",
	},
	/*
	 * Handled on control processor until the plugged processor manages
	 * this itself.
	 */
	[CPUHP_TEARDOWN_CPU] = {
		.name			= "cpu:teardown",
		.startup.single		= NULL,
		.teardown.single	= takedown_cpu,
		.cant_stop		= true,
	},

	[CPUHP_AP_SCHED_WAIT_EMPTY] = {
		.name			= "sched:waitempty",
		.startup.single		= NULL,
		.teardown.single	= sched_cpu_wait_empty,
	},

	/* Handle smpboot threads park/unpark */
	[CPUHP_AP_SMPBOOT_THREADS] = {
		.name			= "smpboot/threads:online",
		.bulk			= CPUHP_BULK_PARALLEL,
		.startup.single		= smpboot_unpark_threads,
		.teardown.single	= smpboot_park_threads,
	},
	[CPUHP_AP_IRQ_AFFINITY_ONLINE] = {
		.name			= "irq/affinity:online",
		.bulk			= CPUHP_BULK_ORDERED,
		.startup.single		= irq_affinity_online_cpu,
		.teardown.single	= NULL,
	},
	[CPUHP_AP_PERF_ONLINE] = {
		.name			= "perf:online",
		.bulk			= CPUHP_BULK_PARALLEL,
		.startup.single		= perf_event_init_cpu,
		.teardown.single	= perf_event_exit_cpu,
	},
	[CPUHP_AP_WATCHDOG_ONLINE] = {
		.name			= "lockup_detector:online",
		.bulk			= CPUHP_BULK_ORDERED,
		.startup.single		= lockup_detector_online_cpu,
		.teardown.single	= lockup_detector_offline_cpu,
	},
	[CPUHP_AP_WORKQUEUE_ONLINE] = {
		.name			= "workqueue:online",
		.bulk			= CPUHP_BULK_ORDERED,
		.startup.single		= workqueue_online_cpu,
		.teardown.single	= workqueue_offline_cpu,
	},
	[CPUHP_AP_RANDOM_ONLINE] = {
		.name			= "random:online",
		.bulk			= CPUHP_BULK_PARALLEL,
		.startup.single		= random_online_cpu,
		.teardown.single	= NULL,
	},
	[CPUHP_AP_RCUTREE_ONLINE] = {
		.name			= "RCU/tree:online",
		.bulk			= CPUHP_BULK_PARALLEL,
		.startup.single		= rcutree_online_cpu,
		.teardown.single	= rcutree_offline_cpu,
	},
#endif
	/*
	 * The dynamically registered state space is here
	 */

#ifdef CONFIG_SMP
	/* Last state is scheduler control setting the cpu active */
	[CPUHP_AP_ACTIVE] = {
		.name			= "sched:active",
		.bulk			= CPUHP_BULK_ORDERED,
		.startup.single		= sched_cpu_activate,
		.teardown.single	= sched_cpu_deactivate,
	},
#endif

	/* CPU is fully up and running. */
	[CPUHP_ONLINE] = {
		.name			= "online",
		.startup.single		= NULL,
		.teardown.single	= NULL,
	},
};

/* Sanity check for callbacks */
static int cpuhp_cb_check(enum cpuhp_state state)
{
	if (state <= CPUHP_OFFLINE || state >= CPUHP_ONLINE)
		return -EINVAL;
	return 0;
}

/*
 * Returns a free for dynamic slot assignment of the Online state. The states
 * are protected by the cpuhp_slot_states mutex and an empty slot is identified
 * by having no name assigned.
 */
static int cpuhp_reserve_state(enum cpuhp_state state)
{
	enum cpuhp_state i, end;
	struct cpuhp_step *step;

	switch (state) {
	case CPUHP_AP_ONLINE_DYN:
		step = cpuhp_hp_states + CPUHP_AP_ONLINE_DYN;
		end = CPUHP_AP_ONLINE_DYN_END;
		break;
	case CPUHP_BP_PREPARE_DYN:
		step = cpuhp_hp_states + CPUHP_BP_PREPARE_DYN;
		end = CPUHP_BP_PREPARE_DYN_END;
		break;
	default:
		return -EINVAL;
	}

	for (i = state; i <= end; i++, step++) {
		if (!step->name)
			return i;
	}
	WARN(1, "No more dynamic states available for CPU hotplug\n");
	return -ENOSPC;
}

static int cpuhp_store_callbacks(enum cpuhp_state state, const char *name,
				 int (*startup)(unsigned int cpu),
				 int (*teardown)(unsigned int cpu),
				 bool multi_instance)
{
	/* (Un)Install the callbacks for further cpu hotplug operations */
	struct cpuhp_step *sp;
	int ret = 0;

	/*
	 * If name is NULL, then the state gets removed.
	 *
	 * CPUHP_AP_ONLINE_DYN and CPUHP_BP_PREPARE_DYN are handed out on
	 * the first allocation from these dynamic ranges, so the removal
	 * would trigger a new allocation and clear the wrong (already
	 * empty) state, leaving the callbacks of the to be cleared state
	 * dangling, which causes wreckage on the next hotplug operation.
	 */
	if (name && (state == CPUHP_AP_ONLINE_DYN ||
		     state == CPUHP_BP_PREPARE_DYN)) {
		ret = cpuhp_reserve_state(state);
		if (ret < 0)
			return ret;
		state = ret;
	}
	sp = cpuhp_get_step(state);
	if (name && sp->name)
		return -EBUSY;

	sp->startup.single = startup;
	sp->teardown.single = teardown;
	sp->name = name;
	sp->multi_instance = multi_instance;
	sp->bulk = CPUHP_BULK_UNREVIEWED;
	sp->commit_prefix = NULL;
	INIT_HLIST_HEAD(&sp->list);
	return ret;
}

static void *cpuhp_get_teardown_cb(enum cpuhp_state state)
{
	return cpuhp_get_step(state)->teardown.single;
}

/*
 * Call the startup/teardown function for a step either on the AP or
 * on the current CPU.
 */
static int cpuhp_issue_call(int cpu, enum cpuhp_state state, bool bringup,
			    struct hlist_node *node)
{
	struct cpuhp_step *sp = cpuhp_get_step(state);
	int ret;

	/*
	 * If there's nothing to do, we done.
	 * Relies on the union for multi_instance.
	 */
	if (cpuhp_step_empty(bringup, sp))
		return 0;
	/*
	 * The non AP bound callbacks can fail on bringup. On teardown
	 * e.g. module removal we crash for now.
	 */
#ifdef CONFIG_SMP
	if (cpuhp_is_ap_state(state))
		ret = cpuhp_invoke_ap_callback(cpu, state, bringup, node);
	else
		ret = cpuhp_invoke_callback(cpu, state, bringup, node, NULL);
#else
	if (cpuhp_is_atomic_state(state)) {
		guard(irqsave)();
		ret = cpuhp_invoke_callback(cpu, state, bringup, node, NULL);
		/* STARTING/DYING must not fail! */
		WARN_ON_ONCE(ret);
	} else {
		ret = cpuhp_invoke_callback(cpu, state, bringup, node, NULL);
	}
#endif
	BUG_ON(ret && !bringup);
	return ret;
}

/*
 * Called from __cpuhp_setup_state on a recoverable failure.
 *
 * Note: The teardown callbacks for rollback are not allowed to fail!
 */
static void cpuhp_rollback_install(int failedcpu, enum cpuhp_state state,
				   struct hlist_node *node)
{
	int cpu;

	/* Roll back the already executed steps on the other cpus */
	for_each_present_cpu(cpu) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
		int cpustate = st->state;

		if (cpu >= failedcpu)
			break;

		/* Did we invoke the startup call on that cpu ? */
		if (cpustate >= state)
			cpuhp_issue_call(cpu, state, false, node);
	}
}

#ifdef CONFIG_SMP
/* Return the next online CPU after @cpu which has reached @state */
static int cpuhp_next_cpu(int cpu, enum cpuhp_state state)
{
	while ((cpu = cpumask_next(cpu, cpu_online_mask)) < nr_cpu_ids) {
		if (per_cpu_ptr(&cpuhp_state, cpu)->state >= state)
			break;
	}
	return cpu;
}

#define for_each_cpuhp_cpu(cpu, state)					\
	for ((cpu) = cpuhp_next_cpu(-1, (state)); (cpu) < nr_cpu_ids;	\
	     (cpu) = cpuhp_next_cpu((cpu), (state)))

/*
 * The startup callback of @state can be invoked in parallel if more than
 * one CPU has reached @state and all of them have their hotplug thread.
 */
static bool cpuhp_can_invoke_parallel(enum cpuhp_state state)
{
	unsigned int nr = 0;
	int cpu;

	for_each_cpuhp_cpu(cpu, state) {
		if (!per_cpu_ptr(&cpuhp_state, cpu)->thread)
			return false;
		nr++;
	}
	return nr > 1;
}

/*
 * Invoke the startup callback of @state in the hotplug threads of all CPUs
 * which have reached @state, with up to @max_active of them in flight. The
 * callbacks are started and reaped in CPU order. Once one is found to have
 * failed, no further ones are started and the CPUs on which the callback
 * succeeded are torn down again. Returns the error of the lowest numbered
 * CPU which failed.
 *
 * The state is single-instance, so there is no partial rollback on the
 * AP and st->result keeps the result of the startup callback.
 */
static int cpuhp_invoke_parallel(enum cpuhp_state state,
				 unsigned int max_active)
{
	int cpu, wait_cpu, last_cpu = -1, ret = 0, err;
	unsigned int active = 0;
	struct cpuhp_cpu_state *st;

	cpuhp_lock_acquire(false);
	cpuhp_lock_release(false);

	cpuhp_lock_acquire(true);
	cpuhp_lock_release(true);

	wait_cpu = cpuhp_next_cpu(-1, state);
	for_each_cpuhp_cpu(cpu, state) {
		if (active == max_active) {
			st = per_cpu_ptr(&cpuhp_state, wait_cpu);
			ret = cpuhp_invoke_ap_callback_finish(st);
			wait_cpu = cpuhp_next_cpu(wait_cpu, state);
			active--;
			if (ret)
				break;
		}
		st = per_cpu_ptr(&cpuhp_state, cpu);
		cpuhp_invoke_ap_callback_start(st, state, true, NULL);
		last_cpu = cpu;
		active++;
	}

	for (; active; active--) {
		st = per_cpu_ptr(&cpuhp_state, wait_cpu);
		err = cpuhp_invoke_ap_callback_finish(st);
		if (!ret)
			ret = err;
		wait_cpu = cpuhp_next_cpu(wait_cpu, state);
	}

	if (!ret || !cpuhp_get_teardown_cb(state))
		return ret;

	for_each_cpuhp_cpu(cpu, state) {
		if (cpu > last_cpu)
			break;
		if (!per_cpu_ptr(&cpuhp_state, cpu)->result)
			cpuhp_issue_call(cpu, state, false, NULL);
	}
	return ret;
}
#else
static inline bool cpuhp_can_invoke_parallel(enum cpuhp_state state)
{
	return false;
}

static inline int cpuhp_invoke_parallel(enum cpuhp_state state,
					unsigned int max_active)
{
	return 0;
}
#endif

int __cpuhp_state_add_instance_cpuslocked(enum cpuhp_state state,
					  struct hlist_node *node,
					  bool invoke)
{
	struct cpuhp_step *sp;
	int cpu;
	int ret;

	lockdep_assert_cpus_held();

	sp = cpuhp_get_step(state);
	if (sp->multi_instance == false)
		return -EINVAL;

	mutex_lock(&cpuhp_state_mutex);

	if (!invoke || !sp->startup.multi)
		goto add_node;

	/*
	 * Try to call the startup callback for each present cpu
	 * depending on the hotplug state of the cpu.
	 */
	for_each_present_cpu(cpu) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
		int cpustate = st->state;

		if (cpustate < state)
			continue;

		ret = cpuhp_issue_call(cpu, state, true, node);
		if (ret) {
			if (sp->teardown.multi)
				cpuhp_rollback_install(cpu, state, node);
			goto unlock;
		}
	}
add_node:
	ret = 0;
	hlist_add_head(node, &sp->list);
unlock:
	mutex_unlock(&cpuhp_state_mutex);
	return ret;
}

int __cpuhp_state_add_instance(enum cpuhp_state state, struct hlist_node *node,
			       bool invoke)
{
	int ret;

	cpus_read_lock();
	ret = __cpuhp_state_add_instance_cpuslocked(state, node, invoke);
	cpus_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(__cpuhp_state_add_instance);

/**
 * cpuhp_install_state_cpuslocked - Install hotplug callbacks and their boot policy
 * @state:		The state to setup
 * @name:		Name of the step
 * @invoke:		If true, the startup function is invoked for cpus where
 *			cpu state >= @state
 * @startup:		startup callback function
 * @teardown:		teardown callback function
 * @multi_instance:	State is set up for multiple instances which get
 *			added afterwards.
 * @policy:		Execution policy for this step during grouped CPU bringup
 * @commit_prefix:	Optional ordered part of the target-local STARTING callback
 * @max_active:		Limit for concurrent replay on already-online CPUs; 0 for serial
 *
 * The caller needs to hold cpus read locked while calling this function.
 * Return:
 *   On success:
 *      Positive state number if @state is CPUHP_AP_ONLINE_DYN or CPUHP_BP_PREPARE_DYN;
 *      0 for all other states
 *   On failure: proper (negative) error code
 */
static int cpuhp_install_state_cpuslocked(enum cpuhp_state state, const char *name,
					  bool invoke, int (*startup)(unsigned int),
					  int (*teardown)(unsigned int), bool multi_instance,
					  enum cpuhp_boot_policy policy,
					  void (*commit_prefix)(unsigned int),
					  unsigned int max_active)
{
	int cpu, ret = 0;
	bool dynstate;

	lockdep_assert_cpus_held();

	if (cpuhp_cb_check(state) || !name)
		return -EINVAL;
	if (max_active && (multi_instance || state <= CPUHP_AP_ONLINE))
		return -EINVAL;

	mutex_lock(&cpuhp_state_mutex);

	ret = cpuhp_store_callbacks(state, name, startup, teardown,
				    multi_instance);

	dynstate = state == CPUHP_AP_ONLINE_DYN || state == CPUHP_BP_PREPARE_DYN;
	if (ret > 0 && dynstate) {
		state = ret;
		ret = 0;
	}

	if (ret)
		goto out;
	cpuhp_get_step(state)->bulk = policy;
	cpuhp_get_step(state)->commit_prefix = commit_prefix;
	if (!invoke || !startup)
		goto out;

	if (max_active && cpuhp_can_invoke_parallel(state)) {
		ret = cpuhp_invoke_parallel(state, max_active);
		if (ret)
			cpuhp_store_callbacks(state, NULL, NULL, NULL, false);
		goto out;
	}

	/*
	 * Try to call the startup callback for each present cpu
	 * depending on the hotplug state of the cpu.
	 */
	for_each_present_cpu(cpu) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
		int cpustate = st->state;

		if (cpustate < state)
			continue;

		ret = cpuhp_issue_call(cpu, state, true, NULL);
		if (ret) {
			if (teardown)
				cpuhp_rollback_install(cpu, state, NULL);
			cpuhp_store_callbacks(state, NULL, NULL, NULL, false);
			goto out;
		}
	}
out:
	mutex_unlock(&cpuhp_state_mutex);
	/*
	 * If the requested state is CPUHP_AP_ONLINE_DYN or CPUHP_BP_PREPARE_DYN,
	 * return the dynamically allocated state in case of success.
	 */
	if (!ret && dynstate)
		return state;
	return ret;
}

/**
 * __cpuhp_setup_state_cpuslocked - Set up hotplug callbacks without a boot policy
 * @state:		Hotplug state to register
 * @name:		Name of the step
 * @invoke:		Invoke @startup on CPUs that have reached @state
 * @startup:		Startup callback
 * @teardown:		Teardown callback
 * @multi_instance:	Instances will be added to the state after registration
 *
 * Caller must hold the CPU hotplug read lock.
 * Return: The allocated dynamic state, zero for a fixed state, or a negative errno.
 */
int __cpuhp_setup_state_cpuslocked(enum cpuhp_state state, const char *name, bool invoke,
				   int (*startup)(unsigned int), int (*teardown)(unsigned int),
				   bool multi_instance)
{
	return cpuhp_install_state_cpuslocked(state, name, invoke, startup, teardown,
					      multi_instance, CPUHP_BULK_UNREVIEWED, NULL, 0);
}
EXPORT_SYMBOL(__cpuhp_setup_state_cpuslocked);

int cpuhp_setup_state_boot(enum cpuhp_state state, const char *name, bool invoke,
			   int (*startup)(unsigned int), int (*teardown)(unsigned int),
			   enum cpuhp_boot_policy policy)
{
	int ret;

	if ((unsigned int)policy > CPUHP_BULK_PREP_HELPER ||
	    (policy == CPUHP_BULK_PREP_HELPER &&
	     state != CPUHP_SLUB_DEAD && state != CPUHP_PAGE_ALLOC &&
	     state != CPUHP_TMIGR_PREPARE) ||
	    (policy == CPUHP_BULK_START_PMU_TAIL && state != CPUHP_AP_PERF_X86_STARTING) ||
	    (policy == CPUHP_BULK_START_LOCAL && !cpuhp_is_atomic_state(state)))
		return -EINVAL;
	cpus_read_lock();
	ret = cpuhp_install_state_cpuslocked(state, name, invoke, startup, teardown,
					     false, policy, NULL, 0);
	cpus_read_unlock();
	return ret;
}

/*
 * Outside a prefix, startup performs the whole operation. In a prefix it
 * performs only its early part; notify_cpu_starting() calls commit_prefix
 * at the original IRQ-off site. Install both halves under the registry lock.
 */
int __init cpuhp_setup_state_boot_prefix(enum cpuhp_state state, const char *name,
					int (*startup)(unsigned int), int (*teardown)(unsigned int),
					void (*commit_prefix)(unsigned int))
{
	int ret;

	if (!cpuhp_is_atomic_state(state) || !startup || !commit_prefix)
		return -EINVAL;
	cpus_read_lock();
	ret = cpuhp_install_state_cpuslocked(state, name, true, startup, teardown,
					     false, CPUHP_BULK_START_LOCAL, commit_prefix, 0);
	cpus_read_unlock();
	return ret;
}

int __cpuhp_setup_state(enum cpuhp_state state,
			const char *name, bool invoke,
			int (*startup)(unsigned int cpu),
			int (*teardown)(unsigned int cpu),
			bool multi_instance)
{
	int ret;

	cpus_read_lock();
	ret = __cpuhp_setup_state_cpuslocked(state, name, invoke, startup,
					     teardown, multi_instance);
	cpus_read_unlock();
	return ret;
}
EXPORT_SYMBOL(__cpuhp_setup_state);

int cpuhp_setup_state_parallel_cpuslocked(enum cpuhp_state state, const char *name,
					  int (*startup)(unsigned int),
					  int (*teardown)(unsigned int),
					  unsigned int max_active)
{
	return cpuhp_install_state_cpuslocked(state, name, true, startup, teardown,
					      false, CPUHP_BULK_UNREVIEWED, NULL,
					      max_active ?: UINT_MAX);
}

int cpuhp_setup_state_parallel(enum cpuhp_state state, const char *name,
			       int (*startup)(unsigned int), int (*teardown)(unsigned int),
			       unsigned int max_active)
{
	int ret;

	cpus_read_lock();
	ret = cpuhp_setup_state_parallel_cpuslocked(state, name, startup, teardown, max_active);
	cpus_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(cpuhp_setup_state_parallel);

int __cpuhp_state_remove_instance(enum cpuhp_state state,
				  struct hlist_node *node, bool invoke)
{
	struct cpuhp_step *sp = cpuhp_get_step(state);
	int cpu;

	BUG_ON(cpuhp_cb_check(state));

	if (!sp->multi_instance)
		return -EINVAL;

	cpus_read_lock();
	mutex_lock(&cpuhp_state_mutex);

	if (!invoke || !cpuhp_get_teardown_cb(state))
		goto remove;
	/*
	 * Call the teardown callback for each present cpu depending
	 * on the hotplug state of the cpu. This function is not
	 * allowed to fail currently!
	 */
	for_each_present_cpu(cpu) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
		int cpustate = st->state;

		if (cpustate >= state)
			cpuhp_issue_call(cpu, state, false, node);
	}

remove:
	hlist_del(node);
	mutex_unlock(&cpuhp_state_mutex);
	cpus_read_unlock();

	return 0;
}
EXPORT_SYMBOL_GPL(__cpuhp_state_remove_instance);

/**
 * __cpuhp_remove_state_cpuslocked - Remove the callbacks for an hotplug machine state
 * @state:	The state to remove
 * @invoke:	If true, the teardown function is invoked for cpus where
 *		cpu state >= @state
 *
 * The caller needs to hold cpus read locked while calling this function.
 * The teardown callback is currently not allowed to fail. Think
 * about module removal!
 */
void __cpuhp_remove_state_cpuslocked(enum cpuhp_state state, bool invoke)
{
	struct cpuhp_step *sp = cpuhp_get_step(state);
	int cpu;

	BUG_ON(cpuhp_cb_check(state));

	lockdep_assert_cpus_held();

	mutex_lock(&cpuhp_state_mutex);
	if (sp->multi_instance) {
		WARN(!hlist_empty(&sp->list),
		     "Error: Removing state %d which has instances left.\n",
		     state);
		goto remove;
	}

	if (!invoke || !cpuhp_get_teardown_cb(state))
		goto remove;

	/*
	 * Call the teardown callback for each present cpu depending
	 * on the hotplug state of the cpu. This function is not
	 * allowed to fail currently!
	 */
	for_each_present_cpu(cpu) {
		struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, cpu);
		int cpustate = st->state;

		if (cpustate >= state)
			cpuhp_issue_call(cpu, state, false, NULL);
	}
remove:
	cpuhp_store_callbacks(state, NULL, NULL, NULL, false);
	mutex_unlock(&cpuhp_state_mutex);
}
EXPORT_SYMBOL(__cpuhp_remove_state_cpuslocked);

void __cpuhp_remove_state(enum cpuhp_state state, bool invoke)
{
	cpus_read_lock();
	__cpuhp_remove_state_cpuslocked(state, invoke);
	cpus_read_unlock();
}
EXPORT_SYMBOL(__cpuhp_remove_state);

#ifdef CONFIG_HOTPLUG_SMT
static void cpuhp_offline_cpu_device(unsigned int cpu)
{
	struct device *dev = get_cpu_device(cpu);

	dev_set_offline(dev);
	/* Tell user space about the state change */
	kobject_uevent(&dev->kobj, KOBJ_OFFLINE);
}

static void cpuhp_online_cpu_device(unsigned int cpu)
{
	struct device *dev = get_cpu_device(cpu);

	dev_clear_offline(dev);
	/* Tell user space about the state change */
	kobject_uevent(&dev->kobj, KOBJ_ONLINE);
}

int cpuhp_smt_disable(enum cpuhp_smt_control ctrlval)
{
	int cpu, ret = 0;

	cpu_maps_update_begin();
	for_each_online_cpu(cpu) {
		if (topology_is_primary_thread(cpu))
			continue;
		/*
		 * Disable can be called with CPU_SMT_ENABLED when changing
		 * from a higher to lower number of SMT threads per core.
		 */
		if (ctrlval == CPU_SMT_ENABLED && cpu_smt_thread_allowed(cpu))
			continue;
		ret = cpu_down_maps_locked(cpu, CPUHP_OFFLINE);
		if (ret)
			break;
		/*
		 * As this needs to hold the cpu maps lock it's impossible
		 * to call device_offline() because that ends up calling
		 * cpu_down() which takes cpu maps lock. cpu maps lock
		 * needs to be held as this might race against in kernel
		 * abusers of the hotplug machinery (thermal management).
		 *
		 * So nothing would update device:offline state. That would
		 * leave the sysfs entry stale and prevent onlining after
		 * smt control has been changed to 'off' again. This is
		 * called under the sysfs hotplug lock, so it is properly
		 * serialized against the regular offline usage.
		 */
		cpuhp_offline_cpu_device(cpu);
	}
	if (!ret)
		cpu_smt_control = ctrlval;
	cpu_maps_update_done();
	return ret;
}

/* Check if the core a CPU belongs to is online */
#if !defined(topology_is_core_online)
static inline bool topology_is_core_online(unsigned int cpu)
{
	return true;
}
#endif

int cpuhp_smt_enable(void)
{
	int cpu, ret = 0;

	cpu_maps_update_begin();
	cpu_smt_control = CPU_SMT_ENABLED;
	for_each_present_cpu(cpu) {
		/* Skip online CPUs and CPUs on offline nodes */
		if (cpu_online(cpu) || !node_online(cpu_to_node(cpu)))
			continue;
		if (!cpu_smt_thread_allowed(cpu) || !topology_is_core_online(cpu))
			continue;
		ret = _cpu_up(cpu, 0, CPUHP_ONLINE);
		if (ret)
			break;
		/* See comment in cpuhp_smt_disable() */
		cpuhp_online_cpu_device(cpu);
	}
	cpu_maps_update_done();
	return ret;
}
#endif

#if defined(CONFIG_SYSFS) && defined(CONFIG_HOTPLUG_CPU)
static ssize_t state_show(struct device *dev,
			  struct device_attribute *attr, char *buf)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, dev->id);

	return sprintf(buf, "%d\n", st->state);
}
static DEVICE_ATTR_RO(state);

static ssize_t target_store(struct device *dev, struct device_attribute *attr,
			    const char *buf, size_t count)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, dev->id);
	struct cpuhp_step *sp;
	int target, ret;

	ret = kstrtoint(buf, 10, &target);
	if (ret)
		return ret;

#ifdef CONFIG_CPU_HOTPLUG_STATE_CONTROL
	if (target < CPUHP_OFFLINE || target > CPUHP_ONLINE)
		return -EINVAL;
#else
	if (target != CPUHP_OFFLINE && target != CPUHP_ONLINE)
		return -EINVAL;
#endif

	ret = lock_device_hotplug_sysfs();
	if (ret)
		return ret;

	mutex_lock(&cpuhp_state_mutex);
	sp = cpuhp_get_step(target);
	ret = !sp->name || sp->cant_stop ? -EINVAL : 0;
	mutex_unlock(&cpuhp_state_mutex);
	if (ret)
		goto out;

	if (st->state < target)
		ret = cpu_up(dev->id, target);
	else if (st->state > target)
		ret = cpu_down(dev->id, target);
	else if (WARN_ON(st->target != target))
		st->target = target;
out:
	unlock_device_hotplug();
	return ret ? ret : count;
}

static ssize_t target_show(struct device *dev,
			   struct device_attribute *attr, char *buf)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, dev->id);

	return sprintf(buf, "%d\n", st->target);
}
static DEVICE_ATTR_RW(target);

static ssize_t fail_store(struct device *dev, struct device_attribute *attr,
			  const char *buf, size_t count)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, dev->id);
	struct cpuhp_step *sp;
	int fail, ret;

	ret = kstrtoint(buf, 10, &fail);
	if (ret)
		return ret;

	if (fail == CPUHP_INVALID) {
		st->fail = fail;
		return count;
	}

	if (fail < CPUHP_OFFLINE || fail > CPUHP_ONLINE)
		return -EINVAL;

	/*
	 * Cannot fail STARTING/DYING callbacks.
	 */
	if (cpuhp_is_atomic_state(fail))
		return -EINVAL;

	/*
	 * DEAD callbacks cannot fail...
	 * ... neither can CPUHP_BRINGUP_CPU during hotunplug. The latter
	 * triggering STARTING callbacks, a failure in this state would
	 * hinder rollback.
	 */
	if (fail <= CPUHP_BRINGUP_CPU && st->state > CPUHP_BRINGUP_CPU)
		return -EINVAL;

	/*
	 * Cannot fail anything that doesn't have callbacks.
	 */
	mutex_lock(&cpuhp_state_mutex);
	sp = cpuhp_get_step(fail);
	if (!sp->startup.single && !sp->teardown.single)
		ret = -EINVAL;
	mutex_unlock(&cpuhp_state_mutex);
	if (ret)
		return ret;

	st->fail = fail;

	return count;
}

static ssize_t fail_show(struct device *dev,
			 struct device_attribute *attr, char *buf)
{
	struct cpuhp_cpu_state *st = per_cpu_ptr(&cpuhp_state, dev->id);

	return sprintf(buf, "%d\n", st->fail);
}

static DEVICE_ATTR_RW(fail);

static struct attribute *cpuhp_cpu_attrs[] = {
	&dev_attr_state.attr,
	&dev_attr_target.attr,
	&dev_attr_fail.attr,
	NULL
};

static const struct attribute_group cpuhp_cpu_attr_group = {
	.attrs = cpuhp_cpu_attrs,
	.name = "hotplug",
};

static ssize_t states_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	ssize_t res = 0;
	int i;

	mutex_lock(&cpuhp_state_mutex);
	for (i = CPUHP_OFFLINE; i <= CPUHP_ONLINE; i++) {
		struct cpuhp_step *sp = cpuhp_get_step(i);

		if (sp->name)
			res += sysfs_emit_at(buf, res, "%3d: %s\n", i, sp->name);
	}
	mutex_unlock(&cpuhp_state_mutex);
	return res;
}
static DEVICE_ATTR_RO(states);

static struct attribute *cpuhp_cpu_root_attrs[] = {
	&dev_attr_states.attr,
	NULL
};

static const struct attribute_group cpuhp_cpu_root_attr_group = {
	.attrs = cpuhp_cpu_root_attrs,
	.name = "hotplug",
};

#ifdef CONFIG_HOTPLUG_SMT

static bool cpu_smt_num_threads_valid(unsigned int threads)
{
	if (IS_ENABLED(CONFIG_SMT_NUM_THREADS_DYNAMIC))
		return threads >= 1 && threads <= cpu_smt_max_threads;
	return threads == 1 || threads == cpu_smt_max_threads;
}

static ssize_t
__store_smt_control(struct device *dev, struct device_attribute *attr,
		    const char *buf, size_t count)
{
	int ctrlval, ret, num_threads, orig_threads;
	bool force_off;

	if (cpu_smt_control == CPU_SMT_FORCE_DISABLED)
		return -EPERM;

	if (cpu_smt_control == CPU_SMT_NOT_SUPPORTED)
		return -ENODEV;

	if (sysfs_streq(buf, "on")) {
		ctrlval = CPU_SMT_ENABLED;
		num_threads = cpu_smt_max_threads;
	} else if (sysfs_streq(buf, "off")) {
		ctrlval = CPU_SMT_DISABLED;
		num_threads = 1;
	} else if (sysfs_streq(buf, "forceoff")) {
		ctrlval = CPU_SMT_FORCE_DISABLED;
		num_threads = 1;
	} else if (kstrtoint(buf, 10, &num_threads) == 0) {
		if (num_threads == 1)
			ctrlval = CPU_SMT_DISABLED;
		else if (cpu_smt_num_threads_valid(num_threads))
			ctrlval = CPU_SMT_ENABLED;
		else
			return -EINVAL;
	} else {
		return -EINVAL;
	}

	ret = lock_device_hotplug_sysfs();
	if (ret)
		return ret;

	orig_threads = cpu_smt_num_threads;
	cpu_smt_num_threads = num_threads;

	force_off = ctrlval != cpu_smt_control && ctrlval == CPU_SMT_FORCE_DISABLED;

	if (num_threads > orig_threads)
		ret = cpuhp_smt_enable();
	else if (num_threads < orig_threads || force_off)
		ret = cpuhp_smt_disable(ctrlval);

	unlock_device_hotplug();
	return ret ? ret : count;
}

#else /* !CONFIG_HOTPLUG_SMT */
static ssize_t
__store_smt_control(struct device *dev, struct device_attribute *attr,
		    const char *buf, size_t count)
{
	return -ENODEV;
}
#endif /* CONFIG_HOTPLUG_SMT */

static const char *smt_states[] = {
	[CPU_SMT_ENABLED]		= "on",
	[CPU_SMT_DISABLED]		= "off",
	[CPU_SMT_FORCE_DISABLED]	= "forceoff",
	[CPU_SMT_NOT_SUPPORTED]		= "notsupported",
	[CPU_SMT_NOT_IMPLEMENTED]	= "notimplemented",
};

static ssize_t control_show(struct device *dev,
			    struct device_attribute *attr, char *buf)
{
	const char *state = smt_states[cpu_smt_control];

#ifdef CONFIG_HOTPLUG_SMT
	/*
	 * If SMT is enabled but not all threads are enabled then show the
	 * number of threads. If all threads are enabled show "on". Otherwise
	 * show the state name.
	 */
	if (cpu_smt_control == CPU_SMT_ENABLED &&
	    cpu_smt_num_threads != cpu_smt_max_threads)
		return sysfs_emit(buf, "%d\n", cpu_smt_num_threads);
#endif

	return sysfs_emit(buf, "%s\n", state);
}

static ssize_t control_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	return __store_smt_control(dev, attr, buf, count);
}
static DEVICE_ATTR_RW(control);

static ssize_t active_show(struct device *dev,
			   struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%d\n", sched_smt_active());
}
static DEVICE_ATTR_RO(active);

static struct attribute *cpuhp_smt_attrs[] = {
	&dev_attr_control.attr,
	&dev_attr_active.attr,
	NULL
};

static const struct attribute_group cpuhp_smt_attr_group = {
	.attrs = cpuhp_smt_attrs,
	.name = "smt",
};

static int __init cpu_smt_sysfs_init(void)
{
	struct device *dev_root;
	int ret = -ENODEV;

	dev_root = bus_get_dev_root(&cpu_subsys);
	if (dev_root) {
		ret = sysfs_create_group(&dev_root->kobj, &cpuhp_smt_attr_group);
		put_device(dev_root);
	}
	return ret;
}

static int __init cpuhp_sysfs_init(void)
{
	struct device *dev_root;
	int cpu, ret;

	ret = cpu_smt_sysfs_init();
	if (ret)
		return ret;

	dev_root = bus_get_dev_root(&cpu_subsys);
	if (dev_root) {
		ret = sysfs_create_group(&dev_root->kobj, &cpuhp_cpu_root_attr_group);
		put_device(dev_root);
		if (ret)
			return ret;
	}

	for_each_possible_cpu(cpu) {
		struct device *dev = get_cpu_device(cpu);

		if (!dev)
			continue;
		ret = sysfs_create_group(&dev->kobj, &cpuhp_cpu_attr_group);
		if (ret)
			return ret;
	}
	return 0;
}
device_initcall(cpuhp_sysfs_init);
#endif /* CONFIG_SYSFS && CONFIG_HOTPLUG_CPU */

/*
 * cpu_bit_bitmap[] is a special, "compressed" data structure that
 * represents all NR_CPUS bits binary values of 1<<nr.
 *
 * It is used by cpumask_of() to get a constant address to a CPU
 * mask value that has a single bit set only.
 */

/* cpu_bit_bitmap[0] is empty - so we can back into it */
#define MASK_DECLARE_1(x)	[x+1][0] = (1UL << (x))
#define MASK_DECLARE_2(x)	MASK_DECLARE_1(x), MASK_DECLARE_1(x+1)
#define MASK_DECLARE_4(x)	MASK_DECLARE_2(x), MASK_DECLARE_2(x+2)
#define MASK_DECLARE_8(x)	MASK_DECLARE_4(x), MASK_DECLARE_4(x+4)

const unsigned long cpu_bit_bitmap[BITS_PER_LONG+1][BITS_TO_LONGS(NR_CPUS)] = {

	MASK_DECLARE_8(0),	MASK_DECLARE_8(8),
	MASK_DECLARE_8(16),	MASK_DECLARE_8(24),
#if BITS_PER_LONG > 32
	MASK_DECLARE_8(32),	MASK_DECLARE_8(40),
	MASK_DECLARE_8(48),	MASK_DECLARE_8(56),
#endif
};
EXPORT_SYMBOL_GPL(cpu_bit_bitmap);

const DECLARE_BITMAP(cpu_all_bits, NR_CPUS) = CPU_BITS_ALL;
EXPORT_SYMBOL(cpu_all_bits);

#ifdef CONFIG_INIT_ALL_POSSIBLE
struct cpumask __cpu_possible_mask __ro_after_init
	= {CPU_BITS_ALL};
unsigned int __num_possible_cpus __ro_after_init = NR_CPUS;
#else
struct cpumask __cpu_possible_mask __ro_after_init;
unsigned int __num_possible_cpus __ro_after_init;
#endif
EXPORT_SYMBOL(__cpu_possible_mask);
EXPORT_SYMBOL(__num_possible_cpus);

struct cpumask __cpu_online_mask __read_mostly;
EXPORT_SYMBOL(__cpu_online_mask);

struct cpumask __cpu_enabled_mask __read_mostly;
EXPORT_SYMBOL(__cpu_enabled_mask);

struct cpumask __cpu_present_mask __read_mostly;
EXPORT_SYMBOL(__cpu_present_mask);

struct cpumask __cpu_active_mask __read_mostly;
EXPORT_SYMBOL(__cpu_active_mask);

struct cpumask __cpu_dying_mask __read_mostly;
EXPORT_SYMBOL(__cpu_dying_mask);

atomic_t __num_online_cpus __read_mostly;
EXPORT_SYMBOL(__num_online_cpus);

void init_cpu_present(const struct cpumask *src)
{
	cpumask_copy(&__cpu_present_mask, src);
}

void init_cpu_possible(const struct cpumask *src)
{
	cpumask_copy(&__cpu_possible_mask, src);
	__num_possible_cpus = cpumask_weight(&__cpu_possible_mask);
}

void set_cpu_online(unsigned int cpu, bool online)
{
	/*
	 * atomic_inc/dec() is required to handle the horrid abuse of this
	 * function by the reboot and kexec code which invoke it from
	 * IPI/NMI broadcasts when shutting down CPUs. Invocation from
	 * regular CPU hotplug is properly serialized.
	 *
	 * Note, that the fact that __num_online_cpus is of type atomic_t
	 * does not protect readers which are not serialized against
	 * concurrent hotplug operations.
	 */
	if (online) {
		if (!cpumask_test_and_set_cpu(cpu, &__cpu_online_mask))
			atomic_inc(&__num_online_cpus);
	} else {
		if (cpumask_test_and_clear_cpu(cpu, &__cpu_online_mask))
			atomic_dec(&__num_online_cpus);
	}
}

/*
 * This should be marked __init, but there is a boatload of call sites
 * which need to be fixed up to do so. Sigh...
 */
void set_cpu_possible(unsigned int cpu, bool possible)
{
	if (possible) {
		if (!cpumask_test_and_set_cpu(cpu, &__cpu_possible_mask))
			__num_possible_cpus++;
	} else {
		if (cpumask_test_and_clear_cpu(cpu, &__cpu_possible_mask))
			__num_possible_cpus--;
	}
}

/*
 * Activate the first processor.
 */
void __init boot_cpu_init(void)
{
	int cpu = smp_processor_id();

	/* Mark the boot cpu "present", "online" etc for SMP and UP case */
	set_cpu_online(cpu, true);
	set_cpu_active(cpu, true);
	set_cpu_present(cpu, true);
	set_cpu_possible(cpu, true);

#ifdef CONFIG_SMP
	__boot_cpu_id = cpu;
#endif
}

/*
 * Must be called _AFTER_ setting up the per_cpu areas
 */
void __init boot_cpu_hotplug_init(void)
{
#ifdef CONFIG_SMP
	cpumask_set_cpu(smp_processor_id(), &cpus_booted_once_mask);
	atomic_set(this_cpu_ptr(&cpuhp_state.ap_sync_state), SYNC_STATE_ONLINE);
#endif
	this_cpu_write(cpuhp_state.state, CPUHP_ONLINE);
	this_cpu_write(cpuhp_state.target, CPUHP_ONLINE);
}

#ifdef CONFIG_CPU_MITIGATIONS
/*
 * All except the cross-thread attack vector are mitigated by default.
 * Cross-thread mitigation often requires disabling SMT which is expensive
 * so cross-thread mitigations are only partially enabled by default.
 *
 * Guest-to-Host and Guest-to-Guest vectors are only needed if KVM support is
 * present.
 */
static bool attack_vectors[NR_CPU_ATTACK_VECTORS] __ro_after_init = {
	[CPU_MITIGATE_USER_KERNEL] = true,
	[CPU_MITIGATE_USER_USER] = true,
	[CPU_MITIGATE_GUEST_HOST] = IS_ENABLED(CONFIG_KVM),
	[CPU_MITIGATE_GUEST_GUEST] = IS_ENABLED(CONFIG_KVM),
};

bool cpu_attack_vector_mitigated(enum cpu_attack_vectors v)
{
	if (v < NR_CPU_ATTACK_VECTORS)
		return attack_vectors[v];

	WARN_ONCE(1, "Invalid attack vector %d\n", v);
	return false;
}

/*
 * There are 3 global options, 'off', 'auto', 'auto,nosmt'. These may optionally
 * be combined with attack-vector disables which follow them.
 *
 * Examples:
 *   mitigations=auto,no_user_kernel,no_user_user,no_cross_thread
 *   mitigations=auto,nosmt,no_guest_host,no_guest_guest
 *
 * mitigations=off is equivalent to disabling all attack vectors.
 */
enum cpu_mitigations {
	CPU_MITIGATIONS_OFF,
	CPU_MITIGATIONS_AUTO,
	CPU_MITIGATIONS_AUTO_NOSMT,
};

enum {
	NO_USER_KERNEL,
	NO_USER_USER,
	NO_GUEST_HOST,
	NO_GUEST_GUEST,
	NO_CROSS_THREAD,
	NR_VECTOR_PARAMS,
};

enum smt_mitigations smt_mitigations __ro_after_init = SMT_MITIGATIONS_AUTO;
static enum cpu_mitigations cpu_mitigations __ro_after_init = CPU_MITIGATIONS_AUTO;

static const match_table_t global_mitigations = {
	{ CPU_MITIGATIONS_AUTO_NOSMT,	"auto,nosmt"},
	{ CPU_MITIGATIONS_AUTO,		"auto"},
	{ CPU_MITIGATIONS_OFF,		"off"},
};

static const match_table_t vector_mitigations = {
	{ NO_USER_KERNEL,	"no_user_kernel"},
	{ NO_USER_USER,		"no_user_user"},
	{ NO_GUEST_HOST,	"no_guest_host"},
	{ NO_GUEST_GUEST,	"no_guest_guest"},
	{ NO_CROSS_THREAD,	"no_cross_thread"},
	{ NR_VECTOR_PARAMS,	NULL},
};

static int __init mitigations_parse_global_opt(char *arg)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(global_mitigations); i++) {
		const char *pattern = global_mitigations[i].pattern;

		if (!strncmp(arg, pattern, strlen(pattern))) {
			cpu_mitigations = global_mitigations[i].token;
			return strlen(pattern);
		}
	}

	return 0;
}

static int __init mitigations_parse_cmdline(char *arg)
{
	char *s, *p;
	int len;

	len = mitigations_parse_global_opt(arg);

	if (cpu_mitigations_off()) {
		memset(attack_vectors, 0, sizeof(attack_vectors));
		smt_mitigations = SMT_MITIGATIONS_OFF;
	} else if (cpu_mitigations_auto_nosmt()) {
		smt_mitigations = SMT_MITIGATIONS_ON;
	}

	p = arg + len;

	if (!*p)
		return 0;

	/* Attack vector controls may come after the ',' */
	if (*p++ != ',' || !IS_ENABLED(CONFIG_ARCH_HAS_CPU_ATTACK_VECTORS)) {
		pr_crit("Unsupported mitigations=%s, system may still be vulnerable\n",	arg);
		return 0;
	}

	while ((s = strsep(&p, ",")) != NULL) {
		switch (match_token(s, vector_mitigations, NULL)) {
		case NO_USER_KERNEL:
			attack_vectors[CPU_MITIGATE_USER_KERNEL] = false;
			break;
		case NO_USER_USER:
			attack_vectors[CPU_MITIGATE_USER_USER] = false;
			break;
		case NO_GUEST_HOST:
			attack_vectors[CPU_MITIGATE_GUEST_HOST] = false;
			break;
		case NO_GUEST_GUEST:
			attack_vectors[CPU_MITIGATE_GUEST_GUEST] = false;
			break;
		case NO_CROSS_THREAD:
			smt_mitigations = SMT_MITIGATIONS_OFF;
			break;
		default:
			pr_crit("Unsupported mitigations options %s\n",	s);
			return 0;
		}
	}

	return 0;
}

/* mitigations=off */
bool cpu_mitigations_off(void)
{
	return cpu_mitigations == CPU_MITIGATIONS_OFF;
}
EXPORT_SYMBOL_GPL(cpu_mitigations_off);

/* mitigations=auto,nosmt */
bool cpu_mitigations_auto_nosmt(void)
{
	return cpu_mitigations == CPU_MITIGATIONS_AUTO_NOSMT;
}
EXPORT_SYMBOL_GPL(cpu_mitigations_auto_nosmt);
#else
static int __init mitigations_parse_cmdline(char *arg)
{
	pr_crit("Kernel compiled without mitigations, ignoring 'mitigations'; system may still be vulnerable\n");
	return 0;
}
#endif
early_param("mitigations", mitigations_parse_cmdline);
