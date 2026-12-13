// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * kernel/stop_machine.c
 *
 * Copyright (C) 2008, 2005	IBM Corporation.
 * Copyright (C) 2008, 2005	Rusty Russell rusty@rustcorp.com.au
 * Copyright (C) 2010		SUSE Linux Products GmbH
 * Copyright (C) 2010		Tejun Heo <tj@kernel.org>
 */
#include <linux/bug.h>
#include <linux/cache.h>
#include <linux/compiler.h>
#include <linux/completion.h>
#include <linux/cpu.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/export.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/stop_machine.h>
#include <linux/stop_machine_boot.h>
#include <linux/interrupt.h>
#include <linux/kallsyms.h>
#include <linux/smpboot.h>
#include <linux/atomic.h>
#include <linux/nmi.h>
#include <linux/sched/wake_q.h>
#include <linux/topology.h>

/*
 * Structure to determine completion condition and record errors.  May
 * be shared by works on different cpus.
 */
struct cpu_stop_done {
	atomic_t		nr_todo;	/* nr left to execute */
	int			ret;		/* collected return value */
	struct completion	completion;	/* fired if nr_todo reaches 0 */
};

/* the actual stopper, one per every possible cpu, enabled on online cpus */
struct cpu_stopper {
	struct task_struct	*thread;

	raw_spinlock_t		lock;
	bool			enabled;	/* is this stopper enabled? */
	struct list_head	works;		/* list of pending works */

	struct cpu_stop_work	stop_work;	/* for stop_cpus */
	unsigned long		caller;
	cpu_stop_fn_t		fn;
};

static DEFINE_PER_CPU(struct cpu_stopper, cpu_stopper);
static bool stop_machine_initialized = false;

void print_stop_info(const char *log_lvl, struct task_struct *task)
{
	/*
	 * If @task is a stopper task, it cannot migrate and task_cpu() is
	 * stable.
	 */
	struct cpu_stopper *stopper = per_cpu_ptr(&cpu_stopper, task_cpu(task));

	if (task != stopper->thread)
		return;

	printk("%sStopper: %pS <- %pS\n", log_lvl, stopper->fn, (void *)stopper->caller);
}

/* static data for stop_cpus */
static DEFINE_MUTEX(stop_cpus_mutex);
static bool stop_cpus_in_progress;

static void cpu_stop_init_done(struct cpu_stop_done *done, unsigned int nr_todo)
{
	memset(done, 0, sizeof(*done));
	atomic_set(&done->nr_todo, nr_todo);
	init_completion(&done->completion);
}

/* signal completion unless @done is NULL */
static void cpu_stop_signal_done(struct cpu_stop_done *done)
{
	if (atomic_dec_and_test(&done->nr_todo))
		complete(&done->completion);
}

static void __cpu_stop_queue_work(struct cpu_stopper *stopper,
				  struct cpu_stop_work *work)
{
	list_add_tail(&work->list, &stopper->works);
}

/* queue @work to @stopper.  if offline, @work is completed immediately */
static bool cpu_stop_queue_work(unsigned int cpu, struct cpu_stop_work *work)
{
	struct cpu_stopper *stopper = &per_cpu(cpu_stopper, cpu);
	unsigned long flags;
	bool enabled;

	preempt_disable();
	raw_spin_lock_irqsave(&stopper->lock, flags);
	enabled = stopper->enabled;
	if (enabled)
		__cpu_stop_queue_work(stopper, work);
	else if (work->done)
		cpu_stop_signal_done(work->done);
	raw_spin_unlock_irqrestore(&stopper->lock, flags);

	if (enabled)
		wake_up_process(stopper->thread);
	preempt_enable();

	return enabled;
}

/**
 * stop_one_cpu - stop a cpu
 * @cpu: cpu to stop
 * @fn: function to execute
 * @arg: argument to @fn
 *
 * Execute @fn(@arg) on @cpu.  @fn is run in a process context with
 * the highest priority preempting any task on the cpu and
 * monopolizing it.  This function returns after the execution is
 * complete.
 *
 * This function doesn't guarantee @cpu stays online till @fn
 * completes.  If @cpu goes down in the middle, execution may happen
 * partially or fully on different cpus.  @fn should either be ready
 * for that or the caller should ensure that @cpu stays online until
 * this function completes.
 *
 * CONTEXT:
 * Might sleep.
 *
 * RETURNS:
 * -ENOENT if @fn(@arg) was not executed because @cpu was offline;
 * otherwise, the return value of @fn.
 */
int stop_one_cpu(unsigned int cpu, cpu_stop_fn_t fn, void *arg)
{
	struct cpu_stop_done done;
	struct cpu_stop_work work = { .fn = fn, .arg = arg, .done = &done, .caller = _RET_IP_ };

	cpu_stop_init_done(&done, 1);
	if (!cpu_stop_queue_work(cpu, &work))
		return -ENOENT;
	/*
	 * In case @cpu == smp_proccessor_id() we can avoid a sleep+wakeup
	 * cycle by doing a preemption:
	 */
	cond_resched();
	wait_for_completion(&done.completion);
	return done.ret;
}

/* This controls the threads on each CPU. */
enum multi_stop_state {
	/* Dummy starting state for thread. */
	MULTI_STOP_NONE,
	/* Awaiting everyone to be scheduled. */
	MULTI_STOP_PREPARE,
	/* Disable interrupts. */
	MULTI_STOP_DISABLE_IRQ,
	/* Run the function */
	MULTI_STOP_RUN,
	/* Exit */
	MULTI_STOP_EXIT,
	/* All stoppers acknowledged exit. */
	MULTI_STOP_DONE,
};

#define MULTI_STOP_BOOT_PHASES		(MULTI_STOP_DONE - MULTI_STOP_PREPARE)
#define MULTI_STOP_BOOT_BUCKET_SIZE	8

struct multi_stop_boot_bucket {
	atomic_t pending[MULTI_STOP_BOOT_PHASES];
	unsigned int members;
} ____cacheline_aligned;

struct multi_stop_boot_cpu {
	struct multi_stop_boot_bucket *bucket;
	bool participated;
	bool called;
	bool closed;
};

/* Accessed only by the dispatcher and its stoppers under stop_cpus_mutex. */
static DEFINE_PER_CPU(struct multi_stop_boot_cpu, multi_stop_boot_cpu);

struct multi_stop_data {
	cpu_stop_fn_t		fn;
	void			*data;
	/* Like num_online_cpus(), but hotplug cpu uses us, so we need this. */
	unsigned int		num_threads;
	const struct cpumask	*active_cpus;
	struct stop_machine_boot_trace *boot_trace;
	struct stop_machine_boot_result *boot_result;
	struct multi_stop_boot_bucket *boot_buckets;

	enum multi_stop_state	state;
	atomic_t		thread_ack;
};

static void set_state(struct multi_stop_data *msdata,
		      enum multi_stop_state newstate)
{
	/* Reset ack counter. */
	atomic_set(&msdata->thread_ack, msdata->num_threads);
	smp_wmb();
	WRITE_ONCE(msdata->state, newstate);
}

/* Last one to ack a state moves to the next state. */
static void ack_state(struct multi_stop_data *msdata)
{
	if (atomic_dec_and_test(&msdata->thread_ack))
		set_state(msdata, msdata->state + 1);
}

static void ack_state_sharded(struct multi_stop_data *msdata,
			      struct multi_stop_boot_bucket *bucket,
			      enum multi_stop_state state)
{
	unsigned int phase = state - MULTI_STOP_PREPARE;

	/*
	 * The fully ordered decrements collect each CPU's work into the last
	 * CPU in its bucket, then into the last bucket. Publish that work
	 * before any stopper can act on the next phase.
	 */
	if (atomic_dec_and_test(&bucket->pending[phase]) &&
	    atomic_dec_and_test(&msdata->boot_buckets->pending[phase])) {
		/* Paired with the changed-state acquire in multi_cpu_stop(). */
		smp_store_release(&msdata->state, state + 1);
	}
}

notrace void __weak stop_machine_yield(const struct cpumask *cpumask)
{
	cpu_relax();
}

/* This is the cpu_stop function which stops the CPU. */
static int multi_cpu_stop(void *data)
{
	struct multi_stop_data *msdata = data;
	enum multi_stop_state newstate, curstate = MULTI_STOP_NONE;
	struct multi_stop_boot_bucket *bucket = NULL;
	struct multi_stop_boot_cpu *boot_cpu = NULL;
	int cpu = smp_processor_id(), err = 0;
	const struct cpumask *cpumask;
	unsigned long flags;
	bool is_active;

	if (unlikely(msdata->boot_result)) {
		boot_cpu = this_cpu_ptr(&multi_stop_boot_cpu);
		boot_cpu->participated = true;
		bucket = boot_cpu->bucket;
	}

	stop_machine_boot_cpu_stamp(msdata->boot_trace, cpu, SM_BOOT_ARRIVE);

	/*
	 * When called from stop_machine_from_inactive_cpu(), irq might
	 * already be disabled.  Save the state and restore it on exit.
	 */
	local_save_flags(flags);

	if (!msdata->active_cpus) {
		cpumask = cpu_online_mask;
		is_active = cpu == cpumask_first(cpumask);
	} else {
		cpumask = msdata->active_cpus;
		is_active = cpumask_test_cpu(cpu, cpumask);
	}

	/* Simple state machine */
	do {
		/* Chill out and ensure we re-read multi_stop_state. */
		stop_machine_yield(cpumask);
		newstate = READ_ONCE(msdata->state);
		if (newstate != curstate) {
			if (bucket)
				smp_acquire__after_ctrl_dep();
			curstate = newstate;
			switch (curstate) {
			case MULTI_STOP_PREPARE:
				stop_machine_boot_cpu_stamp(msdata->boot_trace, cpu,
							    SM_BOOT_PREPARED);
				break;
			case MULTI_STOP_DISABLE_IRQ:
				local_irq_disable();
				hard_irq_disable();
				stop_machine_boot_cpu_stamp(msdata->boot_trace, cpu,
							    SM_BOOT_IRQ_OFF);
				break;
			case MULTI_STOP_RUN:
				stop_machine_boot_cpu_stamp(msdata->boot_trace, cpu,
							    SM_BOOT_FN_BEGIN);
				if (is_active) {
					err = msdata->fn(msdata->data);
					if (boot_cpu)
						boot_cpu->called = true;
				}
				stop_machine_boot_cpu_stamp(msdata->boot_trace, cpu,
							    SM_BOOT_FN_END);
				break;
			default:
				break;
			}
			if (bucket)
				ack_state_sharded(msdata, bucket, curstate);
			else
				ack_state(msdata);
		} else if (curstate > MULTI_STOP_PREPARE) {
			/*
			 * At this stage all other CPUs we depend on must spin
			 * in the same loop. Any reason for hard-lockup should
			 * be detected and reported on their side.
			 */
			touch_nmi_watchdog();
			/* Also suppress RCU CPU stall warnings. */
			rcu_momentary_eqs();
		}
	} while (curstate != MULTI_STOP_EXIT);

	local_irq_restore(flags);
	stop_machine_boot_cpu_stamp(msdata->boot_trace, cpu, SM_BOOT_EXIT);
	if (boot_cpu)
		boot_cpu->closed = true;
	return err;
}

static int cpu_stop_queue_two_works(int cpu1, struct cpu_stop_work *work1,
				    int cpu2, struct cpu_stop_work *work2)
{
	struct cpu_stopper *stopper1 = per_cpu_ptr(&cpu_stopper, cpu1);
	struct cpu_stopper *stopper2 = per_cpu_ptr(&cpu_stopper, cpu2);
	int err;

retry:
	/*
	 * The waking up of stopper threads has to happen in the same
	 * scheduling context as the queueing.  Otherwise, there is a
	 * possibility of one of the above stoppers being woken up by another
	 * CPU, and preempting us. This will cause us to not wake up the other
	 * stopper forever.
	 */
	preempt_disable();
	raw_spin_lock_irq(&stopper1->lock);
	raw_spin_lock_nested(&stopper2->lock, SINGLE_DEPTH_NESTING);

	if (!stopper1->enabled || !stopper2->enabled) {
		err = -ENOENT;
		goto unlock;
	}

	/*
	 * Ensure that if we race with __stop_cpus() the stoppers won't get
	 * queued up in reverse order leading to system deadlock.
	 *
	 * We can't miss stop_cpus_in_progress if queue_stop_cpus_work() has
	 * queued a work on cpu1 but not on cpu2, we hold both locks.
	 *
	 * It can be falsely true but it is safe to spin until it is cleared,
	 * queue_stop_cpus_work() does everything under preempt_disable().
	 */
	if (unlikely(stop_cpus_in_progress)) {
		err = -EDEADLK;
		goto unlock;
	}

	err = 0;
	__cpu_stop_queue_work(stopper1, work1);
	__cpu_stop_queue_work(stopper2, work2);

unlock:
	raw_spin_unlock(&stopper2->lock);
	raw_spin_unlock_irq(&stopper1->lock);

	if (unlikely(err == -EDEADLK)) {
		preempt_enable();

		while (stop_cpus_in_progress)
			cpu_relax();

		goto retry;
	}

	if (!err) {
		wake_up_process(stopper1->thread);
		wake_up_process(stopper2->thread);
	}
	preempt_enable();

	return err;
}
/**
 * stop_two_cpus - stops two cpus
 * @cpu1: the cpu to stop
 * @cpu2: the other cpu to stop
 * @fn: function to execute
 * @arg: argument to @fn
 *
 * Stops both the current and specified CPU and runs @fn on one of them.
 *
 * returns when both are completed.
 */
int stop_two_cpus(unsigned int cpu1, unsigned int cpu2, cpu_stop_fn_t fn, void *arg)
{
	struct cpu_stop_done done;
	struct cpu_stop_work work1, work2;
	struct multi_stop_data msdata;

	msdata = (struct multi_stop_data){
		.fn = fn,
		.data = arg,
		.num_threads = 2,
		.active_cpus = cpumask_of(cpu1),
	};

	work1 = work2 = (struct cpu_stop_work){
		.fn = multi_cpu_stop,
		.arg = &msdata,
		.done = &done,
		.caller = _RET_IP_,
	};

	cpu_stop_init_done(&done, 2);
	set_state(&msdata, MULTI_STOP_PREPARE);

	if (cpu1 > cpu2)
		swap(cpu1, cpu2);
	if (cpu_stop_queue_two_works(cpu1, &work1, cpu2, &work2))
		return -ENOENT;

	wait_for_completion(&done.completion);
	return done.ret;
}

/**
 * stop_one_cpu_nowait - stop a cpu but don't wait for completion
 * @cpu: cpu to stop
 * @fn: function to execute
 * @arg: argument to @fn
 * @work_buf: pointer to cpu_stop_work structure
 *
 * Similar to stop_one_cpu() but doesn't wait for completion.  The
 * caller is responsible for ensuring @work_buf is currently unused
 * and will remain untouched until stopper starts executing @fn.
 *
 * CONTEXT:
 * Don't care, but the caller must ensure @cpu's stopper stays enabled
 * until the work is queued, e.g. by preempt_disable().
 */
void stop_one_cpu_nowait(unsigned int cpu, cpu_stop_fn_t fn, void *arg,
			 struct cpu_stop_work *work_buf)
{
	*work_buf = (struct cpu_stop_work){ .fn = fn, .arg = arg, .caller = _RET_IP_, };
	WARN_ON_ONCE(!cpu_stop_queue_work(cpu, work_buf));
}

static bool queue_stop_cpus_work(const struct cpumask *cpumask,
				 cpu_stop_fn_t fn, void *arg,
				 struct cpu_stop_done *done,
				 struct stop_machine_boot_trace *boot_trace)
{
	struct cpu_stop_work *work;
	unsigned int cpu;
	bool queued = false, enabled;

	/*
	 * Disable preemption while queueing to avoid getting
	 * preempted by a stopper which might wait for other stoppers
	 * to enter @fn which can lead to deadlock.
	 */
	preempt_disable();
	stop_cpus_in_progress = true;
	barrier();
	for_each_cpu(cpu, cpumask) {
		work = &per_cpu(cpu_stopper.stop_work, cpu);
		work->fn = fn;
		work->arg = arg;
		work->done = done;
		work->caller = _RET_IP_;
		stop_machine_boot_cpu_stamp(boot_trace, cpu, SM_BOOT_QUEUE_BEGIN);
		enabled = cpu_stop_queue_work(cpu, work);
		if (boot_trace) {
			per_cpu_ptr(boot_trace->cpu, cpu)->queued = enabled;
			stop_machine_boot_cpu_stamp(boot_trace, cpu, SM_BOOT_QUEUE_END);
		}
		if (enabled)
			queued = true;
	}
	barrier();
	stop_cpus_in_progress = false;
	stop_machine_boot_call_stamp(boot_trace, SM_BOOT_DISPATCH_END);
	preempt_enable();

	return queued;
}

static int __stop_cpus(const struct cpumask *cpumask, struct multi_stop_data *msdata)
{
	struct stop_machine_boot_trace *boot_trace = msdata->boot_trace;
	struct cpu_stop_done done;
	bool queued;

	cpu_stop_init_done(&done, msdata->boot_result ? msdata->num_threads :
			  cpumask_weight(cpumask));
	stop_machine_boot_call_stamp(boot_trace, SM_BOOT_DISPATCH_BEGIN);
	queued = queue_stop_cpus_work(cpumask, multi_cpu_stop, msdata, &done, boot_trace);
	if (!queued)
		return -ENOENT;
	wait_for_completion(&done.completion);
	stop_machine_boot_call_stamp(boot_trace, SM_BOOT_DONE);
	return done.ret;
}

static void multi_stop_boot_prepare(const struct cpumask *cpumask,
				    struct multi_stop_data *msdata)
{
	struct stop_machine_boot_result *result = msdata->boot_result;
	struct multi_stop_boot_bucket *buckets = NULL, **last = NULL;
	unsigned int max_node = nr_node_ids, nr_buckets = 0;
	unsigned int nr_cpus = msdata->num_threads;
	unsigned int max_buckets, cpu, i, phase;

	result->requested = nr_cpus;

	/* A single online CPU cannot benefit from sharding. */
	if (nr_cpus < 2)
		goto flat;

	/* At most one partially filled bucket per node, including unknown. */
	max_buckets = min(nr_cpus, max_node +
			  DIV_ROUND_UP(nr_cpus, MULTI_STOP_BOOT_BUCKET_SIZE));
	max_buckets = max(max_buckets, 2U);
	/* kmalloc preserves the cacheline alignment of the bucket array. */
	buckets = kcalloc(max_buckets + 1, sizeof(*buckets), GFP_NOWAIT);
	if (buckets)
		last = kcalloc(max_node + 1, sizeof(*last), GFP_NOWAIT);
	if (!last)
		goto flat;

	for_each_cpu(cpu, cpumask) {
		struct multi_stop_boot_cpu *slot = &per_cpu(multi_stop_boot_cpu, cpu);
		struct multi_stop_boot_bucket *bucket;
		unsigned int node = cpu_to_node(cpu);

		/* Keep unknown nodes in CPU-order chunks, too. */
		node = min(node, max_node);
		bucket = last[node];
		if (!bucket || bucket->members == MULTI_STOP_BOOT_BUCKET_SIZE) {
			bucket = &buckets[++nr_buckets];
			last[node] = bucket;
		}
		bucket->members++;
		*slot = (struct multi_stop_boot_cpu){ .bucket = bucket };
	}
	kfree(last);

	/* Split a single short bucket without changing the participant mask. */
	if (nr_buckets == 1) {
		buckets[1].members--;
		buckets[2].members = 1;
		per_cpu(multi_stop_boot_cpu, cpumask_first(cpumask)).bucket = &buckets[2];
		nr_buckets++;
	}

	/* The root counts buckets; each bucket counts its CPUs, once per phase. */
	buckets[0].members = nr_buckets;
	for (i = 0; i <= nr_buckets; i++)
		for (phase = 0; phase < MULTI_STOP_BOOT_PHASES; phase++)
			atomic_set(&buckets[i].pending[phase], buckets[i].members);
	msdata->boot_buckets = buckets;
	return;

flat:
	result->fallback = nr_cpus < 2 ? -EOPNOTSUPP : -ENOMEM;
	kfree(buckets);
	for_each_cpu(cpu, cpumask)
		per_cpu(multi_stop_boot_cpu, cpu) = (struct multi_stop_boot_cpu){};
}

static void multi_stop_boot_finish(const struct cpumask *cpumask,
				   struct multi_stop_data *msdata)
{
	struct stop_machine_boot_result *result = msdata->boot_result;
	struct multi_stop_boot_bucket *buckets = msdata->boot_buckets;
	const unsigned int exit_phase = MULTI_STOP_EXIT - MULTI_STOP_PREPARE;
	unsigned int cpu, i, phase;
	bool acked = msdata->state == MULTI_STOP_DONE;

	/* Completion guarantees that no stopper still uses this storage. */
	for_each_cpu(cpu, cpumask) {
		struct multi_stop_boot_cpu *slot = &per_cpu(multi_stop_boot_cpu, cpu);

		result->participated += slot->participated;
		result->callbacks += slot->called;
		result->closed += slot->closed;
		slot->bucket = NULL;
	}

	if (buckets) {
		if (result->participated)
			result->buckets = buckets[0].members;
		for (i = 0; i <= result->buckets; i++) {
			for (phase = 0; phase < exit_phase; phase++)
				acked &= !atomic_read(&buckets[i].pending[phase]);
			if (atomic_read(&buckets[i].pending[exit_phase]))
				acked = false;
			else if (i)
				result->closed_buckets++;
		}
		kfree(buckets);
	}

	result->verified = acked && result->participated == result->requested &&
			   result->callbacks == result->requested &&
			   result->closed == result->requested;
}

/**
 * stop_cpus - stop multiple cpus
 * @cpumask: cpus to stop
 * @msdata: rendezvous state and function to execute
 *
 * Run the stopper state machine on online cpus in @cpumask. Each stopper
 * runs in process context at the highest priority, monopolizing its CPU.
 * The caller must keep these CPUs online through completion.
 *
 * All stop_cpus() calls are serialized.
 *
 * CONTEXT:
 * Might sleep.
 *
 * RETURNS:
 * -ENOENT if no work was queued; otherwise, 0 if all callbacks returned 0,
 * or any nonzero return value if one or more callbacks failed.
 */
static int stop_cpus(const struct cpumask *cpumask, struct multi_stop_data *msdata)
{
	struct stop_machine_boot_trace *boot_trace = msdata->boot_trace;
	int ret;

	/* static works are used, process one request at a time */
	stop_machine_boot_call_stamp(boot_trace, SM_BOOT_LOCK_WAIT);
	mutex_lock(&stop_cpus_mutex);
	stop_machine_boot_call_stamp(boot_trace, SM_BOOT_LOCKED);
	if (msdata->boot_result)
		multi_stop_boot_prepare(cpumask, msdata);
	if (msdata->boot_buckets) {
		/* Make the initial bucket counts visible before the first ack. */
		smp_store_release(&msdata->state, MULTI_STOP_PREPARE);
	} else {
		set_state(msdata, MULTI_STOP_PREPARE);
	}
	ret = __stop_cpus(cpumask, msdata);
	if (msdata->boot_result)
		multi_stop_boot_finish(cpumask, msdata);
	mutex_unlock(&stop_cpus_mutex);
	return ret;
}

static int cpu_stop_should_run(unsigned int cpu)
{
	struct cpu_stopper *stopper = &per_cpu(cpu_stopper, cpu);
	unsigned long flags;
	int run;

	raw_spin_lock_irqsave(&stopper->lock, flags);
	run = !list_empty(&stopper->works);
	raw_spin_unlock_irqrestore(&stopper->lock, flags);
	return run;
}

static void cpu_stopper_thread(unsigned int cpu)
{
	struct cpu_stopper *stopper = &per_cpu(cpu_stopper, cpu);
	struct cpu_stop_work *work;

repeat:
	work = NULL;
	raw_spin_lock_irq(&stopper->lock);
	if (!list_empty(&stopper->works)) {
		work = list_first_entry(&stopper->works,
					struct cpu_stop_work, list);
		list_del_init(&work->list);
	}
	raw_spin_unlock_irq(&stopper->lock);

	if (work) {
		cpu_stop_fn_t fn = work->fn;
		void *arg = work->arg;
		struct cpu_stop_done *done = work->done;
		int ret;

		/* cpu stop callbacks must not sleep, make in_atomic() == T */
		stopper->caller = work->caller;
		stopper->fn = fn;
		preempt_count_inc();
		ret = fn(arg);
		if (done) {
			if (ret)
				done->ret = ret;
			cpu_stop_signal_done(done);
		}
		preempt_count_dec();
		stopper->fn = NULL;
		stopper->caller = 0;
		WARN_ONCE(preempt_count(),
			  "cpu_stop: %ps(%p) leaked preempt count\n", fn, arg);
		goto repeat;
	}
}

void stop_machine_park(int cpu)
{
	struct cpu_stopper *stopper = &per_cpu(cpu_stopper, cpu);
	/*
	 * Lockless. cpu_stopper_thread() will take stopper->lock and flush
	 * the pending works before it parks, until then it is fine to queue
	 * the new works.
	 */
	stopper->enabled = false;
	kthread_park(stopper->thread);
}

static void cpu_stop_create(unsigned int cpu)
{
	sched_set_stop_task(cpu, per_cpu(cpu_stopper.thread, cpu));
}

static void cpu_stop_park(unsigned int cpu)
{
	struct cpu_stopper *stopper = &per_cpu(cpu_stopper, cpu);

	WARN_ON(!list_empty(&stopper->works));
}

void stop_machine_unpark(int cpu)
{
	struct cpu_stopper *stopper = &per_cpu(cpu_stopper, cpu);

	stopper->enabled = true;
	kthread_unpark(stopper->thread);
}

static struct smp_hotplug_thread cpu_stop_threads = {
	.store			= &cpu_stopper.thread,
	.thread_should_run	= cpu_stop_should_run,
	.thread_fn		= cpu_stopper_thread,
	.thread_comm		= "migration/%u",
	.create			= cpu_stop_create,
	.helper_create		= true,
	.parallel_create	= true,
	.park			= cpu_stop_park,
	.selfparking		= true,
	.boot_static		= true,
};

static int __init cpu_stop_init(void)
{
	unsigned int cpu;

	for_each_possible_cpu(cpu) {
		struct cpu_stopper *stopper = &per_cpu(cpu_stopper, cpu);

		raw_spin_lock_init(&stopper->lock);
		INIT_LIST_HEAD(&stopper->works);
	}

	BUG_ON(smpboot_register_percpu_thread(&cpu_stop_threads));
	stop_machine_unpark(raw_smp_processor_id());
	stop_machine_initialized = true;
	return 0;
}
early_initcall(cpu_stop_init);

static int __stop_machine_cpuslocked(cpu_stop_fn_t fn, void *data,
				     const struct cpumask *cpus,
				     struct stop_machine_boot_trace *boot_trace,
				     struct stop_machine_boot_result *boot_result)
{
	struct multi_stop_data msdata = {
		.fn = fn,
		.data = data,
		.num_threads = num_online_cpus(),
		.active_cpus = cpus,
		.boot_trace = boot_trace,
		.boot_result = boot_result,
	};

	lockdep_assert_cpus_held();

	if (!stop_machine_initialized) {
		/*
		 * Handle the case where stop_machine() is called
		 * early in boot before stop_machine() has been
		 * initialized.
		 */
		unsigned long flags;
		int ret;

		WARN_ON_ONCE(msdata.num_threads != 1);

		local_irq_save(flags);
		hard_irq_disable();
		ret = (*fn)(data);
		local_irq_restore(flags);

		if (boot_result) {
			boot_result->requested = msdata.num_threads;
			boot_result->participated = 1;
			boot_result->callbacks = 1;
			boot_result->closed = 1;
			boot_result->fallback = -EOPNOTSUPP;
			boot_result->verified = msdata.num_threads == 1;
		}

		return ret;
	}

	return stop_cpus(cpu_online_mask, &msdata);
}

int stop_machine_cpuslocked(cpu_stop_fn_t fn, void *data,
			    const struct cpumask *cpus)
{
	return __stop_machine_cpuslocked(fn, data, cpus, NULL, NULL);
}

/*
 * The all-CPU delayed cache rendezvous may request tracing on owner boot
 * and sharding only on admitted elastic boot. Rejection precedes dispatch.
 */
int stop_machine_boot_cpuslocked(cpu_stop_fn_t fn, void *data,
				 struct stop_machine_boot_trace *trace,
				 struct stop_machine_boot_result *result)
{
	int ret;

	lockdep_assert_cpus_held();
	if (trace)
		trace->ran = false;
	if (result)
		*result = (struct stop_machine_boot_result){};
	if (READ_ONCE(system_state) >= SYSTEM_RUNNING ||
	    (trace && (!trace->cpu || !trace->epoch)))
		return -EOPNOTSUPP;

	if (result) {
		if (!cpuhp_elastic_active())
			return -EOPNOTSUPP;
		result->ran = true;
	} else if (!trace || !cpuhp_owner_active() || !stop_machine_initialized) {
		return -EOPNOTSUPP;
	}

	if (trace)
		trace->ran = true;
	stop_machine_boot_call_stamp(trace, SM_BOOT_CALL_BEGIN);
	ret = __stop_machine_cpuslocked(fn, data, cpu_online_mask, trace, result);
	stop_machine_boot_call_stamp(trace, SM_BOOT_CALL_END);
	return ret;
}

int stop_machine(cpu_stop_fn_t fn, void *data, const struct cpumask *cpus)
{
	int ret;

	/* No CPUs can come up or down during this. */
	cpus_read_lock();
	ret = stop_machine_cpuslocked(fn, data, cpus);
	cpus_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(stop_machine);

#ifdef CONFIG_SCHED_SMT
/*
 * INTEL_IFS is the only user of this API. That selftest can
 * only be compiled if SMP=y. On x86 it selects SCHED_SMT.
 * Keep the ifdefs for now.
 */
int stop_core_cpuslocked(unsigned int cpu, cpu_stop_fn_t fn, void *data)
{
	const struct cpumask *smt_mask = cpu_smt_mask(cpu);

	struct multi_stop_data msdata = {
		.fn = fn,
		.data = data,
		.num_threads = cpumask_weight(smt_mask),
		.active_cpus = smt_mask,
	};

	lockdep_assert_cpus_held();

	return stop_cpus(smt_mask, &msdata);
}
EXPORT_SYMBOL_GPL(stop_core_cpuslocked);
#endif

/**
 * stop_machine_from_inactive_cpu - stop_machine() from inactive CPU
 * @fn: the function to run
 * @data: the data ptr for the @fn()
 * @cpus: the cpus to run the @fn() on (NULL = any online cpu)
 *
 * This is identical to stop_machine() but can be called from a CPU which
 * is not active.  The local CPU is in the process of hotplug (so no other
 * CPU hotplug can start) and not marked active and doesn't have enough
 * context to sleep.
 *
 * This function provides stop_machine() functionality for such state by
 * using busy-wait for synchronization and executing @fn directly for local
 * CPU.
 *
 * CONTEXT:
 * Local CPU is inactive.  Temporarily stops all active CPUs.
 *
 * RETURNS:
 * 0 if all executions of @fn returned 0, any non zero return value if any
 * returned non zero.
 */
int stop_machine_from_inactive_cpu(cpu_stop_fn_t fn, void *data,
				  const struct cpumask *cpus)
{
	struct multi_stop_data msdata = { .fn = fn, .data = data,
					    .active_cpus = cpus };
	struct cpu_stop_done done;
	int ret;

	/* Local CPU must be inactive and CPU hotplug in progress. */
	BUG_ON(cpu_active(raw_smp_processor_id()));
	msdata.num_threads = num_active_cpus() + 1;	/* +1 for local */

	/* No proper task established and can't sleep - busy wait for lock. */
	while (!mutex_trylock(&stop_cpus_mutex))
		cpu_relax();

	/* Schedule work on other CPUs and execute directly for local CPU */
	set_state(&msdata, MULTI_STOP_PREPARE);
	cpu_stop_init_done(&done, num_active_cpus());
	queue_stop_cpus_work(cpu_active_mask, multi_cpu_stop, &msdata,
			     &done, NULL);
	ret = multi_cpu_stop(&msdata);

	/* Busy wait for completion. */
	while (!completion_done(&done.completion))
		cpu_relax();

	mutex_unlock(&stop_cpus_mutex);
	return ret ?: done.ret;
}
