/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_X86_BOOT_DISCOVERY_H
#define _ASM_X86_BOOT_DISCOVERY_H

#include <linux/types.h>

struct cpuinfo_x86;
struct x86_boot_identity {
	u32 max_ext, brand[12];
	unsigned int queries, equivalent, early_queries;
	bool issued, armed, captured, taken, before_grant, consumed, verify, mismatch;
};

#if defined(CONFIG_X86_64) && defined(CONFIG_HOTPLUG_PARALLEL) && \
	defined(CONFIG_HOTPLUG_CPU) && defined(CONFIG_HOTPLUG_CORE_SYNC_FULL)
#define HAVE_X86_BOOT_DISCOVERY
#include <asm/processor.h>
enum x86_cache_mode { CACHE_OFF, CACHE_SPLIT, CACHE_VERIFY, CACHE_TEST_FAULT };
enum x86_cache_status {
	CACHE_BASELINE, CACHE_UNSUPPORTED, CACHE_RANGE, CACHE_IDENTITY,
	CACHE_POLICY, CACHE_ACCEPTED, CACHE_MISMATCH,
};

struct x86_cache_receipt {
	u32 private_reads, guard_reads, locked_reads, reused, checked, mismatches;
	u8 mode, status;
	bool entered, ready, accepted;
};

struct x86_boot_cache {
	struct x86_cache_receipt count;
	struct cpuid_regs l1, l2, node;
	/* Includes the terminating type-zero subleaf. Never truncate a scan. */
	struct cpuid_regs det[9];
	unsigned int nr;
	bool active;
};

struct x86_pub_target {
	struct cpuinfo_x86 raw;
	struct x86_boot_identity reads;
	struct x86_boot_cache *cache;
	struct x86_pub_target *next;
	void *hv_input, *hv_assist;
	unsigned long hv_pfn;
	atomic_t turn;
	atomic_t kick_refs;
	unsigned int child;
	unsigned int cpu, group, actor, edges[7];
	u32 vp;
	bool sample, captured, used, hv_mapped, hv_done, onekick;
	bool made_input, made_assist;
	bool thread_ready;
};
DECLARE_PER_CPU(struct x86_pub_target *, x86_pub_target);
extern bool x86_boot_cache_active;
bool x86_boot_can_pubflow(void);
const char *x86_boot_onekick_blocker(void);
struct x86_boot_kick;
const char *x86_boot_owner_blocker(void);
int x86_boot_owner_begin(void);
int x86_boot_owner_prepare(unsigned int cpu, struct task_struct *idle,
			   struct x86_boot_kick *kick);
void x86_boot_owner_end(void);
#ifdef CONFIG_HYPERV_TIMER
bool hv_stimer_can_onekick(int (*up)(unsigned int), int (*down)(unsigned int));
void cpuhp_onekick_stimer_registered(unsigned int cpu);
#endif
#ifdef CONFIG_PERF_EVENTS
bool x86_pmu_can_onekick(void);
#else
static inline bool x86_pmu_can_onekick(void) { return true; }
#endif
void cpuhp_onekick_starting(unsigned int cpu);
void cpuhp_onekick_trace_starting(unsigned int cpu);
void x86_pub_read_caps(struct x86_pub_target *p);
void x86_boot_read_cache(struct x86_pub_target *p);
void cpuhp_pub_mark(struct x86_pub_target *p, unsigned int edge);
void x86_pub_prepare_local(struct x86_pub_target *p);
#ifdef CONFIG_HYPERV
bool x86_hv_pub_supported(int (*up)(unsigned int));
void x86_hv_pub_prepare(struct x86_pub_target *p);
void x86_hv_pub_read_vp(struct x86_pub_target *p);
void x86_hv_pub_commit_vp(struct x86_pub_target *p);
#endif
extern bool x86_boot_id_active;
extern bool cpuhp_boot_pipeline;
bool x86_boot_can_pipeline(void);
bool x86_boot_can_mix_threads(void);
void cpuhp_boot_local_join(void);
void x86_boot_capture_identity(atomic_t *sync, int alive);
struct x86_boot_identity *x86_boot_identity_for(struct cpuinfo_x86 *c);
void x86_boot_scattered(struct cpuinfo_x86 *c, struct x86_boot_identity *id);
void x86_boot_discovery_begin(void);
void x86_boot_discovery_arm(unsigned int cpu);
void x86_boot_discovery_end(void);
#ifdef CONFIG_PARAVIRT_XXL
bool x86_boot_native_cpuid(void);
#else
static inline bool x86_boot_native_cpuid(void) { return true; }
#endif
#else
static inline struct x86_boot_identity *x86_boot_identity_for(struct cpuinfo_x86 *c)
{
	return NULL;
}
static inline void x86_boot_scattered(struct cpuinfo_x86 *c, struct x86_boot_identity *id) { }
#endif
#endif
