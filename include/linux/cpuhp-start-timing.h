/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_CPUHP_START_TIMING_H
#define _LINUX_CPUHP_START_TIMING_H

#include <linux/compiler.h>
#include <linux/stddef.h>
#include <linux/types.h>

enum cpuhp_start_edge {
	ST_RCU_READY, ST_EARLY_CLOCK, ST_APIC, ST_IDENTIFIED, ST_SIBLINGS,
	ST_NOTIFY_BEGIN, ST_NOTIFY_END, ST_TSC, ST_DELAY, ST_SSB, ST_VECTORS,
	ST_IRQS_ON, ST_CLOCKEVENT, ST_IDLE_ENTRY, ST_NR,
};

struct cpuhp_finish_sample;

enum cpuhp_ap_wait_edge {
	AW_INFO_WANT, AW_INFO_LOCK, AW_IDENTIFIED, AW_INFO_DONE,
	AW_TSC_BEGIN, AW_TSC_DONE, AW_CAL_WANT, AW_CAL_LOCK, AW_CAL_DONE,
	AW_IRQ_WANT, AW_IRQ_LOCK, AW_VECTOR_LOCK, AW_VECTOR_DONE,
	AW_CACHE_BEGIN, AW_CACHE_END, AW_COUNT,
};

#if defined(CONFIG_X86_64) && defined(CONFIG_HOTPLUG_PARALLEL) && \
	defined(CONFIG_HOTPLUG_CPU) && defined(CONFIG_HOTPLUG_CORE_SYNC_FULL)
u64 *cpuhp_ap_wait_slot(unsigned int cpu);
void __cpuhp_ap_wait_mark(u64 *stamps, enum cpuhp_ap_wait_edge edge);
static __always_inline void cpuhp_ap_wait_mark(u64 *stamps, enum cpuhp_ap_wait_edge edge)
{
	if (unlikely(stamps))
		__cpuhp_ap_wait_mark(stamps, edge);
}
#else
static inline u64 *cpuhp_ap_wait_slot(unsigned int cpu) { return NULL; }
static inline void cpuhp_ap_wait_mark(u64 *stamps, enum cpuhp_ap_wait_edge edge) { }
#endif

#if defined(CONFIG_X86_64) && defined(CONFIG_HOTPLUG_PARALLEL) && \
	defined(CONFIG_HOTPLUG_CPU) && defined(CONFIG_HOTPLUG_CORE_SYNC_FULL) && \
	defined(CONFIG_EVENT_TRACING)
#define HAVE_CPUHP_FINISH_TIMING
struct cpuhp_finish_sample *cpuhp_start_slot(void);
void __cpuhp_start_mark(struct cpuhp_finish_sample *s, enum cpuhp_start_edge edge);

static __always_inline void cpuhp_start_mark(struct cpuhp_finish_sample *s,
					     enum cpuhp_start_edge edge)
{
	if (unlikely(s))
		__cpuhp_start_mark(s, edge);
}
#else
static inline struct cpuhp_finish_sample *cpuhp_start_slot(void) { return NULL; }
static inline void cpuhp_start_mark(struct cpuhp_finish_sample *s, enum cpuhp_start_edge edge) { }
#endif

#endif
