/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_CPUHP_START_TIMING_H
#define _LINUX_CPUHP_START_TIMING_H

#include <linux/compiler.h>
#include <linux/stddef.h>

enum cpuhp_start_edge {
	ST_RCU_READY, ST_EARLY_CLOCK, ST_APIC, ST_IDENTIFIED, ST_SIBLINGS,
	ST_NOTIFY_BEGIN, ST_NOTIFY_END, ST_TSC, ST_DELAY, ST_SSB, ST_VECTORS,
	ST_IRQS_ON, ST_CLOCKEVENT, ST_IDLE_ENTRY, ST_NR,
};

struct cpuhp_finish_sample;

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
