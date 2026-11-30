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
