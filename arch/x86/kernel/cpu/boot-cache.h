/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _X86_KERNEL_CPU_BOOT_CACHE_H
#define _X86_KERNEL_CPU_BOOT_CACHE_H

#include <asm/boot-discovery.h>
#include <asm/cpuid/api.h>

struct x86_boot_cache;

#ifdef HAVE_X86_BOOT_DISCOVERY
struct x86_boot_cache *x86_boot_cache_begin(struct cpuinfo_x86 *c);
void x86_boot_cache_read(struct x86_boot_cache *s, u32 leaf, u32 sub, struct cpuid_regs *r);

static inline struct x86_boot_cache *boot_cache_for(struct cpuinfo_x86 *c)
{
	struct x86_pub_target *p;

	if (likely(!READ_ONCE(x86_boot_cache_active)))
		return NULL;
	p = raw_cpu_read(x86_pub_target);
	return p && p->cache && p->cache->active && c == raw_cpu_ptr(&cpu_info) ? p->cache : NULL;
}

static inline void boot_cache_end(struct x86_boot_cache *s)
{
	if (s)
		s->active = false;
}
#else
static inline struct x86_boot_cache *boot_cache_for(struct cpuinfo_x86 *c) { return NULL; }
static inline struct x86_boot_cache *x86_boot_cache_begin(struct cpuinfo_x86 *c) { return NULL; }
static inline void boot_cache_end(struct x86_boot_cache *s) { }
#endif

static inline void boot_cache_read(struct x86_boot_cache *s, u32 leaf, u32 sub, void *out)
{
#ifdef HAVE_X86_BOOT_DISCOVERY
	if (unlikely(s)) {
		x86_boot_cache_read(s, leaf, sub, out);
		return;
	}
#endif
	__cpuid_read(leaf, sub, out);
}
#endif
