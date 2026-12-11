/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SMPBOOT_H
#define SMPBOOT_H

#include "boot-prep.h"

struct task_struct;

#ifdef CONFIG_GENERIC_SMP_IDLE_THREAD
struct task_struct *idle_thread_get(unsigned int cpu);
void idle_thread_set_boot_cpu(void);
void idle_threads_init(void);
#else
static inline struct task_struct *idle_thread_get(unsigned int cpu) { return NULL; }
static inline void idle_thread_set_boot_cpu(void) { }
static inline void idle_threads_init(void) { }
#endif

#ifdef CONFIG_SMP
u64 __init smp_boot_start_stamp(void);
#endif

#if defined(CONFIG_GENERIC_SMP_IDLE_THREAD) && defined(HAVE_CPUHP_BOOT_PREFETCH)
int __init boot_idle_prepare_cpu(unsigned int cpu);
void __init boot_idle_fallback(void);
void __init boot_idle_finish(void);
void __init boot_idle_launch_stamps(u64 first_kick, u64 first_full);
void __init boot_idle_report(const char *clock);
#else
static inline int boot_idle_prepare_cpu(unsigned int cpu) { return 0; }
static inline void boot_idle_fallback(void) { }
static inline void boot_idle_finish(void) { }
static inline void boot_idle_launch_stamps(u64 first_kick, u64 first_full) { }
static inline void boot_idle_report(const char *clock) { }
#endif

int smpboot_create_threads(unsigned int cpu);
int __init boot_owner_idle_prepare(unsigned int cpu);
bool __init smpboot_ctrlprep_supported(void);
#ifdef HAVE_CPUHP_BOOT_PREFETCH
bool __init smpboot_elastic_catalogue_ok(void);
unsigned long __init smpboot_elastic_generation(void);
#else
static inline bool smpboot_elastic_catalogue_ok(void) { return false; }
#endif
int smpboot_park_threads(unsigned int cpu);
int smpboot_unpark_threads(unsigned int cpu);

void __init cpuhp_threads_init(void);

#endif
