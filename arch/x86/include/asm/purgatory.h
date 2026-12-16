/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_PURGATORY_H
#define _ASM_X86_PURGATORY_H

#ifndef __ASSEMBLER__
#include <linux/purgatory.h>

extern void purgatory(void);

/*
 * Registers for entering the kernel, defined in entry64.S with the layout of
 * struct kexec_entry64_regs.  Hidden, as kexec cannot relocate GOT accesses.
 */
extern const u64 entry64_regs[] __attribute__((visibility("hidden")));
#define ENTRY64_REGS_RSI	6
#endif	/* __ASSEMBLER__ */

#endif /* _ASM_X86_PURGATORY_H */
