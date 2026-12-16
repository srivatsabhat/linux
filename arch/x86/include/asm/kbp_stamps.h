/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_KBP_STAMPS_H
#define _ASM_X86_KBP_STAMPS_H

/*
 * TSC stamps for measuring the kexec boot path ("kbp"): purgatory, the
 * decompressor and the kernel proper record RDTSC at their transitions and
 * setup_arch() prints the result once the TSC frequency is known.
 *
 * This is a debug/measurement aid and not part of the x86 boot protocol.
 * kexec_file_load() adds a setup_data node of the private type below, with
 * all slots zero.  Nothing is recorded if the node is absent.
 */

#include <linux/types.h>
#include <asm/bootparam.h>

/* Private setup_data type, outside of the range used by the boot protocol */
#define SETUP_KBP_STAMPS	0x4b425031	/* "KBP1" */

struct kbp_stamps {
	u64 purg_start;		/* purgatory() entry */
	u64 purg_end;		/* purgatory() once the segments are verified */
	u64 decomp_start;	/* extract_kernel() entry */
	u64 decomp_end;		/* extract_kernel() before entering the kernel */
};

/* RDTSC at x86_64_start_kernel() entry */
extern u64 kbp_kernel_entry_tsc;

/*
 * Unordered RDTSC for all stages.  Purgatory cannot use rdtsc() from asm/tsc.h,
 * as that pulls in headers which conflict with its string helpers.
 */
static __always_inline u64 kbp_rdtsc(void)
{
	u32 lo, hi;

	asm volatile("rdtsc" : "=a" (lo), "=d" (hi));

	return ((u64)hi << 32) | lo;
}

/*
 * Find the stamps node for code that runs with physical == virtual addresses
 * ahead of the kernel proper.  The list is not trusted: bound the walk and
 * check the size of the node.
 */
static inline struct kbp_stamps *kbp_stamps_find(const struct boot_params *bp)
{
	unsigned long next = bp->hdr.setup_data;
	int i;

	for (i = 0; next && i < 32; i++) {
		struct setup_data *sd = (struct setup_data *)next;

		if (sd->type == SETUP_KBP_STAMPS &&
		    sd->len == sizeof(struct kbp_stamps))
			return (struct kbp_stamps *)sd->data;

		next = sd->next;
	}

	return NULL;
}

#endif /* _ASM_X86_KBP_STAMPS_H */
