// SPDX-License-Identifier: GPL-2.0-only
/*
 * purgatory: Runs between two kernels
 *
 * Copyright (C) 2014 Red Hat Inc.
 *
 * Author:
 *       Vivek Goyal <vgoyal@redhat.com>
 */

#include <linux/bug.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <crypto/sha2.h>
#include <asm/kbp_stamps.h>
#include <asm/purgatory.h>

#include "../boot/compressed/error.h"
#include "../boot/string.h"

/*
 * Set by kexec_file_load() unless this is a guest with encrypted memory.
 * There RDTSC can raise #VC or #VE, which purgatory has no handler for, so
 * it reads the TSC only if this is set.
 */
u8 purgatory_insns_ok __section(".kexec-purgatory");

u8 purgatory_sha256_digest[SHA256_DIGEST_SIZE] __section(".kexec-purgatory");

struct kexec_sha_region purgatory_sha_regions[KEXEC_SEGMENT_MAX] __section(".kexec-purgatory");

static bool verify_sha256_digest(void)
{
	struct kexec_sha_region *ptr, *end;
	u8 digest[SHA256_DIGEST_SIZE];
	struct sha256_ctx sctx;

	sha256_init(&sctx);
	end = purgatory_sha_regions + ARRAY_SIZE(purgatory_sha_regions);

	for (ptr = purgatory_sha_regions; ptr < end; ptr++)
		sha256_update(&sctx, (const u8 *)(ptr->start), ptr->len);

	sha256_final(&sctx, digest);

	return !memcmp(digest, purgatory_sha256_digest, sizeof(digest));
}

void purgatory(void)
{
	struct kbp_stamps *stamps;
	u64 start = 0, end;

	if (purgatory_insns_ok)
		start = kbp_rdtsc();

	if (!verify_sha256_digest()) {
		/* loop forever */
		for (;;)
			;
	}

	/* Without RDTSC there is nothing to record */
	if (!purgatory_insns_ok)
		return;

	end = kbp_rdtsc();

	/*
	 * The segment holding the stamps is covered by the digest, so record
	 * them only now.  The kernel is entered with boot_params in %rsi.
	 */
	stamps = kbp_stamps_find((const struct boot_params *)entry64_regs[ENTRY64_REGS_RSI]);
	if (stamps) {
		stamps->purg_start = start;
		stamps->purg_end = end;
	}
}

/*
 * Defined in order to reuse memcpy() and memset() from
 * arch/x86/boot/compressed/string.c
 */
void warn(const char *msg) {}
