/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Open-source MIPS32 4KEc C runtime startup for BCM63168/BCM63268 FAP0/FAP1
 * - Invalidates 4KEc I-Cache (16KB max, 16B lines)
 * - Enables cached KSEG0 (CP0 Config K0 = 3)
 * - Jumps from uncached 0xBFC0xxxx to cached 0x9FC0xxxx
 * - Sets stack pointer to top of 24KB 1-cycle PSM SRAM (0x80007FF0)
 * - Zeroes .bss in PSM SRAM and calls fap_main()
 */
	.section .text.entry, "ax"
	.set noreorder
	.globl _start
_start:
	mtc0	$zero, $12		/* Disable interrupts */
	ehb

	/* Invalidate 4KEc I-Cache (1024 lines * 16B = 16KB) */
	mtc0	$zero, $28		/* TagLo = 0 */
	ehb
	lui	$t0, 0x8000
	li	$t1, 1024
1:
	cache	0x08, 0($t0)		/* Index_Store_Tag_I */
	addiu	$t0, $t0, 16
	addiu	$t1, $t1, -1
	bnez	$t1, 1b
	nop

	/* Enable KSEG0 cacheable write-back (K0 = 3) */
	mfc0	$t0, $16
	ori	$t0, $t0, 7
	xori	$t0, $t0, 4
	mtc0	$t0, $16
	ehb

	/* Jump from 0xBFC0xxxx -> cached 0x9FC0xxxx */
	la	$t0, _cached_start
	jr	$t0
	nop

	.section .text, "ax"
_cached_start:
	/* Set stack at top of 64KB QSM SRAM (0xE0004000..0xE0013FFF) */
	lui	$sp, 0xE001
	ori	$sp, $sp, 0x3FF0

	/* Zero .bss in PSM SRAM */
	la	$t0, __bss_start
	la	$t1, __bss_end
2:
	beq	$t0, $t1, 3f
	nop
	sw	$zero, 0($t0)
	addiu	$t0, $t0, 4
	b	2b
	nop
3:
	/* Call C entry point fap_main() */
	la	$t9, fap_main
	jalr	$t9
	nop

4:
	b	4b
	nop
