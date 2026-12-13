/* SPDX-License-Identifier: GPL-2.0-only */
ENTRY(_start)
MEMORY {
	CODE (rx)  : ORIGIN = 0x9FC00000, LENGTH = 64K
	QSM  (rwx) : ORIGIN = 0xE0006000, LENGTH = 56K
}
SECTIONS {
	.text : {
		*(.text.entry)
		*(.text*)
		*(.rodata*)
	} > CODE

	/* Shared control/stats/flow block pinned at QSM +0x2000 (4KE: 0xE0006000, Host SMISBUS: 0x10C06000) */
	.psm_shared (NOLOAD) : {
		*(.psm_shared)
	} > QSM

	.bss (NOLOAD) : {
		__bss_start = .;
		*(.bss*)
		*(.sbss*)
		*(COMMON)
		. = ALIGN(4);
		__bss_end = .;
	} > QSM

	/DISCARD/ : {
		*(.reginfo)
		*(.MIPS.abiflags)
		*(.gnu.attributes)
		*(.comment)
		*(.note*)
	}
}
