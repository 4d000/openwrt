# SPDX-License-Identifier: GPL-2.0-only
#
# Build the open-source BCM63168/BCM63268 FAP0 MIPS32 4KEc firmware and
# regenerate target/linux/bmips/files/drivers/net/ethernet/broadcom/bcm63268_fap_fw.h
#
# Example:
#   make CROSS_COMPILE=mips-openwrt-linux-

CROSS_COMPILE ?= mips-openwrt-linux-
CC := $(CROSS_COMPILE)gcc
LD := $(CROSS_COMPILE)ld
OBJCOPY := $(CROSS_COMPILE)objcopy

CFLAGS := -EB -march=4kec -msoft-float -Os -fno-pic -mno-abicalls \
          -ffreestanding -fno-builtin -fno-stack-protector -G 0 -Wall

all: fap0_enet_fw.bin

crt0.o: crt0.S
	$(CC) $(CFLAGS) -c -o $@ $<

fap0_enet_fw.o: fap0_enet_fw.c fap_shared.h
	$(CC) $(CFLAGS) -c -o $@ $<

fap0_enet_fw.elf: crt0.o fap0_enet_fw.o fap_c.ld
	$(LD) -EB -T fap_c.ld -o $@ crt0.o fap0_enet_fw.o

fap0_enet_fw.bin: fap0_enet_fw.elf
	$(OBJCOPY) -O binary $< $@

header: fap0_enet_fw.bin
	@{ \
		echo '/* SPDX-License-Identifier: GPL-2.0-only */'; \
		echo '/* Generated from package/kernel/bcm63268-fap-offload/fap-fw/fap0_enet_fw.c */'; \
		xxd -i $< | sed 's/fap0_enet_fw_bin/fap_fw_bin/g'; \
	} > ../../../../target/linux/bmips/files/drivers/net/ethernet/broadcom/bcm63268_fap_fw.h

clean:
	rm -f crt0.o fap0_enet_fw.o fap0_enet_fw.elf fap0_enet_fw.bin

.PHONY: all header clean
