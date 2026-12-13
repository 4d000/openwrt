# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=bcm63268-fap-offload
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define KernelPackage/bcm63268-fap-offload
  SUBMENU:=Network Support
  TITLE:=BCM63268 Open-Source FAP0 HW NAT & WFD Offload
  DEPENDS:=@TARGET_bmips_bcm63268 +kmod-nf-conntrack +kmod-br-netfilter
  FILES:= \
	$(PKG_BUILD_DIR)/bcm63268_fap_ct.ko \
	$(PKG_BUILD_DIR)/bcm63268_wfd_ul.ko
  AUTOLOAD:=$(call AutoLoad,90,bcm63268_fap_ct bcm63268_wfd_ul)
endef

define KernelPackage/bcm63268-fap-offload/description
  Open-source nf_conntrack -> FAP0 hardware NAT offload and bidirectional
  Wi-Fi Fast Data (WFD) acceleration modules for BCM63268/BCM63168 boards.
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,bcm63268-fap-offload))
