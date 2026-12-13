/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Open-source BCM63168/BCM63268 FAP0 Hardware Offload Engine for bcm6368-enetsw
 * Zero Broadcom binary blobs — runs our open-source 400 MHz MIPS32 4KEc C firmware.
 */
#ifndef _BCM63268_FAP_OFFLOAD_H_
#define _BCM63268_FAP_OFFLOAD_H_

#include <linux/io.h>
#include <linux/irqdomain.h>
#include <linux/of.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/inet.h>
#include <linux/rtnetlink.h>
#include "bcm63268_fap_shared.h"
#include "bcm63268_fap_fw.h"

#define FAP_PERF_BLK_ENABLES	0x10000004UL
#define FAP_PERF_SOFTRESETB	0x10000010UL
#define FAP_TIMR_CLK_RST_CTL	0x100000acUL
#define FAP_MISC_IDDQ_CTRL	0x1000184cUL
#define FAP_MIPS_SMISB_CTRL	0xFF400030UL
#define FAP_SMISB_CTRL_VAL	0x10C00001U

#define FAP0_CLK_EN_BIT		BIT(7)
#define FAP0_SOFT_RST_BIT	BIT(13)
#define FAP1_PLL_CLKEN_BIT	BIT(11)
#define FAP_MISC_IDDQ_BIT	BIT(11)

#define FAP0_CTRL_PHYS		0x10c01000UL
#define FAP0_QSM_SHM_PHYS	0x10c06000UL
#define FAP0_HWIRQ		24

#define FAP_REG_IRQ_MIPS_MASK	0x08
#define FAP_REG_IRQ_MIPS_STS	0x0c
#define FAP_IRQ_HOST_DQM	BIT(3)
#define FAP_REG_ADDR1_MASK	0x6c
#define FAP_REG_ADDR1_BASE_IN	0x70
#define FAP_REG_ADDR1_BASE_OUT	0x74
#define FAP_REG_ADDR2_MASK	0x78
#define FAP_REG_ADDR2_BASE_IN	0x7c
#define FAP_REG_ADDR2_BASE_OUT	0x80
#define FAP_REG_SCRATCH		0x84
#define FAP_REG_SOFT_RESETS	0x8c

#define FAP_DQM_CFG		0x800
#define FAP_DQM_MIPS_NE_MSK	0x814
#define FAP_DQM_NE_STS		0x818
#define FAP_DQM_QUEUE_RST	0x81c
#define FAP_DQM_NOT_EMPTY	0x820
#define FAP_DQMQ_SIZE(q)	(0xa00 + (q) * 16 + 0x00)
#define FAP_DQMQ_CFGA(q)	(0xa00 + (q) * 16 + 0x04)
#define FAP_DQMQ_CFGB(q)	(0xa00 + (q) * 16 + 0x08)
#define FAP_DQMQ_STS(q)		(0xa00 + (q) * 16 + 0x0c)
#define FAP_DQMQ_DATA0(q)	(0xc00 + (q) * 16 + 0x00)
#define FAP_DQMQ_DATA1(q)	(0xc00 + (q) * 16 + 0x04)

static inline u16 fap_fold_csum(u32 s)
{
	while (s >> 16)
		s = (s & 0xFFFFU) + (s >> 16);
	return (u16)s;
}

static inline u16 fap_rfc1624_d32(u32 old_v, u32 new_v)
{
	u32 s = ((~old_v >> 16) & 0xFFFFU) + (~old_v & 0xFFFFU) +
		((new_v >> 16) & 0xFFFFU) + (new_v & 0xFFFFU);
	return fap_fold_csum(s);
}

static inline u16 fap_rfc1624_d16(u16 old_v, u16 new_v)
{
	return fap_fold_csum((~old_v & 0xFFFFU) + new_v);
}

static inline u32 fap_flow_hash_host(u32 sip, u32 dip, u16 sp, u16 dp, u8 proto)
{
	u32 h = sip ^ dip ^ ((u32)sp << 16 | dp) ^ proto;
	h ^= (h >> 16);
	h ^= (h >> 8);
	return h & FAP_FLOW_MASK;
}

static volatile struct fap_psm_shared *fap0_proc_psm;
static bool fap0_want_active = true;
static struct net_device *fap0_ndev;
static struct net_device *fap0_wfd_devs[4];

int bcm63268_fap_wfd_ul_xmit(struct sk_buff *skb, u8 outer_port, u8 inner_port);

static int fap0_proc_show(struct seq_file *m, void *v)
{
	volatile struct fap_psm_shared *p = fap0_proc_psm;
	int i, active = 0, wfd_active = 0;

	if (!p) {
		seq_printf(m, "FAP0: inactive (want=%d). Write 'start' or 'stop' to /proc/fap0\n",
			   fap0_want_active ? 1 : 0);
		return 0;
	}
	for (i = 0; i < FAP_FLOW_SIZE; i++) {
		if (p->flows[i].flags & FAP_FLOW_VALID)
			active++;
	}
	for (i = 0; i < FAP_WFD_MAX_STAS; i++) {
		if (p->wfd_stas[i].flags & FAP_WFD_VALID)
			wfd_active++;
	}
	seq_printf(m, "magic=0x%08x mode=%u ack=%u heartbeat=%u\n",
		   p->magic, p->mode, p->cmd_ack, p->heartbeat);
	seq_printf(m, "rx_pkts=%u rx_bytes=%u rx_drops=%u dqm_rx_batches=%u\n",
		   p->rx_pkts, p->rx_bytes, p->rx_drops, p->dqm_rx_batches);
	seq_printf(m, "tx_pkts=%u tx_bytes=%u dqm_tx_batches=%u\n",
		   p->tx_pkts, p->tx_bytes, p->dqm_tx_batches);
	seq_printf(m, "fp_nat_pkts=%u fp_nat_bytes=%u active_flows=%d\n",
		   p->fp_nat_pkts, p->fp_nat_bytes, active);
	seq_printf(m, "wfd_dl_pkts=%u wfd_dl_bytes=%u wfd_stas=%d\n",
		   p->wfd_dl_pkts, p->wfd_dl_bytes, wfd_active);
	for (i = 0; i < FAP_WFD_MAX_STAS; i++) {
		if (p->wfd_stas[i].flags & FAP_WFD_VALID) {
			u8 d = p->wfd_stas[i].dev_idx & 3;
			seq_printf(m, "wfd[%d]: mac=%02x:%02x:%02x:%02x:%02x:%02x dev=%s hits=%u\n",
				   i, p->wfd_stas[i].mac[0], p->wfd_stas[i].mac[1],
				   p->wfd_stas[i].mac[2], p->wfd_stas[i].mac[3],
				   p->wfd_stas[i].mac[4], p->wfd_stas[i].mac[5],
				   fap0_wfd_devs[d] ? fap0_wfd_devs[d]->name : "none",
				   p->wfd_stas[i].hit_pkts);
		}
	}
	for (i = 0; i < FAP_FLOW_SIZE; i++) {
		if (p->flows[i].flags & FAP_FLOW_VALID) {
			seq_printf(m, "flow[%d]: %pI4h:%u -> %pI4h:%u proto=%u flags=0x%x new=%pI4h:%u dport=%u hits=%u\n",
				   i, &p->flows[i].src_ip, p->flows[i].src_port,
				   &p->flows[i].dst_ip, p->flows[i].dst_port,
				   p->flows[i].proto, p->flows[i].flags,
				   &p->flows[i].new_ip, p->flows[i].new_port,
				   p->flows[i].dst_dsa_port, p->flows[i].hit_pkts);
		}
	}
	return 0;
}

static ssize_t fap0_proc_write(struct file *file, const char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	volatile struct fap_psm_shared *p = fap0_proc_psm;
	char buf[160];
	size_t len = min(count, sizeof(buf) - 1);

	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';

	if (!strncmp(buf, "start", 5)) {
		fap0_want_active = true;
		if (fap0_ndev && netif_running(fap0_ndev)) {
			rtnl_lock();
			dev_close(fap0_ndev);
			dev_open(fap0_ndev, NULL);
			rtnl_unlock();
		}
		return count;
	}
	if (!strncmp(buf, "stop", 4)) {
		fap0_want_active = false;
		if (fap0_ndev && netif_running(fap0_ndev)) {
			rtnl_lock();
			dev_close(fap0_ndev);
			dev_open(fap0_ndev, NULL);
			rtnl_unlock();
		}
		return count;
	}

	if (!p)
		return -ENODEV;

	if (!strncmp(buf, "wfd_clear", 9)) {
		int i;
		for (i = 0; i < FAP_WFD_MAX_STAS; i++)
			p->wfd_stas[i].flags = 0;
		wmb();
		for (i = 0; i < 4; i++) {
			if (fap0_wfd_devs[i]) {
				dev_put(fap0_wfd_devs[i]);
				fap0_wfd_devs[i] = NULL;
			}
		}
		return count;
	}
	/* Format: wfd_add <mac> <ifname> */
	if (!strncmp(buf, "wfd_add ", 8)) {
		unsigned int m[6];
		char ifn[IFNAMSIZ];
		if (sscanf(buf + 8, "%x:%x:%x:%x:%x:%x %15s",
			   &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], ifn) == 7) {
			struct net_device *wdev = dev_get_by_name(&init_net, ifn);
			if (wdev) {
				int didx = -1, sidx = -1, i;
				for (i = 0; i < 4; i++) {
					if (fap0_wfd_devs[i] == wdev) { didx = i; dev_put(wdev); break; }
					if (!fap0_wfd_devs[i] && didx < 0) didx = i;
				}
				if (didx >= 0) {
					if (!fap0_wfd_devs[didx])
						fap0_wfd_devs[didx] = wdev;
					for (i = 0; i < FAP_WFD_MAX_STAS; i++) {
						if (!(p->wfd_stas[i].flags & FAP_WFD_VALID)) { sidx = i; break; }
					}
					if (sidx >= 0) {
						p->wfd_stas[sidx].flags = 0;
						wmb();
						for (i = 0; i < 6; i++)
							p->wfd_stas[sidx].mac[i] = (u8)m[i];
						p->wfd_stas[sidx].dev_idx = (u8)didx;
						p->wfd_stas[sidx].hit_pkts = 0;
						p->wfd_stas[sidx].hit_bytes = 0;
						wmb();
						p->wfd_stas[sidx].flags = FAP_WFD_VALID;
						wmb();
					}
				} else {
					dev_put(wdev);
				}
			}
		}
		return count;
	}

	if (!strncmp(buf, "clear", 5)) {
		int i;
		for (i = 0; i < FAP_FLOW_SIZE; i++)
			p->flows[i].flags = 0;
		wmb();
		return count;
	}
	/* Format: add <sip> <dip> <sp> <dp> <proto> <snat|dnat> <new_ip> <new_port> <dsa_port> <dst_mac> <src_mac> */
	if (!strncmp(buf, "add ", 4)) {
		char sip_s[20], dip_s[20], nip_s[20], dir_s[8];
		unsigned int sp, dp, proto, nport, dport;
		unsigned int dm[6], sm[6];
		u32 sip, dip, nip, h;
		u8 flags = FAP_FLOW_VALID;

		if (sscanf(buf + 4,
			   "%19s %19s %u %u %u %7s %19s %u %u %x:%x:%x:%x:%x:%x %x:%x:%x:%x:%x:%x",
			   sip_s, dip_s, &sp, &dp, &proto, dir_s, nip_s, &nport, &dport,
			   &dm[0], &dm[1], &dm[2], &dm[3], &dm[4], &dm[5],
			   &sm[0], &sm[1], &sm[2], &sm[3], &sm[4], &sm[5]) == 21) {
			sip = ntohl(in_aton(sip_s));
			dip = ntohl(in_aton(dip_s));
			nip = ntohl(in_aton(nip_s));
			h = fap_flow_hash_host(sip, dip, sp, dp, proto);
			if (!strcmp(dir_s, "snat")) {
				flags |= FAP_FLOW_SNAT;
				p->flows[h].ip_csum_delta = fap_fold_csum(
					(u32)fap_rfc1624_d32(sip, nip) +
					(u32)fap_rfc1624_d16((64 << 8) | proto, (63 << 8) | proto));
				p->flows[h].l4_csum_delta = fap_fold_csum(
					(u32)fap_rfc1624_d32(sip, nip) +
					(u32)fap_rfc1624_d16(sp, nport));
			} else {
				flags |= FAP_FLOW_DNAT;
				p->flows[h].ip_csum_delta = fap_fold_csum(
					(u32)fap_rfc1624_d32(dip, nip) +
					(u32)fap_rfc1624_d16((64 << 8) | proto, (63 << 8) | proto));
				p->flows[h].l4_csum_delta = fap_fold_csum(
					(u32)fap_rfc1624_d32(dip, nip) +
					(u32)fap_rfc1624_d16(dp, nport));
			}
			p->flows[h].flags = 0;
			wmb();
			p->flows[h].src_ip = sip;
			p->flows[h].dst_ip = dip;
			p->flows[h].src_port = sp;
			p->flows[h].dst_port = dp;
			p->flows[h].proto = proto;
			p->flows[h].dst_dsa_port = dport;
			p->flows[h].new_ip = nip;
			p->flows[h].new_port = nport;
			p->flows[h].hit_pkts = 0;
			p->flows[h].hit_bytes = 0;
			for (int k = 0; k < 6; k++) {
				p->flows[h].dst_mac[k] = (u8)dm[k];
				p->flows[h].src_mac[k] = (u8)sm[k];
			}
			wmb();
			p->flows[h].flags = flags;
			wmb();
		}
	}
	return count;
}

static int fap0_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, fap0_proc_show, NULL);
}

static const struct proc_ops fap0_proc_ops = {
	.proc_open    = fap0_proc_open,
	.proc_read    = seq_read,
	.proc_write   = fap0_proc_write,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

#endif /* _BCM63268_FAP_OFFLOAD_H_ */
