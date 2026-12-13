// SPDX-License-Identifier: GPL-2.0-only
/*
 * bcm63268_fap_ct.c — Automatic nf_conntrack -> Open-Source FAP0 Hardware NAT Offload
 *
 * Hooks NF_INET_POST_ROUTING on IPv4 TCP/UDP NAT flows (LAN/Wi-Fi <-> WAN) and
 * automatically programs both SNAT and DNAT directions into FAP0's 1-cycle
 * PSM SRAM flow table (0x10C06000) with RFC 1624 checksum deltas and VD625
 * Dual-DSA switch port tags (wan = outer 3 / 6B, lan1..lan4 = outer 4, inner 1..4 / 10B,
 * phy1-ap0/phy0-ap0 = fused DNAT + WFD DL).
 *
 * Uses a lightweight NF_BR_PRE_ROUTING MAC->port cache instead of br_fdb_find_port()
 * so resolution in softirq is 100% lockless and free of RTNL assertion warnings.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/io.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_bridge.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <net/route.h>
#include <net/arp.h>
#include <net/neighbour.h>
#include <net/netfilter/nf_conntrack.h>
#include "fap_shared.h"

#define FAP0_QSM_SHM_PHYS	0x10c06000UL
#define FAP_BR_MAX_PEERS	32

struct fap_br_peer {
	u8 mac[ETH_ALEN];
	u8 outer;
	u8 inner;
	u8 extra_flags;
	u8 valid;
};

static struct fap_br_peer fap_br_peers[FAP_BR_MAX_PEERS];
static volatile struct fap_psm_shared *fap_psm;
static unsigned long ct_offloaded_flows;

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

static inline u32 fap_flow_hash(u32 sip, u32 dip, u16 sp, u16 dp, u8 proto)
{
	u32 h = sip ^ dip ^ ((u32)sp << 16 | dp) ^ proto;

	h ^= (h >> 16);
	h ^= (h >> 8);
	return h & FAP_FLOW_MASK;
}

static void fap_br_learn_peer(const u8 *mac, u8 outer, u8 inner, u8 extra_flags)
{
	int i, empty = -1;

	if (is_multicast_ether_addr(mac))
		return;

	for (i = 0; i < FAP_BR_MAX_PEERS; i++) {
		if (READ_ONCE(fap_br_peers[i].valid)) {
			if (ether_addr_equal(fap_br_peers[i].mac, mac)) {
				WRITE_ONCE(fap_br_peers[i].outer, outer);
				WRITE_ONCE(fap_br_peers[i].inner, inner);
				WRITE_ONCE(fap_br_peers[i].extra_flags, extra_flags);
				return;
			}
		} else if (empty < 0) {
			empty = i;
		}
	}

	i = (empty >= 0) ? empty : (mac[5] & (FAP_BR_MAX_PEERS - 1));
	WRITE_ONCE(fap_br_peers[i].valid, 0);
	smp_wmb();
	ether_addr_copy(fap_br_peers[i].mac, mac);
	fap_br_peers[i].outer = outer;
	fap_br_peers[i].inner = inner;
	fap_br_peers[i].extra_flags = extra_flags;
	smp_wmb();
	WRITE_ONCE(fap_br_peers[i].valid, 1);
}

static unsigned int fap_ct_br_learn(void *priv, struct sk_buff *skb,
				    const struct nf_hook_state *state)
{
	const struct ethhdr *eth;
	const char *name;

	if (!state->in)
		return NF_ACCEPT;

	name = state->in->name;
	eth = eth_hdr(skb);

	if (!strncmp(name, "lan", 3) && name[3] >= '1' && name[3] <= '4') {
		fap_br_learn_peer(eth->h_source, 4, (u8)(name[3] - '0'), 0);
	} else if (!strncmp(name, "phy", 3)) {
		u8 wfd_idx = (name[3] == '1') ? 0 : 1;
		fap_br_learn_peer(eth->h_source, wfd_idx, 0, FAP_FLOW_WFD_DL);
	}

	return NF_ACCEPT;
}

static int resolve_dsa_ports(struct net_device *out, const u8 *dmac,
			     u8 *outer, u8 *inner, u8 *extra_flags)
{
	int i;

	*extra_flags = 0;
	if (!out)
		return -1;
	if (!strcmp(out->name, "wan")) {
		*outer = 3;
		*inner = 0;
		return 0;
	}
	if (!strncmp(out->name, "lan", 3) && out->name[3] >= '1' && out->name[3] <= '4') {
		*outer = 4;
		*inner = (u8)(out->name[3] - '0');
		return 0;
	}
	if (netif_is_bridge_master(out) && dmac) {
		for (i = 0; i < FAP_BR_MAX_PEERS; i++) {
			if (READ_ONCE(fap_br_peers[i].valid)) {
				smp_rmb();
				if (ether_addr_equal(fap_br_peers[i].mac, dmac)) {
					*outer = READ_ONCE(fap_br_peers[i].outer);
					*inner = READ_ONCE(fap_br_peers[i].inner);
					*extra_flags = READ_ONCE(fap_br_peers[i].extra_flags);
					return 0;
				}
			}
		}
	}
	return -1;
}

static void program_fap_flow(u32 sip, u32 dip, u16 sp, u16 dp, u8 proto,
			     u8 nat_flag, u32 new_ip, u16 new_port,
			     u8 outer_port, u8 inner_port,
			     const u8 *dst_mac, const u8 *src_mac)
{
	volatile struct fap_flow_entry *f;
	u32 old_ip = (nat_flag & FAP_FLOW_SNAT) ? sip : dip;
	u16 old_port = (nat_flag & FAP_FLOW_SNAT) ? sp : dp;
	u16 d_ip, d_port, ip_delta, l4_delta;
	int i;

	if (!fap_psm || fap_psm->magic != FAP_PSM_MAGIC || fap_psm->mode != 1)
		return;

	f = &fap_psm->flows[fap_flow_hash(sip, dip, sp, dp, proto)];
	if ((f->flags & FAP_FLOW_VALID) &&
	    f->src_ip == sip && f->dst_ip == dip &&
	    f->src_port == sp && f->dst_port == dp &&
	    f->proto == proto)
		return; /* already programmed */

	d_ip = fap_rfc1624_d32(old_ip, new_ip);
	d_port = fap_rfc1624_d16(old_port, new_port);
	/* TTL decrement by 1 is -0x0100 = 0xFEFF in 1's-complement un-inverted delta */
	ip_delta = fap_fold_csum((u32)d_ip + 0xFEFFU);
	l4_delta = fap_fold_csum((u32)d_ip + (u32)d_port);

	f->flags = 0;
	wmb();
	f->src_ip = sip;
	f->dst_ip = dip;
	f->src_port = sp;
	f->dst_port = dp;
	f->proto = proto;
	f->dst_dsa_port = outer_port;
	f->pad = inner_port;
	f->new_ip = new_ip;
	f->new_port = new_port;
	f->ip_csum_delta = ip_delta;
	f->l4_csum_delta = l4_delta;
	for (i = 0; i < 6; i++) {
		f->dst_mac[i] = dst_mac[i];
		f->src_mac[i] = src_mac[i];
	}
	f->hit_pkts = 0;
	f->hit_bytes = 0;
	wmb();
	f->flags = FAP_FLOW_VALID | nat_flag;
	wmb();
	ct_offloaded_flows++;
}

static unsigned int fap_ct_postrouting(void *priv, struct sk_buff *skb,
				       const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct iphdr *iph;
	struct rtable *rt;
	struct neighbour *n;
	u8 outer_port, inner_port, extra_flags;
	const struct nf_conntrack_tuple *orig, *repl;
	u8 proto;

	if (!fap_psm || fap_psm->mode != 1)
		return NF_ACCEPT;

	ct = nf_ct_get(skb, &ctinfo);
	if (!ct || !(ct->status & IPS_ASSURED) || !(ct->status & IPS_NAT_MASK))
		return NF_ACCEPT;

	if (ctinfo != IP_CT_ESTABLISHED && ctinfo != IP_CT_ESTABLISHED_REPLY)
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (!iph || iph->version != 4 || iph->ihl != 5)
		return NF_ACCEPT;

	proto = iph->protocol;
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return NF_ACCEPT;

	if (proto == IPPROTO_TCP) {
		struct tcphdr *th = (struct tcphdr *)((u8 *)iph + 20);
		if (th->syn || th->fin || th->rst)
			return NF_ACCEPT;
	}

	rt = skb_rtable(skb);
	if (!rt)
		return NF_ACCEPT;

	rcu_read_lock();
	n = ip_neigh_for_gw(rt, skb, &(bool){false});
	if (!IS_ERR_OR_NULL(n) && (n->nud_state & NUD_VALID)) {
		u8 dmac[6];

		memcpy(dmac, n->ha, 6);
		rcu_read_unlock();

		if (resolve_dsa_ports(state->out, dmac, &outer_port, &inner_port, &extra_flags) < 0)
			return NF_ACCEPT;

		orig = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
		repl = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;

		if (CTINFO2DIR(ctinfo) == IP_CT_DIR_ORIGINAL) {
			/* LAN -> WAN (SNAT): match orig tuple, rewrite src to repl.dst */
			program_fap_flow(ntohl(orig->src.u3.ip),
					 ntohl(orig->dst.u3.ip),
					 ntohs(orig->src.u.all),
					 ntohs(orig->dst.u.all),
					 proto, FAP_FLOW_SNAT,
					 ntohl(repl->dst.u3.ip),
					 ntohs(repl->dst.u.all),
					 outer_port, inner_port,
					 dmac, state->out->dev_addr);
		} else {
			/* WAN -> LAN/Wi-Fi (DNAT, or fused DNAT + WFD DL): match repl tuple, rewrite dst to orig.src */
			program_fap_flow(ntohl(repl->src.u3.ip),
					 ntohl(repl->dst.u3.ip),
					 ntohs(repl->src.u.all),
					 ntohs(repl->dst.u.all),
					 proto, FAP_FLOW_DNAT | extra_flags,
					 ntohl(orig->src.u3.ip),
					 ntohs(orig->src.u.all),
					 outer_port, inner_port,
					 dmac, state->out->dev_addr);
		}
		return NF_ACCEPT;
	}
	rcu_read_unlock();
	return NF_ACCEPT;
}

static const struct nf_hook_ops fap_ct_hooks[] = {
	{
		.hook		= fap_ct_br_learn,
		.pf		= NFPROTO_BRIDGE,
		.hooknum	= NF_BR_PRE_ROUTING,
		.priority	= INT_MIN + 1,
	},
	{
		.hook		= fap_ct_postrouting,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP_PRI_LAST,
	},
};

static int __init fap_ct_init(void)
{
	int err;

	fap_psm = (volatile struct fap_psm_shared *)
		  ioremap(FAP0_QSM_SHM_PHYS, sizeof(struct fap_psm_shared));
	if (!fap_psm)
		return -ENOMEM;

	err = nf_register_net_hooks(&init_net, fap_ct_hooks, ARRAY_SIZE(fap_ct_hooks));
	if (err) {
		iounmap((void __iomem *)fap_psm);
		fap_psm = NULL;
		return err;
	}
	pr_info("fap_ct: Automatic nf_conntrack -> FAP0 Hardware NAT offload ACTIVE (PSM magic=0x%08x)\n",
		fap_psm->magic);
	return 0;
}

static void __exit fap_ct_exit(void)
{
	int i;

	nf_unregister_net_hooks(&init_net, fap_ct_hooks, ARRAY_SIZE(fap_ct_hooks));
	if (fap_psm) {
		pr_info("fap_ct: FAP0 stats rx=%u drops=%u fp_nat=%u wfd_dl=%u sta0_flags=%x sta0_hits=%u\n",
			fap_psm->rx_pkts, fap_psm->rx_drops, fap_psm->fp_nat_pkts,
			fap_psm->wfd_dl_pkts, fap_psm->wfd_stas[0].flags, fap_psm->wfd_stas[0].hit_pkts);
		for (i = 0; i < FAP_FLOW_SIZE; i++)
			fap_psm->flows[i].flags = 0;
		wmb();
		iounmap((void __iomem *)fap_psm);
		fap_psm = NULL;
	}
	pr_info("fap_ct: unloaded (offloaded %lu flows)\n", ct_offloaded_flows);
}

module_init(fap_ct_init);
module_exit(fap_ct_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Automatic nf_conntrack -> Open-Source FAP0 Hardware NAT Offload");
