// SPDX-License-Identifier: GPL-2.0-only
/*
 * Open-Source Bidirectional WFD (Wi-Fi Fast Data) Direct Bypass Module
 * - Dynamically learns wired LAN peers (lan1..lan4) on NF_BR_PRE_ROUTING and
 *   Wi-Fi clients (phy1-ap0 / phy0-ap0) into FAP0 wfd_stas[] with zero hardcoding.
 * - UL Fast-Path: Hooks post-reorder mac80211 RX (ieee80211_rx_handlers +
 *   ieee80211_deliver_skb_to_local_stack) and hands LAN-bound and WAN-SNAT frames
 *   directly to bcm63268_fap_wfd_ul_xmit() with coherent 128B partial TX flush.
 * - DL Shim (wfd0 -> phy1-ap0, wfd1 -> phy0-ap0): Zero-queue LLTX shim netdevs.
 */
#include <linux/module.h>
#include <linux/io.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/netfilter.h>
#include <linux/netfilter_bridge.h>
#include <linux/unaligned.h>
#include <linux/etherdevice.h>
#include <linux/if_ether.h>
#include <linux/rtnetlink.h>
#include "fap_shared.h"

#define FAP0_QSM_SHM_PHYS	0x10c06000UL
#define WFD_MAX_LAN_PEERS	16

extern int bcm63268_fap_wfd_ul_xmit(struct sk_buff *skb, u8 outer_port, u8 inner_port);
extern void bcm63268_register_b43_rx_bypass(int (*fn)(struct sk_buff *skb));

static bool rx_bypass = true;
module_param(rx_bypass, bool, 0644);
static unsigned long wfd_rx_bypass_hits;
module_param(wfd_rx_bypass_hits, ulong, 0444);
static unsigned long wfd_rx_fast_hits;
module_param(wfd_rx_fast_hits, ulong, 0444);
static unsigned long wfd_ul_hits;
module_param(wfd_ul_hits, ulong, 0444);
static unsigned long wfd_ul_nat_hits;
module_param(wfd_ul_nat_hits, ulong, 0444);
static unsigned long wfd_dl_shim_pkts;
module_param(wfd_dl_shim_pkts, ulong, 0444);

static char *wl0_name = "phy1-ap0";
module_param(wl0_name, charp, 0644);
static char *wl1_name = "phy0-ap0";
module_param(wl1_name, charp, 0644);

struct wfd_lan_peer {
	u8 mac[ETH_ALEN];
	u8 outer_port;
	u8 inner_port;
	u8 valid;
};

static struct wfd_lan_peer wfd_lan_peers[WFD_MAX_LAN_PEERS];
static volatile struct fap_psm_shared *wfd_fap_psm;

static inline u16 wfd_csum_add16(u16 old_csum, u16 delta)
{
	u32 s = (u32)(~old_csum & 0xFFFFU) + (u32)delta;
	s = (s & 0xFFFFU) + (s >> 16);
	s = (s & 0xFFFFU) + (s >> 16);
	return (u16)(~s & 0xFFFFU);
}

static inline u32 wfd_flow_hash(u32 sip, u32 dip, u16 sp, u16 dp, u8 proto)
{
	u32 h = sip ^ dip ^ ((u32)sp << 16 | dp) ^ proto;
	h ^= (h >> 16);
	h ^= (h >> 8);
	return h & FAP_FLOW_MASK;
}

static void wfd_learn_lan_peer(const u8 *mac, u8 outer, u8 inner)
{
	int i, empty = -1;

	if (is_multicast_ether_addr(mac))
		return;

	for (i = 0; i < WFD_MAX_LAN_PEERS; i++) {
		if (READ_ONCE(wfd_lan_peers[i].valid)) {
			if (ether_addr_equal(wfd_lan_peers[i].mac, mac)) {
				WRITE_ONCE(wfd_lan_peers[i].outer_port, outer);
				WRITE_ONCE(wfd_lan_peers[i].inner_port, inner);
				return;
			}
		} else if (empty < 0) {
			empty = i;
		}
	}

	i = (empty >= 0) ? empty : (mac[5] & (WFD_MAX_LAN_PEERS - 1));
	WRITE_ONCE(wfd_lan_peers[i].valid, 0);
	smp_wmb();
	ether_addr_copy(wfd_lan_peers[i].mac, mac);
	wfd_lan_peers[i].outer_port = outer;
	wfd_lan_peers[i].inner_port = inner;
	smp_wmb();
	WRITE_ONCE(wfd_lan_peers[i].valid, 1);
}

static inline bool wfd_lookup_lan_peer(const u8 *mac, u8 *outer, u8 *inner)
{
	int i;

	if (is_multicast_ether_addr(mac))
		return false;

	for (i = 0; i < WFD_MAX_LAN_PEERS; i++) {
		if (READ_ONCE(wfd_lan_peers[i].valid)) {
			smp_rmb();
			if (ether_addr_equal(wfd_lan_peers[i].mac, mac)) {
				*outer = READ_ONCE(wfd_lan_peers[i].outer_port);
				*inner = READ_ONCE(wfd_lan_peers[i].inner_port);
				return true;
			}
		}
	}
	return false;
}

struct wfd_shim_priv {
	const char *target_ifname;
	struct net_device *cached_dev;
};

static struct net_device *wfd_shim_devs[2];

static netdev_tx_t wfd_shim_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct wfd_shim_priv *p = netdev_priv(dev);
	struct net_device *wdev = READ_ONCE(p->cached_dev);

	if (unlikely(!wdev || !netif_running(wdev))) {
		wdev = dev_get_by_name_rcu(&init_net, p->target_ifname);
		if (unlikely(!wdev || !netif_running(wdev))) {
			kfree_skb(skb);
			return NETDEV_TX_OK;
		}
		WRITE_ONCE(p->cached_dev, wdev);
	}

	skb->dev = wdev;
	skb_reset_mac_header(skb);
	skb_set_network_header(skb, ETH_HLEN);
	skb->protocol = eth_hdr(skb)->h_proto;
	wfd_dl_shim_pkts++;
	dev_queue_xmit(skb);
	return NETDEV_TX_OK;
}

static const struct net_device_ops wfd_shim_ops = {
	.ndo_start_xmit = wfd_shim_xmit,
};

static void wfd_shim_setup(struct net_device *dev)
{
	ether_setup(dev);
	dev->netdev_ops = &wfd_shim_ops;
	dev->priv_flags |= IFF_NO_QUEUE;
	dev->lltx = true;
	eth_hw_addr_random(dev);
}

static int wfd_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	int i;

	if (event == NETDEV_UNREGISTER || event == NETDEV_DOWN) {
		for (i = 0; i < 2; i++) {
			if (!wfd_shim_devs[i])
				continue;
			struct wfd_shim_priv *p = netdev_priv(wfd_shim_devs[i]);
			if (READ_ONCE(p->cached_dev) == dev)
				WRITE_ONCE(p->cached_dev, NULL);
		}
	}
	return NOTIFY_DONE;
}

static struct notifier_block wfd_netdev_nb = {
	.notifier_call = wfd_netdev_event,
};

static unsigned int wfd_ul_hook(void *priv, struct sk_buff *skb,
				const struct nf_hook_state *state)
{
	const struct ethhdr *eth;
	const char *in_name;
	u8 o_port, i_port;

	if (!state->in)
		return NF_ACCEPT;

	in_name = state->in->name;
	eth = eth_hdr(skb);

	/* Dynamically learn wired LAN clients (lan1..lan4 -> outer=4, inner=1..4) */
	if (!strncmp(in_name, "lan", 3) && in_name[3] >= '1' && in_name[3] <= '4') {
		wfd_learn_lan_peer(eth->h_source, 4, (u8)(in_name[3] - '0'));
		return NF_ACCEPT;
	}

	if (strncmp(in_name, "phy", 3) != 0)
		return NF_ACCEPT;

	/* Auto-register Wi-Fi client MAC into FAP0 wfd_stas[] for zero-config L2 WFD DL! */
	if (wfd_fap_psm && !(eth->h_source[0] & 1)) {
		u8 didx = (in_name[3] == '1') ? 0 : 1;
		int slot = -1, i;
		for (i = 0; i < FAP_WFD_MAX_STAS; i++) {
			volatile struct fap_wfd_sta *s = &wfd_fap_psm->wfd_stas[i];
			if (s->flags & FAP_WFD_VALID) {
				if (s->mac[0] == eth->h_source[0] && s->mac[1] == eth->h_source[1] &&
				    s->mac[2] == eth->h_source[2] && s->mac[3] == eth->h_source[3] &&
				    s->mac[4] == eth->h_source[4] && s->mac[5] == eth->h_source[5]) {
					if (s->dev_idx != didx)
						s->dev_idx = didx;
					slot = -2;
					break;
				}
			} else if (slot < 0) {
				slot = i;
			}
		}
		if (slot >= 0) {
			volatile struct fap_wfd_sta *s = &wfd_fap_psm->wfd_stas[slot];
			for (i = 0; i < 6; i++)
				s->mac[i] = eth->h_source[i];
			s->dev_idx = didx;
			wmb();
			s->flags = FAP_WFD_VALID;
		}
	}

	if (wfd_lookup_lan_peer(eth->h_dest, &o_port, &i_port)) {
		skb_push(skb, ETH_HLEN);
		if (bcm63268_fap_wfd_ul_xmit(skb, o_port, i_port) == 0)
			wfd_ul_hits++;
		return NF_STOLEN;
	}

	/* Fused Wi-Fi -> WAN Hardware-Table SNAT + WFD UL Fast-Path */
	if (wfd_fap_psm && skb->protocol == htons(ETH_P_IP) && skb->len >= 40) {
		u8 *ip = skb->data;
		u8 proto;

		if (ip[0] == 0x45 && ip[8] > 1 &&
		    ((proto = ip[9]) == IPPROTO_TCP || proto == IPPROTO_UDP)) {
			u8 *l4 = ip + 20;
			u32 sip = ntohl(*(const __be32 *)(ip + 12));
			u32 dip = ntohl(*(const __be32 *)(ip + 16));
			u16 sp  = ntohs(*(const __be16 *)(l4 + 0));
			u16 dp  = ntohs(*(const __be16 *)(l4 + 2));
			volatile struct fap_flow_entry *f =
				&wfd_fap_psm->flows[wfd_flow_hash(sip, dip, sp, dp, proto)];

			if ((f->flags & (FAP_FLOW_VALID | FAP_FLOW_SNAT)) ==
			    (FAP_FLOW_VALID | FAP_FLOW_SNAT) &&
			    f->src_ip == sip && f->dst_ip == dip &&
			    f->src_port == sp && f->dst_port == dp &&
			    f->proto == proto && f->dst_dsa_port == 3 &&
			    !(proto == IPPROTO_TCP && (l4[13] & 0x07U))) {
				u16 csum;
				u8 *eh;
				int i;

				if (unlikely(skb_cow_head(skb, ETH_HLEN + 10) ||
					     skb_ensure_writable(skb, 40)))
					return NF_ACCEPT;
				ip = skb->data;
				l4 = ip + 20;

				ip[8]--;
				csum = ntohs(*(__be16 *)(ip + 10));
				*(__be16 *)(ip + 10) = htons(wfd_csum_add16(csum, f->ip_csum_delta));
				*(__be32 *)(ip + 12) = htonl(f->new_ip);
				*(__be16 *)(l4 + 0)  = htons(f->new_port);

				if (proto == IPPROTO_TCP) {
					csum = ntohs(*(__be16 *)(l4 + 16));
					*(__be16 *)(l4 + 16) = htons(wfd_csum_add16(csum, f->l4_csum_delta));
				} else {
					csum = ntohs(*(__be16 *)(l4 + 6));
					if (csum) {
						u16 nc = wfd_csum_add16(csum, f->l4_csum_delta);
						*(__be16 *)(l4 + 6) = htons(nc ? nc : 0xFFFF);
					}
				}

				eh = skb_push(skb, ETH_HLEN);
				for (i = 0; i < 6; i++) {
					eh[i]     = f->dst_mac[i];
					eh[6 + i] = f->src_mac[i];
				}
				eh[12] = 0x08;
				eh[13] = 0x00;

				if (bcm63268_fap_wfd_ul_xmit(skb, 3, 0xFF) == 0)
					wfd_ul_nat_hits++;
				return NF_STOLEN;
			}
		}
	}
	return NF_ACCEPT;
}

static int b43_wfd_rx_bypass(struct sk_buff *skb)
{
	const struct ethhdr *eth;
	u8 *ip, *l4, *eh;
	u8 proto, o_port, i_port;

	if (unlikely(!READ_ONCE(rx_bypass) || !wfd_fap_psm ||
		     !skb->dev || strncmp(skb->dev->name, "phy", 3) != 0 ||
		     skb->len < 40))
		return 0;

	/* Fast post-reorder 802.11 path from ieee80211_rx_handlers()!
	 * skb->mark == 0xFA908000 | (iv_len << 4) | mic_len.
	 * Zero mutation on miss so standard mac80211 handlers see untouched skb.
	 */
	if (likely((skb->mark & 0xFFFFFF00U) == 0xFA908000U)) {
		unsigned int iv_len = (skb->mark >> 4) & 0xFU;
		unsigned int mic_len = skb->mark & 0xFU;
		unsigned int ip_off = 26 + iv_len + 8;

		/* 1. Direct L2 Wi-Fi -> dynamically learned LAN peer (ToDS=1: addr2=SA, addr3=DA) */
		if (wfd_lookup_lan_peer(skb->data + 16, &o_port, &i_port)) {
			u8 da[6], sa[6];

			memcpy(da, skb->data + 16, 6);
			memcpy(sa, skb->data + 10, 6);
			if (mic_len)
				skb_trim(skb, skb->len - mic_len);
			skb_pull(skb, ip_off - ETH_HLEN);
			memcpy(skb->data, da, 6);
			memcpy(skb->data + 6, sa, 6);
			skb->data[12] = 0x08;
			skb->data[13] = 0x00;
			skb->mark = 0xFA90F457U;
			skb->protocol = htons(ETH_P_IP);
			skb_reset_mac_header(skb);
			skb_set_network_header(skb, ETH_HLEN);
			if (bcm63268_fap_wfd_ul_xmit(skb, o_port, i_port) == 0) {
				wfd_rx_bypass_hits++;
				wfd_rx_fast_hits++;
			}
			return 1;
		}

		/* 2. Fused Wi-Fi -> WAN Hardware-Table SNAT + WFD UL */
		ip = skb->data + ip_off;
		if (ip[0] != 0x45 || ip[8] <= 1)
			return 0;
		proto = ip[9];
		if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
			return 0;
		l4 = ip + 20;
		if (proto == IPPROTO_TCP && (l4[13] & 0x07U))
			return 0;
		{
			u32 sip = get_unaligned_be32(ip + 12);
			u32 dip = get_unaligned_be32(ip + 16);
			u16 sp  = get_unaligned_be16(l4 + 0);
			u16 dp  = get_unaligned_be16(l4 + 2);
			volatile struct fap_flow_entry *f =
				&wfd_fap_psm->flows[wfd_flow_hash(sip, dip, sp, dp, proto)];

			if ((f->flags & (FAP_FLOW_VALID | FAP_FLOW_SNAT)) ==
			    (FAP_FLOW_VALID | FAP_FLOW_SNAT) &&
			    f->src_ip == sip && f->dst_ip == dip &&
			    f->src_port == sp && f->dst_port == dp &&
			    f->proto == proto && f->dst_dsa_port == 3) {
				u16 csum;
				int i;

				if (mic_len)
					skb_trim(skb, skb->len - mic_len);
				eh = skb_pull(skb, ip_off - ETH_HLEN);
				ip = eh + ETH_HLEN;
				l4 = ip + 20;

				ip[8]--;
				csum = get_unaligned_be16(ip + 10);
				put_unaligned_be16(wfd_csum_add16(csum, f->ip_csum_delta), ip + 10);
				put_unaligned_be32(f->new_ip, ip + 12);
				put_unaligned_be16(f->new_port, l4 + 0);

				if (proto == IPPROTO_TCP) {
					csum = get_unaligned_be16(l4 + 16);
					put_unaligned_be16(wfd_csum_add16(csum, f->l4_csum_delta), l4 + 16);
				} else {
					csum = get_unaligned_be16(l4 + 6);
					if (csum) {
						u16 nc = wfd_csum_add16(csum, f->l4_csum_delta);
						put_unaligned_be16(nc ? nc : 0xFFFF, l4 + 6);
					}
				}

				for (i = 0; i < 6; i++) {
					eh[i]     = f->dst_mac[i];
					eh[6 + i] = f->src_mac[i];
				}
				eh[12] = 0x08;
				eh[13] = 0x00;
				skb->mark = 0xFA90F457U;
				skb->protocol = htons(ETH_P_IP);
				skb_reset_mac_header(skb);
				skb_set_network_header(skb, ETH_HLEN);

				if (bcm63268_fap_wfd_ul_xmit(skb, 3, 0xFF) == 0) {
					wfd_rx_bypass_hits++;
					wfd_rx_fast_hits++;
				}
				return 1;
			}
		}
		return 0;
	}

	/* Standard post-A-MSDU 802.3 path from ieee80211_deliver_skb_to_local_stack() */
	eth = eth_hdr(skb);

	if (wfd_lookup_lan_peer(eth->h_dest, &o_port, &i_port)) {
		skb_push(skb, ETH_HLEN);
		if (bcm63268_fap_wfd_ul_xmit(skb, o_port, i_port) == 0)
			wfd_rx_bypass_hits++;
		return 1;
	}

	ip = skb->data;
	if (ip[0] != 0x45 || ip[8] <= 1)
		return 0;
	proto = ip[9];
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return 0;
	l4 = ip + 20;
	if (proto == IPPROTO_TCP && (l4[13] & 0x07U))
		return 0;

	{
		u32 sip = get_unaligned_be32(ip + 12);
		u32 dip = get_unaligned_be32(ip + 16);
		u16 sp  = get_unaligned_be16(l4 + 0);
		u16 dp  = get_unaligned_be16(l4 + 2);
		volatile struct fap_flow_entry *f =
			&wfd_fap_psm->flows[wfd_flow_hash(sip, dip, sp, dp, proto)];

		if ((f->flags & (FAP_FLOW_VALID | FAP_FLOW_SNAT)) ==
		    (FAP_FLOW_VALID | FAP_FLOW_SNAT) &&
		    f->src_ip == sip && f->dst_ip == dip &&
		    f->src_port == sp && f->dst_port == dp &&
		    f->proto == proto && f->dst_dsa_port == 3) {
			u16 csum;
			int i;

			if (unlikely(skb_cow_head(skb, ETH_HLEN + 10) ||
				     skb_ensure_writable(skb, 40)))
				return 0;
			ip = skb->data;
			l4 = ip + 20;

			ip[8]--;
			csum = get_unaligned_be16(ip + 10);
			put_unaligned_be16(wfd_csum_add16(csum, f->ip_csum_delta), ip + 10);
			put_unaligned_be32(f->new_ip, ip + 12);
			put_unaligned_be16(f->new_port, l4 + 0);

			if (proto == IPPROTO_TCP) {
				csum = get_unaligned_be16(l4 + 16);
				put_unaligned_be16(wfd_csum_add16(csum, f->l4_csum_delta), l4 + 16);
			} else {
				csum = get_unaligned_be16(l4 + 6);
				if (csum) {
					u16 nc = wfd_csum_add16(csum, f->l4_csum_delta);
					put_unaligned_be16(nc ? nc : 0xFFFF, l4 + 6);
				}
			}

			eh = skb_push(skb, ETH_HLEN);
			for (i = 0; i < 6; i++) {
				eh[i]     = f->dst_mac[i];
				eh[6 + i] = f->src_mac[i];
			}
			eh[12] = 0x08;
			eh[13] = 0x00;

			if (bcm63268_fap_wfd_ul_xmit(skb, 3, 0xFF) == 0)
				wfd_rx_bypass_hits++;
			return 1;
		}
	}

	return 0;
}

static struct nf_hook_ops wfd_ul_ops = {
	.hook     = wfd_ul_hook,
	.pf       = NFPROTO_BRIDGE,
	.hooknum  = NF_BR_PRE_ROUTING,
	.priority = INT_MIN,
};

static int __init wfd_ul_init(void)
{
	const char *names[2] = { "wfd0", "wfd1" };
	const char *targets[2] = { wl0_name, wl1_name };
	int i, ret;

	wfd_fap_psm = (volatile struct fap_psm_shared *)
		      ioremap(FAP0_QSM_SHM_PHYS, sizeof(struct fap_psm_shared));

	register_netdevice_notifier(&wfd_netdev_nb);

	for (i = 0; i < 2; i++) {
		struct net_device *ndev = alloc_netdev(sizeof(struct wfd_shim_priv),
						       names[i], NET_NAME_ENUM,
						       wfd_shim_setup);
		if (!ndev) {
			ret = -ENOMEM;
			goto err_shims;
		}
		((struct wfd_shim_priv *)netdev_priv(ndev))->target_ifname = targets[i];
		ret = register_netdev(ndev);
		if (ret) {
			free_netdev(ndev);
			goto err_shims;
		}
		rtnl_lock();
		dev_open(ndev, NULL);
		rtnl_unlock();
		wfd_shim_devs[i] = ndev;
	}

	ret = nf_register_net_hook(&init_net, &wfd_ul_ops);
	if (ret)
		goto err_shims;

	bcm63268_register_b43_rx_bypass(b43_wfd_rx_bypass);
	pr_info("wfd_ul: Open-Source Bidirectional WFD + Dynamic LAN Peer Learning ACTIVE (wfd0->%s wfd1->%s)\n",
		wl0_name, wl1_name);
	return 0;

err_shims:
	for (i = 0; i < 2; i++) {
		if (wfd_shim_devs[i]) {
			unregister_netdev(wfd_shim_devs[i]);
			free_netdev(wfd_shim_devs[i]);
			wfd_shim_devs[i] = NULL;
		}
	}
	unregister_netdevice_notifier(&wfd_netdev_nb);
	return ret;
}

static void __exit wfd_ul_exit(void)
{
	int i;

	bcm63268_register_b43_rx_bypass(NULL);
	synchronize_rcu();
	nf_unregister_net_hook(&init_net, &wfd_ul_ops);
	for (i = 0; i < 2; i++) {
		if (wfd_shim_devs[i]) {
			unregister_netdev(wfd_shim_devs[i]);
			free_netdev(wfd_shim_devs[i]);
			wfd_shim_devs[i] = NULL;
		}
	}
	unregister_netdevice_notifier(&wfd_netdev_nb);
	if (wfd_fap_psm) {
		iounmap((void __iomem *)wfd_fap_psm);
		wfd_fap_psm = NULL;
	}
	pr_info("wfd_ul: unloaded (UL=%lu UL_NAT=%lu RX_bypass=%lu RX_fast=%lu DL_shim=%lu)\n",
		wfd_ul_hits, wfd_ul_nat_hits, wfd_rx_bypass_hits, wfd_rx_fast_hits, wfd_dl_shim_pkts);
}

module_init(wfd_ul_init);
module_exit(wfd_ul_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Open-Source BCM63168/BCM63268 Bidirectional WFD Direct FAP0 Bypass");
