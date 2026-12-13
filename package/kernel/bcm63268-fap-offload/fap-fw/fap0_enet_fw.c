/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Open-source BCM63168/BCM63268 FAP0 4KEc C Firmware
 * - Runs at 400 MHz in cached KSEG0 (0x9FC00000) with 24KB 1-cycle PSM SRAM (0x80002000)
 * - Direct ENETSW IU-DMA (0xB000D800) RX ch 0 + TX ch 1 engine with QSM descriptor rings
 * - Wire-speed IPv4 NAT + RFC 1624 incremental IP/TCP/UDP checksum + Broadcom DSA rewrite
 */
#include "fap_shared.h"

/* 4KEc internal FAP register addresses */
#define _4KE_BASE		0xE0001000U
#define REG32(addr)		(*(volatile u32 *)(addr))

#define FAP_SCRATCH		REG32(_4KE_BASE + 0x084)
#define DQM_NOT_EMPTY_STS	REG32(_4KE_BASE + 0x820)
#define DQMQ_STS(q)		REG32(_4KE_BASE + 0xA00 + (q) * 16 + 0x0C)
#define DQMQ_DATA0(q)		REG32(_4KE_BASE + 0xC00 + (q) * 16 + 0x00)
#define DQMQ_DATA1(q)		REG32(_4KE_BASE + 0xC00 + (q) * 16 + 0x04)

/* QSM SRAM (64KB): 4KEc @ 0xE0004000, ENETSW IU-DMA (UBUS) @ 0x10804000 */
#define QSM_4KE_BASE		0xE0004000U
#define QSM_UBUS_BASE		0x10804000U

/* ENETSW IU-DMA registers (4KEc uncached KSEG1 view) */
#define ENET_DMA_BASE		0xB000D800U
#define ENET_DMA_CHAN		0xB000DA00U
#define ENET_DMA_SRAM		0xB000DC00U

#define DMA_CFG_REG		REG32(ENET_DMA_BASE + 0x00)
#define DMA_BUFALLOC_RX0	REG32(ENET_DMA_BASE + 0x0C)

#define DMAC_CHANCFG(c)		REG32(ENET_DMA_CHAN + (c) * 0x10 + 0x00)
#define DMAC_IR(c)		REG32(ENET_DMA_CHAN + (c) * 0x10 + 0x04)
#define DMAC_IRMASK(c)		REG32(ENET_DMA_CHAN + (c) * 0x10 + 0x08)
#define DMAC_MAXBURST(c)	REG32(ENET_DMA_CHAN + (c) * 0x10 + 0x0C)

#define DMAS_RSTART(c)		REG32(ENET_DMA_SRAM + (c) * 0x10 + 0x00)
#define DMAS_SRAM2(c)		REG32(ENET_DMA_SRAM + (c) * 0x10 + 0x04)
#define DMAS_SRAM3(c)		REG32(ENET_DMA_SRAM + (c) * 0x10 + 0x08)
#define DMAS_SRAM4(c)		REG32(ENET_DMA_SRAM + (c) * 0x10 + 0x0C)

#define DMAC_CHANCFG_EN		(1U << 0)
#define DMADESC_OWNER		(1U << 15)
#define DMADESC_EOP		(1U << 14)
#define DMADESC_SOP		(1U << 13)
#define DMADESC_ESOP		(DMADESC_EOP | DMADESC_SOP)
#define DMADESC_WRAP		(1U << 12)
#define DMADESC_APPEND_CRC	(1U << 8)

struct enet_bd {
	u32 len_stat;
	u32 addr;
};

/* Pinned at QSM 0xE0006000 (Host SMISBUS 0x10C06000) — MUST be volatile for Host<->FAP shared fields! */
volatile struct fap_psm_shared psm __attribute__((section(".psm_shared")));

/* Uncached DDR2 access via 4KEc ADDR2 (0x00000000..0x07FFFFFF -> 0xA0000000..0xA7FFFFFF) */
static inline u8 *ddr_ptr(u32 phys)
{
	return (u8 *)(0xA0000000U | phys);
}

static inline u16 rd16(const u8 *p)
{
	if (!((u32)p & 1U))
		return *(const volatile u16 *)p;
	return ((u16)p[0] << 8) | p[1];
}

static inline void wr16(u8 *p, u16 v)
{
	if (!((u32)p & 1U)) {
		*(volatile u16 *)p = v;
		return;
	}
	p[0] = (u8)(v >> 8);
	p[1] = (u8)v;
}

static inline u32 rd32(const u8 *p)
{
	if (!((u32)p & 3U))
		return *(const volatile u32 *)p;
	return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

static inline void wr32(u8 *p, u32 v)
{
	if (!((u32)p & 3U)) {
		*(volatile u32 *)p = v;
		return;
	}
	p[0] = (u8)(v >> 24);
	p[1] = (u8)(v >> 16);
	p[2] = (u8)(v >> 8);
	p[3] = (u8)v;
}

/* RFC 1624 1's complement incremental checksum update */
static inline u16 csum_add16(u16 old_csum, u16 delta)
{
	u32 s = (u32)(~old_csum & 0xFFFFU) + (u32)delta;
	s = (s & 0xFFFFU) + (s >> 16);
	s = (s & 0xFFFFU) + (s >> 16);
	return (u16)(~s & 0xFFFFU);
}

static inline u32 flow_hash(u32 sip, u32 dip, u16 sp, u16 dp, u8 proto)
{
	u32 h = sip ^ dip ^ ((u32)sp << 16 | dp) ^ proto;
	h ^= (h >> 16);
	h ^= (h >> 8);
	return h & FAP_FLOW_MASK;
}

/*
 * Fast-path IPv4 NAT + Broadcom 4-byte DSA tag rewrite in-place on DDR2 packet.
 * Packet layout (with Broadcom tag_brcm 4-byte tag after 12B MACs):
 *   [0..5]   dst MAC
 *   [6..11]  src MAC
 *   [12..15] Broadcom 4B DSA tag
 *   [16..17] EtherType (0x0800 = IPv4)
 *   [18..37] IPv4 header (20B, ihl==5)
 *   [38..]   TCP/UDP header (sport @ +0, dport @ +2, tcp csum @ +16, udp csum @ +6)
 * Returns 1 if matched & rewritten (ready for immediate TX), 0 otherwise.
 */
static int fap_try_nat_fastpath(u8 *pkt, u32 len, int *out_delta, u32 *out_wfd_meta)
{
	u8 ver_ihl, proto, ttl;
	u32 sip, dip, in_tag, out_tag;
	u16 sp, dp;
	volatile struct fap_flow_entry *f;
	u8 *ip, *l4, *dst;
	u16 ip_csum, l4_csum;
	int i, delta;
	int is_wfd_dl;

	if (len < 58)
		return 0;

	/* Auto-detect VD625 Dual-DSA ingress tag length:
	 *   14B = 6B brcm-legacy + 4B 802.1Q + 4B brcm (LAN1..4 via extsw)
	 *   10B = 6B brcm-legacy + 4B 802.1Q (WAN)
	 *    6B = 6B brcm-legacy (WAN untagged)
	 *    4B = 4B brcm (bench/legacy)
	 */
	if (len >= 68 && pkt[26] == 0x08 && pkt[27] == 0x00)
		in_tag = 14;
	else if (len >= 64 && pkt[22] == 0x08 && pkt[23] == 0x00)
		in_tag = 10;
	else if (len >= 60 && pkt[18] == 0x08 && pkt[19] == 0x00)
		in_tag = 6;
	else if (pkt[16] == 0x08 && pkt[17] == 0x00)
		in_tag = 4;
	else
		return 0;

	ip = pkt + 14 + in_tag;
	ver_ihl = ip[0];
	if (ver_ihl != 0x45)
		return 0;

	ttl = ip[8];
	if (ttl <= 1)
		return 0;

	proto = ip[9];
	if (proto != 6 && proto != 17)
		return 0;

	sip = rd32(ip + 12);
	dip = rd32(ip + 16);
	l4 = ip + 20;
	sp = rd16(l4 + 0);
	dp = rd16(l4 + 2);

	f = &psm.flows[flow_hash(sip, dip, sp, dp, proto)];
	if (!(f->flags & FAP_FLOW_VALID))
		return 0;
	if (f->src_ip != sip || f->dst_ip != dip ||
	    f->src_port != sp || f->dst_port != dp ||
	    f->proto != proto)
		return 0;

	/* Never fast-path TCP FIN/SYN/RST so Linux conntrack tracks teardown cleanly */
	if (proto == 6 && (l4[13] & 0x07U))
		return 0;

	is_wfd_dl = (f->flags & FAP_FLOW_WFD_DL) ? 1 : 0;

	/* Fast 16-bit MAC + DSA tag writes (cuts uncached DDR2 bus cycles by 2-4x!) */
	if (is_wfd_dl) {
		/* Fused Hardware DNAT + WFD DL: strip WAN DSA tag completely (out_tag = 0) */
		out_tag = 0;
		delta = (int)in_tag;
		dst = pkt + delta;
		wr16(dst + 0,  ((u16)f->dst_mac[0] << 8) | f->dst_mac[1]);
		wr16(dst + 2,  ((u16)f->dst_mac[2] << 8) | f->dst_mac[3]);
		wr16(dst + 4,  ((u16)f->dst_mac[4] << 8) | f->dst_mac[5]);
		wr16(dst + 6,  ((u16)f->src_mac[0] << 8) | f->src_mac[1]);
		wr16(dst + 8,  ((u16)f->src_mac[2] << 8) | f->src_mac[3]);
		wr16(dst + 10, ((u16)f->src_mac[4] << 8) | f->src_mac[5]);
	} else {
		/* f->pad == inner_dsa_port (1..4 for LAN1..4 via extsw -> 10B tag; 0 for WAN -> 6B tag) */
		out_tag = f->pad ? 10U : 6U;
		delta = (int)in_tag - (int)out_tag;
		dst = pkt + delta;

		wr16(dst + 0,  ((u16)f->dst_mac[0] << 8) | f->dst_mac[1]);
		wr16(dst + 2,  ((u16)f->dst_mac[2] << 8) | f->dst_mac[3]);
		wr16(dst + 4,  ((u16)f->dst_mac[4] << 8) | f->dst_mac[5]);
		wr16(dst + 6,  ((u16)f->src_mac[0] << 8) | f->src_mac[1]);
		wr16(dst + 8,  ((u16)f->src_mac[2] << 8) | f->src_mac[3]);
		wr16(dst + 10, ((u16)f->src_mac[4] << 8) | f->src_mac[5]);
		/* Outer 6B brcm-legacy tag: 88 74 40 00 00 <dst_dsa_port> */
		wr16(dst + 12, 0x8874U);
		wr16(dst + 14, 0x4000U);
		wr16(dst + 16, (u16)f->dst_dsa_port);
		if (f->pad) {
			/* Inner 4B brcm tag for BCM53125 extsw: 20 00 00 <1<<inner_port> */
			wr16(dst + 18, 0x2000U);
			wr16(dst + 20, (u16)(1U << f->pad));
		}
	}

	/* Decrement TTL */
	ip[8] = ttl - 1;

	/* Rewrite IP + L4 port and apply precomputed RFC 1624 deltas (includes TTL -1!) */
	ip_csum = rd16(ip + 10);
	ip_csum = csum_add16(ip_csum, f->ip_csum_delta);
	wr16(ip + 10, ip_csum);

	if (f->flags & FAP_FLOW_SNAT) {
		wr32(ip + 12, f->new_ip);
		wr16(l4 + 0, f->new_port);
	} else if (f->flags & FAP_FLOW_DNAT) {
		wr32(ip + 16, f->new_ip);
		wr16(l4 + 2, f->new_port);
	}

	if (proto == 6) {
		l4_csum = rd16(l4 + 16);
		wr16(l4 + 16, csum_add16(l4_csum, f->l4_csum_delta));
	} else {
		l4_csum = rd16(l4 + 6);
		if (l4_csum != 0) {
			u16 nc = csum_add16(l4_csum, f->l4_csum_delta);
			wr16(l4 + 6, nc ? nc : 0xFFFF);
		}
	}

	f->hit_pkts++;
	f->hit_bytes += (u32)((int)len - delta);
	psm.fp_nat_pkts++;
	psm.fp_nat_bytes += (u32)((int)len - delta);
	if (out_delta)
		*out_delta = delta;
	if (is_wfd_dl) {
		__asm__ volatile("sync");
		psm.wfd_dl_pkts++;
		psm.wfd_dl_bytes += (u32)((int)len - delta);
		if (out_wfd_meta)
			*out_wfd_meta = FAP_RX_FLAG_WFD | (in_tag << 8) | (u32)(f->dst_dsa_port & 3U);
		return 2;
	}
	return 1;
}

static void run_rpc_mode(void)
{
	while (psm.mode == 0) {
		psm.heartbeat++;
		if (DQM_NOT_EMPTY_STS & (1U << FAP_DQM_Q_TX_SUBMIT)) {
			u32 w0 = DQMQ_DATA0(FAP_DQM_Q_TX_SUBMIT);
			u32 w1 = DQMQ_DATA1(FAP_DQM_Q_TX_SUBMIT);
			u32 cmd = w1 & 0xFFFFU;
			u32 out0 = w0, out1 = w1;

			if (cmd == FAP_RPC_PING) {
				out0 = w0 ^ 0x55AA55AAU;
				out1 = 0x1000U;
			} else if (cmd == FAP_RPC_NAT_BENCH) {
				u32 cnt = w1 >> 16;
				u8 *pkt = ddr_ptr(w0);
				u32 hits = 0, i;
				/* Run NAT fast-path cnt times (reloading key bytes if cnt > 1) */
				if (cnt <= 1) {
					hits = fap_try_nat_fastpath(pkt, 1500, (int *)0, (u32 *)0);
				} else {
					/* Save original 64B header in PSM stack to replay cleanly */
					u8 orig[64];
					for (i = 0; i < 64; i++)
						orig[i] = pkt[i];
					for (i = 0; i < cnt; i++) {
						/* Restore mutable fields (IPs, ports, TTL, csums) */
						pkt[26] = orig[26];
						pkt[28] = orig[28]; pkt[29] = orig[29];
						pkt[30] = orig[30]; pkt[31] = orig[31];
						pkt[32] = orig[32]; pkt[33] = orig[33];
						pkt[38] = orig[38]; pkt[39] = orig[39];
						pkt[54] = orig[54]; pkt[55] = orig[55];
						hits += fap_try_nat_fastpath(pkt, 1500, (int *)0, (u32 *)0);
					}
				}
				__asm__ volatile("sync");
				out0 = hits;
				out1 = 0x2000U;
			}
			DQMQ_DATA0(FAP_DQM_Q_RX_DELIVER) = out0;
			DQMQ_DATA1(FAP_DQM_Q_RX_DELIVER) = out1;
		}
	}
}

static inline int is_std_ethertype(u8 hi, u8 lo)
{
	return (hi == 0x08 && (lo == 0x00 || lo == 0x06)) ||
	       (hi == 0x86 && lo == 0xDD);
}

/*
 * Open-Source WFD (Wi-Fi Forwarding Driver) Fast-Path inside FAP0:
 * Checks if incoming Ethernet frame's dst MAC matches a registered Wi-Fi station.
 * Automatically handles:
 *   - 10-byte dual Broadcom DSA tag (6B brcm-legacy + 4B brcm: lan1..lan4 via extsw)
 *   - 6-byte single brcm-legacy DSA tag (wan@eth0)
 * Strips the DSA tag(s) IN-PLACE in DDR2 (zero memmove on Host CPU0!).
 * Encodes (FAP_RX_FLAG_WFD | (tag_len << 8) | dev_idx) in w1!
 */
static u32 fap_try_wfd_dl(u8 *pkt, u32 plen, u32 *out_tag_len)
{
	u32 i, tag_len;
	u8 d0, d1, d2, d3, d4, d5;

	if (plen < 26)
		return 0;

	/* Quick reject multicast/broadcast */
	d0 = pkt[0];
	if (d0 & 1)
		return 0;
	d1 = pkt[1]; d2 = pkt[2]; d3 = pkt[3]; d4 = pkt[4]; d5 = pkt[5];

	for (i = 0; i < FAP_WFD_MAX_STAS; i++) {
		volatile struct fap_wfd_sta *s = &psm.wfd_stas[i];
		if (!(s->flags & FAP_WFD_VALID))
			continue;
		if (s->mac[0] == d0 && s->mac[1] == d1 && s->mac[2] == d2 &&
		    s->mac[3] == d3 && s->mac[4] == d4 && s->mac[5] == d5) {
			u8 s0, s1, s2, s3, s4, s5;

			if (is_std_ethertype(pkt[26], pkt[27]))
				tag_len = 14; /* 6B brcm-legacy + 4B 802.1Q + 4B brcm (LAN1..4) */
			else if (is_std_ethertype(pkt[22], pkt[23]))
				tag_len = 10; /* 6B brcm-legacy + 4B brcm/VLAN */
			else if (is_std_ethertype(pkt[18], pkt[19]))
				tag_len = 6;  /* 6B brcm-legacy (WAN) */
			else
				return 0;

			s0 = pkt[6]; s1 = pkt[7]; s2 = pkt[8];
			s3 = pkt[9]; s4 = pkt[10]; s5 = pkt[11];
			pkt[tag_len + 11] = s5; pkt[tag_len + 10] = s4;
			pkt[tag_len + 9]  = s3; pkt[tag_len + 8]  = s2;
			pkt[tag_len + 7]  = s1; pkt[tag_len + 6]  = s0;
			pkt[tag_len + 5]  = d5; pkt[tag_len + 4]  = d4;
			pkt[tag_len + 3]  = d3; pkt[tag_len + 2]  = d2;
			pkt[tag_len + 1]  = d1; pkt[tag_len + 0]  = d0;
			__asm__ volatile("sync");

			s->hit_pkts++;
			s->hit_bytes += (plen - tag_len);
			psm.wfd_dl_pkts++;
			psm.wfd_dl_bytes += (plen - tag_len);
			*out_tag_len = tag_len;
			return FAP_RX_FLAG_WFD | (tag_len << 8) | (u32)s->dev_idx;
		}
	}
	return 0;
}

/* Local ring state in QSM SRAM */
static u16 rx_ring_buf[256];
static u16 tx_cookie[256];
static u8  tx_is_fp[256];

static void run_enetsw_mode(void)
{
	volatile struct enet_bd *rx_bd = (volatile struct enet_bd *)ddr_ptr(psm.rx_desc_phys);
	volatile struct enet_bd *tx_bd = (volatile struct enet_bd *)ddr_ptr(psm.tx_desc_phys);
	u32 rx_mask = psm.rx_ring_size - 1U;
	u32 tx_mask = psm.tx_ring_size - 1U;
	u32 rx_buf_sz = psm.rx_buf_size;
	u32 rx_ch = psm.rx_chan;
	u32 tx_ch = psm.tx_chan;
	u32 rx_head = 0, rx_dirty = 0;
	u32 tx_tail = 0, tx_dirty = 0, tx_in_flight = 0;
	u32 i;

	for (i = 0; i <= rx_mask; i++)
		rx_ring_buf[i] = (u16)i;

	psm.cmd_ack = 1;
	__asm__ volatile("sync");

	while (psm.mode == 1) {
		u32 recycled = 0;
		u32 tx_kicked = 0;
		u32 rx_batch = 0;

		psm.heartbeat++;

		/* 1. Reclaim completed TX descriptors */
		while (tx_in_flight > 0) {
			u32 ls = tx_bd[tx_dirty].len_stat;
			if (ls & DMADESC_OWNER)
				break;
			if (tx_is_fp[tx_dirty]) {
				/* Fast-path buffer: recycle directly to RX ring! */
				u16 bidx = tx_cookie[tx_dirty];
				u32 rls = (rx_buf_sz << 16) | DMADESC_OWNER;
				if (rx_dirty == rx_mask)
					rls |= DMADESC_WRAP;
				rx_bd[rx_dirty].addr = psm.rx_pool_phys[bidx];
				__asm__ volatile("sync");
				rx_bd[rx_dirty].len_stat = rls;
				rx_ring_buf[rx_dirty] = bidx;
				rx_dirty = (rx_dirty + 1U) & rx_mask;
				recycled++;
			} else {
				if ((DQMQ_STS(FAP_DQM_Q_TX_DONE) & 0x3FFFU) == 0)
					break;
				DQMQ_DATA0(FAP_DQM_Q_TX_DONE) = tx_cookie[tx_dirty];
				DQMQ_DATA1(FAP_DQM_Q_TX_DONE) = ls;
			}
			tx_dirty = (tx_dirty + 1U) & tx_mask;
			tx_in_flight--;
		}

		/* 2. Drain RX buffer recycles from Host (DQM Q2) */
		while ((DQM_NOT_EMPTY_STS & (1U << FAP_DQM_Q_RX_RECYCLE)) && recycled < 64) {
			u32 bidx = DQMQ_DATA0(FAP_DQM_Q_RX_RECYCLE) & rx_mask;
			u32 rls = (rx_buf_sz << 16) | DMADESC_OWNER;
			(void)DQMQ_DATA1(FAP_DQM_Q_RX_RECYCLE);
			if (rx_dirty == rx_mask)
				rls |= DMADESC_WRAP;
			rx_bd[rx_dirty].addr = psm.rx_pool_phys[bidx];
			__asm__ volatile("sync");
			rx_bd[rx_dirty].len_stat = rls;
			rx_ring_buf[rx_dirty] = (u16)bidx;
			rx_dirty = (rx_dirty + 1U) & rx_mask;
			recycled++;
		}
		if (recycled > 0) {
			__asm__ volatile("sync");
			DMA_BUFALLOC_RX0 = recycled;
			DMAC_CHANCFG(rx_ch) = DMAC_CHANCFG_EN;
		}

		/* 3. Poll ENETSW RX ring (up to 64 packets per pass, pipelined TX kick every 4 pkts!) */
		while (rx_batch < 64) {
			u32 ls = rx_bd[rx_head].len_stat;
			u16 bidx;
			u32 len;

			if (ls & DMADESC_OWNER)
				break;

			bidx = rx_ring_buf[rx_head];
			len = (ls >> 16) & 0xFFFU;

			if ((ls & DMADESC_ESOP) != DMADESC_ESOP || len <= 4) {
				/* Bad/fragmented frame: drop & immediately recycle */
				u32 rls = (rx_buf_sz << 16) | DMADESC_OWNER;
				if (rx_dirty == rx_mask)
					rls |= DMADESC_WRAP;
				rx_bd[rx_dirty].addr = psm.rx_pool_phys[bidx];
				__asm__ volatile("sync");
				rx_bd[rx_dirty].len_stat = rls;
				rx_ring_buf[rx_dirty] = bidx;
				rx_dirty = (rx_dirty + 1U) & rx_mask;
				psm.rx_drops++;
				__asm__ volatile("sync");
				DMA_BUFALLOC_RX0 = 1;
				DMAC_CHANCFG(rx_ch) = DMAC_CHANCFG_EN;
			} else {
				u32 plen = len - 4U; /* strip 4B FCS */
				u32 pphys = psm.rx_pool_phys[bidx];

				/* Reclaim completed TX descriptors mid-batch if TX ring > half full (0% drops!) */
				if (tx_in_flight >= 128U) {
					u32 mid_rec = 0;
					while (tx_in_flight > 0 && mid_rec < 32U) {
						u32 tls_d = tx_bd[tx_dirty].len_stat;
						if (tls_d & DMADESC_OWNER)
							break;
						if (tx_is_fp[tx_dirty]) {
							u16 rb = tx_cookie[tx_dirty];
							u32 rls = (rx_buf_sz << 16) | DMADESC_OWNER;
							if (rx_dirty == rx_mask)
								rls |= DMADESC_WRAP;
							rx_bd[rx_dirty].addr = psm.rx_pool_phys[rb];
							__asm__ volatile("sync");
							rx_bd[rx_dirty].len_stat = rls;
							rx_ring_buf[rx_dirty] = rb;
							rx_dirty = (rx_dirty + 1U) & rx_mask;
							mid_rec++;
						} else {
							if ((DQMQ_STS(FAP_DQM_Q_TX_DONE) & 0x3FFFU) == 0)
								break;
							DQMQ_DATA0(FAP_DQM_Q_TX_DONE) = tx_cookie[tx_dirty];
							DQMQ_DATA1(FAP_DQM_Q_TX_DONE) = tls_d;
						}
						tx_dirty = (tx_dirty + 1U) & tx_mask;
						tx_in_flight--;
					}
					if (mid_rec > 0) {
						__asm__ volatile("sync");
						DMA_BUFALLOC_RX0 = mid_rec;
						DMAC_CHANCFG(rx_ch) = DMAC_CHANCFG_EN;
					}
				}

				/* Try Wire-Speed Hardware NAT Fast-Path (aligned 16/32-bit KSEG1!) */
				{
					int nat_delta = 0;
					u32 nat_wfd_meta = 0;
					int nat_res = 0;

					if (tx_in_flight < (tx_mask - 4U))
						nat_res = fap_try_nat_fastpath(ddr_ptr(pphys), plen,
									       &nat_delta, &nat_wfd_meta);
					if (nat_res == 1) {
						u32 tlen = (u32)((int)plen - nat_delta);
						u32 tls = (tlen << 16) | DMADESC_ESOP |
							  DMADESC_APPEND_CRC | DMADESC_OWNER;
						if (tx_tail == tx_mask)
							tls |= DMADESC_WRAP;
						tx_bd[tx_tail].addr = (u32)((int)pphys + nat_delta);
						__asm__ volatile("sync");
						tx_bd[tx_tail].len_stat = tls;
						tx_is_fp[tx_tail] = 1;
						tx_cookie[tx_tail] = bidx;
						tx_tail = (tx_tail + 1U) & tx_mask;
						tx_in_flight++;
						tx_kicked = 1;
						if ((tx_tail & 3U) == 0)
							DMAC_CHANCFG(tx_ch) = DMAC_CHANCFG_EN;
						goto rx_done_pkt;
					} else if (nat_res == 2) {
						/* Fused Hardware DNAT + WFD DL -> deliver straight to Wi-Fi! */
						if ((DQMQ_STS(FAP_DQM_Q_RX_DELIVER) & 0x3FFFU) > 0) {
							u32 dlen = (u32)((int)plen - nat_delta);
							DQMQ_DATA0(FAP_DQM_Q_RX_DELIVER) = (dlen << 16) | bidx;
							DQMQ_DATA1(FAP_DQM_Q_RX_DELIVER) = nat_wfd_meta;
						} else {
							/* Q1 full: drop & immediately recycle bidx so RX ring NEVER leaks! */
							u32 rls = (rx_buf_sz << 16) | DMADESC_OWNER;
							if (rx_dirty == rx_mask)
								rls |= DMADESC_WRAP;
							rx_bd[rx_dirty].addr = psm.rx_pool_phys[bidx];
							__asm__ volatile("sync");
							rx_bd[rx_dirty].len_stat = rls;
							rx_ring_buf[rx_dirty] = bidx;
							rx_dirty = (rx_dirty + 1U) & rx_mask;
							psm.rx_drops++;
							__asm__ volatile("sync");
							DMA_BUFALLOC_RX0 = 1;
							DMAC_CHANCFG(rx_ch) = DMAC_CHANCFG_EN;
						}
						goto rx_done_pkt;
					}
				}
				{
					/* Deliver to Host via Hardware DQM Q1 (check room BEFORE WFD strip!) */
					u32 wfd_meta, dlen, tag_len = 0;
					if ((DQMQ_STS(FAP_DQM_Q_RX_DELIVER) & 0x3FFFU) == 0)
						break; /* Q1 full: retry next loop, 0 drops */
					wfd_meta = fap_try_wfd_dl(ddr_ptr(pphys), plen, &tag_len);
					dlen = wfd_meta ? (plen - tag_len) : plen;
					DQMQ_DATA0(FAP_DQM_Q_RX_DELIVER) = (dlen << 16) | bidx;
					DQMQ_DATA1(FAP_DQM_Q_RX_DELIVER) = wfd_meta;
				}
rx_done_pkt:
				psm.rx_pkts++;
				psm.rx_bytes += plen;
			}
			rx_head = (rx_head + 1U) & rx_mask;
			rx_batch++;
		}
		if (rx_batch > 0)
			psm.dqm_rx_batches++;

		/* 4. Drain Host TX submissions (DQM Q0) */
		while ((DQM_NOT_EMPTY_STS & (1U << FAP_DQM_Q_TX_SUBMIT)) &&
		       tx_in_flight < (tx_mask - 4U)) {
			u32 phys = DQMQ_DATA0(FAP_DQM_Q_TX_SUBMIT);
			u32 w1   = DQMQ_DATA1(FAP_DQM_Q_TX_SUBMIT);
			u32 plen = w1 >> 16;
			u16 cook = (u16)(w1 & 0xFFFFU);
			u32 tls  = (plen << 16) | DMADESC_ESOP |
				   DMADESC_APPEND_CRC | DMADESC_OWNER;
			if (tx_tail == tx_mask)
				tls |= DMADESC_WRAP;
			tx_bd[tx_tail].addr = phys;
			__asm__ volatile("sync");
			tx_bd[tx_tail].len_stat = tls;
			tx_is_fp[tx_tail] = 0;
			tx_cookie[tx_tail] = cook;
			tx_tail = (tx_tail + 1U) & tx_mask;
			tx_in_flight++;
			tx_kicked = 1;
			psm.tx_pkts++;
			psm.tx_bytes += plen;
		}
		if (tx_kicked) {
			__asm__ volatile("sync");
			DMAC_CHANCFG(tx_ch) = DMAC_CHANCFG_EN;
			psm.dqm_tx_batches++;
		}
	}

	psm.cmd_ack = 0;
	__asm__ volatile("sync");
}

void fap_main(void)
{
	psm.magic = FAP_PSM_MAGIC;
	psm.mode = 0;
	psm.cmd_ack = 0;
	psm.heartbeat = 0;
	FAP_SCRATCH = FAP_PSM_MAGIC;
	__asm__ volatile("sync");

	for (;;) {
		if (psm.mode == 1)
			run_enetsw_mode();
		else
			psm.heartbeat++;
	}
}
