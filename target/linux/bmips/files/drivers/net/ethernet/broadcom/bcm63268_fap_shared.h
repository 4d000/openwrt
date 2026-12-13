/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _FAP_SHARED_H_
#define _FAP_SHARED_H_

#ifndef __KERNEL__
typedef unsigned char		u8;
typedef unsigned short		u16;
typedef unsigned int		u32;
#endif

#define FAP_PSM_MAGIC		0x46415031U	/* "FAP1" */

/* 256-entry direct-mapped IPv4 NAT/Routing fast-path table in 1-cycle QSM SRAM */
#define FAP_FLOW_BITS		8
#define FAP_FLOW_SIZE		(1U << FAP_FLOW_BITS)
#define FAP_FLOW_MASK		(FAP_FLOW_SIZE - 1U)

#define FAP_FLOW_VALID		0x01U
#define FAP_FLOW_SNAT		0x02U	/* rewrite src IP + src port */
#define FAP_FLOW_DNAT		0x04U	/* rewrite dst IP + dst port */
#define FAP_FLOW_WFD_DL		0x08U	/* DNAT + strip WAN DSA tag -> DQM Q1 WFD DL (dst_dsa_port = dev_idx) */

#define FAP_WFD_MAX_STAS	16
#define FAP_WFD_VALID		0x01U
#define FAP_RX_FLAG_WFD		(1U << 31)
#define FAP_RX_FLAG_WFD8	(1U << 30)	/* 8-byte dual Broadcom DSA tag (extsw LAN) */

struct fap_wfd_sta {
	u8  mac[6];		/* Wi-Fi client station MAC */
	u8  flags;		/* FAP_WFD_VALID */
	u8  dev_idx;		/* Host WFD net_device index (0..3) */
	u32 hit_pkts;
	u32 hit_bytes;
};

struct fap_flow_entry {
	/* Match key (network byte order = MIPS big-endian native!) */
	u32 src_ip;
	u32 dst_ip;
	u16 src_port;
	u16 dst_port;
	u8  proto;		/* 6 = TCP, 17 = UDP */
	u8  flags;		/* FAP_FLOW_* */
	u8  dst_dsa_port;	/* switch port 0..7 */
	u8  pad;

	/* Rewrite values */
	u32 new_ip;
	u16 new_port;
	u16 ip_csum_delta;	/* precomputed RFC 1624 1's complement delta for IP hdr */
	u16 l4_csum_delta;	/* precomputed RFC 1624 1's complement delta for TCP/UDP */
	u16 pad2;
	u8  dst_mac[6];
	u8  src_mac[6];

	/* Per-flow stats */
	u32 hit_pkts;
	u32 hit_bytes;
};

/* Shared control & telemetry block at start of 24KB PSM SRAM (4KE: 0x80002000, Host: 0x10820000) */
struct fap_psm_shared {
	u32 magic;
	u32 mode;		/* 0 = idle/RPC bench, 1 = live ENETSW IU-DMA offload */
	u32 cmd_ack;
	u32 heartbeat;

	/* ENETSW IU-DMA ring configuration (set by Host before setting mode=1) */
	u32 rx_desc_phys;	/* DDR2 phys addr of 256-entry RX BD ring */
	u32 tx_desc_phys;	/* DDR2 phys addr of 256-entry TX BD ring */
	u32 rx_ring_size;	/* 256 */
	u32 tx_ring_size;	/* 256 */
	u32 rx_buf_size;	/* e.g. 1542 */
	u32 rx_chan;		/* 0 */
	u32 tx_chan;		/* 1 */

	/* Live telemetry counters */
	u32 rx_pkts;
	u32 rx_bytes;
	u32 rx_drops;
	u32 tx_pkts;
	u32 tx_bytes;
	u32 fp_nat_pkts;	/* wire-speed hardware NAT fast-path packets! */
	u32 fp_nat_bytes;
	u32 wfd_dl_pkts;	/* Open-Source WFD direct Ethernet->Wi-Fi packets! */
	u32 wfd_dl_bytes;
	u32 dqm_rx_batches;
	u32 dqm_tx_batches;

	/* 64-entry hardware NAT/L2 fast-path flow table (64 * 48B = 3072B in PSM) */
	struct fap_flow_entry flows[FAP_FLOW_SIZE];

	/* 16-entry Open-Source WFD Wi-Fi station fast-path table (256B) */
	struct fap_wfd_sta wfd_stas[FAP_WFD_MAX_STAS];

	/* RX buffer physical addresses for pool indices 0..255 (1024B in QSM) */
	u32 rx_pool_phys[256];
};

/* DQM Queue assignments (each 2 words/token, 128 deep = 256 words in QSM) */
#define FAP_DQM_Q_TX_SUBMIT	0	/* Host -> FAP: w0=phys_addr, w1=(len<<16)|cookie */
#define FAP_DQM_Q_RX_DELIVER	1	/* FAP -> Host: w0=(len<<16)|buf_idx, w1=flags */
#define FAP_DQM_Q_RX_RECYCLE	2	/* Host -> FAP: w0=buf_idx, w1=0 */
#define FAP_DQM_Q_TX_DONE	3	/* FAP -> Host: w0=cookie, w1=status */

/* Mode-0 RPC commands on Q0 -> reply on Q1 */
#define FAP_RPC_PING		0x0000U
#define FAP_RPC_NAT_BENCH	0x0001U	/* w0=pkt_phys, w1=(count<<16)|1 */

#endif /* _FAP_SHARED_H_ */
