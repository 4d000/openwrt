// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BCM6368 Ethernet Switch Controller Driver
 *
 * Copyright (C) 2021 Álvaro Fernández Rojas <noltari@gmail.com>
 * Copyright (C) 2015 Jonas Gorski <jonas.gorski@gmail.com>
 * Copyright (C) 2008 Maxime Bizon <mbizon@freebox.fr>
 */

#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/ethtool.h>
#include <linux/if_vlan.h>
#include <linux/interrupt.h>
#include <linux/of_clk.h>
#include <linux/of_net.h>
#include <linux/platform_device.h>
#include <linux/pm_domain.h>
#include <linux/pm_runtime.h>
#include <linux/reset.h>
#include <linux/version.h>
#include "bcm63268_fap_offload.h"

/* TODO: Bigger frames may work but we do not trust that they are safe on all
 * platforms so more research is needed, a max frame size of 2048 has been
 * tested. We use the safe frame size 1542 which is 1532 plus DSA and VLAN
 * overhead.
 */
#define ENETSW_MAX_FRAME		1542
#define ENETSW_DSA_TAG_SIZE		6
/* The MTU in Linux does not include ethernet or VLAN headers, but it DOES
 * include the DSA overhead (the framework will increase the MTU to fit
 * any DSA header).
 */
#define ENETSW_MAX_MTU			(ENETSW_MAX_FRAME - VLAN_ETH_HLEN - \
					 VLAN_HLEN)
#define ENETSW_RX_PAD			192
#define ENETSW_FRAG_SIZE(x)		(SKB_DATA_ALIGN(ENETSW_RX_PAD + x + \
					 SKB_DATA_ALIGN(sizeof(struct skb_shared_info))))

/* default number of descriptor */
#define ENETSW_DEF_RX_DESC		256
#define ENETSW_DEF_TX_DESC		256
#define ENETSW_DEF_CPY_BREAK		256

/* maximum burst len for dma (4 bytes unit) */
#define ENETSW_DMA_MAXBURST		8

/* DMA channels */
#define DMA_CHAN_WIDTH			0x10

/* Controller Configuration Register */
#define DMA_CFG_REG			0x0
#define DMA_CFG_EN_SHIFT		0
#define DMA_CFG_EN_MASK			(1 << DMA_CFG_EN_SHIFT)
#define DMA_CFG_FLOWCH_MASK(x)		(1 << ((x >> 1) + 1))

/* Flow Control Descriptor Low Threshold register */
#define DMA_FLOWCL_REG(x)		(0x4 + (x) * 6)

/* Flow Control Descriptor High Threshold register */
#define DMA_FLOWCH_REG(x)		(0x8 + (x) * 6)

/* Flow Control Descriptor Buffer Alloca Threshold register */
#define DMA_BUFALLOC_REG(x)		(0xc + (x) * 6)
#define DMA_BUFALLOC_FORCE_SHIFT	31
#define DMA_BUFALLOC_FORCE_MASK		(1 << DMA_BUFALLOC_FORCE_SHIFT)

/* Channel Configuration register */
#define DMAC_CHANCFG_REG		0x0
#define DMAC_CHANCFG_EN_SHIFT		0
#define DMAC_CHANCFG_EN_MASK		(1 << DMAC_CHANCFG_EN_SHIFT)
#define DMAC_CHANCFG_PKTHALT_SHIFT	1
#define DMAC_CHANCFG_PKTHALT_MASK	(1 << DMAC_CHANCFG_PKTHALT_SHIFT)
#define DMAC_CHANCFG_BUFHALT_SHIFT	2
#define DMAC_CHANCFG_BUFHALT_MASK	(1 << DMAC_CHANCFG_BUFHALT_SHIFT)
#define DMAC_CHANCFG_CHAINING_SHIFT	2
#define DMAC_CHANCFG_CHAINING_MASK	(1 << DMAC_CHANCFG_CHAINING_SHIFT)
#define DMAC_CHANCFG_WRAP_EN_SHIFT	3
#define DMAC_CHANCFG_WRAP_EN_MASK	(1 << DMAC_CHANCFG_WRAP_EN_SHIFT)
#define DMAC_CHANCFG_FLOWC_EN_SHIFT	4
#define DMAC_CHANCFG_FLOWC_EN_MASK	(1 << DMAC_CHANCFG_FLOWC_EN_SHIFT)

/* Interrupt Control/Status register */
#define DMAC_IR_REG			0x4
#define DMAC_IR_BUFDONE_MASK		(1 << 0)
#define DMAC_IR_PKTDONE_MASK		(1 << 1)
#define DMAC_IR_NOTOWNER_MASK		(1 << 2)

/* Interrupt Mask register */
#define DMAC_IRMASK_REG			0x8

/* Maximum Burst Length */
#define DMAC_MAXBURST_REG		0xc

/* Ring Start Address register */
#define DMAS_RSTART_REG			0x0

/* State Ram Word 2 */
#define DMAS_SRAM2_REG			0x4

/* State Ram Word 3 */
#define DMAS_SRAM3_REG			0x8

/* State Ram Word 4 */
#define DMAS_SRAM4_REG			0xc

struct bcm6368_enetsw_desc {
	u32 len_stat;
	u32 address;
};

/* control */
#define DMADESC_LENGTH_SHIFT		16
#define DMADESC_LENGTH_MASK		(0xfff << DMADESC_LENGTH_SHIFT)
#define DMADESC_OWNER_MASK		(1 << 15)
#define DMADESC_EOP_MASK		(1 << 14)
#define DMADESC_SOP_MASK		(1 << 13)
#define DMADESC_ESOP_MASK		(DMADESC_EOP_MASK | DMADESC_SOP_MASK)
#define DMADESC_WRAP_MASK		(1 << 12)
#define DMADESC_USB_NOZERO_MASK 	(1 << 1)
#define DMADESC_USB_ZERO_MASK		(1 << 0)

/* status */
#define DMADESC_UNDER_MASK		(1 << 9)
#define DMADESC_APPEND_CRC		(1 << 8)
#define DMADESC_OVSIZE_MASK		(1 << 4)
#define DMADESC_RXER_MASK		(1 << 2)
#define DMADESC_CRC_MASK		(1 << 1)
#define DMADESC_OV_MASK			(1 << 0)
#define DMADESC_ERR_MASK		(DMADESC_UNDER_MASK | \
					 DMADESC_OVSIZE_MASK | \
					 DMADESC_RXER_MASK | \
					 DMADESC_CRC_MASK | \
					 DMADESC_OV_MASK)

struct bcm6368_enetsw {
	void __iomem *dma_base;
	void __iomem *dma_chan;
	void __iomem *dma_sram;

	struct device **pm;
	struct device_link **link_pm;
	int num_pms;

	struct clk **clock;
	unsigned int num_clocks;

	struct reset_control **reset;
	unsigned int num_resets;

	int copybreak;

	int irq_rx;
	int irq_tx;

	/* hw view of rx & tx dma ring */
	dma_addr_t rx_desc_dma;
	dma_addr_t tx_desc_dma;

	/* allocated size (in bytes) for rx & tx dma ring */
	unsigned int rx_desc_alloc_size;
	unsigned int tx_desc_alloc_size;

	struct napi_struct napi;

	/* dma channel id for rx */
	int rx_chan;

	/* number of dma desc in rx ring */
	int rx_ring_size;

	/* cpu view of rx dma ring */
	struct bcm6368_enetsw_desc *rx_desc_cpu;

	/* current number of armed descriptor given to hardware for rx */
	int rx_desc_count;

	/* next rx descriptor to fetch from hardware */
	int rx_curr_desc;

	/* next dirty rx descriptor to refill */
	int rx_dirty_desc;

	/* size of allocated rx buffer */
	unsigned int rx_buf_size;

	/* size of allocated rx frag */
	unsigned int rx_frag_size;

	/* list of buffer given to hw for rx */
	unsigned char **rx_buf;

	/* used when rx buffer allocation failed, so we defer rx queue
	 * refill */
	struct timer_list rx_timeout;

	/* lock rx_timeout against rx normal operation */
	spinlock_t rx_lock;

	/* dma channel id for tx */
	int tx_chan;

	/* number of dma desc in tx ring */
	int tx_ring_size;

	/* cpu view of rx dma ring */
	struct bcm6368_enetsw_desc *tx_desc_cpu;

	/* number of available descriptor for tx */
	int tx_desc_count;

	/* next tx descriptor avaiable */
	int tx_curr_desc;

	/* next dirty tx descriptor to reclaim */
	int tx_dirty_desc;

	/* list of skb given to hw for tx */
	struct sk_buff **tx_skb;

	/* lock used by tx reclaim and xmit */
	spinlock_t tx_lock;

	/* network device reference */
	struct net_device *net_dev;

	/* platform device reference */
	struct platform_device *pdev;

	/* Open-source BCM63168/BCM63268 FAP0 hardware offload state */
	bool fap_active;
	void __iomem *fap_ctrl;
	volatile struct fap_psm_shared *fap_psm;
	void *fap_fw_cpu;
	u32 fap_fw_phys;
	int fap_irq;
	dma_addr_t *fap_rx_dma;
	dma_addr_t *fap_tx_dma;
	u16 *fap_tx_len;
	struct proc_dir_entry *fap_proc;
};

static inline void dma_writel(struct bcm6368_enetsw *priv, u32 val, u32 off)
{
	__raw_writel(val, priv->dma_base + off);
}

static inline u32 dma_readl(struct bcm6368_enetsw *priv, u32 off, int chan)
{
	return __raw_readl(priv->dma_chan + off + chan * DMA_CHAN_WIDTH);
}

static inline void dmac_writel(struct bcm6368_enetsw *priv, u32 val, u32 off,
			       int chan)
{
	__raw_writel(val, priv->dma_chan + off + chan * DMA_CHAN_WIDTH);
}

static inline void dmas_writel(struct bcm6368_enetsw *priv, u32 val,
				    u32 off, int chan)
{
	__raw_writel(val, priv->dma_sram + off + chan * DMA_CHAN_WIDTH);
}

/*
 * refill rx queue
 */
static int bcm6368_enetsw_refill_rx(struct net_device *ndev, bool napi_mode)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct platform_device *pdev = priv->pdev;
	struct device *dev = &pdev->dev;

	while (priv->rx_desc_count < priv->rx_ring_size) {
		struct bcm6368_enetsw_desc *desc;
		int desc_idx;
		u32 len_stat;

		desc_idx = priv->rx_dirty_desc;
		desc = &priv->rx_desc_cpu[desc_idx];

		if (!priv->rx_buf[desc_idx]) {
			unsigned char *buf;
			dma_addr_t p;

			if (likely(napi_mode))
				buf = napi_alloc_frag(priv->rx_frag_size);
			else
				buf = netdev_alloc_frag(priv->rx_frag_size);

			if (unlikely(!buf))
				break;

			p = dma_map_single(dev, buf + ENETSW_RX_PAD,
					   priv->rx_buf_size, DMA_FROM_DEVICE);
			if (unlikely(dma_mapping_error(dev, p))) {
				skb_free_frag(buf);
				break;
			}

			priv->rx_buf[desc_idx] = buf;
			desc->address = p;
		}

		len_stat = priv->rx_buf_size << DMADESC_LENGTH_SHIFT;
		len_stat |= DMADESC_OWNER_MASK;
		if (priv->rx_dirty_desc == priv->rx_ring_size - 1) {
			len_stat |= DMADESC_WRAP_MASK;
			priv->rx_dirty_desc = 0;
		} else {
			priv->rx_dirty_desc++;
		}
		wmb();
		desc->len_stat = len_stat;

		priv->rx_desc_count++;

		/* tell dma engine we allocated one buffer */
		dma_writel(priv, 1, DMA_BUFALLOC_REG(priv->rx_chan));
	}

	/* If rx ring is still empty, set a timer to try allocating
	 * again at a later time. */
	if (priv->rx_desc_count == 0 && netif_running(ndev)) {
		dev_warn(dev, "unable to refill rx ring\n");
		priv->rx_timeout.expires = jiffies + HZ;
		add_timer(&priv->rx_timeout);
	}

	return 0;
}

/*
 * timer callback to defer refill rx queue in case we're OOM
 */
static void bcm6368_enetsw_refill_rx_timer(struct timer_list *t)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6,16,0)
	struct bcm6368_enetsw *priv = from_timer(priv, t, rx_timeout);
#else
	struct bcm6368_enetsw *priv = timer_container_of(priv, t, rx_timeout);
#endif
	struct net_device *ndev = priv->net_dev;

	spin_lock(&priv->rx_lock);
	bcm6368_enetsw_refill_rx(ndev, false);
	spin_unlock(&priv->rx_lock);
}

/*
 * extract packet from rx queue
 */
static int bcm6368_enetsw_receive_queue(struct net_device *ndev, int budget)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct platform_device *pdev = priv->pdev;
	struct device *dev = &pdev->dev;
	struct list_head rx_list;
	struct sk_buff *skb;
	int processed = 0;

	INIT_LIST_HEAD(&rx_list);

	/* don't scan ring further than number of refilled
	 * descriptor */
	if (budget > priv->rx_desc_count)
		budget = priv->rx_desc_count;

	do {
		struct bcm6368_enetsw_desc *desc;
		unsigned int frag_size;
		unsigned char *buf;
		int desc_idx;
		u32 len_stat;
		unsigned int len;

		desc_idx = priv->rx_curr_desc;
		desc = &priv->rx_desc_cpu[desc_idx];

		/* make sure we actually read the descriptor status at
		 * each loop */
		rmb();

		len_stat = desc->len_stat;

		/* break if dma ownership belongs to hw */
		if (len_stat & DMADESC_OWNER_MASK)
			break;

		processed++;
		priv->rx_curr_desc++;
		if (priv->rx_curr_desc == priv->rx_ring_size)
			priv->rx_curr_desc = 0;

		/* if the packet does not have start of packet _and_
		 * end of packet flag set, then just recycle it */
		if ((len_stat & DMADESC_ESOP_MASK) != DMADESC_ESOP_MASK) {
			ndev->stats.rx_dropped++;
			continue;
		}

		/* valid packet */
		buf = priv->rx_buf[desc_idx];
		len = (len_stat & DMADESC_LENGTH_MASK)
		      >> DMADESC_LENGTH_SHIFT;
		/* don't include FCS */
		len -= 4;

		if (len < priv->copybreak) {
			unsigned int nfrag_size = ENETSW_FRAG_SIZE(len);
			unsigned char *nbuf = napi_alloc_frag(nfrag_size);

			if (unlikely(!nbuf)) {
				/* forget packet, just rearm desc */
				ndev->stats.rx_dropped++;
				continue;
			}

			dma_sync_single_for_cpu(dev, desc->address,
						len, DMA_FROM_DEVICE);
			memcpy(nbuf + ENETSW_RX_PAD, buf + ENETSW_RX_PAD, len);
			dma_sync_single_for_device(dev, desc->address,
						   len, DMA_FROM_DEVICE);
			buf = nbuf;
			frag_size = nfrag_size;
		} else {
			dma_unmap_single(dev, desc->address,
					 priv->rx_buf_size, DMA_FROM_DEVICE);
			priv->rx_buf[desc_idx] = NULL;
			frag_size = priv->rx_frag_size;
		}

		skb = napi_build_skb(buf, frag_size);
		if (unlikely(!skb)) {
			skb_free_frag(buf);
			ndev->stats.rx_dropped++;
			continue;
		}

		skb_reserve(skb, ENETSW_RX_PAD);
		skb_put(skb, len);
		ndev->stats.rx_packets++;
		ndev->stats.rx_bytes += len;
		list_add_tail(&skb->list, &rx_list);
	} while (processed < budget);

	list_for_each_entry(skb, &rx_list, list)
		skb->protocol = eth_type_trans(skb, ndev);
	netif_receive_skb_list(&rx_list);
	priv->rx_desc_count -= processed;

	if (processed || !priv->rx_desc_count) {
		bcm6368_enetsw_refill_rx(ndev, true);

		/* kick rx dma */
		dmac_writel(priv, DMAC_CHANCFG_EN_MASK,
			    DMAC_CHANCFG_REG, priv->rx_chan);
	}

	return processed;
}

/*
 * try to or force reclaim of transmitted buffers
 */
static int bcm6368_enetsw_tx_reclaim(struct net_device *ndev, int force,
				     int budget)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct platform_device *pdev = priv->pdev;
	struct device *dev = &pdev->dev;
	unsigned int bytes = 0;
	int released = 0;

	while (priv->tx_desc_count < priv->tx_ring_size) {
		struct bcm6368_enetsw_desc *desc;
		struct sk_buff *skb;

		/* We run in a bh and fight against start_xmit, which
		 * is called with bh disabled */
		spin_lock(&priv->tx_lock);

		desc = &priv->tx_desc_cpu[priv->tx_dirty_desc];

		if (!force && (desc->len_stat & DMADESC_OWNER_MASK)) {
			spin_unlock(&priv->tx_lock);
			break;
		}

		/* ensure other field of the descriptor were not read
		 * before we checked ownership */
		rmb();

		skb = priv->tx_skb[priv->tx_dirty_desc];
		priv->tx_skb[priv->tx_dirty_desc] = NULL;
		if (skb)
			dma_unmap_single(dev, desc->address, skb->len,
					 DMA_TO_DEVICE);

		priv->tx_dirty_desc++;
		if (priv->tx_dirty_desc == priv->tx_ring_size)
			priv->tx_dirty_desc = 0;
		priv->tx_desc_count++;

		spin_unlock(&priv->tx_lock);

		if (!skb)
			continue;

		if (desc->len_stat & DMADESC_UNDER_MASK)
			ndev->stats.tx_errors++;

		bytes += skb->len;
		napi_consume_skb(skb, budget);
		released++;
	}

	netdev_completed_queue(ndev, released, bytes);

	if (netif_queue_stopped(ndev) && released)
		netif_wake_queue(ndev);

	return released;
}

/*
 * Open-source FAP0 TX completion reclaim via Hardware DQM Q3 (zero eth0 TX IRQs!)
 */
static int bcm6368_enetsw_fap_tx_reclaim(struct net_device *ndev, int budget)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct device *dev = &priv->pdev->dev;
	void __iomem *fap = priv->fap_ctrl;
	unsigned int bytes = 0;
	int released = 0;

	spin_lock(&priv->tx_lock);
	while (ioread32be(fap + FAP_DQM_NOT_EMPTY) & BIT(FAP_DQM_Q_TX_DONE)) {
		u32 cookie = ioread32be(fap + FAP_DQMQ_DATA0(FAP_DQM_Q_TX_DONE)) & (priv->tx_ring_size - 1);
		u32 status = ioread32be(fap + FAP_DQMQ_DATA1(FAP_DQM_Q_TX_DONE));
		struct sk_buff *skb = priv->tx_skb[cookie];

		if (unlikely(!skb))
			continue;
		priv->tx_skb[cookie] = NULL;
		dma_unmap_single(dev, priv->fap_tx_dma[cookie],
				 priv->fap_tx_len[cookie], DMA_TO_DEVICE);
		priv->tx_desc_count++;
		if (status & DMADESC_UNDER_MASK)
			ndev->stats.tx_errors++;
		bytes += skb->len;
		napi_consume_skb(skb, budget);
		released++;
	}
	if (released) {
		netdev_completed_queue(ndev, released, bytes);
		if (netif_queue_stopped(ndev) && priv->tx_desc_count >= 16) {
			iowrite32be(BIT(FAP_DQM_Q_RX_DELIVER), fap + FAP_DQM_MIPS_NE_MSK);
			netif_wake_queue(ndev);
		}
	}
	spin_unlock(&priv->tx_lock);
	return released;
}

int bcm63268_run_b43_tx_bypass(struct sk_buff *skb);

static int bcm6368_enetsw_fap_poll(struct napi_struct *napi, int budget)
{
	struct bcm6368_enetsw *priv = container_of(napi, struct bcm6368_enetsw, napi);
	struct net_device *ndev = priv->net_dev;
	struct device *dev = &priv->pdev->dev;
	void __iomem *fap = priv->fap_ctrl;
	struct list_head rx_list;
	struct sk_buff *skb;
	int processed = 0, wfd_enqueued = 0;

	INIT_LIST_HEAD(&rx_list);

	/* Reclaim any completed TX skbs for free while we are in NAPI */
	bcm6368_enetsw_fap_tx_reclaim(ndev, budget);

	while (processed < budget &&
	       (ioread32be(fap + FAP_DQM_NOT_EMPTY) & BIT(FAP_DQM_Q_RX_DELIVER))) {
		u32 w0 = ioread32be(fap + FAP_DQMQ_DATA0(FAP_DQM_Q_RX_DELIVER));
		u32 w1 = ioread32be(fap + FAP_DQMQ_DATA1(FAP_DQM_Q_RX_DELIVER));
		u32 bidx = w0 & (priv->rx_ring_size - 1);
		unsigned int len = w0 >> 16;
		unsigned char *buf = priv->rx_buf[bidx];
		dma_addr_t dma_addr = priv->fap_rx_dma[bidx];
		unsigned int frag_size;
		unsigned int sync_extra = (w1 & FAP_RX_FLAG_WFD) ? ((w1 >> 8) & 0xFFU) : 0;
		unsigned int pad_off = ENETSW_RX_PAD + sync_extra;
		bool wfd_clean = false;

		processed++;

		if (unlikely(len == 0 || len > priv->rx_buf_size)) {
			ndev->stats.rx_dropped++;
			iowrite32be(bidx, fap + FAP_DQMQ_DATA0(FAP_DQM_Q_RX_RECYCLE));
			iowrite32be(0, fap + FAP_DQMQ_DATA1(FAP_DQM_Q_RX_RECYCLE));
			continue;
		}

		if (len < priv->copybreak) {
			unsigned int nfrag_size = ENETSW_FRAG_SIZE(len + sync_extra);
			unsigned char *nbuf = napi_alloc_frag(nfrag_size);

			if (unlikely(!nbuf)) {
				ndev->stats.rx_dropped++;
				iowrite32be(bidx, fap + FAP_DQMQ_DATA0(FAP_DQM_Q_RX_RECYCLE));
				iowrite32be(0, fap + FAP_DQMQ_DATA1(FAP_DQM_Q_RX_RECYCLE));
				continue;
			}
			dma_sync_single_for_cpu(dev, dma_addr, len + sync_extra, DMA_FROM_DEVICE);
			memcpy(nbuf + pad_off, buf + pad_off, len);
			dma_sync_single_for_device(dev, dma_addr, len + sync_extra, DMA_FROM_DEVICE);
			/* Recycle buffer immediately to FAP0 via DQM Q2 */
			iowrite32be(bidx, fap + FAP_DQMQ_DATA0(FAP_DQM_Q_RX_RECYCLE));
			iowrite32be(0, fap + FAP_DQMQ_DATA1(FAP_DQM_Q_RX_RECYCLE));
			buf = nbuf;
			frag_size = nfrag_size;
		} else {
			unsigned char *nbuf = napi_alloc_frag(priv->rx_frag_size);
			dma_addr_t ndma;

			if (unlikely(!nbuf)) {
				ndev->stats.rx_dropped++;
				iowrite32be(bidx, fap + FAP_DQMQ_DATA0(FAP_DQM_Q_RX_RECYCLE));
				iowrite32be(0, fap + FAP_DQMQ_DATA1(FAP_DQM_Q_RX_RECYCLE));
				continue;
			}
			ndma = dma_map_single(dev, nbuf + ENETSW_RX_PAD,
					      priv->rx_buf_size, DMA_FROM_DEVICE);
			if (unlikely(dma_mapping_error(dev, ndma))) {
				skb_free_frag(nbuf);
				ndev->stats.rx_dropped++;
				iowrite32be(bidx, fap + FAP_DQMQ_DATA0(FAP_DQM_Q_RX_RECYCLE));
				iowrite32be(0, fap + FAP_DQMQ_DATA1(FAP_DQM_Q_RX_RECYCLE));
				continue;
			}
			if (w1 & FAP_RX_FLAG_WFD)
				dma_sync_single_for_cpu(dev, dma_addr, 96 + sync_extra, DMA_FROM_DEVICE);
			dma_unmap_single(dev, dma_addr, priv->rx_buf_size, DMA_FROM_DEVICE);
			priv->rx_buf[bidx] = nbuf;
			priv->fap_rx_dma[bidx] = ndma;
			priv->fap_psm->rx_pool_phys[bidx] = (u32)ndma;
			wmb();
			iowrite32be(bidx, fap + FAP_DQMQ_DATA0(FAP_DQM_Q_RX_RECYCLE));
			iowrite32be(0, fap + FAP_DQMQ_DATA1(FAP_DQM_Q_RX_RECYCLE));
			frag_size = priv->rx_frag_size;
			wfd_clean = true;
		}

		skb = napi_build_skb(buf, frag_size);
		if (unlikely(!skb)) {
			skb_free_frag(buf);
			ndev->stats.rx_dropped++;
			continue;
		}
		skb_reserve(skb, pad_off);
		skb_put(skb, len);
		ndev->stats.rx_packets++;
		ndev->stats.rx_bytes += len;

		/* Open-Source WFD DL Fast-Path: bypass tag_brcm + br-lan + netfilter! */
		if (w1 & FAP_RX_FLAG_WFD) {
			u32 didx = w1 & 3U;
			struct net_device *wdev = fap0_wfd_devs[didx];
			if (unlikely(!wdev && didx < 2)) {
				rcu_read_lock();
				wdev = dev_get_by_name_rcu(&init_net, didx == 0 ? "phy1-ap0" : "phy0-ap0");
				if (wdev && netif_running(wdev)) {
					dev_hold(wdev);
					fap0_wfd_devs[didx] = wdev;
				}
				rcu_read_unlock();
			}
			if (likely(wdev && netif_running(wdev))) {
				skb->dev = wdev;
				skb_reset_mac_header(skb);
				skb_set_network_header(skb, ETH_HLEN);
				skb->protocol = ((struct ethhdr *)skb->data)->h_proto;
				skb->ip_summed = CHECKSUM_NONE;
				if (wfd_clean)
					skb->mark = 0xFA90C1EA; /* Payload untouched by CPU -> b43 flushes header only */
				if (didx == 0 && bcm63268_run_b43_tx_bypass(skb)) {
					wfd_enqueued++;
					continue;
				}
				dev_queue_xmit(skb);
				continue;
			}
			kfree_skb(skb);
			continue;
		}

		list_add_tail(&skb->list, &rx_list);
	}

	if (wfd_enqueued)
		bcm63268_run_b43_tx_bypass(NULL);

	if (!list_empty(&rx_list)) {
		list_for_each_entry(skb, &rx_list, list)
			skb->protocol = eth_type_trans(skb, ndev);
		netif_receive_skb_list(&rx_list);
	}

	if (processed >= budget)
		return processed;

	if (likely(napi_complete_done(napi, processed))) {
		/* Clear & re-enable FAP0 Host DQM IRQ */
		iowrite32be(BIT(FAP_DQM_Q_RX_DELIVER) | BIT(FAP_DQM_Q_TX_DONE), fap + FAP_DQM_NE_STS);
		iowrite32be(FAP_IRQ_HOST_DQM, fap + FAP_REG_IRQ_MIPS_STS);
		iowrite32be(BIT(FAP_DQM_Q_RX_DELIVER), fap + FAP_DQM_MIPS_NE_MSK);
		iowrite32be(FAP_IRQ_HOST_DQM, fap + FAP_REG_IRQ_MIPS_MASK);

		/* Race-free re-check if FAP0 pushed while we were completing */
		if (ioread32be(fap + FAP_DQM_NOT_EMPTY) & BIT(FAP_DQM_Q_RX_DELIVER)) {
			iowrite32be(0, fap + FAP_REG_IRQ_MIPS_MASK);
			iowrite32be(0, fap + FAP_DQM_MIPS_NE_MSK);
			napi_schedule(napi);
		}
	}

	return processed;
}

static irqreturn_t bcm6368_enetsw_isr_fap(int irq, void *dev_id)
{
	struct net_device *ndev = dev_id;
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	void __iomem *fap = priv->fap_ctrl;

	iowrite32be(0, fap + FAP_REG_IRQ_MIPS_MASK);
	iowrite32be(0, fap + FAP_DQM_MIPS_NE_MSK);
	iowrite32be(0xffffffff, fap + FAP_DQM_NE_STS);
	iowrite32be(FAP_IRQ_HOST_DQM, fap + FAP_REG_IRQ_MIPS_STS);
	napi_schedule(&priv->napi);
	return IRQ_HANDLED;
}

static netdev_tx_t bcm6368_enetsw_fap_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct device *dev = &priv->pdev->dev;
	void __iomem *fap = priv->fap_ctrl;
	dma_addr_t p;
	u32 slot;
	netdev_tx_t ret;

	/* Lazily reclaim completed TX buffers from DQM Q3 (zero TX IRQs!) */
	bcm6368_enetsw_fap_tx_reclaim(ndev, 0);

	spin_lock(&priv->tx_lock);

	if (unlikely(!priv->tx_desc_count ||
		     (ioread32be(fap + FAP_DQMQ_STS(FAP_DQM_Q_TX_SUBMIT)) & 0x3FFFU) == 0)) {
		netif_stop_queue(ndev);
		iowrite32be(BIT(FAP_DQM_Q_RX_DELIVER) | BIT(FAP_DQM_Q_TX_DONE),
			    fap + FAP_DQM_MIPS_NE_MSK);
		ret = NETDEV_TX_BUSY;
		goto out_unlock;
	}

	/* pad small packets */
	if (skb->len < (ETH_ZLEN + ETH_FCS_LEN)) {
		int needed = (ETH_ZLEN + ETH_FCS_LEN) - skb->len;
		if (unlikely(skb_tailroom(skb) < needed)) {
			struct sk_buff *nskb = skb_copy_expand(skb, 0, needed, GFP_ATOMIC);
			if (!nskb) {
				ret = NETDEV_TX_BUSY;
				goto out_unlock;
			}
			dev_kfree_skb(skb);
			skb = nskb;
		}
		skb_put_zero(skb, needed);
	}

	if (likely(skb->mark == 0xFA90F457U && skb->len > 128))
		p = dma_map_single(dev, skb->data, 128, DMA_TO_DEVICE);
	else
		p = dma_map_single(dev, skb->data, skb->len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(dev, p))) {
		dev_kfree_skb(skb);
		ret = NETDEV_TX_OK;
		goto out_unlock;
	}

	slot = priv->tx_curr_desc;
	priv->tx_skb[slot] = skb;
	priv->fap_tx_dma[slot] = p;
	priv->fap_tx_len[slot] = skb->len;
	priv->tx_curr_desc = (slot + 1U) & (priv->tx_ring_size - 1U);
	priv->tx_desc_count--;

	netdev_sent_queue(ndev, skb->len);

	/* Push 2-word TX token to FAP0 Hardware DQM Q0 (< 200 ns over SMISBUS!) */
	iowrite32be((u32)p, fap + FAP_DQMQ_DATA0(FAP_DQM_Q_TX_SUBMIT));
	iowrite32be(((u32)skb->len << 16) | slot, fap + FAP_DQMQ_DATA1(FAP_DQM_Q_TX_SUBMIT));

	if (priv->tx_desc_count < 8) {
		netif_stop_queue(ndev);
		iowrite32be(BIT(FAP_DQM_Q_RX_DELIVER) | BIT(FAP_DQM_Q_TX_DONE),
			    fap + FAP_DQM_MIPS_NE_MSK);
	}

	ndev->stats.tx_bytes += skb->len;
	ndev->stats.tx_packets++;
	ret = NETDEV_TX_OK;

out_unlock:
	spin_unlock(&priv->tx_lock);
	return ret;
}

/*
 * Open-Source WFD UL Direct Fast-Path (Wi-Fi -> FAP0 ENETSW TX):
 * Prepends 6-byte brcm-legacy (wan: inner_port=0xFF) or 10-byte dual
 * (6B brcm-legacy + 4B brcm: lan1..lan4 via extsw) Broadcom egress DSA tag
 * and hands directly to FAP0 DQM Q0, bypassing br-lan & 2x tag_brcm!
 */
int bcm63268_fap_wfd_ul_xmit(struct sk_buff *skb, u8 outer_port, u8 inner_port)
{
	struct net_device *ndev = fap0_ndev;
	struct bcm6368_enetsw *priv;
	int tag_len = (inner_port < 8) ? 10 : 6;
	u8 *p;

	if (unlikely(!ndev || !netif_running(ndev)))
		return -ENODEV;
	priv = netdev_priv(ndev);
	if (unlikely(!priv->fap_active))
		return -ENODEV;
	if (unlikely(__skb_put_padto(skb, ETH_ZLEN + tag_len, false)))
		return -ENOMEM;
	if (unlikely(skb_cow_head(skb, tag_len))) {
		kfree_skb(skb);
		return -ENOMEM;
	}

	skb_push(skb, tag_len);
	p = skb->data;
	memmove(p, p + tag_len, 12);
	/* 6-byte brcm-legacy egress tag (switch0: 0x40=EGRESS, port 3=wan, port 4=extsw) */
	p[12] = 0x88;
	p[13] = 0x74;
	p[14] = 0x40;
	p[15] = 0x00;
	p[16] = 0x00;
	p[17] = outer_port & 0x0FU;
	if (tag_len == 10) {
		/* 4-byte brcm egress tag (BCM53125: lan1=0..lan4=3) */
		p[18] = 0x20;
		p[19] = 0x00;
		p[20] = 0x00;
		p[21] = (u8)(1U << (inner_port & 7U));
	}

	if (bcm6368_enetsw_fap_xmit(skb, ndev) != NETDEV_TX_OK) {
		kfree_skb(skb);
		return -EBUSY;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(bcm63268_fap_wfd_ul_xmit);

static int (*b43_wfd_rx_bypass_fn)(struct sk_buff *skb);
static int (*b43_wfd_tx_bypass_fn)(struct sk_buff *skb);

void bcm63268_register_b43_rx_bypass(int (*fn)(struct sk_buff *skb));
int bcm63268_run_b43_rx_bypass(struct sk_buff *skb);
void bcm63268_register_b43_tx_bypass(int (*fn)(struct sk_buff *skb));
int bcm63268_run_b43_tx_bypass(struct sk_buff *skb);

void bcm63268_register_b43_rx_bypass(int (*fn)(struct sk_buff *skb))
{
	WRITE_ONCE(b43_wfd_rx_bypass_fn, fn);
}
EXPORT_SYMBOL_GPL(bcm63268_register_b43_rx_bypass);

int bcm63268_run_b43_rx_bypass(struct sk_buff *skb)
{
	int (*fn)(struct sk_buff *skb) = READ_ONCE(b43_wfd_rx_bypass_fn);
	return fn ? fn(skb) : 0;
}
EXPORT_SYMBOL_GPL(bcm63268_run_b43_rx_bypass);

void bcm63268_register_b43_tx_bypass(int (*fn)(struct sk_buff *skb))
{
	WRITE_ONCE(b43_wfd_tx_bypass_fn, fn);
	if (!fn && fap0_wfd_devs[0]) {
		dev_put(fap0_wfd_devs[0]);
		fap0_wfd_devs[0] = NULL;
	}
}
EXPORT_SYMBOL_GPL(bcm63268_register_b43_tx_bypass);

int bcm63268_run_b43_tx_bypass(struct sk_buff *skb)
{
	int (*fn)(struct sk_buff *skb) = READ_ONCE(b43_wfd_tx_bypass_fn);
	return fn ? fn(skb) : 0;
}
EXPORT_SYMBOL_GPL(bcm63268_run_b43_tx_bypass);

static int bcm6368_fap_start(struct net_device *ndev)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct device *dev = &priv->pdev->dev;
	struct device_node *ic;
	struct irq_domain *dom;
	void __iomem *perf_clk, *perf_rst, *timr_ctl, *misc_iddq;
	u32 val;
	int i, q;

	if (!of_machine_is_compatible("brcm,bcm63268"))
		return -ENODEV;
	if (priv->rx_ring_size != 256 || priv->tx_ring_size != 256)
		return -EINVAL;

	priv->fap_rx_dma = kcalloc(priv->rx_ring_size, sizeof(dma_addr_t), GFP_KERNEL);
	priv->fap_tx_dma = kcalloc(priv->tx_ring_size, sizeof(dma_addr_t), GFP_KERNEL);
	priv->fap_tx_len = kcalloc(priv->tx_ring_size, sizeof(u16), GFP_KERNEL);
	priv->fap_fw_cpu = (void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO, 4);
	if (!priv->fap_rx_dma || !priv->fap_tx_dma || !priv->fap_tx_len || !priv->fap_fw_cpu)
		goto err_mem;

	perf_clk  = ioremap(FAP_PERF_BLK_ENABLES, 4);
	perf_rst  = ioremap(FAP_PERF_SOFTRESETB, 4);
	timr_ctl  = ioremap(FAP_TIMR_CLK_RST_CTL, 4);
	misc_iddq = ioremap(FAP_MISC_IDDQ_CTRL, 4);
	if (!perf_clk || !perf_rst || !timr_ctl || !misc_iddq)
		goto err_mem;

	/* Power up & clock FAP0 + enable SMISBUS */
	val = ioread32be(misc_iddq);
	iowrite32be(val & ~FAP_MISC_IDDQ_BIT, misc_iddq);
	val = ioread32be(timr_ctl);
	iowrite32be(val | FAP1_PLL_CLKEN_BIT, timr_ctl);
	val = ioread32be(perf_clk);
	iowrite32be(val | FAP0_CLK_EN_BIT, perf_clk);
	udelay(100);

	*(volatile u32 *)FAP_MIPS_SMISB_CTRL = FAP_SMISB_CTRL_VAL;
	wmb();

	val = ioread32be(perf_rst);
	iowrite32be(val & ~FAP0_SOFT_RST_BIT, perf_rst);
	udelay(100);
	iowrite32be(val | FAP0_SOFT_RST_BIT, perf_rst);
	udelay(200);

	iounmap(perf_clk);
	iounmap(perf_rst);
	iounmap(timr_ctl);
	iounmap(misc_iddq);

	priv->fap_ctrl = ioremap(FAP0_CTRL_PHYS, 0x4000);
	priv->fap_psm  = (volatile struct fap_psm_shared *)ioremap(FAP0_QSM_SHM_PHYS, 0x6000);
	if (!priv->fap_ctrl || !priv->fap_psm)
		goto err_unmap;

	/* Hold FAP0 4KEc in reset, zero QSM shared state, copy firmware to DDR2 */
	iowrite32be(0x1, priv->fap_ctrl + FAP_REG_SOFT_RESETS);
	iowrite32be(0x0, priv->fap_ctrl + FAP_REG_SCRATCH);
	memset_io((void __iomem *)priv->fap_psm, 0, sizeof(struct fap_psm_shared));
	priv->fap_fw_phys = (u32)virt_to_phys(priv->fap_fw_cpu);
	memcpy((void *)CKSEG1ADDR((unsigned long)priv->fap_fw_cpu), fap_fw_bin, fap_fw_bin_len);

	/* Setup DQM Q0..Q3 (each 128 deep x 2 words) */
	iowrite32be((16384U << 16) | 0, priv->fap_ctrl + FAP_DQM_CFG);
	for (q = 0; q < 4; q++) {
		iowrite32be(1, priv->fap_ctrl + FAP_DQMQ_SIZE(q));
		iowrite32be((256U << 16) | (q * 256U), priv->fap_ctrl + FAP_DQMQ_CFGA(q));
		iowrite32be((128U << 16) | 1, priv->fap_ctrl + FAP_DQMQ_CFGB(q));
	}
	iowrite32be(0xF, priv->fap_ctrl + FAP_DQM_QUEUE_RST);
	iowrite32be(0x0, priv->fap_ctrl + FAP_DQM_QUEUE_RST);

	/* Map 4KEc ADDR1 (0x1FC00000 -> fw_phys) and ADDR2 (0x00000000 -> DDR2) */
	iowrite32be(0xFFFF0000, priv->fap_ctrl + FAP_REG_ADDR1_MASK);
	iowrite32be(0x1FC00000, priv->fap_ctrl + FAP_REG_ADDR1_BASE_IN);
	iowrite32be(priv->fap_fw_phys, priv->fap_ctrl + FAP_REG_ADDR1_BASE_OUT);
	iowrite32be(0xF8000000, priv->fap_ctrl + FAP_REG_ADDR2_MASK);
	iowrite32be(0x00000000, priv->fap_ctrl + FAP_REG_ADDR2_BASE_IN);
	iowrite32be(0x00000000, priv->fap_ctrl + FAP_REG_ADDR2_BASE_OUT);
	wmb();

	/* Release FAP0 4KEc from reset and verify boot */
	iowrite32be(0x0, priv->fap_ctrl + FAP_REG_SOFT_RESETS);
	for (i = 0; i < 100; i++) {
		if (priv->fap_psm->magic == FAP_PSM_MAGIC)
			break;
		udelay(100);
	}
	if (priv->fap_psm->magic != FAP_PSM_MAGIC) {
		dev_warn(dev, "FAP0 failed to boot (magic=0x%08x), using host fallback\n",
			 priv->fap_psm->magic);
		goto err_unmap;
	}

	/* Map FAP0 Host IRQ 24 */
	ic = of_find_compatible_node(NULL, NULL, "brcm,bcm6345-l1-intc");
	dom = ic ? irq_find_host(ic) : NULL;
	of_node_put(ic);
	if (!dom)
		goto err_unmap;
	priv->fap_irq = irq_create_mapping(dom, FAP0_HWIRQ);
	if (!priv->fap_irq ||
	    request_irq(priv->fap_irq, bcm6368_enetsw_isr_fap, 0, "fap0_enetsw", ndev))
		goto err_unmap;

	/* Hand over pre-filled RX pool & ring addresses to FAP0 */
	for (i = 0; i < priv->rx_ring_size; i++) {
		priv->fap_rx_dma[i] = priv->rx_desc_cpu[i].address;
		priv->fap_psm->rx_pool_phys[i] = (u32)priv->rx_desc_cpu[i].address;
	}
	priv->fap_psm->rx_desc_phys = (u32)priv->rx_desc_dma;
	priv->fap_psm->tx_desc_phys = (u32)priv->tx_desc_dma;
	priv->fap_psm->rx_ring_size = priv->rx_ring_size;
	priv->fap_psm->tx_ring_size = priv->tx_ring_size;
	priv->fap_psm->rx_buf_size  = priv->rx_buf_size;
	priv->fap_psm->rx_chan      = priv->rx_chan;
	priv->fap_psm->tx_chan      = priv->tx_chan;
	wmb();

	/* Enable FAP0 ENETSW IU-DMA offload mode! */
	priv->fap_psm->mode = 1;
	wmb();
	for (i = 0; i < 100; i++) {
		if (priv->fap_psm->cmd_ack == 1)
			break;
		udelay(100);
	}
	if (priv->fap_psm->cmd_ack != 1) {
		dev_warn(dev, "FAP0 did not ack ENETSW mode, using host fallback\n");
		free_irq(priv->fap_irq, ndev);
		goto err_unmap;
	}

	priv->fap_active = true;
	wmb();

	/* Enable FAP0 DQM Q1 IRQ (Host RX) — eth0 RX & TX IRQs remain MASKED! */
	iowrite32be(0xffffffff, priv->fap_ctrl + FAP_DQM_NE_STS);
	iowrite32be(BIT(FAP_DQM_Q_RX_DELIVER), priv->fap_ctrl + FAP_DQM_MIPS_NE_MSK);
	iowrite32be(FAP_IRQ_HOST_DQM, priv->fap_ctrl + FAP_REG_IRQ_MIPS_STS);
	iowrite32be(FAP_IRQ_HOST_DQM, priv->fap_ctrl + FAP_REG_IRQ_MIPS_MASK);

	fap0_proc_psm = priv->fap_psm;
	dev_info(dev, "Open-source FAP0 400MHz ENETSW IU-DMA + Hardware NAT offload ACTIVE (irq=%d, 0 eth0 IRQs!)\n",
		 priv->fap_irq);
	return 0;

err_unmap:
	if (priv->fap_ctrl) {
		iowrite32be(0x1, priv->fap_ctrl + FAP_REG_SOFT_RESETS);
		iounmap(priv->fap_ctrl);
		priv->fap_ctrl = NULL;
	}
	if (priv->fap_psm) {
		iounmap((void __iomem *)priv->fap_psm);
		priv->fap_psm = NULL;
	}
err_mem:
	if (priv->fap_fw_cpu) {
		free_pages((unsigned long)priv->fap_fw_cpu, 4);
		priv->fap_fw_cpu = NULL;
	}
	kfree(priv->fap_rx_dma); priv->fap_rx_dma = NULL;
	kfree(priv->fap_tx_dma); priv->fap_tx_dma = NULL;
	kfree(priv->fap_tx_len); priv->fap_tx_len = NULL;
	return -EIO;
}

static void bcm6368_fap_stop(struct net_device *ndev)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);

	if (!priv->fap_active)
		return;
	priv->fap_active = false;
	fap0_proc_psm = NULL;
	if (fap0_wfd_devs[0]) {
		dev_put(fap0_wfd_devs[0]);
		fap0_wfd_devs[0] = NULL;
	}
	if (fap0_wfd_devs[1]) {
		dev_put(fap0_wfd_devs[1]);
		fap0_wfd_devs[1] = NULL;
	}
	iowrite32be(0, priv->fap_ctrl + FAP_REG_IRQ_MIPS_MASK);
	iowrite32be(0, priv->fap_ctrl + FAP_DQM_MIPS_NE_MSK);
	if (priv->fap_irq)
		free_irq(priv->fap_irq, ndev);
	priv->fap_psm->mode = 0;
	wmb();
	udelay(200);
	iowrite32be(0x1, priv->fap_ctrl + FAP_REG_SOFT_RESETS);
	iounmap(priv->fap_ctrl);
	iounmap((void __iomem *)priv->fap_psm);
	free_pages((unsigned long)priv->fap_fw_cpu, 4);
	kfree(priv->fap_rx_dma);
	kfree(priv->fap_tx_dma);
	kfree(priv->fap_tx_len);
	priv->fap_ctrl = NULL;
	priv->fap_psm = NULL;
	priv->fap_fw_cpu = NULL;
}

/*
 * poll func, called by network core
 */
static int bcm6368_enetsw_poll(struct napi_struct *napi, int budget)
{
	struct bcm6368_enetsw *priv = container_of(napi, struct bcm6368_enetsw, napi);
	struct net_device *ndev = priv->net_dev;
	int rx_work_done;

	if (likely(priv->fap_active))
		return bcm6368_enetsw_fap_poll(napi, budget);

	/* ack interrupts */
	dmac_writel(priv, DMAC_IR_PKTDONE_MASK,
			 DMAC_IR_REG, priv->rx_chan);
	dmac_writel(priv, DMAC_IR_PKTDONE_MASK,
			 DMAC_IR_REG, priv->tx_chan);

	/* reclaim sent skb */
	bcm6368_enetsw_tx_reclaim(ndev, 0, budget);

	spin_lock(&priv->rx_lock);
	rx_work_done = bcm6368_enetsw_receive_queue(ndev, budget);
	spin_unlock(&priv->rx_lock);

	if (rx_work_done >= budget) {
		/* rx queue is not yet empty/clean */
		return rx_work_done;
	}

	/* no more packet in rx/tx queue, remove device from poll
	 * queue */
	napi_complete_done(napi, rx_work_done);

	/* restore rx/tx interrupt */
	dmac_writel(priv, DMAC_IR_PKTDONE_MASK,
		    DMAC_IRMASK_REG, priv->rx_chan);
	dmac_writel(priv, DMAC_IR_PKTDONE_MASK,
		    DMAC_IRMASK_REG, priv->tx_chan);

	return rx_work_done;
}

/*
 * rx/tx dma interrupt handler
 */
static irqreturn_t bcm6368_enetsw_isr_dma(int irq, void *dev_id)
{
	struct net_device *ndev = dev_id;
	struct bcm6368_enetsw *priv = netdev_priv(ndev);

	/* mask rx/tx interrupts */
	dmac_writel(priv, 0, DMAC_IRMASK_REG, priv->rx_chan);
	dmac_writel(priv, 0, DMAC_IRMASK_REG, priv->tx_chan);

	napi_schedule(&priv->napi);

	return IRQ_HANDLED;
}

/*
 * tx request callback
 */
static netdev_tx_t
bcm6368_enetsw_start_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct platform_device *pdev = priv->pdev;
	struct device *dev = &pdev->dev;
	struct bcm6368_enetsw_desc *desc;
	u32 len_stat;
	netdev_tx_t ret;
	dma_addr_t p;

	if (likely(priv->fap_active))
		return bcm6368_enetsw_fap_xmit(skb, ndev);

	/* lock against tx reclaim */
	spin_lock(&priv->tx_lock);

	/* make sure the tx hw queue is not full, should not happen
	 * since we stop queue before it's the case */
	if (unlikely(!priv->tx_desc_count)) {
		netif_stop_queue(ndev);
		dev_err(dev, "xmit called with no tx desc available?\n");
		ret = NETDEV_TX_BUSY;
		goto out_unlock;
	}

	/* pad small packets */
	if (skb->len < (ETH_ZLEN + ETH_FCS_LEN)) {
		int needed = (ETH_ZLEN + ETH_FCS_LEN) - skb->len;
		char *data;

		if (unlikely(skb_tailroom(skb) < needed)) {
			struct sk_buff *nskb;

			nskb = skb_copy_expand(skb, 0, needed, GFP_ATOMIC);
			if (!nskb) {
				ret = NETDEV_TX_BUSY;
				goto out_unlock;
			}

			dev_kfree_skb(skb);
			skb = nskb;
		}
		data = skb_put_zero(skb, needed);
	}

	/* fill descriptor */
	if (likely(skb->mark == 0xFA90F457U && skb->len > 128))
		p = dma_map_single(dev, skb->data, 128, DMA_TO_DEVICE);
	else
		p = dma_map_single(dev, skb->data, skb->len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(dev, p))) {
		dev_kfree_skb(skb);
		ret = NETDEV_TX_OK;
		goto out_unlock;
	}

	/* point to the next available desc */
	desc = &priv->tx_desc_cpu[priv->tx_curr_desc];
	priv->tx_skb[priv->tx_curr_desc] = skb;
	desc->address = p;

	len_stat = (skb->len << DMADESC_LENGTH_SHIFT) & DMADESC_LENGTH_MASK;
	len_stat |= DMADESC_ESOP_MASK | DMADESC_APPEND_CRC |
		    DMADESC_OWNER_MASK;

	priv->tx_curr_desc++;
	if (priv->tx_curr_desc == priv->tx_ring_size) {
		priv->tx_curr_desc = 0;
		len_stat |= DMADESC_WRAP_MASK;
	}
	priv->tx_desc_count--;

	/* dma might be already polling, make sure we update desc
	 * fields in correct order */
	wmb();
	desc->len_stat = len_stat;
	wmb();

	netdev_sent_queue(ndev, skb->len);

	/* kick tx dma */
	dmac_writel(priv, DMAC_CHANCFG_EN_MASK, DMAC_CHANCFG_REG,
		    priv->tx_chan);

	/* stop queue if no more desc available */
	if (!priv->tx_desc_count)
		netif_stop_queue(ndev);

	ndev->stats.tx_bytes += skb->len;
	ndev->stats.tx_packets++;
	ret = NETDEV_TX_OK;

out_unlock:
	spin_unlock(&priv->tx_lock);
	return ret;
}

/*
 * disable dma in given channel
 */
static void bcm6368_enetsw_disable_dma(struct bcm6368_enetsw *priv, int chan)
{
	int limit = 1000;

	dmac_writel(priv, 0, DMAC_CHANCFG_REG, chan);

	do {
		u32 val;

		val = dma_readl(priv, DMAC_CHANCFG_REG, chan);
		if (!(val & DMAC_CHANCFG_EN_MASK))
			break;

		udelay(1);
	} while (limit--);
}

static int bcm6368_enetsw_open(struct net_device *ndev)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct platform_device *pdev = priv->pdev;
	struct device *dev = &pdev->dev;
	int i, ret;
	unsigned int size;
	void *p;
	u32 val;

	/* mask all interrupts and request them */
	dmac_writel(priv, 0, DMAC_IRMASK_REG, priv->rx_chan);
	dmac_writel(priv, 0, DMAC_IRMASK_REG, priv->tx_chan);

	ret = request_irq(priv->irq_rx, bcm6368_enetsw_isr_dma,
			  0, ndev->name, ndev);
	if (ret)
		goto out_freeirq;

	if (priv->irq_tx != -1) {
		ret = request_irq(priv->irq_tx, bcm6368_enetsw_isr_dma,
				  0, ndev->name, ndev);
		if (ret)
			goto out_freeirq_rx;
	}

	/* allocate rx dma ring */
	size = priv->rx_ring_size * sizeof(struct bcm6368_enetsw_desc);
	p = dma_alloc_coherent(dev, size, &priv->rx_desc_dma, GFP_KERNEL);
	if (!p) {
		dev_err(dev, "cannot allocate rx ring %u\n", size);
		ret = -ENOMEM;
		goto out_freeirq_tx;
	}

	memset(p, 0, size);
	priv->rx_desc_alloc_size = size;
	priv->rx_desc_cpu = p;

	/* allocate tx dma ring */
	size = priv->tx_ring_size * sizeof(struct bcm6368_enetsw_desc);
	p = dma_alloc_coherent(dev, size, &priv->tx_desc_dma, GFP_KERNEL);
	if (!p) {
		dev_err(dev, "cannot allocate tx ring\n");
		ret = -ENOMEM;
		goto out_free_rx_ring;
	}

	memset(p, 0, size);
	priv->tx_desc_alloc_size = size;
	priv->tx_desc_cpu = p;

	priv->tx_skb = kzalloc(sizeof(struct sk_buff *) * priv->tx_ring_size,
			       GFP_KERNEL);
	if (!priv->tx_skb) {
		dev_err(dev, "cannot allocate tx skb queue\n");
		ret = -ENOMEM;
		goto out_free_tx_ring;
	}

	priv->tx_desc_count = priv->tx_ring_size;
	priv->tx_dirty_desc = 0;
	priv->tx_curr_desc = 0;
	spin_lock_init(&priv->tx_lock);

	/* init & fill rx ring with buffers */
	priv->rx_buf = kzalloc(sizeof(unsigned char *) * priv->rx_ring_size,
			       GFP_KERNEL);
	if (!priv->rx_buf) {
		dev_err(dev, "cannot allocate rx buffer queue\n");
		ret = -ENOMEM;
		goto out_free_tx_skb;
	}

	priv->rx_desc_count = 0;
	priv->rx_dirty_desc = 0;
	priv->rx_curr_desc = 0;

	/* initialize flow control buffer allocation */
	dma_writel(priv, DMA_BUFALLOC_FORCE_MASK | 0,
		   DMA_BUFALLOC_REG(priv->rx_chan));

	if (bcm6368_enetsw_refill_rx(ndev, false)) {
		dev_err(dev, "cannot allocate rx buffer queue\n");
		ret = -ENOMEM;
		goto out;
	}

	/* write rx & tx ring addresses */
	dmas_writel(priv, priv->rx_desc_dma,
		    DMAS_RSTART_REG, priv->rx_chan);
	dmas_writel(priv, priv->tx_desc_dma,
		    DMAS_RSTART_REG, priv->tx_chan);

	/* clear remaining state ram for rx & tx channel */
	dmas_writel(priv, 0, DMAS_SRAM2_REG, priv->rx_chan);
	dmas_writel(priv, 0, DMAS_SRAM2_REG, priv->tx_chan);
	dmas_writel(priv, 0, DMAS_SRAM3_REG, priv->rx_chan);
	dmas_writel(priv, 0, DMAS_SRAM3_REG, priv->tx_chan);
	dmas_writel(priv, 0, DMAS_SRAM4_REG, priv->rx_chan);
	dmas_writel(priv, 0, DMAS_SRAM4_REG, priv->tx_chan);

	/* set dma maximum burst len */
	dmac_writel(priv, ENETSW_DMA_MAXBURST,
		    DMAC_MAXBURST_REG, priv->rx_chan);
	dmac_writel(priv, ENETSW_DMA_MAXBURST,
		    DMAC_MAXBURST_REG, priv->tx_chan);

	/* set flow control low/high threshold to 1/3 / 2/3 */
	val = priv->rx_ring_size / 3;
	dma_writel(priv, val, DMA_FLOWCL_REG(priv->rx_chan));
	val = (priv->rx_ring_size * 2) / 3;
	dma_writel(priv, val, DMA_FLOWCH_REG(priv->rx_chan));

	/* all set, enable mac and interrupts, start dma engine and
	 * kick rx dma channel
	 */
	wmb();
	dma_writel(priv, DMA_CFG_EN_MASK, DMA_CFG_REG);
	dmac_writel(priv, DMAC_CHANCFG_EN_MASK,
		    DMAC_CHANCFG_REG, priv->rx_chan);

	/* watch "packet transferred" interrupt in rx and tx */
	dmac_writel(priv, DMAC_IR_PKTDONE_MASK,
		    DMAC_IR_REG, priv->rx_chan);
	dmac_writel(priv, DMAC_IR_PKTDONE_MASK,
		    DMAC_IR_REG, priv->tx_chan);

	/* make sure we enable napi before rx interrupt  */
	napi_enable(&priv->napi);

	/* Activate Open-Source FAP0 400MHz ENETSW Offload when enabled via /proc/fap0 */
	if (!fap0_want_active || bcm6368_fap_start(ndev) != 0) {
		dmac_writel(priv, DMAC_IR_PKTDONE_MASK,
			    DMAC_IRMASK_REG, priv->rx_chan);
		dmac_writel(priv, DMAC_IR_PKTDONE_MASK,
			    DMAC_IRMASK_REG, priv->tx_chan);
	}

	netif_carrier_on(ndev);
	netif_start_queue(ndev);

	return 0;

out:
	for (i = 0; i < priv->rx_ring_size; i++) {
		struct bcm6368_enetsw_desc *desc;

		if (!priv->rx_buf[i])
			continue;

		desc = &priv->rx_desc_cpu[i];
		dma_unmap_single(dev, desc->address, priv->rx_buf_size,
				 DMA_FROM_DEVICE);
		skb_free_frag(priv->rx_buf[i]);
	}
	kfree(priv->rx_buf);

out_free_tx_skb:
	kfree(priv->tx_skb);

out_free_tx_ring:
	dma_free_coherent(dev, priv->tx_desc_alloc_size,
			  priv->tx_desc_cpu, priv->tx_desc_dma);

out_free_rx_ring:
	dma_free_coherent(dev, priv->rx_desc_alloc_size,
			  priv->rx_desc_cpu, priv->rx_desc_dma);

out_freeirq_tx:
	if (priv->irq_tx != -1)
		free_irq(priv->irq_tx, ndev);

out_freeirq_rx:
	free_irq(priv->irq_rx, ndev);

out_freeirq:
	return ret;
}

static int bcm6368_enetsw_stop(struct net_device *ndev)
{
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	struct platform_device *pdev = priv->pdev;
	struct device *dev = &pdev->dev;
	int i;

	netif_stop_queue(ndev);
	napi_disable(&priv->napi);
	bcm6368_fap_stop(ndev);
	timer_delete_sync(&priv->rx_timeout);

	/* mask all interrupts */
	dmac_writel(priv, 0, DMAC_IRMASK_REG, priv->rx_chan);
	dmac_writel(priv, 0, DMAC_IRMASK_REG, priv->tx_chan);

	/* disable dma & mac */
	bcm6368_enetsw_disable_dma(priv, priv->tx_chan);
	bcm6368_enetsw_disable_dma(priv, priv->rx_chan);

	/* force reclaim of all tx buffers */
	bcm6368_enetsw_tx_reclaim(ndev, 1, 0);

	/* free the rx buffer ring */
	for (i = 0; i < priv->rx_ring_size; i++) {
		struct bcm6368_enetsw_desc *desc;

		if (!priv->rx_buf[i])
			continue;

		desc = &priv->rx_desc_cpu[i];
		dma_unmap_single_attrs(dev, desc->address, priv->rx_buf_size,
				       DMA_FROM_DEVICE,
				       DMA_ATTR_SKIP_CPU_SYNC);
		skb_free_frag(priv->rx_buf[i]);
	}

	/* free remaining allocated memory */
	kfree(priv->rx_buf);
	kfree(priv->tx_skb);
	dma_free_coherent(dev, priv->rx_desc_alloc_size,
			  priv->rx_desc_cpu, priv->rx_desc_dma);
	dma_free_coherent(dev, priv->tx_desc_alloc_size,
			  priv->tx_desc_cpu, priv->tx_desc_dma);
	if (priv->irq_tx != -1)
		free_irq(priv->irq_tx, ndev);
	free_irq(priv->irq_rx, ndev);

	netdev_reset_queue(ndev);

	return 0;
}

static const struct net_device_ops bcm6368_enetsw_ops = {
	.ndo_open = bcm6368_enetsw_open,
	.ndo_stop = bcm6368_enetsw_stop,
	.ndo_start_xmit = bcm6368_enetsw_start_xmit,
};

static int bcm6368_enetsw_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct device_node *node = dev->of_node;
	struct bcm6368_enetsw *priv;
	struct net_device *ndev;
	struct resource *res;
	unsigned char dev_addr[ETH_ALEN];
	unsigned i;
	int num_resets;
	int ret;

	ndev = devm_alloc_etherdev(dev, sizeof(*priv));
	if (!ndev)
		return -ENOMEM;

	platform_set_drvdata(pdev, ndev);
	SET_NETDEV_DEV(ndev, dev);

	priv = netdev_priv(ndev);
	priv->pdev = pdev;
	priv->net_dev = ndev;

	/*
	 * Look up the MAC first: an nvmem provider that isn't ready yet makes
	 * this return -EPROBE_DEFER, which must happen before the power
	 * domains are attached below, as those aren't released on defer and
	 * re-attaching them on the next probe fails with -EEXIST.
	 */
	ret = of_get_mac_address(node, dev_addr);
	if (ret == -EPROBE_DEFER)
		return ret;

	if (is_valid_ether_addr(dev_addr)) {
		dev_addr_set(ndev, dev_addr);
		dev_info(dev, "mtd mac %pM\n", dev_addr);
	} else {
		eth_hw_addr_random(ndev);
		dev_info(dev, "random mac\n");
	}

	priv->num_pms = of_count_phandle_with_args(node, "power-domains",
						   "#power-domain-cells");
	if (priv->num_pms > 1) {
		priv->pm = devm_kcalloc(dev, priv->num_pms,
					sizeof(struct device *), GFP_KERNEL);
		if (!priv->pm)
			return -ENOMEM;

		priv->link_pm = devm_kcalloc(dev, priv->num_pms,
					     sizeof(struct device_link *),
					     GFP_KERNEL);
		if (!priv->link_pm)
			return -ENOMEM;

		for (i = 0; i < priv->num_pms; i++) {
			priv->pm[i] = genpd_dev_pm_attach_by_id(dev, i);
			if (IS_ERR(priv->pm[i])) {
				dev_err(dev, "error getting pm %d\n", i);
				return -EINVAL;
			}

			priv->link_pm[i] = device_link_add(dev, priv->pm[i],
				DL_FLAG_STATELESS | DL_FLAG_PM_RUNTIME |
				DL_FLAG_RPM_ACTIVE);
		}
	}

	pm_runtime_enable(dev);
	pm_runtime_no_callbacks(dev);
	ret = pm_runtime_get_sync(dev);
	if (ret < 0) {
		pm_runtime_disable(dev);
		dev_info(dev, "PM prober defer: ret=%d\n", ret);
		return -EPROBE_DEFER;
	}

	res = platform_get_resource_byname(pdev, IORESOURCE_MEM, "dma");
	priv->dma_base = devm_ioremap_resource(dev, res);
	if (IS_ERR_OR_NULL(priv->dma_base))
		return PTR_ERR(priv->dma_base);

	res = platform_get_resource_byname(pdev, IORESOURCE_MEM,
					   "dma-channels");
	priv->dma_chan = devm_ioremap_resource(dev, res);
	if (IS_ERR_OR_NULL(priv->dma_chan))
		return PTR_ERR(priv->dma_chan);

	res = platform_get_resource_byname(pdev, IORESOURCE_MEM, "dma-sram");
	priv->dma_sram = devm_ioremap_resource(dev, res);
	if (IS_ERR_OR_NULL(priv->dma_sram))
		return PTR_ERR(priv->dma_sram);

	priv->irq_rx = platform_get_irq_byname(pdev, "rx");
	if (!priv->irq_rx)
		return -ENODEV;

	priv->irq_tx = platform_get_irq_byname(pdev, "tx");
	if (!priv->irq_tx)
		return -ENODEV;
	else if (priv->irq_tx < 0)
		priv->irq_tx = -1;

	if (device_property_read_u32(dev, "dma-rx", &priv->rx_chan))
		return -ENODEV;

	if (device_property_read_u32(dev, "dma-tx", &priv->tx_chan))
		return -ENODEV;

	priv->rx_ring_size = ENETSW_DEF_RX_DESC;
	priv->tx_ring_size = ENETSW_DEF_TX_DESC;
	priv->copybreak = ENETSW_DEF_CPY_BREAK;

	priv->rx_buf_size = ALIGN(ENETSW_MAX_FRAME,
				  ENETSW_DMA_MAXBURST * 4);

	priv->rx_frag_size = ENETSW_FRAG_SIZE(priv->rx_buf_size);

	priv->num_clocks = of_clk_get_parent_count(node);
	if (priv->num_clocks) {
		priv->clock = devm_kcalloc(dev, priv->num_clocks,
					   sizeof(struct clk *), GFP_KERNEL);
		if (IS_ERR_OR_NULL(priv->clock))
			return PTR_ERR(priv->clock);
	}
	for (i = 0; i < priv->num_clocks; i++) {
		priv->clock[i] = of_clk_get(node, i);
		if (IS_ERR(priv->clock[i])) {
			dev_err(dev, "error getting clock %d\n", i);
			return PTR_ERR(priv->clock[i]);
		}

		ret = clk_prepare_enable(priv->clock[i]);
		if (ret) {
			dev_err(dev, "error enabling clock %d\n", i);
			return ret;
		}
	}

	num_resets = of_count_phandle_with_args(node, "resets",
						"#reset-cells");
	if (num_resets > 0)
		priv->num_resets = num_resets;
	else
		priv->num_resets = 0;
	if (priv->num_resets) {
		priv->reset = devm_kcalloc(dev, priv->num_resets,
					   sizeof(struct reset_control *),
					   GFP_KERNEL);
		if (IS_ERR_OR_NULL(priv->reset))
			return PTR_ERR(priv->reset);
	}
	for (i = 0; i < priv->num_resets; i++) {
		priv->reset[i] = devm_reset_control_get_by_index(dev, i);
		if (IS_ERR(priv->reset[i])) {
			dev_err(dev, "error getting reset %d\n", i);
			return PTR_ERR(priv->reset[i]);
		}

		ret = reset_control_reset(priv->reset[i]);
		if (ret) {
			dev_err(dev, "error performing reset %d\n", i);
			return ret;
		}
	}

	spin_lock_init(&priv->rx_lock);

	timer_setup(&priv->rx_timeout, bcm6368_enetsw_refill_rx_timer, 0);

	/* register netdevice */
	ndev->netdev_ops = &bcm6368_enetsw_ops;
	ndev->min_mtu = ETH_ZLEN;
	ndev->mtu = ETH_DATA_LEN;
	ndev->max_mtu = ENETSW_MAX_MTU;
	netif_napi_add_weight(ndev, &priv->napi, bcm6368_enetsw_poll, 64);

	ret = devm_register_netdev(dev, ndev);
	if (ret) {
		netif_napi_del(&priv->napi);
		goto out_disable_clk;
	}

	netif_carrier_off(ndev);

	fap0_ndev = ndev;
	priv->fap_proc = proc_create("fap0", 0644, NULL, &fap0_proc_ops);

	dev_info(dev, "%s at 0x%px, IRQ %d\n", ndev->name, priv->dma_base, ndev->irq);

	return 0;

out_disable_clk:
	for (i = 0; i < priv->num_resets; i++)
		reset_control_assert(priv->reset[i]);

	for (i = 0; i < priv->num_clocks; i++)
		clk_disable_unprepare(priv->clock[i]);

	return ret;
}

static void bcm6368_enetsw_remove(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct net_device *ndev = platform_get_drvdata(pdev);
	struct bcm6368_enetsw *priv = netdev_priv(ndev);
	unsigned int i;

	pm_runtime_put_sync(dev);
	for (i = 0; priv->pm && i < priv->num_pms; i++) {
		dev_pm_domain_detach(priv->pm[i], true);
		device_link_del(priv->link_pm[i]);
	}

	for (i = 0; i < priv->num_resets; i++)
		reset_control_assert(priv->reset[i]);

	for (i = 0; i < priv->num_clocks; i++)
		clk_disable_unprepare(priv->clock[i]);
}

static const struct of_device_id bcm6368_enetsw_of_match[] = {
	{ .compatible = "brcm,bcm6318-enetsw", },
	{ .compatible = "brcm,bcm6328-enetsw", },
	{ .compatible = "brcm,bcm6362-enetsw", },
	{ .compatible = "brcm,bcm6368-enetsw", },
	{ .compatible = "brcm,bcm63268-enetsw", },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, bcm6368_enetsw_of_match);

static struct platform_driver bcm6368_enetsw_driver = {
	.driver = {
		.name = "bcm6368-enetsw",
		.of_match_table = bcm6368_enetsw_of_match,
	},
	.probe	= bcm6368_enetsw_probe,
	.remove	= bcm6368_enetsw_remove,
};
module_platform_driver(bcm6368_enetsw_driver);

MODULE_AUTHOR("Álvaro Fernández Rojas <noltari@gmail.com>");
MODULE_DESCRIPTION("BCM6368 Ethernet Switch Controller Driver");
MODULE_LICENSE("GPL v2");
MODULE_ALIAS("platform:bcm6368-enetsw");
