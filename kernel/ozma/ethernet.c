// SPDX-License-Identifier: GPL-2.0
/* Private QEMU link only. Never reuse the fixture secret across boots. */
#include <crypto/chacha20poly1305.h>
#include <linux/etherdevice.h>
#include <linux/filter.h>
#include <linux/hex.h>
#include <linux/if_arp.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/sched/signal.h>
#include <linux/unaligned.h>
#include <net/net_namespace.h>
#include "ozma.h"

#define HEADER 80
#define TAG CHACHA20POLY1305_AUTHTAG_SIZE
#define TYPE cpu_to_be16(0x88b5)
extern bool ozma_encode(u8 *out, u8 local, u64 serial, __be16 src, __be16 dst, const u8 *nodes);
extern u64 ozma_accept(const u8 *input, u8 peer, u64 last, const u8 *nodes);

static char secret[65], local_node[65], peer_node[65];
module_param_string(secret, secret, sizeof(secret), 0);
module_param_string(local_node, local_node, sizeof(local_node), 0);
module_param_string(peer_node, peer_node, sizeof(peer_node), 0);
static int codec_fd = -1;
module_param(codec_fd, int, 0);
static struct bpf_prog *codec;
static struct pid *owner;
static u8 nodes[2][32];
static u8 key[32], local_id, peer_mac[ETH_ALEN] = { 2, 0, 0, 0, 0, 0 };
static atomic64_t serial = ATOMIC64_INIT(0);
static u64 last;
static unsigned int rejected_auth, rejected_sequence, rejected_mapping;
static struct sk_buff_head pending;
static struct packet_type handler;
static DEFINE_MUTEX(attachment_lock);
static bool revoked;
static unsigned long expires;

/* The TLS supervisor spawns the loader. Pin its pid object across PID reuse. */
bool ozma_active(void)
{
	struct task_struct *task;
	bool live;

	if (READ_ONCE(revoked) || time_after_eq(jiffies, expires))
		return false;
	rcu_read_lock();
	task = pid_task(owner, PIDTYPE_PID);
	live = task && !(READ_ONCE(task->flags) & PF_EXITING);
	rcu_read_unlock();
	return live;
}

static void watch_owner(struct work_struct *work);
static DECLARE_DELAYED_WORK(watch, watch_owner);

static void watch_owner(struct work_struct *work)
{
	if (ozma_active()) {
		schedule_delayed_work(&watch, msecs_to_jiffies(50));
		return;
	}
	mutex_lock(&attachment_lock);
	WRITE_ONCE(revoked, true);
	memzero_explicit(key, sizeof(key));
	ozma_revoke_sockets();
	mutex_unlock(&attachment_lock);
	pr_info("ozma: attachment revoked and queues cleared\n");
}

int ozma_local(const struct sockaddr_ozma *addr)
{
	return ozma_active() && addr->service == htons(8000 + local_id) && !memcmp(addr->node, nodes[local_id - 1], 32);
}

static int xmit(const struct sockaddr_ozma *src, const struct sockaddr_ozma *dst,
		   const u8 *data, size_t len)
{
	struct net_device *dev = handler.dev;
	struct sk_buff *skb;
	u8 *h;
	s64 n;
	int status;

	if (dst->service != htons(8003 - local_id) || memcmp(dst->node, nodes[2 - local_id], 32))
		return -EHOSTUNREACH;
	if (!netif_running(dev))
		return -ENETDOWN;
	skb = alloc_skb(LL_RESERVED_SPACE(dev) + HEADER + len + TAG, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	skb_reserve(skb, LL_RESERVED_SPACE(dev));
	h = skb_put(skb, HEADER + len + TAG);
	n = atomic64_fetch_add_unless(&serial, 1, S64_MAX);
	if (n == S64_MAX || !ozma_encode(h, local_id, n + 1, src->service, dst->service, nodes[0])) {
		kfree_skb(skb);
		return -EOVERFLOW;
	}
	chacha20poly1305_encrypt(h + HEADER, data, len, h, HEADER, get_unaligned_be64(h + 72), key);
	skb->dev = dev;
	skb->protocol = TYPE;
	skb_reset_network_header(skb);
	if (bpf_prog_run_save_cb(codec, skb) != skb->len) {
		kfree_skb(skb);
		return -EPROTO;
	}
	if (dev_hard_header(skb, dev, ntohs(TYPE), peer_mac, NULL, skb->len) < 0) {
		kfree_skb(skb);
		return -EINVAL;
	}
	/* net_xmit_eval is a macro which may evaluate its argument twice. */
	status = dev_queue_xmit(skb);
	return net_xmit_eval(status) ? -ENOBUFS : 0;
}

int ozma_wire_xmit(const struct sockaddr_ozma *src, const struct sockaddr_ozma *dst,
		   const u8 *data, size_t len)
{
	int err;
	mutex_lock(&attachment_lock);
	err = ozma_active() ? xmit(src, dst, data, len) : -EKEYREVOKED;
	mutex_unlock(&attachment_lock);
	return err;
}

static void receive(struct work_struct *work)
{
	struct sk_buff *skb;
	struct sockaddr_ozma src = { .family = AF_OZMA }, dst = { .family = AF_OZMA };
	u8 data[OZMA_MAX_PAYLOAD];

	while ((skb = skb_dequeue(&pending))) {
		const u8 *h = skb->data;
		u64 seq;

		mutex_lock(&attachment_lock);
		if (!ozma_active())
			goto drop;
		if (bpf_prog_run_save_cb(codec, skb) != skb->len) {
			rejected_mapping++;
			goto drop;
		}
		if (!chacha20poly1305_decrypt(data, h + HEADER, skb->len - HEADER,
					     h, HEADER, get_unaligned_be64(h + 72), key)) {
			rejected_auth++;
			goto drop;
		}
		seq = ozma_accept(h, 3 - local_id, last, nodes[0]);
		if (!seq) {
			rejected_sequence++;
			goto drop;
		}
		last = seq;
		memcpy(src.node, h + 4, 32);
		memcpy(dst.node, h + 36, 32);
		memcpy(&src.service, h + 68, 2);
		memcpy(&dst.service, h + 70, 2);
		ozma_deliver(&src, &dst, data, skb->len - HEADER - TAG);
drop:
		mutex_unlock(&attachment_lock);
		kfree_skb(skb);
	}
}
static DECLARE_WORK(rx, receive);

static int enqueue(struct sk_buff *skb, struct net_device *dev,
		   struct packet_type *pt, struct net_device *orig)
{
	struct sk_buff *copy;

	if (!ozma_active() || skb->pkt_type != PACKET_HOST || !ether_addr_equal(eth_hdr(skb)->h_source, peer_mac) ||
	    skb->len < HEADER + TAG || skb->len > HEADER + TAG + OZMA_MAX_PAYLOAD)
		goto done;
	copy = skb_copy(skb, GFP_ATOMIC);
	if (!copy)
		goto done;
	spin_lock(&pending.lock);
	if (pending.qlen < 64) {
		__skb_queue_tail(&pending, copy);
		copy = NULL;
		schedule_work(&rx);
	}
	spin_unlock(&pending.lock);
	kfree_skb(copy);
done:
	consume_skb(skb);
	return NET_RX_SUCCESS;
}

int ozma_wire_start(void)
{
	struct net_device *dev;
	int bad = strlen(secret) != 64 || hex2bin(key, secret, sizeof(key));

	memzero_explicit(secret, sizeof(secret));
	if (bad || !memchr_inv(key, 0, sizeof(key)))
		return -EINVAL;
	dev = dev_get_by_name(&init_net, "eth0");
	if (!dev || dev->type != ARPHRD_ETHER || memcmp(dev->dev_addr, peer_mac, 5) ||
	    (dev->dev_addr[5] != 1 && dev->dev_addr[5] != 2)) {
		if (dev)
			dev_put(dev);
		return -ENODEV;
	}
	local_id = dev->dev_addr[5];
	if (strlen(local_node) != 64 || strlen(peer_node) != 64 ||
	    hex2bin(nodes[local_id - 1], local_node, 32) || hex2bin(nodes[2 - local_id], peer_node, 32) ||
	    !memchr_inv(nodes[0], 0, 32) || !memchr_inv(nodes[1], 0, 32) ||
	    !memcmp(nodes[0], nodes[1], 32) || codec_fd < 0) {
		dev_put(dev);
		return -EINVAL;
	}
	codec = bpf_prog_get_type(codec_fd, BPF_PROG_TYPE_SOCKET_FILTER);
	if (IS_ERR(codec)) {
		dev_put(dev);
		return PTR_ERR(codec);
	}
	peer_mac[5] = 3 - local_id;
	rcu_read_lock();
	owner = get_pid(task_pid(rcu_dereference(current->real_parent)));
	rcu_read_unlock();
	/* A loader orphaned before initialization cannot delegate to PID 1. */
	if (pid_nr(owner) <= 1) {
		put_pid(owner);
		bpf_prog_put(codec);
		dev_put(dev);
		memzero_explicit(key, sizeof(key));
		return -EKEYREVOKED;
	}
	expires = jiffies + 60 * HZ;
	skb_queue_head_init(&pending);
	handler.dev = dev;
	handler.type = TYPE;
	handler.func = enqueue;
	dev_add_pack(&handler);
	schedule_delayed_work(&watch, msecs_to_jiffies(50));
	return 0;
}

void ozma_wire_stop(void)
{
	cancel_delayed_work_sync(&watch);
	dev_remove_pack(&handler);
	cancel_work_sync(&rx);
	pr_info("ozma fixture: rejected auth=%u sequence=%u mapping=%u\n", rejected_auth, rejected_sequence, rejected_mapping);
	bpf_prog_put(codec);
	put_pid(owner);
	skb_queue_purge(&pending);
	dev_put(handler.dev);
	memzero_explicit(key, sizeof(key));
}
