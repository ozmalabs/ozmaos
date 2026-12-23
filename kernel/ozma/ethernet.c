// SPDX-License-Identifier: GPL-2.0
/* Private QEMU link only. Never reuse the fixture secret across boots. */
#include <crypto/chacha20poly1305.h>
#include <crypto/sha2.h>
#include <linux/etherdevice.h>
#include <linux/filter.h>
#include <linux/hex.h>
#include <linux/if_arp.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/sched/signal.h>
#include <linux/unaligned.h>
#include <net/net_namespace.h>
#include "ozma.h"

#define HEADER 80
#define TAG CHACHA20POLY1305_AUTHTAG_SIZE
#define TYPE cpu_to_be16(0x88b5)
extern bool ozma_encode(u8 *out, u8 local, u64 serial, __be16 src, __be16 dst,
			const u8 *nodes);
extern u64 ozma_accept(const u8 *input, u8 peer, u64 last, const u8 *nodes);

static char secret[65], local_node[65], peer_node[65];
module_param_string(secret, secret, sizeof(secret), 0);
module_param_string(local_node, local_node, sizeof(local_node), 0);
module_param_string(peer_node, peer_node, sizeof(peer_node), 0);
static int codec_fd = -1;
module_param(codec_fd, int, 0);
static bool compact;
module_param(compact, bool, 0);

struct ozma_route {
	struct net_device *dev;
	struct bpf_prog *codec;
	struct pid *owner;
	u8 nodes[2][32], key[32], local_id;
	u8 peer_mac[ETH_ALEN];
	atomic64_t serial;
	u64 last;
	unsigned int rejected_auth, rejected_sequence, rejected_mapping;
	struct sk_buff_head pending;
	struct packet_type handler;
	struct work_struct rx;
	struct delayed_work watch;
	bool live, revoked;
	struct ozma_codec_route mapping;
	struct delayed_work timer;
	unsigned long deadline;
	bool armed;
	u32 flushes;
	unsigned long expires;
	u64 epoch;
};
static struct ozma_route routes[8];
/* Refuse key reuse for the entire module lifetime, including retired slots. */
static u8 used_keys[128][SHA256_DIGEST_SIZE];
static unsigned int admissions;
static DEFINE_MUTEX(control_lock);
static DEFINE_MUTEX(attachment_lock);

static bool route_active(struct ozma_route *r)
{
	bool live;
	struct task_struct *task;
	rcu_read_lock();
	if (!smp_load_acquire(&r->live) || READ_ONCE(r->revoked) ||
	    time_after_eq(jiffies, r->expires)) {
		rcu_read_unlock();
		return false;
	}
	task = pid_task(r->owner, PIDTYPE_PID);
	live = task && !(READ_ONCE(task->flags) & PF_EXITING);
	rcu_read_unlock();
	return live;
}

bool ozma_active(void)
{
	for (int i = 0; i < ARRAY_SIZE(routes); i++)
		if (route_active(&routes[i]))
			return true;
	return false;
}

bool ozma_peer_active(const struct sockaddr_ozma *addr, u64 epoch)
{
	bool found = false;
	rcu_read_lock();
	for (int i = 0; i < ARRAY_SIZE(routes); i++) {
		struct ozma_route *r = &routes[i];
		if (route_active(r) && r->epoch == epoch &&
		    !memcmp(addr->node, r->nodes[2 - r->local_id], 32)) {
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static void retire_route(struct ozma_route *r)
{
	if (!r->live || r->revoked)
		return;
	WRITE_ONCE(r->revoked, true);
	r->armed = false;
	cancel_delayed_work(&r->timer);
	memzero_explicit(r->key, sizeof(r->key));
	skb_queue_purge(&r->pending);
	if (!ozma_active()) {
		ozma_revoke_sockets();
		pr_info("ozma: attachment revoked and queues cleared\n");
	} else
		ozma_purge_peer(r->nodes[2 - r->local_id]);
}

static void arm_timer(struct ozma_codec_route *mapping, u32 usecs)
{
	struct ozma_route *r =
		container_of(mapping, struct ozma_route, mapping);
	unsigned long delay = usecs_to_jiffies(usecs);
	lockdep_assert_held(&attachment_lock);
	r->armed = usecs != 0;
	if (!r->armed) {
		cancel_delayed_work(&r->timer);
		return;
	}
	r->deadline = jiffies + delay;
	mod_delayed_work(system_wq, &r->timer, delay);
}
static void run_timer(struct work_struct *work)
{
	struct ozma_route *r =
		container_of(to_delayed_work(work), struct ozma_route, timer);
	mutex_lock(&attachment_lock);
	if (r->armed && route_active(r)) {
		unsigned long now = jiffies;
		if (time_before(now, r->deadline))
			mod_delayed_work(system_wq, &r->timer,
					 r->deadline - now);
		else {
			r->armed = false;
			if (ozma_codec_run(&r->mapping, NULL, 0, 0, NULL, NULL))
				retire_route(r);
			else
				r->flushes++;
		}
	}
	mutex_unlock(&attachment_lock);
}

static void watch_owner(struct work_struct *work)
{
	struct ozma_route *r =
		container_of(to_delayed_work(work), struct ozma_route, watch);
	mutex_lock(&attachment_lock);
	if (route_active(r))
		schedule_delayed_work(&r->watch, msecs_to_jiffies(50));
	else
		retire_route(r);
	mutex_unlock(&attachment_lock);
}

int ozma_local(const struct sockaddr_ozma *addr)
{
	int i, found = 0;
	mutex_lock(&attachment_lock);
	for (i = 0; i < ARRAY_SIZE(routes); i++)
		if (routes[i].live && !routes[i].revoked &&
		    addr->service == htons(8000 + routes[i].local_id) &&
		    !memcmp(addr->node, routes[i].nodes[routes[i].local_id - 1],
			    32)) {
			found = 1;
			break;
		}
	mutex_unlock(&attachment_lock);
	return found;
}

struct seal_state {
	struct ozma_route *route;
	struct sk_buff *skb;
	const struct sockaddr_ozma *src, *dst;
};

static int seal_frame(void *arg, const u8 *data, u32 len)
{
	struct seal_state *s = arg;
	struct ozma_route *r = s->route;
	u8 *h;
	s64 n;
	if (s->skb->len || len > OZMA_MAX_PAYLOAD)
		return -EINVAL;
	h = skb_put(s->skb, HEADER + len + TAG);
	n = atomic64_fetch_add_unless(&r->serial, 1, S64_MAX);
	if (n == S64_MAX || !ozma_encode(h, r->local_id, n + 1, s->src->service,
					 s->dst->service, r->nodes[0]))
		return -EOVERFLOW;
	chacha20poly1305_encrypt(h + HEADER, data, len, h, HEADER,
				 get_unaligned_be64(h + 72), r->key);
	return 0;
}

static int xmit(struct ozma_route *r, const struct sockaddr_ozma *src,
		const struct sockaddr_ozma *dst, const u8 *data, size_t len)
{
	struct net_device *dev = r->dev;
	struct sk_buff *skb;
	struct seal_state state = { .route = r, .src = src, .dst = dst };
	int status;
	if (dst->service != htons(8003 - r->local_id) ||
	    memcmp(dst->node, r->nodes[2 - r->local_id], 32))
		return -EHOSTUNREACH;
	if (!netif_running(dev))
		return -ENETDOWN;
	skb = alloc_skb(LL_RESERVED_SPACE(dev) + HEADER + OZMA_MAX_PAYLOAD +
				TAG,
			GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	skb_reserve(skb, LL_RESERVED_SPACE(dev));
	state.skb = skb;
	status = ozma_codec_run(&r->mapping, data, len, 0, seal_frame, &state);
	if (status || !skb->len) {
		kfree_skb(skb);
		return status ?: -EPROTO;
	}
	skb->dev = dev;
	skb->protocol = TYPE;
	skb_reset_network_header(skb);
	if (bpf_prog_run_save_cb(r->codec, skb) != skb->len) {
		kfree_skb(skb);
		return -EPROTO;
	}
	if (dev_hard_header(skb, dev, ntohs(TYPE), r->peer_mac, NULL,
			    skb->len) < 0) {
		kfree_skb(skb);
		return -EINVAL;
	}
	status = dev_queue_xmit(skb);
	return net_xmit_eval(status) ? -ENOBUFS : 0;
}

int ozma_wire_xmit(const struct sockaddr_ozma *src,
		   const struct sockaddr_ozma *dst, const u8 *data, size_t len)
{
	int i, err = -EHOSTUNREACH;
	mutex_lock(&attachment_lock);
	for (i = 0; i < ARRAY_SIZE(routes); i++) {
		struct ozma_route *r = &routes[i];
		if (r->live && dst->service == htons(8003 - r->local_id) &&
		    !memcmp(dst->node, r->nodes[2 - r->local_id], 32)) {
			err = route_active(r) ? xmit(r, src, dst, data, len) :
						-EKEYREVOKED;
			break;
		}
	}
	mutex_unlock(&attachment_lock);
	return err;
}

static void receive(struct work_struct *work)
{
	struct ozma_route *r = container_of(work, struct ozma_route, rx);
	struct sk_buff *skb;
	struct sockaddr_ozma src = { .family = AF_OZMA },
			     dst = { .family = AF_OZMA };
	u8 data[OZMA_MAX_PAYLOAD];
	while ((skb = skb_dequeue(&r->pending))) {
		const u8 *h = skb->data;
		u64 seq;
		mutex_lock(&attachment_lock);
		if (!route_active(r))
			goto drop;
		if (bpf_prog_run_save_cb(r->codec, skb) != skb->len) {
			r->rejected_mapping++;
			goto drop;
		}
		if (!chacha20poly1305_decrypt(
			    data, h + HEADER, skb->len - HEADER, h, HEADER,
			    get_unaligned_be64(h + 72), r->key)) {
			r->rejected_auth++;
			goto drop;
		}
		seq = ozma_accept(h, 3 - r->local_id, r->last, r->nodes[0]);
		if (!seq) {
			r->rejected_sequence++;
			goto drop;
		}
		if (ozma_codec_run(&r->mapping, data, skb->len - HEADER - TAG,
				   seq, NULL, NULL)) {
			r->rejected_mapping++;
			goto drop;
		}
		r->last = seq;
		memcpy(src.node, h + 4, 32);
		memcpy(dst.node, h + 36, 32);
		memcpy(&src.service, h + 68, 2);
		memcpy(&dst.service, h + 70, 2);
		ozma_socket_deliver(&src, &dst, data, skb->len - HEADER - TAG,
				    r->epoch);
drop:
		mutex_unlock(&attachment_lock);
		kfree_skb(skb);
	}
}

static int enqueue(struct sk_buff *skb, struct net_device *dev,
		   struct packet_type *pt, struct net_device *orig)
{
	struct ozma_route *r = container_of(pt, struct ozma_route, handler);
	struct sk_buff *copy;
	if (!route_active(r) || skb->pkt_type != PACKET_HOST ||
	    !ether_addr_equal(eth_hdr(skb)->h_source, r->peer_mac) ||
	    skb->len < HEADER + TAG ||
	    skb->len > HEADER + TAG + OZMA_MAX_PAYLOAD)
		goto done;
	copy = skb_copy(skb, GFP_ATOMIC);
	if (!copy)
		goto done;
	spin_lock(&r->pending.lock);
	if (r->pending.qlen < 64) {
		__skb_queue_tail(&r->pending, copy);
		copy = NULL;
		schedule_work(&r->rx);
	}
	spin_unlock(&r->pending.lock);
	kfree_skb(copy);
done:
	consume_skb(skb);
	return NET_RX_SUCCESS;
}

static int setup_route(struct ozma_route *r, const char *ifname, const u8 *key,
		       const u8 *local, const u8 *peer, int fd,
		       struct pid *owner)
{
	int err;
	u8 digest[SHA256_DIGEST_SIZE];
	if (admissions >= ARRAY_SIZE(used_keys))
		return -ENOSPC;
	sha256(key, 32, digest);
	for (int i = 0; i < admissions; i++)
		if (!memcmp(digest, used_keys[i], sizeof(digest)))
			return -EKEYREJECTED;
	r->dev = dev_get_by_name(&init_net, ifname);
	if (!r->dev || r->dev->type != ARPHRD_ETHER ||
	    memcmp(r->dev->dev_addr, (u8[]){ 2, 0, 0, 0, 0, 0 }, 5) ||
	    (r->dev->dev_addr[5] != 1 && r->dev->dev_addr[5] != 2)) {
		err = -ENODEV;
		goto fail_dev;
	}
	r->local_id = r->dev->dev_addr[5];
	if (r != routes && r->local_id != routes[0].local_id) {
		err = -EINVAL;
		goto fail_dev;
	}
	memcpy(r->key, key, 32);
	memcpy(r->nodes[r->local_id - 1], local, 32);
	memcpy(r->nodes[2 - r->local_id], peer, 32);
	if (!memchr_inv(key, 0, 32) || !memchr_inv(local, 0, 32) ||
	    !memchr_inv(peer, 0, 32) || !memcmp(local, peer, 32) || fd < 0) {
		err = -EINVAL;
		goto fail_dev;
	}
	r->codec = bpf_prog_get_type(fd, BPF_PROG_TYPE_SOCKET_FILTER);
	if (IS_ERR(r->codec)) {
		err = PTR_ERR(r->codec);
		r->codec = NULL;
		goto fail_dev;
	}
	r->owner = get_pid(owner);
	memcpy(used_keys[admissions], digest, sizeof(digest));
	r->epoch = ++admissions;
	r->peer_mac[0] = 2;
	r->peer_mac[5] = 3 - r->local_id;
	r->expires = jiffies + 60 * HZ;
	skb_queue_head_init(&r->pending);
	INIT_WORK(&r->rx, receive);
	INIT_DELAYED_WORK(&r->watch, watch_owner);
	INIT_DELAYED_WORK(&r->timer, run_timer);
	r->mapping.arm = arm_timer;
	r->mapping.role = r->local_id;
	r->mapping.mtu = READ_ONCE(r->dev->mtu);
	r->mapping.profile = 0;
	r->flushes = 0;
	r->armed = false;
	r->handler.dev = r->dev;
	r->handler.type = TYPE;
	r->handler.func = enqueue;
	smp_store_release(&r->live, true);
	dev_add_pack(&r->handler);
	schedule_delayed_work(&r->watch, msecs_to_jiffies(50));
	return 0;
fail_dev:
	if (r->codec)
		bpf_prog_put(r->codec);
	if (r->dev) {
		dev_put(r->dev);
		r->dev = NULL;
	}
	memzero_explicit(r->key, sizeof(r->key));
	return err;
}

/* Retire under attachment_lock, then drop that lock before joining workers.
 * control_lock serializes writers. Readers of owner and epoch hold RCU. */
static void recycle(struct ozma_route *r)
{
	lockdep_assert_held(&attachment_lock);
	smp_store_release(&r->live, false);
	mutex_unlock(&attachment_lock);
	cancel_delayed_work_sync(&r->watch);
	disable_delayed_work_sync(&r->timer);
	dev_remove_pack(&r->handler);
	cancel_work_sync(&r->rx);
	synchronize_rcu();
	mutex_lock(&attachment_lock);
	skb_queue_purge(&r->pending);
	bpf_prog_put(r->codec);
	put_pid(r->owner);
	dev_put(r->dev);
	/* Keep live false until the new route is completely initialized. */
	r->codec = NULL;
	r->dev = NULL;
	r->owner = NULL;
	r->revoked = false;
	r->last = 0;
	r->rejected_auth = r->rejected_sequence = r->rejected_mapping = 0;
	atomic64_set(&r->serial, 0);
	memset(&r->handler, 0, sizeof(r->handler));
}

static ssize_t attach_write(struct file *file, const char __user *buf,
			    size_t count, loff_t *ppos)
{
	struct ozma_attach_request req;
	struct pid *parent;
	struct ozma_route *r;
	int err;
	if (count != sizeof(req))
		return -EINVAL;
	if (!capable(CAP_NET_ADMIN) ||
	    !ns_capable(&init_user_ns, CAP_NET_ADMIN))
		return -EPERM;
	if (copy_from_user(&req, buf, sizeof(req))) {
		memzero_explicit(&req, sizeof(req));
		return -EFAULT;
	}
	rcu_read_lock();
	parent = get_pid(task_pid(rcu_dereference(current->real_parent)));
	rcu_read_unlock();
	mutex_lock(&control_lock);
	mutex_lock(&attachment_lock);
	err = -EACCES;
	if (!ozma_active() || pid_nr(parent) <= 1 || req.compact > 1 ||
	    memcmp(req.name, "eth", 3) || req.name[3] < '1' ||
	    req.name[3] > '7' || req.name[4] ||
	    memcmp(req.local_node, routes[0].nodes[routes[0].local_id - 1], 32))
		goto out;
	r = &routes[req.name[3] - '0'];
	err = -EEXIST;
	if (r->live && !r->revoked)
		goto out;
	for (int i = 0; i < ARRAY_SIZE(routes); i++) {
		struct ozma_route *other = &routes[i];
		if (other != r && other->live &&
		    (!memcmp(req.peer_node, other->nodes[2 - other->local_id],
			     32) ||
		     !strcmp(other->dev->name, req.name)))
			goto out;
	}
	if (r->live)
		recycle(r);
	r->mapping.compact = req.compact;
	err = ozma_active() ? setup_route(r, req.name, req.key, req.local_node,
					  req.peer_node, req.codec_fd, parent) :
			      -EKEYREVOKED;
out:
	mutex_unlock(&attachment_lock);
	mutex_unlock(&control_lock);
	put_pid(parent);
	memzero_explicit(&req, sizeof(req));
	return err ? (ssize_t)err : (ssize_t)count;
}
static const struct file_operations attach_fops = { .owner = THIS_MODULE,
						    .write = attach_write,
						    .llseek = noop_llseek };
static struct miscdevice attach_misc = { .minor = MISC_DYNAMIC_MINOR,
					 .name = "ozma-attach",
					 .fops = &attach_fops,
					 .mode = 0600 };
static bool registered;

int ozma_wire_start(void)
{
	u8 key[32], local[32], peer[32];
	struct task_struct *parent;
	struct pid *owner;
	int err;
	err = strlen(secret) != 64 || hex2bin(key, secret, sizeof(key));
	memzero_explicit(secret, sizeof(secret));
	if (err || !memchr_inv(key, 0, sizeof(key))) {
		memzero_explicit(key, 32);
		return -EINVAL;
	}
	if (strlen(local_node) != 64 || strlen(peer_node) != 64 ||
	    hex2bin(local, local_node, 32) || hex2bin(peer, peer_node, 32)) {
		memzero_explicit(key, 32);
		return -EINVAL;
	}
	rcu_read_lock();
	parent = rcu_dereference(current->real_parent);
	owner = get_pid(task_pid(parent));
	rcu_read_unlock();
	if (pid_nr(owner) <= 1) {
		put_pid(owner);
		memzero_explicit(key, 32);
		return -EKEYREVOKED;
	}
	routes[0].mapping.compact = compact;
	err = setup_route(&routes[0], "eth0", key, local, peer, codec_fd,
			  owner);
	put_pid(owner);
	memzero_explicit(key, 32);
	if (err)
		return err;
	err = misc_register(&attach_misc);
	registered = !err;
	if (err) {
		ozma_wire_stop();
		return err;
	}
	return 0;
}

void ozma_wire_stop(void)
{
	int i;
	if (registered)
		misc_deregister(&attach_misc);
	for (i = 0; i < ARRAY_SIZE(routes); i++)
		if (routes[i].live)
			cancel_delayed_work_sync(&routes[i].watch);
	for (i = 0; i < ARRAY_SIZE(routes); i++) {
		struct ozma_route *r = &routes[i];
		if (!r->live)
			continue;
		dev_remove_pack(&r->handler);
		cancel_work_sync(&r->rx);
		disable_delayed_work_sync(&r->timer);
		pr_info("ozma: timer flushes=%u\n", r->flushes);
		pr_info("ozma fixture: rejected auth=%u sequence=%u mapping=%u\n",
			r->rejected_auth, r->rejected_sequence,
			r->rejected_mapping);
		bpf_prog_put(r->codec);
		put_pid(r->owner);
		skb_queue_purge(&r->pending);
		dev_put(r->dev);
		memzero_explicit(r->key, sizeof(r->key));
		r->live = false;
	}
}
