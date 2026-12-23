// SPDX-License-Identifier: GPL-2.0
/* Small, guest-only datagram socket family for OZMA. */
#include <linux/capability.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#include "ozma.h"

#define OZMA_SOCKOPT_LEVEL 0x4f5a
#define OZMA_SOCKOPT_IDENTITY 1
#define OZMA_IDENTITY 0x4f5a0001U
#define OZMA_QUEUE_DEPTH 64

struct ozma_sock {
	struct sock sk;
	struct sockaddr_ozma addr;
	bool bound;
	struct list_head bindings;
};

static DEFINE_MUTEX(ozma_bind_lock);
static LIST_HEAD(ozma_bound_sockets);

struct ozma_delivery {
	struct sockaddr_ozma src;
	u64 epoch;
};

void ozma_purge_peer(const u8 *node)
{
	struct ozma_sock *os;
	mutex_lock(&ozma_bind_lock);
	list_for_each_entry(os, &ozma_bound_sockets, bindings) {
		struct sk_buff_head *queue = &os->sk.sk_receive_queue;
		struct sk_buff *skb, *tmp;
		spin_lock_bh(&queue->lock);
		skb_queue_walk_safe(queue, skb, tmp)
		{
			const struct sockaddr_ozma *src = (void *)skb->cb;
			if (!memcmp(node, src->node, 32)) {
				__skb_unlink(skb, queue);
				kfree_skb(skb);
			}
		}
		spin_unlock_bh(&queue->lock);
	}
	mutex_unlock(&ozma_bind_lock);
}

void ozma_revoke_sockets(void)
{
	struct ozma_sock *os;

	mutex_lock(&ozma_bind_lock);
	list_for_each_entry(os, &ozma_bound_sockets, bindings) {
		struct sock *sk = &os->sk;
		skb_queue_purge(&sk->sk_receive_queue);
		WRITE_ONCE(sk->sk_err, EKEYREVOKED);
		WRITE_ONCE(sk->sk_shutdown, SHUTDOWN_MASK);
		sk->sk_error_report(sk);
	}
	mutex_unlock(&ozma_bind_lock);
}

static inline struct ozma_sock *ozma_sk(struct sock *sk)
{
	return container_of(sk, struct ozma_sock, sk);
}

static bool ozma_addr_equal(const struct sockaddr_ozma *a,
			    const struct sockaddr_ozma *b)
{
	return a->service == b->service &&
	       !memcmp(a->node, b->node, sizeof(a->node));
}

static int ozma_copy_addr(struct sockaddr_ozma *dst,
			  struct sockaddr_unsized *addr, int len)
{
	if (len != sizeof(*dst))
		return -EINVAL;
	memcpy(dst, addr, sizeof(*dst));
	if (dst->family != AF_OZMA)
		return -EAFNOSUPPORT;
	return 0;
}

static int ozma_bind(struct socket *sock, struct sockaddr_unsized *uaddr,
		     int addr_len)
{
	struct sock *sk = sock->sk;
	struct ozma_sock *os = ozma_sk(sk);
	struct sockaddr_ozma addr;
	struct ozma_sock *other;
	int err;

	if (!ns_capable(&init_user_ns, CAP_NET_ADMIN) ||
	    sock_net(sk) != &init_net)
		return -EPERM;
	err = ozma_copy_addr(&addr, uaddr, addr_len);
	if (err)
		return err;
	if (!ozma_local(&addr))
		return -EADDRNOTAVAIL;

	mutex_lock(&ozma_bind_lock);
	if (!ozma_active()) {
		err = -EKEYREVOKED;
		goto out;
	}
	if (os->bound) {
		err = -EINVAL;
		goto out;
	}
	list_for_each_entry(other, &ozma_bound_sockets, bindings) {
		if (ozma_addr_equal(&other->addr, &addr)) {
			err = -EADDRINUSE;
			goto out;
		}
	}
	os->addr = addr;
	smp_store_release(&os->bound, true);
	list_add(&os->bindings, &ozma_bound_sockets);
	err = 0;
out:
	mutex_unlock(&ozma_bind_lock);
	return err;
}

static int ozma_sendmsg(struct socket *sock, struct msghdr *msg, size_t len)
{
	struct sock *sk = sock->sk;
	struct ozma_sock *os = ozma_sk(sk);
	struct sockaddr_ozma dst;
	u8 data[OZMA_MAX_PAYLOAD];
	int err;

	if (len > OZMA_MAX_PAYLOAD)
		return -EMSGSIZE;
	if (msg->msg_name) {
		if (msg->msg_namelen != sizeof(dst))
			return -EINVAL;
		memcpy(&dst, msg->msg_name, sizeof(dst));
		if (dst.family != AF_OZMA)
			return -EAFNOSUPPORT;
	} else {
		return -EDESTADDRREQ;
	}
	if (copy_from_iter(data, len, &msg->msg_iter) != len)
		return -EFAULT;
	if (!smp_load_acquire(&os->bound))
		return -EDESTADDRREQ;
	err = ozma_wire_xmit(&os->addr, &dst, data, len);
	return err ? err : len;
}

static int ozma_recvmsg(struct socket *sock, struct msghdr *msg, size_t len,
			int flags)
{
	struct sock *sk = sock->sk;
	struct sk_buff *pkt;
	int copied, err;

	if (flags & MSG_ERRQUEUE)
		return -EOPNOTSUPP;
	if (!smp_load_acquire(&ozma_sk(sk)->bound))
		return -EDESTADDRREQ;
	if (!ozma_active())
		return -EKEYREVOKED;
	pkt = skb_recv_datagram(sk, flags, &err);
	if (!pkt)
		return err;
	if (!ozma_peer_active((void *)pkt->cb,
			      ((struct ozma_delivery *)pkt->cb)->epoch)) {
		skb_free_datagram(sk, pkt);
		return -EKEYREVOKED;
	}
	copied = min_t(size_t, len, pkt->len);
	err = skb_copy_datagram_msg(pkt, 0, msg, copied);
	if (pkt->len > copied)
		msg->msg_flags |= MSG_TRUNC;
	if (msg->msg_name) {
		msg->msg_namelen = sizeof(struct sockaddr_ozma);
		memcpy(msg->msg_name, pkt->cb, msg->msg_namelen);
	}
	copied = (flags & MSG_TRUNC) ? pkt->len : copied;
	skb_free_datagram(sk, pkt);
	return err ?: copied;
}

static int ozma_getsockopt(struct socket *sock, int level, int optname,
			   char __user *optval, int __user *optlen)
{
	int len;
	u32 value = OZMA_IDENTITY;

	if (level != OZMA_SOCKOPT_LEVEL || optname != OZMA_SOCKOPT_IDENTITY)
		return -ENOPROTOOPT;
	if (get_user(len, optlen))
		return -EFAULT;
	if (len < (int)sizeof(value))
		return -EINVAL;
	if (copy_to_user(optval, &value, sizeof(value)) ||
	    put_user(sizeof(value), optlen))
		return -EFAULT;
	return 0;
}

static int ozma_release(struct socket *sock)
{
	struct sock *sk = sock->sk;
	struct ozma_sock *os;

	if (!sk)
		return 0;
	os = ozma_sk(sk);
	mutex_lock(&ozma_bind_lock);
	if (os->bound)
		list_del_init(&os->bindings);
	mutex_unlock(&ozma_bind_lock);
	sock_orphan(sk);
	skb_queue_purge(&sk->sk_receive_queue);
	sock->sk = NULL;
	sock_put(sk);
	return 0;
}

static const struct proto_ops ozma_ops = {
	.family = AF_OZMA,
	.owner = THIS_MODULE,
	.release = ozma_release,
	.bind = ozma_bind,
	.connect = sock_no_connect,
	.socketpair = sock_no_socketpair,
	.accept = sock_no_accept,
	.getname = sock_no_getname,
	.poll = datagram_poll,
	.ioctl = sock_no_ioctl,
	.listen = sock_no_listen,
	.shutdown = sock_no_shutdown,
	.getsockopt = ozma_getsockopt,
	.sendmsg = ozma_sendmsg,
	.recvmsg = ozma_recvmsg,
	.mmap = sock_no_mmap,
};

static struct proto ozma_proto = {
	.name = "OZMA",
	.owner = THIS_MODULE,
	.obj_size = sizeof(struct ozma_sock),
};

static int ozma_create(struct net *net, struct socket *sock, int protocol,
		       int kern)
{
	struct sock *sk;

	if (net != &init_net || !ns_capable(&init_user_ns, CAP_NET_ADMIN))
		return -EPERM;
	if (sock->type != SOCK_DGRAM || protocol != 0)
		return -EPROTONOSUPPORT;
	if (!ozma_active())
		return -EKEYREVOKED;
	sk = sk_alloc(net, AF_OZMA, GFP_KERNEL, &ozma_proto, kern);
	if (!sk)
		return -ENOMEM;
	sock_init_data(sock, sk);
	sock->ops = &ozma_ops;
	INIT_LIST_HEAD(&ozma_sk(sk)->bindings);
	return 0;
}

static const struct net_proto_family ozma_family = {
	.family = AF_OZMA,
	.create = ozma_create,
	.owner = THIS_MODULE,
};

int ozma_socket_deliver(const struct sockaddr_ozma *src,
			const struct sockaddr_ozma *dst, const u8 *data,
			size_t len, u64 epoch)
{
	struct ozma_sock *os;
	struct sk_buff *pkt;
	int delivered = 0;

	if (len > OZMA_MAX_PAYLOAD || !src || !dst || (!data && len))
		return -EINVAL;
	mutex_lock(&ozma_bind_lock);
	list_for_each_entry(os, &ozma_bound_sockets, bindings) {
		if (!ozma_addr_equal(&os->addr, dst))
			continue;
		if (skb_queue_len(&os->sk.sk_receive_queue) >= OZMA_QUEUE_DEPTH)
			break;
		pkt = alloc_skb(len, GFP_KERNEL);
		if (!pkt)
			break;
		BUILD_BUG_ON(sizeof(struct ozma_delivery) > sizeof(pkt->cb));
		((struct ozma_delivery *)pkt->cb)->epoch = epoch;
		memcpy(pkt->cb, src, sizeof(*src));
		skb_put_data(pkt, data, len);
		if (sock_queue_rcv_skb(&os->sk, pkt)) {
			kfree_skb(pkt);
			break;
		}
		delivered = 1;
		break;
	}
	mutex_unlock(&ozma_bind_lock);
	return delivered ? 0 : -ENOBUFS;
}

static int __init ozma_init(void)
{
	int err = ozma_codec_init();
	if (err)
		return err;
	err = proto_register(&ozma_proto, 0);
	if (err)
		return err;
	err = ozma_wire_start();
	if (err) {
		proto_unregister(&ozma_proto);
		return err;
	}
	err = sock_register(&ozma_family);
	if (err) {
		ozma_wire_stop();
		proto_unregister(&ozma_proto);
	}
	return err;
}

static void __exit ozma_exit(void)
{
	sock_unregister(AF_OZMA);
	ozma_wire_stop();
	proto_unregister(&ozma_proto);
}

module_init(ozma_init);
module_exit(ozma_exit);
MODULE_DESCRIPTION("OZMA guest datagram socket family");
MODULE_LICENSE("GPL");
