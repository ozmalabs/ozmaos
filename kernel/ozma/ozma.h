/* SPDX-License-Identifier: GPL-2.0 */
#ifndef OZMA_DEV_H
#define OZMA_DEV_H
#include <linux/socket.h>
#include <linux/types.h>
#define OZMA_ATTACH_NAME 16
/* Native-endian fixed-size write payload for /dev/ozma-attach. */
struct ozma_attach_request {
	__u8 key[32];
	__u8 peer_node[32];
	__u8 local_node[32];
	__s32 codec_fd;
	char name[OZMA_ATTACH_NAME];
	__u32 compact;
};
#define OZMA_MAX_PAYLOAD 1024
struct ozma_codec_route {
	bool compact;
	u8 role;
	u32 mtu;
	u64 profile;
	void (*arm)(struct ozma_codec_route *, u32 delay);
};
typedef int (*ozma_seal_fn)(void *state, const u8 *data, u32 len);
#ifdef CONFIG_DEBUG_INFO_BTF_MODULES
int ozma_codec_init(void);
int ozma_codec_run(struct ozma_codec_route *route, const u8 *data, u32 len,
		   u64 seq, ozma_seal_fn seal, void *state);
#else
static inline int ozma_codec_init(void)
{
	return 0;
}
static inline int ozma_codec_run(struct ozma_codec_route *route, const u8 *data,
				 u32 len, u64 seq, ozma_seal_fn seal,
				 void *state)
{
	return seal ? seal(state, data, len) : 0;
}
#endif
struct sockaddr_ozma {
	__kernel_sa_family_t family;
	__be16 service;
	__u8 node[32];
};
int ozma_wire_start(void);
bool ozma_active(void);
bool ozma_peer_active(const struct sockaddr_ozma *addr, u64 epoch);
void ozma_purge_peer(const u8 *node);
void ozma_revoke_sockets(void);
void ozma_wire_stop(void);
int ozma_wire_xmit(const struct sockaddr_ozma *src,
		   const struct sockaddr_ozma *dst, const u8 *data, size_t len);
int ozma_socket_deliver(const struct sockaddr_ozma *src,
			const struct sockaddr_ozma *dst, const u8 *data,
			size_t len, u64 epoch);
int ozma_local(const struct sockaddr_ozma *addr);
#endif
