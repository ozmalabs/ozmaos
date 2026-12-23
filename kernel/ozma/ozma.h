/* SPDX-License-Identifier: GPL-2.0 */
#ifndef OZMA_DEV_H
#define OZMA_DEV_H
#include <linux/socket.h>
#include <linux/types.h>
#define OZMA_MAX_PAYLOAD 1024
struct sockaddr_ozma {
    __kernel_sa_family_t family;
    __be16 service;
    __u8 node[32];
};
int ozma_wire_start(void);
bool ozma_active(void);
void ozma_revoke_sockets(void);
void ozma_wire_stop(void);
int ozma_wire_xmit(const struct sockaddr_ozma *src,const struct sockaddr_ozma *dst,const u8 *data,size_t len);
int ozma_deliver(const struct sockaddr_ozma *src,const struct sockaddr_ozma *dst,const u8 *data,size_t len);
int ozma_local(const struct sockaddr_ozma *addr);
#endif
