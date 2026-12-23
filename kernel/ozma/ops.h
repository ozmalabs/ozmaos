/* SPDX-License-Identifier: GPL-2.0 */
struct ozma_message_ops {
	ozma_u32 limit;
	int (*encode)(struct ozma_encode_ctx *ctx);
	int (*decode)(struct ozma_decode_ctx *ctx);
	int (*flush)(struct ozma_flush_ctx *ctx);
};
extern struct ozma_payload *ozma_get_payload(void) __ksym;
extern struct ozma_plain *ozma_get_plain(void) __ksym;
extern void ozma_put_payload(struct ozma_payload *) __ksym;
extern void ozma_put_plain(struct ozma_plain *) __ksym;
