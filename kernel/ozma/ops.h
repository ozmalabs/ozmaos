/* SPDX-License-Identifier: GPL-2.0 */
struct ozma_message_ops {
	int (*encode)(struct ozma_encode_ctx *ctx);
	int (*decode)(struct ozma_decode_ctx *ctx);
	int (*flush)(struct ozma_flush_ctx *ctx);
};
