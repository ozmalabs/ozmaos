// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "ozma_codec_v1.h"
#include "ozma/ops.h"

char _license[] SEC("license") = "GPL";
static __always_inline int check(unsigned int len)
{
	ozma_u64 limit = 0;
	if (ozma_flow_param(0, OZMA_P_MAX_FRAME, &limit))
		return OZMA_EPERM;
	return limit == MAX_MESSAGE + 96 && len <= MAX_MESSAGE ? OZMA_OK :
								 OZMA_ENOSPC;
}
SEC("struct_ops/encode")
int BPF_PROG(encode, struct ozma_encode_ctx *input)
{
	int err = OZMA_EINVAL;
	if (input->mode != OZMA_MODE_MESSAGE || check(input->len))
		return OZMA_EINVAL;
	struct ozma_body *body = ozma_body_new(0);
	if (!body)
		return OZMA_EPERM;
	struct ozma_payload *payload = ozma_get_payload();
	if (!payload) {
		ozma_body_drop(body);
		return OZMA_EPERM;
	}
	err = ozma_body_append(body, payload, 0, input->len);
	ozma_put_payload(payload);
	if (err) {
		ozma_body_drop(body);
		return OZMA_EINVAL;
	}
	struct ozma_sealed *sealed = ozma_seal(body, &err);
	if (!sealed)
		return err;
	return ozma_emit(sealed);
}
SEC("struct_ops/decode")
int BPF_PROG(decode, struct ozma_decode_ctx *input)
{
	struct ozma_deliver_to dest = { .mode = OZMA_MODE_MESSAGE };
	if (!input->seq || check(input->len))
		return OZMA_EINVAL;
	struct ozma_plain *plain = ozma_get_plain();
	if (!plain)
		return OZMA_EPERM;
	int err = ozma_deliver(plain, 0, input->len, &dest);
	ozma_put_plain(plain);
	return err;
}
SEC("struct_ops/flush")
int BPF_PROG(flush, struct ozma_flush_ctx *input)
{
	return OZMA_EPERM;
}
SEC(".struct_ops.link")
struct ozma_message_ops mapping = { .limit = MAX_MESSAGE,
				    .encode = (void *)encode,
				    .decode = (void *)decode,
				    .flush = (void *)flush };
