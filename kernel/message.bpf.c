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
	if (ozma_flow_param(0, OZMA_P_MAX_FRAME, &limit)) return OZMA_EPERM;
	return limit == 1120 && len <= MAX_MESSAGE ? OZMA_OK : OZMA_ENOSPC;
}
SEC("struct_ops/encode")
int BPF_PROG(encode, struct ozma_encode_ctx *input)
{
	return input->mode == OZMA_MODE_MESSAGE ? check(input->len) : OZMA_EINVAL;
}
SEC("struct_ops/decode")
int BPF_PROG(decode, struct ozma_decode_ctx *input)
{
	return input->seq ? check(input->len) : OZMA_EINVAL;
}
SEC("struct_ops/flush")
int BPF_PROG(flush, struct ozma_flush_ctx *input) { return OZMA_EPERM; }
SEC(".struct_ops.link")
struct ozma_message_ops mapping = { .encode=(void *)encode, .decode=(void *)decode, .flush=(void *)flush };
