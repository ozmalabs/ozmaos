// SPDX-License-Identifier: GPL-2.0
/* Development message admission profile. Opaque payload handles are never
 * exposed here; framing and authenticated delivery remain native. */
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/module.h>
#include "ozma.h"
#define __ksym
#define ozma_deliver ozma_codec_deliver
#include "ozma_codec_v1.h"
#undef ozma_deliver
#include "ops.h"

static DEFINE_MUTEX(codec_lock);
static struct ozma_message_ops *active;
static bool required;
module_param_named(require_ops, required, bool, 0);

__bpf_kfunc int ozma_flow_param(u16 flow, u32 key, u64 *value)
{
	if (flow || !value)
		return OZMA_EINVAL;
	switch (key) {
	case OZMA_P_HEADER_BYTES: *value = 80; break;
	case OZMA_P_TAG_BYTES: *value = 16; break;
	case OZMA_P_MAX_FRAME: *value = 1120; break;
	default: return OZMA_EINVAL;
	}
	return OZMA_OK;
}
BTF_KFUNCS_START(ozma_funcs)
BTF_ID_FLAGS(func, ozma_flow_param)
BTF_KFUNCS_END(ozma_funcs)
static const struct btf_kfunc_id_set functions = { .owner = THIS_MODULE, .set = &ozma_funcs };

static int install(void *data, struct bpf_link *link)
{
	struct ozma_message_ops *ops = data;
	int err = 0;
	if (!ops->encode || !ops->decode || !ops->flush)
		return -EINVAL;
	mutex_lock(&codec_lock);
	if (active) err = -EBUSY;
	else active = ops;
	mutex_unlock(&codec_lock);
	return err;
}
static void uninstall(void *data, struct bpf_link *link)
{
	mutex_lock(&codec_lock);
	if (active == data) active = NULL;
	mutex_unlock(&codec_lock);
}
int ozma_codec_check(bool encode, u32 len, u64 seq)
{
	struct ozma_encode_ctx out = { .len = len, .mode = OZMA_MODE_MESSAGE };
	struct ozma_decode_ctx in = { .len = len, .seq = seq };
	int err = required ? -EPROTO : 0;
	mutex_lock(&codec_lock);
	if (active) err = encode ? active->encode(&out) : active->decode(&in);
	mutex_unlock(&codec_lock);
	return err;
}
static int stub_encode(struct ozma_encode_ctx *ctx) { return OZMA_EPERM; }
static int stub_decode(struct ozma_decode_ctx *ctx) { return OZMA_EPERM; }
static int stub_flush(struct ozma_flush_ctx *ctx) { return OZMA_EPERM; }
static struct ozma_message_ops stubs = { .encode=stub_encode, .decode=stub_decode, .flush=stub_flush };
static int init(struct btf *btf) { return 0; }
static int member(const struct btf_type *t,const struct btf_member *m,void *k,const void *u) { return 0; }
static const struct bpf_func_proto *no_helpers(enum bpf_func_id id, const struct bpf_prog *prog) { return NULL; }
static const struct bpf_verifier_ops verifier = { .get_func_proto=no_helpers, .is_valid_access=bpf_tracing_btf_ctx_access };
static struct bpf_struct_ops ops = {
	.verifier_ops=&verifier, .init=init, .init_member=member,
	.reg=install, .unreg=uninstall, .cfi_stubs=&stubs,
	.name="ozma_message_ops", .owner=THIS_MODULE,
};
int ozma_codec_init(void)
{
	int err=register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &functions);
	return err ?: register_bpf_struct_ops(&ops, ozma_message_ops);
}
