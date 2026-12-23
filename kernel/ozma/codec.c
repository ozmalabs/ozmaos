// SPDX-License-Identifier: GPL-2.0
/* Single-message mapping. No key, skb or application pointer enters BPF. */
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/module.h>
#include "ozma.h"
#define __ksym
#include "ozma_codec_v1.h"
#include "ops.h"

static DEFINE_MUTEX(codec_lock);
static struct ozma_message_ops *profiles[2];
static u64 generations[2];
static bool required;
module_param_named(require_ops, required, bool, 0);

struct ozma_payload {
	u32 reserved;
};
struct ozma_body {
	u32 reserved;
};
struct ozma_sealed {
	u32 reserved;
};
struct ozma_plain {
	u32 reserved;
};

/* The codec mutex spans the complete invocation. Only the calling task can
 * operate on its handles; the verifier prevents acquired references escaping. */
static struct {
	struct task_struct *task;
	struct ozma_payload payload;
	struct ozma_plain plain;
	struct ozma_body body;
	struct ozma_sealed sealed;
	const u8 *data;
	u32 len, used, limit, consumed, delay;
	bool timer_changed;
	struct ozma_codec_route *route;
	u8 bytes[OZMA_MAX_PAYLOAD];
	ozma_seal_fn seal;
	void *state;
	enum { START, BUILDING, SEALED, DONE, FAILED } phase;
} call;

static bool owner(void)
{
	return READ_ONCE(call.task) == current;
}

/* The verifier does not propagate trust through nested context pointers.
 * Return tracked references to the current invocation's handles instead. */
__bpf_kfunc struct ozma_payload *ozma_get_payload(void)
{
	return owner() && call.seal ? &call.payload : NULL;
}
__bpf_kfunc struct ozma_plain *ozma_get_plain(void)
{
	return owner() && call.data && !call.seal ? &call.plain : NULL;
}
__bpf_kfunc void ozma_put_payload(struct ozma_payload *p)
{
}
__bpf_kfunc void ozma_put_plain(struct ozma_plain *p)
{
}

static int read_bytes(u32 off, void *dst, u32 len)
{
	if (off > call.len || len > call.len - off)
		return OZMA_EINVAL;
	memcpy(dst, call.data + off, len);
	return OZMA_OK;
}

__bpf_kfunc int ozma_payload_read(struct ozma_payload *p, u32 off, void *dst,
				  u32 dst__sz)
{
	if (!owner() || !call.seal || p != &call.payload)
		return OZMA_EPERM;
	return read_bytes(off, dst, dst__sz);
}
__bpf_kfunc int ozma_plain_read(struct ozma_plain *p, u32 off, void *dst,
				u32 dst__sz)
{
	if (!owner() || !call.data || call.seal || p != &call.plain)
		return OZMA_EPERM;
	return read_bytes(off, dst, dst__sz);
}
__bpf_kfunc struct ozma_body *ozma_body_new(u16 flow)
{
	if (!owner() || !call.seal || flow || call.phase != START)
		return NULL;
	call.phase = BUILDING;
	return &call.body;
}
__bpf_kfunc int ozma_body_write(struct ozma_body *b, const void *src,
				u32 src__sz)
{
	if (!owner() || b != &call.body || call.phase != BUILDING)
		return OZMA_EPERM;
	if (src__sz > call.limit - call.used)
		return OZMA_ENOSPC;
	memcpy(call.bytes + call.used, src, src__sz);
	call.used += src__sz;
	return OZMA_OK;
}
__bpf_kfunc int ozma_body_append(struct ozma_body *b, struct ozma_payload *p,
				 u32 off, u32 len)
{
	if (!owner() || p != &call.payload || off > call.len ||
	    len > call.len - off)
		return OZMA_EINVAL;
	return ozma_body_write(b, call.data + off, len);
}
__bpf_kfunc void ozma_body_drop(struct ozma_body *b)
{
	if (owner() && b == &call.body && call.phase == BUILDING) {
		call.used = 0;
		call.phase = START;
	}
}
__bpf_kfunc struct ozma_sealed *ozma_seal(struct ozma_body *b, int *err)
{
	*err = OZMA_EPERM;
	if (!owner() || b != &call.body || call.phase != BUILDING || !call.seal)
		return NULL;
	call.phase = FAILED;
	if (call.used != call.len || memcmp(call.bytes, call.data, call.len))
		return NULL;
	if (call.seal(call.state, call.bytes, call.used)) {
		*err = OZMA_ENOSPC;
		return NULL;
	}
	*err = OZMA_OK;
	call.phase = SEALED;
	return &call.sealed;
}
__bpf_kfunc int ozma_emit(struct ozma_sealed *s)
{
	if (!owner() || s != &call.sealed || call.phase != SEALED)
		return OZMA_EPERM;
	call.phase = DONE;
	return OZMA_OK;
}
__bpf_kfunc void ozma_sealed_drop(struct ozma_sealed *s)
{
	if (owner() && s == &call.sealed && call.phase == SEALED)
		call.phase = FAILED;
}
__bpf_kfunc int ozma_deliver(struct ozma_plain *p, u32 off, u32 len,
			     const struct ozma_deliver_to *to)
{
	if (!owner() || !call.data || call.seal || p != &call.plain ||
	    call.phase != START || off || len != call.len ||
	    to->mode != OZMA_MODE_MESSAGE || to->stream_off || to->stream ||
	    to->fin)
		return OZMA_EPERM;
	call.phase = DONE;
	return OZMA_OK;
}

__bpf_kfunc int ozma_payload_consume(struct ozma_payload *p, u32 len)
{
	if (!owner() || !call.seal || p != &call.payload)
		return OZMA_EPERM;
	if (len < call.consumed || (len && len != call.len))
		return OZMA_EINVAL;
	call.consumed = len;
	return OZMA_OK;
}
__bpf_kfunc int ozma_flush_after(u32 delay)
{
	if (!owner() || !call.route->arm)
		return OZMA_EPERM;
	call.timer_changed = true;
	call.delay = delay;
	return OZMA_OK;
}
__bpf_kfunc int ozma_flow_param(u16 flow, u32 key, u64 *value)
{
	if (!owner() || flow || !value)
		return OZMA_EINVAL;
	switch (key) {
	case OZMA_P_MTU:
		*value = call.route->mtu;
		break;
	case OZMA_P_ROLE:
		*value = call.route->role;
		break;
	case OZMA_P_FLOWS:
	case OZMA_P_REVISION:
		*value = 1;
		break;
	case OZMA_P_LARGEST_ACKED:
		*value = U64_MAX;
		break;
	case OZMA_P_REASSEMBLY_FREE:
		*value = 0;
		break;
	case OZMA_P_HEADER_BYTES:
		*value = 80;
		break;
	case OZMA_P_TAG_BYTES:
		*value = 16;
		break;
	case OZMA_P_MAX_FRAME:
		*value = call.limit + 96;
		break;
	default:
		return OZMA_EINVAL;
	}
	return OZMA_OK;
}
BTF_KFUNCS_START(ozma_funcs)
BTF_ID_FLAGS(func, ozma_flow_param)
BTF_ID_FLAGS(func, ozma_payload_consume)
BTF_ID_FLAGS(func, ozma_flush_after)
BTF_ID_FLAGS(func, ozma_get_payload, KF_ACQUIRE | KF_RET_NULL)
BTF_ID_FLAGS(func, ozma_get_plain, KF_ACQUIRE | KF_RET_NULL)
BTF_ID_FLAGS(func, ozma_put_payload, KF_RELEASE)
BTF_ID_FLAGS(func, ozma_put_plain, KF_RELEASE)
BTF_ID_FLAGS(func, ozma_payload_read)
BTF_ID_FLAGS(func, ozma_plain_read)
BTF_ID_FLAGS(func, ozma_body_new, KF_ACQUIRE | KF_RET_NULL)
BTF_ID_FLAGS(func, ozma_body_write)
BTF_ID_FLAGS(func, ozma_body_append)
BTF_ID_FLAGS(func, ozma_body_drop, KF_RELEASE)
BTF_ID_FLAGS(func, ozma_seal, KF_RELEASE | KF_ACQUIRE | KF_RET_NULL)
BTF_ID_FLAGS(func, ozma_emit, KF_RELEASE)
BTF_ID_FLAGS(func, ozma_sealed_drop, KF_RELEASE)
BTF_ID_FLAGS(func, ozma_deliver)
BTF_KFUNCS_END(ozma_funcs)
static struct bpf_struct_ops ops;
static int restrict_codec(const struct bpf_prog *prog, u32 id)
{
	for (u32 i = 0; i < ozma_funcs.cnt; i++)
		if (ozma_funcs.pairs[i].id == id && prog->aux->st_ops != &ops)
			return -EPERM;
	return 0;
}
static const struct btf_kfunc_id_set functions = { .owner = THIS_MODULE,
						   .set = &ozma_funcs,
						   .filter = restrict_codec };

static int install(void *data, struct bpf_link *link)
{
	struct ozma_message_ops *ops = data;
	int err = 0;
	int idx = ops->limit == 512;
	if ((!idx && ops->limit != 1024) || !ops->encode || !ops->decode ||
	    !ops->flush)
		return -EINVAL;
	mutex_lock(&codec_lock);
	if (profiles[idx])
		err = -EBUSY;
	else if (generations[idx] == U64_MAX)
		err = -EOVERFLOW;
	else {
		generations[idx]++;
		profiles[idx] = ops;
	}
	mutex_unlock(&codec_lock);
	return err;
}
static void uninstall(void *data, struct bpf_link *link)
{
	mutex_lock(&codec_lock);
	for (int i = 0; i < 2; i++)
		if (profiles[i] == data)
			profiles[i] = NULL;
	mutex_unlock(&codec_lock);
}
int ozma_codec_run(struct ozma_codec_route *route, const u8 *data, u32 len,
		   u64 seq, ozma_seal_fn seal, void *state)
{
	struct ozma_message_ops *active;
	bool compact = route->compact;
	struct ozma_flush_ctx timer = { .event = OZMA_EV_TIMER };
	struct ozma_encode_ctx out = { .payload = &call.payload,
				       .len = len,
				       .mode = OZMA_MODE_MESSAGE };
	struct ozma_decode_ctx in = { .plain = &call.plain,
				      .len = len,
				      .seq = seq };
	int err = required ? -EPROTO : 0;
	mutex_lock(&codec_lock);
	active = profiles[compact];
	if (route->profile &&
	    (!active || route->profile != generations[compact])) {
		err = -EKEYREVOKED;
	} else if (active) {
		route->profile = generations[compact];
		call.route = route;
		call.limit = active->limit;
		call.data = data;
		call.len = len;
		call.seal = seal;
		call.state = state;
		WRITE_ONCE(call.task, current);
		err = !data ? active->flush(&timer) :
		      seal  ? active->encode(&out) :
			      active->decode(&in);
		WRITE_ONCE(call.task, NULL);
		err = (err || (data && call.phase != DONE)) ? -EPROTO : 0;
		if (!err && call.timer_changed)
			route->arm(route, call.delay);
		memzero_explicit(&call, sizeof(call));
	} else if (!required && seal)
		err = seal(state, data, len);
	mutex_unlock(&codec_lock);
	return err;
}
static int stub_encode(struct ozma_encode_ctx *ctx)
{
	return OZMA_EPERM;
}
static int stub_decode(struct ozma_decode_ctx *ctx)
{
	return OZMA_EPERM;
}
static int stub_flush(struct ozma_flush_ctx *ctx)
{
	return OZMA_EPERM;
}
static struct ozma_message_ops stubs = { .encode = stub_encode,
					 .decode = stub_decode,
					 .flush = stub_flush };
static int init(struct btf *btf)
{
	return 0;
}
static int member(const struct btf_type *t, const struct btf_member *m, void *k,
		  const void *u)
{
	if (m->offset != offsetof(struct ozma_message_ops, limit) * 8)
		return 0;
	((struct ozma_message_ops *)k)->limit =
		((const struct ozma_message_ops *)u)->limit;
	return 1;
}
static const struct bpf_func_proto *no_helpers(enum bpf_func_id id,
					       const struct bpf_prog *prog)
{
	return NULL;
}
static const struct bpf_verifier_ops verifier = {
	.get_func_proto = no_helpers,
	.is_valid_access = bpf_tracing_btf_ctx_access
};
static struct bpf_struct_ops ops = {
	.verifier_ops = &verifier,
	.init = init,
	.init_member = member,
	.reg = install,
	.unreg = uninstall,
	.cfi_stubs = &stubs,
	.name = "ozma_message_ops",
	.owner = THIS_MODULE,
};
int ozma_codec_init(void)
{
	int err =
		register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &functions);
	return err ?: register_bpf_struct_ops(&ops, ozma_message_ops);
}
