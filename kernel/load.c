// SPDX-License-Identifier: GPL-2.0
/* Load only the locally compiled mapping. No code arrives over the link. */
#include <fcntl.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Both locally compiled mappings require the same authenticated envelope.
 * The second limits sealed frames to 608 bytes (512 plaintext bytes). */
static struct bpf_insn mapping[] = {
	{ .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_6, .src_reg = BPF_REG_1 },
	{ .code = BPF_LD | BPF_ABS | BPF_W, .imm = 0 },
	{ .code = BPF_JMP | BPF_JNE | BPF_K, .dst_reg = BPF_REG_0, .off = 3, .imm = 0x4f5a4431 },
	{ .code = BPF_LDX | BPF_W | BPF_MEM, .dst_reg = BPF_REG_0, .src_reg = BPF_REG_6,
	  .off = offsetof(struct __sk_buff, len) },
	{ .code = BPF_JMP | BPF_JGT | BPF_K, .dst_reg = BPF_REG_0, .off = 1, .imm = 1120 },
	{ .code = BPF_JMP | BPF_EXIT },
	{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 },
	{ .code = BPF_JMP | BPF_EXIT },
};

int main(int argc, char **argv)
{
	char log[8192] = {}, params[320] = {};
	union bpf_attr attr = {
		.prog_type = BPF_PROG_TYPE_SOCKET_FILTER,
		.insn_cnt = sizeof(mapping) / sizeof(*mapping),
		.insns = (unsigned long)mapping, .license = (unsigned long)"GPL",
		.log_level = 1, .log_size = sizeof(log), .log_buf = (unsigned long)log,
	};
	if (argc == 2 && !strcmp(argv[1], "mapping")) {
		if (fwrite(mapping, sizeof(mapping), 1, stdout) != 1) return 1;
		mapping[4].imm = 608;
		return fwrite(mapping, sizeof(mapping), 1, stdout) != 1;
	}
	if (argc != 2 || (strcmp(argv[1], "0") && strcmp(argv[1], "1")))
		return 2;
	if (argv[1][0] == '1') mapping[4].imm = 608;
	int fd = syscall(SYS_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
	if (fd < 0) {
		perror("load local mapping");
		fputs(log, stderr);
		return 1;
	}
	int input = open("/attachment", O_RDONLY);
	int module = open("/ozma.ko", O_RDONLY);
	if (input < 0 || module < 0 || read(input, params, 280) <= 0 || unlink("/attachment"))
		return 1;
	size_t end = strcspn(params, "\n");
	snprintf(params + end, sizeof(params) - end, " codec_fd=%d", fd);
	int result = syscall(SYS_finit_module, module, params, 0);
	explicit_bzero(params, sizeof(params));
	if (result)
		perror("native attachment");
	return result != 0;
}
