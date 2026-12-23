// SPDX-License-Identifier: GPL-2.0
/* Load only the locally compiled mapping. No code arrives over the link. */
#include <fcntl.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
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

static int add_peer(char *params, int fd)
{
	struct {
		unsigned char key[32], peer[32], local[32];
		int codec;
		char name[16];
		unsigned compact;
	} request = { .codec = fd, .name = "eth1" };
	request.compact = mapping[4].imm == 608;
	if (getenv("OZMA_THIRD_PEER")) request.name[3] = '2';
	int control = open("/dev/ozma-attach", O_WRONLY | O_CLOEXEC);
	int result = 1;
	if (control < 0) { perror("open attachment control"); return 1; }
	unsigned char *fields[] = {request.key, request.local, request.peer};
	const char *names[] = {"secret=", "local_node=", "peer_node="};
	for (int i = 0; i < 3; i++) {
		char *field = strsep(&params, " \n");
		if (!field || strncmp(field, names[i], strlen(names[i]))) goto done;
		field += strlen(names[i]);
		if (strlen(field) != 64 || strspn(field, "0123456789abcdef") != 64) goto done;
		for (int j = 0; j < 32; j++)
			if (sscanf(field + j*2, "%2hhx", &fields[i][j]) != 1) goto done;
	}
	result = write(control, &request, sizeof(request)) != sizeof(request);
	if (result) perror(request.name);
done:
	explicit_bzero(&request, sizeof(request));
	close(control);
	return result;
}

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
	int extra = getenv("OZMA_SECOND_PEER") || getenv("OZMA_THIRD_PEER");
	const char *path = getenv("OZMA_THIRD_PEER") ? "/third/attachment" : extra ? "/second/attachment" : "/attachment";
	int input = open(path, O_RDONLY | O_NOFOLLOW);
	int module = open("/ozma.ko", O_RDONLY);
	if (input < 0 || module < 0 || read(input, params, 280) <= 0 || unlink(path))
		return 1;
	if (extra) {
		int status = add_peer(params, fd);
		explicit_bzero(params, sizeof(params));
		return status;
	}
	size_t end = strcspn(params, "\n");
	snprintf(params + end, sizeof(params) - end, " codec_fd=%d compact=%d%s", fd, mapping[4].imm == 608, getenv("OZMA_REQUIRE_OPS") ? " require_ops=1" : "");
	int result = syscall(SYS_finit_module, module, params, 0);
	explicit_bzero(params, sizeof(params));
	if (result)
		perror("native attachment");
	return result != 0;
}
