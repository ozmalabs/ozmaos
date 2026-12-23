// SPDX-License-Identifier: GPL-2.0
/* Disposable guest only. Keep the link alive until the guest fixture exits. */
#include <bpf/libbpf.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv)
{
	if (argc != 2) return 2;
	struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
	if (!obj || bpf_object__load(obj)) return 1;
	struct bpf_map *map = bpf_object__find_map_by_name(obj, "mapping");
	if (!map) return 1;
	struct bpf_link *link = bpf_map__attach_struct_ops(map);
	if (!link) { perror("attach mapping"); return 1; }
	FILE *ready = fopen("/ops-ready", "wx");
	if (!ready || fclose(ready)) return 1;
	while (access("/ops-stop", F_OK)) usleep(10000);
	bpf_link__destroy(link);
	bpf_object__close(obj);
	puts("struct_ops released");
	return 0;
}
