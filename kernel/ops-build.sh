#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
out=$(realpath "$1")
lib="$out/tools/bpf/resolve_btfids/libbpf"
for limit in 512 1024; do
    clang -target bpfel -O2 -g -DMAX_MESSAGE=$limit -I"$lib/include" -I/usr/include/x86_64-linux-gnu -I"$SDK/spec/abi" -c "$here/message.bpf.c" -o "$out/$limit.bpf.o"
done
cc -Wall -Werror -static -I"$lib/include" "$here/ops-loader.c" "$lib/libbpf.a" -lelf -lz -lzstd -o "$out/ops-loader"
