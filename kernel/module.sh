#!/bin/bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd -P)
out=$(realpath "${1:?kernel output}")
test "$(stat -c '%u:%a' "$out")" = "$UID:700"
mkdir -p "$out/native"
cc -static -Wall -Werror "$here/load.c" -o "$out/mapping_loader"
cp "$here"/ozma/{Makefile,*.h,*.c,*.rs} "$out/native/"
make -C "$out" ARCH=x86_64 M="$out/native" modules
for mod in native/ozma net/quic/quic; do
    cp "$out/$mod.ko" "$out/${mod##*/}.ko"
    "$out/scripts/sign-file" sha256 "$out/certs/signing_key.pem" "$out/certs/signing_key.x509" "$out/${mod##*/}.ko"
done
