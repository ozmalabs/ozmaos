#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
if [ "$(id -u)" = 0 ] || [ "${DESTDIR+x}" = x ] || [ -L target ]; then
    echo 'Requires ordinary user, local target directory and unset DESTDIR' >&2
    exit 1
fi
cargo build --offline --locked --release --target-dir target
DESTDIR=$(mktemp -d "$PWD/target/stage.XXXXXXXX")
install -Dm755 target/release/mesh-vault-broker "$DESTDIR/usr/bin/mesh-vault-broker"
install -Dm755 target/release/mesh-vault-ctl "$DESTDIR/usr/bin/mesh-vault-ctl"
install -Dm644 mesh-vault-synthetic.service "$DESTDIR/usr/lib/systemd/user/mesh-vault-synthetic.service"
printf '%s\n' "$DESTDIR"
