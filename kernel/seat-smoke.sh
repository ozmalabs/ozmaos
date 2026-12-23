#!/bin/bash
# Build the pinned input driver separately for the networking-only tinyconfig.
set -euo pipefail
umask 077
test "$UID" != 0
here=$(cd "$(dirname "$0")" && pwd -P)
out=$(realpath "$1")
busybox=$(realpath "$2")
work=$(realpath -m "$3")
mkdir -m700 "$work"
root=$work/root
mkdir -p "$work/module" "$root"/{bin,dev,sys,proc,etc/ozma,run/ozma}
echo '[{"resource":"seat:0","events":[0]}]' >"$root/etc/ozma/input-seats-v1.json"
PYTHONPATH="$here" python3 -c 'from pathlib import Path; import sys,prepare; prepare.prepare(Path(sys.argv[1]).resolve(),check_only=True)' "$out/source"
cp "$out"/source/drivers/input/{evdev.c,input-compat.h} "$work/module/"
echo 'obj-m := evdev.o' >"$work/module/Makefile"
make -C "$out" M="$work/module" modules
cp "$work/module/evdev.ko" "$root/"
"$out/scripts/sign-file" sha256 "$out/certs/signing_key.pem" "$out/certs/signing_key.x509" "$root/evdev.ko"
export CARGO_TARGET_DIR="$out/cargo"
cargo build --locked --release --manifest-path "$here/../Cargo.toml" --target x86_64-unknown-linux-musl -p ozmad --features qemu-smoke --example seat-revoke
cp "$out/cargo/x86_64-unknown-linux-musl/release/examples/seat-revoke" "$root/probe"
cp "$busybox" "$root/bin/busybox"
touch "$root/guest-seat-fixture"
cat >"$root/init" <<'EOF'
#!/bin/busybox sh
set -e
b=/bin/busybox
$b mount -t proc proc /proc
$b mount -t sysfs sys /sys
$b mount -t devtmpfs dev /dev
$b insmod /evdev.ko
/probe
$b rmmod evdev
$b poweroff -f
EOF
chmod 700 "$root/init"
PYTHONPATH="$SDK/python" python3 - "$work" <<'PY'
from pathlib import Path
import sys
from ozma_sdk.delta_account_lease import AccountLeases
work=Path(sys.argv[1]); root=work/'root'
authority=AccountLeases(work/'seats.db',initialize=True,resources=['seat:0','seat:1'],roles={'occupant':['launch','use']},authenticate=lambda:'admin',may_manage=lambda a:a=='admin',stopped=lambda:False)
authority.grant('X','seat:0','occupant',ttl_ms=60000)
authority.publish(root/'etc/ozma/account-leases-v1.json')
authority.renew('seat:0',2,ttl_ms=120000)
authority.publish(root/'renewed.json')
authority.revoke('seat:0',2)
authority.publish(root/'revoked.json')
PY
cd "$root"
find . -print | cpio -oH newc --owner=0:0 >"$work/initrd"
timeout 45 qemu-system-x86_64 -nodefaults -no-user-config -no-reboot -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny -machine q35,accel=tcg -cpu max -m 384 -display none -serial stdio -kernel "$out/arch/x86/boot/bzImage" -initrd "$work/initrd" -append 'console=ttyS0 panic=-1 rdinit=/init' >"$work/guest.log" 2>&1
grep 'evdev duplicate revoked after account lease withdrawal' "$work/guest.log"
grep 'credential-bound seat handoff passed' "$work/guest.log"
grep 'seat descriptor survived renewal' "$work/guest.log"
grep 'seat descriptor revoked on client disconnect' "$work/guest.log"
grep 'seat descriptor reissued on reconnect' "$work/guest.log"
if grep -E 'BUG:|WARNING:|Kernel panic' "$work/guest.log"; then exit 1; fi
