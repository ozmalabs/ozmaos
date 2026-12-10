#!/usr/bin/env bash
set -euo pipefail

# Development-only UEFI HTTP installer probe. The signed installer writes a
# prebuilt signed A/B disk image to an empty QEMU disk and verifies its bytes.
# The harness then disconnects the network and boots installed A locally.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_NETWORK_INSTALL_KERNEL:-}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
OUT="${OZMA_NETWORK_INSTALL_OUT:-$(mktemp -d /tmp/ozmaos-network-install.XXXXXX)}"
PORT="${OZMA_NETWORK_INSTALL_PORT:-18081}"
INSTALL_TIMEOUT="${OZMA_NETWORK_INSTALL_SECONDS:-180}"
LOCAL_TIMEOUT="${OZMA_NETWORK_INSTALL_LOCAL_SECONDS:-24}"
EDK2_HTTPBOOT_CACHE="${OZMA_EDK2_HTTPBOOT_CACHE:-${XDG_CACHE_HOME:-${HOME:?HOME must be set}/.cache}/ozmaos/edk2-stable202611-httpboot}"
CODE="${OZMA_NETWORK_INSTALL_OVMF_CODE:-$EDK2_HTTPBOOT_CACHE/OVMF_CODE.fd}"
VARS_TEMPLATE="${OZMA_NETWORK_INSTALL_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd}"
SB_KEY_SOURCE="${OZMA_NETWORK_INSTALL_TEST_KEY:-/usr/share/ovmf/PkKek-1-snakeoil.key}"
SB_KEY_PASSWORD="${OZMA_NETWORK_INSTALL_TEST_KEY_PASSWORD:-snakeoil}"
SB_CERT="${OZMA_NETWORK_INSTALL_TEST_CERT:-/usr/share/ovmf/PkKek-1-snakeoil.pem}"
UKIFY="${OZMA_NETWORK_INSTALL_UKIFY:-/tmp/ozmaos-uki-tools/extracted/usr/bin/ukify}"
UKI_STUB="${OZMA_NETWORK_INSTALL_UKI_STUB:-/tmp/ozmaos-uki-tools/extracted/usr/lib/systemd/boot/efi/linuxx64.efi.stub}"
PEFILE_PATH="${OZMA_NETWORK_INSTALL_PEFILE_PATH:-/tmp/ozmaos-uki-tools/extracted/usr/lib/python3/dist-packages}"
SYSTEMD_BOOT="${OZMA_NETWORK_INSTALL_SYSTEMD_BOOT:-/tmp/ozmaos-uki-tools/extracted/usr/lib/systemd/boot/efi/systemd-bootx64.efi}"
TARGET_BYTES=67108864
ESP_START=2048
ESP_SECTORS=128991
TARGET_RELATIVE=usr/share/ozma-network-installer/target-disk.raw

[[ -n "$KERNEL" && -r "$KERNEL" ]] || { echo 'Set readable OZMA_NETWORK_INSTALL_KERNEL' >&2; exit 2; }
for f in "$CODE" "$VARS_TEMPLATE" "$SB_KEY_SOURCE" "$SB_CERT" "$UKIFY" "$UKI_STUB" "$SYSTEMD_BOOT"; do
  [[ -r "$f" ]] || { echo "missing input: $f" >&2; exit 2; }
done
for t in "$QEMU" cpio busybox sfdisk mkfs.vfat mmd mcopy mdel mdir sbsign sbverify openssl timeout sha256sum python3 gzip dnsmasq ip sudo; do
  command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }
done
[[ -r "$PEFILE_PATH/pefile.py" ]] || { echo "missing pefile.py under $PEFILE_PATH" >&2; exit 2; }
[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1024 && PORT <= 65535 )) || { echo 'invalid port' >&2; exit 2; }

if [[ -e "$OUT" ]] && find "$OUT" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
  echo "output directory must be empty: $OUT" >&2
  exit 2
fi
mkdir -p "$OUT/payload"
OUT="$(cd "$OUT" && pwd)"
install -m 0644 "$KERNEL" "$OUT/provisional-vmlinuz"
install -m 0644 "$CODE" "$OUT/OVMF_CODE.fd"
install -m 0644 "$VARS_TEMPLATE" "$OUT/OVMF_VARS.fd"
install -m 0644 "$SB_CERT" "$OUT/secureboot-test-certificate.pem"
install -m 0755 "$(command -v "$QEMU")" "$OUT/qemu-system-x86_64"
install -m 0644 "$SYSTEMD_BOOT" "$OUT/systemd-boot-source.efi"
install -m 0755 "$UKIFY" "$OUT/ukify"
install -m 0644 "$UKI_STUB" "$OUT/linuxx64.efi.stub"
install -m 0644 "$PEFILE_PATH/pefile.py" "$OUT/pefile.py"
install -m 0600 "$SB_KEY_SOURCE" "$OUT/secureboot-source-key.pem"
install -m 0644 "$ROOT/scripts/qemu-network-install-dev.sh" "$OUT/runner.sh"
install -m 0644 "$ROOT/scripts/validate-qemu-network-install-report.py" "$OUT/validate-report.py"
install -m 0644 "$ROOT/docs/network-install-qemu-dev.md" "$OUT/network-install-qemu-dev.md"

openssl pkey -in "$SB_KEY_SOURCE" -passin "pass:$SB_KEY_PASSWORD" -out "$OUT/test.key" > "$OUT/key-export.log" 2>&1
chmod 0600 "$OUT/test.key"
TARGET="$OUT/payload/target-disk.raw"
ESP_FS="$TARGET@@$((ESP_START * 512))"
truncate -s "$TARGET_BYTES" "$TARGET"
printf 'label: gpt\nstart=%s,size=%s,type=U\n' "$ESP_START" "$ESP_SECTORS" | sfdisk "$TARGET" > "$OUT/payload/partition.log" 2>&1
ESP_IMAGE="$OUT/payload/esp.fat"
truncate -s "$((ESP_SECTORS * 512))" "$ESP_IMAGE"
mkfs.vfat -F 32 -h "$ESP_START" "$ESP_IMAGE" > "$OUT/payload/mkfs.log" 2>&1
dd if="$ESP_IMAGE" of="$TARGET" bs=512 seek="$ESP_START" conv=notrunc status=none
mmd -i "$ESP_FS" ::/EFI ::/EFI/BOOT ::/EFI/Linux ::/loader

make_uki() {
  local name="$1" root="$2"
  (cd "$root" && find . -print0 | cpio --null --owner=0:0 -o --format=newc | gzip -9 > "$OUT/payload/$name.initrd.gz")
  PYTHONPATH="$PEFILE_PATH" python3 "$UKIFY" build \
    --linux "$OUT/provisional-vmlinuz" --initrd "$OUT/payload/$name.initrd.gz" \
    --cmdline 'console=ttyS0 panic=-1 rdinit=/init' --stub "$UKI_STUB" \
    --secureboot-private-key "$OUT/test.key" --secureboot-certificate "$SB_CERT" \
    --output "$OUT/payload/$name.efi" > "$OUT/payload/$name.ukify.log" 2>&1
  sbverify --cert "$SB_CERT" "$OUT/payload/$name.efi" > "$OUT/payload/$name.verify.log" 2>&1
}

# The installed A/B UKIs are intentionally tiny signed boot-marker fixtures.
for slot in a b; do
  SLOT_ROOT="$OUT/payload/root-$slot"
  mkdir -p "$SLOT_ROOT/bin" "$SLOT_ROOT/dev" "$SLOT_ROOT/proc" "$SLOT_ROOT/sys"
  install -m 0755 "$(command -v busybox)" "$SLOT_ROOT/bin/busybox"
  for app in sh mount mkdir sleep dd od tr; do ln -s busybox "$SLOT_ROOT/bin/$app"; done
  cat > "$SLOT_ROOT/init" <<INIT
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /sys/firmware/efi/efivars
mount -t efivarfs efivarfs /sys/firmware/efi/efivars || true
v=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
if [ -r "\$v" ]; then b=\$(dd if="\$v" bs=1 skip=4 count=1 2>/dev/null | od -An -tu1 | tr -d ' '); else b=missing; fi
echo secureboot-state=\$b
echo network-install-selected-slot=$slot
exec /bin/busybox sleep 3600
INIT
  chmod 0755 "$SLOT_ROOT/init"
  make_uki "slot-$slot" "$SLOT_ROOT"
done

sbsign --key "$OUT/test.key" --cert "$SB_CERT" --output "$OUT/payload/BOOTX64.EFI" "$SYSTEMD_BOOT" > "$OUT/payload/bootloader-sign.log" 2>&1
sbverify --cert "$SB_CERT" "$OUT/payload/BOOTX64.EFI" > "$OUT/payload/bootloader-verify.log" 2>&1
mcopy -i "$ESP_FS" "$OUT/payload/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$ESP_FS" "$OUT/payload/slot-a.efi" ::/EFI/Linux/ozma-a.efi
mcopy -i "$ESP_FS" "$OUT/payload/slot-b.efi" ::/EFI/Linux/ozma-b.efi
printf 'default ozma-a.efi\ntimeout 0\nconsole-mode keep\n' > "$OUT/payload/loader.conf"
mcopy -i "$ESP_FS" "$OUT/payload/loader.conf" ::/loader/loader.conf
TARGET_SHA256="$(sha256sum "$TARGET" | cut -d' ' -f1)"
mkdir -p "$OUT/payload/root-installer/bin" "$OUT/payload/root-installer/dev" "$OUT/payload/root-installer/proc" "$OUT/payload/root-installer/sys" "$OUT/payload/root-installer/usr/share/ozma-network-installer"
cat > "$OUT/payload/root-installer/init" <<'INSTALL_INIT'
#!/bin/sh
set -eu
echo ozma-network-installer-started
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
payload=/usr/share/ozma-network-installer/target-disk.raw
target=/dev/vda
expected='@TARGET_SHA256@'
if [ ! -b "$target" ]; then echo install-error=target-disk-missing; exec /bin/busybox poweroff -f; fi
first_sector=$(dd if="$target" bs=512 count=1 2>/dev/null | od -An -v -tx1 | tr -d '0 \n')
if [ -n "$first_sector" ]; then echo install-error=target-disk-not-empty; exec /bin/busybox poweroff -f; fi
source_digest=$(sha256sum "$payload" | cut -d ' ' -f 1)
if [ "$source_digest" != "$expected" ]; then echo install-error=payload-digest-mismatch; exec /bin/busybox poweroff -f; fi
echo install-target=empty disk-bytes=@TARGET_BYTES@
echo install-payload-sha256=$source_digest
dd if="$payload" of="$target" bs=4M 2>/dev/null
sync
target_digest=$(sha256sum "$target" | cut -d ' ' -f 1)
if [ "$target_digest" != "$expected" ]; then echo install-error=written-digest-mismatch; exec /bin/busybox poweroff -f; fi
echo install-result=written-and-verified
exec /bin/busybox poweroff -f
INSTALL_INIT
install -m 0755 "$(command -v busybox)" "$OUT/payload/root-installer/bin/busybox"
for app in sh mount mkdir dd sha256sum cut od tr; do ln -s busybox "$OUT/payload/root-installer/bin/$app"; done
sed -i "s/@TARGET_SHA256@/$TARGET_SHA256/g; s/@TARGET_BYTES@/$TARGET_BYTES/g" "$OUT/payload/root-installer/init"
chmod 0755 "$OUT/payload/root-installer/init"
install -m 0644 "$TARGET" "$OUT/payload/root-installer/$TARGET_RELATIVE"
make_uki installer "$OUT/payload/root-installer"
mv "$OUT/payload/installer.efi" "$OUT/installer-network.efi"
install -m 0644 "$TARGET" "$OUT/target-disk.expected.raw"
if [[ "${OZMA_NETWORK_INSTALL_PREPARE_ONLY:-0}" == 1 ]]; then
  echo "result=prepared installer and target disk; QEMU not started"
  echo "installer=$OUT/installer-network.efi"
  echo "target_disk=$OUT/target-disk.expected.raw"
  exit 0
fi

TAP="ozni${BASHPID}"
DNSMASQ_PID=""
SERVER=""
cleanup() {
  [[ -z "$DNSMASQ_PID" ]] || { sudo -n kill "$DNSMASQ_PID" 2>/dev/null || true; wait "$DNSMASQ_PID" 2>/dev/null || true; }
  [[ -z "$SERVER" ]] || { kill "$SERVER" 2>/dev/null || true; wait "$SERVER" 2>/dev/null || true; }
  sudo -n ip link delete "$TAP" 2>/dev/null || true
}
trap cleanup EXIT
sudo -n ip tuntap add dev "$TAP" mode tap user "$(id -u)"
sudo -n ip address add 192.0.2.1/24 dev "$TAP"
sudo -n ip link set dev "$TAP" up
: > "$OUT/http-access.jsonl"
python3 -u - "$OUT" "$PORT" <<'HTTP_SERVER' > "$OUT/http-server.log" 2>&1 &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json, sys
root, port = Path(sys.argv[1]), int(sys.argv[2])
log = root / 'http-access.jsonl'
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_HEAD(self): self.respond(False)
    def do_GET(self): self.respond(True)
    def respond(self, body):
        p = root / 'installer-network.efi'
        data = p.read_bytes()
        self.send_response(200); self.send_header('Content-Type','application/efi'); self.send_header('Content-Length',str(len(data))); self.end_headers()
        if body: self.wfile.write(data)
        with log.open('a') as f: f.write(json.dumps({'method':self.command,'path':self.path,'status':200,'bytes':len(data)})+'\n')
    def log_message(self,*args): pass
ThreadingHTTPServer(('192.0.2.1',port),H).serve_forever()
HTTP_SERVER
SERVER=$!
for _ in $(seq 1 50); do python3 - "$PORT" <<'SOCKET_CHECK' && break || sleep .1
import socket,sys
s=socket.socket()
try:s.connect(('192.0.2.1',int(sys.argv[1])))
except OSError:raise SystemExit(1)
finally:s.close()
SOCKET_CHECK
done
kill -0 "$SERVER" 2>/dev/null || { cat "$OUT/http-server.log" >&2; exit 1; }
sudo -n dnsmasq --no-daemon --keep-in-foreground --user="$(id -un)" --interface="$TAP" --bind-interfaces \
  --listen-address=192.0.2.1 --dhcp-range=192.0.2.10,192.0.2.20,255.255.255.0,1h \
  --dhcp-match=set:httpboot,option:vendor-class,HTTPClient \
  --dhcp-option=tag:httpboot,option:vendor-class,HTTPClient \
  --dhcp-option="tag:httpboot,option:bootfile-name,http://192.0.2.1:$PORT/installer-network.efi" \
  --log-dhcp --log-facility="$OUT/dnsmasq.log" &
DNSMASQ_PID=$!
sleep 0.2
kill -0 "$DNSMASQ_PID" 2>/dev/null || { cat "$OUT/dnsmasq.log" >&2; exit 1; }

truncate -s "$TARGET_BYTES" "$OUT/empty-target.raw"
cp "$VARS_TEMPLATE" "$OUT/installer-vars.fd"
set +e
timeout "${INSTALL_TIMEOUT}s" "$QEMU" -machine q35,smm=on,accel=tcg -cpu max -m 1024 -smp 2 \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive "if=pflash,format=raw,unit=0,readonly=on,file=$CODE" \
  -drive "if=pflash,format=raw,unit=1,file=$OUT/installer-vars.fd" \
  -drive "if=none,id=target,format=raw,file=$OUT/empty-target.raw" -device virtio-blk-pci,drive=target \
  -netdev "tap,id=net0,ifname=$TAP,script=no,downscript=no" -device e1000,netdev=net0 \
  -nographic -no-reboot > "$OUT/installer.qemu.log" 2>&1
INSTALL_RC=$?
set -e
sudo -n kill "$DNSMASQ_PID" 2>/dev/null || true
wait "$DNSMASQ_PID" 2>/dev/null || true
DNSMASQ_PID=""
kill "$SERVER" 2>/dev/null || true
wait "$SERVER" 2>/dev/null || true
SERVER=""

EXPECTED_DISK_SHA256="$(sha256sum "$OUT/target-disk.expected.raw" | cut -d' ' -f1)"
INSTALLED_DISK_SHA256="$(sha256sum "$OUT/empty-target.raw" | cut -d' ' -f1)"
A_SOURCE_SHA256="$(sha256sum "$OUT/payload/slot-a.efi" | cut -d' ' -f1)"
B_SOURCE_SHA256="$(sha256sum "$OUT/payload/slot-b.efi" | cut -d' ' -f1)"
if [[ "$EXPECTED_DISK_SHA256" == "$INSTALLED_DISK_SHA256" ]]; then DISK_MATCH=true; else DISK_MATCH=false; fi
if mcopy -i "$OUT/empty-target.raw@@$((ESP_START * 512))" ::/EFI/Linux/ozma-a.efi "$OUT/installed-A.efi" && \
   mcopy -i "$OUT/empty-target.raw@@$((ESP_START * 512))" ::/EFI/Linux/ozma-b.efi "$OUT/installed-B.efi"; then
  INSTALLED_A_SHA256="$(sha256sum "$OUT/installed-A.efi" | cut -d' ' -f1)"
  INSTALLED_B_SHA256="$(sha256sum "$OUT/installed-B.efi" | cut -d' ' -f1)"
  mdir -i "$OUT/empty-target.raw@@$((ESP_START * 512))" ::/EFI/Linux > "$OUT/installed-files.mdir"
else
  INSTALLED_A_SHA256=""
  INSTALLED_B_SHA256=""
  : > "$OUT/installed-files.mdir"
fi
cp "$VARS_TEMPLATE" "$OUT/local-vars.fd"
set +e
timeout "${LOCAL_TIMEOUT}s" "$QEMU" -machine q35,smm=on,accel=tcg -cpu max -m 768 -smp 2 \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive "if=pflash,format=raw,unit=0,readonly=on,file=$CODE" \
  -drive "if=pflash,format=raw,unit=1,file=$OUT/local-vars.fd" \
  -drive "if=none,id=esp,format=raw,file=$OUT/empty-target.raw" -device virtio-blk-pci,drive=esp \
  -nographic -no-reboot > "$OUT/local-boot.qemu.log" 2>&1
LOCAL_RC=$?
set -e

python3 - "$ROOT" "$OUT" "$PORT" "$INSTALL_RC" "$LOCAL_RC" "$EXPECTED_DISK_SHA256" "$INSTALLED_DISK_SHA256" "$A_SOURCE_SHA256" "$INSTALLED_A_SHA256" "$B_SOURCE_SHA256" "$INSTALLED_B_SHA256" "$DISK_MATCH" <<'REPORT'
import hashlib,json,platform,subprocess,sys
from pathlib import Path
root,out=Path(sys.argv[1]),Path(sys.argv[2]);port=int(sys.argv[3]);install_rc,local_rc=map(int,sys.argv[4:6])
expected_disk,installed_disk,a_source,a_installed,b_source,b_installed=sys.argv[6:12]
disk_match=sys.argv[12]=='true'
def file(p):
 b=p.read_bytes();return {'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def version(args):return subprocess.run(args,check=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT).stdout.splitlines()[0]
access=[json.loads(s) for s in (out/'http-access.jsonl').read_text().splitlines() if s]
dhcp=(out/'dnsmasq.log').read_text(errors='replace'); install_log=(out/'installer.qemu.log').read_text(errors='replace');local_log=(out/'local-boot.qemu.log').read_text(errors='replace')
installer=file(out/'installer-network.efi');complete_get=any(x['method']=='GET' and x['status']==200 and x['bytes']==installer['bytes'] for x in access)
httpclient='vendor class: HTTPClient:' in dhcp
uri=f'http://192.0.2.1:{port}/installer-network.efi' in dhcp
install_ok='install-result=written-and-verified' in install_log
empty_checked='install-target=empty' in install_log
local_a='network-install-selected-slot=a' in local_log
secureboot='secureboot-state=1' in local_log
passed=httpclient and uri and complete_get and install_ok and empty_checked and disk_match and a_source==a_installed and b_source==b_installed and local_a and secureboot and local_rc==124
limitations=['Development test signing keys and provisional kernel only; no production authority or physical firmware qualification.','Installer writes a prebuilt test disk image wholesale; host-side fixture preparation creates GPT/FAT before embedding the image. This is not a general purpose disk partitioner or production installer.','Only installed generation A is booted; generation B is verified present but no update, rollback, anti-rollback, or health policy is exercised.','QEMU verification is not physical power-loss durability or hardware compatibility evidence.']
r={'schema':'ozmaos-qemu-network-install-report/1','result':'passed' if passed else 'blocked','evidence_level':'guest-tested' if passed else 'attempted','claim':'A signed test installer UKI was fetched by UEFI HTTP Boot under Secure Boot, wrote and verified a prebuilt signed A/B disk image on an empty QEMU disk, and a later network-disconnected boot selected installed A.' if passed else 'The report records an incomplete or blocked development network-install probe.','failure_reasons':[] if passed else ['one or more required HTTP Boot, empty-target, write verification, A/B byte, Secure Boot, or local boot observations are missing'],'source_revision':subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip(),'host':platform.platform(),'qemu_version':version([str(out/'qemu-system-x86_64'),'--version']),'firmware_code':file(out/'OVMF_CODE.fd'),'firmware_vars_template':file(out/'OVMF_VARS.fd'),'test_certificate':file(out/'secureboot-test-certificate.pem'),'kernel':file(out/'provisional-vmlinuz'),'installer_uki':installer,'systemd_boot_source':file(out/'systemd-boot-source.efi'),'source_uki_a':file(out/'payload/slot-a.efi'),'source_uki_b':file(out/'payload/slot-b.efi'),'installed_uki_a':file(out/'installed-A.efi') if (out/'installed-A.efi').is_file() else None,'installed_uki_b':file(out/'installed-B.efi') if (out/'installed-B.efi').is_file() else None,'target_disk_expected':file(out/'target-disk.expected.raw'),'target_disk_installed':file(out/'empty-target.raw'),'expected_disk_sha256':expected_disk,'installed_disk_sha256':installed_disk,'source_uki_a_sha256':a_source,'installed_uki_a_sha256':a_installed,'source_uki_b_sha256':b_source,'installed_uki_b_sha256':b_installed,'network':{'httpclient_dhcp_observed':httpclient,'boot_uri_advertised':uri,'http_requests':access,'complete_installer_get':complete_get,'target_disk_attached_to_installer':True,'target_disk_initially_zeroed':True,'nic_attached_during_local_boot':False},'installer_phase':{'qemu_exit_status':install_rc,'empty_target_marker_observed':empty_checked,'write_verify_marker_observed':install_ok,'log':file(out/'installer.qemu.log')},'local_boot_phase':{'qemu_exit_status':local_rc,'secureboot_marker_observed':secureboot,'selected_a_marker_observed':local_a,'log':file(out/'local-boot.qemu.log')},'installed_file_listing':file(out/'installed-files.mdir'),'dhcp_log':file(out/'dnsmasq.log'),'http_server_log':file(out/'http-server.log'),'http_access_log':file(out/'http-access.jsonl'),'runner_script':file(root/'scripts/qemu-network-install-dev.sh'),'report_validator':file(root/'scripts/validate-qemu-network-install-report.py'),'documentation':file(root/'docs/network-install-qemu-dev.md'),'output_dir':str(out),'limitations':limitations}
(out/'network-install-report.json').write_text(json.dumps(r,indent=2)+'\n')
REPORT
python3 "$ROOT/scripts/validate-qemu-network-install-report.py" "$OUT/network-install-report.json"
RESULT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"])' "$OUT/network-install-report.json")"
echo "result=$RESULT network install development probe"
echo "report=$OUT/network-install-report.json"
[[ "$RESULT" == passed ]]
