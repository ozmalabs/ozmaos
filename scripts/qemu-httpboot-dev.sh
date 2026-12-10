#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${OZMA_QEMU_KERNEL:-}"
QEMU="${QEMU_SYSTEM_X86_64:-qemu-system-x86_64}"
OUT="${OZMA_HTTPBOOT_OUT:-$(mktemp -d /tmp/ozmaos-httpboot.XXXXXX)}"
PORT="${OZMA_HTTPBOOT_PORT:-18080}"
BOOT_TIMEOUT="${OZMA_HTTPBOOT_SECONDS:-120}"
SCHEME="${OZMA_HTTPBOOT_SCHEME:-http}"
TLS_CERT="${OZMA_HTTPBOOT_TLS_CERT:-}"
TLS_KEY="${OZMA_HTTPBOOT_TLS_KEY:-}"
TLS_CACERTS="${OZMA_HTTPBOOT_TLS_CACERTS:-}"
TLS_WRONG_CA_CERT="${OZMA_HTTPBOOT_TLS_WRONG_CA_CERT:-}"
TLS_TRUSTED_CA_CERT="${OZMA_HTTPBOOT_TLS_TRUSTED_CA_CERT:-}"
TLS_REDIRECT_CERT="${OZMA_HTTPBOOT_TLS_REDIRECT_CERT:-}"
TLS_REDIRECT_KEY="${OZMA_HTTPBOOT_TLS_REDIRECT_KEY:-}"
EXPECT="${OZMA_HTTPBOOT_EXPECT:-boot}"
SLOT="${OZMA_HTTPBOOT_SLOT:-A}"
TAMPER_OFFSET="${OZMA_HTTPBOOT_TAMPER_OFFSET:-}"
WIRE_CONTENT_LENGTH="${OZMA_HTTPBOOT_WIRE_CONTENT_LENGTH:-4294967296}"
TRUNCATE_BYTES="${OZMA_HTTPBOOT_TRUNCATE_BYTES:-1048576}"
EDK2_HTTPBOOT_CACHE="${OZMA_EDK2_HTTPBOOT_CACHE:-${XDG_CACHE_HOME:-${HOME:?HOME must be set}/.cache}/ozmaos/edk2-stable202611-httpboot}"
CODE="${OZMA_OVMF_CODE:-$EDK2_HTTPBOOT_CACHE/OVMF_CODE.fd}"
VARS="${OZMA_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd}"
CERT="${OZMA_SECUREBOOT_TEST_CERT:-/usr/share/ovmf/PkKek-1-snakeoil.pem}"
[[ -n "$KERNEL" && -r "$KERNEL" ]] || { echo 'Set readable OZMA_QEMU_KERNEL' >&2; exit 2; }
for f in "$CODE" "$VARS" "$CERT"; do [[ -r "$f" ]] || { echo "missing input $f" >&2; exit 2; }; done
for t in "$QEMU" sbverify timeout python3; do command -v "$t" >/dev/null || { echo "missing tool $t" >&2; exit 2; }; done
for t in dnsmasq ip sudo; do command -v "$t" >/dev/null || { echo "missing tool $t" >&2; exit 2; }; done
[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1024 && PORT <= 65535 )) || { echo 'invalid OZMA_HTTPBOOT_PORT' >&2; exit 2; }
[[ "$SCHEME" == http || "$SCHEME" == https ]] || { echo 'OZMA_HTTPBOOT_SCHEME must be http or https' >&2; exit 2; }
[[ "$SLOT" == A || "$SLOT" == B || "$SLOT" == recovery ]] || { echo 'OZMA_HTTPBOOT_SLOT must be A, B, or recovery' >&2; exit 2; }
[[ "$EXPECT" == boot || "$EXPECT" == firmware-reject || "$EXPECT" == wrong-signer || "$EXPECT" == unsigned || "$EXPECT" == wrong-ca || "$EXPECT" == wrong-hostname || "$EXPECT" == wrong-redirect || "$EXPECT" == server-unavailable || "$EXPECT" == malformed || "$EXPECT" == oversized || "$EXPECT" == truncated ]] || { echo 'invalid OZMA_HTTPBOOT_EXPECT' >&2; exit 2; }
if [[ "$EXPECT" == firmware-reject ]]; then
  [[ "$TAMPER_OFFSET" =~ ^[0-9]+$ ]] || { echo 'firmware-reject mode requires numeric OZMA_HTTPBOOT_TAMPER_OFFSET' >&2; exit 2; }
fi
if [[ "$EXPECT" == wrong-signer && -n "$TAMPER_OFFSET" ]]; then
  echo 'wrong-signer mode does not accept OZMA_HTTPBOOT_TAMPER_OFFSET' >&2; exit 2
fi
if [[ "$EXPECT" != firmware-reject && "$EXPECT" != wrong-signer && -n "$TAMPER_OFFSET" ]]; then
  echo "$EXPECT mode does not accept OZMA_HTTPBOOT_TAMPER_OFFSET" >&2; exit 2
fi
if [[ "$EXPECT" == oversized ]]; then
  [[ "$WIRE_CONTENT_LENGTH" =~ ^[0-9]+$ ]] && (( WIRE_CONTENT_LENGTH > 4294967295 )) || { echo 'oversized mode requires a Content-Length greater than 4 GiB' >&2; exit 2; }
fi
if [[ "$EXPECT" == truncated ]]; then
  [[ "$TRUNCATE_BYTES" =~ ^[0-9]+$ ]] && (( TRUNCATE_BYTES > 0 )) || { echo 'truncated mode requires a positive OZMA_HTTPBOOT_TRUNCATE_BYTES' >&2; exit 2; }
fi
if [[ "$EXPECT" == wrong-ca ]]; then
  [[ "$SCHEME" == https ]] || { echo 'wrong-ca mode requires OZMA_HTTPBOOT_SCHEME=https' >&2; exit 2; }
  [[ -z "$TAMPER_OFFSET" ]] || { echo 'wrong-ca mode does not accept OZMA_HTTPBOOT_TAMPER_OFFSET' >&2; exit 2; }
  [[ -n "$TLS_WRONG_CA_CERT" && -r "$TLS_WRONG_CA_CERT" ]] || { echo 'wrong-ca mode requires readable OZMA_HTTPBOOT_TLS_WRONG_CA_CERT' >&2; exit 2; }
fi
if [[ "$EXPECT" == wrong-hostname || "$EXPECT" == wrong-redirect ]]; then
  [[ "$SCHEME" == https ]] || { echo "$EXPECT mode requires OZMA_HTTPBOOT_SCHEME=https" >&2; exit 2; }
  [[ -n "$TLS_TRUSTED_CA_CERT" && -r "$TLS_TRUSTED_CA_CERT" ]] || { echo "$EXPECT mode requires readable OZMA_HTTPBOOT_TLS_TRUSTED_CA_CERT" >&2; exit 2; }
fi
if [[ "$EXPECT" == wrong-redirect ]]; then
  for f in "$TLS_REDIRECT_CERT" "$TLS_REDIRECT_KEY"; do [[ -n "$f" && -r "$f" ]] || { echo 'wrong-redirect mode requires readable OZMA_HTTPBOOT_TLS_REDIRECT_CERT and OZMA_HTTPBOOT_TLS_REDIRECT_KEY' >&2; exit 2; }; done
fi
if [[ "$SCHEME" == https && "$EXPECT" != server-unavailable ]]; then
  for f in "$TLS_CERT" "$TLS_KEY" "$TLS_CACERTS"; do [[ -n "$f" && -r "$f" ]] || { echo 'HTTPS requires readable OZMA_HTTPBOOT_TLS_CERT, OZMA_HTTPBOOT_TLS_KEY, and OZMA_HTTPBOOT_TLS_CACERTS' >&2; exit 2; }; done
fi
mkdir -p "$OUT/secureboot-artifacts"
OUT="$(cd "$OUT" && pwd)"
ART="$OUT/secureboot-artifacts"
if [[ "$EXPECT" == wrong-ca ]]; then
  command -v openssl >/dev/null || { echo 'wrong-ca mode requires openssl' >&2; exit 2; }
  cp "$TLS_WRONG_CA_CERT" "$OUT/tls-untrusted-ca.pem"
  TLS_WRONG_CA_CERT="$OUT/tls-untrusted-ca.pem"
  if openssl verify -CAfile "$TLS_WRONG_CA_CERT" "$TLS_CERT" >"$OUT/wrong-ca-verify.log" 2>&1; then
    echo 'wrong-ca database unexpectedly trusts the HTTPS server certificate' >&2
    exit 1
  fi
fi
if [[ "$EXPECT" == wrong-hostname || "$EXPECT" == wrong-redirect ]]; then
  command -v openssl >/dev/null || { echo "$EXPECT mode requires openssl" >&2; exit 2; }
  cp "$TLS_TRUSTED_CA_CERT" "$OUT/tls-trusted-ca.pem"
  TLS_TRUSTED_CA_CERT="$OUT/tls-trusted-ca.pem"
  if [[ "$EXPECT" == wrong-hostname ]]; then
    cp "$TLS_CERT" "$OUT/tls-server-wrong-hostname.pem"
    TLS_CERT="$OUT/tls-server-wrong-hostname.pem"
    openssl verify -CAfile "$TLS_TRUSTED_CA_CERT" "$TLS_CERT" >"$OUT/hostname-chain-verify.log" 2>&1 || { cat "$OUT/hostname-chain-verify.log" >&2; exit 1; }
    if openssl verify -CAfile "$TLS_TRUSTED_CA_CERT" -verify_ip 192.0.2.1 "$TLS_CERT" >"$OUT/hostname-ip-verify.log" 2>&1; then
      echo 'wrong-hostname certificate unexpectedly matches boot URI IP 192.0.2.1' >&2
      exit 1
    fi
  else
    cp "$TLS_CERT" "$OUT/tls-server.pem"
    TLS_CERT="$OUT/tls-server.pem"
    cp "$TLS_REDIRECT_CERT" "$OUT/tls-redirect-server.pem"
    TLS_REDIRECT_CERT="$OUT/tls-redirect-server.pem"
    openssl verify -CAfile "$TLS_TRUSTED_CA_CERT" "$TLS_CERT" "$TLS_REDIRECT_CERT" >"$OUT/redirect-chain-verify.log" 2>&1 || { cat "$OUT/redirect-chain-verify.log" >&2; exit 1; }
    openssl verify -CAfile "$TLS_TRUSTED_CA_CERT" -verify_hostname redirect.test "$TLS_REDIRECT_CERT" >"$OUT/redirect-hostname-verify.log" 2>&1 || { cat "$OUT/redirect-hostname-verify.log" >&2; exit 1; }
  fi
fi
UKI="${OZMA_HTTPBOOT_UKI:-}"
SLOT_ARTIFACTS="${OZMA_HTTPBOOT_SLOT_ARTIFACTS:-}"
if [[ "$EXPECT" == unsigned && -n "$SLOT_ARTIFACTS" ]]; then
  echo 'unsigned mode requires a single OZMA_HTTPBOOT_UKI so the signed slot-set digest is not reused' >&2
  exit 2
fi
UKI_SOURCE=generated
if [[ -n "$UKI" ]]; then
  UKI_SOURCE=supplied
  [[ -r "$UKI" ]] || { echo "unreadable OZMA_HTTPBOOT_UKI: $UKI" >&2; exit 2; }
  [[ "$SLOT" == A ]] || { echo 'OZMA_HTTPBOOT_UKI supports only OZMA_HTTPBOOT_SLOT=A' >&2; exit 2; }
  SIGNED_SOURCE="$UKI"
  cp "$UKI" "$ART/A.efi"
  UKI="$ART/A.efi"
  sbverify --cert "$CERT" "$UKI" >"$OUT/secureboot-local.log" 2>&1
elif [[ -n "$SLOT_ARTIFACTS" ]]; then
  for name in A B recovery; do
    [[ -r "$SLOT_ARTIFACTS/$name.efi" ]] || { echo "missing slot UKI $SLOT_ARTIFACTS/$name.efi" >&2; exit 2; }
    sbverify --cert "$CERT" "$SLOT_ARTIFACTS/$name.efi" >>"$OUT/secureboot-local.log" 2>&1
    cp "$SLOT_ARTIFACTS/$name.efi" "$ART/$name.efi"
  done
  UKI_SOURCE=prebuilt-slot-set
  UKI="$ART/$SLOT.efi"
else
  for t in cargo rustup cpio busybox musl-gcc readelf sbsign openssl; do command -v "$t" >/dev/null || { echo "missing tool $t" >&2; exit 2; }; done
  OZMA_QEMU_KERNEL="$KERNEL" OZMA_QEMU_BOOT_SECONDS="${OZMA_QEMU_BOOT_SECONDS:-12}" OZMA_SECUREBOOT_OUT="$ART" OZMA_OVMF_CODE="$CODE" OZMA_OVMF_VARS="$VARS" QEMU_SYSTEM_X86_64="$QEMU" "$ROOT/scripts/qemu-secureboot-slots-dev.sh" >"$OUT/secureboot-local.log" 2>&1
  UKI="$ART/$SLOT.efi"
  SIGNED_SOURCE="$UKI"
fi
[[ -s "$UKI" ]] || { echo "signed $SLOT.efi missing" >&2; exit 1; }

SIGNED_COPY="$OUT/A.signed.efi"
WRONG_CERT=""
cp "$UKI" "$SIGNED_COPY"
if [[ "$EXPECT" == firmware-reject ]]; then
  python3 - "$UKI" "$TAMPER_OFFSET" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); offset=int(sys.argv[2]); data=bytearray(p.read_bytes())
if offset >= len(data): raise SystemExit('tamper offset is outside signed UKI')
data[offset] ^= 1
p.write_bytes(data)
PY
elif [[ "$EXPECT" == wrong-signer ]]; then
  for t in openssl sbattach sbsign; do command -v "$t" >/dev/null || { echo "missing tool $t" >&2; exit 2; }; done
  UNSIGNED="$OUT/A.unsigned.efi"
  WRONG_KEY="$OUT/wrong-signer.key"
  WRONG_CERT="$OUT/wrong-signer.pem"
  WRONG_UKI="$OUT/A.wrong-signer.efi"
  cp "$SIGNED_COPY" "$UNSIGNED"
  sbattach --remove "$UNSIGNED"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WRONG_KEY" -out "$WRONG_CERT" \
    -subj '/CN=OzmaOS untrusted network boot test/' -days 1 >"$OUT/wrong-signer-certificate.log" 2>&1
  sbsign --key "$WRONG_KEY" --cert "$WRONG_CERT" --output "$WRONG_UKI" "$UNSIGNED" \
    >"$OUT/wrong-signer-sign.log" 2>&1
  sbverify --cert "$WRONG_CERT" "$WRONG_UKI" >"$OUT/wrong-signer-verify.log" 2>&1
  if sbverify --cert "$CERT" "$WRONG_UKI" >"$OUT/wrong-signer-trusted-verify.log" 2>&1; then
    echo 'fresh wrong-signer UKI unexpectedly verifies with the firmware test certificate' >&2
    exit 1
  fi
  cp "$WRONG_UKI" "$ART/$SLOT.efi"
  UKI="$ART/$SLOT.efi"
  SIGNED_COPY="$WRONG_UKI"
elif [[ "$EXPECT" == unsigned ]]; then
  command -v sbattach >/dev/null || { echo 'unsigned mode requires sbattach' >&2; exit 2; }
  UNSIGNED="$OUT/A.unsigned.efi"
  cp "$SIGNED_COPY" "$UNSIGNED"
  sbattach --remove "$UNSIGNED" >"$OUT/unsigned-strip.log" 2>&1
  sbverify --list "$UNSIGNED" >"$OUT/unsigned-verify.log" 2>&1
  grep -Fq 'No signature table present' "$OUT/unsigned-verify.log" || {
    echo 'unsigned UKI unexpectedly retains a PE signature' >&2
    exit 1
  }
  cp "$UNSIGNED" "$ART/$SLOT.efi"
  UKI="$ART/$SLOT.efi"
fi
if [[ "$EXPECT" == malformed ]]; then
  # Preserve the signed source separately; send a small non-PE image over HTTP.
  printf 'OZMA-MALFORMED-UKI\n' >"$ART/$SLOT.efi"
  UKI="$ART/$SLOT.efi"
fi

URL="$SCHEME://192.0.2.1:$PORT/$SLOT.efi"
TAP="ozmh${BASHPID}"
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
if [[ "$EXPECT" != server-unavailable ]]; then
python3 -u - "$ART" "$PORT" "$OUT/http-access.jsonl" "$SCHEME" "$TLS_CERT" "$TLS_KEY" "$EXPECT" "$TLS_REDIRECT_CERT" "$TLS_REDIRECT_KEY" "$SLOT" "$WIRE_CONTENT_LENGTH" "$TRUNCATE_BYTES" <<'PY' >"$OUT/http-server.log" 2>&1 &
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import json, sys, hashlib
root, port, log = Path(sys.argv[1]), int(sys.argv[2]), Path(sys.argv[3])
scheme, cert, key = sys.argv[4], sys.argv[5], sys.argv[6]
expected, redirect_cert, redirect_key, slot = sys.argv[7], sys.argv[8], sys.argv[9], sys.argv[10]
wire_content_length, truncate_bytes = int(sys.argv[11]), int(sys.argv[12])
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def respond(self, send_body):
        name = self.path.split('?', 1)[0].lstrip('/')
        if expected == 'wrong-redirect' and name == slot + '.efi':
            self.send_response(302)
            self.send_header('Location', f'https://redirect.test:{port}/redirected.efi')
            self.send_header('Content-Length', '0')
            self.end_headers()
            status, size, content_length, bytes_sent, digest = 302, 0, 0, 0, None
        else:
            p = root / (slot + '.efi' if name == 'redirected.efi' and expected == 'wrong-redirect' else name)
            if name not in (slot + '.efi', 'redirected.efi') or not p.is_file():
                self.send_error(404); status, size = 404, 0
                with log.open('a') as f: f.write(json.dumps({'method':self.command,'path':self.path,'host':self.headers.get('Host'),'status':status,'bytes':size,'sha256':None})+'\n')
                return
            body = p.read_bytes(); body_to_send = body; content_length = len(body)
            close_after_response = False
            if expected == 'oversized':
                content_length = wire_content_length
                close_after_response = True
            elif expected == 'truncated' and send_body:
                body_to_send = body[:truncate_bytes]
                close_after_response = True
            self.send_response(200)
            if close_after_response:
                self.close_connection = True
                self.send_header('Connection', 'close')
            self.send_header('Content-Type', 'application/efi')
            self.send_header('Content-Length', str(content_length)); self.end_headers()
            bytes_sent = len(body_to_send) if send_body else 0
            if send_body: self.wfile.write(body_to_send)
            status, size = 200, len(body); digest = hashlib.sha256(body_to_send if send_body else body).hexdigest()
        row = {'method':self.command,'path':self.path,'host':self.headers.get('Host'),'status':status,'bytes':size,'sha256':digest}
        if expected in ('malformed', 'oversized', 'truncated'):
            row.update({'content_length':content_length,'bytes_sent':bytes_sent})
        with log.open('a') as f: f.write(json.dumps(row)+'\n')
    def do_HEAD(self): self.respond(False)
    def do_GET(self): self.respond(True)
    def log_message(self, *args): pass
server = ThreadingHTTPServer(('192.0.2.1', port), H)
if scheme == 'https':
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    if redirect_cert and redirect_key:
        redirect_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        redirect_ctx.load_cert_chain(redirect_cert, redirect_key)
        def select_sni(sock, server_name, initial_context):
            sock.context = redirect_ctx if server_name == 'redirect.test' else initial_context
        ctx.set_servername_callback(select_sni)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
SERVER=$!
fi
touch "$OUT/http-access.jsonl"
touch "$OUT/http-server.log"
if [[ "$EXPECT" != server-unavailable ]]; then
for _ in $(seq 1 50); do python3 - "$PORT" <<'PY' && break || sleep .1
import socket, sys
s=socket.socket()
try: s.connect(('192.0.2.1', int(sys.argv[1])))
except OSError: raise SystemExit(1)
finally: s.close()
PY
done
kill -0 "$SERVER" 2>/dev/null || { cat "$OUT/http-server.log" >&2; exit 1; }
fi
DNSMASQ_ARGS=(
  --no-daemon --keep-in-foreground --user="$(id -un)" --interface="$TAP" --bind-interfaces
  --listen-address=192.0.2.1 --dhcp-range=192.0.2.10,192.0.2.20,255.255.255.0,1h
  --dhcp-match=set:httpboot,option:vendor-class,HTTPClient
  --dhcp-option=tag:httpboot,option:vendor-class,HTTPClient
  --dhcp-option="tag:httpboot,option:bootfile-name,$URL"
  --log-dhcp --log-facility="$OUT/dnsmasq.log"
)
if [[ "$EXPECT" == wrong-redirect ]]; then DNSMASQ_ARGS+=(--address=/redirect.test/192.0.2.1); fi
sudo -n dnsmasq "${DNSMASQ_ARGS[@]}" &
DNSMASQ_PID=$!
sleep 0.2
kill -0 "$DNSMASQ_PID" 2>/dev/null || { cat "$OUT/dnsmasq.log" >&2; exit 1; }
cp "$VARS" "$OUT/httpboot-vars.fd"
QEMU_ARGS=(
  -machine q35,smm=on,accel=tcg
  -cpu "${OZMA_QEMU_CPU:-max}"
  -m 768
  -smp 2
  -global driver=cfi.pflash01,property=secure,value=on
  -drive "if=pflash,format=raw,unit=0,readonly=on,file=$CODE"
  -drive "if=pflash,format=raw,unit=1,file=$OUT/httpboot-vars.fd"
)
if [[ -n "$TLS_CACERTS" ]]; then
  QEMU_ARGS+=(-fw_cfg "name=etc/edk2/https/cacerts,file=$TLS_CACERTS")
fi
QEMU_ARGS+=(
  -netdev "tap,id=net0,ifname=$TAP,script=no,downscript=no"
  -device e1000,netdev=net0
  -nographic
  -no-reboot
)
set +e
timeout "${BOOT_TIMEOUT}s" "$QEMU" "${QEMU_ARGS[@]}" >"$OUT/httpboot.qemu.log" 2>&1
RC=$?
set -e
if [[ -n "$DNSMASQ_PID" ]]; then
  sudo -n kill "$DNSMASQ_PID" 2>/dev/null || true
  wait "$DNSMASQ_PID" 2>/dev/null || true
  DNSMASQ_PID=""
fi
if [[ -n "$SERVER" ]]; then
  kill "$SERVER" 2>/dev/null || true
  wait "$SERVER" 2>/dev/null || true
  SERVER=""
fi
OZMA_HTTPBOOT_UKI_SOURCE="$UKI_SOURCE" OZMA_HTTPBOOT_SLOT_ARTIFACTS="$SLOT_ARTIFACTS" WIRE_CONTENT_LENGTH="$WIRE_CONTENT_LENGTH" TRUNCATE_BYTES="$TRUNCATE_BYTES" python3 - "$ROOT" "$OUT" "$KERNEL" "$UKI" "$SIGNED_COPY" "$QEMU" "$CODE" "$VARS" "$CERT" "$PORT" "$RC" "$SCHEME" "$TLS_CERT" "$TLS_CACERTS" "$EXPECT" "$TAMPER_OFFSET" "$WRONG_CERT" "$TLS_WRONG_CA_CERT" "$TLS_TRUSTED_CA_CERT" "$TLS_REDIRECT_CERT" "$SLOT" <<'PY'
import hashlib, json, os, platform, subprocess, sys
from pathlib import Path
root,out,kernel,uki,signed_copy,qemu,code,vars_,cert=map(Path,sys.argv[1:10]); port=int(sys.argv[10]); rc=int(sys.argv[11]); scheme=sys.argv[12]; expected=sys.argv[15]; tamper_offset=sys.argv[16]
tls_cert=Path(sys.argv[13]) if sys.argv[13] else None
tls_cacerts=Path(sys.argv[14]) if sys.argv[14] else None
wrong_cert=Path(sys.argv[17]) if sys.argv[17] else None
tls_wrong_ca_cert=Path(sys.argv[18]) if sys.argv[18] else None
tls_trusted_ca_cert=Path(sys.argv[19]) if sys.argv[19] else None
tls_redirect_cert=Path(sys.argv[20]) if sys.argv[20] else None
slot=sys.argv[21]
WIRE_CONTENT_LENGTH=int(os.environ['WIRE_CONTENT_LENGTH'])
TRUNCATE_BYTES=int(os.environ['TRUNCATE_BYTES'])
route=f'/{slot}.efi'
def file(p):
 b=p.read_bytes(); return {'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def version(args): return subprocess.run(args,check=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT).stdout.splitlines()[0]
qemu_log=(out/'httpboot.qemu.log').read_text(errors='replace')
dhcp_log=(out/'dnsmasq.log').read_text(errors='replace')
rows=[json.loads(s) for s in (out/'http-access.jsonl').read_text().splitlines() if s]
size=uki.stat().st_size
wire_case=expected in ('malformed','oversized','truncated')
fetch=any(x.get('method')=='GET' and x.get('path','').split('?',1)[0]==route and x.get('status')==200 and x.get('bytes')==size and (not wire_case or x.get('bytes_sent')==x.get('content_length')==size) for x in rows)
head=any(x.get('method')=='HEAD' and x.get('path','').split('?',1)[0]==route and x.get('status')==200 and x.get('bytes')==size and (not wire_case or x.get('content_length')==size) for x in rows)
expected_marker=f'ozmaos-secureboot-selected-slot={slot}'
markers=[m for m in ['secureboot-state=1',expected_marker] if m in qemu_log]
secureboot_rejection=any(m in qemu_log for m in ['Security Violation','Access Denied'])
rejection_case=expected in ('firmware-reject','wrong-signer','unsigned')
malformed_case=expected=='malformed'
oversized_case=expected=='oversized'
truncated_case=expected=='truncated'
offline_case=expected == 'server-unavailable'
wrong_ca_case=expected == 'wrong-ca'
hostname_case=expected == 'wrong-hostname'
redirect_case=expected == 'wrong-redirect'
httpboot_client='vendor class: HTTPClient:' in dhcp_log
uri_advertised=('bootfile-name  '+f'{scheme}://192.0.2.1:{port}{route}') in dhcp_log
redirect_rows=[x for x in rows if x.get('path','').split('?',1)[0]=='/redirected.efi']
redirect_response=any(x.get('path','').split('?',1)[0]==route and x.get('status')==302 for x in rows)
redirect_fetch=any(x.get('method')=='GET' and x.get('path','').split('?',1)[0]=='/redirected.efi' and x.get('status')==200 and x.get('bytes')==size for x in rows)
probe_markers_ok=len(markers) in (0,2)
wire_rows=[x for x in rows if x.get('path','').split('?',1)[0]==route]
get_rows=[x for x in wire_rows if x.get('method')=='GET' and x.get('status')==200]
head_rows=[x for x in wire_rows if x.get('method')=='HEAD' and x.get('status')==200]
complete_wire_get=any(x.get('bytes_sent')==x.get('content_length') for x in get_rows)
oversized_head=any(x.get('content_length',0)>4294967295 for x in head_rows)
truncated_get=any(0 < x.get('bytes_sent',0) < x.get('content_length',0) for x in get_rows)
passed=rc==124 and ((offline_case and httpboot_client and uri_advertised and not fetch and not markers) or (wrong_ca_case and httpboot_client and uri_advertised and not rows and not markers) or (hostname_case and httpboot_client and uri_advertised and probe_markers_ok) or (redirect_case and httpboot_client and uri_advertised and redirect_response and probe_markers_ok) or (malformed_case and httpboot_client and uri_advertised and complete_wire_get and not markers) or (oversized_case and httpboot_client and uri_advertised and oversized_head and not get_rows and not markers) or (truncated_case and httpboot_client and uri_advertised and truncated_get and not markers) or (fetch and ((rejection_case and not markers and secureboot_rejection) or (not rejection_case and len(markers)==2))))
failures=[]
if rc!=124: failures.append(f'QEMU exited with status {rc}, expected observation timeout 124')
if not fetch and not offline_case and not wrong_ca_case and not hostname_case and not redirect_case and not malformed_case and not oversized_case and not truncated_case: failures.append('HTTP server observed no complete GET of the signed UKI')
if offline_case and (fetch or markers): failures.append('guest booted or a complete UKI fetch occurred despite the unavailable server')
if wrong_ca_case and rows: failures.append('HTTPS server received a request despite the untrusted firmware CA database')
if wrong_ca_case and (not httpboot_client or not uri_advertised): failures.append('firmware did not demonstrate an HTTP Boot DHCP request and advertised URI')
if hostname_case and (not httpboot_client or not uri_advertised): failures.append('firmware did not demonstrate an HTTP Boot DHCP request and advertised URI for the hostname probe')
if hostname_case and not probe_markers_ok: failures.append('guest emitted only a partial marker set during the hostname probe')
if redirect_case and (not httpboot_client or not uri_advertised): failures.append('firmware did not demonstrate an HTTP Boot DHCP request and advertised URI for the redirect probe')
if redirect_case and not redirect_response: failures.append('HTTP server did not observe the initial redirect response')
if redirect_case and not probe_markers_ok: failures.append('guest emitted only a partial marker set during the redirect probe')
if malformed_case and (not complete_wire_get or markers): failures.append('malformed response was not completely fetched or guest init emitted markers')
if oversized_case and (not oversized_head or get_rows or markers): failures.append('firmware did not stop after an oversized Content-Length HEAD response')
if truncated_case and (not truncated_get or markers): failures.append('truncated response was not observed or guest init emitted markers')
if wire_case and (not httpboot_client or not uri_advertised): failures.append('firmware did not demonstrate an HTTPClient DHCP request and advertised image URI')
if offline_case and not httpboot_client: failures.append('firmware did not issue an HTTPClient DHCP request; no UEFI HTTP Boot attempt was observed')
if offline_case and not uri_advertised: failures.append('DHCP did not advertise the HTTP Boot URL to an HTTPClient')
if rejection_case and not secureboot_rejection: failures.append('firmware log contains no Secure Boot rejection marker')
if rejection_case and markers: failures.append('guest init ran despite expected firmware rejection')
if not rejection_case and not offline_case and not wrong_ca_case and not hostname_case and not redirect_case and not wire_case and len(markers)!=2: failures.append('guest init did not emit both expected Secure Boot and selected-slot markers')
if 'PXE-E99' in qemu_log: failures.append('firmware selected PXEv4 and reported PXE-E99 while handling the HTTP URI as an NBP filename')
limitations=['This probe manually chooses a signed UKI image; it does not exercise production slot selection, network installation or update, rollback, recovery policy, persistent state, anti-rollback, production keys, or physical firmware qualification.']
if offline_case: limitations.insert(0,'This records the firmware failing closed while the HTTP server is unavailable; it does not exercise a guest offline policy, cached image, or local fallback.')
if wrong_ca_case: limitations.insert(0,'The server certificate did not verify with the supplied CA certificate. OVMF issued no HTTP request and started no guest, but emitted no explicit TLS policy reason; this cannot distinguish CA rejection from other firmware HTTPS failures.')
if hostname_case: limitations.insert(0,'The server certificate chains to the supplied test CA but its SAN does not match the advertised IP address. The observation records whether OVMF contacted the server or booted; absence of a request has no explicit TLS policy reason and cannot distinguish hostname rejection from other HTTPS failures.')
if redirect_case: limitations.insert(0,'The HTTPS server returned a cross-host redirect to a second certificate signed by the same local test CA. The report records whether OVMF contacted the target; this single development probe does not qualify general redirect policy or physical firmware.')
if malformed_case: limitations.insert(0,'The HTTP server delivered a complete small malformed EFI payload in place of the signed UKI. No guest marker was observed; this single QEMU observation does not define a production image-format policy.')
if oversized_case: limitations.insert(0,'The HTTP server declared a 4 GiB Content-Length for a much smaller signed UKI. OVMF received the oversized HEAD response but did not request the body or start a guest; no general firmware size limit or production policy is qualified.')
if truncated_case: limitations.insert(0,'The HTTP server declared the signed UKI size and closed the connection after sending a bounded prefix. This records an interrupted network transfer with no guest start; it does not qualify retry, cache or offline policy.')
if scheme == 'http': limitations.insert(0,'HTTP only; no HTTPS/TLS confidentiality or CA, hostname, or redirect enforcement claim.')
else: limitations.insert(0,'HTTPS was tested with a local test CA and IP SubjectAltName; this does not qualify public CA policy or physical firmware.')
r={'schema':'ozmaos-qemu-uefi-httpboot-report/1','result':'passed' if passed else 'blocked','evidence_level':('guest-tested' if passed and len(markers)==2 else ('firmware-observed' if passed and (offline_case or wrong_ca_case or hostname_case or redirect_case) else ('guest-tested' if passed else 'attempted'))),'expected_outcome':expected,'rejection_kind':('tampered' if expected=='firmware-reject' else ('wrong-signer' if expected=='wrong-signer' else ('wrong-ca' if wrong_ca_case else None))),'secureboot_rejection_observed':secureboot_rejection,'tamper_offset':int(tamper_offset) if tamper_offset else None,'claim':(f'OVMF received the HTTPS Boot URI for the signed UKI but made no HTTP request or guest start while the supplied firmware CA database did not trust the server certificate.' if wrong_ca_case and passed else (f'OVMF received the HTTPS Boot URI for the signed UKI with a CA-valid certificate whose IP SAN did not match the URI; server requests={len(rows)}, guest markers={markers}.' if hostname_case and passed else (f'OVMF received an HTTPS Boot URI and the server returned a cross-host 302 redirect to redirect.test; target requests={len(redirect_rows)}, target UKI fetched={redirect_fetch}, guest markers={markers}.' if redirect_case and passed else (f'OVMF issued an HTTPClient DHCP request and received the advertised URI over {scheme.upper()} Boot; with the HTTP server unavailable it did not fetch a UKI or start guest init.' if offline_case and passed else (f'OVMF fetched a test-signed UKI over {scheme.upper()} with no local disk attached; Secure Boot was enabled and guest init was observed.' if passed and not rejection_case else ((f'OVMF fetched a post-sign-tampered UKI over {scheme.upper()} and rejected it under Secure Boot before guest init.' if expected=='firmware-reject' else f'OVMF fetched a UKI signed by a fresh untrusted certificate over {scheme.upper()} and rejected it under Secure Boot before guest init.') if passed else f'No {scheme.upper()} Boot success claim: this run records the firmware/network behavior and why the guest did not boot.')))))),'failure_reasons':failures,'limitations':limitations,'source_revision':subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip(),'host':platform.platform(),'qemu_version':version([str(qemu),'--version']),'firmware':{'code':file(code),'vars_template':file(vars_),'test_certificate':file(cert)},'kernel':file(kernel),'uki':file(uki),'signed_uki':file(signed_copy),'runner_script':file(root/'scripts/qemu-httpboot-dev.sh'),'report_validator':file(root/'scripts/validate-qemu-httpboot-report.py'),'selected_slot':slot,'uki_source':os.environ['OZMA_HTTPBOOT_UKI_SOURCE'],'slot_input_artifacts':({name:file(Path(os.environ['OZMA_HTTPBOOT_SLOT_ARTIFACTS'])/(name+'.efi')) for name in ('A','B','recovery')} if os.environ['OZMA_HTTPBOOT_SLOT_ARTIFACTS'] else None),'network':{'mode':f'qemu-tap-dnsmasq-{scheme}','boot_url':f'{scheme}://192.0.2.1:{port}{route}','selected_slot':slot,'uki_route':route,'fetched_uki_sha256':next((x.get('sha256') for x in rows if x.get('method')=='GET' and x.get('path','').split('?',1)[0]==route and x.get('status')==200 and x.get('bytes')==size),None),'dhcp_option':'67 Bootfile-Name carrying a URI','http_boot_client_class':'HTTPClient','httpboot_client_observed':httpboot_client,'boot_uri_advertised':uri_advertised,'local_disk_attached':False,'pxe_boot_attempted':('>>Start PXE over IPv4.' in qemu_log),'tls_policy_probe':expected if hostname_case or redirect_case else None,'hostname_probe_server_requests_absent':hostname_case and not rows,'redirect_response_observed':redirect_response if redirect_case else None,'redirect_target_uri':f'https://redirect.test:{port}/redirected.efi' if redirect_case else None,'redirect_target_requested':bool(redirect_rows) if redirect_case else None},'guest_markers':markers,'qemu_exit_status':rc,'http_access_requests':rows,'redirect_target_requests':redirect_rows,'redirect_target_fetched':redirect_fetch,'qemu_log':file(out/'httpboot.qemu.log'),'http_access_log':file(out/'http-access.jsonl'),'dhcp_log':file(out/'dnsmasq.log'),'secureboot_local_log':file(out/'secureboot-local.log'),'http_server_log':file(out/'http-server.log'),'output_dir':str(out)}
if expected == 'unsigned':
    r['rejection_kind'] = 'unsigned'
    if passed:
        r['claim'] = f'OVMF fetched an unsigned UKI over {scheme.upper()} Boot and rejected it under Secure Boot before guest init.'
if wire_case:
    selected_rows=[x for x in rows if x.get('path','').split('?',1)[0]==route]
    selected_head=[x for x in selected_rows if x.get('method')=='HEAD']
    selected_get=[x for x in selected_rows if x.get('method')=='GET']
    r['wire_transfer']={'mode':expected,'source_signed_uki':file(Path(signed_copy)),'served_uki':file(Path(uki)),'request_methods':[x.get('method') for x in selected_rows],'head_content_lengths':[x.get('content_length') for x in selected_head],'get_content_lengths':[x.get('content_length') for x in selected_get],'get_bytes_sent':[x.get('bytes_sent') for x in selected_get],'complete_get_observed':complete_wire_get,'configured_oversized_content_length':WIRE_CONTENT_LENGTH if oversized_case else None,'configured_truncated_prefix_bytes':TRUNCATE_BYTES if truncated_case else None}
    r['evidence_level']='firmware-observed' if passed else 'attempted'
    r['network']['fetched_uki_sha256']=next((x.get('sha256') for x in selected_get if x.get('status')==200 and x.get('bytes_sent')==x.get('content_length')==size),None)
    if malformed_case:
        r['rejection_kind']='malformed-image'
        r['claim']=f'OVMF received a complete malformed UKI payload over {scheme.upper()} Boot and did not start guest init.' if passed else f'Malformed EFI payload probe did not establish rejection: {failures}.'
    elif oversized_case:
        r['claim']=f'OVMF received an oversized UKI Content-Length of {WIRE_CONTENT_LENGTH} in an HTTP Boot HEAD response and made no body request or guest start.' if passed else f'Oversized Content-Length probe did not establish fail-closed behavior over HTTP Boot: {failures}.'
    elif truncated_case:
        sent=sum(x.get('bytes_sent',0) for x in selected_get)
        declared=sum(x.get('content_length',0) for x in selected_get)
        r['claim']=f'OVMF received {sent} bytes of a truncated HTTP Boot UKI response declared as {declared} bytes; guest init did not run.' if passed else f'Truncated image probe did not establish fail-closed behavior over HTTP Boot: {failures}.'
if tls_cert: r['tls_server_certificate']=file(tls_cert)
if tls_cacerts: r['tls_firmware_ca_database']=file(tls_cacerts)
if tls_wrong_ca_cert: r['tls_untrusted_ca_certificate']=file(tls_wrong_ca_cert)
if tls_trusted_ca_cert: r['tls_trusted_ca_certificate']=file(tls_trusted_ca_cert)
if tls_redirect_cert: r['tls_redirect_server_certificate']=file(tls_redirect_cert)
if wrong_cert: r['wrong_signer_certificate']=file(wrong_cert)
(out/'httpboot-report.json').write_text(json.dumps(r,indent=2)+'\n')
PY
python3 "$ROOT/scripts/validate-qemu-httpboot-report.py" "$OUT/httpboot-report.json"
RESULT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"])' "$OUT/httpboot-report.json")"
if [[ "$RESULT" != passed ]]; then
  echo "result=blocked OVMF HTTP Boot probe; inspect retained report and logs"
  echo "report=$OUT/httpboot-report.json"
  exit 1
fi
echo "result=passed OVMF HTTP Boot development probe"
echo "report=$OUT/httpboot-report.json"
