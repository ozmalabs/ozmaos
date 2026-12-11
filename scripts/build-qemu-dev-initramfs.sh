#!/usr/bin/env bash
set -euo pipefail
umask 022

# Build a reproducible development-only initramfs around prebuilt static
# binaries. This packages inputs; it does not boot or qualify an image.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$#" -ne 4 ]]; then
  cat >&2 <<'USAGE'
Usage: scripts/build-qemu-dev-initramfs.sh PROVISIONAL_KERNEL STATIC_OZMAD STATIC_BUSYBOX OUTPUT_DIR

The kernel must be explicitly selected by the caller and is recorded as a
provisional development input. No production trust or image qualification is
implied.
USAGE
  exit 2
fi

KERNEL="$(realpath "$1")"
OZMAD="$(realpath "$2")"
BUSYBOX="$(realpath "$3")"
OUT="$(realpath -m "$4")"

for input in "$KERNEL" "$OZMAD" "$BUSYBOX"; do
  [[ -f "$input" && -r "$input" ]] || { echo "input is not a readable file: $input" >&2; exit 2; }
done
for tool in cpio gzip readelf sha256sum python3 find sort touch install realpath mktemp \
  mkdir chmod ln cat head grep; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done
cpio --version | head -n 1 | grep -Fq 'GNU cpio' || {
  echo 'GNU cpio is required for normalized reproducible archive metadata.' >&2
  exit 2
}

for binary in "$OZMAD" "$BUSYBOX"; do
  if readelf -l "$binary" 2>/dev/null | grep -q INTERP; then
    echo "expected a statically linked binary: $binary" >&2
    exit 2
  fi
done
python3 "$ROOT/scripts/validate-dev-elf-architecture.py" \
  "$ROOT/core/ozmad/profiles/qemu-dev.json" "$OZMAD" "$BUSYBOX"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ROOTFS="$(mktemp -d "${TMPDIR:-/tmp}/ozmaos-initramfs-root.XXXXXX")"
trap 'rm -rf "$ROOTFS"' EXIT

mkdir -p "$ROOTFS"/{bin,dev,etc,proc,sys,run,tmp,var/lib/ozma}
install -m 0755 "$OZMAD" "$ROOTFS/bin/ozmad"
install -m 0755 "$BUSYBOX" "$ROOTFS/bin/busybox"
for app in sh mount mkdir sleep; do
  ln -s busybox "$ROOTFS/bin/$app"
done
cat > "$ROOTFS/etc/passwd" <<'PASSWD'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/bin/sh
PASSWD
cat > "$ROOTFS/etc/group" <<'GROUP'
root:x:0:
nobody:x:65534:
GROUP
chmod 0644 "$ROOTFS/etc/passwd" "$ROOTFS/etc/group"
cat > "$ROOTFS/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /sys/fs/cgroup /var/lib/ozma
echo 'ozmaos-dev-initramfs: starting ozmad (development image)'
exec /bin/ozmad
INIT
chmod 0755 "$ROOTFS/init"
find "$ROOTFS" -type d -exec chmod 0755 {} +
chmod 1777 "$ROOTFS/tmp"
# --reproducible normalizes archive identity fields, while normalizing source
# mtimes here removes the remaining host clock input (including directory
# mtimes, which change when entries are created).
find "$ROOTFS" -exec touch -h -d '@0' {} +

# GNU cpio's reproducible mode normalizes mtime and device metadata. Explicit
# root ownership and a stable bytewise path order make the archive independent
# of the host user, creation time, and directory enumeration order.
(
  cd "$ROOTFS"
  find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc \
    --reproducible --owner=0:0 > "$OUT/initramfs.cpio"
)
gzip --no-name --best --stdout "$OUT/initramfs.cpio" > "$OUT/initramfs.cpio.gz"

python3 - "$ROOT" "$KERNEL" "$OZMAD" "$BUSYBOX" "$OUT" "$0" <<'PY'
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

root, kernel_arg, ozmad_arg, busybox_arg, output_arg, script_arg = map(pathlib.Path, sys.argv[1:])
root = root.resolve()
output = output_arg.resolve()

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

source_paths = [root / "Cargo.toml", root / "Cargo.lock", root / "core/ozmad/Cargo.toml",
                root / "core/ozmad/profiles/qemu-dev.json",
                root / "core/ozmad/profiles/qemu-dev-capabilities.json",
                root / "scripts/build-qemu-dev-initramfs.sh",
                root / "scripts/validate-dev-elf-architecture.py",
                root / "scripts/qemu-dev-initramfs-smoke.sh",
                root / "scripts/render-dev-image-sbom.py"]
source_paths.extend(sorted((root / "core/ozmad/src").rglob("*.rs")))
source_paths = sorted(set(source_paths), key=lambda path: path.relative_to(root).as_posix())
source_tree = hashlib.sha256()
source_files = []
for path in source_paths:
    relative = path.relative_to(root).as_posix()
    file_hash = digest(path)
    source_tree.update(relative.encode("utf-8") + b"\0" + bytes.fromhex(file_hash) + b"\n")
    source_files.append({"path": relative, "sha256": file_hash})

def command_output(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout.strip()

def tool_record(command, version_args):
    executable_path = shutil.which(command)
    if executable_path is None:
        raise SystemExit(f"missing tool executable in manifest: {command}")
    executable = pathlib.Path(executable_path).resolve()
    return {"path": str(executable), "sha256": digest(executable), "version": command_output(str(executable), *version_args).splitlines()[0]}

git_revision = command_output("git", "-C", str(root), "rev-parse", "HEAD")
git_dirty = bool(command_output("git", "-C", str(root), "status", "--porcelain"))
outputs = {}
for name in ("initramfs.cpio", "initramfs.cpio.gz"):
    path = output / name
    outputs[name] = {"size_bytes": path.stat().st_size, "sha256": digest(path)}

manifest = {
    "manifest_version": 1,
    "classification": "development-only",
    "qualification": "none",
    "source": {
        "git_revision": git_revision,
        "worktree_dirty": git_dirty,
        "tree_sha256": source_tree.hexdigest(),
        "files": source_files,
    },
    "tools": {
        "cpio": tool_record("cpio", ["--version"]),
        "gzip": tool_record("gzip", ["--version"]),
        "find": tool_record("find", ["--version"]),
        "sort": tool_record("sort", ["--version"]),
        "touch": tool_record("touch", ["--version"]),
        "install": tool_record("install", ["--version"]),
        "realpath": tool_record("realpath", ["--version"]),
        "mktemp": tool_record("mktemp", ["--version"]),
        "sha256sum": tool_record("sha256sum", ["--version"]),
        "mkdir": tool_record("mkdir", ["--version"]),
        "chmod": tool_record("chmod", ["--version"]),
        "ln": tool_record("ln", ["--version"]),
        "cat": tool_record("cat", ["--version"]),
        "head": tool_record("head", ["--version"]),
        "grep": tool_record("grep", ["--version"]),
        "readelf": tool_record("readelf", ["--version"]),
        "bash": tool_record("bash", ["--version"]),
        "python": {**tool_record("python3", ["--version"]), "version": sys.version.split()[0]},
    },
    "inputs": {
        "kernel": {"path": str(kernel_arg), "classification": "provisional-development-input",
                   "sha256": digest(kernel_arg), "size_bytes": kernel_arg.stat().st_size},
        "ozmad": {"path": str(ozmad_arg), "sha256": digest(ozmad_arg), "size_bytes": ozmad_arg.stat().st_size},
        "busybox": {"path": str(busybox_arg), "sha256": digest(busybox_arg), "size_bytes": busybox_arg.stat().st_size},
    },
    "outputs": outputs,
}
(output / "provenance.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
print(f"initramfs_sha256={outputs['initramfs.cpio.gz']['sha256']}")
print(f"provenance_sha256={digest(output / 'provenance.json')}")
print(f"output_dir={output}")
print("classification=development-only qualification=none")
PY

python3 "$ROOT/scripts/render-dev-image-sbom.py" \
  "$OUT/provenance.json" "$OUT/ozmaos-dev-initramfs.spdx.json"
