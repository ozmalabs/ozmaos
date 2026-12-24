#!/bin/sh
set -eu
cd "$(dirname "$0")"
cargo build --locked --offline --target-dir target
exec timeout 45s bwrap --unshare-net --ro-bind / / --dev /dev --proc /proc \
  --tmpfs /home --tmpfs /run --tmpfs /tmp --ro-bind "$PWD/target/debug/vault-webkit-trial" /tmp/trial \
  --ro-bind "$PWD/fixture.py" /tmp/fixture.py --die-with-parent \
  --clearenv --setenv PATH /usr/bin:/bin --setenv HOME /tmp \
  --setenv LIBGL_ALWAYS_SOFTWARE 1 --setenv NO_AT_BRIDGE 1 --setenv GIO_USE_VFS local \
  --setenv __EGL_VENDOR_LIBRARY_FILENAMES /usr/share/glvnd/egl_vendor.d/50_mesa.json \
  --chdir /tmp python3 -I /tmp/fixture.py
