#!/bin/sh
set -eu
cd "$(dirname "$0")"
app=../../apps/ozma-browser
feature=vault-trial
if [ "${1:-}" = service ] || [ "${1:-}" = session ]; then
  mode=$1
  feature=vault-service-trial
  stage=$(sh ../service/stage.sh)
  trap 'rm -rf "$stage"' EXIT
  set -- --ro-bind "$stage/usr/bin" /tmp/service
  if [ "$mode" = session ]; then
    cargo build --offline --locked --manifest-path ../host/Cargo.toml --bin session-service --target-dir target
    set -- "$@" --ro-bind "$PWD/target/debug/session-service" /tmp/session-service
  fi
else
  set --
fi
cargo build --manifest-path "$app/Cargo.toml" --features "$feature" --locked --offline --target-dir target
timeout 120s bwrap --unshare-net --ro-bind / / --dev /dev --proc /proc \
  --tmpfs /home --tmpfs /run --tmpfs /tmp --ro-bind "$PWD/target/debug/ozma-browser" /tmp/browser \
  --ro-bind "$PWD/fixture.py" /tmp/fixture.py --die-with-parent "$@" \
  --ro-bind "$PWD/browser_test.py" /tmp/browser_test.py --ro-bind "$PWD/$app/tests/xdriver.py" /tmp/xdriver.py \
  --clearenv --setenv PATH /usr/bin:/bin --setenv HOME /tmp \
  --setenv LIBGL_ALWAYS_SOFTWARE 1 --setenv NO_AT_BRIDGE 1 --setenv GIO_USE_VFS local \
  --setenv __EGL_VENDOR_LIBRARY_FILENAMES /usr/share/glvnd/egl_vendor.d/50_mesa.json \
  --chdir /tmp python3 -I /tmp/fixture.py
