#!/bin/sh
# Host checks are separate from the OzmaOS Core cross-build.
set -eu
cd "$(dirname "$0")"
python3 -B plan/check.py
python3 -B plan/test_wave2.py
python3 -B plan/activation.py
python3 -B plan/test_native_home.py
python3 -B scaling/test_scale.py
python3 -B renderer-study/run.py
for study in cache-study attribution wayland guest; do
    (cd "$study" && python3 -B -m unittest)
done
python3 -B limits/test_run.py
python3 -B costs/test_diagnose.py
python3 -B plan/verify_wave3.py
python3 -B comparison/test_control.py
python3 -B comparison/repeat/test_repeat.py
python3 -B churn/test_trial.py
(cd teardown && python3 -B -m unittest)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
browser="$CARGO_TARGET_DIR/release/ozma-browser"
"$browser" --self-test
if WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=0 DISPLAY='' WAYLAND_DISPLAY='' "$browser" --native-start 2>&1 | grep -q 'Remove the WebKit sandbox override'; then
    echo 'Sandbox override refused'
else
    echo 'Sandbox override guard missing' >&2
    exit 1
fi
sh packaging/test.sh
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
rustc --edition=2021 --test admission/display_model.rs -o "$root/display-model"
"$root/display-model"
DESTDIR="$root/stage" sh packaging/stage.sh "$browser"
cmp "$browser" "$root/stage/usr/bin/ozma-browser"
"$root/stage/usr/bin/ozma-browser" --self-test
