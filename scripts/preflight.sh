#!/usr/bin/env bash
# Fast pre-push checks for the failure classes that repeatedly broke CI.
#
# Run this before every push. `scripts/check.sh` runs it first, then does the
# full build, test, Clippy, and QEMU evidence checks.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo '== preflight: formatting =='
cargo fmt --all -- --check

echo '== preflight: pinned normative digests =='
python3 scripts/refresh-pinned-digests.py --check

echo '== preflight: contract references and digests =='
python3 scripts/validate-threat-contracts.py
python3 scripts/validate-mesh-phase0-contract-map.py
python3 scripts/validate-build-family-matrix.py
python3 scripts/check_dashboard_manifest_source.py >/dev/null
python3 scripts/test_qemu_app_admission_fixture.py

if [[ "${OZMA_PREFLIGHT_SKIP_SELECTORS:-0}" != "1" ]]; then
  echo '== preflight: selector suites (zero-match is a failure) =='
  python3 scripts/run-threat-contract-tests.py
  python3 scripts/run-mesh-phase0-contract-tests.py
fi

echo '== preflight: whitespace =='
git diff --check

echo 'preflight=passed'
