#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo '== Preflight: formatting, digests, selectors =='
"$ROOT/scripts/preflight.sh"

echo '== Validate build-family declarations =='
python3 scripts/validate-build-family-matrix.py
python3 -m unittest scripts/test_validate_build_family_matrix.py -v

echo '== Validate threat-contract references =='
python3 scripts/validate-threat-contracts.py

echo '== Execute linked threat-contract Rust tests =='
python3 scripts/run-threat-contract-tests.py

echo '== Validate mesh Phase 0 contract map =='
python3 scripts/validate-mesh-phase0-contract-map.py

echo '== Execute linked mesh Phase 0 Rust tests =='
python3 scripts/run-mesh-phase0-contract-tests.py
python3 -m unittest scripts/test_run_mesh_phase0_contract_tests.py -v

echo '== Run mesh identity and lease model conformance =='
python3 scripts/run-mesh-lease-conformance.py
python3 -m unittest scripts/test_run_mesh_lease_conformance.py -v

echo '== Run mesh placement and workload-contract conformance =='
python3 scripts/run-mesh-placement-conformance.py
python3 -m unittest scripts/test_run_mesh_placement_conformance.py -v

echo '== Run shared schema, wire, and SDK ABI conformance =='
python3 -m unittest scripts/test_validate_sdk_wire_vectors.py -v
python3 scripts/run-schema-wire-conformance.py

echo '== Run SDK semantic conformance =='
python3 scripts/run-sdk-conformance.py
python3 -m unittest scripts/test_run_sdk_conformance.py -v

echo '== Build and exercise the Core Dashboard development client =='
./apps/core-dashboard-cli/test.sh

echo '== Run workload lifecycle model conformance =='
python3 scripts/run-workload-lifecycle-conformance.py
python3 -m unittest scripts/test_run_workload_lifecycle_conformance.py -v

echo '== Run image and recovery conformance =='
python3 scripts/run-image-recovery-conformance.py
python3 -m unittest scripts/test_run_image_recovery_conformance.py -v

echo '== Validate QEMU trial/fallback/recovery report schema =='
python3 -m unittest scripts/test_validate_qemu_bootcount_report.py -v
echo '== Validate QEMU cgroup v2 and P2 containment lifecycle report =='
python3 -m unittest scripts/test_validate_qemu_cgroup_v2_report.py -v

echo '== Validate provisional 2K kernel/module/helper payload manifest =='
python3 -m unittest scripts/test_kernel_payload_manifest.py -v
echo '== Validate closed provisional 2K module-load/ABI probe report =='
python3 -m unittest scripts/test_kernel_module_probe_report.py -v
echo '== Validate provisional 2K image/module report linkage =='
python3 -m unittest discover -s scripts -p 'test_kernel_image_module_link_report.py' -v
echo '== Validate provisional QUIC module linkage into signed UKI payloads =='
python3 -m unittest discover -s scripts -p 'test_qemu_kernel_quic_candidate_report.py' -v
python3 -m unittest discover -s scripts -p 'test_kernel_quic_image_link_report.py' -v

echo '== Validate pinned generation-management contract and handoff vector =='
python3 scripts/validate-generation-management-contract.py
python3 -m unittest docs/contracts/generation-management-draft-1/test_managed_handoff.py -v

echo '== Validate shared storage provider vectors =='
python3 scripts/validate-storage-vectors.py

echo '== Validate pinned FS0 storage record and capability contract =='
python3 scripts/validate-fs0-storage-contract.py

echo '== Run shared local storage conformance =='
python3 scripts/run-storage-conformance.py
python3 -m unittest scripts/test_run_storage_conformance.py -v

echo '== Run fixture-only Linux storage discovery conformance =='
python3 scripts/run-storage-discovery-conformance.py
python3 -m unittest scripts/test_run_storage_discovery_conformance.py -v

echo '== Run file-entry graph provider conformance =='
python3 scripts/run-file-entry-conformance.py

echo '== Run reference build 0D/0E focused local conformance =='
python3 scripts/run-reference-gates-0d-0e.py

echo '== Run reference build 1A-1E/2B focused local conformance =='
python3 scripts/run-reference-gates-1a-2b.py
python3 -m unittest scripts/test_run_reference_gates_1a_2b.py -v

echo '== Check standalone SQLite portability reference =='
python3 -m unittest discover -s providers -p 'test_sqlite_reference.py' -v

echo '== Run local joined reference-slice trace =='
python3 scripts/run-3b-local-joined-slice.py

echo '== Validate joined reference-slice evidence-join contract =='
python3 -m unittest scripts/test_run_3b_evidence_join.py -v

echo '== Validate joined settings guest-report evidence =='
python3 -m unittest scripts/test_validate_qemu_3b_joined_settings_report.py -v
three_b_report="${OZMA_3B_JOINED_SETTINGS_REPORT:-}"
if [[ -n "$three_b_report" ]]; then
  if [[ ! -f "$three_b_report" ]]; then
    echo "OZMA_3B_JOINED_SETTINGS_REPORT does not name a report file: $three_b_report" >&2
    exit 1
  fi
  python3 scripts/validate-qemu-3b-joined-settings-report.py \
    "$three_b_report"
fi

echo '== Validate synthetic 0D/0E/2B guest evidence report =='
python3 -m unittest scripts/test_validate_qemu_0d_0e_2b_guest_report.py -v
if [[ -f /tmp/ozmaos-0d-0e-2b-guest-final-2026-12-12/0d-0e-2b-guest-report.json ]]; then
  python3 scripts/validate-qemu-0d-0e-2b-guest-report.py \
    /tmp/ozmaos-0d-0e-2b-guest-final-2026-12-12/0d-0e-2b-guest-report.json
fi

echo '== Check deterministic development-image SPDX renderer =='
python3 scripts/test_render_dev_image_sbom.py
python3 scripts/test_validate_dev_elf_architecture.py

echo '== Validate QEMU development profile =='
python3 - core/ozmad/profiles/qemu-dev.json <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
profile = json.loads(path.read_text(encoding="utf-8"))
expected = {
    "profile_version": int,
    "profile_id": str,
    "architecture": str,
    "libc": str,
    "init": str,
    "kernel_qualification": str,
    "transport_qualification": str,
    "trusted_generation_key": (str, type(None)),
    "notes": str,
}
if not isinstance(profile, dict):
    raise SystemExit(f"{path}: expected a JSON object")
missing = expected.keys() - profile.keys()
extra = profile.keys() - expected.keys()
if missing or extra:
    raise SystemExit(f"{path}: missing keys={sorted(missing)}, unknown keys={sorted(extra)}")
for key, kind in expected.items():
    if type(profile[key]) not in (kind if isinstance(kind, tuple) else (kind,)):
        raise SystemExit(f"{path}: invalid type for {key}")
if profile["profile_version"] != 1:
    raise SystemExit(f"{path}: unsupported profile_version")
if profile["profile_id"] != "ozmaos-qemu-dev-x86_64":
    raise SystemExit(f"{path}: unexpected profile_id")
if profile["architecture"] != "x86_64" or profile["libc"] != "musl":
    raise SystemExit(f"{path}: expected the x86_64 musl development profile")
if profile["init"] != "ozmad":
    raise SystemExit(f"{path}: expected init=ozmad")
if profile["kernel_qualification"] != "development-only":
    raise SystemExit(f"{path}: QEMU profile must remain development-only")
if profile["transport_qualification"] != "none":
    raise SystemExit(f"{path}: QEMU profile must not claim transport qualification")
if profile["trusted_generation_key"] is not None:
    raise SystemExit(f"{path}: development profile must not pin a production key")
if not profile["notes"].strip():
    raise SystemExit(f"{path}: notes must explain this profile's limits")
print(f"{path}: valid development profile; no production security claim")
PY

echo '== Validate development capability manifest =='
python3 - core/ozmad/profiles/qemu-dev-capabilities.json <<'PY'
import json
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
manifest = json.loads(path.read_text(encoding="utf-8"))
if set(manifest) != {"manifest_version", "profile_id", "classification", "qualification", "capabilities"}:
    raise SystemExit(f"{path}: unexpected manifest fields")
if manifest["manifest_version"] != 1 or manifest["profile_id"] != "ozmaos-qemu-dev-x86_64":
    raise SystemExit(f"{path}: unsupported version or profile")
if manifest["classification"] != "development-only" or manifest["qualification"] != "none":
    raise SystemExit(f"{path}: development manifest must make no qualification claim")
statuses = {"supported", "supported_with_limits", "unsupported", "unknown"}
enforcement = {"hard", "best_effort", "observed_only", "simulated", "unsupported"}
evidence = {"model-tested", "guest-tested", "native-host-tested", "kernel-path-security-qualified", "physical-board-qualified"}
seen = set()
for item in manifest["capabilities"]:
    if set(item) != {"id", "status", "enforcement", "evidence", "limitations"}:
        raise SystemExit(f"{path}: invalid capability record fields")
    if not isinstance(item["id"], str) or not item["id"] or item["id"] in seen:
        raise SystemExit(f"{path}: empty or duplicate capability id")
    seen.add(item["id"])
    if item["status"] not in statuses or item["enforcement"] not in enforcement or item["evidence"] not in evidence:
        raise SystemExit(f"{path}: invalid status, enforcement, or evidence for {item['id']}")
    if not isinstance(item["limitations"], list) or not item["limitations"] or not all(isinstance(value, str) and value for value in item["limitations"]):
        raise SystemExit(f"{path}: every capability needs explicit limitations")
    if item["status"] == "unsupported" and item["enforcement"] != "unsupported":
        raise SystemExit(f"{path}: unsupported capability has a misleading enforcement claim")
print(f"{path}: valid development-only capability report ({len(seen)} entries)")
PY
python3 scripts/render-capability-manifest.py \
  core/ozmad/profiles/qemu-dev-capabilities.json \
  --check core/ozmad/profiles/qemu-dev-capabilities.json
python3 scripts/test_render_capability_manifest.py

echo '== Validate core-appliance development scaffold =='
python3 -m unittest scripts/test_core_appliance_image_report.py -v
python3 scripts/render-capability-manifest.py \
  core/ozmad/profiles/core-appliance-dev-capabilities.json \
  --check core/ozmad/profiles/core-appliance-dev-capabilities.json
python3 scripts/render-family-provenance.py \
  core/ozmad/profiles/core-appliance-dev.json \
  --check core/ozmad/profiles/core-appliance-dev-provenance.json
python3 -m unittest scripts/test_render_family_provenance.py -v

echo '== Validate Core Edge development family scaffold =='
python3 -m unittest scripts/test_core_edge_image_report.py -v
python3 scripts/render-capability-manifest.py \
  core/ozmad/profiles/core-edge-dev-capabilities.json \
  --check core/ozmad/profiles/core-edge-dev-capabilities.json
python3 scripts/render-core-edge-provenance.py \
  --check core/ozmad/profiles/core-edge-dev-provenance.json

echo '== Validate generic QEMU guest lifecycle probe =='
python3 scripts/render-capability-manifest.py \
  core/ozmad/profiles/core-hypervisor-dev-capabilities.json \
  --check core/ozmad/profiles/core-hypervisor-dev-capabilities.json
python3 -m unittest scripts/test_qemu_vm_lifecycle.py -v
python3 -m unittest scripts/test_validate_qemu_ozmad_guest_manager_report.py -v

echo '== Validate closed C ABI private-settings QEMU report =='
python3 -m unittest scripts/test_validate_cabi_private_settings_report.py -v

echo '== Validate project work ledger and deferred decisions =='
python3 -m unittest scripts/test_ledger_evidence_policy.py -v
python3 - docs/work-ledger.json docs/deferred-decisions.json <<'PY'
import json
import os
import pathlib
import sys
from scripts.ledger_evidence_policy import (
    hosted_source_matches,
    is_workspace_contained_evidence,
    may_skip_missing_absolute_evidence,
)

ledger_path, decisions_path = map(pathlib.Path, sys.argv[1:])
ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
decisions = json.loads(decisions_path.read_text(encoding="utf-8"))
if ledger.get("ledger_version") != 1 or decisions.get("register_version") != 1:
    raise SystemExit("unsupported ledger or decision register version")
if ledger.get("profile_id") != decisions.get("profile_id"):
    raise SystemExit("ledger and decision register profile mismatch")
entries = ledger.get("entries")
if not isinstance(entries, list) or not entries:
    raise SystemExit("work ledger must contain entries")
required_ids = {
    *(f"ref-{gate}" for gate in ["0a-sdk-contract", "0b-kernel-image-trust", "0c-generation-management", "0d-mapping-bootstrap", "0e-boot-integrity-evidence", "1a-status-profile", "1b-private-settings", "1c-exclusive-volume", "1d-disk-unlock", "1e-mode-transition", "2a-qemu-secureboot", "2n-uefi-https-boot", "2k-kernel-enabled-image", "2b-forced-kernel-session", "2c-windows-native-provider", "3a-trial-update-recovery", "3b-joined-reference-slice", "macos-native-provider"]),
    "shared-storage-promotion",
    *(f"fs{i}-{name}" for i, name in [(0,"sdk-baseline"),(1,"local-reference"),(2,"git-graph"),(3,"views-indexing"),(4,"recoverability"),(5,"additional-providers"),(6,"access-cache-lifecycle"),(7,"concurrent-collaboration"),(8,"data-graph-portability"),(9,"http-items-search"),(10,"workspace-graph-providers"),(11,"document-ir"),(12,"media-graph-bindings"),(13,"live-relationship-continuity")]),
    "fs7a-native-editor-open",
    *(f"mesh-phase-{i}-{name}" for i, name in [(0,"contracts"),(1,"recoverable-core"),(2,"capable-host"),(3,"workloads-sdk"),(4,"qualified-families"),(5,"federated-placement")]),
    "mesh-enrollment-replay-journal", "mesh-native-membership-authority", "mesh-resource-graph-and-leases", "mesh-workload-contract", "mesh-prefab-image-pipeline",
    "sdk-schema-and-error-contracts", "sdk-unprivileged-fake-broker-suite", "sdk-native-host-adapters", "sdk-ozma-discovery-admission", "sdk-c-abi-language-bindings", "sdk-build-family-contract-qualification",
    *(f"conformance-{name}" for name in ["schema-wire", "mesh", "leases", "workload-lifecycle", "storage", "sdk", "image-recovery", "profile-hardware"]),
    *(f"family-{name}" for name in ["core-qemu", "core-appliance", "core-edge", "core-hypervisor", "core-desktop", "host-windows", "host-macos", "core-tv", "core-dashboard", "vendor-agent", "core-developer"]),
}
actual_ids = {item.get("id") for item in entries if isinstance(item, dict)}
missing_ids = required_ids - actual_ids
if missing_ids:
    raise SystemExit(f"work ledger omits named plan gates: {sorted(missing_ids)}")
known = set()
allowed_status = {"ready", "in_progress", "blocked", "passed"}
allowed_evidence = {"none", "locally-validated", "model-tested", "qemu-tested", "joined-development-tested", "host-tested", "cross-target-compiled", "guest-tested", "native-host-tested", "hardware-tested", "qualified", "kernel-path-security-qualified", "physical-board-qualified"}
ci_mode = os.environ.get("CI", "").lower() in {"true", "1", "yes"}
missing_host_local_evidence = 0
for item in entries:
    required = {"id", "stage", "owner", "status", "evidence", "prerequisites", "evidence_paths", "limitations"}
    if set(item) != required:
        raise SystemExit(f"invalid ledger fields for {item.get('id', '<unknown>')}")
    if not isinstance(item["id"], str) or not item["id"] or item["id"] in known:
        raise SystemExit("empty or duplicate ledger id")
    if item["status"] not in allowed_status or item["evidence"] not in allowed_evidence:
        raise SystemExit(f"invalid status/evidence for {item['id']}")
    if not isinstance(item["stage"], int) or item["stage"] < 0 or not item["owner"]:
        raise SystemExit(f"invalid stage/owner for {item['id']}")
    if not item["limitations"] or not all(isinstance(value, str) and value for value in item["limitations"]):
        raise SystemExit(f"limitations required for {item['id']}")
    if not item["evidence_paths"]:
        raise SystemExit(f"missing evidence paths for {item['id']}")
    for evidence_path in item["evidence_paths"]:
        candidate = pathlib.Path(evidence_path)
        if not candidate.is_absolute() and not is_workspace_contained_evidence(candidate, pathlib.Path.cwd()):
            raise SystemExit(f"evidence path escapes workspace for {item['id']}: {evidence_path}")
        if candidate.exists():
            continue
        if hosted_source_matches(item['id'], candidate, os.environ.get('OZMA_O1_LEDGER_SOURCE'), ci_mode=ci_mode):
            print(f"{item['id']}: verified pinned controller test source (no execution claim)")
            continue
        # Absolute report paths point to retained host-local evidence. A clean
        # hosted runner cannot possess another machine's /tmp artifacts; its
        # QEMU jobs validate fresh reports separately. Keep local checks strict
        # and require every workspace-relative path in all environments.
        if may_skip_missing_absolute_evidence(candidate, ci_mode=ci_mode):
            missing_host_local_evidence += 1
            continue
        raise SystemExit(f"missing evidence path for {item['id']}: {evidence_path}")
    known.add(item["id"])
for item in entries:
    missing = set(item["prerequisites"]) - known
    if missing:
        raise SystemExit(f"unknown prerequisites for {item['id']}: {sorted(missing)}")
by_id = {item["id"]: item for item in entries}
visiting = set()
visited = set()
def visit(item_id):
    if item_id in visiting:
        raise SystemExit(f"cyclic work ledger dependency at {item_id}")
    if item_id in visited:
        return
    visiting.add(item_id)
    for prerequisite in by_id[item_id]["prerequisites"]:
        visit(prerequisite)
    visiting.remove(item_id)
    visited.add(item_id)
for item_id in by_id:
    visit(item_id)
decisions_list = decisions.get("decisions")
if not isinstance(decisions_list, list) or not decisions_list:
    raise SystemExit("deferred decision register must contain decisions")
decision_ids = set()
for item in decisions_list:
    if set(item) != {"id", "status", "decision_needed_for", "development_assumption"}:
        raise SystemExit("invalid deferred decision fields")
    if item["id"] in decision_ids or item["status"] != "deferred" or not item["decision_needed_for"] or not item["development_assumption"]:
        raise SystemExit(f"invalid deferred decision {item['id']}")
    decision_ids.add(item["id"])
print(f"{ledger_path}: valid ({len(entries)} work items); {decisions_path}: valid ({len(decision_ids)} deferred decisions)")
if ci_mode and missing_host_local_evidence:
    print(f"CI note: {missing_host_local_evidence} absolute host-local evidence paths are not present in this checkout; fresh CI QEMU jobs validate their own reports")
PY

echo '== Check shell script syntax =='
for script in scripts/*.sh; do
  bash -n "$script"
done

echo '== Check Rust formatting =='
cargo fmt --all -- --check

echo '== Run workspace tests =='
# Some runtime tests fork children that intentionally wait before exec. The
# child temporarily inherits CLOEXEC flock descriptors, which can keep a
# separate test's journal lock alive after the parent drops it. Serialize the
# in-process Rust tests to avoid that fixture-level cross-test interference.
cargo test --workspace -- --test-threads=1

echo '== Run workspace Clippy =='
cargo clippy --workspace --all-targets -- -D warnings

echo '== Build workspace release binaries =='
cargo build --workspace --release

echo '== Check optional SQLite provider on the host (not the musl Core profile) =='
cargo test -p ozmad --features sqlite-provider sqlite_item_store -- --test-threads=1
cargo test -p ozmad --features sqlite-provider sqlite_item_provider -- --test-threads=1
cargo test -p ozmad --features sqlite-provider ozmafs_provider_config -- --test-threads=1
cargo clippy -p ozmad --features sqlite-provider --all-targets -- -D warnings
cargo check -p ozmad --bin ozmad --features sqlite-provider

check_musl="${OZMA_CHECK_MUSL:-auto}"
if [[ "$check_musl" == "1" || "$check_musl" == "true" ]]; then
  command -v musl-gcc >/dev/null || {
    echo 'OZMA_CHECK_MUSL is enabled, but musl-gcc is unavailable (install musl-tools).' >&2
    exit 2
  }
  rustup target list --installed | grep -qx 'x86_64-unknown-linux-musl' || {
    echo 'OZMA_CHECK_MUSL is enabled, but x86_64-unknown-linux-musl is not installed.' >&2
    exit 2
  }
  echo '== Build musl Core release =='
  cargo build -p ozmad --release --target x86_64-unknown-linux-musl
  echo '== Build feature-gated development guest helper (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin private-settings-qemu-smoke
  echo '== Build feature-gated cgroup v2 guest probe (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin cgroup-v2-qemu-smoke
  echo '== Build signed update selector guest helper (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin update-selector-qemu-smoke
  echo '== Build runtime app broker E2E guest application (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin qemu-runtime-app-broker-e2e
  echo '== Build admitted workload QEMU app (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin qemu-runtime-admitted-workload-e2e
  echo '== Build joined 3B settings guest app (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin qemu-3b-joined-settings-e2e
  echo '== Build synthetic 0D/0E/2B guest probe (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin qemu-0d-0e-2b-guest-e2e
  echo '== Build QEMU guest manager smoke (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin qemu-guest-manager-smoke
  echo '== Build Supervisor VM workload smoke (not executed) =='
  RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
    --target x86_64-unknown-linux-musl --features qemu-smoke \
    --bin qemu-supervisor-vm-workload-smoke
elif [[ "$check_musl" == "auto" ]]; then
  if command -v musl-gcc >/dev/null && rustup target list --installed | grep -qx 'x86_64-unknown-linux-musl'; then
    echo '== Build musl Core release =='
    cargo build -p ozmad --release --target x86_64-unknown-linux-musl
    echo '== Build feature-gated development guest helper (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin private-settings-qemu-smoke
    echo '== Build feature-gated cgroup v2 guest probe (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin cgroup-v2-qemu-smoke
    echo '== Build signed update selector guest helper (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin update-selector-qemu-smoke
    echo '== Build runtime app broker E2E guest application (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin qemu-runtime-app-broker-e2e
    echo '== Build admitted workload QEMU app (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin qemu-runtime-admitted-workload-e2e
    echo '== Build joined 3B settings guest app (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin qemu-3b-joined-settings-e2e
    echo '== Build synthetic 0D/0E/2B guest probe (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin qemu-0d-0e-2b-guest-e2e
    echo '== Build QEMU guest manager smoke (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin qemu-guest-manager-smoke
    echo '== Build Supervisor VM workload smoke (not executed) =='
    RUSTFLAGS='-C target-feature=+crt-static' cargo build -p ozmad --release \
      --target x86_64-unknown-linux-musl --features qemu-smoke \
      --bin qemu-supervisor-vm-workload-smoke
  else
    echo '== Skip musl build (set OZMA_CHECK_MUSL=1 in a provisioned environment) =='
  fi
elif [[ "$check_musl" != "0" && "$check_musl" != "false" ]]; then
  echo 'OZMA_CHECK_MUSL must be auto, 1, or 0.' >&2
  exit 2
fi

echo 'result=passed local Rust and profile checks'
