#!/usr/bin/env python3
"""Validate development QEMU 3B joined settings evidence and its initrd policy."""

import hashlib
import json
import pathlib
import sys


def fail(message: str) -> None:
    raise SystemExit(f"invalid 3B joined settings report: {message}")


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cpio_entries(path: pathlib.Path) -> dict[str, tuple[int, int, bytes]]:
    data = path.read_bytes()
    offset = 0
    entries = {}
    while offset + 110 <= len(data):
        header = data[offset : offset + 110]
        if header[:6] not in (b"070701", b"070702"):
            fail(f"{path.name} has invalid newc header at {offset}")
        fields = [int(header[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
        mode, uid, filesize, namesize = fields[1], fields[2], fields[6], fields[11]
        offset += 110
        name = data[offset : offset + namesize - 1].decode("utf-8")
        offset = (offset + namesize + 3) & ~3
        content = data[offset : offset + filesize]
        offset = (offset + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name.removeprefix("./")] = (uid, mode & 0o7777, content)
    return entries


def check_record(base: pathlib.Path, record: dict, label: str) -> pathlib.Path:
    path = (base / record["path"]).resolve()
    if not path.is_file():
        fail(f"missing {label}: {path}")
    if path.stat().st_size != record.get("size_bytes") or digest(path) != record.get("sha256"):
        fail(f"hash/size mismatch for {label}")
    return path


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate-qemu-3b-joined-settings-report.py REPORT.json")
    report_path = pathlib.Path(sys.argv[1]).resolve()
    report = json.loads(report_path.read_text())
    version = report.get("report_version")
    if version not in (1, 2) or report.get("result") != "passed":
        fail("unsupported report version or non-passing result")
    base = report_path.parent
    for name, record in report.get("artifacts", {}).items():
        check_record(base, record, f"artifact {name}")
    runner_record = report.get("source", {}).get("runner", {})
    check_record(base, runner_record, "staged runner")
    policy_record = report.get("inputs", {}).get("settings_continuity_core_policy")
    if not isinstance(policy_record, dict):
        fail("Core settings continuity policy is not recorded")
    policy_path = check_record(base, policy_record, "Core settings continuity policy")
    try:
        policy = json.loads(policy_path.read_text())
    except (OSError, json.JSONDecodeError) as error:
        fail(f"invalid Core policy input: {error}")
    if policy != {"format": 1, "settings_instance_continuity": True}:
        fail("Core policy input does not explicitly enable continuity")
    if policy_record.get("guest_owner_uid") != 0 or policy_record.get("guest_mode") != "0600":
        fail("Core policy guest ownership/mode metadata missing")
    if version >= 2:
        trust_record = report.get("inputs", {}).get("core_generation_trust_policy")
        if not isinstance(trust_record, dict):
            fail("root Core generation trust policy is not recorded")
        trust_path = check_record(base, trust_record, "root Core generation trust policy")
        if trust_record.get("guest_owner_uid") != 0 or trust_record.get("guest_mode") != "0600":
            fail("root Core generation trust policy guest ownership/mode metadata missing")
        try:
            trust_policy = json.loads(trust_path.read_text())
        except (OSError, json.JSONDecodeError) as error:
            fail(f"invalid root Core generation trust policy: {error}")
        if (
            not isinstance(trust_policy, dict)
            or trust_policy.get("format") != 1
            or trust_policy.get("algorithm") not in ("ml-dsa-65-v1", "ed25519-v1")
            or not isinstance(trust_policy.get("key_id"), str)
            or not trust_policy["key_id"]
            or not isinstance(trust_policy.get("public_key_hex"), str)
        ):
            fail("root Core generation trust policy contents are malformed")
        try:
            bytes.fromhex(trust_policy["public_key_hex"])
        except ValueError:
            fail("root Core generation trust policy public key is not hexadecimal")
    status_record = report.get("inputs", {}).get("status_profile")
    if not isinstance(status_record, dict):
        fail("synthetic status profile is not recorded")
    status_path = check_record(base, status_record, "synthetic status profile")
    if json.loads(status_path.read_text()).get("max_age_ms") != 300000:
        fail("synthetic status profile freshness bound changed")
    status_provider = report.get("inputs", {}).get("status_provider")
    if not isinstance(status_provider, dict) or any(
        status_provider.get(key) != value
        for key, value in {
            "classification": "simulated-development",
            "transport": "none",
            "qualification": "none",
        }.items()
    ):
        fail("status provider is not explicitly classified as simulated development")
    observation = status_provider.get("runtime_observation")
    if observation != {
        "log_artifact": "rollback.qemu.log",
        "marker": "ozmad-broker: status_provider_classification=",
        "value": "simulated-development",
    }:
        fail("runtime status provider classification observation is missing")
    disabled_record = report.get("inputs", {}).get("settings_continuity_disabled_policy")
    if not isinstance(disabled_record, dict):
        fail("disabled Core settings continuity policy is not recorded")
    disabled_path = check_record(base, disabled_record, "disabled Core settings continuity policy")
    if json.loads(disabled_path.read_text()) != {"format": 1, "settings_instance_continuity": False}:
        fail("disabled Core policy does not explicitly disable continuity")
    if disabled_record.get("guest_owner_uid") != 0 or disabled_record.get("guest_mode") != "0600":
        fail("disabled Core policy guest ownership/mode metadata missing")
    initrd_policies = {
        "A-active.initrd": policy_path,
        "B-trial-write.initrd": policy_path,
        "recovery-verify.initrd": policy_path,
        "different-different-instance.initrd": policy_path,
        "disabled-continuity-disabled.initrd": disabled_path,
    }
    for initrd_name, expected_policy_path in initrd_policies.items():
        initrd_record = report["artifacts"][initrd_name]
        entries = cpio_entries(check_record(base, initrd_record, initrd_name))
        directory = entries.get("etc/ozma")
        embedded = entries.get("etc/ozma/settings-continuity-policy.json")
        if directory is None or directory[0] != 0 or directory[1] & 0o777 != 0o755:
            fail(f"{initrd_name} lacks a root-owned safe /etc/ozma directory")
        if embedded is None or embedded[0] != 0 or embedded[1] & 0o777 != 0o600:
            fail(f"{initrd_name} lacks a root-owned mode-0600 Core policy")
        if embedded[2] != expected_policy_path.read_bytes():
            fail(f"{initrd_name} Core policy differs from recorded policy")
        if version >= 2:
            trust_entry = entries.get("etc/ozma/core-generation-trust.json")
            if (
                trust_entry is None
                or trust_entry[0] != 0
                or trust_entry[1] & 0o777 != 0o600
                or trust_entry[2] != trust_path.read_bytes()
            ):
                fail(f"{initrd_name} lacks the recorded root-owned mode-0600 generation trust policy")
    expected_instances = {
        "apps-A.json": "org.ozmaos.qemu.3b-joined-settings.instance",
        "apps-B.json": "org.ozmaos.qemu.3b-joined-settings.instance",
        "apps-recovery.json": "org.ozmaos.qemu.3b-joined-settings.instance",
        "apps-different.json": "org.ozmaos.qemu.3b-joined-settings.instance-different",
        "apps-disabled.json": "org.ozmaos.qemu.3b-joined-settings.instance",
    }
    for catalog_name, expected_instance in expected_instances.items():
        catalog = json.loads(check_record(base, report["artifacts"][catalog_name], catalog_name).read_text())
        app = next((app for app in catalog.get("apps", []) if app.get("app_id") == "org.ozmaos.qemu.3b-joined-settings"), None)
        if app is None or app.get("app_instance") != expected_instance or app.get("settings", {}).get("instance_continuity_authorized") is not True:
            fail(f"{catalog_name} lacks the per-app continuity authorization")
    phases = report.get("phase_results", [])
    expected = [
        ("seed.qemu.log", "3b-app-result=seeded-r1"),
        ("trial1.qemu.log", "3b-app-result=trial-request-sent-reply-not-read"),
        ("trial1.qemu.log", "bootcount-oneshot-consumed=yes"),
        ("rollback.qemu.log", "3b-app-result=fallback-replay-read-generation-ok"),
        ("recovery.qemu.log", "3b-app-result=recovery-value-ok"),
        ("different-instance.qemu.log", "3b-app-result=different-instance-replay-outcome-uncertain"),
        ("continuity-disabled.qemu.log", "3b-app-result=continuity-disabled-replay-outcome-uncertain"),
    ]
    if len(phases) != 6 or any(phase.get("result") != "passed" for phase in phases):
        fail("all six guest phase results are not marked passed")
    for log_name, marker in expected:
        record = report["artifacts"].get(log_name)
        if not isinstance(record, dict):
            fail(f"missing log artifact {log_name}")
        log = check_record(base, record, log_name).read_text(errors="replace")
        if marker not in log or "3b-app-failed=" in log or "3b-app-timeout" in log:
            fail(f"guest marker missing or failure recorded in {log_name}")
        if sum(
            line.startswith("3b-status-profile-refreshed-ms=")
            for line in log.splitlines()
            if not line.startswith("+")
        ) != 1:
            fail(f"synthetic status profile was not refreshed exactly once in {log_name}")
    # The seed helper initializes UpdateTransaction; on counted B fallback the
    # Supervisor applies and reopens the signed test outcome. Require these
    # markers in their actual phases so a separate selector-helper run cannot
    # masquerade as a joined app boot.
    update_markers = {
        "seed.qemu.log": "update-selector-trial=selected journal-revision=2 entry=ozma-b+1-0.efi",
        "seed.qemu.log#oneshot": "update-selector-oneshot=selected entry=ozma-b*.efi",
        "rollback.qemu.log": "ozmad-update-transaction-fallback=applied-and-reopened active=active-A",
        "rollback.qemu.log#fallback": "3b-counted-trial-fallback-detected=yes",
    }
    for key, marker in update_markers.items():
        log_name = key.split("#", 1)[0]
        log = check_record(base, report["artifacts"][log_name], log_name).read_text(errors="replace")
        # Init scripts use `set -x`, so the shell's `+ echo marker` trace is
        # not a second lifecycle event. Count only emitted guest log lines.
        emitted_lines = [line for line in log.splitlines() if not line.startswith("+")]
        if sum(marker in line for line in emitted_lines) != 1:
            fail(f"UpdateTransaction lifecycle marker missing or duplicated in {log_name}")
    correlation = report.get("fallback_boot_claim")
    if correlation != {
        "log_artifact": "rollback.qemu.log",
        "log_marker": "3b-fallback-boot-claim=",
        "active_generation": "active-A",
        "activation_transition": "activation-A-B-test",
        "rollback_transition": "rollback-B-A-test",
        "rollback_receipt": "qemu-3b-fallback-A-after-B",
        "qualification": "test-signed-model-only",
    }:
        fail("fallback appraisal/claim correlation metadata differs")
    rollback_log = check_record(base, report["artifacts"]["rollback.qemu.log"], "rollback.qemu.log").read_text(errors="replace")
    provider_marker = observation["marker"]
    provider_lines = [line[len(provider_marker):] for line in rollback_log.splitlines() if line.startswith(provider_marker)]
    if provider_lines != [observation["value"]]:
        fail("fallback log status provider classification differs from the report")
    claim_lines = [line[len(correlation["log_marker"]):] for line in rollback_log.splitlines() if line.startswith(correlation["log_marker"])]
    if len(claim_lines) != 1:
        fail("fallback log must contain exactly one same-run boot claim")
    try:
        claim = json.loads(claim_lines[0])
    except json.JSONDecodeError as error:
        fail(f"fallback boot claim is invalid JSON: {error}")
    generations = claim.get("generations", [])
    active = [generation for generation in generations if generation.get("role") == "active"]
    if claim.get("claim", {}).get("status") != "appraised" or claim.get("claim", {}).get("mode") != "protected":
        fail("fallback boot claim is not appraised protected mode")
    if len(active) != 1 or active[0].get("id") != "active-A":
        fail("fallback boot claim does not identify the UpdateTransaction active generation")
    appraisal_evidence = claim.get("appraisal", {}).get("evidence", [])
    if not active[0].get("bootEvidence") or any(reference not in appraisal_evidence for reference in active[0]["bootEvidence"]):
        fail("active A boot evidence is not covered by claim appraisal evidence")
    transitions = claim.get("transitions", [])
    activation = [item for item in transitions if item.get("id") == correlation["activation_transition"]]
    rollback = [item for item in transitions if item.get("id") == correlation["rollback_transition"]]
    if len(activation) != 1 or len(rollback) != 1:
        fail("fallback claim lacks the explicit synthetic A-to-B and B-to-A transitions")
    activation, rollback = activation[0], rollback[0]
    if activation.get("kind") != "activation" or activation.get("from", {}).get("generation") != "active-A" or activation.get("to", {}).get("generation") != "trial-B":
        fail("fallback claim activation transition is inconsistent")
    if rollback.get("kind") != "rollback" or rollback.get("from", {}).get("generation") != "trial-B" or rollback.get("to", {}).get("generation") != "active-A":
        fail("fallback claim rollback transition is inconsistent")
    if rollback.get("rollbackReason") != "synthetic trial health rejection" or not any(receipt.get("id") == correlation["rollback_receipt"] for receipt in rollback.get("receipts", [])):
        fail("fallback rollback reason or receipt marker is missing")
    limitations = " ".join(claim.get("limitations", []))
    if "no independent appraisal" not in limitations or "production authority" not in limitations:
        fail("fallback claim does not preserve its test-only authority boundary")

    # The Supervisor's exact serialized report is echoed into the same fallback
    # boot log and hashed into the host report. Check that the app claim uses
    # the active/trial artifact digests and boot-attempt receipt from it.
    update_meta = report.get("update_transaction_outcome")
    if not isinstance(update_meta, dict) or update_meta.get("log_artifact") != "rollback.qemu.log" or update_meta.get("log_marker") != "3b-update-outcome=":
        fail("Supervisor UpdateTransaction report metadata is missing")
    outcome_lines = [line[len(update_meta["log_marker"]):] for line in rollback_log.splitlines() if line.startswith(update_meta["log_marker"])]
    if len(outcome_lines) != 1:
        fail("fallback log must contain exactly one Supervisor update outcome")
    outcome_bytes = outcome_lines[0].encode()
    if hashlib.sha256(outcome_bytes).hexdigest() != update_meta.get("report_sha256"):
        fail("Supervisor update outcome digest differs from report metadata")
    try:
        outcome_report = json.loads(outcome_lines[0])
    except json.JSONDecodeError as error:
        fail(f"Supervisor update outcome is invalid JSON: {error}")
    trial_outcome = outcome_report.get("trial_outcome", {})
    expected_update = {
        "active_generation": outcome_report.get("active_generation"),
        "active_artifact_sha256": outcome_report.get("active_artifact_sha256"),
        "trial_generation": trial_outcome.get("generation_id"),
        "trial_artifact_sha256": trial_outcome.get("artifact_sha256"),
        "decision": trial_outcome.get("decision"),
        "boot_attempt_id": trial_outcome.get("boot_attempt_id"),
        "journal_revision": outcome_report.get("journal_revision"),
        "classification": outcome_report.get("classification"),
        "qualification": outcome_report.get("qualification"),
    }
    if any(update_meta.get(key) != value for key, value in expected_update.items()):
        fail("Supervisor update outcome values differ from report metadata")
    standby = [generation for generation in generations if generation.get("id") == "trial-B" and generation.get("role") == "standby"]
    if (
        outcome_report.get("report_version") != 1
        or outcome_report.get("classification") != "development-only"
        or outcome_report.get("qualification") != "none"
        or outcome_report.get("active_generation") != active[0].get("id")
        or outcome_report.get("journal_revision") != 3
        or trial_outcome.get("decision") != "health_rejected"
        or trial_outcome.get("generation_id") != "trial-B"
        or trial_outcome.get("boot_attempt_id") != correlation["rollback_receipt"]
        or trial_outcome.get("version") != 2
        or trial_outcome.get("signature_algorithm") != "ml-dsa-65-v1"
        or not str(trial_outcome.get("signer_key_id", "")).startswith("core-trial-outcome-")
        or len(standby) != 1
        or active[0].get("digest") != f"sha256:{outcome_report.get('active_artifact_sha256')}"
        or standby[0].get("digest") != f"sha256:{trial_outcome.get('artifact_sha256')}"
    ):
        fail("fallback claim is not bound to the reopened Supervisor UpdateTransaction outcome")
    print(f"valid 3B joined settings report: {report_path}")


if __name__ == "__main__":
    main()
