"""Linux development qualification of a packaged Core Dashboard. Only builds local sources."""

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

import dashboard_portable_manifest as dash
from ozma_sdk import Package
from ozma_sdk.ozmaos_pack import release, verify_release

ROOT = dash.ROOT
APP = ROOT / "apps/core-dashboard-cli"
SIGN = ROOT / "target/debug/sign-portable-app"
ADMIT = ROOT / "target/debug/examples/ozmapack-dashboard-admit"
FILES = (
    "dashboard",
    "app-manifest.json",
    "deployment-v1.json",
    "session.json",
    "dashboard.c",
)
MEMBERS = FILES + ("release.json", "release.json.sig", "dashboard.sig")


def streams(stack, path):
    return {k: stack.enter_context((path / k).open("rb")) for k in FILES}


def execute(stage):
    sock = stage / "broker.sock"
    proc = subprocess.Popen(
        [sys.executable, APP / "tests/fake_dashboard_broker.py", sock]
    )
    try:
        deadline = time.monotonic() + 5
        while not sock.is_socket():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("broker unavailable")
            time.sleep(0.01)
        output = subprocess.check_output(
            [stage / "dashboard", sock],
            cwd=stage,
            env={"PATH": "/usr/bin:/bin"},
            timeout=15,
            text=True,
        )
        if (
            proc.wait(timeout=5)
            or "log-sequenced-append: sequence=1 replayed=false" not in output
            or len(output.splitlines()) != 4
        ):
            raise RuntimeError("broker protocol mismatch")
        return hashlib.sha256(output.encode()).hexdigest()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def qualify(sdk, output):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("requires x86_64 Linux")
    manifest, _, _ = dash.validate_and_render(sdk)
    deployment = dash.load_json(dash.DEPLOYMENT_PATH)
    runtime = dash.dashboard_session_manifest(manifest, deployment)
    dash.validate_required_capability_operations(runtime)
    output.mkdir(mode=0o700)
    public = output / "publisher.hex"
    image = output / "dashboard.ozma"
    with (
        tempfile.TemporaryDirectory() as temp,
        Package.create(image, package_id=manifest["app_id"]) as pack,
    ):
        work = Path(temp)
        private = work / "key"
        result = subprocess.check_output([SIGN, "keygen-ml-dsa", private], text=True)
        public.write_text(
            dict(x.split("=", 1) for x in result.splitlines())["public_key_hex"]
        )
        for name in ("app-manifest.json", "deployment-v1.json", "dashboard.c"):
            (work / name).write_bytes((APP / name).read_bytes())
        (work / "session.json").write_bytes(dash.runtime_manifest_bytes(runtime))
        points = []

        def policy(version):
            return {
                "profile": "application",
                "identity": manifest["app_id"],
                "target": "x86_64-linux-gnu",
                "version": version,
                "requires": runtime["required_capabilities"],
            }

        for version, flag in [("1", "-O0"), ("2", "-O2")]:
            subprocess.run(
                [
                    "cc",
                    flag,
                    "-std=c11",
                    "-I",
                    ROOT / "sdk/c-abi/include",
                    work / "dashboard.c",
                    ROOT / "target/debug/libozmaos_sdk_abi.a",
                    "-ldl",
                    "-lpthread",
                    "-lm",
                    "-o",
                    work / "dashboard",
                ],
                check=True,
            )
            with ExitStack() as stack:
                index = release(resources=streams(stack, work), **policy(version))
            (work / "release.json").write_bytes(index)
            for name in ("dashboard", "release.json"):
                signature = work / (name + ".sig")
                signature.unlink(missing_ok=True)
                subprocess.run(
                    [
                        SIGN,
                        "sign-ml-dsa",
                        work / "session.json",
                        work / name,
                        private,
                        signature,
                    ],
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
            with pack.workspace(
                expected=pack.head, evidence={"build": version}
            ) as batch:
                for name in (
                    MEMBERS
                    if version == "1"
                    else (
                        "dashboard",
                        "dashboard.sig",
                        "release.json",
                        "release.json.sig",
                    )
                ):
                    with (work / name).open("rb") as src:
                        batch.put(name, src, metadata={"path": name})
            points.append(pack.head)
        pack.verify(expected=points[-1])
        observations = []
        for attempt, i in enumerate((0, 1, 0)):
            stage = work / str(attempt)
            stage.mkdir(mode=0o700)
            for name in MEMBERS:
                pack.resolve(name, at=points[i]).restore(stage / name)
            with ExitStack() as stack:
                rid = verify_release(
                    (stage / "release.json").read_bytes(),
                    streams(stack, stage),
                    **policy(str(i + 1)),
                )
            check = [ADMIT, stage, public]
            if attempt == 0:
                with (stage / "dashboard").open("ab") as dst:
                    dst.write(b"changed")
                if not subprocess.run(check, check=False, capture_output=True).returncode:
                    raise RuntimeError("modified executable admitted")
                (stage / "dashboard").unlink()
                pack.resolve("dashboard", at=points[i]).restore(stage / "dashboard")
            grants = subprocess.check_output(check, text=True)
            (stage / "dashboard").chmod(0o500)
            observed = execute(stage)
            observations.append(
                {
                    "generation": points[i],
                    "release": rid,
                    "output": observed,
                    "negotiated": grants,
                }
            )
        if (
            observations[0] != observations[2]
            or observations[0]["release"] == observations[1]["release"]
        ):
            raise RuntimeError("rollback mismatch")
        (output / "qualification.json").write_text(json.dumps(observations, indent=2))
        print(
            json.dumps(
                {
                    "package": str(image),
                    "generations": points,
                    "executions": len(observations),
                    "tamper": "denied",
                    "rollback": "verified",
                }
            )
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "validator", type=Path, help="Dashboard pinned SDK validator checkout"
    )
    parser.add_argument("output", type=Path, help="new output directory")
    args = parser.parse_args()
    qualify(args.validator, args.output.resolve())
