# B6.3 · Detached browser staging check

**No Supervisor or OzmaPack authorization.** This Linux integration test runs
`packaging/stage.sh` in a private temporary directory. It never launches the
browser, installs the payload, enrolls a signer or changes production trust.

From `apps/ozma-browser/admission`, with the existing release ELF, cached
dependencies and the host prerequisites in the parent README:

```sh
export CARGO_TARGET_DIR="$PWD/target"
B6_BROWSER=../target/release/ozma-browser cargo test --locked --offline --test staging -- --ignored --nocapture
python3 -B report.py ../target/release/ozma-browser | diff -u report.json -
```

The test is ignored by default so the existing report still requires exactly
five successes. The explicit run passed (1 passed, 0 failed), and the unchanged
report matched `report.json`. Recorded signed bytes (SHA-256, LF after each line):

```text
org.ozma.browser/staging-test/v1
0755 8937661339fe15f9eb23e268d4f06016d9f5949e147b71450cf0dea95005e9cb usr/bin/ozma-browser
0644 5c895c50be1194a5ff52f9e27f300942ffa72c2afa2b5491e6476331d6dbdc76 usr/share/applications/ozma-browser.desktop
0644 3b9915e32fab78b264f1fd497d3c980fc46464d2713fa99ff30c839e636b0ae2 usr/share/icons/hicolor/scalable/apps/ozma-browser.svg
```

The test compares all three staged files with their sources before signing.
It pins the disposable public key via `ozmad::portable_app::ManifestTrustKey`
before verification. AWS-LC signs and verifies the inventory with ML-DSA-65.
The inventory and detached signature stay in memory outside the payload;
neither test key pair is serialized. Verification reconstructs the inventory
in fixed order and requires exact bytes, a 0700 root, 0755 subdirectories,
and single-link regular files at the listed paths with the listed modes.

The passing run includes rejection of a different valid signer/signature pair,
a foreign signature under the pinned key, damaged signature, changed inventory,
one-byte edits and mode changes on each file, extra file and empty directory,
missing file, file and directory symlinks, external hard link and writable
directory. The restored tree passed again.

This checks a quiescent fixture. It does not establish build provenance,
protect against concurrent path replacement, check ownership, ACLs or xattrs,
or exercise a production package format, trust policy or launch decision.
