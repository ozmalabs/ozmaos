# OzmaPack application distribution: Core Dashboard qualification

OzmaPack is the OzmaOS package format. This Linux development fixture tests
the SDK application release profile against the existing Core manifest
implementation. It does not modify the production publisher catalog.

Use the SDK Python checkout containing `ozma_sdk.ozmaos_pack` and a separate
validator checkout at the revision specified in [the manifest loader](../scripts/dashboard_portable_manifest.py)
(`86be6a6230b714756cad06b2cd337ea3f339c535` in this snapshot). The SDK used to
package the application and this validator serve different roles. Record both
commits. First check the [terminal fixture](../apps/core-dashboard-cli/README.md).

```sh
cargo build --locked -p ozmaos-sdk-c-abi
cargo build --locked -p ozmad --bin sign-portable-app --example ozmapack-dashboard-admit
PYTHONPATH="$SDK/python" python3 scripts/qualify_ozmapack_dashboard.py "$VALIDATOR" "$NEW_OUTPUT_DIRECTORY"
```

The script only executes its own local Dashboard builds. It generates a
temporary development ML-DSA-65 key, signs the release index and executable
independently, and stores both envelopes and release inputs in two generations.
The external public key and report remain separate from the package. The
host stages only named files, checks the exact release closure, verifies v3
envelopes against the pinned signer, rejects challenge replay, negotiates host
capabilities and launches the accepted binary against the protocol fixture.
The two builds use different optimization settings. Re-selecting the first
generation exercises recovery. Tampering with the staged executable must fail.
The fixture does not exercise production session isolation, real broker grants,
persistent activation, platform boot, or state migration.
