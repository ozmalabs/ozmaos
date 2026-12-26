# From a Dashboard manifest to a settings result

Use this offline example to see what Core adds to a portable manifest and how to interpret a lost reply or a denied request. It checks the current [Dashboard manifest](../apps/core-dashboard-cli/app-manifest.json), [deployment](../apps/core-dashboard-cli/deployment-v1.json) and Dashboard source digest. All requests, contexts and results are **synthetic**. No app, broker, VM or settings store starts.

## Run from the OzmaOS root

Use Python 3.10+ with `jsonschema` providing `Draft202012Validator`, Git and a trusted local SDK repository containing both commits below. Substitute the SDK path if necessary. The [fixture](test-vectors/dashboard_manifest_walkthrough.py) reads just the validator and schema from each commit into a temporary directory. It executes those Python validators locally. It does not switch branches or download missing objects.

```sh
python3 -B docs/test-vectors/dashboard_manifest_walkthrough.py ../ozma-sdk
```

Success prints one JSON object and exits zero. A missing revision, dependency or failed check gives a nonzero exit and diagnostics on stderr. Check the exit status before consuming stdout. Compare the `pinned` and `candidate` records:

| Record | SDK revision | Role |
|---|---|---|
| `pinned` | `86be6a6230b714756cad06b2cd337ea3f339c535` | Revision selected by the [Core adapter](../scripts/dashboard_portable_manifest.py) at OzmaOS `3acc4a3` |
| `candidate` | `12eefd64f8776d83f63491bd3492539a4bdbf2c8` | Independent envelope comparison only |

Both should report `manifest: valid`, `valid_pairs: 4` and `rejected` for `duplicate_id`, `unsupported_contract` and `missing_denial`. A capability ID repeated with a different requirement still counts as a duplicate. Matching results do not change Core's SDK pin. This fixture calls the validators directly on exported blobs; the normal Core CLI separately checks the validator checkout's HEAD.

## Read the mapping

1. The app requires `org.ozma.app.settings.private` and `org.ozma.fs.read`. In `core_mapping`, deployment adds `org.ozma.status.read`. The session maps optional `org.ozma.app.logging.write` to `org.ozma.log.append`. The settings value limit is 4,096 bytes. Logging allows at most 1,024 bytes per record, 100 records per minute and 1,024 total bytes per minute. All three limits apply together.
2. Removing private settings still gives a valid SDK shape. Core reports `missing_private_settings: mapping_refused`. Separately, leaving `ozma_fs_get` out of the test operation list produces `missing_file_operation: fixture_check_refused`. These are local mapping and coverage checks. They demonstrate no runtime enforcement.
3. Removing the optional logging declaration leaves `without_optional_logging: []` for the session's optional list. The mutations test shapes and mappings in memory. Only the original manifest is checked against the source digest.

## Follow `examples` in order

| Request | Synthetic result | Interpretation |
|---|---|---|
| `settings.put` · `write-1` | `committed`, revision 1 | Change `dashboard.view` to `{"density":"compact"}` from revision 0. Assume this reply is lost. |
| `settings.lookup` · `write-1` | `committed`, revision 1 | Ask for the original receipt using the same ID and context. Do not issue a second write with a fresh ID. |
| `settings.get` · `read-1` | `value`, revision 1 | Read the same key and compare the value and revision. |
| `log.write` · `log-1` | `denied`, `capability_unavailable`, `retryable: false` | The example host offers only the required public capabilities. Optional logging is unavailable. Branch on the typed code. |

Each result must carry the corresponding request ID. The fixture checks correlation separately because schema validation checks each envelope in isolation. A real host owns the context and grants. The example does not establish host identity, a durable commit, private setting recovery, unsupported transport behavior, upgrade or uninstall. Those require separate observations on each host. See the [Dashboard client](../apps/core-dashboard-cli/README.md) and [distribution qualification](ozmapack-dashboard.md) for the separate development fixtures.
