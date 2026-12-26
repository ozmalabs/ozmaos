# Inspect a simulated interface snapshot change

From the OzmaOS root, using Python 3 and no native provider:

```sh
python3 -B docs/test-vectors/interface_snapshot_changes.py
python3 -B docs/test-vectors/test_interface_snapshot_changes.py -v
```

The first command reads the [synthetic snapshot](interface-host-snapshot-v1.json)
and constructs a second snapshot in memory. The first matches `host_snapshot`
in SDK `9f4a58c`'s `conformance/golden/interface-intent-i0.json`.
Read the report as a comparison of declarations:

- Host generation advances from 1 to 2. `surface-b` remains listed but its
  availability changes from `available` to `unknown`. `unavailable` would
  explicitly report unavailability. `absent` means the surface ID disappeared
  from the list; it is a report label outside the SDK availability enum.
- The host loses `pointer` from input and `screen-reader` from accessibility.
  Neither change identifies a particular surface. An omitted channel in
  `capability_changes` means its set of names stayed the same.
- Changes to geometry, resource data and evidence lists are labelled without
  copying their contents. The example omits extensions and capture timestamps.

The comparison assumes validated v1 fixtures, the same instance and a known
before/after order. It rejects ambiguous surface IDs and generation regression.
It cannot discover displays, establish why a capability disappeared, verify
actual accessibility or approve a binding. See the [I4/T4 host checkpoint](../project-roadmap.md#interface-intent-host-checkpoint-i4t4-2026-12-17)
for the separate native and consumer evidence requirements.
