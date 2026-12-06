# OzmaOS logging and retention defaults

## Default policy

System and workload logs are append-only from the writer's perspective and
stored in bounded circular buffers by default. The buffer has an explicit size
and time quota; on quota pressure the configured policy rotates/overwrites the
oldest eligible records, raises a health event, or applies backpressure where
safe. It must never grow without bound or silently consume storage reserved for
Core updates, rollback, or persistent user data.

“Append-only” does not mean immutable, durable, tamper-proof, or complete:
circular retention intentionally discards old data; local administrators or a
compromised host may alter ordinary local files. Strong audit evidence requires
separate protected integrity keys and/or remote acknowledged receipt.

## Separation and quotas

- Separate Core/boot logs, security/audit events, workload stdout/stderr,
  application structured events, crash dumps, and high-volume traces/metrics.
- Apply per-class and per-workload byte/time quotas plus a total log budget.
  One noisy workload cannot evict Core security/recovery records or starve
  other workloads without policy explicitly allowing it.
- Reserve storage for active/inactive Core images, update staging, recovery
  metadata, and essential Core state before calculating log capacity.
- Define behavior at quota/full-disk: rotate, reject/drop low-priority records,
  apply bounded backpressure, or stop a workload only when its declared policy
  says logging is mandatory. Never block safety-critical Core paths
  indefinitely on log I/O.
- Rotate by byte and time limits; use checksummed segment headers, sequence
  numbers, timestamps and boot/image identity. Report overwritten ranges, gaps,
  clock uncertainty, dropped counts and disk errors.
- Support per-workload export/redaction and local operator retrieval. Export is
  authenticated, authorized, rate-limited and auditable; remote retention is
  governed by an explicit policy and receipt/acknowledgement.

## Record and privacy model

Use structured records with event time, monotonic time where available,
severity, source component, workload/instance generation, event code, bounded
fields, and trace/span correlation only when authorized. Avoid arbitrary raw
environment variables, command lines, credentials, private keys, access tokens,
raw payloads, or filesystem contents. Redaction happens before persistence, not
only at export.

Different retention classes may require different treatment:

- operational logs: bounded circular, default local retention;
- security audit events: bounded local append-only plus optional remote
  integrity-protected export; indicate when not remotely acknowledged;
- crash dumps: disabled or tightly capped by default, separately authorized,
  scrubbed and time-limited because dumps can contain secrets;
- metrics/traces: sampled and bounded, with high-cardinality labels restricted.

The SDK exposes authorized retrieval and stream subscriptions, not arbitrary
host log-file paths. Apps can request their own logs and receive lifecycle/drop/
retention conditions; cross-workload or Core logs require explicit privilege.

## Integrity options

Basic mode uses append-only APIs, bounded segment files, checksums, sequence
numbers, and restrictive ownership. This detects some accidental corruption but
does not prevent a privileged attacker from rewriting the store.

Optional audit mode chains segment/record hashes and signs checkpoints with a
protected key (TPM/secure element where available). Key loss, clock changes,
rotation, buffer overwrite and verification failures are explicit events. A
remote collector can acknowledge signed checkpoints; local integrity alone is
not represented as non-repudiation or durable remote audit.

## Acceptance tests

- Sustained log flood respects total and per-workload bounds and preserves the
  reserved Core update/recovery space.
- Circular overwrite emits an observable gap/overwrite event and retains the
  most recent records according to class policy.
- Disk full, read-only remount, process crash and power-loss recovery do not
  corrupt the active Core image or prevent boot into the fallback image.
- Secret fixtures never appear in persisted records, exports, or diagnostics.
- SDK retrieval is correctly scoped by workload identity, tenant and policy.
- If audit chaining is enabled, tampering is detected; if a checkpoint is not
  remotely acknowledged, status says local-only.
