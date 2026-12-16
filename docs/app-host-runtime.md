# Development app host catalog

The Linux Supervisor can optionally start local portable apps from a trusted
catalog. This is a development integration path. The catalog and the host's
root-owned filesystem are the local policy authority; a signed app manifest
does not independently grant access.

## Catalog installation

Install one JSON catalog at `/etc/ozma/apps-v1.json`. The file must be a
root-owned regular file with owner-only permissions (normally `0600`), one
hard link, no symlink components, and a maximum size of 1 MiB. Every directory
in the path must be root-owned and not group- or world-writable. Catalog parse,
signature, state, cgroup, or launch failures disable app sessions while the
owner health endpoint remains available.

The format is version 1 and rejects unknown fields. Top-level fields are:

| Field | Meaning |
|---|---|
| `format` | Must be `1`. |
| `signer_algorithm` | Must be `ml-dsa-65-v1`; older algorithm selectors are rejected. |
| `signer_public_key_hex` | Pinned ML-DSA-65 public key (1952 bytes, hex encoded) for every app envelope in this catalog. Root ownership of the catalog is the local trust decision. |
| `uid_range_start`, `uid_range_end` | Reserved, monotonic workload UID/GID range. Values below 10000, UID 65534, and ranges wider than 65536 are rejected. |
| `limits` | Nonzero `cpu_quota_us`, `cpu_period_us`, `memory_max_bytes`, and `pids_max` applied to each app cgroup. |
| `replay_capacity` | Durable v3 manifest challenge history bound to the pinned signer; 1 through 1024. |
| `apps` | One or more unique app entries, at most 256. |

Each app entry contains `app_id`, absolute `executable`, its 64-hex-character
`executable_sha256`, bounded `arguments`, an `environment` map, a signed v2
`manifest` envelope, `allowed_operations`, host-issued `owner` and
`app_instance` context, optional local `settings` scope, and an `autostart`
boolean. The manifest envelope must use portable-app publisher v3. Only
entries with `autostart: true` launch at startup. Arguments,
environment values, IDs, settings namespaces and limits pass the same bounds
as the launcher and settings provider. Protect the catalog as confidential
because environment values may contain credentials.

The current host capability set supports `health` and private settings. A
required manifest capability must be supported by the host and locally granted
or that app is denied. Optional capabilities are granted only when both the
manifest and local catalog allow them. Workload operations remain unsupported
by this app host until authenticated admission is connected to the runtime.
App `health` returns only `{ "status": "ok" }`; owner health retains the full
Supervisor snapshot. Settings operations require a matching manifest namespace
and local settings grant; each session receives the intersected value limit and
namespace.

## Startup and recovery

Catalog validation and state recovery happen during broker startup. Entries
marked for autostart launch only after the local broker socket is bound and
the request handler is ready to accept requests. This lets an app's provider
connect as soon as its process starts without racing listener initialization.

The Supervisor opens its durable session authority, loads the catalog, pins the
signer, opens the signer-bound replay journal, and recovers the singleton
launcher before serving app routes. The replay journal is stored at
`/var/lib/ozma/app-host/manifest-replay-v1.json`. Each launch uses a fresh
kernel-generated challenge. The launcher checks the executable digest again,
allocates a persistent workload UID, places the process in its cgroup, persists
the session binding, and only then releases the exec barrier.

When the catalog is absent, app routes stay disabled and stale app cgroups are
cleaned when the delegated cgroup v2 root is available. Listener shutdown
attempts to stop every managed app. Cleanup uncertainty disables app
authorization. A broker restart closes app authority until launcher recovery
completes.

The private session registry, UID allocator and replay journal are under
`/var/lib/ozma`; the app host state directory is owner-only. The catalog path
uses `/etc/ozma/apps-v1.json`, the cgroup root is
`/sys/fs/cgroup/ozma-workloads`, and the app host requires cpu, memory and pids
cgroup controllers plus `cgroup.kill`.

## Evidence limits

The `sign-portable-app` binary creates development keys and reusable v2
envelopes; it has no production key custody, signer authorization, or rotation
workflow. The catalog is root-owned local policy, not a remote install or
update mechanism. The replay journal detects process-level replay and edits,
but the owner can roll back or delete it without an external monotonic anchor.
The launcher and cgroups do not isolate filesystem, network, syscall, or
device access. The verified executable descriptor remains open read-only
across exec, so an app can read its own executable. QEMU evidence with a
provisional kernel is development-only and does not qualify a production
image, boot trust, or kernel security boundary.
