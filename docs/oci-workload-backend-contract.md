# OCI workload backend contract

The OCI runtime backend is not implemented or selectable yet. The shared
workload lifecycle can carry `BackendKind::OciContainer` and an artifact digest,
but that digest currently has no OCI-specific definition. Passing the common
digest syntax check is not proof that an OCI bundle or its root filesystem is
trusted.

## Contracts required before lifecycle effects

An implementation must define and test all of these boundaries before an OCI
runtime command can be issued:

1. **Artifact identity.** Define the exact digest domain for the OCI image,
   unpacked root filesystem, `config.json`, and referenced mounts. Verify that
   identity at the effect boundary, including protection against mutation
   between verification and runtime consumption. Caller-provided bundle paths
   and runtime arguments are never accepted.
2. **Runtime identity.** Pin the runtime executable and version (including its
   helper binaries or delegated service), resolve it from trusted local
   configuration, and invoke it without a shell. Runtime replacement or
   unsupported versions must fail closed.
3. **Unprivileged operation.** Run under the configured non-root service
   identity; reject a configuration that requires host-root execution. Verify
   rootless user-namespace support at startup. Do not promote the runtime's
   OCI conformance into claims about host isolation.
4. **Policy ownership.** Workload requests choose only an admitted digest.
   Trusted local policy owns the OCI process, mounts, namespace, seccomp,
   network, and resource configuration. The current `WorkloadRequirements`
   can express some general capabilities but does not define how these OCI
   settings are supplied or enforced.
5. **Lifecycle recovery.** Journal intent before `create`, `start`, `kill`, or
   `delete`; map ambiguous runtime states to `Lost`; never create a replacement
   while an old runtime owner may still exist. State lookup and cleanup must be
   scoped to a private runtime root owned by the service identity.

## Required conformance and security cases

Before enablement, run the common lifecycle conformance suite against a real
rootless OCI runtime in an unprivileged disposable environment. Add cases for
unknown digest, changed config/rootfs/runtime executable, symlink and path
escape attempts, malformed runtime state, interrupted create/start/stop/delete,
duplicate revisions, stale runtime IDs, runtime restart adoption, unavailable
user namespaces, hostile image process exit, and cleanup uncertainty. Assert
that no request-controlled value reaches a command, path, environment, mount,
or runtime option. Capability tests must show that only verified artifact
identity is declared until namespace, filesystem, network, and resource
enforcement are independently demonstrated.

## Current decision

The current contract does not define a verifiable OCI artifact boundary or a
rootless runtime policy. A command wrapper around runc/crun/podman would
therefore launch content whose digest is not actually checked and could
misrepresent runtime defaults as OzmaOS enforcement. Keep OCI unavailable and
the Supervisor default deny-only until these contracts and tests exist. The
installed host tools are not evidence that this backend is implemented.
