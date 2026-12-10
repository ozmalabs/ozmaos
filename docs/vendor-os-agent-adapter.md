# Vendor OS agent adapter scaffold

The `family-vendor-agent` family is a host integration, not an OzmaOS image.
It connects a vendor-managed operating system to Ozma contracts through a
vendor-specific adapter while leaving the vendor's own boot, service manager,
identity store, update system, and device policy authoritative.

This scaffold defines the trust boundary and an initial development capability
profile. It does not define new C ABI calls or replace canonical SDK contracts.
The adapter must consume the pinned SDK C ABI and pass its shared conformance
suites. Vendor-specific code translates native observations and operations only
where the host API provides the corresponding semantics.

## Adapter boundary

- Obtain caller identity and authorization from the vendor OS's authenticated
  local session. Never accept identity, owner, role, or privilege claims from an
  Ozma app request.
- Translate only explicitly granted SDK operations. Reject unknown or
  unsupported required capabilities before host effects; do not emulate a
  stronger guarantee with a weaker vendor API.
- Report provenance, freshness, scope, and enforcement strength for every
  observation or capability. Distinguish host-measured state from adapter
  assertions and user-provided configuration.
- Bind retries and receipts to the vendor identity/session lifecycle. If the
  host cannot establish continuity after restart, report uncertainty and do not
  replay a mutating operation under a new identity.
- Keep host-specific settings, storage, process, device, networking, and secret
  providers separate. A transport connection alone grants no host authority.
- Preserve the vendor's update and recovery ownership. Ozma operations must not
  bypass host policy, service management, device safety interlocks, or recovery.

## Initial profile

[`core/ozmad/profiles/vendor-agent-dev-capabilities.json`](../core/ozmad/profiles/vendor-agent-dev-capabilities.json)
is deliberately conservative. Vendor identity provenance and host health
observation are unknown until an OS and APIs are selected. Workload control,
storage/device control, and settings authority are unsupported in this scaffold.
The profile is development-only with `qualification=none` and must not be used
to advertise capabilities on a vendor OS.

## Promotion evidence

Select and pin a vendor OS/version, SDK/API versions, adapter source and build
tools. Then provide native build provenance, authenticated caller binding,
capability-specific host backends, restart/lost-reply behavior, and the shared
SDK conformance report. Qualify each advertised capability against the vendor's
actual enforcement and recovery behavior. A successful compile or fake-broker
exchange does not establish host authority or enforcement.
