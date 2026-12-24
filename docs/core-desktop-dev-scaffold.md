# Core Desktop development scaffold

`core-desktop-dev` is a capability declaration for planning and future build
work. It reuses the generic Core bootstrap as a development input; it does not
provide a desktop environment. The machine-readable declaration is
[`core-desktop-dev-capabilities.json`](../core/ozmad/profiles/core-desktop-dev-capabilities.json)
and deliberately keeps `qualification` at `none`.

[Ozma Browser](../apps/ozma-browser/README.md) is a host-side application
for testing the future desktop workload. Its Linux desktop launcher assumes
a graphical session already exists. It does not provide a compositor, open
devices directly, install broker permissions or change the profile's status.

## Session lifecycle scaffold

A desktop session must be a distinct workload owned by an authenticated local
user session. The session manager should create a session only after user
authentication, bind compositor and app launches to that session identity,
and stop the session's processes and revoke its broker grants on logout. Device
access for display, audio, and input must be granted through explicit
session-scoped policy; a device node being present is not authorization.
Session restart and logout recovery must not silently attach an app to a
different user's session.

`SessionAuthority::revoke_session` and the trusted launcher logout path now
revoke broker bindings before stopping apps, then call an admission-aware
workload-stop interface for the session owner. The logout plan rejects mixed
owners and selects only apps bound to the requested host session. This is local
lifecycle model evidence: the workload-stop interface has no production
adapter, and no login authority, compositor, target board, accessibility stack,
or desktop update policy has been selected. The capability manifest therefore
keeps the desktop session stack unsupported and device/accessibility/update
capabilities unknown.

## Promotion evidence

The lifecycle scaffold has focused model tests but is not an integrated
desktop runtime. A guest-tested profile needs a reproducible image, explicit
session and device policy, lifecycle tests covering login/logout/restart and
cross-session denial, accessibility
conformance, a signed update/recovery path, and a complete capability manifest.
Board-specific hardware evidence remains a separate promotion gate.
