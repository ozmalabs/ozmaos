# Core TV development profile

This profile defines a local scaffold for a future board-specific TV family.
It is not an SDK contract, a hardware profile, or a media decoder
implementation. It assigns no C ABI operation numbers and does not imply that
an input device or display has been qualified.

## User interaction boundary

The shell is expected to present a ten-foot interface navigable with a
directional remote. The provisional semantic input vocabulary is:

| Input | Shell meaning |
|---|---|
| `up`, `down`, `left`, `right` | Move the single visible focus target |
| `select` | Activate the focused item |
| `back` | Return to the parent view or dismiss the topmost overlay |
| `play_pause` | Toggle playback for the focused media session |
| `stop` | Stop playback for the focused media session |

The eventual input adapter must translate device-specific key codes into
these meanings before delivery to the shell. Device codes, repeat rates, and
pairing are adapter policy and must not leak into application-facing APIs.
The shell must preserve one focused target, ignore unknown semantic inputs,
and keep navigation responsive while media work is unavailable. This table is
a design boundary only; there is no input adapter or shell in this change.

## Media session boundary

The shell may request play, pause, and stop for a selected media item. A
provider reports one of `idle`, `loading`, `playing`, `paused`, `stopped`, or
`failed`, along with a monotonically increasing session revision. The shell
renders provider state as observed; a request is not proof that playback
started. A stale revision must not overwrite a newer observation. Missing
provider support is surfaced as unavailable, without claiming a codec,
protected-content path, audio route, or hardware acceleration capability.

Media bytes, licenses, and decoder access remain behind an explicit provider
boundary. This scaffold does not define canonical content identifiers,
DRM, codecs, or app permissions. Those require their own contracts and
capability declarations before an implementation advertises them.

## Development acceptance outline

Before a TV family can move beyond scaffold status, its owner must supply:

1. A shell implementation and remote-input adapter for a named target.
2. A media provider that reports observed state and rejects stale revisions.
3. Reproducible image inputs and a generated capability manifest.
4. Input and media conformance evidence for the adapter/provider pair.
5. Hardware evidence for the named board, display, remote, and audio path.

Until then, `family-core-tv` remains unqualified and must not advertise a TV
shell, remote support, or media playback capability.
