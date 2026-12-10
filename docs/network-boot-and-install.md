# OzmaOS network boot and installation

## Position

Core does not require local storage. A profile may boot a signed image over
UEFI HTTP(S) Boot and keep no local disk at all. Local signed slots remain a
supported path, not the definition of Core. Boot source, state durability,
anti-rollback and offline behavior are separate profile declarations.

Supported sources:

- local signed slots (ESP, bootloader-managed deployment or equivalent);
- UEFI HTTP(S) Boot of a signed EFI image/UKI;
- a signed network installer that writes signed generations to local storage;
- a local or HTTPS recovery image.

A diskless profile is valid only when it declares where durable state lives:
TPM/NVRAM-sealed identity, a remote block/file/object store, or explicitly
ephemeral state. Network boot does not create persistence.

## UEFI HTTP(S) Boot flow

1. DHCP or a local boot option supplies the boot URL (commonly DHCP option 67
   for IPv4 or option 59 for IPv6; firmware behavior varies).
2. Firmware fetches the referenced EFI image. The preferred image is a signed
   UKI carrying the kernel and initramfs, so no second-stage bootloader is
   required.
3. Secure Boot verifies the image signature. If HTTPS is used, firmware also
   validates the server certificate where it supports TLS.
4. The UKI starts the kernel and initramfs. Any additional root/state fetch is
   an explicit initramfs behavior with its own trust anchors and bounds; it is
   not implied by the firmware fetch.
5. `ozmad` verifies the selected generation, records trial/health state in the
   declared durable store, and starts Core services.

The firmware fetch and the in-guest fetch are separate trust decisions. Record
them separately.

## Trust model

- **Image signature is the authorization anchor.** Secure Boot, or an equivalent
  signed-chain verifier, decides whether the image may execute. HTTPS is
  transport protection; a compromised or malicious server must still present a
  correctly signed image.
- **TLS behavior is firmware-specific.** CA enrollment (for example the UEFI TLS
  CA certificate variable where supported), hostname checks, redirect handling,
  certificate expiry and revocation vary. Record the exact firmware version and
  policy. If firmware cannot enforce the required TLS policy, a signed image
  over HTTP is allowed only with an explicit statement that transport
  confidentiality is absent.
- **Anti-rollback is separate from signature checking.** A validly signed older
  generation is still a rollback. Protected profiles require a trusted
  monotonic counter or freshness source: TPM NV, an authenticated UEFI variable,
  or an authoritative boot service. A profile that cannot enforce it must not
  advertise protected update/rollback.
- **Trial and health state need a durable store.** A diskless profile cannot
  claim durable trial, rollback or receipt recovery from memory alone. Use the
  declared TPM/NVRAM or remote store, or mark those claims unsupported.
- **Do not treat the boot URL as identity.** The artifact digest, signer and
  generation metadata identify the image; a URL or server name is not a
  substitute.

## Profile declaration

Every build manifest states:

- `boot_sources`: local slot, UEFI HTTP, UEFI HTTPS, network install, recovery;
- the exact URL/DHCP policy, allowed redirects, CA source and firmware
  assumptions;
- `state_stores`: local, TPM/NVRAM, remote block/file/object, ephemeral, and
  what each makes durable;
- `anti_rollback`: enforced source, or unsupported;
- `offline_boot`: local fallback slot, cached signed image, recovery media, or
  explicit no-boot;
- whether local storage is required, optional or absent.

A family that advertises diskless or network boot must pass the 2N gate.

## Diskless state

Identity, settings, logs, receipts and workload state are distinct. A diskless
node commonly keeps identity and anti-rollback counters in TPM/NVRAM, while
settings, logs and workload data live in a remote store. If no durable store is
available, the profile states that state is ephemeral and does not advertise
restart, receipt or persistence guarantees.

Enrollment without local disk follows the same authority rules as 2J: the node
key is generated locally or bound by the platform, the authority authorizes the
key, and private keys are not placed in the boot image or URL. A diskless node
must re-establish its identity from the declared store on every boot; otherwise
it is a new node.

## Installation

Network installation is a separate flow from network boot:

1. Firmware boots a signed installer UKI over HTTP(S).
2. The installer verifies its inputs and the target profile, then writes signed
   A/B (and recovery) generations to local storage if the profile provides it.
3. The installer verifies the written bytes and records the selected
   generation; it does not acknowledge installation before durable commit.
4. The next boot may use the installed local slots, with anti-rollback state
   initialized consistently.

An installed node is not required to keep network boot enabled. A diskless
profile does not need an installer. Empty-disk, existing-disk and
reinstall/retain-data cases are separate.

## Availability and offline behavior

Network boot depends on DHCP, DNS, the HTTPS server and a trusted clock where
certificate validity is enforced. A profile must declare what happens when any
of these is unavailable:

- boot a local fallback generation;
- boot a cached signed image if its freshness policy permits;
- boot recovery media;
- fail closed with a declared diagnostic.

An unattended fleet should not silently fall back to an unverified or stale
image. Cache entries carry their generation, digest and freshness policy.

## Qualification: 2N

QEMU uses OVMF HTTP Boot and a local HTTPS server with a test CA. Minimum cases:

- signed UKI A boots with Secure Boot enabled and no local disk;
- signed B and recovery UKIs boot;
- unsigned, wrong-signer and post-sign-tampered images are rejected before
  guest init;
- HTTPS with the wrong CA, an unexpected hostname or a disallowed redirect is
  rejected, or the profile records that firmware cannot enforce it and makes no
  confidentiality claim;
- HTTP-only boot is recorded separately with its transport limitation;
- an older validly signed generation is rejected only when a trusted
  anti-rollback source is present; otherwise the result is anti-rollback
  unsupported;
- server unavailable follows the declared offline behavior;
- malformed, oversized and truncated images are rejected;
- network install writes and verifies A/B on an empty disk, then local boot
  selects the installed generation.

Record firmware version, CA and URL policy, DHCP mode, image digests, guest
markers and the exact negative result. QEMU evidence is guest-tested only;
physical firmware and board behavior are a separate qualification.

## Development probe status (2026-12-10)

`scripts/qemu-httpboot-dev.sh` records an attempted test-signed UKI boot over
HTTP with no local disk, using an isolated TAP network and dnsmasq DHCP option
67 carrying an HTTP URI. On this host, QEMU `8.2.2` and the installed OVMF
`OVMF_CODE_4M.snakeoil.fd` negotiated DHCP as
`PXEClient:Arch:00007:UNDI:003001`; OVMF selected `UEFI PXEv4`, reported the
HTTP URI as its NBP filename, then stopped with `PXE-E99: Unexpected network
error`. The HTTP server saw no request and guest init markers were absent. The
report therefore says `blocked` and retains DHCP and serial logs; it does not
claim an HTTP fetch or a successful 2N case. This finding applies only to that
firmware build and configuration. A future run must use an OVMF
build/configuration that exposes UEFI HTTP Boot and verify a complete HTTP GET
and guest markers before reporting a pass. HTTPS, installation, and the other
2N cases remain untested. The retained blocked report is
`/tmp/ozmaos-httpboot-report-final3-2026-12-10/httpboot-report.json`
(SHA-256 `b2bcbd058cf91668fe09e3bb6f18893e8466c9a47e04ba314545f4fc60b36931`);
its validator also checks the retained kernel, signed UKI, OVMF inputs, logs,
runner script, and validator digests.

## Non-goals

- No claim that every UEFI firmware supports HTTPS Boot or validates
  certificates consistently.
- No userspace TLS fallback counted as firmware HTTPS Boot.
- No anti-rollback claim without a trusted freshness source.
- No persistence claim from a network boot alone.
- PXE/iPXE and vendor-specific network boot are optional later paths, not the
  first 2N gate.
