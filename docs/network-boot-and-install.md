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

The stock Ubuntu OVMF `2024.02-2ubuntu0.10` build did not expose UEFI HTTP Boot.
Its PXEv4 entry treated the DHCP option 67 HTTP URI as an NBP filename, returned
`PXE-E99`, and made no HTTP request. This result applies only to that firmware
configuration. Its retained blocked report is
`/tmp/ozmaos-httpboot-report-final3-2026-12-10/httpboot-report.json` (SHA-256
`b2bcbd058cf91668fe09e3bb6f18893e8466c9a47e04ba314545f4fc60b36931`).

A separate EDK2 stable202502 build at commit
`fbe0805b2091393406952e84724188f8c1941837` enabled
`NETWORK_HTTP_BOOT_ENABLE=TRUE` and `SECURE_BOOT_ENABLE=TRUE`. Its code image
SHA-256 is `07c00be22080f7872e15fac20f64e16b7c77540a1401c5f16eb1e61f0d22e906`;
the run used the Ubuntu 4M SnakeOil variables template and test certificate.
The harness answers HTTP Boot DHCP requests with the `HTTPClient` vendor class
and boot URI, supports the firmware's HTTP HEAD size probe, allows enough time
for PXE fallback and retries, and accepts a TLS server certificate/key plus a
firmware CA database for HTTPS attempts. QEMU `8.2.2` performed a successful
HTTP HEAD and complete GET of the 27,026,744-byte signed UKI. Guest markers
`secureboot-state=1` and `ozmaos-secureboot-selected-slot=A` were observed with
no local disk attached. The updated-harness report is
`/tmp/ozmaos-httpboot-wrong-signer-http-positive-2026-12-10/httpboot-report.json` (SHA-256
`fcf836bbb1eeb49f36b39b5f3a450eb14cee5101d51357bd2fe4b82c949f3b00`).
The current harness also has a negative mode that flips one byte after
validating the signed input, serves the mutated UKI, and requires both a full
network GET and firmware rejection before guest init. Offset 4096 was rejected
with `Access Denied` and no guest markers; report
`/tmp/ozmaos-httpboot-wrong-signer-http-tamper-2026-12-10/httpboot-report.json` (SHA-256
`2eaae94560fb0c4e11ec56d6f35bf41cc27458fb6c2f2a4a4a8756c08018da93`). This
is one HTTP post-sign-tamper case. A separate wrong-signer test generated an
unsigned copy of the same UKI, signed it with a fresh self-signed RSA-2048 test
certificate, verified that certificate locally, and confirmed it does not
verify against the firmware's trusted SnakeOil certificate. OVMF fetched the
full 27,026,512-byte wrong-signer UKI over HTTP, then returned `Access Denied`
with no guest markers. Report
`/tmp/ozmaos-httpboot-wrong-signer-verified-2026-12-10/httpboot-report.json`
(SHA-256 `68587125abd02d2ad9556d52f5536dc2ea18667417dd2a64dc1be04a09cdf16e`).
The same negative case passed over HTTPS with the TLS-enabled OVMF: it fetched
the complete 27,026,512-byte UKI signed by a fresh untrusted certificate, then
returned `Access Denied` with no guest markers. The report is
`/tmp/ozmaos-httpboot-https-wrong-signer-rerun-2026-12-10/httpboot-report.json`
(SHA-256 `728282237f0a91b5d59e25d5d6f4ae7835f4de23aad536ed225809f035994a1d`).

The first HTTPS attempt reached a successful HEAD but failed before GET.
EDK2 reuses its TLS connection between these requests; the Python server's
default HTTP/1.0 response closed that connection. Setting the local server to
HTTP/1.1 keep-alive resolved the failure. The TLS-enabled OVMF then fetched the
complete 27,026,744-byte UKI over HTTPS, and the guest emitted
`secureboot-state=1` and `ozmaos-secureboot-selected-slot=A`. The validated
report is `/tmp/ozmaos-httpboot-wrong-signer-https-positive-2026-12-10/httpboot-report.json`
(SHA-256
`09847b982dc1f3b437734f0c0d9e07e9c76261f7a7f265d12a0880984adc393e`).
For a wrong-CA negative case, the valid signed UKI remained unchanged while
OVMF received the HTTPS Boot URI with a firmware CA database containing an
unrelated self-signed CA. OVMF logged `Could not retrieve NBP file size` and
`Unexpected network error`; the HTTPS server received no request and no guest
markers appeared. The retained report is
`/tmp/ozmaos-httpboot-https-wrong-ca-2026-12-10/run2/httpboot-report.json`
(SHA-256 `f07a9f0766ff77b93aa76147c8f3bb74c639ca8b66ca6cb2b0c886e0f62e45f6`).
The server certificate was verified not to chain to the supplied CA. OVMF did
not print an explicit TLS policy reason, so the observation is consistent with
CA rejection but does not distinguish it from other firmware HTTPS failures.
For a hostname-mismatch probe, the server certificate chained to the firmware
CA but its DNS SAN did not match the advertised IP address. OVMF received the
URI, made no HTTP request, and logged the same NBP-size and unexpected-network
errors. No guest markers appeared, and the firmware gave no explicit TLS
reason, so hostname enforcement cannot be distinguished from another HTTPS
failure. Report
`/tmp/ozmaos-httpboot-https-wrong-hostname-2026-12-10/httpboot-report.json`
(SHA-256 `9eec4a249b56cc31f60cabb22ab96a21bb9f45cb83991c9353381eea5a9f6fcd`).
A redirect probe served a 302 response to both the initial HEAD and GET, with a
cross-host HTTPS target whose certificate was valid for `redirect.test` and
chained to the same CA. OVMF made no request to the target and did not start the
guest; its log again contained NBP-size and unexpected-network errors without
an explicit redirect-policy reason. Report
`/tmp/ozmaos-httpboot-https-wrong-redirect-2026-12-10/httpboot-report.json`
(SHA-256 `e16b73319ff705c3c9048d746c4799a0321019f62d9d9ac363b818ab116f47be`).
These are bounded OVMF observations; they do not establish general hostname or
redirect policy for UEFI firmware.
The test uses a local CA and IP SAN. It establishes an HTTPS development guest
case, not CA policy qualification or the full 2N matrix. A separate HTTPS
post-sign-tamper case used the same TLS-enabled OVMF and CA, fetched the full
UKI over HEAD and GET, and received firmware `Access Denied` before guest init.
Its report is `/tmp/ozmaos-httpboot-wrong-signer-https-tamper-2026-12-10/httpboot-report.json`
(SHA-256 `148a02a03d3ac91f0c8dc4338062e8e5548a5235cd4addbe343022465bee3236`).
General hostname and redirect HTTPS policy, production installation policy,
anti-rollback, cached/local offline fallback, recovery policy, and physical
firmware remain open.

The slot-specific HTTP Boot runner now accepts
`OZMA_HTTPBOOT_SLOT=A|B|recovery`
and binds the selected route, expected guest marker, fetched byte count and
SHA-256 into its report. A prebuilt signed slot set may be supplied for these
transitive firmware gates with `OZMA_HTTPBOOT_SLOT_ARTIFACTS`; the runner checks
all three signatures and records all three source UKI digests. A single supplied
`OZMA_HTTPBOOT_UKI` remains A-only. This probe manually chooses the image: it
does not exercise production slot selection, update, rollback or recovery
policy.

Four fresh diskless slot-specific cases passed with the HTTP Boot enabled EDK2
stable202502 firmware. OVMF fetched the selected UKI through HEAD and GET, and
guest init reported Secure Boot enabled and the requested slot marker in each
case. The reports bind the requested URI, selected UKI digest, fetched response
digest, firmware, and guest markers:

- B over HTTP: `/tmp/ozmaos-httpboot-b-http-verified-2026-12-10/httpboot-report.json` (SHA-256 `9f8a35fd7981a8abec9bbc55d32bdf236d99fb43d396047757225eca55ada46f`).
- B over HTTPS: `/tmp/ozmaos-httpboot-b-https-verified-2026-12-10/httpboot-report.json` (SHA-256 `f929552ea6638b8d71e77033b5b58eeac353dc97804895b9c332c7e2ed448efa`).
- Recovery over HTTP: `/tmp/ozmaos-httpboot-recovery-http-verified-2026-12-10/httpboot-report.json` (SHA-256 `a4e61ff22c1672cd26aca62761075ba84f2173786cfefcc1183a4d89354a1291`).
- Recovery over HTTPS: `/tmp/ozmaos-httpboot-recovery-https-verified-2026-12-10/httpboot-report.json` (SHA-256 `b04581f9e0b4139da45280ced0358f920c22cdcb75240c5e693d80f79dfdcda8`).

The HTTP cases used firmware code SHA-256
`07c00be22080f7872e15fac20f64e16b7c77540a1401c5f16eb1e61f0d22e906`; the
HTTPS cases used the TLS-enabled firmware code SHA-256
`9c496e9a90c31f0023f848bcba5a84166936d1a10962f153ad75af059581855f`. All
four reports validate against the recorded runner and validator bytes. These
are manual boots of a prebuilt, test-signed UKI set. They do not test production
slot selection, network update, rollback, or recovery policy, and do not close
the 2N gate.

A separate EDK2 stable202611 experiment records firmware selection behavior.
The matching development firmware can be rebuilt with
`scripts/build-httpboot-ovmf-dev.sh`; this pins the upstream tag and commit,
initializes its pinned submodules, applies the same HTTP Boot/TLS/Secure Boot
defines, disables PXE, and records artifact hashes and host toolchain data in
the user cache. It is a repeatable development build recipe, not a bit-for-bit
reproducible build claim. The resulting firmware remains QEMU-only evidence.
With PXE enabled, its blocked report shows that OVMF emitted PXEClient DHCP
requests only and did not advertise or consume the HTTP Boot URI; this is a
firmware selection observation, not a hostname-policy test. Report
`/tmp/ozmaos-httpboot-edk2-202611-hostname-probe/run2/httpboot-report.json`
(SHA-256 `fb702b9ec5a844c2b56c1daac950a5189ce1ead41b1cc70d9d06e722bd2fb8d7`),
using DEBUG CODE SHA-256
`16b99989df4eced818cbd90de3cabe62e0ef8b1c5bf4869e45d8e53ea87b14e3`. A later
stable202611 RELEASE build disabled PXE and enabled network, TLS, HTTP Boot and
Secure Boot with:

```sh
build -a X64 -t GCC -p OvmfPkg/OvmfPkgX64.dsc -b RELEASE \
  -D NETWORK_ENABLE=TRUE -D NETWORK_TLS_ENABLE=TRUE \
  -D NETWORK_HTTP_BOOT_ENABLE=TRUE -D NETWORK_PXE_BOOT_ENABLE=FALSE \
  -D SECURE_BOOT_ENABLE=TRUE
```

The firmware source commit was
`556dcfb466e9f05affeaff881d738807f8156d3c`; RELEASE CODE SHA-256 was
`95ab184fe27114b2032e0477d63762cfccbd9a6b5f8a6a5782ba5d9299a605e0`. The
wrong-hostname probe received an HTTPClient request and advertised HTTPS URI,
but made no server request or guest start. Because OVMF emitted no explicit TLS
policy reason, this observation cannot distinguish hostname rejection from
another HTTPS failure and does not qualify hostname policy. Report
`/tmp/ozmaos-httpboot-edk2-202611-hostname-probe/run3/httpboot-report.json`
(SHA-256 `366f8f4f6af3df45ce99d8b12df98ffe87e284e7480a2dbfb2ec071f54799900`).
Both reports are registered historical artifacts and validate only with
`--allow-historical`; their exact runner and validator snapshots are preserved
in the registry.

Three additional HTTP-only wire probes ran with the stable202611 RELEASE CODE
above (SHA-256
`95ab184fe27114b2032e0477d63762cfccbd9a6b5f8a6a5782ba5d9299a605e0`). The
reports strictly validate against the current runner and validator bytes. They
retain the signed source UKI separately from the served artifact and bind the
observed HEAD/GET lengths and bytes sent:

- Malformed payload: OVMF received a complete 19-byte `OZMA-MALFORMED-UKI\n`
  GET after HEAD, then reported `Not Found`; no guest markers appeared. This is
  a single malformed-image observation, not a general image-format or Secure
  Boot rejection policy. Report
  `/tmp/ozmaos-httpboot-wire-malformed-final-2026-12-10/httpboot-report.json`
  (SHA-256
  `732eeb556a440df8c126df35db6ed6c6fc5a1cb7acd4b4979690f084c526807f`).
- Oversized declaration: OVMF received a HEAD response declaring 4,294,967,296
  bytes and made no GET request or guest start. This does not establish a
  general firmware size limit. Report
  `/tmp/ozmaos-httpboot-wire-oversized-final-2026-12-10/httpboot-report.json`
  (SHA-256
  `af06e62a0b1d3b057e54eaf27b92842c4e2d6e537d0ae81b0b679c49f16e4156`).
- Truncated response: OVMF requested the UKI after a matching HEAD, but the
  server sent 1,048,576 of 27,026,744 declared bytes before closing. OVMF
  reported an unexpected network error and no guest markers appeared. This
  does not qualify retry, cache, or offline behavior. Report
  `/tmp/ozmaos-httpboot-wire-truncated-final-2026-12-10/httpboot-report.json`
  (SHA-256
  `a427618acb73735141ea2187cdbb5ffe45ef07d55bf71db1f3334d828b184104`).

These are bounded observations for this HTTP-enabled stable202611 firmware and
test-signed source image. They do not qualify production image-format policy,
transport security, retries, offline fallback, or physical firmware.

A separate QEMU development subcase booted a
signed installer UKI over UEFI HTTP Boot with Secure Boot enabled. The guest
verified an empty virtual disk, wrote and hashed a prebuilt signed A/B disk
image, and then a network-disconnected boot selected installed A. The retained
report is
`/tmp/ozmaos-network-install-qemu-http-2026-12-10/network-install-report.json`
(SHA-256 `470c2451ce6052da2934f59f47f78d54a916d901978cb4b0fa7b06f54bbd2281`).
This only exercises a prebuilt-image writer and local-A boot; it is not a
general-purpose installer, production install policy, or B update/rollback
test. In its report, target-disk and NIC attachment flags describe the QEMU
runner configuration; the empty-target, verified-write, Secure Boot and
selected-generation markers come from retained guest logs. See
[the QEMU network-install probe](network-install-qemu-dev.md).

An independent HTTP outage probe used the HTTP Boot
enabled EDK2 firmware, observed an `HTTPClient` DHCP request and the advertised
option 67 URI, then kept the HTTP server unavailable. OVMF made no complete UKI
fetch and guest init did not run. This is firmware-observed fail-closed
behavior for a diskless HTTP Boot attempt; it does not exercise an in-guest
offline policy, a cached image or local fallback. Its
report is `/tmp/ozmaos-httpboot-server-unavailable-2026-12-10/httpboot-report.json`
(SHA-256 `7f121778cea0a7b0b48bc956a480c04729f10bf4bf06b93476f794a3a5d0d178`).

### Historical report provenance

Validation is strict by default: the runner and validator bytes at the paths
recorded in a report must match its recorded sizes and hashes. Twelve earlier
HTTP Boot reports were produced from working-tree versions that are not the
current scripts. `--allow-historical` accepts only those exact report SHA-256
values and their recorded `source_revision` and runner/validator provenance
tuples from [`httpboot-historical-provenance.json`](../scripts/httpboot-historical-provenance.json).
The exact source blobs were recovered from reachable commits and retained as
content-addressed files under `scripts/httpboot-historical-snapshots/`; the
report's `source_revision` can differ from the commit containing its exact
source blobs. Historical mode verifies those snapshots, then still runs the
current semantic checks and verifies the report's retained QEMU, DHCP, UKI,
firmware, and access-log artifacts. Where the older reports omit duplicated
HTTPClient/URI fields, the validator derives those values from the hashed DHCP
log. The old server-unavailable run did not create an HTTP server log; its
no-request result is still checked against the retained access and DHCP logs.

Use the opt-in form only for a registered report:

```sh
python3 scripts/validate-qemu-httpboot-report.py --allow-historical \
  /tmp/ozmaos-httpboot-wrong-signer-http-positive-2026-12-10/httpboot-report.json
```

The stock Ubuntu OVMF PXE-E99 report is not in the registry because it does not
show an HTTPClient DHCP transaction. The hostname and redirect reports remain
strictly validated against the current source; their report files only received
an updated validator provenance record after this validator changed, with no
QEMU or artifact evidence altered.

## 2N closure boundary (2026-12-11)

Freeze the QEMU/EDK2 development profile and finish this matrix before adding
more firmware variants or network-boot features:

The HTTP Boot and network-install runners default to the pinned EDK2
stable202611 CODE built by `scripts/build-httpboot-ovmf-dev.sh`, together with
the distro SnakeOil VARS template used by the current development evidence.
The two artifact hashes define the selected QEMU firmware profile and are
captured in each report. `OZMA_OVMF_CODE` / `OZMA_OVMF_VARS` and the
network-install equivalents remain available for explicit fixture selection.

- signed A, B and recovery over HTTP and HTTPS with no local disk, Secure Boot,
  and the selected slot observed in the guest;
- unsigned, wrong-signer and post-sign-tampered images rejected before guest
  init;
- wrong CA, hostname and redirect recorded as bounded observations or explicit
  unsupported claims where firmware gives no policy reason;
- server unavailable, malformed, truncated and oversized image handling;
- signed network install to an empty disk, verified and booted locally;
- explicit anti-rollback and offline-fallback declarations. Mark unsupported
  where no trusted counter or durable cache exists.

A pass is `guest-tested` with `qualification=none`. Public CA policy,
production firmware, physical board behavior, production install/update policy,
durable diskless state and hardware power loss remain separate gates. Use the
[roadmap closure boundary](project-roadmap.md#2n-closure-boundary) as the
authoritative scope; do not expand it while the gate is open.

## Non-goals

- No claim that every UEFI firmware supports HTTPS Boot or validates
  certificates consistently.
- No userspace TLS fallback counted as firmware HTTPS Boot.
- No anti-rollback claim without a trusted freshness source.
- No persistence claim from a network boot alone.
- PXE/iPXE and vendor-specific network boot are optional later paths, not the
  first 2N gate.

## Network-install probe (2026-12-11)

The network-install subpath passes a local QEMU run using the HTTP-Boot-enabled
OVMF build. Firmware requested HTTPClient DHCP options, fetched the signed
installer UKI, and the installer wrote the prebuilt A/B disk image to an empty
virtual disk and verified its complete SHA-256. A second boot with no NIC
selected installed A with Secure Boot enabled. Report
`/tmp/ozmaos-network-install-active-2026-12-11/network-install-report.json`
(SHA-256 `0cd665d0341b4837fff09d9a1dafffc09e46a4fd0fb315160516362d927f8eda`);
the installed and expected disk SHA-256 values both equal
`69faf57e9de54c2c8ff7a52e22bcc5050c458129cfa005f945bac26b1b84a838`.
This is development evidence with a provisional kernel and test signer. The
installer writes a host-prepared raw image wholesale; it does not qualify
partitioning, existing-disk or reinstall policy, B selection, rollback,
anti-rollback, or physical firmware.

## Pinned-profile follow-up (2026-12-11)

The selected OVMF CODE is EDK2 stable202611 RELEASE
(SHA-256 `95ab184fe27114b2032e0477d63762cfccbd9a6b5f8a6a5782ba5d9299a605e0`)
with the pinned SnakeOil VARS template
(SHA-256 `e25af2aa8aa3e36e387875eda74249a553bdeb8e18e360b8528f1e029b375f6b`).
Unsigned UKIs were fetched and rejected by Secure Boot before guest init over
both HTTP and HTTPS. Reports:

- HTTP: `/tmp/ozmaos-2n-unsigned-http/httpboot-report.json` (SHA-256
  `88d72c35c33536a120d4eefcfa3a43d97730c8f500f3d085b4fc2c2af14f581c`).
- HTTPS: `/tmp/ozmaos-2n-unsigned-https/httpboot-report.json` (SHA-256
  `c7a36109f2c3e43fdc5377053c51df87ffc92b3b92e84390b5572148e3231ac1`).

All six signed A/B/recovery HTTP/HTTPS reports under
`/tmp/ozmaos-2n-signed-current-working-tree/` now pass with the current runner
and validator against the pinned CODE/VARS. The report SHA-256 values in
A/HTTP, B/HTTP, recovery/HTTP, A/HTTPS, B/HTTPS, recovery/HTTPS order are
`f54a92ef3942a44d38c639804d1b908f19b8c7ea6bc395b0d14a03be9bea9a70`,
`b586bac74e4d02aad0b269f57010dd6b1cbbcdea57337a283af0aab83bc04d22`,
`fdece2c59f4c53890d5a99a6f3865d6be92b49e02f8d193dc571e94877537321`,
`fa21ce37fd802645527fc644fcb38c08e91e7da088cd8390e2fd2e1966021429`,
`c8431e15b726ac97b155293eba109464e9b3df20fb4113579db1710073da1b24`, and
`8423e1da4fcb43a19c591ebcd545204c13f858428a9fa6329016aeea83a57b27`. The
runner SHA-256 is `214f9c5b1d55fa1d7e60802be063eac10f04faceb7724307effb7ed1d35c5613`
and validator SHA-256 is `e5b402fce55bbc1e20598b777191f315b60eb783dfddc24a09c8fc417913d0fd`. The initial 2026-12-11 network-install report used older stable202502 CODE.
That evidence has been superseded by a pinned-profile rerun:
`/tmp/ozmaos-2n-current-install/network-install-report.json` (SHA-256
`7e814de8282f0452edac38e5c2012c6012739f1ea6ee6effd2b3a890b7efbf08`). It
verified the empty-disk A/B image and booted installed A with no NIC; B was
present and hash verified but not separately booted. This does not establish
update, rollback, or anti-rollback behavior. Final-profile wrong-signer and post-sign-tamper rejection now pass over HTTP
and HTTPS. Reports are in `/tmp/ozmaos-2n-final-signature/`: wrong-signer
HTTP/HTTPS SHA-256 `2295362c1566ac9f2051c98f238c686942f7e8454d956fb48a1e67e09ce7c1fa`
and `5370e3b4e3d2d358525da5d85ddf909f22e3e345a7ab6e27e66adb62a1b6eadd`;
tampered HTTP/HTTPS SHA-256
`158e07b251862c0bc2ba89f37cdc3f7ecb474875a58ba86036bd5d96128f6fa2` and
`13729eab09578f3ac26640586f6d2e2e87e31e91defbbfc0159af28444dff1e0`. All
were strictly validated under the pinned CODE/VARS and current runner. Wrong-CA, hostname and cross-host redirect probes now pass against the selected
profile and current runner. Reports are in `/tmp/ozmaos-2n-final-tls/`: wrong-CA
SHA-256 `d8dc7dc04274e995024921a00aff4c698181e312bd20450b8b100435861a317a`,
hostname `4ff4412ac42e567a483a37b2114acc856dc101b02d6ddd97e3ff4d095cc9bd27`,
and redirect `834cdceabf8c60072dcc96a3af37a353aa7b8b653911b3fdfd8cfedefd345bdb`.
They remain bounded firmware observations; OVMF gave no explicit TLS policy
reason. Malformed, truncated and oversized HTTP observations have now passed against
the selected profile/current runner. Reports are under
`/tmp/ozmaos-2n-current-behavior/`: malformed SHA-256
`5b0a4b09ff32c940480159da8a1b87391f9ab3c16dc178c0ac9cac087f88527e`, truncated
`29efa7592ff9169d862d67a5fc78cfcc3c68f10b59a82513a8e82b79d073e890`, oversized
`954ddb79444bf34e02c28dfbba1992e9b2b8473944575eedd52926704676cce5`. The
first fetched a full 19-byte malformed body without guest start; the second
received only 1 MiB of the declared 27,026,744-byte image before the transfer
failed; the third received a 4 GiB HEAD length and no body request. The bounded
2N QEMU/EDK2 development gate is complete as `guest-tested`, `qualification=none`.
Anti-rollback and offline fallback are unsupported without a trusted monotonic
counter and durable cache, respectively. Public CA policy, production firmware,
production update/install policy, durable diskless state, and physical hardware
remain separate gates. A current HTTP server-unavailable run passed
with the pinned CODE/VARS and current runner:
`/tmp/ozmaos-2n-current-behavior/server-unavailable-final/httpboot-report.json`
(SHA-256 `06256e7159000af661b851cf047ff16bab0fa868ce5347a76861d6a12035429b`).
It establishes only that this OVMF build did not fetch a UKI or start guest init
when the server was unavailable; it says nothing about cached or local fallback.

The bounded 2N QEMU/EDK2 development gate is complete with `guest-tested`
evidence and `qualification=none`. Anti-rollback is unsupported without a
trusted monotonic counter; offline fallback is unsupported without a durable
trusted cache. Wrong-CA, hostname and redirect remain bounded firmware
observations; OVMF emitted no explicit TLS policy reason, so no specific policy
enforcement result is claimed. Refresh hosted CI after committing the current
runner changes before starting the next execution stage.
