# Bounded reference-build plan: dashboard to recovered Core

## Scope and execution rules

Prove one narrow slice: a dashboard app with a compact status protocol and one
private setting, running on a QEMU OzmaOS Linux Core and a named Windows host;
the Core status subscription is forced through kernel QUIC. Then interrupt a
Core update and prove authorized recovery and setting readback. This is a
reference slice, not a physical-board or product release.

This repository contains the OzmaOS runtime, bindings, image scaffolding, and
conformance work. Canonical portable-app schemas, mapping-bootstrap profiles,
and host SDK contracts remain owned by
[`ozma-sdk`](https://github.com/ozmalabs/ozma-sdk); the QUIC adapter, TLS trust,
and live carrier tests belong in the Ozma transport repository; kernel/image
work belongs in the selected kernel/image build repository. Keep canonical
contract and external implementation issues/PRs with their owning repositories,
and record URLs, commit IDs, and artifact digests in the task report here. Do
not fork or copy canonical SDK contracts into `ozmaos`.

Boot media is a profile choice. Local signed slots are the current QEMU
evidence path; UEFI HTTP(S) Boot and network install are qualified separately
by 2N. They are not prerequisites for the local dashboard slice, and no profile
may assume local storage unless it declares that requirement.

At task start, check prerequisites and record one of `ready`, `blocked` (with
owner/dependency), or `passed`. Stop the blocked gate at its blocker; continue
independent and transitive work with provisional inputs. Do not replace a missing
security check with a skip or fallback. Every result includes exact host/guest
versions, command, source revision, input fixture, artifact digest, expected and
actual outcome, and retained evidence. Distinguish `model-tested`,
`guest-tested`, `native-host-tested`, `kernel-path-security-qualified`, and
`physical-board-qualified`; one label never implies another.

**Prerequisite record (2026-12-07): 0A contract existed; execution remained
blocked before host qualification at that time.** The SDK registers draft
`org.ozma.portable-app/1` first merged at SDK commit `4207a77`; this plan pins
the canonical contract baseline at `0dfbc505050e59d05129d9a7d8530ae969705a2d`; the portable-app, boot-integrity, generation-management and mapping-bootstrap paths are byte-identical to the earlier `5a99252` snapshot.
It
defines host-authenticated app context, required/optional capability grants,
private settings receipt/revision semantics, bounded logging and typed denials.
The schema and golden vectors are envelope/model evidence, not a qualified
provider. The app does not receive ambient filesystem, object-store, library
search or media-byte access. Private settings are host-bound app-scoped key/value
state, not storage-view entries. V1 has no settings-delete operation; JSON null
is a value, and replacement/removal is not secure-erasure evidence. See the
canonical SDK profile and [object-storage profile](https://github.com/ozmalabs/ozma-sdk/blob/main/spec/prose/profiles/object-storage.md)
for filesystem/object semantics. The old submodule gitlink may not contain this
contract; pin/update it only through a reviewed Ozma dependency change. The
2026-12-09 recheck below passes 0A contract/vector consumption. 1A/1B/2C still
require provider, carrier or host qualification as detailed in the gate table. No production-qualified kernel/QUIC tuple, trust policy, module-signing
pipeline, or QEMU Core image pipeline has been selected. A pinned external QUIC
candidate is under provisional QEMU development evaluation; it does not replace
production provenance or security qualification. Record owning issues and
revisions as they are selected. Recheck this list at each task start; do
not report plan rows as executed merely because fixtures were written.

**Recheck (2026-12-09): provisional development lane is active; qualification
remains separate.** The initial repository audit at `0c38113` found the local
`ozmad` bootstrap, enrollment and generation-verification models, but no pinned
SDK contract or executable 1A/1C/1D harness. Follow-up read-only history review
verified the canonical SDK snapshot and ran 0A's dashboard fixture suite. The
native providers, QUIC carrier, generation-management provider, and boot-
integrity appraiser remain absent. The provisional QEMU smoke, Secure Boot and
boot-count runs are for development only. Use provisional inputs for local models
and QEMU work; missing production
kernel/image inputs do not stop unrelated development. This does not waive a
security assertion or make a qualification gate pass. No provider, production
image/recovery qualification, kernel-path security qualification or
physical-board qualification is claimed.

**Canonical SDK pin verified:** read-only history was fetched from
[`ozmalabs/ozma-sdk`](https://github.com/ozmalabs/ozma-sdk). The full pinned
snapshot is `0dfbc505050e59d05129d9a7d8530ae969705a2d` (2026-12-10). The
portable-app commit `4207a77fc36307f58f508ea6bcf32b24a2626dfb`,
generation-management commit `bbb0598ee225e610c9443cca4a6bf0aeb0c99e07`,
and boot-integrity commit `e56f33ecd5b9e0892a290554ccc903ab2c5c4af2` are all
ancestors of that snapshot. The mapping-bootstrap profile and vectors, portable
app schema/example/golden, generation-management contract/handoff vector, and
boot-integrity profile/schema/golden are present at the pinned tree. Use the
full `0dfbc50` commit for 0A and 0C–0E consumption. `5a99252` remains valid
for runs recorded before 2026-12-10 because every listed contract path is
byte-identical; the earlier hashes identify feature milestones, not competing
contract versions.
The fetched SDK `main` at `0dfbc505050e59d05129d9a7d8530ae969705a2d` retains
identical bytes for every contract, fixture, example and checker path listed
below, so the pinned snapshot remains current for these inputs.

Pinned contract evidence (identical at `5a99252` and `0dfbc50`):

| Gate | SDK path | SHA-256 |
|---|---|---|
| 0A | `spec/schemas/runtime/portable-app-v1.schema.json` | `e4f2c7fdcc61aae1da492e0ee566de255bb54c99b5b65c5502ce055532609f9a` |
| 0A | `spec/prose/profiles/portable-app-runtime.md` | `4585d33b083b8b59a35c0caf754a0afcaa498a817e103444dd5cace0cd66608a` |
| 0A | `conformance/golden/portable-app-runtime-v1.json` | `c6941e166f2924251e306d7f792691d3e54d5f29a0cc89dcccc3df38e5885219` |
| 0A | `examples/runtime/dashboard-portable-app-v1.json` | `07aaadd877038f986a76562e6037aea6d9d9fab086c57535ceb68cecd0fbd79f` |
| 0C | `spec/contracts/generation-management-draft-1.json` | `dfae91dc1793293065735f420d7f956f2b9761aede913654339a12e1a71ce9e9` |
| 0C | `conformance/golden/managed-handoff.json` | `97877f239be3955cea672255006dc9bd051a4ba5b83690630fe36fddc8019b23` |
| 0C | `conformance/suites/core/test_managed_handoff.py` | `68fb97a1686347f9f5f9ddb1afc744b5a019bf732fec8e57f553f962e3595866` |
| 0D | `spec/prose/protocol/mapping-bootstrap-v1.md` | `1eff91520a0134f6082db6fdf1307292a7198a9623a638f8653c5c685f13d9b9` |
| 0D | `spec/prose/profiles/transport-graph.md` | `e61c13a9f6b9f436f5099c96b7ede1151a1411ab479f0a0e6f16d219b2426bea` |
| 0D | `conformance/suites/core/test_mapping_bootstrap.py` | `c1735cf9cea0571619209fd2c298543eaf791ed1667841ddec7ab4dd7f99add3` |
| 0D | `tools/mapping_bootstrap.py` | `37709c00e881b3d71329d6fa15d13d4689f7da268edff9983bd9999d767cd5f4` |
| 0E | `spec/prose/profiles/boot-integrity.md` | `16de45a79a8599b79d4a472209694ede61e1e4a8b8256899ff17abc4fda19273` |
| 0E | `spec/schemas/core/boot-integrity-claim-v1.schema.json` | `f2d5e43826f9c669040794f21f1ff32cfec4e0bf651fd1180937bbe91b53edc8` |
| 0E | `conformance/golden/boot-integrity-claim-v1.json` | `0c95140a0af0d9d9107d68ac430fd7235151fb43df8dce519dc837ee8090767a` |
| 0E | `tools/boot_integrity.py` | `91d5e7bfbea937526078e5304542097502d91855029fb84e0cb9a485e12d1e35` |

At this snapshot, the dashboard portable-app manifest validates, the six
portable-app runtime tests pass, and the pinned managed-handoff,
mapping-bootstrap and boot-integrity vector suites pass. Retained validation
evidence is recorded below. This establishes contract/vector consumption only;
it is not a provider, carrier or independent appraisal qualification.

Current gate summary (this is a recheck, not an execution report):

| Gate | Status | Evidence / unblock condition |
|---|---|---|
| 0A | passed (`model-tested`); native provider qualification pending | Pinned `0dfbc50` baseline; the schema/example/golden and SDK runtime suite validated at `5a99252` are unchanged. No qualified Linux/Windows provider is present. |
| 0B | in progress with provisional inputs; kernel-path qualification pending | A closed provisional bundle records the retained Linux `6.8.0-155-generic` kernel, harmless matching test module, BusyBox helper, module source/build provenance, and module-probe report. Manifest `/tmp/ozmaos-0b-provisional-input-bundle-2026-12-10-rerun/kernel-input-bundle.json` SHA-256 `4da05ec145a64a153a0a77088b3a1644141eb0745f1f2e30e19717a5ae291e0d`; all eleven production provenance fields remain unresolved and all qualification flags false. A separate 2026-12-12 provisional QUIC candidate report now records module load and PSK loopback stream/datagram runtime behavior, and its exact kernel/module bytes are packaged in Secure Boot A/B/recovery UKIs. The closed link report is `/tmp/ozmaos-0b-quic-uki-payload-2026-12-12-rerun/kernel-quic-uki-link-report.json` (SHA-256 `e2fda14422bc52e5883e6d02a5e84f053990d96407d8e886282c3f3dcfba9077`). This advances transitive image integration only: the UKI guests check payload presence and do not load the module; the runtime peer is same-guest PSK, the image helper is BusyBox, and the candidate `libquic` helper is not packaged there. The separate provisional QEMU input remains Linux `6.18.1-061801-generic`, SHA-256 `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`, with generated initramfs SHA-256 `62ef9d171bca664c8ebd2b79f0fa3bb2a8d595a2999cdf4fc7aa37122fc7e5cf`. No retrievable production kernel source/UAPI/helper tuple, reviewed trust profile, signer policy, or owner evidence is present; kernel-path security remains unqualified. See [provisional kernel-input bundle](kernel-input-bundle-provisional.md). |
| 0C | pinned contract/vector plus local broker/journal provider (`guest-tested`, development); backend qualification pending | The exact SDK contract, schema, handoff vector, and suite pinned at `0dfbc50` (byte-identical to `5a99252`) are vendored and hash checked. The explicitly enabled root-owned local runtime config opens the single-writer receipt journal and fixes caller/app/owner scope and effect disposition; no app request can select disposition. The provider holds a nonblocking per-journal `flock` across initialize/open; the lock must be a regular file with expected UID, mode `0600`, and one hard link. A second writable handle gets `WriterLocked` until the active handle closes. A signed QEMU app passed reconcile, inspect, exact replay, release, and disposition-injection denial; a separate boot without config denied the generation route. This exercises only the local synthetic provider. See [provider runtime and QEMU evidence](generation-management-local-provider.md). Backend execution/fencing, I/O drain, production authority, external writers bypassing the adapter lock, and distributed safety remain unqualified. |
| 0D | contract/vector consumption passed (`model-tested`); test-only broker-to-mutual-TLS relay exercised; production carrier qualification pending | The SDK `0dfbc50` mapping-bootstrap suite passes (bytes unchanged from `5a99252`). The local model now rechecks responder admission when `ready_sent()` activates payload, so revocation while the complete READY write is pending fails closed. A loopback Rustls fake-PKI harness proves fresh mutual TLS, peer-certificate pinning, a context-bound TLS exporter, replay rejection, non-first bootstrap selection, and READY-gated status delivery. A separate integration test relays the local `MappingBootstrapBrokerService` OFFER/CONFIRM/READY requests over that carrier. This remains test-only userspace evidence; no production broker carrier, production canonical descriptor, or kernel QUIC binding is integrated. |
| 0E | pinned schema/vector consumption plus local test-key appraisal and model-only SDK claim adapter (`model-tested`); producer/authority qualification pending | The local verifier checks signed boot evidence freshness, revocation freshness/status, boot incarnation, active generation and digest, Control revision, and transition receipt; the transition model consumes its output and requires every protected claim to carry fresh appraisal coverage for its active generation, including protected-to-protected activation. The adapter serializes an existing `AppraisedBoot` with explicit caller-supplied SDK references and checks active generation/digest, evidence coverage, and transition consistency. Its test signer and supplied context do not appraise measured boot or establish provider authority. No hardware evidence provider, trusted revocation source, Control authority, or independent verifier is integrated. |
| 1A | local codec/status models and test-only TLS status delivery exercised (`model-tested`); SDK descriptor fixture pinned; production profile/carrier gate remains open | The local [status wire model](test-vectors/1a-status-wire-model.md) covers the frozen flags byte, 17-byte generation/sequence/payload snapshot, latest-state schedule, malformed reset rejection, and joined OFFER/SELECT/CONFIRM/READY exchange. The exact mapping descriptor is now pinned in `sdk/c-abi/contracts/status-mapping-descriptor-v1.json` (SHA-256 `b78f7dc40b6d5ee98f3bf57a29e9760c2cac2bd55e0d8b4c7353aad8d0f108b4`), with a Core test enforcing byte equality to the TLS carrier fixture. A test-only loopback Rustls harness pins development peer certificates, binds a fresh nonce and TLS exporter, relays the local broker exchange, and sends status only after READY. Tests cover the eight valid `flags-v1` values and reject the other 248 octets. This does not establish production profile governance, production carrier, independent service authorization, or kernel QUIC path. |
| 1B | local file-provider model passed (`model-tested`); same-boot runtime broker lost-reply replay exercised (`guest-tested`, development); host-restart continuity and host-provider qualification remain open | Eleven focused tests cover isolation, replay, revisions, quotas, null, receipt recovery and process-crash boundaries. The provider caps retained idempotency receipts at 4,096: new unique writes fail with `ResourceExhausted` at the cap, exact replay remains available, and persisted state above the cap is rejected without evicting history. The 2026-12-09 trial run additionally persists revision 1 on A, commits revision 2 on B with a discarded reply, and verifies the value and original receipt after A fallback and in recovery. A signed C ABI app now sends a fixed-ID settings write, closes without reading the reply, confirms the committed value, and resends the identical frame through the runtime broker; report `/tmp/ozmaos-cabi-debug3/runtime-app-broker-e2e-report.json` (SHA-256 `716b83943ea425b72111dff49f618bd7f6108ece58aa48aa47f834267b7b04a5`) validates as development-only with `qualification=none`. This covers handler/store replay in one boot only; process restart, host-bound continuity, power-loss behavior, host identity, and production provider qualification remain open. |
| 1C | synthetic model plus local epoch-gate/cutover composition (`model-tested`); full row pending backend evidence | The file-backed local epoch gate persists monotonic epochs. A focused GenerationManager composition now advances and reopens that gate, rejects an old-token write before its callback runs, and keeps the volume held after a valid cutover receipt and epoch proof while modeled effects remain pending. Transfer and a new-token write succeed only after modeled drain. Journal parsing caps the actual read at 33 bytes and rejects content over 32 bytes, even if the file grows after its metadata check. This covers only effects routed through the local callback; arbitrary handles, filesystem/device enforcement, power loss, shared receipt-provider conformance, and distributed fencing remain unqualified. |
| 1D | passed (`model-tested`) | Local synthetic verifier/protector model follows the 1D vectors. V12 now denies an otherwise matching appraisal whose signed Control revision differs from the unlock challenge policy revision, before fake-protector release. The 18 focused unlock model tests pass. Hardware attestation and real key-release qualification remain unqualified. |
| 1E | local model passed (`model-tested`); Control/appraisal qualification pending | The synthetic [1E transition model](test-vectors/1e-mode-transition-model.md) mirrors the pinned checker's transition/duty consistency rules and now rejects protected claims whose fresh appraisal does not cover the claimed active generation after an activation that stays in protected mode. It does not prove Control enforcement, evidence authenticity, or independent appraisal. |
| 2A | passed (`guest-tested`, provisional QEMU Secure Boot trust profile) | Signed A, B and recovery UKIs booted through OVMF with `SecureBoot=1`; wrong-signer and tampered UKIs received firmware `Access Denied` before guest init. This uses a public development trust key and a provisional kernel. Kernel/QUIC qualification remains 0B/2K; trial update and durable rollback remain 3A. |
| 2N | bounded QEMU/EDK2 development matrix passed (`guest-tested`, `qualification=none`) | The pinned QEMU firmware profile is EDK2 stable202611 RELEASE CODE SHA-256 `95ab184fe27114b2032e0477d63762cfccbd9a6b5f8a6a5782ba5d9299a605e0` with SnakeOil VARS SHA-256 `e25af2aa8aa3e36e387875eda74249a553bdeb8e18e360b8528f1e029b375f6b`. All six A/B/recovery HTTP/HTTPS slot reports in `/tmp/ozmaos-2n-signed-current-working-tree/` passed with the current runner and validator against the pinned profile; report hashes and source hashes are recorded in [the roadmap checkpoint](project-roadmap.md#2n-closure-checkpoint-2026-12-11). New unsigned rejection reports pass against the current runner: HTTP `/tmp/ozmaos-2n-unsigned-http/httpboot-report.json` (SHA-256 `88d72c35c33536a120d4eefcfa3a43d97730c8f500f3d085b4fc2c2af14f581c`) and HTTPS `/tmp/ozmaos-2n-unsigned-https/httpboot-report.json` (SHA-256 `c7a36109f2c3e43fdc5377053c51df87ffc92b3b92e84390b5572148e3231ac1`). Both report firmware rejection before guest init and bind the pinned CODE/VARS profile. Current-runner wrong-signer and post-sign-tamper rejection also passed over HTTP/HTTPS with no guest markers; report hashes are recorded in [the roadmap checkpoint](project-roadmap.md#2n-closure-checkpoint-2026-12-11). `scripts/qemu-httpboot-dev.sh` accepts `OZMA_HTTPBOOT_SLOT=A|B|recovery`, validates a supplied single UKI as A-only, or verifies a supplied signed slot set before a manual diskless boot. The validator binds selected slot, route, guest marker, complete HEAD/GET, and fetched UKI SHA-256. Four fresh EDK2 stable202502 runs passed: B/HTTP report `/tmp/ozmaos-httpboot-b-http-verified-2026-12-10/httpboot-report.json` (SHA-256 `9f8a35fd7981a8abec9bbc55d32bdf236d99fb43d396047757225eca55ada46f`); B/HTTPS `/tmp/ozmaos-httpboot-b-https-verified-2026-12-10/httpboot-report.json` (`f929552ea6638b8d71e77033b5b58eeac353dc97804895b9c332c7e2ed448efa`); recovery/HTTP `/tmp/ozmaos-httpboot-recovery-http-verified-2026-12-10/httpboot-report.json` (`a4e61ff22c1672cd26aca62761075ba84f2173786cfefcc1183a4d89354a1291`); recovery/HTTPS `/tmp/ozmaos-httpboot-recovery-https-verified-2026-12-10/httpboot-report.json` (`b04581f9e0b4139da45280ced0358f920c22cdcb75240c5e693d80f79dfdcda8`). HTTP firmware CODE SHA-256 is `07c00be22080f7872e15fac20f64e16b7c77540a1401c5f16eb1e61f0d22e906`; HTTPS TLS CODE SHA-256 is `9c496e9a90c31f0023f848bcba5a84166936d1a10962f153ad75af059581855f`. These cases manually choose prebuilt test-signed UKIs; they do not exercise production slot selection, update, rollback, or recovery policy. Existing signed A, wrong-signer, tamper, server-outage, CA, hostname, redirect and network-install observations remain separately scoped. The network-install subpath passed locally: report `/tmp/ozmaos-network-install-active-2026-12-11/network-install-report.json` (SHA-256 `0cd665d0341b4837fff09d9a1dafffc09e46a4fd0fb315160516362d927f8eda`) records HTTPClient DHCP, a complete signed installer fetch, full write/hash verification of the empty target, and a NIC-free Secure Boot boot of installed A. This is development-only evidence with a provisional kernel and test signer; it has been superseded for the pinned-profile gate by the validated current report `/tmp/ozmaos-2n-current-install/network-install-report.json` (SHA-256 `7e814de8282f0452edac38e5c2012c6012739f1ea6ee6effd2b3a890b7efbf08`). Wrong-CA, hostname, and redirect cases now have current pinned-profile observations; OVMF supplied no explicit TLS policy reason, so general hostname/redirect enforcement is not claimed. Anti-rollback and offline fallback are unsupported without a trusted monotonic counter and durable cache. Final-profile network install passed with installed A booted from the hash-verified A/B image. The bounded 2N matrix is passed as development evidence; anti-rollback and offline fallback are unsupported without trusted persistent freshness state. Production install policy and physical firmware are separate gates. Three additional HTTP-only stable202611 RELEASE observations strictly validate against current sources: a complete 19-byte malformed payload GET followed by OVMF `Not Found` (`/tmp/ozmaos-httpboot-wire-malformed-final-2026-12-10/httpboot-report.json`, SHA-256 `732eeb556a440df8c126df35db6ed6c6fc5a1cb7acd4b4979690f084c526807f`); a 4,294,967,296-byte HEAD declaration with no GET (`/tmp/ozmaos-httpboot-wire-oversized-final-2026-12-10/httpboot-report.json`, `af06e62a0b1d3b057e54eaf27b92842c4e2d6e537d0ae81b0b679c49f16e4156`); and a truncated GET with 1,048,576 of 27,026,744 bytes sent before OVMF reported an unexpected network error (`/tmp/ozmaos-httpboot-wire-truncated-final-2026-12-10/httpboot-report.json`, `a427618acb73735141ea2187cdbb5ffe45ef07d55bf71db1f3334d828b184104`). All used CODE SHA-256 `95ab184fe27114b2032e0477d63762cfccbd9a6b5f8a6a5782ba5d9299a605e0`; these are bounded firmware observations, not general rejection, retry, or offline-policy qualification. See [boot and installation sources](network-boot-and-install.md#development-probe-status-2026-12-10). The earlier stock OVMF PXE-E99 result applies only to that configuration. A separate EDK2 stable202611 DEBUG/PXE-enabled report observed PXEClient only, no HTTPClient/URI, no server requests, and no guest (`/tmp/ozmaos-httpboot-edk2-202611-hostname-probe/run2/httpboot-report.json`, SHA-256 `fb702b9ec5a844c2b56c1daac950a5189ce1ead41b1cc70d9d06e722bd2fb8d7`; CODE SHA-256 `16b99989df4eced818cbd90de3cabe62e0ef8b1c5bf4869e45d8e53ea87b14e3`). A RELEASE build at EDK2 commit `556dcfb466e9f05affeaff881d738807f8156d3c` set `NETWORK_ENABLE=TRUE`, `NETWORK_TLS_ENABLE=TRUE`, `NETWORK_HTTP_BOOT_ENABLE=TRUE`, `NETWORK_PXE_BOOT_ENABLE=FALSE`, and `SECURE_BOOT_ENABLE=TRUE`; its CODE hash is `95ab184fe27114b2032e0477d63762cfccbd9a6b5f8a6a5782ba5d9299a605e0`. This run reached HTTPClient and received the wrong-hostname HTTPS URI but made no server request or guest start. The firmware gave no explicit TLS policy reason, so it does not qualify hostname policy. Report `/tmp/ozmaos-httpboot-edk2-202611-hostname-probe/run3/httpboot-report.json` (SHA-256 `366f8f4f6af3df45ce99d8b12df98ffe87e284e7480a2dbfb2ec071f54799900`). These two reports require `--allow-historical` and are registered with exact source snapshots. See [boot and installation sources](network-boot-and-install.md#development-probe-status-2026-12-10). |
| 2K | provisional image packaging and bounded module-loader probe exercised; experimental QUIC module runtime is linked to signed UKI payloads in local QEMU; hosted linkage run pending; qualification remains open | [Provisional kernel-enabled image run](kernel-enabled-image-provisional.md) stages a kernel, module, and helper into signed UKIs, checks A/B/recovery payload presence, and rejects wrong-signer and tampered images. A separate QEMU probe loads/unloads a matching unsigned test module and rejects a mismatched build for a differing `module_layout` CRC. A new provisional candidate run loaded experimental `quic.ko` and exercised PSK loopback stream/datagram behavior; a separate OVMF Secure Boot run packaged the exact kernel/module bytes into A/B/recovery images and checked Core startup and payload presence. The closed link report verifies exact kernel/module/helper digests across both source reports. Report `/tmp/ozmaos-0b-quic-uki-payload-2026-12-12-rerun/kernel-quic-uki-link-report.json` (SHA-256 `e2fda14422bc52e5883e6d02a5e84f053990d96407d8e886282c3f3dcfba9077`) validates locally; the hosted workflow now repeats and uploads this slice, with hosted execution pending. The module is not loaded in Secure Boot image guests, and the QUIC peer is a same-guest PSK fixture. This does not establish general ABI, QUIC/UAPI compatibility, signer policy, peer trust, production provenance, or hardware qualification. `qualification=none`. |
| 2B | Forced-kernel runtime and signed-app positive path plus several signed-app denials exercised in development; remaining binding/negotiation cases open (`guest-tested`, `qualification=none`) | Hosted runs `48751714630` and `48762177232` passed the candidate, independent peer roles, forced-kernel runtime probe, and signed-app positive path. Hosted run `48776040280` passed wrong-pin, revoked-pin, stale-policy, and unauthorized-profile denial cases. The signed-app unauthorized-subscription case now removes `org.ozma.status.read` from the manifest and `status_read` from the catalog grant while retaining a valid profile; local report `/tmp/ozmaos-2b-runtime-app-unauthorized-subscription-diag/runtime-app-broker-e2e-report.json` SHA-256 `9c9d80f7837c1efd57a92e7b5f316b0f5797111d2749e6faf85c8d7754a61261` shows typed session denial, zero payload, no fallback, and no peer connection. Its hosted step is part of run `48791617376`, which is still in progress. The lease enforces canonical SPKI identity equality, but signed-app wrong-identity remains inconclusive because prior runs failed before QUIC handshake. A focused composed-source regression now issues app A a real lease/token and verifies that app B/session B and a changed service ID each receive `Denied` before a status request; the zero request-attempt counter and loopback peer timeout prove no datagram was sent. Focused kernel QUIC tests (3), the forced-kernel mismatch model test (1), formatting, and diff checks passed. A separate signed-app `unavailable-kernel` scenario now composes the real forced-kernel broker with `UnavailableKernelQuicStatusSource`; it expects `backend_unavailable`, zero payload, no userspace provider access, and a peer with no connection. A dedicated QEMU CI step and report validation are wired, but hosted guest evidence is pending. MappingBootstrap operation 31 is already composed with operation 30 behind the shared READY registry, with authorization and session-grant tests; do not repeat that integration. The current-schema local unavailable-kernel report now passes validation at `/tmp/ozmaos-2b-unavailable-stub/runtime-app-broker-e2e-report.json` (SHA-256 `d0a11e2de72e94f81625db06918e2481eba3d5a99cf557dd0dcf7b7dae89f148`). It used a matching provisional 6.8.0-151 kernel/module tuple and a digest-bound link-only helper ABI stub, explicitly records `candidate_transport_used=false`, and proves typed `backend_unavailable`, zero payload, no fallback, and no peer connection. Validator tests pass 10/10. This remains local development evidence, `qualification=none`; the hosted report and a fresh positive signed-app READY-to-StatusRead delivery report remain pending. The previous local unavailable-kernel report was rejected by the current validator. Use provisional inputs as needed, but do not combine mismatched kernel modules. Production trust/revocation authority, app launch authority, ordinary image helper integration, production provenance, and 2B qualification remain open. |
| 2C | Windows settings dispatch and SQLite persistence exercised under Wine; shared broker contracts extracted, concrete Core handler composition still blocked (`native-host-tested` partial, `qualification=none`) | The Windows session dispatch boundary requires the trusted private-settings capability and operation grant, derives app scope and limits from the authorized session, rejects request-selected scope, and checks receipt replay before mutation. `SettingsAwareRuntimeBridge` routes operations 5/6 through the private-settings backend and preserves the supplied `CanonicalRuntimeBridge` path for other operations; `open_sqlite` wires in the SQLite provider. Eighteen Windows-target tests passed under Wine, covering trusted scope, bridge routing, settings bounds, SQLite get/put and reopen, CAS conflict, exact lost-reply replay, cross-instance denial, corrupt database rejection, owner policy, and untrusted-write DACL denial. Hosted run `48840677533` natively passed 24/25 Windows host-boundary tests: SQLite open/reopen and symlink cases passed, while the Named Pipe settings roundtrip failed because `ImpersonateNamedPipeClient` returned Win32 error 1368 (`ERROR_CANNOT_IMPERSONATE`) and the client received pipe error 233. A deadline-bounded `PeekNamedPipe` readiness check did not resolve it. The implementation now consumes and checks only the first big-endian frame-length byte before impersonation; the 64 KiB frame cap makes this byte necessarily zero. It retains that byte and leaves the remaining prefix and payload unread until PID/token and session authorization pass. Four focused cases cover malformed first byte, deferred frame reads, timeout, and EOF. The expanded Windows GNU/Wine suite passes 30/30, including the grant propagation checks. Hosted run `48843674070` on `c6047b7` passed the native Windows host-boundary tests, live Named Pipe client/server smoke, Core Dashboard Named Pipe smoke, and report validation; this verifies native SQLite path/reparse and pipe impersonation behavior. The overall workflow is still in progress. `ozmaos-broker-contracts` provides target-neutral operation, request, authorization, and handler contracts; `core/settings-broker` provides `CoreSettingsHandler` over `SettingsProvider`. The Windows adapter preserves every recognized operation and capability grant in `AuthorizedRequestContext`, derives app scope from the authorized session, and routes settings operations through `WindowsSettingsProvider` to SQLite. Its native Named Pipe integration drives put, get, and a non-settings operation through the Core handler/bridge; tests also cover missing capability and operation grants before provider effects, exact replay, and cross-instance denial. Broker-contract tests pass 4/4, Core broker-service tests 14/14, Core settings-handler tests 1/1, and Windows GNU/Wine tests 30/30. This completes the planned development Windows-to-Core-to-SQLite slice. The full `ozmad` Windows target still encounters Unix-platform compile errors; the dedicated host route does not make the entire runtime cross-platform. No qualification is claimed. The path-based SQLite preflight still has a replacement race between validation and SQLite open; WAL/FULL do not prove physical power-loss durability. Production catalog authority/lifecycle, general host provider conformance, and production host identity remain open.
| 3A | model passed; selector-driven counted trial/fallback/recovery subset passed (`guest-tested`, development); full matrix incomplete | A four-phase QEMU run selected signed B with a one-shot EFI entry, interrupted the trial, returned to persistent default A, and booted a manual recovery UKI that reopened a synthetic signed rejection receipt. The 259.9 systemd-boot run report validates in place: `/tmp/ozmaos-bootcount-oneshot-fixed-2026-12-10/bootcount-trial-report.json`, SHA-256 `5b0b097a5aeea12b1727d1db0152042e8c9cffc328b69da91db4b57446b2ce9c`. This remains a test-signed selector and synthetic appraisal/settings path; it does not establish health authority, physical power-loss durability, or the full persistence matrix. See [3A vectors](test-vectors/3a-trial-rollback-model.md) and the run record below. |

The 1B/3B joined QEMU runner now preserves one ext4 state disk across six boots with fresh Supervisors and brokers. The original app instance recovers the exact lost-reply receipt and value after restart; replay under a distinct app instance and under disabled root continuity each returns explicit `uncertain`. The report `/tmp/ozmaos-1b-runtime-recovery-final/3b-joined-settings-report.json` (SHA-256 `d98be5f810394f06673491f8816522a8149ce741cda06988a4f7039beed44d64`) validates as development-only with `qualification=none`. This is QEMU process-restart evidence; it does not qualify physical power loss, production identity, authority, or storage durability.

The separate `UpdateTransaction` unit model now injects failures before temp write, file sync, and rename, checking that pre-rename failures restore the prior in-memory/on-disk revision and permit exact retry. A post-rename parent-directory sync failure reports `CommitOutcomeUnknown` and requires reopen/inspection. These are injected syscall-boundary checks only; they do not expand the QEMU scenario or qualify power-loss behavior. The journal also enforces a private nonblocking single-writer lock across initialize/open; a focused test rejects a second writer until release and permits reopen afterward. The QEMU selector helper explicitly releases its transaction before reopening to inspect the signed outcome; a fresh four-phase local Secure Boot run passed and its closed report validates as development-only (`/tmp/ozmaos-bootcount-lock-fix-60s-2026-12-11/bootcount-trial-report.json`, SHA-256 `74d32f88f01d0158faefb7df744bede7a0df0c79de61f8dcacdfb810c6f62622`).
| 3B | joined model trace `model-tested`; status/settings/generation-manager app subpath `guest-tested` (development); end-to-end qualification pending | The local joined scenario in [3B local joined slice](3b-local-joined-slice.md) connects test-signed update rollback metadata, reopened settings revision/receipt recovery, signed boot appraisal for the rolled-back active generation, and transition-model acceptance; it denies a changed-generation appraisal/transition. A separate single signed QEMU app/session exercises status_read, private-settings put/get, and generation-manager reconcile/inspect/replay/release with both root-owned local configs; a missing-generation-config boot still passes status/settings and denies generation management. A four-phase QEMU app slice exercises status, seed, unread trial-B settings receipt, fallback-A exact replay, and recovery read; continuity is disabled unless both root-owned Core policy and app catalog grant opt in. The fallback app now emits a test-signed/model-appraised boot claim for active A with synthetic A-to-B activation and B-to-A rollback reason/receipt in the same retained run. Report `/tmp/ozmaos-3b-joined-resume-2026-12-10/3b-joined-settings-report.json` (SHA-256 `9acb8c50a0be2d3865f0b7094394ba5ebf81094cf207025636f309fbf6fb9b05`) validates all four phases and the claim. Appraisal, authority, and transition references remain synthetic; CI runs and uploads this QEMU bundle. The corrected full run with systemd-boot 259.9 is retained at `/tmp/ozmaos-3b-oneshot-2026-12-10/3b-joined-settings-report.json` (SHA-256 `530572e3ba173b731d6587e12120f268e1bbfe848ed0368e600eb7fff461abc7`) and passes the strengthened report validator; the corrected change still needs a hosted rerun. The separate-run 3B evidence join report at `/tmp/ozmaos-3b-joined-evidence-bundle/3b-evidence-join-report.json` validates the 3A and 3B child reports and fresh model trace, confirms their shared provisional kernel digest, and remains explicitly separate-run evidence (SHA-256 `f6ffee2215cccd395cc2577f4bc17831285a1713bfb640c8940bdf8f9421c649`). The four-phase runner now drives Core `UpdateTransaction`: seed initializes the pending trial, sets a lowercase `LoaderEntryOneShot` glob for counted B while persistent default remains A, fallback records `applied-and-reopened active=active-A` with the rejected trial, and recovery reopens the journal to record the synthetic rejection. `systemd-boot` consumes the one-shot B selection, decrements its counted alias, and boots persistent default A on the next restart. Its boot claim uses synthetic test-signed evidence and a model verifier, not independent boot appraisal or production authority. Test authorities and process-crash storage remain synthetic. The opt-in `AppraisedStatusSubscription` model also gates snapshot acceptance and visibility on a matching, fresh protected `AppraisedBoot`; this remains synthetic model evidence and is not wired into the runtime broker. Full pass criteria still depend on authenticated dashboard/transport, authoritative update/recovery, remaining child gates, and qualified security evidence. See [joined local provider evidence](generation-management-local-provider.md). |

The SDK registered the draft boot-integrity profile and
`org.ozma.boot-integrity-claim/1` at merged commit `e56f33e`. Both that commit
and the earlier `bbb0598` generation-management and `4207a77` mapping-bootstrap
milestones are ancestors of the coherent SDK snapshot pinned below. The record
contains one `claim.status`, a revocation observation, generation roles,
appraisal references, and base-bound mode/activation/rollback transitions with
requester, approval, decision, policy revisions, receipts and duties. Flexible
mode names effective Control revisions; rollback includes a reason. The
structural checker `tools/boot_integrity.py` validates consistency and a pinned
relying-party rule. It does not verify cryptographic signatures, measurements,
or that a named verifier actually ran. A schema-valid claim or a self-report
remains untrusted absent the selected provider's independent appraisal.
`08-ota.md` remains an older update sketch and is not the attestation or
enforcement mechanism. ChromeOS (production) and CachyOS (development) are
informative comparisons only, not conformance claims.

The SDK's generation-management service contract was added at reviewed SDK
commit `bbb0598` (draft revision 1). Its `reconcile`, `inspect`,
`cancel` and `release` operations provide scoped generation receipts and
idempotency/recovery semantics. The SDK mapping-bootstrap/transport-graph draft
was added in `4207a77`; it negotiates a mapping only over a fresh authenticated
ordered/reliable bidirectional channel. Neither addition qualifies OzmaOS lease
issuance, backend fencing, effect drain, data-plane delivery, peer trust
enforcement, or cutover. Before runtime, mesh-handoff, or transport work starts,
pin the applicable contract and fixtures, then define the OzmaOS binding scope,
durable receipt journal, carrier preconditions, external-effect reconciliation
and backend proof needed for each state. Keep `uncertain` held; do not treat
prepared/released as exclusive ownership, or successful mapping negotiation as
service authorization or delivery.

**0B inspection result:** the inspected Ozma transport adapter is explicitly a
stub: readiness is false and bind/connect return `NotImplemented`. The current
`dev/kernel-build/` path targets Linux 6.12.74 for USB gadget modules, not
linux-next QUIC. No QUIC module source, matching UAPI/TLS helper, QUIC kernel
config, or module-signing/image path was found. Existing userspace pinning is
not implemented by the kernel path, so no kernel trust-profile gate can pass.
The new [provisional kernel-input bundle](kernel-input-bundle-provisional.md)
records the already-retained arbitrary kernel/module/helper bytes and their
existing module-loader report in a closed, hash-bound manifest. Its production
source/config/toolchain/UAPI/signer/trust/update fields are explicitly
unresolved, and all qualification flags are false. It does not close the
inspection gaps above. The prerequisite for kernel-path qualification remains
an owner-provided retrievable kernel commit that contains the datapath/UAPI,
the matching userspace helper, and a reviewed peer-trust design. Continue
development harness and QEMU work with provisional inputs where useful; the
missing tuple blocks kernel-path qualification, not transitive implementation.
Do not claim kernel QUIC support until the enforcing adapter and its trust
inputs exist and are tied to an image generation.

The SDK added mapping bootstrap v1 at `4207a77`; this plan pins it through the
coherent SDK snapshot below.
It is an optional negotiation over a fresh authenticated, ordered, reliable,
bidirectional octet channel—not a kernel-QUIC protocol or trust substitute.
Before reusing it for the dashboard, specify and pin the actual mapping
descriptor, attachment/service/caller binding, direction, framing, delivery and
failure semantics. A carrier may enter the bootstrap gate only after proving
those channel preconditions and current peer/service authorization. Successful
SELECT/CONFIRM/READY does not establish the requested service operation's
authorization or delivery; the operation and transport path still need their
own end-to-end evidence.

## Frozen v1 fixtures

### Portable application fixture (SDK draft baseline; host qualification pending)

Use the canonical SDK schema and vectors for app identity/digest, host-authenticated
context, required/optional capability negotiation, private settings, bounded log
request and typed denial. The dashboard status subscription and compact wire
binding remain separate contract work: do not invent app capability IDs or infer
that the portable-app profile defines transport subscriptions. Exercise missing
required capability rejection before side effects, explicit missing-optional
reporting, `accepted` versus `committed(revision)`, and lookup after a lost reply
using the original request ID. Preserve SDK idempotency/revision-conflict and
declared crash-model semantics. Use the canonical dashboard manifest unchanged
on Linux and Windows. The manifest declares `settings.namespace`; the host binds
it to authenticated app identity at activation, and keyed requests cannot select
a namespace. On each host, give two authenticated apps the same namespace and key,
write different values, and verify that each reads back only its own value. V1 has
no delete operation (`value: null` stores JSON null). Do not equate settings with
filesystem objects, or report replacement/unlink as secure erasure. Exercise
bounded-log drop/quota and typed denial. Same source and manifest; native builds
per host. A receipt lookup is scoped to the authenticated app instance. After
restart/update, recover it only if the host can re-establish that same instance
binding under current authority; otherwise preserve `outcome_uncertain` and do
not retry as a new write. The SDK does not define cross-instance receipt rebinding.

### Compact status wire fixture

`flags-v1`: `online=bit0`, `muted=bit1`, `charging=bit2`; bits 3–7 MUST be zero.
Exact payload for `(true,false,true)` is `0x05`. Bind canonical schema bytes,
field ordering, widths/endianness, unknown-field policy, required feature set,
profile ID/revision, digest algorithm/domain separator, delivery semantics and
channel/session context. Pin byte-for-byte binding and digest vectors in the
SDK. Never hash native struct layout or serializer-dependent output.

`indicator-snapshot-v1` means latest state wins. Stream binding is ordered. The
datagram envelope carries subscription generation and sequence. Fixture sends,
in order: `(gen 1, seq 7, 0x01)`, `(1,9,0x05)`, duplicate `(1,9,0x05)`, delayed
`(1,8,0x02)`, old generation `(0,99,0x03)`. Expected: accept first two; mark
duplicate idempotent; reject last two as stale; visible state remains `0x05`.
New generation begins with an explicit full snapshot. Event-stream profiles
report gaps and require resync. A side-effecting command is not a snapshot: it
requires a request ID and durable deduplication at the effect boundary or
returns `outcome_uncertain`; it is never blindly retried. Equal payload encodings
with incompatible delivery semantics do not bind.

### Kernel transport trust profile

Before implementing a live gate, publish a versioned profile specifying:

- which peer identity the pin identifies and how it binds to authenticated TLS;
- exact certificate/public-key pin type, rotation overlap and revocation rules;
- TLS profile, ALPN, server-name rules, stream/datagram policy;
- subscription authorization claim and exact dashboard status capability;
- revocation freshness maximum and behavior when the revocation source is stale;
- negative fixture identities, wrong pins, unauthorized subscription and
  expected typed errors.

Map each check to code that enforces it. If the kernel/libquic path cannot
enforce a required check, stop: do not weaken policy or pass the kernel gate.

## Current execution order (2026-12-11)

The reference-path priorities below identify dependencies, not a freeze on
project work. Continue independent build families, FS providers, mesh/storage
models, and adapters in parallel. A blocked gate blocks only work and claims
that depend on it. Use reproducible provisional kernel/image inputs for
transitive development; keep qualification evidence separate.

1. Hosted run `48699955566` on `1720c3e` and `48702220931` on `166229e`
   passed. Run `48704925423` on `e8e9185` failed in the
   ABI tests on a stale 1.11 expectation and in Core checks on stale normative
   source digests. Those fixes are committed. Runs `48711005119` on `698668b`
   and `48711760446` on `ff8d350` both failed in independent-peer QUIC QEMU
   because the runner required `runtime-libraries/lib`; the candidate closure
   can be under `lib64`. Their Windows/macOS SDK and family jobs passed. The
   runner now accepts either directory and fails clearly if both are absent.
   Hosted run `48714747023` on `4209d34` failed Core local checks because three
   existing assertions still accessed the provider field before its new wrapper;
   run `48715045855` on `c4dda18` confirmed the same failure. In `48715398548`,
   Core passed default checks but failed compiling the QEMU smoke feature on a
   second wrapper assertion. That fixture now uses an independent call counter.
   Run `48717450167` on `26cce27` is in progress; it includes that feature fix.
   The Windows dispatch callback now also receives the validated request ID to
   preserve retry identity, but that correction is not in this run. Default,
   QEMU-smoke, and optional-feature compile/Clippy checks pass locally. Do not
   claim the branch green; capture Core Edge and QUIC results from a rerun.
2. The bounded [2N QEMU/EDK2 development profile](project-roadmap.md#2n-closure-boundary)
   is now passed as `guest-tested`, `qualification=none`. Anti-rollback and
   offline fallback are explicitly unsupported without trusted persistent
   freshness state.
3. The bounded [3A/3B development slice](project-roadmap.md#3a3b-closure-boundary)
   passed in hosted run `48681172159` as one six-boot joined invocation. Its
   report is recorded in the roadmap checkpoint. Keep full 3B blocked on the
   2B forced-kernel session and full 2C native Windows provider.
4. The 0B provider seam and bounded 2C Windows development broker now have
   hosted executable evidence. Continue the open 0B qualification and 2C
   contract cases; neither is closed by the current development reports.
5. Advance 2B using provisional inputs. Two separate QEMU guests have passed
   Ethernet reachability and candidate `func_test` in both role assignments;
   both endpoints used the provisional kernel candidate and both peer processes
   exited 0. This is development evidence (`qualification=none`), not 2B
   closure. The kernel client also completed handshake, stream and datagram
   checks against independent quic-go v0.48.2 server software with a test-only
   local trust anchor. Reverse direction also passed: a quic-go v0.48.2 client
   completed handshake, bidirectional stream, and datagram checks against the
   kernel server; both peer processes exited 0. These results are development
   evidence only and do not establish production peer trust. Logs are under
   `/tmp/ozmaos-quic-user-peer/socket-peer/`. The pinned-candidate GnuTLS
   helper now builds an authenticated client API that returns peer SPKI and
   exporter evidence after chain, hostname, TLS 1.3,
   ALPN, and root-supplied pin checks. The PSK QEMU lane does not exercise that
   API. `core/ozmad/src/kernel_quic_lease.rs` now contains an uncomposed
   fail-closed lease scaffold binding app/session scope, status profile, helper
   evidence, Linux socket cookie and revocation freshness. The default source
   returns no lease. The optional Linux `kernel-quic-helper` FFI connector
   translates the patched helper output, and its default revocation authority
   denies issuance. A committed, feature-gated development source now opens
   and leases its own candidate socket, then reads a bounded `StatusRead`
   response over that socket under an explicit root-owned policy and test
   revocation fixture. Runtime adapters bridge `AppSessionContext` to
   `RuntimeContext` and deny Health. `main` now reads a root-owned
   `/etc/ozma/forced-kernel-status.json` selector; selecting `kernel` disables
   the ordinary userspace provider and fails closed until the authenticated
   source is composed, while a missing file remains unavailable. A
   standalone static-musl development probe now links a binary referencing
   `kernel-quic-helper` successfully and contains the authenticated-handshake,
   send, and receive symbols. This is linkage evidence only, not runtime-image
   integration or hosted `StatusRead` execution; the helper is not yet wired
   into the Core image. A root-owned forced-status selector can validate the
   development policy path when the helper feature is present, but selection
   still leaves the source uninstalled and disables userspace fallback. A typed
   development policy/source factory now validates app-session binding fields
   and caps revocation freshness. The boxed handler is installed only when the
   helper feature and both policy/source validations succeed; otherwise forced
   mode remains unavailable with no userspace fallback. The source uses client role with one IPv4 endpoint. A final pre-delivery hook rechecks the lease and
   fixture revocation with a refreshed Unix clock and rejects clock rollback;
   the candidate UAPI confirms the stream/datagram flag values. A residual
   revocation race remains after the fixture check because there are no
   authority lock/permit semantics. Live revocation authority, authenticated
   server-role handling, robust authority synchronization, runtime helper
   linkage, and runtime integration remain open. Preserve typed
   `backend_unavailable`, zero status payload, and no userspace fallback when
   the enforcing path is unavailable. Production kernel/QUIC provenance, pin,
   revocation authority, and trust profile remain qualification work.
6. Continue independent tracks in parallel. Resume or expand them according to
   their own evidence and dependencies; no open reference gate is a global
   stop.

The plan's full matrix remains the eventual target. This order changes when
work starts, not what the gates require; a bounded pass must still state every
deferred claim.

## Bounded tasks

### Implementation execution record

#### Canonical SDK contract and vector validation (2026-12-09)

- Source: `https://github.com/ozmalabs/ozma-sdk`, commit
  `5a99252da31e8d0be9aaa2a19b164635be9a4349`. Host Python `3.12.3`.
- Input: `examples/runtime/dashboard-portable-app-v1.json`, SHA-256
  `07aaadd877038f986a76562e6037aea6d9d9fab086c57535ceb68cecd0fbd79f`;
  schema SHA-256 `e4f2c7fdcc61aae1da492e0ee566de255bb54c99b5b65c5502ce055532609f9a`;
  golden vector SHA-256
  `c6941e166f2924251e306d7f792691d3e54d5f29a0cc89dcccc3df38e5885219`.
- Commands at the pinned SDK checkout:
  `python3 tools/validate-portable-app.py examples/runtime/dashboard-portable-app-v1.json`
  and `python3 -m unittest discover -s conformance/suites/runtime -v`.
- Expected: dashboard example validates and shared runtime conformance suite
  passes. Actual: manifest reported `valid`; **6 tests passed, 0 failed**.
  Retained output: `/tmp/ozmaos-sdk-0a-validation-2026-12-09.log` (SHA-256
  `2d297d6dc506c0d17b002ea51d2d6c1f204ebfa59feae7cf57a50aae48b5da63`).
- At the same SDK commit and host, commands
  `python3 -m unittest discover -s conformance/suites/core -p 'test_managed_handoff.py' -v`,
  `python3 -m unittest discover -s conformance/suites/core -p 'test_mapping_bootstrap.py' -v`,
  and `python3 -m unittest discover -s conformance/suites/core -p 'test_boot_integrity_claim.py' -v`
  passed respectively **1**, **4**, and **11** tests. Retained output digests:
  0C `/tmp/ozmaos-sdk-0c-validation-2026-12-09.log`, SHA-256
  `250f7f7c1afa5c1bbd61ab95f34cc6a8771620013f657b1cf401fae10255b315`;
  0D `/tmp/ozmaos-sdk-0d-validation-2026-12-09.log`, SHA-256
  `00cad68e1cf9e58455614d3dbd1e1eb4a4830b8a051639616b8694c2e960671c`;
  0E `/tmp/ozmaos-sdk-0e-validation-2026-12-09.log`, SHA-256
  `f584747236a6fc5b393dc101b5937593168dc7c98d6f5ee086eb1eaf01a2cd9d`.
- The 0C and 0D suites test SDK models, not an OzmaOS receipt provider or
  authenticated carrier. The 0E suite checks claim structure and vectors; it
  does not independently appraise signatures, measurements, or a verifier.
- These results pass 0A's contract/vector consumption check and validate the
  SDK model suites for 0C–0E. Native providers, durable receipt effects,
  transport delivery and independent boot appraisal remain separate tasks.

#### 1B local private-settings provider model (2026-12-09)

- Source: repository base `0c38113` plus the uncommitted implementation in this
  worktree; canonical contract `ozma-sdk` commit
  `5a99252da31e8d0be9aaa2a19b164635be9a4349`. Host: Linux
  `6.8.0-151-generic`; Rust/Cargo `1.100.1`. The host supplies trusted app ID,
  manifest namespace, capability grant, app-instance reference and continuity
  decision; settings requests contain no namespace. Data is isolated by
  app/namespace, receipts by app/namespace/request ID and the authenticated
  instance binding. Different-instance receipt lookup returns uncertainty.
- Added `core/ozmad/src/private_settings.rs`, included only under `#[cfg(test)]`
  in the `ozmad` harness. The local file provider declares
  `process_crash` durability and atomically persists settings and receipts via
  temp-file write, file `sync_all`, rename and parent-directory `sync_all`.
  Temp files are mode 0600 on Unix; an existing store with group/other access
  fails closed. The single-writer path and parent directory must be reserved by
  the host. Parsed JSON `Value` input relies on the trusted SDK envelope parser
  to reject duplicate object keys before parsing.
- Focused command `cargo test -p ozmad private_settings -- --nocapture` passed
  **11 tests**. Full command `cargo test -p ozmad` passed **76 main-binary tests
  and 2 signing-CLI tests**. `cargo clippy -p ozmad --target
  x86_64-unknown-linux-musl --all-targets -- -D warnings` and `cargo build -p
  ozmad --release --target x86_64-unknown-linux-musl` passed. Retained full
  outputs: `/tmp/ozmaos-build-plan-tests-final-2026-12-09.log` (SHA-256
  `ad87190421571aea14d205f16219b10ccd9e13065ddf6aa6f3cf2e5e83ab2af4`),
  `/tmp/ozmaos-build-plan-clippy-final-2026-12-09.log` (SHA-256
  `7a7a91b86baee64c3d672862746666e599f4ca8772de9325ea645add6b521be2`), and
  `/tmp/ozmaos-build-plan-release-final-2026-12-09.log` (SHA-256
  `92434e198f27984c035c376ec77a7cf9e6ebdde782f8ccb1336ae3329b66ddb7`).
  Provider source SHA-256:
  `18491aa125f6ecfbe60da898a7bf0743a440f062587de8243fc6ab4e61f2b44f`;
  test-harness `main.rs` SHA-256
  `ca3dffa601649ddc997293497b6e44b5ba3957a670b1525500e3ac6f4b9431c3`.
- This is model-tested local provider progress, not 1B completion: no
  production runtime integration, native app identity/activation boundary,
  qualified backend crash behavior, host-restart or power-loss claim exists.
  After restart, receipt recovery succeeds only when the host re-establishes
  the same instance reference and authorizes continuity; otherwise lookup is
  `outcome_uncertain`. Windows remains a separate 2C gate.

#### 2A initial host-side signed-artifact preflight (2026-12-09)

- Source base: `0c3811327ba5b678d6f810872545f102de9b5ac3`; host Ubuntu
  `24.04.2 LTS`; QEMU `8.2.2` (Debian package
  `1:8.2.2+ds-0ubuntu1.16`); Rust/Cargo `1.100.1`. Provisional guest kernel
  Linux `6.18.1-061801-generic`, SHA-256
  `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`.
- Command:
  `OZMA_QEMU_KERNEL=/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic OZMA_QEMU_BOOT_SECONDS=10 scripts/qemu-signed-slot-dev.sh`.
  The executable script SHA-256 is
  `b62137efcff50f5ec0bbb61a9cc342c1688863463a3e60cb5ec72a5523cdd390`;
  output directory `/tmp/ozmaos-signed-slots-final-2026-12-09`; guest `ozmad` SHA-256
  `c2b7d82354675207ea8a51735aee3940bcd5f6cf306f8e969c648f76e367a093`.
- Expected: ephemeral test key verifies the distinct A, B and recovery
  initramfs artifacts before launch; wrong signer and modified B bytes are
  rejected before QEMU; each permitted selection boots with its marker and
  Supervisor generation 1. Actual: script printed
  `result=passed development signed-artifact preflight and QEMU slot boots`;
  A, B and recovery QEMU logs each contain their selected marker and
  `reconcile generation=1`. Wrong signer returned `InvalidSignature`; the
  altered artifact returned `DigestMismatch`. Each QEMU process ended at its
  expected 10-second observation timeout. The ephemeral public key was
  `197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61`.
  Retained top-level run log SHA-256:
  `3aee2a294b58c61a9f639a1d23261de3f31c85e9ef1245ef120604e5b78a4f53`.
- Signed artifact SHA-256: A
  `7d408d8a5028ba1b248c34683a75a25c7885d66c140643b6b7106bcb8aeef399`, B
  `4601958f2bd667afbdce2513c74719bbe7eb6b1e84f730d90c892c66e2a06f19`,
  recovery `1c0961741a23c88f752ef18a54cc08908e7ecc5cdb28c025737cf7f86aa2b6b7`.
  Descriptor SHA-256: A
  `63a8e973cb0ff0e1e155827f08ed2b8e566c3f333c526d4f531d2d9a117274e6`, B
  `c1046f1af9069e3032aa11b53b9959093ae11b159bf8d51d4d52973f275b770c`,
  recovery `6887208eb1d207ed6d014bb6d1f2d82423b5438eaf22215a69677119ca7fd4f5`.
- Retained QEMU log SHA-256: A
  `172510f40d1975ec9a57e25df0174af2843bac7f68742c7bc2053bec66d619a2`, B
  `c3154d3ea693340fb2de73ac3a568b89e62d8edcbef9ea3c7fac8b39f2d49207`,
  recovery `05fd2d59697be3279fcfaf0957c27d6935748488e004d3071c6f2b401820f7e6`.
  Preboot verify log SHA-256: A
  `5b10a7246d98038d5e65a2add78620a0a83af3c7dd753fdd1f354a427fbbbf85`, B
  `dc540a5e05150f6cf8994d5f2931f4c114c5f9a19d090a36bf15dc0608c30e21`,
  recovery `effcdceebc627dcf869aabaf51e3de8f92ac375ee6145f7aff3220e9f4b8debf`.
  Negative log SHA-256: wrong signer
  `5b7d14e64a7fb3cc7b2f4651b90b57acb82b57a98b7800fb3164629c7b7d2029`,
  tampering `46e46f9d888e529116628f8c829966338e8683fd8df6ad5b4a0125a6039c35a9`.
- This is `guest-tested` development evidence only. Signature verification
  and selection happen in the host script before QEMU starts; the guest has no
  boot verifier. The subsequent OVMF Secure Boot run below supersedes this
  preflight for the 2A signature-enforcement assertion. This initial run did
  not prove durable A/B selection, update commit or rollback.

#### 2A OVMF Secure Boot signed A/B/recovery boots (2026-12-09)

- Source base `0c3811327ba5b678d6f810872545f102de9b5ac3`; host Ubuntu
  `24.04.2 LTS`, Linux `6.8.0-151-generic`; QEMU `8.2.2` (Debian package
  `1:8.2.2+ds-0ubuntu1.16`); Rust/Cargo `1.100.1`. Provisional Linux guest
  kernel `6.18.1-061801-generic`, SHA-256
  `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`.
- Command:
  `OZMA_QEMU_KERNEL=/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic OZMA_QEMU_BOOT_SECONDS=8 OZMA_SECUREBOOT_OUT=/tmp/ozmaos-secureboot-slots-final-2026-12-09 scripts/qemu-secureboot-slots-dev.sh`.
  Script SHA-256
  `e8b5a828faff597aa2c989bd32c99c3b9291721634f954f1958c28be35bb0a77`;
  retained run log `/tmp/ozmaos-secureboot-slots-final-2026-12-09.log`,
  SHA-256 `b7e4cdaaf94ff71afebbe738000bb49db0058e13e41999598a85cbfa8e934caf`.
- Image inputs: OVMF Secure Boot code SHA-256
  `1286f2a3217d09b374d05951355d7a561c8bacecd74845c8a1fbb71a48c0de8d`,
  enrolled test-key variable template SHA-256
  `e25af2aa8aa3e36e387875eda74249a553bdeb8e18e360b8528f1e029b375f6b`,
  public SnakeOil test certificate SHA-256
  `d1ead44fc7748b8c26e0cba2141b0b54a379c0f11c4e593fbc5d7dd995f90265`,
  and static Core `ozmad` SHA-256
  `c2b7d82354675207ea8a51735aee3940bcd5f6cf306f8e969c648f76e367a093`.
  UKI build tools came from Ubuntu packages `systemd-ukify` and
  `systemd-boot-efi` `255.4-1ubuntu8.19` (SHA-256 respectively
  `e341026ffd1fead20084fcb3efa8acd716ca8b10ac1e31d88a915915897dc24e` and
  `bf0b34686502dc217f4978d23c4e5e6bbaab2086ae6e47d3a472b923a3899391`), plus
  `python3-pefile` `2023.2.7-3` (SHA-256
  `cc1bed11dd4d485e402c2c071014f1774b23b9bbedc1a90d944dad531f898f6a`).
  Extracted `ukify` SHA-256
  `4b9f0418ac8131f04655abfa19ac416613e010eeaba7bc935bef8b2840de6a3d`, systemd
  EFI stub SHA-256
  `f3ff12dda94ade395e46c69b542a6e731d19e2be63995c63f8929ad17546b0d0`,
  `pefile.py` SHA-256
  `f99468cfed1930e8e9036a4bf4fcb9b23acb28c4e5421e215ce352a5ccdc811f`, and
  BusyBox SHA-256
  `dbac288c29ba568459550a2da9e7ae0ded6b1fc728ee9fad3044c44e62d6ac14`.
- Expected: firmware reports Secure Boot enabled, boots signed A, B and
  recovery Core UKIs, and rejects both an unrelated signer and post-sign byte
  alteration before the guest marker. Actual: run log reports
  `result=passed QEMU OVMF Secure Boot UKI checks`; each positive guest log
  reports `secureboot-state=1`, its slot marker and `reconcile generation=1`.
  Both negative logs show OVMF `Access Denied` and contain no guest marker.
  The decrypted development test private key and wrong private key were removed
  by the script's exit trap. Artifacts and logs are under
  `/tmp/ozmaos-secureboot-slots-final-2026-12-09`.
- UKI SHA-256: A
  `b910cab70ebee8cae3c56febee86495030d5dcb91ab0dbdd33dc4ffc75751737`, B
  `4d1816ecd71f4c6923d11d9752280a9545d3fc070d960e3ff5277b6997423252`,
  recovery `9824506dfe59b32aeae202c87596628f3d6ea4d72cb00640736f61be440960d6`.
  Embedded initrd hashes: A
  `6d14875ef066ef0380481fdb9da9d4a61b80df0c44d94297e354a84bd1517299`, B
  `c79f58a6ca99752a142bb9babd7dca39ec461f95a78ae2f01b962e31e69b44e9`,
  recovery `9ab02045a27d86c3672dfd77ba9c0e6f718c6405e692de557123133afd0343cf`.
- Guest log SHA-256: A
  `1cc4a4e51180855e487c5182bc917c93fb35b6b1c1d4b188861b943464f76aa7`, B
  `2cd184c19869555fd1a6949f23b8ea4be4e5686cbd49014cceab142f2ae53aae`,
  recovery `faafdf82f960bcc8cd9d943a8e47872745bd96f66baf0d79290d3ee4fe72ca72`;
  wrong signer `be44910a68ba99f64a280bd533185f7a66e505a7bce2973e078235b8cf9aef6f`,
  tampered UKI
  `72c402328753aa84823414c6a827e7606d0a41267334682e894a5858a2b7e8d0`.
- `sbverify` reported `Signature verification OK` for each signed UKI; the
  three retained verification logs each have SHA-256
  `c1ec2e60eaaa335d2d46a87af9c64a2072426ed74d48cc088e4ad7173ce6bd7e`.
  `sbsign` and `sbverify` tool SHA-256 values are
  `96ceb5a079ee9eadddcc704411e015be0da1343e0bb6b347b9ea17738926e3d4` and
  `54d2941c21cc7414ec2d4a3c80690ff0e7c205939b85b1736cc70f0d60b4ff6f`.
- This passes 2A at `guest-tested` in this provisional QEMU trust profile.
  It does not qualify a production signing policy or kernel QUIC path and does
  not exercise a durable slot selector, update transaction or rollback; the
  latter remains 3A.

#### 2A refresh with the committed script (2026-12-10)

- Source `f3015148b0e4799ee12ea951d739718d68603df6`; same host, QEMU 8.2.2 and
  provisional Linux `6.18.1-061801-generic` kernel as the 2026-12-09 run.
- Script SHA-256
  `64f471481fbcd66dc4d111d2ebab56ccf0f5577bf9bc8ff06cc9cd1bd06910c9`.
  The 2026-12-09 record used `e8b5a828...`; the script changed after that run,
  so this refresh re-executes the same gate with the committed script.
- Command:
  `OZMA_QEMU_KERNEL=/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic OZMA_QEMU_BOOT_SECONDS=20 OZMA_SECUREBOOT_OUT=/tmp/ozmaos-2a-refresh-2026-12-10 scripts/qemu-secureboot-slots-dev.sh`.
  A 20-second observation window is required for the current static Core;
  the 2026-12-09 run used 8 seconds.
- Expected: firmware reports Secure Boot enabled, boots signed A, B and
  recovery Core UKIs, and rejects unrelated-signer and post-sign-altered UKIs
  before the guest marker. Actual:
  `result=passed QEMU OVMF Secure Boot UKI checks`; each positive guest log
  reports `secureboot-state=1`, its slot marker and `reconcile generation=1`;
  both negative logs show OVMF `Access Denied` and contain no guest marker.
- Static Core SHA-256
  `677c75d5d2e46949ea9270b7f8557e7778744db19103d78be80067c55e104312`.
  UKIs: A `f532258092bfd797c0416afbc26b7dfd8923b88ebb15cccdeeae6da21351dc78`,
  B `c84e776c4928c1cbfb99ca9047dc2e30605e85bc96881b2081b27094a31b468a`,
  recovery `fc4951b2b6f8a9ee55222e25a66da89306fbf9c7152a060a4abf2971fbd7ec7c`,
  wrong-signer `fcbc97a8ae71a05f0056f288efc3777546185a8e91af9517d4d27b8a06f972d6`,
  tampered `caa7ab58ac461c356821202b0302478568830695e59fe41014f90fe094b09ccd`.
- Guest logs: A
  `50502e46115f328b576a3447b94934963cb7c4f0799c6297c0c9072313fb8e90`, B
  `bf40090f869bf5b7d644bbd950741e9c4402a99c270168646eb587acad9cfaeb`,
  recovery `30e514457e7931561f8310718926427279f5aba411a746c458dc37195949d38a`,
  wrong-signer `e33cdbc0ba52a2ab68efc5243cdcd68a6f25cb012685b239d9e87fbbc45d7022`,
  tampered `6dc3735e083d7542005c28291fe7c16aa170bde5119d4ef26fb7c0dc7402a56a`.
- Retained run log `/tmp/ozmaos-2a-refresh-2026-12-10.log`, SHA-256
  `56fdae6210ebade116db02f1b0d3d7cdfb9eb4cf3779b3519bf99f15e4404a90`;
  artifacts under `/tmp/ozmaos-2a-refresh-2026-12-10`.
- This refreshes the same development-only 2A claim. Production signing
  policy, kernel QUIC, and the full update/recovery matrix remain separate.

#### 3A trial write, lost reply, fallback and recovery (2026-12-09)

- Source base `0c3811327ba5b678d6f810872545f102de9b5ac3`; host Ubuntu
  `24.04.2 LTS`, Linux `6.8.0-151-generic`; QEMU `8.2.2` (Debian package
  `1:8.2.2+ds-0ubuntu1.16`); Rust/Cargo `1.100.1`. Provisional kernel is
  Linux `6.18.1-061801-generic`, SHA-256
  `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`.
- Command:
  `OZMA_QEMU_KERNEL=/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic OZMA_QEMU_BOOT_SECONDS=8 OZMA_BOOTCOUNT_OUT=/tmp/ozmaos-private-settings-trial-final-2026-12-09 scripts/qemu-bootcount-trial-dev.sh`.
  Current script SHA-256
  `2ee6be85f956c7cd245b511f638f4eceade2d037c1f3e1b551af56d3be40d1da`;
  synthetic private-settings provider SHA-256
  `18491aa125f6ecfbe60da898a7bf0743a440f062587de8243fc6ab4e61f2b44f`;
  feature-gated guest driver SHA-256
  `08f12fdb625e0b00034bfba801bd4e8be240ec77a0fd7af46e1e0fe392b812ee`;
  resulting helper SHA-256
  `6273509e7c3218409ada00613b93ece3ad547d2c5d21a03e5c7ddfa06ce8d334`.
- Expected: A seeds revision 1/value `0x05`; B durably commits revision
  2/value `0x06` and loses the reply; the timed trial boot exhausts its
  systemd-boot count; the next VM restart boots A and verifies the value and
  original `trial-r2` receipt; signed recovery also reads both back. Actual:
  the rerun reports `result=passed Secure Boot trial counter/fallback plus
  synthetic private-settings commit/readback development check`; all four
  guest logs report `SecureBoot=1` and their phase markers. B is renamed to
  `ozma-b+0-1.efi` on the ESP before A fallback. The recovery selector is
  changed manually by the harness after fallback.
- Retained output directory:
  `/tmp/ozmaos-private-settings-trial-final-2026-12-09`. A/B/recovery UKI
  SHA-256: `cc81252f8297691b60d66b40e7fa65c4f21359d3cf9c6ef816dc8764d810076d`,
  `7f5a2ddab61f3f296eac719b956a7146be86f2d71e3f9f1bcb2dafa804183545`,
  `d86b384a5d775a426b6e6284c175ea261aa0607d4b8918780e8e57c661a7771d`;
  ext4 state disk `9670c7ca9398784d3d7499c6c6fa71ed0e358154bedf8e63d795e1c8eec18ef3`;
  final ESP `7bd27951959bc10d21c95c99125af5a540c32faea00ff3949331e80a542272a4`;
  OVMF vars `580b30ede8112274c7cfbed365c521e1173e068b58487445a6169c4a11413dc7`.
  Per-boot log SHA-256: seed
  `332fd77d49c517043bb965823e6529dd6c6a293596660943c90e72c52453bf90`,
  B trial `e1ae1697dc2e78f2e5443034c38bcb06b84d9c1614ae8c1b2d8c58631c7bbc8e`,
  A fallback `bb9b27bf6794be72e9bf85d1f8a005a61854374193e54721a30b4cf6547357f3`,
  recovery `ef00f14d47e05acc42446986a245514c5d173a5b97e4cace13479c5a3dd1a88b`.
  The test signing key is removed by the script's exit trap.
- This is partial development guest evidence. The guest calls a test-only
  helper with a hardcoded synthetic trusted-host binding; it is not an Ozma
  app runtime or qualified 1B provider. The store is an ext4 virtio disk
  retained across VM restarts. The 8-second timeout interrupts B, while the
  boot counter and recovery selection use systemd-boot and a test selector.
  No Ozma update journal, health authority, revocation/offline policy, backend
  fencing, or persistence-boundary fault matrix ran. It is neither full 1B/3A
  qualification nor hardware power-cut evidence.

- The development `UpdateTransaction` model now has a reopen case for a
  test-signed B rejection: after the rejected outcome is committed, reopening
  retains A as active, clears the pending trial, and preserves B's artifact
  digest, rejection decision, and boot-attempt ID. Candidate metadata orders A
  before signed recovery and omits B. This is local journal-model coverage; the
  test signer is not a health authority, and this does not connect the journal
  to the boot selector or establish power-loss behavior.

- Supplemental rerun on 2026-12-09 with the same provisional kernel:
  `OZMA_QEMU_KERNEL=/tmp/ozmaos-provisional-vmlinuz OZMA_QEMU_BOOT_SECONDS=30 OZMA_BOOTCOUNT_OUT=/tmp/ozmaos-bootcount-integrated-2026-12-09-c scripts/qemu-bootcount-trial-dev.sh`.
  The script now normalizes initramfs `/run` permissions and cpio ownership;
  Secure Boot trial B, boot-count fallback to A, synthetic settings receipt
  recovery, and the manually selected signed recovery UKI all passed. The Core
  owner-UID health socket reached readiness in each of the four boots. Script
  SHA-256 `8f1b128e098a33d6906384d82a5e1e0927ece67a8941b3187549866ff09feaaa`.
  Kernel SHA-256 `83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd`.
  The seed, trial, fallback, and recovery log hashes are respectively
  `491af0630cbbfe27423e411f8d04f9ee21c3a953e1c2d5a24bcc3b32a45d4e1c`,
  `266a36815525ab4d9d6b84997d4d5dbf1d2f3b1d8050a0fad8b3951a253f0a98`,
  `08fad5f28b58e2496b8d257baba79338be98d104b3929c25b4eb0565db22bdb3`, and
  `c42f1b361a82e6ecd978d910467f15069c6cd3d527e8f1baf3ae3f914c26783a`.
  The run confirms the dev harness path only; its settings binding is synthetic
  and `UpdateTransaction` metadata does not drive the bootloader selector.

#### Provisional development run (2026-12-09)

- Source base: `0c38113` plus the uncommitted files listed below. Host: Linux
  `6.8.0-151-generic`; QEMU `8.2.2` (Debian package
  `1:8.2.2+ds-0ubuntu1.16`); Rust `1.100.1`; Cargo `1.100.1`.
- The QEMU guest runtime source had `main.rs` SHA-256
  `ab1725b1afdbed37d5535b7be62509e69a9ab1920369a42e14eab5897a071437`; all
  model modules were test-only and were compiled out of the guest binary.
- Provisional guest kernel: local artifact
  `/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic`,
  SHA-256 `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`.
  This is a development input; it is not the selected Ozma linux-next QUIC
  kernel and supplies no kernel-path security evidence.
- Command:
  `timeout 25s env OZMA_QEMU_KERNEL=/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic OZMA_QEMU_OUT=/tmp/ozmaos-provisional-qemu-smoke OZMA_QEMU_SMOKE_EXIT_ONCE=1 bash scripts/qemu-core-smoke.sh`.
  Expected: PID 1 observes the deliberate first Supervisor exit and starts a
  replacement. Actual: log records `qemu-smoke requested first supervisor
  exit`, then replacement `reconcile generation=2`, with no kernel panic. The
  25-second timeout ended the still-running guest after observing this result
  (exit 124).
- Initramfs SHA-256:
  `62ef9d171bca664c8ebd2b79f0fa3bb2a8d595a2999cdf4fc7aa37122fc7e5cf`;
  development `ozmad` SHA-256:
  `b7ee1512f4d2645e86cc8debbf753fd075e123211648475563f4ce9886535193`;
  retained QEMU console log SHA-256:
  `de096f3dd3b778a59c6d3b7a9bb44e013ac9d3e76549150db8e0bfc112b8dcae`.
  Artifacts and log are under `/tmp/ozmaos-provisional-qemu-smoke*`.
- A separate provisional guest persistence/restart run used the executable
  `scripts/qemu-core-persistence-smoke.sh` on the same host/runtime stack and
  kernel above, with `OZMA_QEMU_BOOT_SECONDS=8`. It created an ext4 virtio
  state disk, booted QEMU twice against that disk, and deliberately restarted
  the Supervisor during boot 1. Expected: mount succeeds and persisted
  generation advances from 2 to 3 across QEMU process restart. Actual: both
  logs show the mount; boot 1 records `reconcile generation=2`, boot 2 records
  `reconcile generation=3`; both QEMU runs ended at the expected observation
  timeout (8 seconds), not a guest error. This is guest persistence evidence
  for Supervisor state only; it is not 1B settings, signed A/B selection, or
  recovery evidence. Command:
  `OZMA_QEMU_KERNEL=/tmp/opencode/linux-image-extract/boot/vmlinuz-6.18.1-061801-generic OZMA_QEMU_BOOT_SECONDS=8 scripts/qemu-core-persistence-smoke.sh`.
  Retained artifacts: `/tmp/ozmaos-persistence-smoke.jQoCsv`. Script SHA-256
  `233cefdd2590d68988a55d3f7232c1f40082578d8f4d163b80f996f9c6d95430`;
  initramfs `460b2d544ed64d36a13e8c229cf6ee5751b2e4428e0668a1daee33691101b8eb`;
  guest `ozmad` `49cff9015c829334b1c1a5c4b9b8c0ef4f40b225732e1961e9c92050fb85c033`;
  state disk `f2fa0a8c6759fde60399655705f596b0bb5be53759b9bc70122b4444a99f5e3b`;
  boot 1 log `feadca8afbb0d522203b717c88e7cbbfa781a5e520b125ec25e3ef480ce02b1d`;
  boot 2 log `307b8cf9fff63799bed9b86dea0b54eb2a80dc34d7bc6e03c68ebc47b77c7817`.
- Added test-only synthetic 1C/1D models in
  `core/ozmad/src/model/exclusive_volume_model.rs` and
  `core/ozmad/src/model/ab_update_model.rs`,
  `core/ozmad/src/model/trial_rollback_model.rs`, and
  `core/ozmad/src/model/status_wire_model.rs`,
  `core/ozmad/src/model/transition_model.rs`, and
  `core/ozmad/src/unlock_model.rs`, guarded by `#[cfg(test)]` in `main.rs`.
  The vector documents are
  [`1A`](test-vectors/1a-status-wire-model.md),
  [`1C`](test-vectors/1c-exclusive-volume-model.md),
  [`1D`](test-vectors/1d-disk-unlock-model.md),
  [`1E`](test-vectors/1e-mode-transition-model.md),
  [`2A`](test-vectors/2a-ab-update-model.md), and
  [`3A`](test-vectors/3a-trial-rollback-model.md). `cargo test -p ozmad` passed
  **65 tests** for the main binary and **2 tests** for the signing CLI. Coverage
  includes six 1A status codec/snapshot cases; the 1C seven named cases plus
  1,111,111 event sequences over the length-0-through-6 bound; 1D's eleven
  vectors plus unknown-challenge and protector-rejection cases; six A/B/recovery
  model cases; eight 1E transition/duty cases; and five trial write/rollback
  cases. Retained output:
  `/tmp/ozmaos-build-plan-tests-2026-12-09.log` (SHA-256
  `1f733ab1f90fafa4c12a5a9a6d698c2c941aa4245d0ba051e3cadba761931d27`).
  `cargo clippy -p ozmad --target x86_64-unknown-linux-musl --all-targets --
  -D warnings` passed; retained output:
  `/tmp/ozmaos-build-plan-clippy-2026-12-09.log` (SHA-256
  `397a08c2defc51c6949fee5f08d877f9f89ed40e31b549cdf69f02c15f3fe8b0`).
  `cargo build -p ozmad --release --target x86_64-unknown-linux-musl` passed;
  retained output:
  `/tmp/ozmaos-build-plan-release-2026-12-09.log` (SHA-256
  `894baeab560717000fb023cedd00e2f0ec84ec9bf1b58f0568382df5ffcb8a7b`).
  These results are model-tested only; they do not qualify a storage backend,
  hardware verifier, protector, key release, signed boot selection, or recovery.
- Test-harness source digests for the model test run: `main.rs`
  `6fa4e5c07f6f521b2e6285966b3690a8807f681c46b70be8a99c8ee3068f0c94`,
  `exclusive_volume_model.rs`
  `6877d52ac4096beef494603b9251f666475e5270eebcb293c3f6e3a5107b1cb6`,
  `ab_update_model.rs`
  `05e9cf41a3d057bc9933589eaf7dfadcb66fdfc8e26432efbcb3d2b4daa3a1a8`,
  `trial_rollback_model.rs`
  `b8eb46bdea253a4e8f69845e24a9f84b6cfd9587084385bce908545ca60074e3`,
  `transition_model.rs`
  `46efce6063e06e1d439bde0b003d39500cd6367b3c178e7fcfddcefb9e9fa147`,
  `status_wire_model.rs`
  `e437eb9718b23ac696301f4425f9ebcc498487e075d7c44e4ffeb11d24fe2cde`,
  `unlock_model.rs`
  `0c879eabc12b8607100cc9ea4e5aeda0bfad94e8d2aa84abb565a66e3665b67b`.

- Source branch: `main` at base commit `0c38113` plus the uncommitted worktree
  changes recorded here; Core target
  `x86_64-unknown-linux-musl` (static PIE). Native Windows/macOS SDK builds
  remain independent of Core libc.
- The generated test binary was invoked directly because the harness Cargo
  wrapper suppresses runner output: **20 passed, 0 failed** (NoCloud parser and
  reader, enrollment-state model, signed generation verifier, state persistence
  and wait/restart process model).
- `cargo clippy -p ozmad --target x86_64-unknown-linux-musl --all-targets -- -D warnings`
  and `cargo build -p ozmad --release --target x86_64-unknown-linux-musl`
  passed.
- QEMU used Ubuntu's Linux 6.18.1 mainline-test kernel package
  `linux-image-unsigned-6.18.1-061801-generic_6.18.1-061801.202512121839_amd64.deb`,
  verified against published SHA-256
  `5f7692037aee0b75468e5d68f0c63f872403284570871b007db52cac46093876`.
  Extracted kernel SHA-256:
  `1dae1dd9ae8a0ede1b31467e7667d69256bc63e007848c4e51a2cf848b1bac8a`.
- QEMU direct `ozmad`-as-PID-1 boot logged a forked Supervisor child and
  generation 1. With the test-only `qemu-smoke` feature, the initial child
  exited deliberately; PID 1 recorded the failure, forked a replacement, and
  the replacement logged generation 2. No kernel panic occurred. This direct-
  kernel smoke is development evidence only and does not cover the later signed
  2A boot path; it has no A/B updater, health-commit/recovery selector, enrolled
  mesh, or real workload backend.
- The reproducible QEMU smoke script builds and verifies a static musl ELF;
  the initramfs does not need glibc libraries.
- A bounded NoCloud reader uses `/var/lib/ozma/seed/nocloud`; missing seed
  leaves the node unprovisioned, malformed input fails closed, and the
  provisioning summary omits enrollment request IDs. Parsing does not join.
- `generation.rs` validates descriptor shape and artifact SHA-256, and verifies
  an Ed25519 signature over a domain-separated statement using a caller-pinned
  public key. This does not implement trusted-key policy/rotation, boot-chain
  verification, signer authorization, slot selection, or the 2R trial/rollback
  transaction.
- `sign-core-generation` is a development-only CLI to sign and verify test
  descriptors. A sign/verify round trip with an ephemeral test key passed;
  never use it with a production key. `core/ozmad/profiles/qemu-dev.json` has
  no trusted key and makes no transport qualification claim.
- `enrollment.rs` models identity-bound authorization, expiry, replay and
  metadata-only state. A seed can only result in `AwaitingAuthorization`, never
  an issued token or enrolled claim. Local key generation, durable identity
  storage, API exchange, and certificate/revocation validation remain
  unimplemented.
- No credentialed enrollment, kernel transport, physical-board, power-cut, or
  security-policy qualification ran.

| ID | Owner / prerequisite | Deliverable and exact exit oracle |
|---|---|---|
| **0A — Consume canonical portable app contract** | SDK draft merged; pin canonical SDK snapshot | Bind this plan to the exact SDK commit/fixture digest. Do not fork the schema or invent settings namespace/delete semantics. Validate shared envelope vectors, then keep native-provider and host-security qualification as separate gates. Compact transport binding is not implied by `org.ozma.portable-app/1`. |
| **0B — Kernel/image feasibility & trust profile** | Ozma transport + kernel/image owners | For development, use any reproducible provisional kernel/image/module/helper inputs to exercise the integration path and fail-closed behavior. For production qualification, record the exact retrievable kernel source URL, commit and hashes; patches; toolchain/container; config; UAPI; module/helper revisions; signer/trust policy; update owner/cadence; and trust profile above. Test peers must support both endpoint roles. Any pin/TLS/ALPN/revocation requirement without an enforcing adapter blocks a qualified 2B pass; no user-space result substitutes for that evidence. Retain build provenance and profile vectors. |
| **0C — Consume generation-management contract** | SDK `0dfbc50`; workload broker and storage/backend owners | Pin generation-management contract, infrastructure profile and handoff vector by exact SDK commit/digest. Map operations to authenticated caller/binding scope and recoverable receipts; test replay, conflicting ID reuse, stale generation, lost reply/inspect and uncertain history. Prepared/released receipts do not prove ownership, fencing, I/O drain, reassignment or deletion; prove backend effects separately. SDK model vectors do not qualify a provider. |
| **0D — Consume mapping bootstrap and transport graph** | SDK `0dfbc50`; transport owner | Pin mapping-bootstrap-v1 prose, transport-graph profile, byte-vector source and SDK commit. Select one immutable mapping descriptor. Prove the carrier is a fresh authenticated ordered/reliable bidirectional channel bound to attachment, service instance and caller. Test bounds, turns, timeout/EOF, mismatch and no payload before READY. This does not grant service authority or qualify data-plane delivery, peer-trust enforcement, or kernel QUIC. |
| **0E — Consume boot-integrity evidence contract** | SDK `0dfbc50`; boot/image owner and trust-provider owner | Pin SDK commit `0dfbc50` (bytes unchanged from `5a99252`), schema and golden-vector digest. The local model-only producer now serializes a checked `AppraisedBoot` into the claim shape with explicit context and active generation evidence coverage. Still implement independent evidence-provider binding: subject/boot incarnation, current active versus trial/fallback generations, signer/digest, revocation freshness, Control revisions and transition receipts. Structural checks do not cryptographically appraise evidence. Test that self-report, stale/revoked evidence, trial-vs-active confusion, untrusted verifier/policy, uncertain transitions and unknown mode do not satisfy protected-mode Control. |
| **1A — Codec/profile conformance** | 0D plus separately pinned SDK transport/profile contract | The test-only [status wire vectors](test-vectors/1a-status-wire-model.md) cover the `flags-v1` byte, snapshot schedule, explicit generation reset, and atomic rejection of a malformed reset as intermediate `model-tested` progress, not full 1A. For the full task, pin dashboard mapping descriptor octets and digest, profile revision, direction, framing, delivery semantics and dependencies. Implement the bootstrap OFFER/SELECT/CONFIRM/READY exchange on an authenticated fresh channel. Assert SDK byte vectors, exact non-first selection, mismatch/duplicate/trailing/oversize/timeout rejection, and no payload dispatch before READY. Then exercise the packet schedule: accept/drop each packet and final `0x05`; reject other 248 octets, empty/trailing data, mismatched binding, stale generation and no-common-profile. Property-test full-reference ↔ packed roundtrip. The current bootstrap vector verifies selected CONFIRM index and record framing, but is not a full negotiation state-machine or service-authorization proof; add end-to-end negative/positive coverage. Negotiation alone does not authorize or prove service effects; dynamic remapping remains a later task. |
| **1B — Durable private setting** | Canonical SDK draft; Linux broker owner | Pass the instance recovery cases below. Implement the SDK receipt contract without changing it: host-bound namespace, monotonic revision, expected-revision conflict, stable request-ID idempotency and `settings.lookup` of the original write receipt. Inject process death before write, between temp write/flush/rename, after durable commit/before reply, then host restart. Expected old complete revision before commit, new complete revision after acknowledged commit; never partial. State exact backend and flush primitive. Qualify only the declared crash model; power-loss claims are separate. No portable delete operation; `null` is a JSON value, and secure erasure is not inferred. |
| **1C — Model one exclusive volume** | `ozmaos` fake backend; no storage vendor dependency; 0C receipt rules consumed | Test-only Rust state model: canonical backing ID merges mount aliases; one issuer; epochs durable separately from issuer journal; old open writer exists. Exercise request-scoped handoff receipts, expiry, lost fence ack, partition, issuer snapshot restore and transfer. A new grant succeeds only after independent backend proof rejects the old epoch on existing/new handles and effects drain; a prepared/released receipt alone never suffices. Enumerate all transition sequences of lengths 0–6 over the ten event types pinned in `docs/test-vectors/1c-exclusive-volume-model.md`, including explicit transfer attempts before and after proof. Otherwise state remains `held/unknown`, not reassignable. Assert capacity fixtures `(60 free,40 unreflected reserved,0 headroom)=20` and `(60,40,40 already reflected,0)=60 GiB. The focused GenerationManager composition accepts only an exact Cutover receipt and still requires independent epoch proof, stale-handle rejection, and drain; ten tests cover lost-reply recovery and denial of Prepared/Released/receipt-only transfer. This proves model composition only, not a runtime adapter, real backend fencing, or SDK receipt conformance. |
| **1D — Unlock protocol model** | Boot/security owner | Follow the [1D vectors](test-vectors/1d-disk-unlock-model.md). Fake verifier/protector with named boot profiles: `protected-approved`, `development-mutable`, `unknown`. Verifier issues a one-use challenge; evidence/grant bind challenge, authenticated session, device, generation, measurements, volume and key epoch. Assert replay, wrong session/device/volume, stale policy, revoked generation, and production evidence on mutable boot are denied; no DEK appears in messages/logs. User vault remains locked. Model result is not hardware attestation qualification. |
| **1E — Mode transition and data-duty model** | 0E; Control/data-lifecycle owner | The test-only [1E vectors](test-vectors/1e-mode-transition-model.md) are local `model-tested` progress. Use `transitions[]` fields `kind/from/to/base/status/requester/approval/decision/policies/receipts/duties`. Test mode change and image activation separately; reject no-op, stale-base and self-authorized transitions. Apply the pinned checker's transition-status and data-duty consistency rules; do not treat a structurally consistent record as proof that Control enforced the transition or that duty evidence is authentic. Model policy requiring local mode change, allowing retention/re-sealing, and denying. No global wipe is hard-coded. Returning to protected requires fresh appraised generation evidence, not a mode flag. The checker validates record consistency only; it is not the transition enforcer or cryptographic evidence verifier. |
| **2A — Bootable, recoverable QEMU Core** | Image owner, reproducible inputs, guest boot layout and test signer ready | Passed at `guest-tested` in the provisional QEMU OVMF Secure Boot profile. The retained run builds and verifies signed A/B and recovery UKIs, boots each with `SecureBoot=1`, and proves firmware `Access Denied` for wrong-signer and tampered images. The test harness selects each ESP manually; durable update selection/rollback remains the separate 3A matrix. This gate and 3A can run without kernel QUIC. |
| **2N — UEFI HTTPS boot and network install** | 2A for the signed image; 0E for appraisal; a firmware/CA trust profile; profile declaration of boot source, state store and offline behavior | Serve a signed UKI to UEFI HTTP Boot over HTTPS. Prove firmware fetches and executes it with Secure Boot enabled; unsigned/wrong-signer images are rejected before guest init; the declared HTTPS CA/hostname/redirect policy is enforced, or the profile records that the firmware cannot enforce it and does not claim confidentiality. Boot with no local disk and use only the declared state store. Test server unavailable, malformed/oversized image, and replay of an older signed generation: reject it only with a trusted monotonic counter/freshness source, otherwise report anti-rollback unsupported. Network install separately: a signed installer writes and verifies A/B on an empty disk, then local boot selects the installed generation. QEMU firmware evidence is guest-tested; physical firmware is a separate qualification. See [network boot and installation](network-boot-and-install.md). |
| **2K — Kernel-enabled QEMU image** | 2A plus any reproducible provisional kernel/module/helper tuple for development; 0B production provenance and trust policy are needed only for qualification | Build a development Core generation with the selected provisional tuple and retain its source/artifact hashes, booted generation, and observed module behavior. Exercise unsigned, wrong-signer, and ABI-mismatch rejection when the development image supports those checks. Socket-open or module-load success proves availability only, not transport/security qualification. Keep production signer policy and the exact production tuple as qualification work; missing production inputs do not block provisional image integration. |

The local bounded module probe is supporting development evidence only. Its
negative case changes the `module_layout` symbol CRC and demonstrates that the
tested kernel rejects that module. It does not prove a general ABI compatibility
matrix, module signing or signer policy, Secure Boot module trust, kernel QUIC,
UAPI compatibility, or transport behavior. Continue 2K development with a
provisional tuple; qualify the selected production tuple and policy separately.
| **2B — Forced-kernel trust/session gate** | Development integration: 0D/1A fixtures plus reproducible provisional inputs and test peers. Qualified pass: 0B provenance/trust evidence and enforcing backend. | In guest, run dashboard status profile with kernel QUIC forced on Core and userspace peer, then swap roles. First establish that the selected carrier supplies the fresh authenticated, ordered, reliable, bidirectional channel required by mapping bootstrap and binds attachment, service instance and caller scope. Correlate each test connection with runtime socket/backend evidence; fail if fallback or proxy handled it. Exercise stream/datagram delivery semantics separately from the bootstrap control exchange. Wrong pin, wrong identity, wrong service/caller binding, revoked peer, stale revocation, unauthorized subscription, wrong mapping digest/profile and unavailable kernel each produce expected denial and **zero delivered status payloads**. Record the selected descriptor digest, four bootstrap records, backend evidence and helper/UAPI digests. No generic echo-only pass. Portable-app conformance (0A) supplies app identity/capability context only; mapping negotiation does not grant service authority; generation-management receipts (0C) do not qualify transport. |
| **2C — Windows 11 native provider; macOS host is a separate sequence** | Canonical SDK draft, 1B; pin OS version and settings backend before each host run | Build the same app source/manifest on each named host. Run all portable-app fixture cases: authenticated context, required/optional capability negotiation, settings commit/reopen/lost-reply lookup, bounded log/drop report and typed denial. Run compact binding/packet schedule only against its separately pinned SDK transport contract, not as part of `portable-app/1`. Record exact settings backend/API and only the tested crash model. Process termination cannot support a power-loss claim. Hosted run `48586321326` passed the configured native Windows pipe/client and Dashboard smoke plus the macOS Unix-provider C fake-broker smoke. The Windows report contract now requires host-restart instance continuity and denial of a different instance reusing a receipt ID to remain explicitly listed as open; no host-restart recovery behavior is implemented by that reporting change. These transport tests do not establish authenticated host authority or settings-backend conformance. |
| **3A — Trial update/recovery matrix** | 1B, 0C, 1D, 2A; A/B layout, signing keys, recovery medium and offline policy decided | The local, synthetic [3A model vectors](test-vectors/3a-trial-rollback-model.md) now bound write receipts to 4,096, values to 1 MiB, and IDs to 256 bytes; exact replay still works at capacity and new writes fail before mutation. A fresh provisional QEMU run passed seed A, interrupted B, fallback A with receipt recovery, and manual recovery with reopened synthetic rejection. Closed report: `/tmp/ozmaos-bootcount-next-2026-12-11-60s/bootcount-trial-report.json` (SHA-256 `bfbe2c19bac4a05ca6617a16be4566c1a46dd43789ae5949231d23122c079909`). Image-recovery conformance verified 2A, both 3A bundles, provisional 2K and nine model selectors; report `/tmp/ozmaos-image-recovery-conformance-3a-write-bounds.json` (SHA-256 `1bfe32b21bd15fbb9871657ee20342fd40508d6ad641f29024e6fad4567a7bcd`). These are development-only model/guest results, not task completion. Full task: name boot slots A/B, durable journal records and every persistence boundary. For every boundary inject power-loss simulation before/after write+flush; record booted slot, verifier decision, data integrity and recovery path. Cover authority outage, candidate B approved, A revoked, fallback A still permitted, and neither permitted. Exercise receipt inspection after lost update/handoff replies; uncertainty must not trigger a second owner or broaden the measurement allowlist. Apply 0C's receipt rule only to generation-management mutations; settings receipt recovery follows the app-instance scope and continuity rules in 1B. Expected: boot only a currently permitted generation; if none, signed recovery while preserving ciphertext. QEMU is crash simulation, not hardware power-cut proof. |
| **3B — End-to-end reference slice** | 0C, 0D, 0E, 1A–1E, 2A, 2K, 2B, 2C, 3A; real fencing backend only if shared storage is claimed | Seed setting `revision=r1,value=0x05`. Stage signed B; before image promotion, commit `r2/0x06` during trial and lose the reply. With fallback A permitted, require A booted and `r2/0x06` readable. Recover the original receipt only under an authorized same-instance continuity binding; otherwise retain `outcome_uncertain` and do not retry. Publish an SDK boot-integrity claim whose active generation is A after rollback, and preserve the failed activation/rollback transition with its reason; do not invent generation roles beyond the schema. The structural checker is not the appraiser. Require mode and generation appraisal under current Control before relying on protected status, keep the user vault locked, and require a fresh forced-kernel session passing 2B. If any claim or effect is uncertain, do not launch a replacement owner. When kernel transport is unavailable, expect typed `backend_unavailable`, **zero status payload**, no userspace fallback. If only fake fencing ran, label result `model-tested`, omit shared-volume support claim, and block shared storage promotion. Retain all child artifacts and one pass/blocked matrix. |

A repeatable candidate runner is now available at
`scripts/qemu-kernel-quic-candidate.sh`; Core CI runs it with the selected
provisional kernel and matching headers and uploads a separate development
artifact. A local run against Linux 6.8.0-151-generic passed module load, the
client/server handshake, stream and datagram cases, oversize-datagram rejection,
and both peer exit checks. Its closed report is
`/tmp/ozmaos-quic-candidate-lane-final-review/kernel-quic-candidate-report.json`
(SHA-256 `8aee6dc88223f324131a4fbab92e016828b42536ce9f2370fa3ad9dbfa5e19f7`)
and binds 31 artifacts. The report marks `classification=development-only` and
`qualification=none`. Hosted run `48695794265` on commit `70f50c0` passed the
Core job and uploaded its 21-artifact report (SHA-256
`640c8096f956478abba03670d496346199ad536eb0451787c4bcfa69b153b06c`). The
hosted report validates after download.

The current 2B intermediate evidence includes a test-only synthetic carrier
model and a provisional QEMU guest probe. Separately, the external experimental
kernel QUIC candidate at
[`lxin/quic@a8132140d1544fa3a9a0f14081153dda53a5b7d8`](https://github.com/lxin/quic/tree/a8132140d1544fa3a9a0f14081153dda53a5b7d8)
built against local Linux 6.8.0-151 headers. Its UAPI SHA-256 is
`d3bcb918aed140554561a9f4a2c204c107904b6726229706fadf0af46b6e7d36`; the
built module SHA-256 is
`760776abefa305843bfd35f86cfcfcb74bcaf35037c61d569534c4029d1d0b8c`. The
module loads in a development QEMU guest after its UDP tunnel dependencies. A
same-guest loopback run completed the candidate client/server handshake and all
`func_test` stream and datagram cases under QEMU 8.2.2 TCG on Linux
6.8.0-151-generic (kernel SHA-256
`fc6f2a37b8dafff46ac1ff66361503b1f6eeab0e2df680447299235b7d6453be`). The
closed console log is
`/tmp/ozmaos-quic-module-boot/quic-peer-test-qemu.log` (SHA-256
`dbd4447d292dbef9e6607108e32edf04c0cb318b8a832200acba7f8095684e3d`); the
initramfs SHA-256 is
`b24aa01e353d15a333a80167a841cd83e47ac395334da79f344ff84bd228db1c`. The
`libquic.so.1.0.0` helper SHA-256 is
`997f9377bfc1027e90d093d40eed694f9463962d5c155c9224a07a0e458c882b`; the
`func_test` binary SHA-256 is
`e02aa79e628fef8d37a6b1e8873168ff4427f07a18a4e24acdb037fac3359743`. This
proves provisional same-guest loopback behavior with a PSK fixture only.
At that point, separate endpoints and role swap were still open. The unsigned
out-of-tree module taints the test kernel; the candidate is not a production
selection or qualification. A separate two-guest QEMU experiment then passed
Ethernet ping
and the candidate `func_test` with both client/server role assignments. Both
endpoints used the same provisional kernel candidate; client and server exit
statuses were 0 in both directions. Logs and status files are under
`/tmp/ozmaos-quic-two-guest-adjusted-20261211/` (base and `role-swap/`). This
is development evidence only, with `qualification=none`; it does not prove
independent userspace interoperability, peer trust, broker session correlation,
or 2B closure.

The guest also exercises mapping-bootstrap control records and signed test boot
evidence, then sends a `StatusRead` through `serve_one` and composed
`BrokerServices` with forced mode selected and no kernel token. The wire
response contains typed `backend_unavailable`, no status result payload, zero
session effects, and zero provider/fallback calls. Report
`/tmp/ozmaos-0d-0e-2b-forced-service-2026-12-11/0d-0e-2b-guest-report.json`
(SHA-256 `4df5db16879bcd191ad5d9ef266fc4e7d3b645dc7f14955e59a7591010bde940`)
explicitly says `qualification=none`. This uses a synthetic authorizer and
channel inputs; it does not pass or qualify 2B. An authenticated listener,
independent boot authority, pin/revocation authority, runtime connection
correlation and production transport trust remain open. Independent quic-go
interoperability has passed in both peer directions with a test-only trust
anchor; this is development evidence, not production peer authentication.
Separate QEMU endpoints and a role swap have since passed with the provisional candidate at both endpoints; that result is
recorded below as development-only evidence.

### Instance recovery cases (1B and 2C)

First lose a committed reply with the same authenticated app instance still
bound: lookup by the original request ID returns its original revision without
another mutation. Then restart the host and issue a fresh authenticated session.
Recover the old receipt only if the host has an explicit, authorized continuity
binding for that same app instance under current authority. If the binding is
unavailable, retain `outcome_uncertain` and do not retry as a new write. A
different app instance presenting the same request ID must not receive the
original receipt. Reading the latest setting does not identify which request
wrote it. Record the provider's instance-continuity policy; this is OS/provider
behavior, not a promise made by portable-app v1.

### Trial-write rollback cases (3A)

Run a compatible trial B that commits a new setting while A is still eligible
for fallback. Exercise both delivered and lost commit replies. Interrupt before
image promotion; boot authorized A and verify the new value and revision. Recover
the original receipt only through the authorized same-instance continuity path
above; otherwise retain uncertainty and do not retry. An incompatible trial
must instead prove either that it defers writes without acknowledging
commitment until promotion, or that it durably disables fallback to
incompatible A before acknowledging a write and uses authorized compatible
recovery. Reject any run that reports commitment and restores pre-trial data.
Record the policy tested; only the compatible case qualifies the 3B scenario.

## Shared-storage promotion subgate

The [OzmaFS implementation gates](ozmafs.md#delivery-sequence-and-gates)
track the local item store and Git graph reference as a separate feature slice.

Before any build advertises shared exclusive volumes, choose one actual backend
and prove 1C against its persistent fence semantics, open-handle revocation,
restart/restore behavior and failure modes. Until then, support only local
single-node volumes or nonexclusive read-only sharing with an explicit contract.
Never infer backend fencing from the fake model.

## Promotion boundary and reports

The reference slice is guest-tested only. Before advertising a physical prefab,
repeat relevant boot/power-cut, hardware protector, fencing and transport gates
on a named board/backend. Each report lists independent statuses for
`model-tested`, `guest-tested`, `native-host-tested`,
`kernel-path-security-qualified`, and `physical-board-qualified`; include exact
unpassed/blocked rows. A second Windows/macOS host, dynamic negotiation,
secrets providers, other boards/distros and VM runtime are separate tasks.
