# OzmaFS: architecture and implementation plan

OzmaFS is the brokered storage layer for versioned items and native storage
graphs. The first release pairs a local authoritative item store with a
first-class Git repository provider. Native file trees are views; applications
may still use a sandboxed filesystem or a dedicated database on a leased
volume. The [SDK OzmaFS profile](https://github.com/ozmalabs/ozma-sdk/blob/292e4c2/spec/prose/profiles/ozmafs.md) owns the wire-independent
contracts. `ozmad` binds those contracts to authenticated callers, provider
instances, admitted volumes and policy. See [storage and data management](storage-and-data-plan.md)
for allocation and [reference build tasks](reference-build-tasks.md) for
host qualification. Pin the SDK revision before running any gate below.

## Inherent data graph

The same logical graph represents an item, a relational row, a document or a
Git object as a scoped typed node. Named directory entries, record relations
and native graph links are typed edges with their own semantics. A filesystem
and a database differ in which views, constraints, queries and transactions
they expose. Treat storage engines as providers of graph operations; preserve
native identities and permit native access alongside Ozma views.

SQLite is the first local reference engine. A provider can instead use a
custom WAL, Parquet with a manifest/catalog, PostgreSQL, a NoSQL engine or an
application-defined backend. Describe what actually owns each fact and write
scope, and what is derived. A graph query across providers does not imply a
shared transaction or snapshot. Use Storage IR to expose translation loss and
cross-layer dependencies, including when a separate index, catalog or change
feed supplies a feature. `ozmad` brokers admission; it does not require
providers to store their native data in one common database.

An HTTP or HTTPS URL is also an entry point into the graph. The native editor
can open a web document through the same brokered item operation; `ozmad`
selects the binding and reports effective access, revision and change
coverage. A shared-document service may attach a separately authorized edit
or collaboration binding. An ordinary page can be a read-only item. Resolve
redirects under network and credential policy and retain variant and validator
evidence; do not treat a URL, redirect or ETag as a permanent revision.

Search and indexing are general services over the graph. Support an app-owned
index, a delegated site search, or a native index as a provider. Expose query
capabilities, provenance, watermark and coverage independently from data
access; opening a result must go through the same authority checks as opening
the underlying item directly.

Google Workspace, Microsoft 365 and ownCloud can provide workspace graphs,
including scoped libraries, items, shortcuts, revisions, sharing and editor
bindings. Resolve workspace URLs to native item identities without replacing
their effective grants. A provider may expose native editing, an exported
copy and delegated search independently. Pin the provider API and compare
workspace behavior against the translated view before claiming portability.

Document IR gives the native editor and index a structured view of an item.
Reuse established ODF, OOXML, HTML and Markdown models and keep native
workspace documents addressable through their providers. A document revision
can expose native editing, original bytes, structured text, or a rendered
view with distinct capabilities. Preserve source and revision-scoped anchors;
report when an export or edit loses structure, annotations or editability.
Opening a document through OzmaFS still establishes its lease and observation
relationship; Document IR describes what is being edited or observed.

Media assets and live captures are also graph resources. Media IR represents
stills, video, audio and composite media, with native metadata, tracks,
timebases, regions and provenance. Project existing Ozma capture and media
pipelines into the graph; live availability does not imply recording or
historical seek. A frame can be an image representation of a named capture
interval, and a motion photo can link still, timed and auxiliary tracks.
Keep previews and symbolic icons distinct. A browser can show a themed icon
while an authorized preview warms. Reuse cache leases and disclosure policy
for derivatives, including thumbnails, transcripts and metadata indexes.

Widget IR requests media for a presentation role; the resolved Display IR
scene records the actual revision or live stream, role, crop/timing mapping
and any allowed fallback. The broker admits the source separately from the
widget. Qualify a preview tile that can fall back to an icon, a video widget
using the existing capture path, and a source-anchored overlay that remains
correct through crop and scale or reports an unresolved mapping.
Test distinct posters at different frame times and the same timestamp across
capture restarts. Revoke a displayed cached preview and a live stream; verify
withdrawal at the renderer, rejection of late frames and independently
authorized fallback.
Also render the same texture slot with a premade pack image and a generated
image. Preserve source and generation provenance and verify that switching
the image source does not silently change the widget's sampling or mask rules.
Qualify layered artwork and 3D models through the same binding. Preserve
native layers, masks and mesh/scene identities where available. Test a
flattened preview and a rendered STL poster; keep inferred units explicit.
Test an interactive glTF scene separately and verify that a renderer can fall
back to a poster only if the widget permits losing interaction and geometry.

## Storage IR

Storage IR describes the resources underneath OzmaFS and other storage
consumers. It includes Git repositories and their native graph references,
Ceph pools and their RBD/CephFS/RGW surfaces, S3 namespaces, ZFS datasets and
zvols, Btrfs subvolumes, LVM block layers and XFS filesystems. These can be
layers of one deployment: Git on XFS on an LVM volume is one backing chain,
not three independent stores. An S3 service may expose Ceph backing to an
operator while a tenant sees only its authorized object namespace.

`ozmad` may substitute providers for the same declared intent. It presents a
translation report before admission: what the target preserves natively, what
another layer or adapter supplies, what changes or is lost, and what remains
unknown. A required property blocks admission if unproven or lost; optional
loss is allowed only by the caller's policy and appears in the effective grant.
Pin approval to the report digest, intent and policy revisions, binding and
relied-on dependency generations, and evidence. Enforce those preconditions at application; changed
bindings or stale evidence require a new report and approval. Exercise that
race in the mixed-provider fixtures, including a substituted dependency behind
an unchanged outer binding.
For example, Git, S3 and ZFS can all serve a pinned read. Git ancestry survives
an S3 substitution only if the binding preserves the graph and exposes a Git
reader. This read-only composition does not qualify merge execution or ref
updates. An LVM snapshot below XFS can provide a block consistency point;
application consistency requires separate evidence from higher layers.

`ozmad` consumes scoped Storage IR observations for discovery and admission;
native providers supply the topology and evidence. Start with read-only
mappings and keep desired configuration, observed health, capacity reservations
and granted guarantees separate. Add mixed topology fixtures for Git/XFS/LVM,
ZFS and Btrfs snapshots, and Ceph/S3. Run the same intent against multiple
bindings and compare the translation report with observed behavior. Require native-tool/API comparison,
explicit unknown backing, no double-counting and verified failure-domain and
watermark evidence before claiming redundancy. Full mapping coverage is a
parallel track: the local OzmaFS reference need only qualify the storage it uses.

## Authority and backend boundaries

| Backend or service | Authority and behavior |
|---|---|
| Local item store | One `ozmad`-admitted writer authority per collection. SQLite holds immutable revision metadata, heads, entries, typed edges, request receipts and a commit sequence. Immutable, checksummed blobs live on an admitted local filesystem. |
| Git graph | Git owns refs, object identity, commit ancestry, trees and tags. Ozma joins source provenance to domain graphs, approvals, artifacts and observed deployments. A mounted or browsable tree is optional. |
| Catalog/index | Derived from authoritative records or provider observations. Rebuildable; reports a watermark, freshness and coverage. Catalog access does not grant byte access. |
| Logs and audit | Independent bounded streams with scoped tail/export, cursor gaps and retention. Audit has its own integrity and remote acknowledgement policy. Neither circular logs nor their indexes are the commit journal. |
| Application SQL or graph engines | Can use their native transaction model on a qualified volume, or expose records/edges through a separately declared adapter. OzmaFS does not impose SQLite on providers. |
| Remote object, file and block storage | Initially an independent backup target or read-only origin. Writable SMB/NFS/NVMe-oF bindings follow the separate `ozmad` attachment lifecycle, with measured access and fencing properties. |

## Delivery sequence and gates

| Gate | Deliverable | Evidence required |
|---|---|---|
| FS0 — SDK baseline | Pin shared storage references and the item, catalog, open and Git graph drafts. Select capability scopes and payload limits. | Contract validation and native Git vectors. Mark this contract-tested only. |
| FS1 — Local reference | Implement the local broker/provider with revision compare-and-swap, typed records, durable receipts, and pinned/following open with an initial observation position, resume/gap and close. | Crash at each stage: before durable blob publication, before catalog commit, and after commit before reply. Verify no acknowledged dangling references, request replay, bounded open state, the open/save race, expiry, ENOSPC and authorization. |
| FS2 — Git graph | Register repositories explicitly; use native Git object/ref machinery. Expose pinned objects, ordered parents, merge bases, and tree/history and semantic diffs. Track source repo, commit, path, object ID and projection revision. Enable guarded ref updates only when ref change and receipt are recoverable. | Exercise standard Git tools, annotated tags, raw tree names/modes, moved refs, shallow history, unauthorized edges, and missing LFS/submodule data. Prove that a clean text merge with conflicting exclusive-volume claims does not advance the deployed state. |
| FS3 — Views and indexing | Serve stable snapshot pages and a committed change feed. Project files as entries; support an authorized read-only view of existing files or snapshots. Rebuild indexes without copying authoritative bytes. | Compare a rebuilt index with authoritative records. Test stale/invalid cursors, partial empty results, and hidden predicate/count leakage. Unlinking one reference preserves other authorized views. |
| FS4 — Recoverability | Export catalog and referenced blobs from a consistent checkpoint to an independent target. Verify before publishing a restore. Track the backup watermark and its failure domain; declare receipt continuity only where it is authorized and preserved. | Restore into an empty store with the origin offline. Verify pinned old bytes, Git objects and any separately included LFS or submodule data, integrity failure behavior, and documented loss relative to the acknowledged watermark. |
| FS5 — Additional providers | Qualify scoped log tail/export, delegated indexes, remote read origins and asynchronous copies independently. Add writable relocation only against a real backend that enforces generation fencing. | Test quota-induced log gaps and remote receipt reporting; test partition, stale writers with open handles, issuer restart/restore and I/O settlement before any writable failover claim. |
| FS6 — Access and cache lifecycle | Add file access leases, optional residency leases, intent notifications, prefetch/warming, bounded readahead and scoped removal. Depends on FS1 and FS3. | Test expiry, offline grants, cancellation, verified partial readiness, quota isolation and eviction during another caller's reservation. |
| FS7 — Concurrent opens and collaboration | Admit pinned, following, exclusive, optimistic and collaborative opens under explicit compatibility rules. Add scoped direct peer negotiation and an arbitrated document-session provider. Builds on FS6 access leases. | Test a pinned reader across publication, competing writers, peer handoff, simultaneous collaborative edits, revocation, reconnect and arbitrator loss. Distinguish accepted edits from durable publication. |
| FS7a — Native editor open | Build the basic read/follow editor path on FS1; add entry moves after FS3 and collaborative sessions after FS7. Open creates the relationship and initial observation boundary without an editor-installed path watcher. | Race a commit against open, test rename and path replacement, preserve a dirty buffer, reconnect after a gap, and measure idle handle cost with unrelated activity. |
| FS8 — Data graph portability | Pin the SDK graph records and provider capability contracts. Use SQLite as the reference, add a second independent writable provider and a manifest-pinned Parquet read projection. | Read the same scoped data through a file view and a record/edge view, substitute providers with a translation report, and reject an unproven transaction or open-observation guarantee. Verify authority, revision, and coverage against native results. |
| FS9 — HTTP items and delegated search | Add HTTP/S opens and first independent search/index bindings to the shared graph. | Open a public URL and an authenticated shared document in the same editor. Check redirect policy, cache variants, pinned reads after replacement, unsupported follow, and stale or partial index results. A search hit must not bypass read authority. |
| FS10 — Workspace graph providers | Map Google Workspace, Microsoft 365 and ownCloud identities, libraries, shares, revisions, search and editor bindings. Qualify each provider independently. | Resolve multiple share links to the same item without conflating grants; distinguish native edit from export; test revoked shares, scoped delta/resync and translation loss against the native service. |
| FS11 — Document IR | Pin the SDK structured-text profile and codecs for ODT/DOCX, HTML or CommonMark, and one native workspace source. Wire the native editor and index to qualified document projections. | Open a document, follow edits, and index revision-scoped headings and anchors. Verify native recovery, editability and reported losses separately; reject an export that cannot preserve a required comment or tracked change. |
| FS12 — Media graph bindings | Pin Media IR; project an existing capture path, a timed poster frame, a raster thumbnail with native metadata, an SVG/theme icon and a document page preview. | Verify live versus recorded coverage, motion/still relationships, spatial and temporal mapping, icon fallback, pinned preview behavior and no unauthorized disclosure through media derivatives or metadata. |
| FS13 — Live relationship continuity | Switch a PostgreSQL-backed document to a different qualified persistence provider while its pinned reader and collaborative session stay open. Depends on provider portability, open/session semantics and real writer fencing. | Keep existing handles, pinned bytes, session and observation guarantees. Verify preview/index provenance and receipts, reject stale writers, and exercise failure before and after cutover. |

FS1 and FS2 can proceed independently after FS0. The joined reference gate
below combines FS1–FS4 and the basic editor path from FS7a. FS6–FS13 qualify
additional claims, including cache and collaboration; FS13 is required before
advertising live provider replacement. Keep provider
status explicit: contract-tested, guest-tested, native-host-tested or physically
qualified. A killed process test does not qualify power loss.

### Reference binding and restart

Use a length-bounded, versioned JSON request/result binding over a local
Unix-domain socket for the first Linux reference. Admit the app through
`ozmad`'s host-bound application context, validate socket peer credentials,
and bind them to the broker-admitted instance/session. An app-supplied identity
is never proof. Keep SQLite and blob access inside the trusted local provider;
other providers run under separately scoped credentials. The reference uses
bounded `observe` calls on the open handle, not a second registration.
Negotiate the broker incarnation when establishing the session and bind
acquisitions to it. Reject old-incarnation acquisitions before receipt lookup.
SDK reconnect does not silently resubmit them to the new incarnation.

Keep committed data, mutation receipts and the authoritative change sequence
durable under the qualified crash model. For the first reference, handles and
positions are broker-incarnation scoped: a broker restart closes them and old
handle requests return a typed closed outcome; unrecoverable open-request
history is uncertain. Keep a distinct, non-reusable broker incarnation and do
not accept old-generation handles or treat their request IDs as fresh. A
provider restart with the same broker may resume only after revalidation and
proof of coverage; otherwise return a gap, unavailable or closed as applicable.
Persist admission policy and durable revocation decisions before acknowledging
them; reacquire grants after a restart that closes handles. This restart model
does not qualify handle continuity across a broker restart. FS13 is an admitted
provider change with a continuing logical broker authority.

### Joined v1 reference gate

1. Resolve and open a local document through the native editor. Keep a second
   reader pinned to A while the editor publishes B; recover the receipt after
   a lost reply and observe B without adding another watch.
2. Find B through the catalog and display an authorized revision-bound preview.
   Verify that a denied caller cannot learn protected content through a hit,
   preview, or a revoked open handle. Check derivative and renderer withdrawal
   independently from origin retention.
3. Open a Git-backed representation through the same open contract. Use an
   explicit identity mapping when the sources represent the same item; show a
   real translation loss such as unsupported write or follow behavior. Use a
   pinned open if follow is unsupported and do not silently downgrade an
   application that required follow.
4. Restore a checkpoint to a clean node with the origin offline. Verify the
   pinned bytes, provenance, and logical reference mapping. Exercise unlink
   and retained revisions and confirm that restore does not revive retired
   entries or old grants without separate authority.

Use one recorded trace across the steps. Independent component passes do not
qualify the joined gate or its claims. FS13 additionally proves existing
relationships can survive a change in the underlying implementation.

### Local commit and recovery

Verify content and make blobs durable under the advertised crash model before
publishing any reference to them. Commit heads, entries, edges and the receipt
in the same metadata transaction. Track staging independently and do not collect
blobs still visible to a transaction, checkpoint, pinned revision or retained
snapshot. Separate quota enforcement from deduplication and keep update/rollback
reserves outside workload capacity. On failure return the actual committed,
stale, denied or uncertain outcome; never substitute implicit ephemeral writes.
Test retry equality across equivalent JSON serializations and exact decoded
binary values, including conflicts for changed content or encoding.
Persist stale-revision and quota rejections as terminal receipts. Lose each
reply, change the head or quota and confirm both retry and lookup still return
the same rejection; a new attempt requires a new request ID.

### Git to runtime

Resolve a branch to a commit once and evaluate exactly that commit. A native Git
object retains its bytes and object format; Ozma projections retain their schema,
interpreter revision, authority and source links. Keep merge, validation, admission,
activation and observed state distinct. A signed tag or commit has no deployment
authority by itself. For a shallow or restricted graph, an incomplete traversal
does not establish unrelated histories. Refs and commits may move or become
unavailable respectively; retention and independent restore are separate claims.

### File leases, prefetch and cache lifecycle

Model an open file as scoped access to a pinned revision, with a separate
optional residency reservation for verified bytes. `ozmad` brokers acquisition,
renewal, release and expiry; a provider advertises whether it can enforce
revocation on open handles and what happens to in-flight I/O. Expired access
or cache eviction does not remove a durable entry or delete origin data.

After FS1 and FS3, qualify the materialization slice with a local cache and an
authorized slower origin. Accept intent notifications and explicit warming
requests separately. Bound speculative readahead by bytes, bandwidth, I/O
budget and workload quotas; cancel stale work on seek or expiry. Report
verified ranges, partial readiness, deadlines the provider can actually
guarantee, and scoped eviction outcomes. Admission may add an Ozma-managed
cache as a cross-layer dependency if the origin cannot honor those features.

Exercise access expiry after warming, origin loss with and without a valid
offline grant, cancellation during fetch, seeks that invalidate readahead,
and eviction with another caller's residency lease outstanding. Verify that
eviction never deletes the origin, one caller cannot discover another's cache
activity, and warming cannot exhaust protected Core or recovery quotas.

### Concurrent opens and collaboration

The native editor opens a document once. The broker represents that open as
live graph state with a lease, initial revision and observation position.
Mux change delivery from the provider's commit or collaboration feed; keep
an idle tab cheap and avoid a dedicated watcher or OS descriptor per open.
Deliver a relevant change or a declared gap, and tear down the relationship
on close or expiry. For an external filesystem adapter, declare coverage and
overflow behavior; an adapter's inability to supply reliable observation must
be visible at admission, not left for the editor to discover later.

Keep open admission in `ozmad` and enforce compatibility at the authoritative
resource boundary. Admit direct peer negotiation or a named arbitrator only
with scoped participant discovery, channels and capabilities; one caller's
agreement cannot expand another caller's access or authorize publication.
An editor service can run over OzmaFS and publish immutable checkpoints to
the local item store or Git. Its edit protocol owns merge or convergence;
the backing provider still owns the guarded publication and its receipt.

Use one document fixture: a pinned reader stays on A, two participants join
a live session from A, and they publish B without disturbing the pinned read.
Exercise direct coordination and arbitrated editing as distinct cases. Cut a
peer or the arbitrator during edits, revoke one participant, and verify that
reconnect resolves, retains or rejects pending edits as declared. An edit
acknowledged in the session must not be reported as durably published until
the backing provider confirms it.

### Qualification: change the implementation, preserve the relationship

1. Open a PostgreSQL-backed document. Pin one reader to revision A; admit a
   second client into a collaborative edit session. Record their logical
   handle IDs, grants, revision and observation positions.
2. Materialize a preview and index the document. Keep edits active and record
   a recoverable write receipt at the cutover boundary.
3. Move persistence to another qualified provider. Verify the revision and
   session checkpoint, recheck admission, fence the old writer on existing
   handles, and switch the backing generation. The application handles stay
   open and neither app rejoins or reopens the resource.
4. With the old provider unavailable, read A from the existing pinned handle,
   continue editing and publish from the existing session, and recover the
   original receipt without replaying its effect. Verify observation against
   the original resume position, including any gaps permitted by the grant.
   Verify that previews and index hits still carry the right revision and
   authority, whether retained or rebuilt.
5. Repeat with a failure before and after the switch, a late old-generation
   write, and a destination unable to preserve one required guarantee. Assert
   no double writer, hidden downgrade, or silent forced reopen. Measure pause
   and loss against the admitted continuity bounds.

Passing the same interface suite on two providers is necessary but does not
pass this gate. The observable result is continuity of the relationship while
its implementation changes.
