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

The FS0 local contract fixture at
[`fs0-storage-contract-v1.json`](test-vectors/fs0-storage-contract-v1.json)
pins that profile revision and a minimal shared record shape: owner and item
identity, provider-scoped revision, payload digest and length, and media type.
Its capability case intersects provider support with caller request, keeps
search separate from payload read, and fixes the current 1 MiB item and 128
entry page limits. `scripts/validate-fs0-storage-contract.py` checks the pin,
fixture digest, field set, limits and capability semantics in CI. This is an
OzmaOS translation/conformance fixture, not a replacement for the SDK's
normative schemas or a claim that every provider implements these operations.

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

### Local reference provider progress

`core/ozmad/src/ozmafs.rs` contains a single-writer local reference model for
owner-scoped immutable item bytes, SHA-256 blob verification, revision CAS, and
durable mutation receipts, including stable conflict receipts after reopen.
Its bounded, process-local `LocalOpenSession` adds pinned and following reads,
an initial revision/sequence position, bounded observation batches, and
incarnation-scoped close/restart behavior. `LocalOpenLeaseManager` now wraps
those handles with bounded caller/owner-scoped access leases, monotonic expiry,
renewal, release, host revocation, and incarnation checks. Its caller and owner
identifiers are supplied by trusted host code; it does not authenticate them.
Each lease TTL is capped at five minutes. `DurableOpenLeaseManager` now journals
bounded active lease metadata and revoked app-instance IDs using a private
single-writer file, atomic snapshot replacement, and file/directory sync.
The runtime attaches this journal to `SessionAuthority`; ordinary `revoke_pid`
persists the app-instance lease revocation before removing the durable peer
binding. Disabling the authority revokes all active app-instance leases before
returning. The explicit `revoke_pid_with_open_leases` form is also available
for hosts coordinating their own teardown. Reopening the manager increments
its generation and moves prior active records to bounded
restart-invalidation evidence. It never recreates `LocalOpenSession` handles,
and every old token fails its incarnation check. Monotonic deadlines are not
carried across reboot; a new process epoch starts its clock afresh. These
operations target process-crash recovery on a local filesystem honoring file
and directory sync. They do not qualify power-loss recovery or distributed
fencing. Tests cover caller/owner isolation, pinned and following reads,
renewal, expiry, release, revocation, table limits, restart invalidation, and
clock regression.

`NativeEditorOpen` is a minimal editor-facing open/follow adapter over these
leases. It opens one following lease, retains its initial revision and bytes,
and polls bounded observations on demand without installing a path watcher or
holding one OS descriptor per tab. Clean buffers advance to the observed
revision. A remote commit observed while the buffer is dirty is reported as a
pending remote revision and never replaces the user's bytes; a save still uses
CAS against the editor's base revision, so a concurrent publication returns a
conflict receipt and leaves the buffer dirty. The caller supplies a stable
request ID per logical observation so transport retries replay the same batch.
Focused coverage advances a dirty tab through several one-change batches and
confirms it retains its local bytes while tracking the latest remote revision;
save then conflicts against the authoritative head without clearing dirty state.
A save attempted before polling also copies the conflict receipt's authoritative
revision into the pending remote revision.
Caller and owner values must come from trusted broker/session context. This is
a provider adapter and model-tested lifecycle slice, not a desktop editor UI,
path/entry resolver, transport authorization mechanism, or distributed
fencing guarantee.

The catalog uses bounded atomic JSON state rather than the planned SQLite
provider. `BrokerServices` exposes `OzmaFsGet`, `OzmaFsPut`, `OzmaFsOpen`,
`OzmaFsRead`, `OzmaFsRenew`, `OzmaFsRelease`, `OzmaFsSnapshot`, and
`OzmaFsCommittedFeed` over the runtime listener when
the optional stores are available. The routes derive
their storage owner key from the authenticated session context; clients cannot
submit an owner. A session must have the explicit matching operation grant,
and signed-manifest negotiation exposes separate `org.ozma.fs.read` and
`org.ozma.fs.write` capabilities which still require local host grants. Each
operation, including snapshot, feed, index query, and observation, needs its
own explicit session operation grant; view routes do not inherit direct-get.
View requests are typed and limited to 128 entries per page. Snapshot cursors
are passed to the provider for owner and anchor validation; the storage owner
always comes from authenticated session context. The
wire payload uses typed JSON with an 8 KiB byte cap to stay within the 64 KiB
broker frame. Put uses the broker request ID as the durable CAS/idempotency
key and returns committed or terminal conflict/quota receipts. If the global
4,096-row receipt table is full, an unseen Put instead returns
`ResourceExhausted` before mutation and writes no receipt; repeating that ID
while full is denied again, while the same ID may execute after receipt
capacity is reclaimed. Existing exact receipts continue to replay at capacity.
The shared provider scenario is pinned in
[`ozmafs-receipt-capacity-v1.json`](test-vectors/ozmafs-receipt-capacity-v1.json).
The portable logical payload quota is 64 MiB of committed revision payload
bytes plus `payload_bytes` for every retained Put receipt, globally within the
provider. A successful new Put charges its payload once for the committed
revision and once for its receipt; a newly retained conflict or quota receipt
charges its request payload once. Exact replay adds no charge. A logical quota
denial preserves item heads and revisions but retains its terminal receipt, so
its receipt charge can put the total above the quota. Receipt-table exhaustion
still denies an unseen request without storing a receipt. Core LocalItemStore
catalogs written before receipt payload lengths were persisted load those old
receipts with zero charge; new receipts record their payload length. Windows
SQLite separately enforces a provider-specific physical database/WAL/page
limit with page reserve; that guard is not part of logical quota accounting.
The small shared boundary scenario is
[`ozmafs-byte-capacity-v1.json`](test-vectors/ozmafs-byte-capacity-v1.json).
Get may read a
head or pinned revision. Lease requests bind opaque incarnation tokens to the
authenticated app instance and owner. The signed-app QEMU smoke on a provisional kernel exercises snapshot/feed
owner scope, cross-owner cursor denial, prefix index results and watermark,
index cursor continuation and stale-cursor denial after a same-owner commit,
lease open/read/renew/release and observation replay, released/expired token
denial, item put/get and CAS replay. The observe run verifies exact batch replay
after a later commit, changed-limit conflict, a read pinned to the observed
revision, and advancement only under a new request ID. The report SHA-256 is
`1efd6552c7d6667fac54ae0b6af446f49a63ef0ac637258165cc4e33437b23b1`; the guest
log SHA-256 is `f3d391941d4216ca7ee90d2b290bd3ea99dcb3ee1951b260bd9f7b8e01da5ada`.
The guest path cannot initiate host-side session teardown, so lease revocation
there remains covered by authority tests. C ABI operation codes 7 and 8 map to
item get/put, codes 9 through 12 to lease open/read/renew/release, and codes 13
and 14 to snapshot/feed, 15 to metadata index query, and 16 to observation
batches over the Unix and named-pipe client providers.
Lease callers are derived from the authenticated app-instance context, owners
from the trusted item-store policy, and the same durable manager is attached
to `SessionAuthority` so ordinary session teardown revokes active leases first.
Open returns bounded initial bytes plus an opaque incarnation-scoped token;
read returns at most 8 KiB, renew is capped by the provider's five-minute TTL,
and release closes the handle. Explicit operation grants are required for all
four lease routes. `OzmaFsObserve` returns at most 128 committed item changes
and the next observation position. For following opens, reads advance only to
the latest revision returned by an observation batch; when `has_more` is true,
later batches are needed to reach newer revisions. The broker request ID keys
an exact-retry receipt bound to caller, token, owner, and limit. A retry returns
the original batch without advancing the handle again; a changed limit returns
conflict, while an unauthorized or invalid lease scope is denied. At most
4,096 observation receipts are kept in memory per broker incarnation.
Exhaustion fails new observations before
advancing; existing receipts are not evicted. Provisional QEMU exercises exact
replay after an intervening commit, changed-limit conflict, read position, and
new-ID advancement. Receipts are discarded when the lease expires, is released,
or is revoked with its session, and restart invalidates the lease tokens and
receipts. The legacy unleased get/put routes
remain available under their own grants. The broker API does not expose
catalog/search or the full 1 MiB provider item limit. The server-side
authorization runtime remains the Linux Unix broker; C ABI named-pipe support
maps the wire operation but does not provide a Windows authorization server.
The provider's claim is process-crash recovery on a local filesystem honoring
file and directory sync. It can export an immutable private checkpoint by
copying the catalog and every referenced content-addressed blob under the
single-writer lock. A synced staging directory is published with a no-replace
rename. The verifier checks catalog digest and structure, exact blob set,
ownership and modes, lengths, and SHA-256 digests before an external restore
tool consumes it. `FilesystemCheckpointTarget` adds a local target adapter in
`core/ozmad/src/ozmafs_checkpoint_target.rs`. It requires an existing private
target directory whose `st_dev` differs from the source store before creating
target files. It publishes immutable snapshots named by the source's global
revision watermark and records a source device/inode identity plus the
checkpoint manifest digest in a private single-writer journal. It rejects
source identity changes, stale and replayed watermarks, and conflicting
snapshots; a retry can adopt an exact verified snapshot left before its receipt
was committed. Earlier snapshots are retained. `restore_latest` checks the
recorded digest and runs the normal checkpoint verifier before restore
publication. Tests use `/dev/shm` when it has a distinct device and verify
same-device denial before target writes, monotonic receipts, replay/stale
rejection, prior-snapshot retention, interrupted-publication recovery, restore,
and tamper refusal. The interrupted-publication test leaves a verified
watermark-named snapshot without a journal receipt, closes and reopens the
target, then verifies exact retry adopts the orphan, journals its receipt, and
restores the bytes through a further target reopen. This demonstrates a
different mounted filesystem on one host, not a physical failure domain. The
journal is not cryptographically
authenticated, source identity relies on device/inode stability, and neither
power-loss durability nor remote fencing is qualified. The local restore
helper verifies a checkpoint, reconstructs it in private staging, reopens it
through the normal store validator, then publishes to a destination that must
not already exist with one no-replace rename. These remain process-crash
publication semantics only. On target reopen, after acquiring its exclusive
writer lock, the adapter removes leftover private `.staging-*` directories from
an interrupted export and syncs the target directory. This reclaims target
space before accepting further publications; incomplete staging is never
treated as a published checkpoint or receipt.
This does not establish host power-loss durability, Git semantics, or
multi-node fencing. FS1 and FS4 remain in progress; this scaffold is not a
provider or recoverability qualification pass.

The focused [storage conformance runner](storage-conformance-runner.md) also
replays the local checkpoint target's separate-device check, monotonic
publication, offline restore, stale/conflicting watermark rejection,
interrupted-publication adoption, and tamper refusal when `/dev/shm` and `/tmp`
are distinct devices. This remains same-host model evidence and does not
establish an independent backup failure domain.

The optional `sqlite-provider` Cargo feature adds a Rust `SqliteItemStore` and
an `ItemStoreProvider` byte-operation seam shared with `LocalItemStore`. The
SQLite adapter persists immutable payload revisions, owner-scoped heads, CAS
receipts, and terminal stale-write receipts in one immediate transaction; it
checks payload digests on reads and applies the same item, store, count, and ID
bounds. It also provides stable snapshot pages, committed-feed pages with
owner-local sequence numbers, and a SQL-backed metadata-only prefix index.
Snapshot cursors bind owner, sequence and last item, so later commits do not
change earlier pages; other owners' revisions do not expose global sequence
gaps. The index returns item, revision, digest, and byte length without payload
bytes. Its cursors bind owner, prefix, and current owner-local watermark; a
later commit invalidates broker continuation and requires a fresh query.
Focused parity tests compare put/get, replay, stale CAS, snapshot/feed paging,
owner isolation, and reopen with the local provider. Under the feature, trusted
`RuntimeOzmaFs` composition can select SQLite for `OzmaFsGet`, `OzmaFsPut`,
`OzmaFsSnapshot`, `OzmaFsCommittedFeed`, and `OzmaFsIndexQuery`; the default Core
build continues to use `LocalItemStore`.
Owner scope still comes from authenticated session policy and the request cannot
select a provider. With a separately composed `SqliteOpenLeaseManager`, the
broker also supports open, pinned/following reads, observation, renewal, and
release. Tokens bind to the authenticated app instance, owner, and provider
incarnation; observation receipts remain in memory, session revocation removes
the app instance's leases, and manager/database reopen invalidates prior tokens.
Without that manager, SQLite lease routes remain unavailable. Residency,
collaboration, and graph routes also remain unavailable until their provider
contracts are implemented. The feature uses bundled SQLite and is not part of
the default static Core build. It does not implement graph records/edges, a
Parquet projection, translation reports, multi-process host policy, or
durability qualification; `WAL` and `synchronous=FULL` are configuration only.
The Rust adapter requires an existing effective-user-owned `0700` parent,
creates a `0600` database, rejects exposed files and symlinked database/parent
paths, uses SQLite's `NOFOLLOW` open flag, and verifies WAL/SHM sidecars. Each
`SqliteItemStore` acquires an exclusive nonblocking `flock` on a private
`0600` sidecar for its lifetime, so cooperating daemon processes fail closed
when another process owns that database. SQLite transaction locking remains
the commit mechanism; this host-local advisory lease does not authorize
noncooperating clients, defend against a hostile same-UID process, or provide
distributed fencing. A subprocess test commits a
write and exits before returning the reply; reopening verifies the complete
head and original receipt and replays the exact request. This covers termination
after a completed SQLite commit on the tested local filesystem. It does not
interrupt SQLite during commit, inject storage failures, or establish power-loss
or hardware durability.

The Supervisor selects SQLite only from the root-owned
`/etc/ozma/ozmafs-provider.json` record `{"format":1,"provider":"sqlite"}`
and only in a build with `sqlite-provider`. It stores the database at
`<state-dir>/ozmafs-sqlite-v1/items.sqlite`, creating the directory with mode
`0700`. Missing config retains the local file provider; malformed config, an
unavailable provider, and an explicit SQLite selection in a feature-off build
leave item routes unavailable without falling back. App requests cannot choose
the provider.

## Delivery sequence and gates

### FS3 local snapshot and committed-feed scaffold

`LocalItemStore::snapshot` returns bounded, item-name-sorted pages of an
owner's item heads at a stable owner-local commit sequence. The continuation
cursor pins both owner and sequence, so later commits do not change subsequent
pages. `committed_feed` returns bounded committed revisions after an
owner-local sequence and can resume after provider reopen. Both APIs accept
page sizes from 1 through 128. The owner-local sequence avoids exposing global
revision gaps caused by another owner's writes. Snapshot and feed entries are
metadata projections over retained authoritative revisions; they do not copy
item bytes. Linux Unix-broker routes expose both views with distinct explicit
grants and derive owner scope from the trusted session context.

`LocalItemIndex` is a disposable, in-memory metadata projection rebuilt by
paging one stable owner snapshot. It is capped at 2,048 item heads, stores no
item bytes, and reports the owner-local commit watermark and complete-coverage
flag. Prefix queries return pages of at most 128 entries; cursors bind the
owner, prefix, and watermark. Each query checks the authoritative feed and
reports whether the index was current at that check. A later commit marks the
index stale while retaining its prior complete snapshot; rebuilding advances
the watermark and rejects continuation cursors from the old index. Focused
tests compare rebuild results, exercise stale coverage and cursor rejection,
and confirm another owner's matching keys affect
neither results nor counts. The `OzmaFsIndexQuery` broker route rebuilds this
bounded projection for each request, derives owner from trusted session
context, and requires its own explicit grant. A continuation cursor is valid
only while the authoritative owner watermark is unchanged; a concurrent
commit makes it stale and requires a fresh query. C ABI operation 15 carries
the request over Unix and named-pipe client providers. The route is available
through the Linux authorization server; Windows has no server implementation.
No persisted index is maintained. The file-entry graph is available from both
local providers, as described below, and its metadata-only lookup, owner-scoped feed, and current snapshot routes are exposed to C/C++ applications through ABI 1.15 typed client helpers. Arbitrary predicates and an independent leakage conformance suite are
not integrated.
Callers must authorize the owner before using the core index API.

Both local providers now expose a metadata-only file-entry graph alongside
item revisions. `LocalItemStore` persists entry metadata in its existing
atomically published and synced catalog; catalogs written before this addition
load with empty entry collections. `SqliteItemStore` stores entries and events
in the same database transaction as each graph mutation. An entry has a stable
provider-local identity, owner, canonical logical absolute path, and item
reference; owner-scoped path lookup resolves the item's current head revision.
Moving or renaming preserves the source entry identity. A replacement move
atomically removes any destination identity and installs the source identity at
that path; creating over an occupied path follows the explicit `replace` choice
and allocates a new identity. Invalid or non-canonical paths are rejected as
logical names. These APIs never open, canonicalize, or access host filesystem
paths, and entry metadata contains no authoritative bytes.

The shared `file-entry-change-capacity-v1.json` test vector exercises the
owner-local and total change-feed limits independently. It reaches the owner
limit while one global change slot remains, checks a non-mutating owner quota
denial, fills the final global slot for a second owner, then checks a global
quota denial while that owner remains below its limit. Core LocalItemStore,
Core SQLite, and Windows SQLite compare revisions, heads, entry rows, and feed
records across both denials and provider reopen. The vector uses small test
limits; production contracts remain 65,536 changes per owner and total.

The separate `file-entry-capacity-v1.json` vector sets row capacity to 3
entries per owner and 5 globally while setting change-feed capacity to 8 per
owner and globally. It proves owner-row denial with global headroom and global
row denial for another owner that still has owner headroom. Core LocalItemStore,
Core SQLite, and Windows SQLite compare complete revisions, heads, receipts,
file entries, and change-feed records at each denial and after reopen.
Production row limits remain 16,384 per owner and globally.

Entry mutations are persisted atomically with their owner-local metadata change
feed. Feed events bind the resulting path and stable entry identity to the item
revision current at that mutation. Entry lookup follows later content updates
through the item head and existing item revision feed. Cursors bind owner and
watermark, so a later entry mutation invalidates the continuation. The local
catalog and SQLite database both preserve entries and feed history across
reopen. Focused tests cover owner isolation, rename identity, destination
replacement, revision following, cursor invalidation, reopen, legacy catalog
loading, and absence of payload duplication. Each provider caps entries at
16,384 total and per owner, and entry changes at 65,536 total and per owner;
feed pages use the existing 1–128 view limit. The local provider also remains
subject to its 8 MiB catalog bound. The ABI 1.12 broker exposes metadata-only
path lookup as operation 35 and the owner-scoped entry change feed as operation
36. ABI 1.15 adds operation 37, a paged view of current path-to-item edges
whose cursor binds entry and content sequences. All three require the negotiated
OzmaFS read capability and an explicit local operation grant; the broker derives owner only from trusted session context.
Operation 35 accepts `{"path":"/canonical/logical/path"}` and returns the
entry identity, path, item reference, and current item revision. Operation 36
accepts `{"cursor":null,"limit":N}` or a returned cursor with its owner-local
watermark; limits are 1–128. It returns the owner-local watermark, metadata
events, and an optional continuation cursor. The broker shortens oversized
pages to fit its response frame and rejects a single event that cannot fit.
Entry lookup never duplicates item bytes. Unix
and Windows Named Pipe SDK clients map these operations. ABI 1.14 adds typed C
and C++17 helpers with exact `path` and `{cursor, limit}` requests for lookup/feed.
ABI 1.15 adds the snapshot helper with a cursor binding owner, entry sequence,
content sequence, and last path. Entry IDs are provider-local and not portable
identities. The broker checks cursor owner scope and shortens oversized pages.
These helpers do not add authorization. The route is available
in the Linux authorization server. The Windows Named Pipe server now maps
operations 35–37, checks each operation grant plus `org.ozma.fs.read`, and
forwards the unchanged request through its authorized `CanonicalRuntimeBridge`.
Its live fixture uses a fake Core bridge; a concrete Windows `ozmad`
`BrokerServices` and item-store composition remains unavailable because the
Core runtime still depends on Unix-only modules. No host directory or
filesystem watcher is involved.
`scripts/run-file-entry-conformance.py` runs the focused migration and graph
behavior selectors for both providers and can emit a JSON development report.
The runner is included in `scripts/check.sh`; it does not change the internal
API boundary or constitute storage qualification.

### FS5 scoped log tail and export scaffold

`core/ozmad/src/ozma_log.rs` provides a bounded single-writer local log
collection. A caller supplies the trusted owner and stream scope; exact append
request retries return the original sequence, while changed request-ID reuse is
rejected. Each stream has a monotonic sequence and configurable fixed
retention of 1–256 records. The collection caps streams at 256, retained
records at 4,096, payloads at 16 KiB, append receipts at 4,096, and serialized
state at 8 MiB. Tail and NDJSON export pages are limited to 128 records. A
cursor older than retained history returns `has_gap` and the oldest available
sequence; export includes a SHA-256 digest over the exact NDJSON bytes. Tests
cover retained-history gaps, replay after reopen, owner/stream isolation,
changed request reuse, digest verification, changed retention policy, and
corrupt-state denial. This is a private local process-crash model only. The
broker routes accept explicit app events but do not collect kernel/system logs,
provide remote acknowledgement or independent export targets, or qualify
power-loss durability. Callers remain responsible for authorization before
supplying an owner scope. Optional `BrokerServices` routes expose append, tail and export
under `org.ozma.log.append` / `org.ozma.log.read`, deriving owner and app stream
scope from authenticated context. C ABI v1.5 maps operation IDs 20–22 through
Unix/macOS and Windows Named Pipe protocols. The Supervisor enables the provider
only through strict root-owned opt-in configuration; see [broker route and
QEMU evidence](ozmafs-log-broker.md).

The read-only origin boundary in `core/ozmad/src/ozmafs_remote_origin.rs`
accepts a transport supplied streaming object source, limits each object to
16 MiB, and verifies the requested lowercase SHA-256 address before returning
bytes for local publication. `HttpReadOnlyObjectOrigin` provides a bounded
direct GET adapter over HTTP or HTTPS: it accepts only an origin-root URI,
requests `/<lowercase-sha256>`, disables environment proxies and redirects,
requests identity encoding, caps bodies at 16 MiB plus one detection byte, and
applies a global deadline from connection setup through body reading. HTTPS
uses the platform certificate verifier for system trust and hostname checking.
It does not pin an application origin identity or attach credentials. Loopback
tests cover request path, exact content, 404, redirect denial, digest mismatch,
declared and streamed oversize bodies, invalid URIs, unsupported content
encoding, and a stalled-body timeout. The adapter still has no retries,
cancellation API, remote receipt, mutable ref, write authority, or fencing
semantics. A digest proves content integrity, not origin authorization or
failover safety; HTTPS trust-chain validation alone does not bind an OzmaOS
peer identity.

The public broker routes are callable by C ABI 1.12 applications through
operation 33 (`ozma_fs_http_open`) and operation 34
(`ozma_fs_http_search`). Item-open requests use
`{"origin_id":"...","path":"...","expected_sha256":null}`; search
requests use `{"origin_id":"...","query":"...","cursor":null}`.
`origin_id` resolves only through the root-owned host allowlist. The broker
derives caller and owner from authenticated app-session context, checks the
manifest capability and local operation grant, and rejects search hits outside
configured origins. Applications cannot supply URLs, credentials, owners, or
caller IDs. The C ABI 1.12 maps these operation numbers through Unix/macOS and
Windows Named Pipe transports; this exposes the broker API and does not add
host authorization or public-origin qualification. The residency mapping
paragraph below refers to its separate operation family.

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

The current code includes a bounded Git graph model and a single-writer local
metadata provider. It checks
40- and 64-hex object identifier shape, tree entry names and modes, graph
closure and acyclicity, commit-only ref resolution, ref-name syntax, and
compare-and-swap ref updates with idempotency receipts. The local provider
atomically replaces and syncs a bounded metadata snapshot, verifies it on
reopen, and holds one exclusive writer lock. It stores graph metadata and
refs, not raw Git object bytes. IDs and relationships are supplied by the
caller; packfile parsing and object hashing are provided by separate bounded
helpers. They do not yet join object contents to graph/ref transactions or
authenticate callers. Its process-crash claim assumes a local filesystem that
honors file and directory sync; it does not qualify power-loss recovery or
serve as a native Git provider. A deterministic metadata tree diff reports
added, removed, and changed paths using raw name bytes and supplied object IDs.
It recursively compares tree structure and applies a caller-provided change
limit and a fixed 128-directory nesting bound; over-deep walks fail explicitly
before constructing unbounded raw paths. Merge preview uses the same nesting
bound. This is a traversal resource limit; it does not inspect blob contents
or establish semantic text changes.
The local provider also records a bounded three-way merge preview receipt over
pinned base/ours/theirs commits. It marks one-sided edits, convergent edits,
divergent edits, and file/directory collisions per path, then retains that
receipt across reopen. Preview creation does not mutate a ref or apply a
content merge. It is a structural conflict view; text merge behavior, Git
ancestry/base selection, and caller authorization remain provider
responsibilities. A separate helper computes and verifies Git SHA-1 or SHA-256
object IDs over the canonical kind, decimal payload length, NUL separator, and
decoded payload, with a 4 MiB payload limit. `git_loose_object` reads and writes
zlib-compressed loose objects under a caller-selected object directory and
checks the decompressed bytes against that object ID. Git CLI interoperability
tests cover loose-object reads and writes for SHA-1 and SHA-256 when the installed
Git supports SHA-256 repositories. `git_pack` reads bounded v2/v3 packs, checks
SHA-1/SHA-256 trailers, inflates objects, resolves OFS_DELTA and REF_DELTA
entries, and verifies reconstructed object IDs. Its default parser rejects
thin packs; an explicit parser mode accepts a caller-supplied REF_DELTA base
lookup and checks every returned base against its requested object ID. Loose
pack ingestion resolves thin bases only from the same verified local object
directory. Git-generated pack fixtures cover both hash formats and both delta
forms. It caps packed input at 64 MiB, objects at 4,096, each object at 4 MiB,
expanded entry data at 64 MiB, and delta depth at 32. It also caps combined
reconstructed payloads and external bases retained during delta resolution at
64 MiB, so compact deltas cannot expand repeated large objects past that total.
External bases are capped at 4 MiB each. Focused adversarial tests exercise
these limits. Run the pack parser suite with
`cargo test -p ozmad git_pack`; it covers the aggregate expansion cap alongside
SHA-1/SHA-256 and OFS_DELTA/REF_DELTA interoperability. The parser
resolves in-pack REF_DELTA bases regardless of their position; the explicit
thin-pack path does not fetch from a network or update refs. `GitLooseObjectStore::ingest_pack`
validates the entire pack before writing any objects, then publishes each
decoded object through the loose-object atomic writer. A shared object-directory
writer lock serializes this helper's writers with pack ingestion. On an
ordinary later write failure, ingestion best-effort removes objects published
by that call in reverse order and reports IDs whose cleanup could not be
confirmed. A process interruption or power loss can still leave unreachable
objects; this is not an atomic pack/ref transaction. SHA-1 and SHA-256 tests
verify installed objects with standard Git `cat-file`, and an injected later
write error verifies cleanup of the published prefix. Neither helper provides
ref updates or repository-level authorization or transactions.

`git_repository::GitRepositoryStore` now joins those object helpers to a
standard local Git directory. It reads loose refs and falls back to
`packed-refs`; writes create Git-compatible loose refs through `<ref>.lock`,
sync, and atomic rename. Updates require an exact expected old object ID (or
absence), and branch refs must target an existing commit object. The adapter
checks repository object-format configuration, rejects symbolic refs and
unsafe ref paths, and interoperates with Git `update-ref`, `rev-parse`, and
`pack-refs` for SHA-1 repositories; SHA-256 direct-ref coverage runs when the
installed Git supports that format. This is a local repository API, not a
broker route: caller authorization, reflogs, symbolic-ref traversal, worktree
`.git` pointer handling, multi-process fencing, and a transaction across object
publication plus ref change remain open. A process or sync failure may leave
unreachable objects or an uncertain ref update.

Resolve a branch to a commit once and evaluate exactly that commit. A native Git
object retains its bytes and object format; Ozma projections retain their schema,
interpreter revision, authority and source links. Keep merge, validation, admission,
activation and observed state distinct. A signed tag or commit has no deployment
authority by itself. For a shallow or restricted graph, an incomplete traversal
does not establish unrelated histories. Refs and commits may move or become
unavailable respectively; retention and independent restore are separate claims.

### File leases, prefetch and cache lifecycle

`ozmad` now has a bounded development broker slice for local residency via
`OzmaFsWarm`, `OzmaFsResidencyRead`, and `OzmaFsResidencyRelease`. It requires
the signed app's `org.ozma.fs.read` capability plus the explicit local
operation grant. Owner and caller identifiers come from the authenticated
`AppSessionContext`; request JSON cannot select either scope. Warm reads only
from the authoritative local item store, reports each item as ready or
not-ready, and returns an opaque short-lived token for ready items. Reads
reverify cached content digests. The broker caps one warm request at 8 KiB of
source bytes; the cache supports at most 64 item requests and five-minute
leases. The current daemon creates a volatile in-memory cache with 64 MiB
global capacity, 16 MiB per owner, and up to 1,024 leases. `SessionAuthority`
releases an app instance's residency leases before unbinding it and on disable.
Introduced in C ABI v1.11 and retained in the current 1.14 ABI, residency
operations 17–19 and renewal operation 32 map through
the Unix/macOS and Windows Named Pipe protocol layers, with typed C/C++ renewal
helpers. The broker binds renewal to authenticated caller and owner context and
requires the same read capability plus explicit operation grant as other
residency calls. Renewal extends an active lease from current time without
fetching or changing cached bytes; invalid TTLs and expired leases are denied.
Persistence, boot continuity, remote origin, prefetch worker, and power-loss
qualification remain absent. The cache and authority tests establish local
process behavior; QEMU evidence is recorded below.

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

The current `ozmafs_residency` module is an in-memory reference cache warmed from
`LocalItemStore`. The local broker exposes warm, leased read and release routes;
caller and owner derive from authenticated app context, both filesystem-read
capability and operation grants are required, and session revocation drops the
app instance's reservations. It scopes lookup and reads by owner and digest,
verifies bytes on every leased read, bounds each warm request, and enforces
global and per-owner byte quotas. A warm may return partial readiness; idle
entries are reclaimed by LRU while active reservations prevent eviction. Leases
expire on a monotonic clock. Focused lifecycle selectors verify that another
caller's active lease prevents eviction under global pressure and that scoped
cache removal leaves authoritative `LocalItemStore` bytes and another owner's
same-digest cache entry intact. An exact-expiry selector also proves that a
lease read is denied at its deadline, the expired reservation can be reclaimed
for another owner, and eviction leaves the source item unchanged. Warm and
leased-read sequence counters are checked before cache mutation, so counter
exhaustion does not partially evict, insert, or retouch cached entries. The
warm preflights the digests of requested cached hits before mutating any batch
entry, so corruption in a later hit cannot leave earlier batch items inserted.
The broker routes have host listener tests and C ABI v1.12 transport mappings
for operation IDs 17–19 and 32, with typed C and C++ request helpers. Renewal
checks the active lease's authenticated caller/owner binding and TTL and
returns its new deadline. Remote fetch through the cache, speculative
readahead, and restart continuity remain absent. QEMU verifies signed-app
warm/read and denial of release without its operation grant, but not revocation
or expiry.
The cache is volatile and host-local; it makes no offline-availability,
independent failure-domain, or power-loss claim.

### Provisional residency QEMU evidence

The signed-app broker smoke warms the committed item through the broker, renews
the lease and checks that its deadline advances, reads the leased revision and
verifies bytes and digest, then confirms release is denied when the app lacks
that operation grant. It also warms a second lease with a short TTL, verifies
the expired leased read is denied, and confirms the authoritative item remains
unchanged. Report
`/tmp/ozmaos-residency-expiry-smoke-20261211-retry/runtime-app-broker-e2e-report.json`
SHA-256 `1050d63312a197e20c2c24e1f41e6545867fac4516d044564df20abc02205dba`;
guest log
`/tmp/ozmaos-residency-expiry-smoke-20261211-retry/qemu-app-broker-e2e.log`
SHA-256 `b600603c450a7e89bf49e73cf6edace77cbe995563d11cf90de70aafbac008d6`.
The run uses a provisional kernel and development signer; qualification is
`none`. The smoke does not test cache revocation in QEMU.

### Local item publication cut matrix

The `put_publication_cut_matrix_recovers_receipt_or_allows_exact_retry` host
test injects process interruption after each successful publication boundary:
blob temporary write and file sync, blob rename and directory sync, catalog
temporary write and file sync, and catalog rename and root-directory sync. It
reopens the store after each cut, checks whether the catalog and receipt are
visible, verifies unreferenced blobs and catalog temporaries are reclaimed,
and confirms exact retry commits once before catalog publication or replays the
receipt after rename. Injection occurs after a completed operation; it does not
simulate partial syscalls, filesystem bugs, abrupt VM power loss, or storage
hardware behavior. The store continues to claim process-crash recovery only on
filesystems honoring the relevant file and directory sync operations.

### FS7 local collaboration-session reference

`ozmafs_collaboration` adds a volatile session reference model for direct and
arbitrated coordination labels. Opening a session captures the item's current
revision and its owner's feed watermark; a join receives the same immutable
start descriptor. Trusted host-side admission supplies owner, host and
participant identities. Each session bounds membership to 32 participants,
retains 256 ordered events, caps edit proposals at 16 KiB, and expires within
five minutes. Observation is participant-scoped and reports a retention gap
explicitly. Host revocation removes participant authority immediately; session
close and expiry deny subsequent operations. Trusted process-wide participant
revocation preflights event-sequence capacity across every affected session
before changing any session, so sequence exhaustion cannot leave a partially
revoked set of sessions. The coordinator is process-local,
with no network transport, durable reconnect, merge algorithm, or provider
subscription. Accepted edits retain their bounded bytes as lowercase hex in the
volatile session event stream, alongside digest and size. Only participants
whose membership began by the event sequence can observe that payload; a later
join or rejoin starts at its own membership watermark. Payload exchange does not
write a document revision. Durable publication remains a separate operation
through the authoritative item store.

After a daemon restart, `CollaborationSessions::new` creates a fresh random
session incarnation. Old tokens fail closed with `SessionNotFound`; proposals,
membership, and observation cursors are discarded, and a host must open a new
session and re-admit participants through current trusted policy. A restart
regression test verifies an old editor cannot recover proposal bytes or observe
a new session for the same item. This deliberately provides epoch invalidation,
not durable reconnect: no invitations or bearer tokens are persisted, and
uncommitted proposals are lost. Durable reconnect needs an authority-backed
session rebind and a durable publication/recovery contract.

### FS7 broker session routes

The local broker exposes `ozma_fs_session_open`, `ozma_fs_session_join`,
`ozma_fs_session_propose`, `ozma_fs_session_observe`,
`ozma_fs_session_revoke`, and `ozma_fs_session_close` (`Operation` variants
`OzmaFsSessionOpen` through `OzmaFsSessionClose`); the C ABI operation IDs are
23–28 in the same order. C ABI v1.6 introduced operation 29,
`ozma_fs_session_observe_payloads`, for clients that explicitly request the
payload-read capability. Operation 26 remains payload-free with its v1.5
response shape. The new operation requires manifest capability
`org.ozma.fs.collaboration.payload.read` and a separate local operation grant;
old servers do not advertise this capability and reject launch when it is
required. ABI 1.7 added operation 30 to the local status-profile
read handler; it is available only when an explicit status provider is composed,
and 1.6 callers do not know that operation. The runtime derives owner from `AppSessionContext.owner` and host
or participant from its authenticated `app_instance`; request JSON cannot set
those identities. The opaque session token is a bearer invitation: the host must
share it only with intended participants. Join also requires the app's
`org.ozma.fs.collaboration.write` capability and local join grant; the model has
no target-specific invitation registry. The write capability plus explicit
local operation grants are required for open, join, propose, revoke and close.
`org.ozma.fs.collaboration.read` plus its local operation grant is required for
observe. Cross-owner joins and non-host revocation or close are denied.
Payload bytes are returned only by operation 29 to a currently joined
participant. Rejoined participants cannot retrieve payloads from before their
new join watermark.

The runtime coordinator is process-local and bounded to 256 sessions; each
session allows 32 participants, 256 retained events, proposals up to 16 KiB,
64 KiB of retained hex payloads, observation responses up to 48 KiB (and at
most 128 events), and a five-minute maximum TTL. The payload budget bounds the
runtime coordinator's retained payload memory to 16 MiB before event overhead.
`SessionAuthority`
removes a revoked app instance from every session and closes sessions hosted by
that instance, including when app authority is disabled. This route set has
real Unix-listener host tests for grants, owner scoping, edit proposals that do
not alter the item revision, exact payload observation by authorized members,
late/rejoined member isolation, payload and page bounds, host revocation,
app-revocation cleanup, and close.
The signed-app QEMU smoke now starts separate host and peer app identities and
exercises open, join, propose, observe, revoke, and close through the runtime
broker. The peer verifies that its exact proposal bytes are returned in the
session-only event and that the authoritative item still has revision 1 and the
original bytes; after host revocation, further observation is denied. The smoke
passes with the provisional kernel and development signer. Report SHA-256
`cf48aca4607a6b976e0dde97ab60b325685d84742d860f1eabff8c53ea4ba4a6`; guest-log
SHA-256 `9232ff865ba942269cc9d3d5668d55268efbb3de38db7cefbf25d70398f71463`.
Report path: `/tmp/ozmaos-fs7-payload-e2e-final/runtime-app-broker-e2e-report.json`.
Qualification is `none`. Its bearer token handoff uses a guest-only temporary
file and is not a production invitation mechanism. C ABI 1.8 introduced the six session lifecycle operation IDs, payload-observe
operation 29, status-read operation 30, and mapping-bootstrap operation 31.
Operation 30 was added in ABI 1.7; operation 31 is ABI 1.8 only. ABI 1.9 adds
typed convenience methods for log append/tail/export (operations 20–22); ABI
1.11 maps public HTTP item open and delegated search as operations 33–34.
The requests use configured origin IDs, never a caller-supplied URL; host policy
derives app scope and requires explicit operation grants. The C ABI returns
broker JSON and does not make the public HTTP route an authenticated provider.
1.10 adds residency renewal operation 32 and typed C/C++ helpers. Typed
collaboration helpers now expose the existing operations 23–29 through C and
C++ with the existing JSON schema and opaque response buffers. They do not add
authorization or token decoding. Network coordination, durable reconnect,
merge logic, and native Windows runtime remain absent.
