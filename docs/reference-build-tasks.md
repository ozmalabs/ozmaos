# Reference build: dashboard from boot to recovery

Target: one QEMU Linux Core, one dashboard, one non-Linux SDK host, one
exclusive volume. This is the first executable slice of the broader [platform
roadmap](mesh-platform-plan.md). Tasks below are planned, not passed.
Take one row at a time in the owning repository. Record revision, exact build
and test commands, fixture or image digest, expected/observed result and
pass/fail/blocked. Stop when the row passes or a prerequisite is missing;
open a separate task for missing upstream support. Simulator results cannot
close guest, native-host or hardware gates.

| Stage/task | Depends on | Deliverable and exit test |
|---|---|---|
| 0A — Freeze the app contract | — | In the canonical Ozma SDK, publish one proposed `portable-app/v1` fixture: app identity, status subscription, one private settings record, bounded logging and typed denial. Two host adapters must consume the same manifest unchanged. Review schema before implementation. |
| 0B — Pin the transport inputs | — | In OzmaOS image inputs, record retrievable linux-next commit/tag, config, UAPI, module signature, helper revision and the selected Ozma dashboard trust/ALPN profile. Map each required peer-authentication check to the adapter that enforces it. Missing support is a blocker, not a test exception. |
| 1A — Bind the compact snapshot codec | 0A | SDK: implement static profile binding and eight golden tuples. Reject other byte values, incompatible schemas and delivery modes. For datagrams inject duplicate, delayed and old-subscription packets; final display must reflect the newest snapshot. Dynamic negotiation is a later task. |
| 1B — Commit one setting locally | 0A | Linux broker: implement atomic replacement and revision lookup for one app-private record. Interrupt before write, before durable commit and after commit/before reply. After restart assert complete old/new value, acknowledged revision retained, failed flush never acknowledged. |
| 1C — Fence one shared volume | — | Fake backend: two clients, one issuer, two aliases of one pool. Hold an old writer open; expire, partition, restore issuer snapshot, lose fence acknowledgement. New writes cannot overlap; unresolved fencing keeps the reservation unavailable. Verify the 60/40 GiB accounting cases in the storage plan. |
| 1D — Bind one boot challenge | — | Fake verifier/protector: verify the [unlock exchange](mesh-authenticated-disk-unlock.md). Replay old evidence on a new channel and production evidence on a developer boot of the same device. Both must fail; user vault stays locked. |
| 2A — Boot the image | 0B | Build one signed QEMU Core generation. Record guest boot identity, actual kernel/module and helper; confirm a kernel socket opens. No performance or session-security claim at this step. |
| 2B — Qualify the dashboard session | 1A, 2A | Transport/guest: subscribe using forced kernel QUIC on Core and userspace on its peer, then swap roles. Verify stream and datagram snapshots, expected identities and actual backend. Wrong identity, revoked peer, unsupported required policy or silent fallback must never deliver a snapshot. |
| 2C — Qualify one non-Linux provider | 1A, 1B | Choose Windows or macOS. Build identical dashboard source/manifest for that host; run the same settings interruption, denial and profile fixtures through its native broker. Record per-host durability bounds. The second host gets its own qualification row later. |
| 3A — Trial and recover an encrypted system | 1B, 1D, 2A | In QEMU stage signed generations A/B and disposable encrypted data. Interrupt each slot/key-policy journal boundary, disconnect verifier, revoke A, and exercise authorized independent recovery. No unauthorized unlock; data retained; distinguish blocked boot from successful fallback. |
| 3B — Demonstrate the complete slice | 1C, 2B, 2C, 3A | Save and acknowledge a dashboard preference; interrupt an update, recover the prior permitted generation, reopen the saved revision, and repeat forced-kernel session qualification on the recovered image. Retain guest and native-host reports. Run an explicit negative case with the kernel backend unavailable. |

**Promotion boundary:** before advertising a physical prefab, repeat the boot,
power-cut, unlock, fencing (if shared storage is claimed) and transport gates
on one named board and storage backend. A second distro, second board, VM
runtime, dynamic codec negotiation and secret-provider integrations are separate
slices; none is required to debug this first dashboard.
