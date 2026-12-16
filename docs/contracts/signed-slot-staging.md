# Signed generation slot staging contract

Status: draft-1, development-only. This contract specifies the local artifact
publication boundary; it does not provide signer authorization or boot trust.

## Inputs and caller authority

The caller supplies a generation intent, source file, destination slot directory,
and public key. The public key is caller-pinned input. This operation MUST NOT
interpret possession of that key as authorization to install or boot a
generation. A separate policy decision must select and authorize the key.

The generation identifier and descriptor MUST validate before they influence
the destination path. The source MUST be a regular non-symlink file. The
destination MUST be a private directory owned by the effective user. The
implementation MUST bound the copied artifact size.

The signed generation statement MUST contain a nonzero `rollback_index`.
Changing that index without resigning MUST invalidate the envelope. Staging
does not compare the index with protected platform state and does not
authorize boot selection.

## Verify and publish

The implementation MUST copy the source into a new private temporary file,
compute the digest over the copied bytes, and verify the signed generation
statement against those same bytes before publication. A source file changing
during the copy MUST NOT allow bytes that differ from the signed digest to be
published.

Publication MUST NOT replace an existing generation. It MUST make the verified
artifact read-only and publish it atomically. It MUST synchronize the artifact
before publication and synchronize the containing directory after publication.
If publication may have happened but its durable outcome cannot be confirmed,
the operation MUST return an unknown-commit result that requires inspection;
callers MUST NOT blindly retry by overwriting the target.

The returned intent MUST identify the published path while retaining the
verified generation identity and artifact digest. The caller may pass that
intent to the update transaction, but this operation MUST NOT update boot
metadata or claim a successful boot.

## Explicit limits

This draft does not define signer enrollment/rotation, anti-rollback,
EFI-System-Partition mounting, boot-entry changes, measured-boot appraisal,
power-loss guarantees, or production trust. Passing local tests is development
evidence only.
