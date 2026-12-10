# FS10 workspace graph mapping model

`core/ozmad/src/workspace_graph.rs` defines a bounded provider-neutral model
for one external workspace item revision, provider capabilities, individual
share-link bindings, and delegated-search locators. The model has no Google
Workspace, Microsoft 365, ownCloud, HTTP, credential, or broker integration.

An item identity binds provider, tenant, library, native item ID, and an opaque
revision/validator. Its SHA-256 key changes when any identity field changes.
The revision is not assumed to be permanent or globally comparable. Two share
links can point to the same identity while carrying different principal scopes
and effective operations. Resolving one link returns only that link's grant;
rights from sibling links are never merged.

Provider capabilities and effective operations are separate. Native editing
and exported-copy access are distinct, and both require read access. Every
effective operation must be supported by the provider item. Search results
carry the exact binding that produced them and remain metadata locators; a
search-only grant cannot be used as read authority. A later read must resolve
through a binding that explicitly has read access.
The local `authorize_operation` helper additionally requires the caller's
trusted principal scope to match that exact binding and checks one requested
operation without combining sibling-link grants. The helper does not
authenticate the supplied scope; a broker/provider must derive it from
trusted session context before calling this model.

The v1 graph has deterministic JSON and a shared vector at
[`workspace-graph-v1.json`](test-vectors/workspace-graph-v1.json). Four tests
cover identity/revision hashing, exact canonical bytes, independent alias
grants, search-only results, and denial when a binding exceeds provider
capability. Additional tests cover principal-scope and missing-operation
denials. A local `revoke_binding` snapshot operation removes the selected
share binding and its search locators while retaining sibling binding grants;
one regression proves the old immutable snapshot remains unchanged. This does
not make remote revocation observable or implement provider delta/resync. The
vector is model evidence only: it does not prove provider API semantics,
authentication, exported content fidelity, or cross-provider portability.
