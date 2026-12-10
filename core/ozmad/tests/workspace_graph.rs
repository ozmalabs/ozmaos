#[path = "../src/workspace_graph.rs"]
mod workspace_graph;

use std::collections::BTreeSet;
use workspace_graph::{
    WorkspaceCapability, WorkspaceGraph, WorkspaceGraphError, WorkspaceOperation,
};

fn vector_graph() -> (serde_json::Value, WorkspaceGraph) {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/test-vectors/workspace-graph-v1.json"
    ))
    .unwrap();
    let graph: WorkspaceGraph = serde_json::from_value(vector["graph"].clone()).unwrap();
    (vector, graph)
}

#[test]
fn vector_binds_identity_revision_and_canonical_graph_bytes() {
    let (vector, graph) = vector_graph();
    graph.validate().unwrap();
    assert_eq!(
        graph.items[0].identity.key().unwrap(),
        vector["identity_key"].as_str().unwrap()
    );
    assert_eq!(
        graph.canonical_sha256().unwrap(),
        vector["canonical_sha256"].as_str().unwrap()
    );
    assert_eq!(
        graph.canonical_bytes().unwrap(),
        vector["canonical_json"].as_str().unwrap().as_bytes()
    );
    let mut next_revision = graph.items[0].identity.clone();
    next_revision.revision = "etag-8".into();
    assert_ne!(
        graph.items[0].identity.key().unwrap(),
        next_revision.key().unwrap()
    );
}

#[test]
fn share_links_keep_separate_effective_grants_for_the_same_item() {
    let (_, graph) = vector_graph();
    let editor = graph.resolve_binding("link-editor").unwrap();
    let export = graph.resolve_binding("link-export").unwrap();
    assert_eq!(
        editor.identity.key().unwrap(),
        export.identity.key().unwrap()
    );
    assert!(editor.operations.contains(&WorkspaceOperation::NativeEdit));
    assert!(!editor.operations.contains(&WorkspaceOperation::ExportCopy));
    assert!(export.operations.contains(&WorkspaceOperation::ExportCopy));
    assert!(!export.operations.contains(&WorkspaceOperation::NativeEdit));
}

#[test]
fn operation_authorization_binds_trusted_scope_and_one_link_grant() {
    let (_, graph) = vector_graph();
    let binding = graph
        .authorize_operation("link-editor", "user-a", WorkspaceOperation::NativeEdit)
        .unwrap();
    assert_eq!(binding.principal_scope, "user-a");

    assert_eq!(
        graph.authorize_operation("link-editor", "team-a", WorkspaceOperation::NativeEdit),
        Err(WorkspaceGraphError::PrincipalScopeMismatch)
    );
    assert_eq!(
        graph.authorize_operation("link-editor", "user-a", WorkspaceOperation::ExportCopy),
        Err(WorkspaceGraphError::OperationNotGranted)
    );
    assert_eq!(
        graph.authorize_operation("link-search", "team-a", WorkspaceOperation::Read),
        Err(WorkspaceGraphError::OperationNotGranted)
    );
}

#[test]
fn search_locator_does_not_mint_read_authority() {
    let (_, graph) = vector_graph();
    let (binding, can_read) = graph.resolve_search_hit(&graph.search_hits[0]).unwrap();
    assert!(binding.operations.contains(&WorkspaceOperation::Search));
    assert!(!binding.operations.contains(&WorkspaceOperation::Read));
    assert!(!can_read);

    let mut hit = graph.search_hits[0].clone();
    hit.binding_id = "link-editor".into();
    assert_eq!(
        graph.resolve_search_hit(&hit),
        Err(WorkspaceGraphError::InvalidSearchHit)
    );
}

#[test]
fn revoking_one_share_removes_its_search_hits_without_expanding_sibling_grants() {
    let (_, graph) = vector_graph();
    let old_hit = graph
        .search_hits
        .iter()
        .find(|hit| hit.binding_id == "link-search")
        .unwrap()
        .clone();
    assert!(graph.resolve_search_hit(&old_hit).is_ok());

    let refreshed = graph.revoke_binding("link-search").unwrap();
    assert_eq!(
        refreshed.resolve_binding("link-search"),
        Err(WorkspaceGraphError::MissingBinding)
    );
    assert_eq!(
        refreshed.resolve_search_hit(&old_hit),
        Err(WorkspaceGraphError::InvalidSearchHit)
    );
    assert!(refreshed
        .authorize_operation("link-editor", "user-a", WorkspaceOperation::NativeEdit)
        .is_ok());
    assert!(refreshed
        .authorize_operation("link-editor", "user-a", WorkspaceOperation::Read)
        .is_ok());

    // Replacing a graph snapshot does not mutate any existing snapshot.
    assert!(graph.resolve_search_hit(&old_hit).is_ok());
}

#[test]
fn aliases_cannot_exceed_provider_capabilities_or_rebind_search_hits() {
    let (_, mut graph) = vector_graph();
    graph.items[0]
        .capabilities
        .remove(&WorkspaceCapability::NativeEdit);
    assert_eq!(
        graph.validate(),
        Err(WorkspaceGraphError::GrantExceedsProviderCapability)
    );

    let (_, mut graph) = vector_graph();
    graph.bindings[2].operations =
        BTreeSet::from([WorkspaceOperation::Read, WorkspaceOperation::NativeEdit]);
    assert_eq!(
        graph.validate(),
        Err(WorkspaceGraphError::SearchBindingMismatch)
    );
}
