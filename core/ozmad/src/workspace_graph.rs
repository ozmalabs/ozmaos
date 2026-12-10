//! Bounded provider-neutral workspace identity and grant projection.
//!
//! This module models identities, provider capabilities, per-link effective
//! grants, and delegated search locators. It does not connect to a workspace
//! API or authenticate credentials. A share link is resolved through its own
//! binding and never inherits rights from another link to the same item.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const WORKSPACE_GRAPH_VERSION: u16 = 1;
pub const MAX_WORKSPACE_ITEMS: usize = 256;
pub const MAX_SHARE_BINDINGS: usize = 512;
pub const MAX_SEARCH_HITS: usize = 512;
pub const MAX_IDENTIFIER_BYTES: usize = 256;
pub const MAX_LABEL_BYTES: usize = 1024;
pub const MAX_GRAPH_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceGraphError {
    UnsupportedVersion,
    InvalidIdentifier,
    DuplicateOrUnsortedIdentity,
    DuplicateOrUnsortedBinding,
    DuplicateOrUnsortedHit,
    MissingItem,
    MissingBinding,
    GrantExceedsProviderCapability,
    OperationDependencyMissing,
    SearchBindingMismatch,
    PrincipalScopeMismatch,
    OperationNotGranted,
    InvalidSearchHit,
    InvalidDigest,
    TooManyEntries,
    TooLarge,
    Serialization,
}

impl std::fmt::Display for WorkspaceGraphError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "workspace graph rejected: {self:?}")
    }
}

impl std::error::Error for WorkspaceGraphError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceCapability {
    Read,
    Search,
    NativeEdit,
    ExportCopy,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceOperation {
    Read,
    Search,
    NativeEdit,
    ExportCopy,
}

/// Stable identity for one provider-native item revision. Revision strings
/// are opaque validators; they are not assumed to be permanent or globally
/// comparable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceItemIdentity {
    pub provider_id: String,
    pub tenant_id: String,
    pub library_id: String,
    pub item_id: String,
    pub revision: String,
}

impl WorkspaceItemIdentity {
    pub fn validate(&self) -> Result<(), WorkspaceGraphError> {
        for field in [
            &self.provider_id,
            &self.tenant_id,
            &self.library_id,
            &self.item_id,
            &self.revision,
        ] {
            validate_identifier(field)?;
        }
        Ok(())
    }

    pub fn key(&self) -> Result<String, WorkspaceGraphError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| WorkspaceGraphError::Serialization)?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceItem {
    pub identity: WorkspaceItemIdentity,
    pub capabilities: BTreeSet<WorkspaceCapability>,
    pub display_name: String,
}

/// Effective permissions for one particular link or provider binding. Grants
/// on two links are intentionally never unioned during resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareBinding {
    pub binding_id: String,
    pub item_key: String,
    pub principal_scope: String,
    pub operations: BTreeSet<WorkspaceOperation>,
}

/// Search result metadata is only a locator and is bound to the exact search
/// grant that produced it. It never grants read access by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSearchHit {
    pub binding_id: String,
    pub item_key: String,
    pub revision: String,
    pub title: String,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceGraph {
    pub version: u16,
    /// Strictly sorted by `identity.key()`; duplicate revisions are invalid.
    pub items: Vec<WorkspaceItem>,
    /// Strictly sorted by `binding_id`; each entry carries its own grant.
    pub bindings: Vec<ShareBinding>,
    /// Strictly sorted by binding ID, item key, and revision.
    pub search_hits: Vec<WorkspaceSearchHit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBinding<'a> {
    pub identity: &'a WorkspaceItemIdentity,
    pub principal_scope: &'a str,
    pub operations: &'a BTreeSet<WorkspaceOperation>,
}

impl WorkspaceGraph {
    pub fn validate(&self) -> Result<(), WorkspaceGraphError> {
        if self.version != WORKSPACE_GRAPH_VERSION {
            return Err(WorkspaceGraphError::UnsupportedVersion);
        }
        if self.items.len() > MAX_WORKSPACE_ITEMS
            || self.bindings.len() > MAX_SHARE_BINDINGS
            || self.search_hits.len() > MAX_SEARCH_HITS
        {
            return Err(WorkspaceGraphError::TooManyEntries);
        }

        let mut items = BTreeMap::new();
        let mut previous_item_key: Option<String> = None;
        for item in &self.items {
            item.identity.validate()?;
            validate_text(&item.display_name, MAX_LABEL_BYTES)?;
            if item.capabilities.is_empty() {
                return Err(WorkspaceGraphError::GrantExceedsProviderCapability);
            }
            let key = item.identity.key()?;
            if previous_item_key
                .as_ref()
                .is_some_and(|previous| previous >= &key)
            {
                return Err(WorkspaceGraphError::DuplicateOrUnsortedIdentity);
            }
            previous_item_key = Some(key.clone());
            items.insert(key, item);
        }

        let mut bindings = BTreeMap::new();
        let mut previous_binding: Option<&str> = None;
        for binding in &self.bindings {
            validate_identifier(&binding.binding_id)?;
            validate_identifier(&binding.principal_scope)?;
            validate_digest(&binding.item_key)?;
            if previous_binding.is_some_and(|previous| previous >= binding.binding_id.as_str()) {
                return Err(WorkspaceGraphError::DuplicateOrUnsortedBinding);
            }
            previous_binding = Some(&binding.binding_id);
            if binding.operations.is_empty() {
                return Err(WorkspaceGraphError::OperationDependencyMissing);
            }
            let item = items
                .get(&binding.item_key)
                .ok_or(WorkspaceGraphError::MissingItem)?;
            for operation in &binding.operations {
                let capability = match operation {
                    WorkspaceOperation::Read => WorkspaceCapability::Read,
                    WorkspaceOperation::Search => WorkspaceCapability::Search,
                    WorkspaceOperation::NativeEdit => WorkspaceCapability::NativeEdit,
                    WorkspaceOperation::ExportCopy => WorkspaceCapability::ExportCopy,
                };
                if !item.capabilities.contains(&capability) {
                    return Err(WorkspaceGraphError::GrantExceedsProviderCapability);
                }
            }
            if (binding.operations.contains(&WorkspaceOperation::NativeEdit)
                || binding.operations.contains(&WorkspaceOperation::ExportCopy))
                && !binding.operations.contains(&WorkspaceOperation::Read)
            {
                return Err(WorkspaceGraphError::OperationDependencyMissing);
            }
            bindings.insert(binding.binding_id.as_str(), binding);
        }

        let mut previous_hit: Option<(&str, &str, &str)> = None;
        for hit in &self.search_hits {
            validate_identifier(&hit.binding_id)?;
            validate_digest(&hit.item_key)?;
            validate_identifier(&hit.revision)?;
            validate_text(&hit.title, MAX_LABEL_BYTES)?;
            validate_text(&hit.snippet, MAX_LABEL_BYTES)?;
            let key = (
                hit.binding_id.as_str(),
                hit.item_key.as_str(),
                hit.revision.as_str(),
            );
            if previous_hit.is_some_and(|previous| previous >= key) {
                return Err(WorkspaceGraphError::DuplicateOrUnsortedHit);
            }
            previous_hit = Some(key);
            let binding = bindings
                .get(hit.binding_id.as_str())
                .ok_or(WorkspaceGraphError::MissingBinding)?;
            if !binding.operations.contains(&WorkspaceOperation::Search)
                || binding.item_key != hit.item_key
            {
                return Err(WorkspaceGraphError::SearchBindingMismatch);
            }
            let item = items
                .get(&hit.item_key)
                .ok_or(WorkspaceGraphError::MissingItem)?;
            if item.identity.revision != hit.revision {
                return Err(WorkspaceGraphError::InvalidSearchHit);
            }
        }
        Ok(())
    }

    /// Resolve exactly one binding. The result does not include grants from
    /// any sibling link to the same provider-native item.
    pub fn resolve_binding(
        &self,
        binding_id: &str,
    ) -> Result<ResolvedBinding<'_>, WorkspaceGraphError> {
        self.validate()?;
        let binding = self
            .bindings
            .binary_search_by(|candidate| candidate.binding_id.as_str().cmp(binding_id))
            .ok()
            .map(|index| &self.bindings[index])
            .ok_or(WorkspaceGraphError::MissingBinding)?;
        let item = self
            .items
            .iter()
            .find(|item| item.identity.key().is_ok_and(|key| key == binding.item_key))
            .ok_or(WorkspaceGraphError::MissingItem)?;
        Ok(ResolvedBinding {
            identity: &item.identity,
            principal_scope: &binding.principal_scope,
            operations: &binding.operations,
        })
    }

    /// Return a refreshed snapshot with one share link revoked. Search hits
    /// produced through that link are removed with it; sibling links to the
    /// same item retain only their own grants. This is a local projection
    /// operation, not a remote provider revocation API.
    pub fn revoke_binding(&self, binding_id: &str) -> Result<Self, WorkspaceGraphError> {
        self.validate()?;
        validate_identifier(binding_id)?;
        let index = self
            .bindings
            .binary_search_by(|binding| binding.binding_id.as_str().cmp(binding_id))
            .map_err(|_| WorkspaceGraphError::MissingBinding)?;
        let mut refreshed = self.clone();
        refreshed.bindings.remove(index);
        refreshed
            .search_hits
            .retain(|hit| hit.binding_id != binding_id);
        refreshed.validate()?;
        Ok(refreshed)
    }

    /// Authorize one operation through exactly one binding for the supplied
    /// trusted principal scope. Callers must derive `principal_scope` from
    /// authenticated context; this graph does not authenticate it. This
    /// deliberately does not combine grants from sibling bindings.
    pub fn authorize_operation(
        &self,
        binding_id: &str,
        principal_scope: &str,
        operation: WorkspaceOperation,
    ) -> Result<ResolvedBinding<'_>, WorkspaceGraphError> {
        let binding = self.resolve_binding(binding_id)?;
        if binding.principal_scope != principal_scope {
            return Err(WorkspaceGraphError::PrincipalScopeMismatch);
        }
        if !binding.operations.contains(&operation) {
            return Err(WorkspaceGraphError::OperationNotGranted);
        }
        Ok(binding)
    }

    /// Resolve a result locator while preserving the producing binding's
    /// actual rights. A Search-only binding returns `can_read == false`.
    pub fn resolve_search_hit(
        &self,
        hit: &WorkspaceSearchHit,
    ) -> Result<(ResolvedBinding<'_>, bool), WorkspaceGraphError> {
        self.validate()?;
        if !self.search_hits.contains(hit) {
            return Err(WorkspaceGraphError::InvalidSearchHit);
        }
        let binding = self.resolve_binding(&hit.binding_id)?;
        let can_read = binding.operations.contains(&WorkspaceOperation::Read);
        Ok((binding, can_read))
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, WorkspaceGraphError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| WorkspaceGraphError::Serialization)?;
        if bytes.len() > MAX_GRAPH_BYTES {
            return Err(WorkspaceGraphError::TooLarge);
        }
        Ok(bytes)
    }

    pub fn canonical_sha256(&self) -> Result<String, WorkspaceGraphError> {
        Ok(format!("{:x}", Sha256::digest(self.canonical_bytes()?)))
    }
}

fn validate_identifier(value: &str) -> Result<(), WorkspaceGraphError> {
    if value.is_empty() || value.len() > MAX_IDENTIFIER_BYTES || value.chars().any(char::is_control)
    {
        return Err(WorkspaceGraphError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_text(value: &str, limit: usize) -> Result<(), WorkspaceGraphError> {
    if value.len() > limit || value.chars().any(char::is_control) {
        return Err(WorkspaceGraphError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_digest(value: &str) -> Result<(), WorkspaceGraphError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(WorkspaceGraphError::InvalidDigest);
    }
    Ok(())
}
