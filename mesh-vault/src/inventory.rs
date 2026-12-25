//! Offline recovery gate for a synthetic Native store. See INVENTORY.md.
use crate::{
    contract::{Error, Provider, Reference},
    native::Native,
};
use std::collections::HashMap;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Live,
    Retired,
}

pub struct Entry {
    pub item: Reference,
    /// Latest revision, including the delete itself for a retired item.
    pub revision: u64,
    pub state: State,
}

/// Require an exact match against an independently trusted, complete inventory.
/// Success applies only to the verified snapshot. Keep writers offline through cutover.
pub fn verify(store: &Native, namespace: &str, expected: &[Entry]) -> Result<(), Error> {
    if store.namespace() != namespace {
        return Err(Error::Denied);
    }
    let vault = namespace.rsplit('/').next().ok_or(Error::InvalidRequest)?;
    let prefix = format!("vault://{vault}/");
    let mut pending = HashMap::new();
    for entry in expected {
        let name = entry.item.as_str();
        if !name.starts_with(&prefix)
            || !(1..=i64::MAX as u64).contains(&entry.revision)
            || (entry.state == State::Retired && entry.revision == 1)
            || pending.insert(name, (entry, 1u64)).is_some()
        {
            return Err(Error::InvalidRequest);
        }
    }
    store.visit_versions(|name, rev, retired| {
        let (entry, next) = pending.get_mut(name).ok_or(Error::Denied)?;
        let last = rev == entry.revision;
        if rev != *next || retired != (last && entry.state == State::Retired) {
            return Err(Error::Denied);
        }
        if last {
            pending.remove(name);
        } else {
            *next += 1;
        }
        Ok(())
    })?;
    if !pending.is_empty() {
        return Err(Error::Denied);
    }
    Ok(())
}
