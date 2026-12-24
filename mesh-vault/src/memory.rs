//! Volatile conformance provider. No recovery, persistence, signing or replication.
use crate::contract::{identifier, Error, Provider, Reference, Secret};
use std::collections::HashMap;

pub struct Memory {
    namespace: String,
    prefix: String,
    records: Option<HashMap<Reference, (u64, Option<Secret>)>>,
}
impl Memory {
    pub fn new(mesh: &str, tenant: &str, vault: &str) -> Result<Self, Error> {
        if ![mesh, tenant, vault].into_iter().all(identifier) {
            return Err(Error::InvalidRequest);
        }
        Ok(Self {
            namespace: format!("{mesh}/{tenant}/{vault}"),
            prefix: format!("vault://{vault}/"),
            records: Some(HashMap::new()),
        })
    }
    fn record(&self, key: &Reference) -> Result<&(u64, Option<Secret>), Error> {
        if !key.as_str().starts_with(&self.prefix) {
            return Err(Error::Denied);
        }
        self.records
            .as_ref()
            .ok_or(Error::Locked)?
            .get(key)
            .filter(|(_, s)| s.is_some())
            .ok_or(Error::Unavailable)
    }
}
impl Provider for Memory {
    fn namespace(&self) -> &str {
        &self.namespace
    }
    fn revision(&self, key: &Reference) -> Result<u64, Error> {
        Ok(self.record(key)?.0)
    }
    fn put(&mut self, key: &Reference, expected: Option<u64>, value: Secret) -> Result<u64, Error> {
        if !key.as_str().starts_with(&self.prefix) {
            return Err(Error::Denied);
        }
        let table = self.records.as_mut().ok_or(Error::Locked)?;
        let next = match (table.get(key), expected) {
            (None, None) => 1,
            (Some((rev, Some(_))), Some(n)) if *rev == n => {
                n.checked_add(1).ok_or(Error::Conflict)?
            }
            _ => return Err(Error::Conflict),
        };
        table.insert(key.clone(), (next, Some(value)));
        Ok(next)
    }
    fn get(&self, key: &Reference, revision: u64) -> Result<Secret, Error> {
        match self.record(key)? {
            (n, Some(value)) if *n == revision => Secret::new(value.expose().to_vec()),
            _ => Err(Error::Unavailable),
        }
    }
    fn delete(&mut self, key: &Reference, revision: u64) -> Result<(), Error> {
        if self.revision(key)? != revision {
            return Err(Error::Conflict);
        }
        self.records
            .as_mut()
            .ok_or(Error::Locked)?
            .insert(key.clone(), (revision, None));
        Ok(())
    }
    fn lock(&mut self) {
        self.records = None;
    }
}
