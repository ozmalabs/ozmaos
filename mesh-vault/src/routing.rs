//! Local, explicitly provisioned provider routes. See ROUTING.md for trust boundaries.
use crate::contract::{identifier, Error, Provider, Reference, Secret};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route<'a> {
    pub namespace: &'a str,
    pub provider: &'a str,
    pub generation: u64,
}

impl Route<'_> {
    fn vault(&self) -> Result<&str, Error> {
        let mut parts = self.namespace.split('/');
        let (Some(mesh), Some(tenant), Some(vault), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::InvalidRequest);
        };
        if self.generation == 0
            || ![mesh, tenant, vault, self.provider]
                .into_iter()
                .all(identifier)
        {
            return Err(Error::InvalidRequest);
        }
        Ok(vault)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Revision,
    Get,
    Create,
    Update,
    Delete,
    Lock,
}

/// Trusted provisioning metadata. An operation flag alone cannot establish revision safety.
#[derive(Clone, Copy, Debug, Default)]
pub struct Capabilities {
    pub revision: bool,
    pub get: bool,
    pub create: bool,
    pub update: bool,
    pub delete: bool,
    pub lock: bool,
    /// Stable positive revisions, exact current reads, atomic create/CAS and permanent tombstones.
    pub exact_revisions: bool,
}

impl Capabilities {
    /// The full contract implemented by Memory and Native.
    pub const FULL: Self = Self {
        revision: true,
        get: true,
        create: true,
        update: true,
        delete: true,
        lock: true,
        exact_revisions: true,
    };

    fn supports(self, op: Operation) -> bool {
        let enabled = match op {
            Operation::Revision => true,
            Operation::Get => self.get,
            Operation::Create => self.create,
            Operation::Update => self.update,
            Operation::Delete => self.delete,
            Operation::Lock => return self.lock,
        };
        self.exact_revisions && self.revision && enabled
    }
}

struct Entry {
    generation: u64,
    expires_at: u64,
    capabilities: Capabilities,
    backend: Box<dyn Provider>,
}

#[derive(Default)]
pub struct Registry {
    namespaces: HashMap<String, HashMap<String, Entry>>,
}

impl Registry {
    /// Replace only with a strictly newer generation, even after expiry.
    pub fn register(
        &mut self,
        route: Route<'_>,
        expires_at: u64,
        capabilities: Capabilities,
        backend: impl Provider + 'static,
        now: u64,
    ) -> Result<(), Error> {
        route.vault()?;
        if backend.namespace() != route.namespace {
            return Err(Error::Denied);
        }
        if now >= expires_at {
            return Err(Error::Expired);
        }
        let providers = self.namespaces.entry(route.namespace.into()).or_default();
        if providers
            .get(route.provider)
            .is_some_and(|old| old.generation >= route.generation)
        {
            return Err(Error::Conflict);
        }
        providers.insert(
            route.provider.into(),
            Entry {
                generation: route.generation,
                expires_at,
                capabilities,
                backend: Box::new(backend),
            },
        );
        Ok(())
    }

    /// Advisory only. No provider handle or reusable grant is returned.
    pub fn negotiate(&self, route: Route<'_>, op: Operation, now: u64) -> Result<(), Error> {
        route.vault()?;
        let entry = self
            .namespaces
            .get(route.namespace)
            .and_then(|providers| providers.get(route.provider))
            .ok_or(Error::Unavailable)?;
        if entry.generation != route.generation {
            return Err(Error::Revoked);
        }
        if now >= entry.expires_at {
            return Err(Error::Expired);
        }
        if !entry.capabilities.supports(op) {
            return Err(Error::Unsupported);
        }
        if entry.backend.namespace() != route.namespace {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn select(
        &mut self,
        route: Route<'_>,
        op: Operation,
        key: Option<&Reference>,
        now: u64,
    ) -> Result<&mut dyn Provider, Error> {
        self.negotiate(route, op, now)?;
        if let Some(key) = key {
            let vault = key
                .as_str()
                .strip_prefix("vault://")
                .and_then(|s| s.split_once('/'))
                .map(|(v, _)| v);
            if vault != route.namespace.rsplit('/').next() {
                return Err(Error::Denied);
            }
        }
        let entry = self
            .namespaces
            .get_mut(route.namespace)
            .and_then(|providers| providers.get_mut(route.provider))
            .ok_or(Error::Unavailable)?;
        Ok(entry.backend.as_mut())
    }

    pub fn revision(&mut self, route: Route<'_>, key: &Reference, now: u64) -> Result<u64, Error> {
        self.select(route, Operation::Revision, Some(key), now)?
            .revision(key)
    }

    pub fn get(
        &mut self,
        route: Route<'_>,
        key: &Reference,
        revision: u64,
        now: u64,
    ) -> Result<Secret, Error> {
        if revision == 0 {
            return Err(Error::InvalidRequest);
        }
        self.select(route, Operation::Get, Some(key), now)?
            .get(key, revision)
    }

    pub fn put(
        &mut self,
        route: Route<'_>,
        key: &Reference,
        expected: Option<u64>,
        value: Secret,
        now: u64,
    ) -> Result<u64, Error> {
        let op = match expected {
            None => Operation::Create,
            Some(0) => return Err(Error::InvalidRequest),
            Some(_) => Operation::Update,
        };
        self.select(route, op, Some(key), now)?
            .put(key, expected, value)
    }

    pub fn delete(
        &mut self,
        route: Route<'_>,
        key: &Reference,
        revision: u64,
        now: u64,
    ) -> Result<(), Error> {
        if revision == 0 {
            return Err(Error::InvalidRequest);
        }
        self.select(route, Operation::Delete, Some(key), now)?
            .delete(key, revision)
    }

    pub fn lock(&mut self, route: Route<'_>, now: u64) -> Result<(), Error> {
        self.select(route, Operation::Lock, None, now)?.lock();
        Ok(())
    }
}
