//! One immutable provider selection for the lifetime of a broker.
use crate::{
    contract::{Error, Provider, Reference, Secret},
    routing::{Capabilities, Operation, Registry, Route},
};
use std::{
    cell::RefCell,
    time::{Duration, Instant},
};

pub struct Pinned<'a> {
    registry: RefCell<Registry>,
    route: Route<'a>,
    start: Instant,
    locked: bool,
}
impl<'a> Pinned<'a> {
    /// Only trusted host provisioning can supply the backend and capabilities.
    pub fn new(
        route: Route<'a>,
        capabilities: Capabilities,
        backend: impl Provider + 'static,
        lifetime: Duration,
    ) -> Result<Self, Error> {
        let start = Instant::now();
        let mut registry = Registry::default();
        let expiry = lifetime
            .as_millis()
            .try_into()
            .map_err(|_| Error::InvalidRequest)?;
        registry.register(route, expiry, capabilities, backend, 0)?;
        registry.negotiate(route, Operation::Lock, 0)?;
        registry.negotiate(route, Operation::Revision, 0)?;
        Ok(Self {
            registry: RefCell::new(registry),
            route,
            start,
            locked: false,
        })
    }
    fn now(&self) -> Result<u64, Error> {
        if self.locked {
            return Err(Error::Locked);
        }
        self.start
            .elapsed()
            .as_millis()
            .try_into()
            .map_err(|_| Error::Expired)
    }
}
impl Provider for Pinned<'_> {
    fn namespace(&self) -> &str {
        self.route.namespace
    }
    fn revision(&self, key: &Reference) -> Result<u64, Error> {
        self.registry
            .borrow_mut()
            .revision(self.route, key, self.now()?)
    }
    fn get(&self, key: &Reference, revision: u64) -> Result<Secret, Error> {
        self.registry
            .borrow_mut()
            .get(self.route, key, revision, self.now()?)
    }
    fn put(&mut self, key: &Reference, expected: Option<u64>, value: Secret) -> Result<u64, Error> {
        let now = self.now()?;
        self.registry
            .get_mut()
            .put(self.route, key, expected, value, now)
    }
    fn delete(&mut self, key: &Reference, revision: u64) -> Result<(), Error> {
        let now = self.now()?;
        self.registry
            .get_mut()
            .delete(self.route, key, revision, now)
    }
    fn lock(&mut self) {
        if let Ok(now) = self.now() {
            let _ = self.registry.get_mut().lock(self.route, now);
        }
        // Drop backend ownership even when the registration already expired.
        self.locked = true;
        self.registry = RefCell::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::Memory;
    #[test]
    fn scoped_backend_cannot_downgrade_or_outlive_registration() {
        let route = Route {
            namespace: "m/t/p",
            provider: "memory",
            generation: 1,
        };
        let backend = || Memory::new("m", "t", "p").unwrap();
        let mut caps = Capabilities::FULL;
        caps.exact_revisions = false;
        assert!(matches!(
            Pinned::new(route, caps, backend(), Duration::from_secs(1)),
            Err(Error::Unsupported)
        ));
        caps = Capabilities::FULL;
        caps.delete = false;
        let mut p = Pinned::new(route, caps, backend(), Duration::from_secs(1)).unwrap();
        let item = Reference::parse("vault://p/i").unwrap();
        assert_eq!(p.put(&item, None, Secret::new(vec![1]).unwrap()), Ok(1));
        assert_eq!(p.delete(&item, 1), Err(Error::Unsupported));
        p.start -= Duration::from_secs(2);
        assert_eq!(p.revision(&item), Err(Error::Expired));
        p.lock();
        assert_eq!(p.revision(&item), Err(Error::Locked));
    }
}
