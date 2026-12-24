//! In-process authority prototype. Only trusted host code may construct bindings
//! and provide observations. None of these are deserializable client claims.
use crate::contract::{identifier, Error, Provider, Reference, Secret};
use rand::{rngs::OsRng, RngCore};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Create,
    Replace(u64),
    Deliver(u64),
    Delete(u64),
    Sign(u64),
    Delegate(u64),
}

#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    pub mesh: String,
    pub tenant: String,
    pub principal: String,
    pub device: String,
    pub session_generation: u64,
    pub app_digest: [u8; 32],
    pub instance: [u8; 16],
    pub destination_id: [u8; 16],
    pub item: Reference,
    pub purpose: String,
    pub audience: String,
    pub destination_generation: u64,
    pub action: Action,
}
impl Binding {
    fn valid(&self) -> bool {
        [
            &self.mesh,
            &self.tenant,
            &self.principal,
            &self.device,
            &self.purpose,
            &self.audience,
        ]
        .iter()
        .all(|s| identifier(s))
            && self.session_generation > 0
            && self.destination_generation > 0
            && self.app_digest != [0; 32]
            && self.instance != [0; 16]
            && self.destination_id != [0; 16]
            && !matches!(
                self.action,
                Action::Replace(0)
                    | Action::Deliver(0)
                    | Action::Delete(0)
                    | Action::Sign(0)
                    | Action::Delegate(0)
            )
    }
}

pub struct Grant {
    pub binding: Binding,
    pub expires: Instant,
}
/// Server-generated capability; no serialization or diagnostics.
pub struct Handle([u8; 32]);
struct Pending {
    binding: Binding,
    expires: Instant,
}
pub enum Outcome {
    Written(u64),
    Delivered(Secret),
    Deleted,
}
#[derive(Default, Clone, Copy)]
pub struct Counters {
    pub issued: u64,
    pub dispatched: u64,
    pub invalidated: u64,
}
pub struct Broker<P> {
    provider: P,
    mesh: String,
    tenant: String,
    vault_prefix: String,
    grants: Vec<Grant>,
    pending: HashMap<[u8; 32], Pending>,
    online: bool,
    locked: bool,
    counters: Counters,
}
impl<P: Provider> Broker<P> {
    pub fn new(provider: P, mesh: &str, tenant: &str, vault: &str) -> Result<Self, Error> {
        if ![mesh, tenant, vault].into_iter().all(identifier) {
            return Err(Error::InvalidRequest);
        }
        if provider.namespace() != format!("{mesh}/{tenant}/{vault}") {
            return Err(Error::Denied);
        }
        Ok(Self {
            provider,
            mesh: mesh.into(),
            tenant: tenant.into(),
            vault_prefix: format!("vault://{vault}/"),
            grants: vec![],
            pending: HashMap::new(),
            online: true,
            locked: false,
            counters: Counters::default(),
        })
    }
    /// Called only by the trusted policy owner. Every policy change revokes outstanding handles.
    pub fn install(&mut self, grants: Vec<Grant>) -> Result<(), Error> {
        self.revoke_all();
        if grants.len() > 1024
            || grants.iter().any(|g| {
                !g.binding.valid()
                    || g.binding.mesh != self.mesh
                    || g.binding.tenant != self.tenant
                    || !g.binding.item.as_str().starts_with(&self.vault_prefix)
            })
        {
            return Err(Error::Denied);
        }
        self.grants = grants;
        Ok(())
    }
    fn invalidate(&mut self) {
        self.counters.invalidated += self.pending.len() as u64;
        self.pending.clear();
    }
    pub fn revoke_all(&mut self) {
        self.invalidate();
        self.grants.clear();
    }
    pub fn set_online(&mut self, online: bool) {
        if !online {
            self.revoke_all();
        }
        self.online = online;
    }
    pub fn lock(&mut self) {
        self.revoke_all();
        self.locked = true;
        self.provider.lock();
    }
    pub fn counters(&self) -> Counters {
        self.counters
    }
    pub fn release(&mut self, h: &Handle) {
        self.pending.remove(&h.0);
    }
    fn check(&self, observed: &Binding, approved: bool, now: Instant) -> Result<Instant, Error> {
        let expiry = self
            .grants
            .iter()
            .filter(|g| g.binding == *observed)
            .map(|g| g.expires)
            .min()
            .ok_or(Error::Denied)?;
        if !approved {
            return Err(Error::Denied);
        }
        if now >= expiry {
            return Err(Error::Expired);
        }
        if self.locked {
            return Err(Error::Locked);
        }
        if !self.online {
            return Err(Error::Unavailable);
        }
        match observed.action {
            Action::Sign(_) | Action::Delegate(_) => return Err(Error::Unsupported),
            Action::Create => {}
            Action::Replace(n) | Action::Delete(n) | Action::Deliver(n) => {
                if self.provider.revision(&observed.item)? != n {
                    return Err(Error::Unavailable);
                }
            }
        }
        Ok(expiry)
    }
    pub fn authorize(&mut self, observed: &Binding, approved: bool) -> Result<Handle, Error> {
        self.authorize_for(observed, approved, 30)
    }
    pub fn authorize_for(
        &mut self,
        observed: &Binding,
        approved: bool,
        seconds: u8,
    ) -> Result<Handle, Error> {
        if !(1..=30).contains(&seconds) {
            return Err(Error::InvalidRequest);
        }
        let now = Instant::now();
        let end = self.check(observed, approved, now)?;
        self.pending.retain(|_, p| p.expires > now);
        if self.pending.len() >= 256 {
            return Err(Error::RateLimited);
        }
        let mut bytes = [0; 32];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Unavailable)?;
        if self.pending.contains_key(&bytes) {
            return Err(Error::Unavailable);
        }
        self.pending.insert(
            bytes,
            Pending {
                binding: observed.clone(),
                expires: end.min(now + Duration::from_secs(u64::from(seconds))),
            },
        );
        self.counters.issued += 1;
        Ok(Handle(bytes))
    }
    pub fn consume(
        &mut self,
        h: &Handle,
        observed: &Binding,
        approved: bool,
        input: Option<Secret>,
    ) -> Result<Outcome, Error> {
        let p = self.pending.remove(&h.0).ok_or(Error::Spent)?;
        if p.binding != *observed {
            return Err(Error::Denied);
        }
        if Instant::now() >= p.expires {
            return Err(Error::Expired);
        }
        self.check(observed, approved, Instant::now())?;
        if matches!(observed.action, Action::Create | Action::Replace(_)) != input.is_some() {
            return Err(Error::InvalidRequest);
        }
        if Instant::now() >= p.expires {
            return Err(Error::Expired);
        }
        self.counters.dispatched += 1;
        let k = &observed.item;
        match (observed.action, input) {
            (Action::Deliver(n), None) => self.provider.get(k, n).map(Outcome::Delivered),
            (Action::Create, Some(value)) => {
                self.provider.put(k, None, value).map(Outcome::Written)
            }
            (Action::Replace(n), Some(value)) => {
                self.provider.put(k, Some(n), value).map(Outcome::Written)
            }
            (Action::Delete(n), None) => self.provider.delete(k, n).map(|_| Outcome::Deleted),
            _ => Err(Error::Unsupported),
        }
    }
}
