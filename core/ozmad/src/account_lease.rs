//! Strict account lease snapshots and authorization checks.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const KIND: &str = "org.ozma.account-leases/1";
const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub scope: String,
    pub resource: String,
    pub role: String,
    pub generation: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    kind: String,
    scope: String,
    pub revision: u64,
    #[serde(rename = "observedAt")]
    pub observed_at: u64,
    resources: Vec<String>,
    roles: BTreeMap<String, Vec<String>>,
    conflicts: Vec<[String; 2]>,
    leases: Vec<Lease>,
}

fn expiry<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    Option::<u64>::deserialize(d)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    account: String,
    resource: String,
    role: String,
    generation: u64,
    #[serde(rename = "validFrom")]
    valid_from: u64,
    #[serde(rename = "expiresAt", deserialize_with = "expiry")]
    expires_at: Option<u64>,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

fn safe(n: u64) -> bool {
    n > 0 && n <= MAX_SAFE_INTEGER
}

impl Snapshot {
    pub fn validate(&self, now: u64) -> Result<(), crate::broker::BrokerFault> {
        use crate::broker::BrokerFault::InvalidRequest as Bad;
        if self.kind != KIND
            || self.scope != "host"
            || !safe(self.revision)
            || !safe(self.observed_at)
            || !safe(now)
            || self.observed_at > now
        {
            return Err(Bad);
        }
        let resources: BTreeSet<_> = self.resources.iter().collect();
        if resources.len() != self.resources.len()
            || self.resources.is_empty()
            || self.resources.iter().any(|x| !valid_id(x))
        {
            return Err(Bad);
        }
        if self.roles.is_empty() {
            return Err(Bad);
        }
        for (role, ops) in &self.roles {
            if !valid_id(role)
                || ops.is_empty()
                || ops.iter().any(|x| !valid_id(x))
                || ops.iter().collect::<BTreeSet<_>>().len() != ops.len()
            {
                return Err(Bad);
            }
        }
        let mut pairs = BTreeSet::new();
        for [left, right] in &self.conflicts {
            if left == right
                || !self.roles.contains_key(left)
                || !self.roles.contains_key(right)
                || !pairs.insert((left.as_str(), right.as_str()))
            {
                return Err(Bad);
            }
            pairs.insert((right.as_str(), left.as_str()));
        }
        let mut used = BTreeSet::new();
        for l in &self.leases {
            if !valid_id(&l.account)
                || !resources.contains(&l.resource)
                || !self.roles.contains_key(&l.role)
                || !safe(l.generation)
                || l.generation > self.revision
                || !safe(l.valid_from)
                || l.valid_from > self.observed_at
                || l.expires_at.is_some_and(|e| !safe(e) || e <= l.valid_from)
                || !used.insert(l.resource.as_str())
            {
                return Err(Bad);
            }
        }
        for (i, a) in self.leases.iter().enumerate() {
            if !active(a, now) {
                continue;
            }
            for b in self.leases.iter().skip(i + 1) {
                if active(b, now)
                    && a.account == b.account
                    && pairs.contains(&(a.role.as_str(), b.role.as_str()))
                {
                    return Err(Bad);
                }
            }
        }
        Ok(())
    }

    pub fn authorize(
        &self,
        account: &str,
        requirement: &Requirement,
        operation: &str,
        now: u64,
    ) -> Result<(), crate::broker::BrokerFault> {
        self.validate(now)?;
        if !valid_id(account)
            || requirement.scope != self.scope
            || !self.resources.contains(&requirement.resource)
            || !self
                .roles
                .get(&requirement.role)
                .is_some_and(|ops| ops.iter().any(|x| x == operation))
        {
            return Err(crate::broker::BrokerFault::Denied);
        }
        if self.leases.iter().any(|l| {
            l.account == account
                && l.resource == requirement.resource
                && l.role == requirement.role
                && l.generation == requirement.generation
                && active(l, now)
        }) {
            Ok(())
        } else {
            Err(crate::broker::BrokerFault::Denied)
        }
    }

    pub fn available(&self, now: u64) -> Result<Vec<String>, crate::broker::BrokerFault> {
        self.validate(now)?;
        let occupied: BTreeSet<_> = self
            .leases
            .iter()
            .filter(|l| active(l, now))
            .map(|l| l.resource.as_str())
            .collect();
        Ok(self
            .resources
            .iter()
            .filter(|r| !occupied.contains(r.as_str()))
            .cloned()
            .collect())
    }
}

fn active(l: &Lease, now: u64) -> bool {
    l.valid_from <= now && l.expires_at.is_none_or(|e| now < e)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_validation_availability_and_authorization() {
        let fixture = include_str!("../tests/fixtures/account-leases-v1.json");
        let s: Snapshot = serde_json::from_str(fixture).unwrap();
        assert!(s.available(109).unwrap().is_empty());
        assert_eq!(s.available(110).unwrap(), vec!["seat:1"]);
        let mut raw: serde_json::Value = serde_json::from_str(fixture).unwrap();
        raw["leases"][0]
            .as_object_mut()
            .unwrap()
            .remove("expiresAt");
        assert!(serde_json::from_value::<Snapshot>(raw).is_err());
        let req = Requirement {
            scope: "host".into(),
            resource: "seat:0".into(),
            role: "occupant".into(),
            generation: 2,
        };
        assert!(s.authorize("owner:local", &req, "use", 100).is_ok());
        assert!(s.authorize("owner:local", &req, "read", 100).is_err());
        assert!(s.authorize("Y", &req, "use", 100).is_err());
    }
}
