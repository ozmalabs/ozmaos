use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MAX_CONTROL: usize = 16 * 1024;
pub const MAX_SECRET: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Denied,
    Locked,
    Unavailable,
    Conflict,
    Expired,
    Revoked,
    Unsupported,
    RateLimited,
    InvalidRequest,
    OutcomeUnknown,
    Spent,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Reference(String);

impl Reference {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let (vault, item) = s
            .strip_prefix("vault://")
            .and_then(|p| p.split_once('/'))
            .ok_or(Error::InvalidRequest)?;
        if !identifier(vault) || !identifier(item) {
            return Err(Error::InvalidRequest);
        }
        Ok(Self(s.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for Reference {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        Self::parse(&s)
    }
}
pub fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// No Debug, Clone or serialization. Delivery is explicit and ownership moves.
pub struct Secret(Zeroizing<Vec<u8>>);
impl Secret {
    pub fn new(bytes: Vec<u8>) -> Result<Self, Error> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty() || bytes.len() > MAX_SECRET {
            return Err(Error::InvalidRequest);
        }
        Ok(Self(bytes))
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

/// A provider instance is provisioned for exactly one mesh, tenant and vault.
/// None means create-only. Some(n) requires the exact current revision.
pub trait Provider {
    fn namespace(&self) -> &str;
    fn revision(&self, key: &Reference) -> Result<u64, Error>;
    fn put(&mut self, key: &Reference, expected: Option<u64>, value: Secret) -> Result<u64, Error>;
    fn get(&self, key: &Reference, revision: u64) -> Result<Secret, Error>;
    fn delete(&mut self, key: &Reference, revision: u64) -> Result<(), Error>;
    fn lock(&mut self);
}
