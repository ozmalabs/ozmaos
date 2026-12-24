//! V1 control frames only. Decoding performs no authentication or authorization.
use crate::contract::{identifier, Error, Reference, MAX_CONTROL};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use std::fmt;

#[derive(Serialize, PartialEq, Eq)]
pub struct Request {
    version: u8,
    pub request_id: String,
    #[serde(flatten)]
    pub operation: Operation,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Password,
    ApiKey,
    SshKey,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    DeliverOnce,
    Sign,
    Delegate,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Capabilities {},
    Status {},
    Create {
        reference: Reference,
        kind: Kind,
    },
    Replace {
        reference: Reference,
        kind: Kind,
        expected_revision: u64,
    },
    Choose {
        purpose: String,
        audience: String,
        destination_id: String,
        destination_generation: u64,
    },
    Authorize {
        reference: Reference,
        revision: u64,
        action: Action,
        purpose: String,
        audience: String,
        destination_id: String,
        destination_generation: u64,
        ttl_seconds: u8,
    },
    Consume {
        handle_id: String,
    },
    Rotate {
        reference: Reference,
        expected_revision: u64,
    },
    Revoke {
        reference: Reference,
        expected_revision: u64,
    },
    Delete {
        reference: Reference,
        expected_revision: u64,
    },
    Lock {
        vault_id: String,
    },
    Release {
        handle_id: String,
    },
    Watch {
        reference: Reference,
    },
}

// A flat scalar map prevents nested structures and serde's positional struct
// representation. Reject duplicates *before* converting to a JSON object.
struct Fields;
impl<'de> Visitor<'de> for Fields {
    type Value = Map<String, Value>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("control object")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut fields = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if fields.len() >= 11 || fields.contains_key(&key) {
                return Err(de::Error::custom("invalid fields"));
            }
            let value = map.next_value::<Scalar>()?.0;
            fields.insert(key, value);
        }
        Ok(fields)
    }
}

struct Scalar(Value);
impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Input;
        impl Visitor<'_> for Input {
            type Value = Scalar;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("string or positive integer")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Scalar, E> {
                if s.len() > 265 {
                    return Err(E::custom("oversize"));
                }
                Ok(Scalar(s.into()))
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<Scalar, E> {
                if !(1..=9_007_199_254_740_991).contains(&n) {
                    return Err(E::custom("range"));
                }
                Ok(Scalar(n.into()))
            }
        }
        d.deserialize_any(Input)
    }
}

fn fields(input: &[u8]) -> Result<Map<String, Value>, Error> {
    if input.len() > MAX_CONTROL {
        return Err(Error::InvalidRequest);
    }
    let mut d = serde_json::Deserializer::from_slice(input);
    let mut map = (&mut d)
        .deserialize_map(Fields)
        .map_err(|_| Error::InvalidRequest)?;
    d.end().map_err(|_| Error::InvalidRequest)?;
    match map.remove("version").and_then(|v| v.as_u64()) {
        Some(1) => Ok(map),
        Some(_) => Err(Error::Unsupported),
        None => Err(Error::InvalidRequest),
    }
}

/// The sole input boundary. Never log the input or relay serde diagnostics.
pub fn decode_request(input: &[u8]) -> Result<Request, Error> {
    let mut map = fields(input)?;
    let Some(Value::String(request_id)) = map.remove("request_id") else {
        return Err(Error::InvalidRequest);
    };
    if !identifier(&request_id) {
        return Err(Error::InvalidRequest);
    }
    let operation =
        serde_json::from_value(Value::Object(map)).map_err(|_| Error::InvalidRequest)?;
    use Operation::*;
    let valid = match &operation {
        Choose {
            purpose,
            audience,
            destination_id,
            ..
        }
        | Authorize {
            purpose,
            audience,
            destination_id,
            ..
        } => {
            identifier(purpose)
                && identifier(audience)
                && destination_id.len() == 32
                && destination_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        Consume { handle_id } | Release { handle_id } => identifier(handle_id),
        Lock { vault_id } => identifier(vault_id),
        _ => true,
    };
    if !valid
        || matches!(
            operation,
            Authorize {
                ttl_seconds: 31..,
                ..
            }
        )
    {
        return Err(Error::InvalidRequest);
    }
    Ok(Request {
        version: 1,
        request_id,
        operation,
    })
}

/// V1 hides local spent state and does not echo untrusted correlation data.
pub fn encode_error(error: Error) -> Vec<u8> {
    let error = if error == Error::Spent {
        Error::Denied
    } else {
        error
    };
    serde_json::to_vec(&serde_json::json!({"version":1,"error":error})).expect("fixed error frame")
}

pub fn decode_error(input: &[u8]) -> Result<Error, Error> {
    let mut map = fields(input)?;
    if map.len() != 1 {
        return Err(Error::InvalidRequest);
    }
    match serde_json::from_value(map.remove("error").ok_or(Error::InvalidRequest)?) {
        Ok(Error::Spent) | Err(_) => Err(Error::InvalidRequest),
        Ok(error) => Ok(error),
    }
}
