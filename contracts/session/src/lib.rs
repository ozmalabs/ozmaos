//! Platform-neutral value types shared by local broker implementations.
//!
//! These records carry claims produced by a trusted host authority. Their
//! presence or successful deserialization does not authenticate an app or
//! grant authority. Platform-specific code must verify its catalog and peer
//! identity before constructing them.

use serde::{Deserialize, Serialize};

const MAX_APP_ID_BYTES: usize = 256;
const MAX_SCOPE_ID_BYTES: usize = 256;
const MAX_SETTINGS_VALUE_BYTES: usize = 1_048_576;
const MAX_SETTINGS_TOTAL_BYTES: usize = 16_777_216;
pub const MAX_SESSION_LOG_RECORD_BYTES: usize = 8_192;
pub const MAX_SESSION_LOG_RECORDS_PER_MINUTE: usize = 100;
pub const MAX_SESSION_LOG_TOTAL_BYTES_PER_MINUTE: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppSessionContext {
    pub app_instance: String,
    pub session: String,
    pub owner: String,
    /// Digest established by verified launch policy. Older durable records
    /// may omit it; consumers must fail closed when a digest is required.
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub settings: Option<SessionSettingsScope>,
    /// Authority-derived limits for app log operations. A log grant without
    /// this scope is incomplete and log providers must fail closed.
    #[serde(default)]
    pub session_log_limits: Option<SessionLogLimits>,
}

impl AppSessionContext {
    /// Validate the platform-neutral shape. This does not verify provenance.
    pub fn validate_contract(&self) -> Result<(), ContractError> {
        for value in [&self.app_instance, &self.session, &self.owner] {
            if value.is_empty()
                || value.len() > 128
                || value
                    .bytes()
                    .any(|byte| byte.is_ascii_control() || byte == 0)
            {
                return Err(ContractError::Invalid);
            }
        }
        if let Some(settings) = &self.settings {
            settings.validate_contract()?;
        }
        if let Some(limits) = &self.session_log_limits {
            limits.validate_contract()?;
        }
        Ok(())
    }
}

/// Per-session log quotas intersected from signed app policy and host policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLogLimits {
    pub max_record_bytes: usize,
    pub max_records_per_minute: usize,
    pub max_total_bytes_per_minute: usize,
}

impl SessionLogLimits {
    pub fn validate_contract(&self) -> Result<(), ContractError> {
        if self.max_record_bytes == 0
            || self.max_record_bytes > MAX_SESSION_LOG_RECORD_BYTES
            || self.max_records_per_minute == 0
            || self.max_records_per_minute > MAX_SESSION_LOG_RECORDS_PER_MINUTE
            || self.max_total_bytes_per_minute == 0
            || self.max_total_bytes_per_minute > MAX_SESSION_LOG_TOTAL_BYTES_PER_MINUTE
        {
            return Err(ContractError::Invalid);
        }
        Ok(())
    }

    pub fn intersect(self, host: Self) -> Self {
        Self {
            max_record_bytes: self.max_record_bytes.min(host.max_record_bytes),
            max_records_per_minute: self.max_records_per_minute.min(host.max_records_per_minute),
            max_total_bytes_per_minute: self
                .max_total_bytes_per_minute
                .min(host.max_total_bytes_per_minute),
        }
    }
}

/// Trusted per-session private-settings scope. A platform host constructs
/// this only after verifying the app identity and intersecting its grants
/// with local policy; it is never sourced from a broker request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSettingsScope {
    /// Portable app identity from the verified manifest and local host policy.
    #[serde(default)]
    pub app_id: String,
    pub namespace: String,
    pub limits: ManifestSettingsLimits,
    pub instance_continuity_authorized: bool,
}

impl SessionSettingsScope {
    pub fn validate_contract(&self) -> Result<(), ContractError> {
        if !valid_scope_id(&self.app_id, MAX_APP_ID_BYTES)
            || !valid_scope_id(&self.namespace, MAX_SCOPE_ID_BYTES)
        {
            return Err(ContractError::Invalid);
        }
        self.limits.validate().map_err(|_| ContractError::Invalid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSettingsLimits {
    pub max_value_bytes: usize,
    pub max_total_bytes: Option<usize>,
}

impl ManifestSettingsLimits {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.max_value_bytes == 0 || self.max_value_bytes > MAX_SETTINGS_VALUE_BYTES {
            return Err(ContractError::Invalid);
        }
        if self
            .max_total_bytes
            .is_some_and(|limit| limit == 0 || limit > MAX_SETTINGS_TOTAL_BYTES)
        {
            return Err(ContractError::Invalid);
        }
        Ok(())
    }

    pub fn total_limit(&self) -> usize {
        self.max_total_bytes.unwrap_or(MAX_SETTINGS_TOTAL_BYTES)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractError {
    Invalid,
}

fn valid_scope_id(value: &str, max_bytes: usize) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= max_bytes
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(limits: Option<SessionLogLimits>) -> AppSessionContext {
        AppSessionContext {
            app_instance: "app-instance".into(),
            session: "session".into(),
            owner: "owner".into(),
            artifact_sha256: None,
            settings: None,
            session_log_limits: limits,
        }
    }

    #[test]
    fn app_session_log_limits_validate_and_legacy_contexts_remain_valid() {
        assert!(context(None).validate_contract().is_ok());
        let valid = SessionLogLimits {
            max_record_bytes: 1024,
            max_records_per_minute: 10,
            max_total_bytes_per_minute: 4096,
        };
        assert!(context(Some(valid)).validate_contract().is_ok());
        for invalid in [
            SessionLogLimits {
                max_record_bytes: 0,
                ..valid
            },
            SessionLogLimits {
                max_record_bytes: MAX_SESSION_LOG_RECORD_BYTES + 1,
                ..valid
            },
            SessionLogLimits {
                max_records_per_minute: MAX_SESSION_LOG_RECORDS_PER_MINUTE + 1,
                ..valid
            },
            SessionLogLimits {
                max_total_bytes_per_minute: MAX_SESSION_LOG_TOTAL_BYTES_PER_MINUTE + 1,
                ..valid
            },
        ] {
            assert_eq!(
                context(Some(invalid)).validate_contract(),
                Err(ContractError::Invalid)
            );
        }
    }
}
