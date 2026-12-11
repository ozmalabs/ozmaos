//! Target-neutral Core private-settings request handler.

#![forbid(unsafe_code)]

use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
};
use ozmaos_session_contracts::{AppSessionContext, ManifestSettingsLimits};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PRIVATE_SETTINGS_CAPABILITY: &str = "org.ozma.app.settings.private";
const MAX_SETTINGS_KEY_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsBinding {
    pub app_id: String,
    pub namespace: String,
    pub app_instance: String,
    pub limits: ManifestSettingsLimits,
    pub instance_continuity_authorized: bool,
    pub capability_grants: Vec<String>,
}

impl SettingsBinding {
    pub fn total_limit(&self) -> usize {
        self.limits.max_total_bytes.unwrap_or(16 * 1024 * 1024)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SettingValue {
    pub revision: u64,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SettingsPut {
    pub request_id: String,
    pub key: String,
    pub value: Value,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SettingsReceipt {
    pub request_id: String,
    pub revision: u64,
}

/// Providers commit writes atomically and enforce exact request-ID replay.
pub trait SettingsProvider {
    fn get(&mut self, binding: &SettingsBinding, key: &str) -> Result<SettingValue, BrokerFault>;

    fn put(
        &mut self,
        binding: &SettingsBinding,
        request: &SettingsPut,
    ) -> Result<SettingsReceipt, BrokerFault>;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetRequest {
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutRequest {
    key: String,
    value: Value,
    expected_revision: u64,
}

pub struct CoreSettingsHandler<P> {
    provider: P,
    host_limits: Option<ManifestSettingsLimits>,
    settings_instance_continuity: bool,
}

impl<P> CoreSettingsHandler<P> {
    pub fn new(
        provider: P,
        host_limits: ManifestSettingsLimits,
        settings_instance_continuity: bool,
    ) -> Self {
        Self {
            provider,
            host_limits: Some(host_limits),
            settings_instance_continuity,
        }
    }

    /// Use the session's already-intersected limits and continuity policy.
    pub fn with_session_policy(provider: P) -> Self {
        Self {
            provider,
            host_limits: None,
            settings_instance_continuity: true,
        }
    }

    pub fn provider(&self) -> &P {
        &self.provider
    }

    pub fn provider_mut(&mut self) -> &mut P {
        &mut self.provider
    }

    pub fn into_provider(self) -> P {
        self.provider
    }
}

impl<P: SettingsProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreSettingsHandler<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        let binding = settings_binding(
            context,
            self.host_limits.as_ref(),
            self.settings_instance_continuity,
        )?;
        handle_settings_request(&mut self.provider, &binding, request)
    }
}

/// Apply shared settings request parsing, key/value bounds, and response
/// mapping using a binding minted by an upstream session policy.
pub fn handle_settings_request<P: SettingsProvider>(
    provider: &mut P,
    binding: &SettingsBinding,
    request: &BrokerRequest,
) -> Result<Value, BrokerFault> {
    request.validate()?;
    if !binding
        .capability_grants
        .iter()
        .any(|grant| grant == PRIVATE_SETTINGS_CAPABILITY)
    {
        return Err(BrokerFault::Denied);
    }
    match request.operation {
        Operation::SettingsGet => {
            let body: GetRequest = parse_payload(request)?;
            validate_key(&body.key)?;
            let setting = provider.get(binding, &body.key)?;
            let bytes = serde_json::to_vec(&setting.value).map_err(|_| BrokerFault::Unavailable)?;
            if bytes.len() > binding.limits.max_value_bytes {
                return Err(BrokerFault::ResourceExhausted);
            }
            serde_json::to_value(setting).map_err(|_| BrokerFault::Unavailable)
        }
        Operation::SettingsPut => {
            let body: PutRequest = parse_payload(request)?;
            validate_key(&body.key)?;
            let bytes = serde_json::to_vec(&body.value).map_err(|_| BrokerFault::InvalidRequest)?;
            let total = body
                .key
                .len()
                .checked_add(bytes.len())
                .ok_or(BrokerFault::ResourceExhausted)?;
            if bytes.len() > binding.limits.max_value_bytes || total > binding.total_limit() {
                return Err(BrokerFault::ResourceExhausted);
            }
            let receipt = provider.put(
                binding,
                &SettingsPut {
                    request_id: request.request_id.clone(),
                    key: body.key,
                    value: body.value,
                    expected_revision: body.expected_revision,
                },
            )?;
            if receipt.request_id != request.request_id || receipt.revision == 0 {
                return Err(BrokerFault::Conflict);
            }
            serde_json::to_value(receipt).map_err(|_| BrokerFault::Unavailable)
        }
        _ => Err(BrokerFault::Unsupported),
    }
}

fn settings_binding(
    context: &AuthorizedRequestContext<AppSessionContext>,
    host_limits: Option<&ManifestSettingsLimits>,
    host_continuity: bool,
) -> Result<SettingsBinding, BrokerFault> {
    let session = context.session();
    session
        .validate_contract()
        .map_err(|_| BrokerFault::Denied)?;
    let scope = session.settings.as_ref().ok_or(BrokerFault::Denied)?;
    let limits = ManifestSettingsLimits {
        max_value_bytes: host_limits
            .map(|limit| scope.limits.max_value_bytes.min(limit.max_value_bytes))
            .unwrap_or(scope.limits.max_value_bytes),
        max_total_bytes: host_limits
            .map(|limit| min_optional(scope.limits.max_total_bytes, limit.max_total_bytes))
            .unwrap_or(scope.limits.max_total_bytes),
    };
    limits.validate().map_err(|_| BrokerFault::Denied)?;
    Ok(SettingsBinding {
        app_id: scope.app_id.clone(),
        namespace: scope.namespace.clone(),
        app_instance: session.app_instance.clone(),
        limits,
        instance_continuity_authorized: scope.instance_continuity_authorized && host_continuity,
        capability_grants: context.capability_grants().to_vec(),
    })
}

fn min_optional(left: Option<usize>, right: Option<usize>) -> Option<usize> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn validate_key(key: &str) -> Result<(), BrokerFault> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_SETTINGS_KEY_BYTES
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
    {
        return Err(BrokerFault::InvalidRequest);
    }
    Ok(())
}

fn parse_payload<T: for<'de> Deserialize<'de>>(request: &BrokerRequest) -> Result<T, BrokerFault> {
    serde_json::from_value(request.payload.0.clone()).map_err(|_| BrokerFault::InvalidRequest)
}
