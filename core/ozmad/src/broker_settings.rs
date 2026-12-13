//! Core provider adapter for the target-neutral private-settings broker route.

use crate::private_settings::{HostBinding, PrivateSettingsStore, PutRequest, SettingsError};
use ozmaos_broker_contracts::BrokerFault;
pub use ozmaos_core_settings_broker::{
    handle_settings_request, CoreSettingsHandler, SettingValue, SettingsBinding, SettingsProvider,
    SettingsPut, SettingsReceipt, PRIVATE_SETTINGS_CAPABILITY,
};

pub fn settings_binding_from_host(binding: HostBinding) -> Result<SettingsBinding, BrokerFault> {
    if !binding.settings_capability_authorized() {
        return Err(BrokerFault::Denied);
    }
    Ok(SettingsBinding {
        app_id: binding.app_id().to_owned(),
        namespace: binding.namespace().to_owned(),
        app_instance: binding.instance_id().to_owned(),
        limits: binding.limits().clone(),
        instance_continuity_authorized: binding.instance_continuity_authorized(),
        capability_grants: vec![PRIVATE_SETTINGS_CAPABILITY.to_owned()],
    })
}

impl SettingsProvider for PrivateSettingsStore {
    fn get(&mut self, binding: &SettingsBinding, key: &str) -> Result<SettingValue, BrokerFault> {
        let host_binding = core_host_binding(binding)?;
        let setting =
            PrivateSettingsStore::get(self, &host_binding, key).map_err(map_settings_error)?;
        Ok(SettingValue {
            revision: setting.revision,
            value: setting.value,
        })
    }

    fn put(
        &mut self,
        binding: &SettingsBinding,
        request: &SettingsPut,
    ) -> Result<SettingsReceipt, BrokerFault> {
        let host_binding = core_host_binding(binding)?;
        let receipt = PrivateSettingsStore::put(
            self,
            &host_binding,
            &PutRequest {
                request_id: request.request_id.clone(),
                key: request.key.clone(),
                value: request.value.clone(),
                expected_revision: request.expected_revision,
            },
        )
        .map_err(map_settings_error)?;
        Ok(SettingsReceipt {
            request_id: receipt.request_id,
            revision: receipt.revision,
        })
    }
}

fn core_host_binding(binding: &SettingsBinding) -> Result<HostBinding, BrokerFault> {
    HostBinding::from_trusted_host(
        &binding.app_id,
        &binding.namespace,
        &binding.app_instance,
        binding.limits.clone(),
        &binding.capability_grants,
        binding.instance_continuity_authorized,
    )
    .map_err(|_| BrokerFault::Denied)
}

pub fn map_settings_error(error: SettingsError) -> BrokerFault {
    match error {
        SettingsError::Unauthorized => BrokerFault::Denied,
        SettingsError::InvalidRequest => BrokerFault::InvalidRequest,
        SettingsError::Conflict => BrokerFault::Conflict,
        SettingsError::ResourceExhausted => BrokerFault::ResourceExhausted,
        SettingsError::NotFound => BrokerFault::NotFound,
        SettingsError::OutcomeUncertain => BrokerFault::Uncertain,
        SettingsError::BackendUnavailable | SettingsError::CorruptState => BrokerFault::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ozmaos_broker_contracts::{
        AuthorizedRequestContext, BrokerRequest, Operation, RequestHandler, StrictJson,
        PROTOCOL_VERSION,
    };
    use ozmaos_session_contracts::{
        AppSessionContext, ManifestSettingsLimits, SessionSettingsScope,
    };
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "ozmaos-core-settings-provider-{}-{}.json",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn session() -> AppSessionContext {
        AppSessionContext {
            app_instance: "instance-a".into(),
            session: "session-a".into(),
            owner: "owner-a".into(),
            artifact_sha256: Some("a".repeat(64)),
            session_log_limits: None,
            settings: Some(SessionSettingsScope {
                app_id: "org.example.app".into(),
                namespace: "private".into(),
                limits: ManifestSettingsLimits {
                    max_value_bytes: 128,
                    max_total_bytes: Some(1024),
                },
                instance_continuity_authorized: true,
            }),
        }
    }

    fn request(id: &str, operation: Operation, payload: serde_json::Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: id.into(),
            operation,
            payload: StrictJson(payload),
        }
    }

    fn context(request: &BrokerRequest) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            session(),
            request,
            [Operation::SettingsGet, Operation::SettingsPut],
            [ozmaos_core_settings_broker::PRIVATE_SETTINGS_CAPABILITY.to_owned()],
        )
        .unwrap()
    }

    #[test]
    fn shared_handler_uses_core_private_settings_provider() {
        let database = path();
        let store = PrivateSettingsStore::open(&database).unwrap();
        let mut handler = CoreSettingsHandler::new(
            store,
            ManifestSettingsLimits {
                max_value_bytes: 64,
                max_total_bytes: Some(512),
            },
            true,
        );
        let put = request(
            "put-1",
            Operation::SettingsPut,
            json!({"key":"theme","value":"dark","expected_revision":0}),
        );
        assert_eq!(
            handler.handle(&context(&put), &put),
            Ok(json!({"request_id":"put-1","revision":1}))
        );
        let get = request("get-1", Operation::SettingsGet, json!({"key":"theme"}));
        assert_eq!(
            handler.handle(&context(&get), &get),
            Ok(json!({"revision":1,"value":"dark"}))
        );
        drop(handler);
        let _ = std::fs::remove_file(database);
    }
}
