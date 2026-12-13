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
mod settings_vector_tests {
    use super::*;
    use crate::app_session::{AppSessionContext, ManifestSettingsLimits, SessionSettingsScope};
    use crate::private_settings::PrivateSettingsStore;
    use ozmaos_broker_contracts::{
        AuthorizedRequestContext, BrokerRequest, Operation, RequestHandler, StrictJson,
        PROTOCOL_VERSION,
    };
    use serde_json::{json, Value};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!(
                "ozmad-settings-vector-{}-{nonce}",
                std::process::id()
            ))
            .join("settings.json")
    }

    fn dispatch(
        handler: &mut CoreSettingsHandler<PrivateSettingsStore>,
        app_id: &str,
        namespace: &str,
        app_instance: &str,
        operation: Operation,
        request_id: &str,
        payload: Value,
    ) -> Result<Value, BrokerFault> {
        let session = AppSessionContext {
            app_instance: app_instance.to_owned(),
            session: format!("{app_instance}-session"),
            owner: "settings-vector-owner".into(),
            artifact_sha256: None,
            session_log_limits: None,
            settings: Some(SessionSettingsScope {
                app_id: app_id.to_owned(),
                namespace: namespace.to_owned(),
                limits: ManifestSettingsLimits {
                    max_value_bytes: 256,
                    max_total_bytes: Some(1024),
                },
                instance_continuity_authorized: true,
            }),
        };
        let request = BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.to_owned(),
            operation,
            payload: StrictJson(payload),
        };
        let context = AuthorizedRequestContext::authorize(
            session,
            &request,
            [operation],
            [PRIVATE_SETTINGS_CAPABILITY.to_owned()],
        )?;
        handler.handle(&context, &request)
    }

    fn expected_fault(name: &str) -> BrokerFault {
        match name {
            "conflict" => BrokerFault::Conflict,
            "uncertain" => BrokerFault::Uncertain,
            other => panic!("unexpected settings-vector fault: {other}"),
        }
    }

    #[test]
    fn file_backed_settings_provider_matches_shared_vector_across_reopen() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/test-vectors/private-settings-provider-v1.json"
        ))
        .unwrap();
        assert_eq!(vector["vector_version"], 1);
        let app_id = vector["scope"]["app_id"].as_str().unwrap();
        let namespace = vector["scope"]["namespace"].as_str().unwrap();
        let app_instance = vector["scope"]["app_instance"].as_str().unwrap();
        let other_app = vector["scope"]["other_app_id"].as_str().unwrap();
        let other_namespace = vector["scope"]["other_namespace"].as_str().unwrap();
        let other_instance = vector["scope"]["other_app_instance"].as_str().unwrap();
        let key = vector["key"].as_str().unwrap();
        let request_id = vector["put"]["request_id"].as_str().unwrap();
        let path = temp_path();
        let mut handler = CoreSettingsHandler::new(
            PrivateSettingsStore::open(&path).unwrap(),
            ManifestSettingsLimits {
                max_value_bytes: vector["limits"]["max_value_bytes"].as_u64().unwrap() as usize,
                max_total_bytes: vector["limits"]["max_total_bytes"]
                    .as_u64()
                    .map(|n| n as usize),
            },
            true,
        );

        let put_payload = json!({
            "key":key,
            "value":vector["put"]["value"],
            "expected_revision":vector["put"]["expected_revision"]
        });
        let committed = dispatch(
            &mut handler,
            app_id,
            namespace,
            app_instance,
            Operation::SettingsPut,
            request_id,
            put_payload.clone(),
        )
        .unwrap();
        assert_eq!(committed["request_id"], request_id);
        assert_eq!(committed["revision"], vector["put"]["revision"]);
        drop(handler);

        let mut handler = CoreSettingsHandler::new(
            PrivateSettingsStore::open(&path).unwrap(),
            ManifestSettingsLimits {
                max_value_bytes: vector["limits"]["max_value_bytes"].as_u64().unwrap() as usize,
                max_total_bytes: vector["limits"]["max_total_bytes"]
                    .as_u64()
                    .map(|n| n as usize),
            },
            true,
        );
        assert_eq!(
            dispatch(
                &mut handler,
                app_id,
                namespace,
                app_instance,
                Operation::SettingsPut,
                request_id,
                put_payload.clone(),
            )
            .unwrap(),
            committed
        );
        assert_eq!(
            dispatch(
                &mut handler,
                app_id,
                namespace,
                app_instance,
                Operation::SettingsPut,
                request_id,
                json!({
                    "key":key,
                    "value":vector["changed_body"]["value"],
                    "expected_revision":vector["changed_body"]["expected_revision"]
                }),
            ),
            Err(expected_fault(
                vector["changed_body"]["error"].as_str().unwrap()
            ))
        );
        assert_eq!(
            dispatch(
                &mut handler,
                app_id,
                namespace,
                app_instance,
                Operation::SettingsPut,
                vector["stale_cas"]["request_id"].as_str().unwrap(),
                json!({
                    "key":key,
                    "value":vector["stale_cas"]["value"],
                    "expected_revision":vector["stale_cas"]["expected_revision"]
                }),
            ),
            Err(expected_fault(
                vector["stale_cas"]["error"].as_str().unwrap()
            ))
        );
        for (isolated_app, isolated_namespace, operation) in [
            (other_app, namespace, &vector["isolated_app_put"]),
            (app_id, other_namespace, &vector["isolated_namespace_put"]),
        ] {
            let response = dispatch(
                &mut handler,
                isolated_app,
                isolated_namespace,
                app_instance,
                Operation::SettingsPut,
                operation["request_id"].as_str().unwrap(),
                json!({"key":key,"value":operation["value"],"expected_revision":0}),
            )
            .unwrap();
            assert_eq!(response["revision"], 1);
            assert_eq!(
                dispatch(
                    &mut handler,
                    isolated_app,
                    isolated_namespace,
                    app_instance,
                    Operation::SettingsGet,
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    json!({"key":key}),
                )
                .unwrap()["value"],
                operation["value"]
            );
        }
        assert_eq!(
            dispatch(
                &mut handler,
                app_id,
                namespace,
                app_instance,
                Operation::SettingsGet,
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                json!({"key":key}),
            )
            .unwrap(),
            json!({"revision":vector["expected"]["revision"],"value":vector["expected"]["primary_value"]})
        );
        assert_eq!(
            dispatch(
                &mut handler,
                app_id,
                namespace,
                other_instance,
                Operation::SettingsPut,
                request_id,
                put_payload,
            ),
            Err(expected_fault(
                vector["expected"]["changed_instance_error"]
                    .as_str()
                    .unwrap(),
            ))
        );
        assert_eq!(
            dispatch(
                &mut handler,
                app_id,
                namespace,
                app_instance,
                Operation::SettingsGet,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                json!({"key":key}),
            )
            .unwrap()["value"],
            vector["expected"]["primary_value"]
        );
        drop(handler);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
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
