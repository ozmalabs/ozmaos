//! Target-neutral composition for the Core services that can run outside the
//! Linux `ozmad` host. This crate contains no socket, filesystem, or process
//! implementation; the transport supplies an already-authorized request
//! context and a provider selected by trusted host composition.

use ozmaos_broker_contracts::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
};
use ozmaos_core_settings_broker::{CoreSettingsHandler, SettingsProvider};
use ozmaos_session_contracts::AppSessionContext;
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthSnapshot {
    pub supervisor_generation: u64,
    pub desired_workloads: usize,
    pub workload_backend: String,
}

/// Read-only Core health service scoped to a host-authorized app session.
/// Caller and owner labels come only from the authorized session context.
pub struct CoreHealthHandler {
    snapshot: HealthSnapshot,
}

impl CoreHealthHandler {
    pub fn new(snapshot: HealthSnapshot) -> Self {
        Self { snapshot }
    }
}

pub fn health_snapshot_payload(snapshot: &HealthSnapshot) -> Value {
    json!({
        "status": "ok",
        "supervisor_generation": snapshot.supervisor_generation,
        "desired_workloads": snapshot.desired_workloads,
        "workload_backend": snapshot.workload_backend,
    })
}

impl RequestHandler<AuthorizedRequestContext<AppSessionContext>> for CoreHealthHandler {
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        if request.operation != Operation::Health || !request.payload.0.is_null() {
            return Err(BrokerFault::InvalidRequest);
        }
        let mut payload = health_snapshot_payload(&self.snapshot);
        payload["owner"] = json!(context.session().owner);
        payload["caller"] = json!(context.session().app_instance);
        Ok(payload)
    }
}

/// Small fail-closed Core composition for Windows and other hosts that cannot
/// build the Linux-oriented `ozmad::BrokerServices` implementation. Settings
/// and health use real Core handlers; every other operation is unsupported.
pub struct CoreRuntimeServices<P> {
    settings: CoreSettingsHandler<P>,
    health: CoreHealthHandler,
}

impl<P: SettingsProvider> CoreRuntimeServices<P> {
    pub fn new(settings: P, health: HealthSnapshot) -> Self {
        Self {
            settings: CoreSettingsHandler::with_session_policy(settings),
            health: CoreHealthHandler::new(health),
        }
    }

    pub fn settings_provider(&self) -> &P {
        self.settings.provider()
    }

    pub fn settings_provider_mut(&mut self) -> &mut P {
        self.settings.provider_mut()
    }
}

impl<P: SettingsProvider> RequestHandler<AuthorizedRequestContext<AppSessionContext>>
    for CoreRuntimeServices<P>
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        match request.operation {
            Operation::Health => self.health.handle(context, request),
            Operation::SettingsGet | Operation::SettingsPut => {
                self.settings.handle(context, request)
            }
            _ => {
                context.authorize_request(request)?;
                Err(BrokerFault::Unsupported)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ozmaos_core_settings_broker::{
        SettingValue, SettingsBinding, SettingsPut, SettingsReceipt, PRIVATE_SETTINGS_CAPABILITY,
    };
    use ozmaos_session_contracts::{ManifestSettingsLimits, SessionSettingsScope};
    use serde_json::json;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemorySettings {
        entries: BTreeMap<(String, String, String), SettingValue>,
    }

    impl SettingsProvider for MemorySettings {
        fn get(
            &mut self,
            binding: &SettingsBinding,
            key: &str,
        ) -> Result<SettingValue, BrokerFault> {
            self.entries
                .get(&(
                    binding.app_id.clone(),
                    binding.namespace.clone(),
                    key.to_owned(),
                ))
                .cloned()
                .ok_or(BrokerFault::NotFound)
        }

        fn put(
            &mut self,
            binding: &SettingsBinding,
            request: &SettingsPut,
        ) -> Result<SettingsReceipt, BrokerFault> {
            let key = (
                binding.app_id.clone(),
                binding.namespace.clone(),
                request.key.clone(),
            );
            let current = self
                .entries
                .get(&key)
                .map(|value| value.revision)
                .unwrap_or(0);
            if request.expected_revision != current {
                return Err(BrokerFault::Conflict);
            }
            let revision = current + 1;
            self.entries.insert(
                key,
                SettingValue {
                    revision,
                    value: request.value.clone(),
                },
            );
            Ok(SettingsReceipt {
                request_id: request.request_id.clone(),
                revision,
            })
        }
    }

    fn session() -> AppSessionContext {
        AppSessionContext {
            app_instance: "instance-a".into(),
            session: "session-a".into(),
            owner: "owner-a".into(),
            artifact_sha256: Some("a".repeat(64)),
            settings: Some(SessionSettingsScope {
                app_id: "org.example.app".into(),
                namespace: "private".into(),
                limits: ManifestSettingsLimits {
                    max_value_bytes: 256,
                    max_total_bytes: Some(1024),
                },
                instance_continuity_authorized: true,
            }),
        }
    }

    fn request(operation: Operation, request_id: &str, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: ozmaos_broker_contracts::PROTOCOL_VERSION,
            request_id: request_id.to_owned(),
            operation,
            payload: ozmaos_broker_contracts::StrictJson(payload),
        }
    }

    fn context(
        request: &BrokerRequest,
        operations: impl IntoIterator<Item = Operation>,
    ) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            session(),
            request,
            operations,
            [PRIVATE_SETTINGS_CAPABILITY.to_owned()],
        )
        .unwrap()
    }

    #[test]
    fn routes_authorized_settings_to_real_core_handler_and_keeps_scope_from_session() {
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 4,
                desired_workloads: 2,
                workload_backend: "none".into(),
            },
        );
        let put = request(
            Operation::SettingsPut,
            "put-1",
            json!({
                "key":"theme", "value":"dark", "expected_revision":0
            }),
        );
        assert_eq!(
            services.handle(&context(&put, [Operation::SettingsPut]), &put),
            Ok(json!({"request_id":"put-1","revision":1}))
        );
        let get = request(Operation::SettingsGet, "get-1", json!({"key":"theme"}));
        assert_eq!(
            services.handle(&context(&get, [Operation::SettingsGet]), &get),
            Ok(json!({"revision":1,"value":"dark"}))
        );
    }

    #[test]
    fn health_response_uses_authorized_caller_scope_and_rejects_ungranted_operation() {
        let mut services = CoreRuntimeServices::new(
            MemorySettings::default(),
            HealthSnapshot {
                supervisor_generation: 7,
                desired_workloads: 0,
                workload_backend: "unconfigured".into(),
            },
        );
        let health = request(Operation::Health, "health-1", Value::Null);
        let result = services
            .handle(&context(&health, [Operation::Health]), &health)
            .unwrap();
        assert_eq!(result["owner"], "owner-a");
        assert_eq!(result["caller"], "instance-a");
        assert_eq!(result["supervisor_generation"], 7);
        let unrelated = request(Operation::StatusRead, "unrelated-1", Value::Null);
        assert_eq!(
            services.handle(&context(&unrelated, [Operation::StatusRead]), &health),
            Err(BrokerFault::Denied)
        );
    }
}
