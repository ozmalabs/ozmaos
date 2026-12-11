//! Target-neutral settings dispatch adapter for an already-authorized broker
//! request. Host adapters must build `AuthorizedRequestContext` from their
//! trusted session record and the exact request being dispatched.

use crate::app_session::AppSessionContext;
use crate::broker::{
    AuthorizedRequestContext, BrokerFault, BrokerRequest, Operation, RequestHandler,
};
use crate::private_settings::{
    CommitReceipt, HostBinding, ManifestSettingsLimits, PrivateSettingsStore, PutRequest,
    SettingValue, SettingsError,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsGetRequest {
    key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsPutRequest {
    key: String,
    value: Value,
    expected_revision: u64,
}

/// Storage interface for the Core settings route. A host provider can
/// implement this trait without compiling Core's Unix listener/runtime.
pub trait PrivateSettingsProvider {
    fn get(&mut self, binding: &HostBinding, key: &str) -> Result<SettingValue, SettingsError>;

    fn put(
        &mut self,
        binding: &HostBinding,
        request: &PutRequest,
    ) -> Result<CommitReceipt, SettingsError>;
}

impl PrivateSettingsProvider for PrivateSettingsStore {
    fn get(&mut self, binding: &HostBinding, key: &str) -> Result<SettingValue, SettingsError> {
        PrivateSettingsStore::get(self, binding, key)
    }

    fn put(
        &mut self,
        binding: &HostBinding,
        request: &PutRequest,
    ) -> Result<CommitReceipt, SettingsError> {
        PrivateSettingsStore::put(self, binding, request)
    }
}

pub struct CoreSettingsHandler<P> {
    provider: P,
    host_limits: ManifestSettingsLimits,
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
            host_limits,
            settings_instance_continuity,
        }
    }

    pub fn into_provider(self) -> P {
        self.provider
    }
}

impl<P> RequestHandler<AuthorizedRequestContext<AppSessionContext>> for CoreSettingsHandler<P>
where
    P: PrivateSettingsProvider,
{
    fn handle(
        &mut self,
        context: &AuthorizedRequestContext<AppSessionContext>,
        request: &BrokerRequest,
    ) -> Result<Value, BrokerFault> {
        context.authorize_request(request)?;
        let binding = settings_binding(
            context,
            &self.host_limits,
            self.settings_instance_continuity,
        )?;
        match request.operation {
            Operation::SettingsGet => {
                let body: SettingsGetRequest = parse_payload(request)?;
                serde_json::to_value(
                    self.provider
                        .get(&binding, &body.key)
                        .map_err(map_settings_error)?,
                )
                .map_err(|_| BrokerFault::Unavailable)
            }
            Operation::SettingsPut => {
                let body: SettingsPutRequest = parse_payload(request)?;
                serde_json::to_value(
                    self.provider
                        .put(
                            &binding,
                            &PutRequest {
                                request_id: request.request_id.clone(),
                                key: body.key,
                                value: body.value,
                                expected_revision: body.expected_revision,
                            },
                        )
                        .map_err(map_settings_error)?,
                )
                .map_err(|_| BrokerFault::Unavailable)
            }
            _ => Err(BrokerFault::Unsupported),
        }
    }
}

fn settings_binding(
    context: &AuthorizedRequestContext<AppSessionContext>,
    host_limits: &ManifestSettingsLimits,
    host_continuity: bool,
) -> Result<HostBinding, BrokerFault> {
    let session = context.session();
    session
        .validate_contract()
        .map_err(|_| BrokerFault::Denied)?;
    let scope = session.settings.as_ref().ok_or(BrokerFault::Denied)?;
    let limits = ManifestSettingsLimits {
        max_value_bytes: scope
            .limits
            .max_value_bytes
            .min(host_limits.max_value_bytes),
        max_total_bytes: min_optional_limit(
            scope.limits.max_total_bytes,
            host_limits.max_total_bytes,
        ),
    };
    HostBinding::from_trusted_host(
        &scope.app_id,
        &scope.namespace,
        &session.app_instance,
        limits,
        context.capability_grants(),
        scope.instance_continuity_authorized && host_continuity,
    )
    .map_err(|_| BrokerFault::Denied)
}

fn min_optional_limit(left: Option<usize>, right: Option<usize>) -> Option<usize> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(limit), None) | (None, Some(limit)) => Some(limit),
        (None, None) => None,
    }
}

fn parse_payload<T: for<'de> Deserialize<'de>>(request: &BrokerRequest) -> Result<T, BrokerFault> {
    serde_json::from_value(request.payload.0.clone()).map_err(|_| BrokerFault::InvalidRequest)
}

fn map_settings_error(error: SettingsError) -> BrokerFault {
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
    use crate::app_session::SessionSettingsScope;
    use crate::broker::{StrictJson, PROTOCOL_VERSION};
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SETTINGS_CAP: &str = "org.ozma.app.settings.private";
    static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

    fn store_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "ozmaos-core-settings-{}-{}.json",
            std::process::id(),
            NEXT_PATH.fetch_add(1, Ordering::Relaxed)
        ))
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
                    max_value_bytes: 128,
                    max_total_bytes: Some(1024),
                },
                instance_continuity_authorized: true,
            }),
        }
    }

    fn request(id: &str, operation: Operation, payload: Value) -> BrokerRequest {
        BrokerRequest {
            protocol_version: PROTOCOL_VERSION,
            request_id: id.into(),
            operation,
            payload: StrictJson(payload),
        }
    }

    fn authorized(request: &BrokerRequest) -> AuthorizedRequestContext<AppSessionContext> {
        AuthorizedRequestContext::authorize(
            session(),
            request,
            [Operation::SettingsGet, Operation::SettingsPut],
            [SETTINGS_CAP.to_owned(), "org.ozma.status.read".to_owned()],
        )
        .unwrap()
    }

    #[test]
    fn authorized_request_dispatches_settings_through_core_provider() {
        let path = store_path();
        let store = PrivateSettingsStore::open(&path).unwrap();
        let mut handler = CoreSettingsHandler::new(
            store,
            ManifestSettingsLimits {
                max_value_bytes: 64,
                max_total_bytes: Some(512),
            },
            true,
        );
        let put = request(
            "write-1",
            Operation::SettingsPut,
            json!({"key":"theme","value":"dark","expected_revision":0}),
        );
        let put_context = authorized(&put);
        assert_eq!(
            put_context.operation_grants(),
            &[Operation::SettingsGet, Operation::SettingsPut]
        );
        assert_eq!(
            put_context.capability_grants(),
            &[SETTINGS_CAP.to_owned(), "org.ozma.status.read".to_owned()]
        );
        let receipt = handler.handle(&put_context, &put).unwrap();
        assert_eq!(receipt, json!({"request_id":"write-1","revision":1}));

        let get = request("read-1", Operation::SettingsGet, json!({"key":"theme"}));
        let value = handler.handle(&authorized(&get), &get).unwrap();
        assert_eq!(value, json!({"revision":1,"value":"dark"}));
        drop(handler);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn authorized_context_denies_missing_grants_and_request_rebinding() {
        let get = request("read-1", Operation::SettingsGet, json!({"key":"theme"}));
        assert_eq!(
            AuthorizedRequestContext::authorize(
                session(),
                &get,
                [Operation::SettingsPut],
                [SETTINGS_CAP.to_owned()]
            )
            .err(),
            Some(BrokerFault::Denied)
        );
        assert_eq!(
            AuthorizedRequestContext::authorize(
                session(),
                &get,
                [Operation::SettingsGet],
                std::iter::empty()
            )
            .err(),
            Some(BrokerFault::Denied)
        );

        let context = authorized(&get);
        let rebound = request("read-2", Operation::SettingsGet, json!({"key":"theme"}));
        assert_eq!(
            context.authorize_request(&rebound),
            Err(BrokerFault::Denied)
        );
    }
}
