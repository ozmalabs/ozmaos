//! Backwards-compatible exports of the target-neutral typed StatusRead handler.
pub use ozmaos_core_runtime_services::status_broker::{
    SimulatedStatusProvider, StaticStatusProvider, StatusProfileBrokerService, StatusReadPolicy,
    StatusSnapshot, StatusSnapshotProvider, UnavailableStatusProvider,
};
