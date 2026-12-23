//! Reusable OzmaOS Core contracts and local Linux adapters.
//!
//! This library exposes the backend-neutral models and runtime adapters to
//! host tools and conformance harnesses. Exporting an adapter does not mean
//! that `ozmad` has enabled it or that its guarantees are qualified; callers
//! must use the declared backend capability contract.

pub mod account_lease;
pub mod admission;
pub mod admitted_workload;
pub mod admitted_workload_service;
pub mod app_session;
pub mod boot_integrity;
pub mod boot_integrity_claim;
pub mod broker;
pub mod broker_health;
pub mod broker_listener;
pub mod broker_runtime;
pub mod broker_services;
pub mod broker_settings;
pub mod capability_control_authority;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod capability_control_lifecycle;
#[cfg(any(test, feature = "qemu-smoke"))]
pub mod capability_control_observe;
pub mod capability_control_protocol;
#[cfg(unix)]
pub mod capability_control_receipts;
pub mod capability_dispatch;
pub mod capability_launch;
pub mod capability_lease_delivery;
#[cfg(unix)]
pub mod capability_lease_handoff;
#[cfg(feature = "qemu-smoke")]
pub mod capability_p2_cgroup_qemu;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod capability_worker_channel;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod capability_worker_control;
pub mod cgroup_v2;
pub mod controller_peer_policy;
#[cfg(all(feature = "kernel-quic-helper", target_os = "linux"))]
pub mod dashboard_subscription;
pub mod development_selector;
pub mod document_docx;
pub mod document_html;
pub mod document_import;
pub mod document_ir;
pub mod document_loss;
pub mod document_markdown;
pub mod document_odt;
pub mod document_outline;
pub mod enrollment;
pub mod enrollment_authority;
pub mod enrollment_journal;
pub mod enrollment_revocation;
pub mod enrollment_revocation_anchor;
pub mod enrollment_revocation_journal;
pub mod enrollment_runtime;
#[path = "model/forced_kernel_status.rs"]
pub mod forced_kernel_status;
pub mod forced_kernel_status_broker;
pub mod generation;
pub mod generation_management;
pub mod generation_trust_policy;
#[path = "model/git_graph.rs"]
pub mod git_graph;
pub mod git_loose_object;
pub mod git_pack;
pub mod git_repository;
pub mod kernel_quic_lease;
pub mod kernel_quic_status_source;
pub mod linux_resource_observer;
pub mod linux_storage_discovery;
pub mod local_lease_coordinator;
pub mod local_volume_fence;
pub mod manifest_policy;
#[path = "model/mapping_bootstrap.rs"]
pub mod mapping_bootstrap;
pub mod mapping_bootstrap_broker;
pub mod media_ir;
pub mod membership_credential;
pub mod membership_lease_authorizer;
#[cfg(any(test, feature = "qemu-smoke"))]
pub mod mesh_authority_simulator;
#[cfg(any(test, feature = "qemu-smoke"))]
pub mod mesh_enrollment_membership;
pub mod mesh_enrollment_protocol;
pub mod mesh_federated_dispatch;
pub mod mesh_local_admission;
pub mod mesh_runtime_policy;
pub mod mesh_workload_broker;
pub mod native_editor_open;
pub mod native_process;
pub mod node_identity;
pub mod o1_capacity_link;
pub mod o1_control_grants;
#[cfg(unix)]
pub mod o1_grant_issue_protocol;
#[cfg(unix)]
pub mod o1_revocation_update;
pub mod o1_runtime_authority;
pub mod o1_token_keyring;
pub mod ozma_log;
pub mod ozmafs;
pub mod ozmafs_checkpoint_target;
pub mod ozmafs_collaboration;
pub mod ozmafs_http;
pub mod ozmafs_index;
pub mod ozmafs_remote_origin;
pub mod ozmafs_residency;
pub mod ozmapack_ab;
#[path = "model/placement_model.rs"]
pub mod placement_model;
pub mod platform_update_authority;
pub mod portable_app;
mod pqc_tls;
pub mod private_settings;
pub mod provider_effect_gate;
pub mod provider_grant;
pub mod qemu_guest_manager;
pub mod qemu_workload_backend;
pub mod relationship_continuity;
#[path = "model/resource_graph_lease.rs"]
pub mod resource_graph_lease;
pub mod resource_observation;
pub mod runtime_app_host;
pub mod sdk_discovery_admission;
pub mod seat_devices;
pub mod seat_handoff;
pub mod seed;
pub mod slot_stager;
#[cfg(feature = "sqlite-provider")]
pub mod sqlite_item_store;
#[path = "model/status_authorization_model.rs"]
pub mod status_authorization_model;
pub mod status_broker;
pub mod status_profile;
#[path = "model/status_wire_model.rs"]
pub mod status_wire_model;
pub mod storage_io_rates;
pub mod storage_reachability;
pub mod tpm_nv_boot_authority;
pub mod trusted_launcher;
pub mod update_transaction;
pub mod workload;
pub mod workload_service;
pub mod workspace_graph;

#[cfg(test)]
mod mapping_tls_carrier_tests;

#[cfg(test)]
pub(crate) mod test_support {
    use std::thread;
    use std::time::{Duration, Instant};

    /// Retry a test fixture's reopen briefly when a parallel test has forked
    /// while this process held an advisory lock. The forked child shares the
    /// flock open-file description until exec closes its CLOEXEC descriptor.
    /// Production open APIs remain fail-fast.
    pub(crate) fn retry_fork_inherited_lock<T, E>(
        mut open: impl FnMut() -> Result<T, E>,
        is_lock_busy: impl Fn(&E) -> bool,
    ) -> Result<T, E> {
        const RETRY_FOR: Duration = Duration::from_millis(250);
        const RETRY_EVERY: Duration = Duration::from_millis(1);

        let deadline = Instant::now() + RETRY_FOR;
        loop {
            match open() {
                Err(error) if is_lock_busy(&error) && Instant::now() < deadline => {
                    thread::sleep(RETRY_EVERY);
                }
                result => return result,
            }
        }
    }
}
