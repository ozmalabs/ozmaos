//! Provider-independent candidate filtering and ranking for a single
//! placement decision. This is advisory: it neither reserves remote capacity
//! nor proves freshness, fencing, or exclusive ownership.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const SCORE_SCALE: u128 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceVector {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub process_count: u64,
}

impl ResourceVector {
    fn valid(self) -> bool {
        self.cpu_millis > 0 && self.memory_bytes > 0 && self.process_count > 0
    }

    fn fits(self, claim: Self) -> bool {
        self.cpu_millis >= claim.cpu_millis
            && self.memory_bytes >= claim.memory_bytes
            && self.process_count >= claim.process_count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCapacity {
    pub node_id: String,
    /// Available capacity from one observation, not an exclusive reservation.
    pub available: ResourceVector,
    pub observed_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedCandidate {
    pub node_id: String,
    /// Highest post-placement utilization across the three dimensions, in ppm.
    /// Higher values are preferred to model deterministic best-fit placement.
    pub dominant_utilization_ppm: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateRejection {
    EmptyNodeId,
    DuplicateNodeId,
    InvalidCapacity,
    FutureObservation,
    StaleObservation,
    InsufficientCapacity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateDecision {
    pub ranked: Vec<RankedCandidate>,
    pub rejected: Vec<(String, CandidateRejection)>,
}

/// Rank candidates by best fit among fresh observations. Invalid or stale
/// inputs are excluded. Equal scores use node ID ordering for reproducibility.
pub fn rank_candidates(
    nodes: &[NodeCapacity],
    claim: ResourceVector,
    now_ms: u64,
    max_observation_age_ms: u64,
) -> Result<CandidateDecision, &'static str> {
    if !claim.valid() || max_observation_age_ms == 0 {
        return Err("invalid placement request");
    }

    let mut seen = BTreeSet::new();
    let mut ranked = Vec::new();
    let mut rejected = Vec::new();
    for node in nodes {
        let reason = if node.node_id.is_empty() {
            Some(CandidateRejection::EmptyNodeId)
        } else if !seen.insert(node.node_id.as_str()) {
            Some(CandidateRejection::DuplicateNodeId)
        } else if !node.available.valid() {
            Some(CandidateRejection::InvalidCapacity)
        } else if node.observed_at_ms > now_ms {
            Some(CandidateRejection::FutureObservation)
        } else if now_ms - node.observed_at_ms > max_observation_age_ms {
            Some(CandidateRejection::StaleObservation)
        } else if !node.available.fits(claim) {
            Some(CandidateRejection::InsufficientCapacity)
        } else {
            None
        };
        if let Some(reason) = reason {
            rejected.push((node.node_id.clone(), reason));
            continue;
        }

        let cpu = utilization(claim.cpu_millis, node.available.cpu_millis);
        let memory = utilization(claim.memory_bytes, node.available.memory_bytes);
        let processes = utilization(claim.process_count, node.available.process_count);
        ranked.push(RankedCandidate {
            node_id: node.node_id.clone(),
            dominant_utilization_ppm: cpu.max(memory).max(processes),
        });
    }
    ranked.sort_by(|left, right| {
        right
            .dominant_utilization_ppm
            .cmp(&left.dominant_utilization_ppm)
            .then_with(|| left.node_id.cmp(&right.node_id))
    });
    Ok(CandidateDecision { ranked, rejected })
}

fn utilization(claim: u64, available: u64) -> u32 {
    let scaled = (u128::from(claim) * SCORE_SCALE) / u128::from(available);
    scaled.min(SCORE_SCALE) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capacity(node_id: &str, available: ResourceVector, observed_at_ms: u64) -> NodeCapacity {
        NodeCapacity {
            node_id: node_id.into(),
            available,
            observed_at_ms,
        }
    }

    fn vector(cpu: u64, memory: u64, processes: u64) -> ResourceVector {
        ResourceVector {
            cpu_millis: cpu,
            memory_bytes: memory,
            process_count: processes,
        }
    }

    #[test]
    fn ranks_fresh_fitting_nodes_deterministically_by_best_fit() {
        let nodes = [
            capacity("wide", vector(4000, 4_000, 40), 90),
            capacity("fit-b", vector(2000, 2_000, 20), 100),
            capacity("fit-a", vector(2000, 2_000, 20), 100),
        ];
        let result = rank_candidates(&nodes, vector(1000, 1000, 10), 100, 25).unwrap();
        assert_eq!(
            result
                .ranked
                .iter()
                .map(|candidate| candidate.node_id.as_str())
                .collect::<Vec<_>>(),
            ["fit-a", "fit-b", "wide"]
        );
        assert_eq!(result.ranked[0].dominant_utilization_ppm, 500_000);
        assert!(result.rejected.is_empty());
    }

    #[test]
    fn rejects_stale_future_invalid_and_insufficient_observations() {
        let nodes = [
            capacity("stale", vector(2000, 2000, 20), 1),
            capacity("future", vector(2000, 2000, 20), 101),
            capacity("invalid", vector(2000, 0, 20), 100),
            capacity("small", vector(999, 2000, 20), 100),
        ];
        let result = rank_candidates(&nodes, vector(1000, 1000, 10), 100, 25).unwrap();
        assert!(result.ranked.is_empty());
        assert_eq!(
            result.rejected,
            [
                ("stale".into(), CandidateRejection::StaleObservation),
                ("future".into(), CandidateRejection::FutureObservation),
                ("invalid".into(), CandidateRejection::InvalidCapacity),
                ("small".into(), CandidateRejection::InsufficientCapacity),
            ]
        );
    }

    #[test]
    fn invalid_claims_and_duplicate_node_ids_fail_closed() {
        assert_eq!(
            rank_candidates(&[], vector(0, 1, 1), 0, 1),
            Err("invalid placement request")
        );
        let nodes = [
            capacity("node", vector(2000, 2000, 20), 10),
            capacity("node", vector(2000, 2000, 20), 10),
        ];
        let result = rank_candidates(&nodes, vector(1000, 1000, 10), 10, 1).unwrap();
        assert_eq!(result.ranked.len(), 1);
        assert_eq!(
            result.rejected,
            [("node".into(), CandidateRejection::DuplicateNodeId)]
        );
    }

    #[test]
    fn exact_fit_is_eligible_and_max_age_boundary_is_inclusive() {
        let nodes = [capacity("exact", vector(100, 200, 3), 90)];
        let result = rank_candidates(&nodes, vector(100, 200, 3), 100, 10).unwrap();
        assert_eq!(result.ranked[0].dominant_utilization_ppm, 1_000_000);
        assert_eq!(result.rejected, []);
    }
}
