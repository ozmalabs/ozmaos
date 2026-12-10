//! Synthetic `flags-v1` codec and `indicator-snapshot-v1` acceptance model.
//!
//! This file covers codec/model semantics only. It does not define or bind a
//! mapping descriptor, SDK profile, channel, session, digest, or bootstrap
//! negotiation, and does not qualify the full 1A gate.

use serde::{Deserialize, Serialize};

const ONLINE: u8 = 1 << 0;
const MUTED: u8 = 1 << 1;
const CHARGING: u8 = 1 << 2;
const DEFINED_MASK: u8 = ONLINE | MUTED | CHARGING;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagsV1 {
    pub online: bool,
    pub muted: bool,
    pub charging: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodecError {
    ReservedBitsSet,
}

impl FlagsV1 {
    pub fn encode(self) -> u8 {
        (u8::from(self.online) * ONLINE)
            | (u8::from(self.muted) * MUTED)
            | (u8::from(self.charging) * CHARGING)
    }

    pub fn decode(byte: u8) -> Result<Self, CodecError> {
        if byte & !DEFINED_MASK != 0 {
            return Err(CodecError::ReservedBitsSet);
        }
        Ok(Self {
            online: byte & ONLINE != 0,
            muted: byte & MUTED != 0,
            charging: byte & CHARGING != 0,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPacket {
    pub generation: u64,
    pub sequence: u64,
    pub payload: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    StaleGeneration,
    StaleSequence,
    ConflictingDuplicate,
    InvalidPayload(CodecError),
    GenerationNotAdvanced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacketResult {
    Accepted(FlagsV1),
    DuplicateIdempotent,
    Rejected(RejectReason),
}

/// Tracks latest-state snapshots for one explicitly selected subscription
/// generation. It is not a transport or authorization implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndicatorSnapshotModel {
    generation: u64,
    latest_sequence: u64,
    latest_payload: u8,
    visible: FlagsV1,
}

impl IndicatorSnapshotModel {
    /// Begin with an explicit full snapshot. The caller must supply a valid
    /// payload; malformed bytes do not establish a generation.
    pub fn from_full_snapshot(packet: SnapshotPacket) -> Result<Self, RejectReason> {
        let visible = FlagsV1::decode(packet.payload).map_err(RejectReason::InvalidPayload)?;
        Ok(Self {
            generation: packet.generation,
            latest_sequence: packet.sequence,
            latest_payload: packet.payload,
            visible,
        })
    }

    /// Start a newer generation only from an explicit full snapshot. A
    /// generation reset is not inferred from an ordinary packet.
    pub fn begin_generation(&mut self, packet: SnapshotPacket) -> Result<(), RejectReason> {
        if packet.generation <= self.generation {
            return Err(RejectReason::GenerationNotAdvanced);
        }
        let visible = FlagsV1::decode(packet.payload).map_err(RejectReason::InvalidPayload)?;
        self.generation = packet.generation;
        self.latest_sequence = packet.sequence;
        self.latest_payload = packet.payload;
        self.visible = visible;
        Ok(())
    }

    pub fn receive(&mut self, packet: SnapshotPacket) -> PacketResult {
        if packet.generation != self.generation {
            return PacketResult::Rejected(RejectReason::StaleGeneration);
        }
        if packet.sequence < self.latest_sequence {
            return PacketResult::Rejected(RejectReason::StaleSequence);
        }
        if packet.sequence == self.latest_sequence {
            return if packet.payload == self.latest_payload {
                PacketResult::DuplicateIdempotent
            } else {
                PacketResult::Rejected(RejectReason::ConflictingDuplicate)
            };
        }
        let visible = match FlagsV1::decode(packet.payload) {
            Ok(visible) => visible,
            Err(error) => return PacketResult::Rejected(RejectReason::InvalidPayload(error)),
        };
        self.latest_sequence = packet.sequence;
        self.latest_payload = packet.payload;
        self.visible = visible;
        PacketResult::Accepted(visible)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn latest_sequence(&self) -> u64 {
        self.latest_sequence
    }

    pub fn visible(&self) -> FlagsV1 {
        self.visible
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_fixture_encodes_online_and_charging_as_05() {
        let flags = FlagsV1 {
            online: true,
            muted: false,
            charging: true,
        };
        assert_eq!(flags.encode(), 0x05);
        assert_eq!(FlagsV1::decode(0x05), Ok(flags));
    }

    #[test]
    fn all_256_octets_partition_and_valid_reference_values_round_trip() {
        for byte in 0..=u8::MAX {
            let result = FlagsV1::decode(byte);
            if byte <= 0x07 {
                let reference = result.expect("all defined flag combinations must decode");
                assert_eq!(reference.encode(), byte, "packed 0x{byte:02x}");
                assert_eq!(
                    FlagsV1::decode(reference.encode()),
                    Ok(reference),
                    "reference round trip for 0x{byte:02x}"
                );
                assert_eq!(
                    reference,
                    FlagsV1 {
                        online: byte & ONLINE != 0,
                        muted: byte & MUTED != 0,
                        charging: byte & CHARGING != 0,
                    }
                );
            } else {
                assert_eq!(
                    result,
                    Err(CodecError::ReservedBitsSet),
                    "reserved flags byte 0x{byte:02x} must be rejected"
                );
            }
        }
    }

    #[test]
    fn snapshot_schedule_accepts_latest_deduplicates_and_drops_stale() {
        let mut model = IndicatorSnapshotModel::from_full_snapshot(SnapshotPacket {
            generation: 1,
            sequence: 7,
            payload: 0x01,
        })
        .unwrap();
        assert_eq!(
            model.receive(SnapshotPacket {
                generation: 1,
                sequence: 9,
                payload: 0x05,
            }),
            PacketResult::Accepted(FlagsV1::decode(0x05).expect("fixture payload is valid"))
        );
        assert_eq!(
            model.receive(SnapshotPacket {
                generation: 1,
                sequence: 9,
                payload: 0x05,
            }),
            PacketResult::DuplicateIdempotent
        );
        assert_eq!(
            model.receive(SnapshotPacket {
                generation: 1,
                sequence: 8,
                payload: 0x02,
            }),
            PacketResult::Rejected(RejectReason::StaleSequence)
        );
        assert_eq!(
            model.receive(SnapshotPacket {
                generation: 0,
                sequence: 99,
                payload: 0x03,
            }),
            PacketResult::Rejected(RejectReason::StaleGeneration)
        );
        assert_eq!(model.visible().encode(), 0x05);
    }

    #[test]
    fn newer_generation_requires_explicit_full_snapshot_and_resets_sequence() {
        let mut model = IndicatorSnapshotModel::from_full_snapshot(SnapshotPacket {
            generation: 1,
            sequence: 9,
            payload: 0x05,
        })
        .unwrap();
        assert_eq!(
            model.receive(SnapshotPacket {
                generation: 2,
                sequence: 10,
                payload: 0x01,
            }),
            PacketResult::Rejected(RejectReason::StaleGeneration)
        );
        assert_eq!(
            model.begin_generation(SnapshotPacket {
                generation: 2,
                sequence: 1,
                payload: 0x02,
            }),
            Ok(())
        );
        assert_eq!(model.generation(), 2);
        assert_eq!(model.latest_sequence(), 1);
        assert_eq!(model.visible().encode(), 0x02);
        assert_eq!(
            model.begin_generation(SnapshotPacket {
                generation: 2,
                sequence: 2,
                payload: 0x05,
            }),
            Err(RejectReason::GenerationNotAdvanced)
        );
    }

    #[test]
    fn conflicting_duplicate_and_invalid_packet_do_not_change_visible_state() {
        let mut model = IndicatorSnapshotModel::from_full_snapshot(SnapshotPacket {
            generation: 1,
            sequence: 7,
            payload: 0x01,
        })
        .unwrap();
        assert_eq!(
            model.receive(SnapshotPacket {
                generation: 1,
                sequence: 7,
                payload: 0x02,
            }),
            PacketResult::Rejected(RejectReason::ConflictingDuplicate)
        );
        assert_eq!(
            model.receive(SnapshotPacket {
                generation: 1,
                sequence: 8,
                payload: 0x08,
            }),
            PacketResult::Rejected(RejectReason::InvalidPayload(CodecError::ReservedBitsSet))
        );
        assert_eq!(model.latest_sequence(), 7);
        assert_eq!(model.visible().encode(), 0x01);
    }

    #[test]
    fn invalid_full_snapshot_does_not_advance_subscription_generation() {
        let mut model = IndicatorSnapshotModel::from_full_snapshot(SnapshotPacket {
            generation: 4,
            sequence: 9,
            payload: 0x05,
        })
        .unwrap();

        assert_eq!(
            model.begin_generation(SnapshotPacket {
                generation: 5,
                sequence: 1,
                payload: 0x08,
            }),
            Err(RejectReason::InvalidPayload(CodecError::ReservedBitsSet))
        );
        assert_eq!(model.generation(), 4);
        assert_eq!(model.latest_sequence(), 9);
        assert_eq!(model.visible().encode(), 0x05);

        // A corrected full snapshot for that generation can still establish
        // the reset sequence; the rejected attempt did not consume it.
        assert_eq!(
            model.begin_generation(SnapshotPacket {
                generation: 5,
                sequence: 1,
                payload: 0x02,
            }),
            Ok(())
        );
        assert_eq!(model.generation(), 5);
        assert_eq!(model.latest_sequence(), 1);
        assert_eq!(model.visible().encode(), 0x02);
    }
}
