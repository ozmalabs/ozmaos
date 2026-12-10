//! Platform-neutral `flags-v1` status payload codec.
//!
//! This is a payload codec only. It does not define a transport envelope,
//! mapping digest, session binding, subscription generation, or authorization.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndicatorFlags {
    pub online: bool,
    pub muted: bool,
    pub charging: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    InvalidLength,
    ReservedBitsSet,
}

impl IndicatorFlags {
    /// Encode as exactly one `flags-v1` byte: online=bit0, muted=bit1,
    /// charging=bit2. Bits 3–7 are reserved and emitted as zero.
    pub const fn encode(self) -> u8 {
        (self.online as u8) | ((self.muted as u8) << 1) | ((self.charging as u8) << 2)
    }

    /// Decode exactly one byte. Values 0x08 through 0xff are rejected because
    /// reserved bits must remain zero.
    pub fn decode(payload: &[u8]) -> Result<Self, DecodeError> {
        let [byte] = payload else {
            return Err(DecodeError::InvalidLength);
        };
        if byte & 0xf8 != 0 {
            return Err(DecodeError::ReservedBitsSet);
        }
        Ok(Self {
            online: byte & 0x01 != 0,
            muted: byte & 0x02 != 0,
            charging: byte & 0x04 != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_eight_flag_tuples_round_trip_and_match_wire_values() {
        for value in 0u8..=7 {
            let flags = IndicatorFlags {
                online: value & 1 != 0,
                muted: value & 2 != 0,
                charging: value & 4 != 0,
            };
            assert_eq!(flags.encode(), value);
            assert_eq!(IndicatorFlags::decode(&[value]), Ok(flags));
        }
        assert_eq!(
            IndicatorFlags {
                online: true,
                muted: false,
                charging: true,
            }
            .encode(),
            0x05
        );
    }

    #[test]
    fn rejects_all_248_reserved_bit_values() {
        for value in 0x08u8..=u8::MAX {
            assert_eq!(
                IndicatorFlags::decode(&[value]),
                Err(DecodeError::ReservedBitsSet),
                "unexpected decode for {value:#04x}"
            );
        }
    }

    #[test]
    fn requires_exactly_one_payload_byte() {
        assert_eq!(IndicatorFlags::decode(&[]), Err(DecodeError::InvalidLength));
        assert_eq!(
            IndicatorFlags::decode(&[0x05, 0x00]),
            Err(DecodeError::InvalidLength)
        );
    }

    #[test]
    fn shared_golden_vector_pins_flags_and_snapshot_binding() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../sdk/c-abi/contracts/wire-vectors-v1.json"
        ))
        .unwrap();
        let status = &vectors["status_flags_v1"];
        assert_eq!(status["profile"], "org.ozma.indicators/1");
        assert_eq!(status["generation"], 4);
        assert_eq!(status["sequence"], 9);
        assert_eq!(status["captured_at_ms"], 900);
        let flags = u8::from_str_radix(status["payload_hex"].as_str().unwrap(), 16).unwrap();
        assert_eq!(
            IndicatorFlags::decode(&[flags]),
            Ok(IndicatorFlags {
                online: true,
                muted: false,
                charging: true,
            })
        );
        let invalid =
            u8::from_str_radix(status["invalid_reserved_hex"].as_str().unwrap(), 16).unwrap();
        assert_eq!(
            IndicatorFlags::decode(&[invalid]),
            Err(DecodeError::ReservedBitsSet)
        );
    }
}
