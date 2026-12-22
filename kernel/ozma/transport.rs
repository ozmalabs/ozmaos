// SPDX-License-Identifier: GPL-2.0
//! Two-peer laboratory mapping. The Ethernet adapter owns AEAD and serialization.

const HEADER: usize = 80;

// One sender per direction. Disjoint nonce spaces under a fresh per-boot pair key.
fn header(
    local: u8,
    serial: u64,
    src: [u8; 2],
    dst: [u8; 2],
    nodes: &[[u8; 32]; 2],
) -> Option<[u8; HEADER]> {
    if !(1..=2).contains(&local)
        || serial == 0
        || serial >= 1 << 63
        || u16::from_be_bytes(src) != 8000 + u16::from(local)
        || u16::from_be_bytes(dst) != 8003 - u16::from(local)
    {
        return None;
    }
    let mut h = [0; HEADER];
    h[..4].copy_from_slice(b"OZD1");
    h[4..36].copy_from_slice(&nodes[usize::from(local - 1)]);
    h[36..68].copy_from_slice(&nodes[usize::from(2 - local)]);
    h[68..70].copy_from_slice(&src);
    h[70..72].copy_from_slice(&dst);
    h[72..].copy_from_slice(&(serial | (u64::from(local - 1) << 63)).to_be_bytes());
    Some(h)
}

/// # Safety
/// `out` must point to a writable 80-byte header.
/// `nodes` references both immutable node identities in role order.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ozma_encode(
    out: *mut [u8; HEADER],
    local: u8,
    serial: u64,
    src: u16,
    dst: u16,
    nodes: *const [[u8; 32]; 2],
) -> bool {
    // SAFETY: the module owns this pair for the entire attachment lifetime.
    if let Some(h) = header(
        local,
        serial,
        src.to_ne_bytes(),
        dst.to_ne_bytes(),
        unsafe { &*nodes },
    ) {
        // SAFETY: the caller provides a dedicated header in the outgoing skb.
        unsafe { out.write(h) };
        return true;
    }
    false
}

/// # Safety
/// `input` must reference a complete, authenticated 80-byte header.
/// Return zero on invalid identity, direction, service or stale sequence.
#[unsafe(no_mangle)]
/// `nodes` references both immutable node identities in role order.
pub unsafe extern "C" fn ozma_accept(
    input: *const [u8; HEADER],
    peer: u8,
    last: u64,
    nodes: *const [[u8; 32]; 2],
) -> u64 {
    // SAFETY: caller checked packet length and authenticated associated data.
    let h = unsafe { &*input };
    let mut nonce = [0; 8];
    nonce.copy_from_slice(&h[72..]);
    let serial = u64::from_be_bytes(nonce) & (u64::MAX >> 1);
    // SAFETY: the module owns this pair until the receive worker stops.
    let nodes = unsafe { &*nodes };
    if serial > last
        && header(peer, serial, [h[68], h[69]], [h[70], h[71]], nodes).as_ref() == Some(h)
    {
        serial
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direction_and_replay() {
        let nodes = [[9; 32], [18; 32]];
        for id in [1, 2] {
            let mut h = header(
                id,
                9,
                (8000 + u16::from(id)).to_be_bytes(),
                (8003 - u16::from(id)).to_be_bytes(),
                &nodes,
            )
            .unwrap();
            let check = |x: &[u8; HEADER], p, n| unsafe { ozma_accept(x, p, n, &nodes) };
            assert_eq!(check(&h, id, 8), 9);
            assert_eq!(check(&h, id, 9), 0);
            assert_eq!(check(&h, 3 - id, 0), 0);
            h[72] ^= 128;
            assert_eq!(check(&h, id, 0), 0);
        }
        assert!(header(
            1,
            1 << 63,
            8001u16.to_be_bytes(),
            8002u16.to_be_bytes(),
            &nodes
        )
        .is_none());
        assert!(header(1, 1, [1; 2], [1; 2], &nodes).is_none());
    }
}
