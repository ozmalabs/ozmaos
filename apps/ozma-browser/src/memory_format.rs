//! Browser-owned PSS diagnostic. No page context, globals or bindings are shared.
use crate::engine::MemoryScript;
use sha2::{Digest, Sha256};
use std::{hint::black_box, time::Instant};

const SOURCE: &str = include_str!("memory.js");
const SOURCE_SHA256: &str = "d589128ced457b5d645289af63209b83c3bad14398e25e2c65203acabf4a148a";
const GRAPH_SHA256: &str = "b38a54df5b8c0e14c52a68fd08f07609669e52e601d4298d16380a34d87a16dd";
const REVIEW: &[u8] = include_bytes!("../graph/memory/memory.graph");

fn verify(source: &str) -> Result<(), String> {
    if format!("{:x}", Sha256::digest(source)) != SOURCE_SHA256 {
        return Err("unreviewed memory.js".into());
    }
    Ok(())
}

pub(crate) fn verified_source() -> Result<&'static str, String> {
    verify(SOURCE)?;
    Ok(SOURCE)
}

// review.py reproduces the tree offline. Bind it to these exact source bytes.
fn reviewed(review: &[u8]) -> bool {
    review
        .strip_prefix(SOURCE_SHA256.as_bytes())
        .and_then(|s| s.strip_prefix(b"\n"))
        .is_some_and(|tree| format!("{:x}", Sha256::digest(tree)) == GRAPH_SHA256)
}

fn checked(kib: u64) -> Result<u32, String> {
    kib.try_into()
        .map_err(|_| "PSS outside 0..=4294967295 KiB".into())
}

fn rust(kib: u32) -> String {
    // Half up. Even the largest numerator is below 2^36 and exactly
    // representable by JSC, as is the quotient by a power of two.
    let tenths = (u64::from(kib) * 10 + 512) / 1024;
    format!("{}.{} MiB", tenths / 10, tenths % 10)
}

fn dispatch(
    kib: u64,
    native: bool,
    review: &[u8],
    js: impl FnOnce(u32) -> Result<String, String>,
) -> Result<String, String> {
    let kib = checked(kib)?;
    verify(SOURCE)?;
    if native && reviewed(review) {
        Ok(rust(kib))
    } else {
        js(kib)
    }
}

pub fn format_pss(kib: u64, native: bool) -> Result<String, String> {
    // The status label can change every sample. Keep its isolated JS context
    // on the owning thread and avoid creating a VM for every update.
    thread_local! {
        static SCRIPT: std::cell::OnceCell<Result<MemoryScript, String>> = const { std::cell::OnceCell::new() };
    }
    dispatch(kib, native, REVIEW, |value| {
        SCRIPT.with(|slot| match slot.get_or_init(MemoryScript::compile) {
            Ok(script) => script.call(value),
            Err(error) => Err(error.clone()),
        })
    })
}

const BATCHES: usize = 8;
const SIZE: usize = 4096;

// Every KiB residue at both ends, around the signed boundary, and a
// deterministic spread across the domain. The benchmark uses no process data.
fn inputs() -> Vec<u32> {
    (0..1024u32)
        .flat_map(|n| {
            [
                n,
                u32::MAX - n,
                (1 << 31) - 512 + n,
                n.wrapping_mul(2654435761),
            ]
        })
        .collect()
}

fn batch(values: &[u32], call: impl Fn(u32) -> Result<String, String>) -> Result<u64, String> {
    let mut checksum = 0xcbf29ce484222325u64;
    for &value in values {
        let text = black_box(call(black_box(value))?);
        for byte in text.bytes() {
            checksum = (checksum ^ u64::from(byte)).wrapping_mul(0x100000001b3);
        }
    }
    Ok(black_box(checksum))
}

pub fn profile() -> Result<String, String> {
    verify(SOURCE)?;
    if !reviewed(REVIEW) {
        return Err("native memory formatter lacks structural review".into());
    }
    let start = Instant::now();
    let script = MemoryScript::compile()?;
    let setup_ns = start.elapsed().as_nanos();
    let values = inputs();
    let js = |value| script.call(value);
    let native = |value| Ok(rust(value));
    for &value in &values {
        if js(value)? != rust(value) {
            return Err("memory formatter parity failure".into());
        }
    }
    let expected = batch(&values, native)?;
    if batch(&values, js)? != expected {
        return Err("memory formatter warmup mismatch".into());
    }
    let mut jsc = [0; BATCHES];
    let mut rust_ns = [0; BATCHES];
    for i in 0..BATCHES {
        let js_first = i % 2 == 0;
        for use_js in [js_first, !js_first] {
            let start = Instant::now();
            let actual = if use_js {
                batch(&values, js)?
            } else {
                batch(&values, native)?
            };
            let elapsed = start.elapsed().as_nanos();
            if actual != expected {
                return Err("memory formatter batch mismatch".into());
            }
            if use_js {
                jsc[i] = elapsed;
            } else {
                rust_ns[i] = elapsed;
            }
        }
    }
    Ok(format!(
        r#"{{"source_sha256":"{SOURCE_SHA256}","checks":{{"graph_sha256":"{GRAPH_SHA256}","parity_cases":{},"batch_checksum_fnv1a64":"{expected:016x}"}},"batches":{BATCHES},"batch_iterations":{SIZE},"warmup_iterations":{SIZE},"order":"alternating_jsc_first","timing":{{"jsc_setup_ns":{setup_ns},"jsc_batch_ns":{jsc:?},"rust_batch_ns":{rust_ns:?}}},"limitations":"Synthetic KiB inputs; sampled parity. Setup includes source verification and context creation. Warm calls include output ownership, checksum and drop; JSC includes the number/string bridge and two owned value handles per call. No isolated JS execution cost, browser performance or memory savings measured."}}"#,
        values.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries() {
        for native in [false, true] {
            for (kib, expected) in [
                (0, "0.0 MiB"),
                (51, "0.0 MiB"),
                (52, "0.1 MiB"),
                (255, "0.2 MiB"),
                (256, "0.3 MiB"),
                (768, "0.8 MiB"),
                (973, "1.0 MiB"),
                (200500, "195.8 MiB"),
                (u32::MAX.into(), "4194304.0 MiB"),
            ] {
                assert_eq!(format_pss(kib, native).unwrap(), expected);
            }
            for bad in [1 << 32, u64::MAX] {
                assert!(
                    dispatch(bad, native, REVIEW, |_| panic!("invalid input dispatched")).is_err()
                );
            }
        }
    }

    #[test]
    fn gates_and_failure_propagation() {
        assert!(verify(&format!("{SOURCE} ")).is_err());
        assert!(verify(&SOURCE.replace("512", "511")).is_err());
        assert!(reviewed(REVIEW));
        for review in [&[][..], &REVIEW[1..], &REVIEW[..REVIEW.len() - 1]] {
            assert_eq!(
                dispatch(256, true, review, |_| Err("JS failed".into())),
                Err("JS failed".into())
            );
        }
        assert_eq!(
            dispatch(256, true, REVIEW, |_| panic!("unexpected JS")).unwrap(),
            "0.3 MiB"
        );
        assert!(dispatch(256, false, REVIEW, |_| Err("JS failed".into())).is_err());
    }

    #[test]
    fn differential_batches() {
        assert_eq!(inputs().len(), SIZE);
        let report = profile().unwrap();
        assert!(report.contains(SOURCE_SHA256));
        assert!(!report.contains("formatPss"));
    }
}
