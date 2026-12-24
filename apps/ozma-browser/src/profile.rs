//! Headless diagnostics for the single reviewed operation in engine.rs.
use super::{check_parity, verify, Minute, Script, REVIEWED_SHA256, START_JS};
use std::{hint::black_box, time::Instant};

const BATCHES: usize = 8;
const BATCH_SIZE: usize = 4 * 1440;
const ITERATIONS: usize = BATCHES * BATCH_SIZE;

fn native(minute: &Minute) -> Result<String, String> {
    Ok(minute.native().to_owned())
}

// Include owned UTF-8 conversion, consumption and drop on both paths.
fn batch(mut call: impl FnMut(&Minute) -> Result<String, String>) -> Result<u64, String> {
    let mut hash = 0xcbf29ce484222325_u64;
    for i in 0..BATCH_SIZE {
        let minute = Minute::new(black_box((i % 1440) as u16))?;
        let text = black_box(call(&minute)?);
        for &byte in text.as_bytes() {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
        }
    }
    Ok(black_box(hash))
}

fn timed(
    call: impl FnMut(&Minute) -> Result<String, String>,
    expected: u64,
) -> Result<u128, String> {
    let start = Instant::now();
    let actual = batch(call)?;
    let ns = start.elapsed().as_nanos();
    if actual != expected {
        return Err("greeting batch checksum mismatch".into());
    }
    Ok(ns)
}

fn pss_kib() -> Option<u64> {
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").ok()?;
    let field = rollup.lines().find_map(|line| line.strip_prefix("Pss:"))?;
    field.trim().strip_suffix(" kB")?.trim().parse().ok()
}

#[derive(Default)]
struct Attribution {
    handles: usize,
    bytes: usize,
    before: Option<u64>,
    after: Option<u64>,
}

fn attribute(script: Option<&Script>, expected: u64) -> Result<Attribution, String> {
    let mut stats = Attribution {
        before: pss_kib(),
        ..Default::default()
    };
    for _ in 0..BATCHES {
        let checksum = batch(|minute| {
            let text = match script {
                Some(js) => js.call_observed(minute, || stats.handles += 1)?,
                None => native(minute)?,
            };
            stats.bytes += text.len();
            Ok(text)
        })?;
        if checksum != expected {
            return Err("attribution checksum mismatch".into());
        }
    }
    stats.after = pss_kib();
    Ok(stats)
}

fn arm_json(times: &[u128], checksum: u64, stats: Attribution) -> String {
    let number = |value: Option<u64>| value.map_or_else(|| "null".to_owned(), |n| n.to_string());
    format!(
        r#"{{"batch_ns":{times:?},"batch_checksum_fnv1a64":"{checksum:016x}","attribution":{{"jsc_value_handles":{},"output_bytes":{},"process_pss_kib_before":{},"process_pss_kib_after":{}}}}}"#,
        stats.handles,
        stats.bytes,
        number(stats.before),
        number(stats.after)
    )
}

pub fn profile() -> Result<String, String> {
    verify(START_JS)?;
    let script = Script::compile(START_JS)?;
    check_parity(&script)?;
    let js = |minute: &Minute| script.call(minute);
    let expected = batch(native)?;
    if batch(js)? != expected {
        return Err("warmup checksum mismatch".into());
    }

    let mut jsc = [0; BATCHES];
    let mut rust = [0; BATCHES];
    for i in 0..BATCHES {
        if i % 2 == 0 {
            jsc[i] = timed(js, expected)?;
            rust[i] = timed(native, expected)?;
        } else {
            rust[i] = timed(native, expected)?;
            jsc[i] = timed(js, expected)?;
        }
    }

    // Keep the context alive in both passes. Serialize only after both snapshots.
    let js_stats = attribute(Some(&script), expected)?;
    let rust_stats = attribute(None, expected)?;
    Ok(format!(
        r#"{{"source_sha256":"{REVIEWED_SHA256}","parity_minutes":1440,"iterations":{ITERATIONS},"warmup_iterations":{BATCH_SIZE},"batch_iterations":{BATCH_SIZE},"order":"alternating_jsc_first","attribution_iterations":{ITERATIONS},"scope":"Separate untimed passes (JSC then Rust). Owned call handles and UTF-8 payload bytes are proxies; PSS covers the shared process. No JS heap or allocation counts.","jsc":{},"rust":{}}}"#,
        arm_json(&jsc, expected, js_stats),
        arm_json(&rust, expected, rust_stats)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_workload() {
        let report = profile().unwrap();
        let bytes = ITERATIONS * 12 + ITERATIONS / 1440 * 360 * 2;
        assert_eq!(
            report
                .matches(&format!("\"output_bytes\":{bytes},"))
                .count(),
            2
        );
        let (js, rust) = report.split_once("\"rust\":").unwrap();
        assert!(js.contains(&format!("\"jsc_value_handles\":{},", ITERATIONS * 2)));
        assert!(rust.contains("\"jsc_value_handles\":0,"));
        assert!(report.contains(REVIEWED_SHA256));
        assert!(!report.contains(START_JS.trim()));
    }
}
