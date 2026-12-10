//! Bounded per-device rates derived from two fresh `/proc/diskstats` snapshots.
//!
//! This module performs no I/O. Rates are host-device measurements only; they
//! are not attributed to a filesystem, workload, or admission decision.

use std::collections::BTreeMap;

use crate::linux_storage_discovery::{
    BlockDevice, DiskIoCounters, EvidenceSource, LinuxStorageSnapshot, UnknownReason,
};

pub const MAX_RATE_INTERVAL_MS: u64 = 300_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IoRateUnknownReason {
    InvalidTimestamp,
    StaleSample,
    ZeroInterval,
    IntervalTooLong,
    IdentityMismatch,
    CounterUnavailable(UnknownReason),
    CounterReset,
    Overflow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceIoRates {
    /// Stable kernel device identity, when present in the current snapshot.
    pub major_minor: Option<String>,
    pub elapsed_ms: Option<u64>,
    /// Thousandths of an operation per second, rounded down.
    pub read_iops_milli: Option<u64>,
    /// Thousandths of an operation per second, rounded down.
    pub write_iops_milli: Option<u64>,
    pub read_bytes_per_second: Option<u64>,
    pub write_bytes_per_second: Option<u64>,
    pub unknown_reason: Option<IoRateUnknownReason>,
}

/// Derive interval rates for current devices by joining the snapshots on
/// major:minor. Both snapshots must be fresh at `now_unix_ms`, and the
/// interval must be positive and at most [`MAX_RATE_INTERVAL_MS`].
pub fn derive_device_io_rates(
    previous: &LinuxStorageSnapshot,
    current: &LinuxStorageSnapshot,
    now_unix_ms: u64,
) -> Vec<DeviceIoRates> {
    let global_error = validate_interval(previous, current, now_unix_ms).err();
    let previous_index = index_devices(previous);
    let current_index = index_devices(current);
    current
        .devices
        .iter()
        .map(|device| {
            let id = device.major_minor.value.clone();
            let base = DeviceIoRates {
                major_minor: id.clone(),
                elapsed_ms: current
                    .generated_at_unix_ms
                    .checked_sub(previous.generated_at_unix_ms),
                read_iops_milli: None,
                write_iops_milli: None,
                read_bytes_per_second: None,
                write_bytes_per_second: None,
                unknown_reason: None,
            };
            if let Some(error) = &global_error {
                return unknown(base, error.clone());
            }
            let Some(id) = id.filter(|id| valid_major_minor(id)) else {
                return unknown(base, IoRateUnknownReason::IdentityMismatch);
            };
            if previous_index.duplicates.contains(&id) || current_index.duplicates.contains(&id) {
                return unknown(base, IoRateUnknownReason::IdentityMismatch);
            }
            let Some(previous_device) = previous_index.devices.get(&id) else {
                return unknown(base, IoRateUnknownReason::IdentityMismatch);
            };
            let previous_counters = match counters_from(previous_device, previous, now_unix_ms) {
                Ok(counters) => counters,
                Err(reason) => return unknown(base, reason),
            };
            let current_counters = match counters_from(device, current, now_unix_ms) {
                Ok(counters) => counters,
                Err(reason) => return unknown(base, reason),
            };
            let elapsed_ms = base.elapsed_ms.expect("validated interval");
            match calculate(previous_counters, current_counters, elapsed_ms) {
                Ok((read_iops_milli, write_iops_milli, read_bps, write_bps)) => DeviceIoRates {
                    elapsed_ms: Some(elapsed_ms),
                    read_iops_milli: Some(read_iops_milli),
                    write_iops_milli: Some(write_iops_milli),
                    read_bytes_per_second: Some(read_bps),
                    write_bytes_per_second: Some(write_bps),
                    ..base
                },
                Err(reason) => unknown(base, reason),
            }
        })
        .collect()
}

fn unknown(mut result: DeviceIoRates, reason: IoRateUnknownReason) -> DeviceIoRates {
    result.unknown_reason = Some(reason);
    result
}

fn counters_from<'a>(
    device: &'a BlockDevice,
    snapshot: &LinuxStorageSnapshot,
    now: u64,
) -> Result<&'a DiskIoCounters, IoRateUnknownReason> {
    let observation = &device.io_counters;
    if observation.source != EvidenceSource::Procfs
        || observation.observed_at_unix_ms != snapshot.generated_at_unix_ms
    {
        return Err(IoRateUnknownReason::CounterUnavailable(
            UnknownReason::Invalid,
        ));
    }
    if observation.fresh_until_unix_ms < now {
        return Err(IoRateUnknownReason::StaleSample);
    }
    observation.value.as_ref().ok_or_else(|| {
        IoRateUnknownReason::CounterUnavailable(
            observation
                .unknown_reason
                .clone()
                .unwrap_or(UnknownReason::Invalid),
        )
    })
}

fn validate_interval(
    previous: &LinuxStorageSnapshot,
    current: &LinuxStorageSnapshot,
    now: u64,
) -> Result<u64, IoRateUnknownReason> {
    if now == 0
        || previous.generated_at_unix_ms == 0
        || current.generated_at_unix_ms == 0
        || previous.freshness_ms == 0
        || current.freshness_ms == 0
        || previous.generated_at_unix_ms > now
        || current.generated_at_unix_ms > now
    {
        return Err(IoRateUnknownReason::InvalidTimestamp);
    }
    for snapshot in [previous, current] {
        let fresh_until = snapshot
            .generated_at_unix_ms
            .checked_add(snapshot.freshness_ms)
            .ok_or(IoRateUnknownReason::Overflow)?;
        if now > fresh_until {
            return Err(IoRateUnknownReason::StaleSample);
        }
    }
    let elapsed = current
        .generated_at_unix_ms
        .checked_sub(previous.generated_at_unix_ms)
        .ok_or(IoRateUnknownReason::InvalidTimestamp)?;
    if elapsed == 0 {
        return Err(IoRateUnknownReason::ZeroInterval);
    }
    if elapsed > MAX_RATE_INTERVAL_MS {
        return Err(IoRateUnknownReason::IntervalTooLong);
    }
    Ok(elapsed)
}

struct DeviceIndex<'a> {
    devices: BTreeMap<String, &'a crate::linux_storage_discovery::BlockDevice>,
    duplicates: std::collections::BTreeSet<String>,
}

fn index_devices(snapshot: &LinuxStorageSnapshot) -> DeviceIndex<'_> {
    let mut devices = BTreeMap::new();
    let mut duplicates = std::collections::BTreeSet::new();
    for device in &snapshot.devices {
        if let Some(id) = &device.major_minor.value {
            if devices.insert(id.clone(), device).is_some() {
                duplicates.insert(id.clone());
            }
        }
    }
    DeviceIndex {
        devices,
        duplicates,
    }
}

fn valid_major_minor(id: &str) -> bool {
    let Some((major, minor)) = id.split_once(':') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|byte| byte.is_ascii_digit())
        && minor.bytes().all(|byte| byte.is_ascii_digit())
}

fn calculate(
    previous: &DiskIoCounters,
    current: &DiskIoCounters,
    elapsed_ms: u64,
) -> Result<(u64, u64, u64, u64), IoRateUnknownReason> {
    // Every cumulative field participates in reset detection, even though the
    // public rate set below only derives operations and sectors per second.
    // `ios_in_progress` is a gauge and can legitimately move in either
    // direction between snapshots.
    current
        .reads_merged
        .checked_sub(previous.reads_merged)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    current
        .milliseconds_reading
        .checked_sub(previous.milliseconds_reading)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    current
        .writes_merged
        .checked_sub(previous.writes_merged)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    current
        .milliseconds_writing
        .checked_sub(previous.milliseconds_writing)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    current
        .milliseconds_doing_io
        .checked_sub(previous.milliseconds_doing_io)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    current
        .weighted_milliseconds_doing_io
        .checked_sub(previous.weighted_milliseconds_doing_io)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    let read_delta = current
        .reads_completed
        .checked_sub(previous.reads_completed)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    let write_delta = current
        .writes_completed
        .checked_sub(previous.writes_completed)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    let read_sectors = current
        .sectors_read_512
        .checked_sub(previous.sectors_read_512)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    let write_sectors = current
        .sectors_written_512
        .checked_sub(previous.sectors_written_512)
        .ok_or(IoRateUnknownReason::CounterReset)?;
    let scale = |delta: u64, multiplier: u128| {
        (delta as u128)
            .checked_mul(multiplier)
            .ok_or(IoRateUnknownReason::Overflow)?
            .checked_div(elapsed_ms as u128)
            .ok_or(IoRateUnknownReason::Overflow)
            .and_then(|value| u64::try_from(value).map_err(|_| IoRateUnknownReason::Overflow))
    };
    let read_iops_milli = scale(read_delta, 1_000_000)?;
    let write_iops_milli = scale(write_delta, 1_000_000)?;
    let read_bps = scale(read_sectors, 512_000)?;
    let write_bps = scale(write_sectors, 512_000)?;
    Ok((read_iops_milli, write_iops_milli, read_bps, write_bps))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_storage_discovery::{discover_linux_storage, FilesystemCapacity};
    use std::collections::BTreeMap;
    use std::path::Path;

    fn snapshot(at: u64, freshness: u64) -> LinuxStorageSnapshot {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/storage");
        discover_linux_storage(
            &root.join("sys"),
            &root.join("proc"),
            &BTreeMap::<String, FilesystemCapacity>::new(),
            at,
            freshness,
        )
        .unwrap()
    }

    fn dm_mut(snapshot: &mut LinuxStorageSnapshot) -> &mut BlockDevice {
        snapshot
            .devices
            .iter_mut()
            .find(|device| device.name == "dm-0")
            .unwrap()
    }

    fn set_counters(snapshot: &mut LinuxStorageSnapshot, counters: DiskIoCounters) {
        let io = &mut dm_mut(snapshot).io_counters;
        io.value = Some(counters);
        io.unknown_reason = None;
        io.source = EvidenceSource::Procfs;
    }

    fn counters(reads: u64, read_sectors: u64, writes: u64, write_sectors: u64) -> DiskIoCounters {
        DiskIoCounters {
            reads_completed: reads,
            reads_merged: 0,
            sectors_read_512: read_sectors,
            milliseconds_reading: 0,
            writes_completed: writes,
            writes_merged: 0,
            sectors_written_512: write_sectors,
            milliseconds_writing: 0,
            ios_in_progress: 0,
            milliseconds_doing_io: 0,
            weighted_milliseconds_doing_io: 0,
        }
    }

    #[test]
    fn derives_device_iops_and_throughput_from_two_fresh_samples() {
        let mut previous = snapshot(1_000, 10_000);
        let mut current = snapshot(6_000, 10_000);
        set_counters(&mut previous, counters(100, 300, 50, 600));
        set_counters(&mut current, counters(110, 400, 60, 700));
        let rates = derive_device_io_rates(&previous, &current, 6_000);
        let dm = rates
            .iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:0"))
            .unwrap();
        assert_eq!(dm.elapsed_ms, Some(5_000));
        assert_eq!(dm.read_iops_milli, Some(2_000));
        assert_eq!(dm.write_iops_milli, Some(2_000));
        assert_eq!(dm.read_bytes_per_second, Some(10_240));
        assert_eq!(dm.write_bytes_per_second, Some(10_240));
        assert_eq!(dm.unknown_reason, None);
    }

    #[test]
    fn zero_activity_is_known_only_for_equal_valid_counters() {
        let previous = snapshot(1_000, 10_000);
        let current = snapshot(6_000, 10_000);
        let rate = derive_device_io_rates(&previous, &current, 6_000)
            .into_iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:0"))
            .unwrap();
        assert_eq!(rate.read_iops_milli, Some(0));
        assert_eq!(rate.write_bytes_per_second, Some(0));
    }

    #[test]
    fn rejects_resets_stale_and_unavailable_counters() {
        let mut previous = snapshot(1_000, 10_000);
        let mut current = snapshot(6_000, 10_000);
        set_counters(&mut previous, counters(10, 100, 10, 100));
        set_counters(&mut current, counters(9, 110, 11, 110));
        let reset = derive_device_io_rates(&previous, &current, 6_000)
            .into_iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:0"))
            .unwrap();
        assert_eq!(
            reset.unknown_reason,
            Some(IoRateUnknownReason::CounterReset)
        );

        let mut non_rate_previous = snapshot(1_000, 10_000);
        let mut non_rate_current = snapshot(6_000, 10_000);
        set_counters(&mut non_rate_previous, counters(10, 100, 10, 100));
        set_counters(&mut non_rate_current, counters(11, 110, 11, 110));
        dm_mut(&mut non_rate_previous)
            .io_counters
            .value
            .as_mut()
            .unwrap()
            .reads_merged = 2;
        let reset = derive_device_io_rates(&non_rate_previous, &non_rate_current, 6_000)
            .into_iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:0"))
            .unwrap();
        assert_eq!(
            reset.unknown_reason,
            Some(IoRateUnknownReason::CounterReset)
        );

        let stale = derive_device_io_rates(&previous, &current, 12_000)
            .into_iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:0"))
            .unwrap();
        assert_eq!(stale.unknown_reason, Some(IoRateUnknownReason::StaleSample));

        let mut stale_counters = snapshot(6_000, 10_000);
        dm_mut(&mut stale_counters).io_counters.fresh_until_unix_ms = 5_999;
        let stale = derive_device_io_rates(&previous, &stale_counters, 6_000)
            .into_iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:0"))
            .unwrap();
        assert_eq!(stale.unknown_reason, Some(IoRateUnknownReason::StaleSample));

        let mut unavailable = snapshot(6_000, 10_000);
        let io = &mut dm_mut(&mut unavailable).io_counters;
        io.value = None;
        io.unknown_reason = Some(UnknownReason::Missing);
        let unknown = derive_device_io_rates(&previous, &unavailable, 6_000)
            .into_iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:0"))
            .unwrap();
        assert_eq!(
            unknown.unknown_reason,
            Some(IoRateUnknownReason::CounterUnavailable(
                UnknownReason::Missing
            ))
        );
    }

    #[test]
    fn rejects_invalid_intervals_identity_changes_and_overflow() {
        let previous = snapshot(1_000, 500_000);
        let same_time = snapshot(1_000, 10_000);
        let zero = derive_device_io_rates(&previous, &same_time, 1_000);
        assert!(zero
            .iter()
            .all(|rate| { rate.unknown_reason == Some(IoRateUnknownReason::ZeroInterval) }));

        let future = snapshot(2_000, 10_000);
        let reversed = derive_device_io_rates(&future, &same_time, 2_000);
        assert!(reversed
            .iter()
            .all(|rate| { rate.unknown_reason == Some(IoRateUnknownReason::InvalidTimestamp) }));

        let too_long = snapshot(400_000, 500_000);
        let long = derive_device_io_rates(&previous, &too_long, 400_000);
        assert!(long
            .iter()
            .all(|rate| { rate.unknown_reason == Some(IoRateUnknownReason::IntervalTooLong) }));

        let mut changed = snapshot(6_000, 10_000);
        dm_mut(&mut changed).major_minor.value = Some("253:9".into());
        let mismatch = derive_device_io_rates(&previous, &changed, 6_000)
            .into_iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:9"))
            .unwrap();
        assert_eq!(
            mismatch.unknown_reason,
            Some(IoRateUnknownReason::IdentityMismatch)
        );

        let mut baseline = snapshot(1_000, 10_000);
        let mut huge_delta = snapshot(1_001, 10_000);
        set_counters(&mut baseline, counters(0, 0, 0, 0));
        set_counters(&mut huge_delta, counters(u64::MAX, u64::MAX, 0, 0));
        let overflow = derive_device_io_rates(&baseline, &huge_delta, 1_001)
            .into_iter()
            .find(|rate| rate.major_minor.as_deref() == Some("253:0"))
            .unwrap();
        assert_eq!(overflow.unknown_reason, Some(IoRateUnknownReason::Overflow));
    }
}
