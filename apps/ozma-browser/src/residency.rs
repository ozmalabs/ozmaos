//! Only the first, uninterrupted load of the static host document qualifies.
//! A matching URL alone says nothing about a view's history or outstanding work.
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Home {
    Requested,
    Started,
    Committed,
    Ready,
    Protected,
}

impl Home {
    pub fn load(self, event: i32) -> Self {
        match (self, event) {
            (Self::Requested, 0) => Self::Started,
            (Self::Started, 2) => Self::Committed,
            (Self::Committed, 3) => Self::Ready,
            _ => Self::Protected,
        }
    }
}

#[derive(Default)]
pub(super) struct Pressure {
    high_kib: u64,
    active: bool,
    last: Option<Instant>,
    pub missing: u64,
    pub pressure: u64,
    pub suspended: u64,
    pub restored: u64,
}

impl Pressure {
    pub fn new(mib: u32) -> Self {
        Self {
            high_kib: u64::from(mib) * 1024,
            ..Self::default()
        }
    }

    pub fn sample(&mut self, kib: Option<u64>, now: Instant) -> bool {
        let Some(kib) = kib else {
            self.missing += 1;
            self.active = false;
            return false;
        };
        if kib <= self.high_kib * 9 / 10 {
            self.active = false;
        } else if kib > self.high_kib {
            self.active = true;
        }
        if !self.active {
            return false;
        }
        self.pressure += 1;
        self.last
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1))
    }

    pub fn suspend(&mut self, now: Instant) {
        self.last = Some(now);
        self.suspended += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_uninterrupted_initial_home_finishes_ready() {
        let run = |start: Home, events: &[i32]| events.iter().copied().fold(start, Home::load);
        assert_eq!(run(Home::Requested, &[0, 2, 3]), Home::Ready);
        for events in [
            &[0, 1, 2, 3][..],
            &[0, 0, 2, 3],
            &[2, 3],
            &[0, 3],
            &[0, 2, 3, 0, 2, 3],
        ] {
            assert_eq!(run(Home::Requested, events), Home::Protected);
        }
        assert_eq!(run(Home::Protected, &[0, 2, 3]), Home::Protected);
    }

    #[test]
    fn hysteresis_cooldown_and_missing_require_fresh_pressure() {
        let mut p = Pressure::new(10);
        let t = Instant::now();
        assert!(!p.sample(Some(10240), t));
        assert!(p.sample(Some(10241), t));
        p.suspend(t);
        assert!(!p.sample(Some(10241), t + Duration::from_millis(999)));
        let t = t + Duration::from_secs(1);
        assert!(p.sample(Some(9217), t));
        assert!(!p.sample(Some(9216), t));
        assert!(!p.sample(Some(10000), t));
        assert!(p.sample(Some(11000), t));
        assert!(!p.sample(None, t));
        assert!(!p.sample(Some(10000), t));
        assert_eq!((p.missing, p.pressure, p.suspended), (1, 4, 1));
    }
}
