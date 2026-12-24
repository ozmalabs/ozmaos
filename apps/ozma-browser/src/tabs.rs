//! GTK owns selection. Keep live handles in notebook order and only addresses
//! for closed pages. A reopen is a fresh navigation, never a form replay.
use crate::policy;
use std::collections::VecDeque;

const MAX_OPEN: usize = 16;
const MAX_CLOSED: usize = 8;

pub(super) struct Tabs<T> {
    live: Vec<T>,
    closed: VecDeque<String>,
}

impl<T> Default for Tabs<T> {
    fn default() -> Self {
        Self {
            live: Vec::new(),
            closed: VecDeque::new(),
        }
    }
}

impl<T> Tabs<T> {
    pub fn live(&self) -> &[T] {
        &self.live
    }

    pub fn full(&self) -> bool {
        self.live.len() >= MAX_OPEN
    }

    pub fn push(&mut self, item: T) {
        self.live.push(item);
    }

    pub fn close(&mut self, index: usize, committed: &str) {
        self.live.remove(index);
        if policy::allowed(committed) {
            if self.closed.len() == MAX_CLOSED {
                self.closed.pop_front();
            }
            self.closed.push_back(committed.to_owned());
        }
    }

    pub fn reopen(&mut self) -> Option<String> {
        if self.full() {
            return None;
        }
        self.closed.pop_back()
    }

    pub fn cycle(&self, current: i32, forward: bool) -> Option<i32> {
        let count = self.live.len() as i32;
        (0..count)
            .contains(&current)
            .then(|| (current + if forward { 1 } else { -1 }).rem_euclid(count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cycle_and_remove_keep_other_pages_in_order() {
        let mut tabs = Tabs::default();
        assert_eq!(tabs.cycle(-1, true), None);
        for id in 1..=3 {
            tabs.push(id);
        }
        assert_eq!(tabs.cycle(0, false), Some(2));
        assert_eq!(tabs.cycle(2, true), Some(0));
        tabs.close(1, "about:blank");
        assert_eq!(tabs.live(), &[1, 3]);
        assert_eq!(tabs.cycle(0, true), Some(1));
        assert_eq!(tabs.reopen(), None);
    }

    #[test]
    fn only_eight_recent_safe_addresses_survive_and_capacity_preserves_stack() {
        let mut tabs = Tabs::default();
        for i in 0..10 {
            tabs.push(i);
            tabs.close(0, &format!("https://example.org/{i}"));
        }
        for uri in ["", "file:///tmp/a", "https://user@host/", "javascript:1"] {
            tabs.push(0);
            tabs.close(0, uri);
        }
        for i in 0..16 {
            tabs.push(i);
        }
        assert!(tabs.full());
        assert_eq!(tabs.reopen(), None);
        tabs.close(0, "");
        for i in (2..10).rev() {
            assert_eq!(tabs.reopen(), Some(format!("https://example.org/{i}")));
        }
        assert_eq!(tabs.reopen(), None);
    }
}
