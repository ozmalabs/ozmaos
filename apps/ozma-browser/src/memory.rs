//! Linux process-tree PSS. Missing or unstable samples must never trigger eviction.
use std::{collections::BTreeMap, fs, path::Path};

fn tree(root: &Path, pid: u32) -> Option<BTreeMap<u32, u64>> {
    let mut pending = vec![pid];
    let mut found = BTreeMap::new();
    while let Some(id) = pending.pop() {
        if found.contains_key(&id) {
            continue;
        }
        let proc = root.join(id.to_string());
        let stat = fs::read(proc.join("stat")).ok()?;
        // comm may contain spaces, parentheses and non-UTF8 bytes. The suffix
        // starts at field 3 (state); field 22 is starttime in clock ticks.
        let tail = &stat[stat.iter().rposition(|b| *b == b')')? + 1..];
        let mut fields = std::str::from_utf8(tail).ok()?.split_ascii_whitespace();
        if fields.next()? == "Z" {
            continue;
        }
        let started = fields.nth(18)?.parse().ok()?;
        found.insert(id, started);
        // WebKit may launch a helper from a thread other than the leader.
        for task in fs::read_dir(proc.join("task")).ok()? {
            let children = fs::read_to_string(task.ok()?.path().join("children")).ok()?;
            for child in children.split_ascii_whitespace() {
                pending.push(child.parse().ok()?);
            }
        }
    }
    found.contains_key(&pid).then_some(found)
}

fn sample(root: &Path, pid: u32) -> Option<u64> {
    let before = tree(root, pid)?;
    let mut total = 0u64;
    for id in before.keys() {
        let rollup = fs::read_to_string(root.join(id.to_string()).join("smaps_rollup")).ok()?;
        let pss = rollup.lines().find_map(|l| l.strip_prefix("Pss:"))?;
        let kib = pss.trim().strip_suffix(" kB")?.trim().parse::<u64>().ok()?;
        total = total.checked_add(kib)?;
    }
    (total > 0 && tree(root, pid)? == before).then_some(total)
}

pub fn tree_pss_kib() -> Option<u64> {
    sample(Path::new("/proc"), std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_browser_process_and_child_are_accounted_together() {
        use std::process::{Command, Stdio};
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let proc = Path::new("/proc");
        let id = std::process::id();
        // Other test threads may exit during traversal, invalidating a sample.
        let sampled = (0..10).any(|_| {
            tree(proc, id).is_some_and(|group| group.contains_key(&child.id()))
                && tree_pss_kib().is_some_and(|n| n > 0)
        });
        assert!(child.wait().unwrap().success()); // wait closes the input pipe
        assert!(sampled);
    }

    #[test]
    fn all_threads_no_double_counting_or_partial_results() {
        let path = std::env::temp_dir().join(format!("ozma-pss-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        for id in [1, 2] {
            let proc = path.join(id.to_string());
            fs::create_dir_all(proc.join("task/1")).unwrap();
            fs::write(
                proc.join("stat"),
                format!("{id} (a ) b) S {} 123 0", "0 ".repeat(18)),
            )
            .unwrap();
            fs::write(proc.join("task/1/children"), "").unwrap();
            fs::write(
                proc.join("smaps_rollup"),
                "Rss: 600 kB\nPss: 250 kB\nPss_File: 10 kB\n",
            )
            .unwrap();
        }
        fs::create_dir(path.join("1/task/3")).unwrap();
        fs::write(path.join("1/task/3/children"), "2 2").unwrap();
        assert_eq!(sample(&path, 1), Some(500));
        assert_eq!(tree(&path, 1).unwrap()[&2], 123);
        fs::write(path.join("2/smaps_rollup"), "Pss: 222 MB").unwrap();
        assert_eq!(sample(&path, 1), None);
        fs::remove_file(path.join("2/smaps_rollup")).unwrap();
        assert_eq!(sample(&path, 1), None);
        fs::remove_dir_all(path).unwrap();
    }
}
