//! Synthetic operations share one ID namespace across all mutation kinds.
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

const MAX_IDS: usize = 1024;
const MAX_LINE: u64 = 96;

pub(super) struct OperationId(pub(super) [u8; 16]);

impl OperationId {
    fn tag(&self) -> String {
        let digest = Sha256::new()
            .chain_update(b"trial.audit/v2/operation\0")
            .chain_update(self.0)
            .finalize();
        format!("{digest:x}")
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mutation {
    Create,
    Replace,
    Delete,
}

impl Mutation {
    fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Replace => "replace",
            Self::Delete => "delete",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Event {
    MutationDenied(Mutation),
    ReadDenied,
    ReadOk,
    ReadUnknown,
    StatusDenied,
    StatusOk,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Pending,
    Unknown,
    Done,
}

pub(super) struct Journal {
    file: File,
    operations: HashMap<String, (Mutation, State)>,
    failed: bool,
}

impl Journal {
    pub(super) fn open(dir: &Path) -> io::Result<Self> {
        let path = dir.join("trial.audit");
        let mut options = OpenOptions::new();
        options.read(true).append(true).mode(0o600);
        let (mut file, fresh) = match options.create_new(true).open(&path) {
            Ok(file) => (file, true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                (options.create_new(false).open(path)?, false)
            }
            Err(e) => return Err(e),
        };
        file.try_lock()?;
        if fresh {
            file.write_all(b"v2\n")?;
            file.sync_all()?;
            file.rewind()?;
        }
        File::open(dir)?.sync_all()?;
        let mut operations = HashMap::new();
        let mut reader = BufReader::new(&file);
        let mut line = String::new();
        reader.by_ref().take(MAX_LINE).read_line(&mut line)?;
        if line != "v2\n" {
            return Err(io::ErrorKind::InvalidData.into());
        }
        loop {
            line.clear();
            if reader.by_ref().take(MAX_LINE).read_line(&mut line)? == 0 {
                break;
            }
            let invalid = io::ErrorKind::InvalidData;
            let record = line.strip_suffix('\n').ok_or(invalid)?;
            if matches!(
                record,
                "create denied"
                    | "replace denied"
                    | "delete denied"
                    | "read denied"
                    | "read ok"
                    | "read unknown"
                    | "status denied"
                    | "status ok"
            ) {
                continue;
            }
            let (action, rest) = record.split_once(' ').ok_or(invalid)?;
            let kind = match action {
                "create" => Mutation::Create,
                "replace" => Mutation::Replace,
                "delete" => Mutation::Delete,
                _ => return Err(invalid.into()),
            };
            let (result, tag) = rest.split_once(' ').ok_or(invalid)?;
            if tag.len() != 64 || !tag.bytes().all(|b| matches!(b,b'0'..=b'9' | b'a'..=b'f')) {
                return Err(invalid.into());
            }
            let room = operations.len() < MAX_IDS;
            match (result, operations.get_mut(tag)) {
                ("reserved", None) if room => {
                    operations.insert(tag.to_owned(), (kind, State::Pending));
                }
                ("ok" | "unknown", Some((prior, state)))
                    if *prior == kind && *state == State::Pending =>
                {
                    *state = if result == "ok" {
                        State::Done
                    } else {
                        State::Unknown
                    };
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        Ok(Self {
            file,
            operations,
            failed: false,
        })
    }

    fn append(&mut self, record: &[u8]) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("journal unavailable"));
        }
        self.failed = true;
        self.file.write_all(record)?;
        self.file.sync_all()?;
        self.failed = false;
        Ok(())
    }

    pub(super) fn record(&mut self, event: Event) -> io::Result<()> {
        self.append(match event {
            Event::MutationDenied(kind) => {
                return self.append(format!("{} denied\n", kind.name()).as_bytes())
            }
            Event::ReadDenied => b"read denied\n",
            Event::ReadOk => b"read ok\n",
            Event::ReadUnknown => b"read unknown\n",
            Event::StatusDenied => b"status denied\n",
            Event::StatusOk => b"status ok\n",
        })
    }

    pub(super) fn mutate(
        &mut self,
        id: OperationId,
        kind: Mutation,
        dispatch: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let tag = id.tag();
        if self.operations.contains_key(&tag) {
            self.record(Event::MutationDenied(kind))?;
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "operation already reserved",
            ));
        }
        if self.operations.len() >= MAX_IDS {
            self.record(Event::MutationDenied(kind))?;
            return Err(io::Error::other("journal full"));
        }
        let action = kind.name();
        self.append(format!("{action} reserved {tag}\n").as_bytes())?;
        self.operations.insert(tag.clone(), (kind, State::Pending));
        let outcome = dispatch();
        let (result, state) = if outcome.is_ok() {
            ("ok", State::Done)
        } else {
            ("unknown", State::Unknown)
        };
        self.append(format!("{action} {result} {tag}\n").as_bytes())?;
        self.operations.insert(tag, (kind, state));
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_operations_and_conflicts_survive_restart() {
        use Mutation::*;
        let dir = tempfile::tempdir().unwrap();
        let id = |n| OperationId([n; 16]);
        std::fs::write(
            dir.path().join("trial.audit"),
            format!("v2\ndelete reserved {}\n", id(3).tag()),
        )
        .unwrap();
        let mut journal = Journal::open(dir.path()).unwrap();
        assert!(Journal::open(dir.path()).is_err());
        journal.mutate(id(1), Create, || Ok(())).unwrap();
        assert!(journal
            .mutate(id(2), Replace, || Err(io::Error::other("private detail")))
            .is_err());
        journal.mutate(id(4), Delete, || Ok(())).unwrap();
        journal.mutate(id(5), Replace, || Ok(())).unwrap();
        for _ in 0..2 {
            for n in 1..=5 {
                for kind in [Create, Replace, Delete] {
                    assert_eq!(
                        journal.mutate(id(n), kind, || panic!()).unwrap_err().kind(),
                        io::ErrorKind::AlreadyExists
                    );
                }
            }
            drop(journal);
            journal = Journal::open(dir.path()).unwrap();
        }
        journal.mutate(id(6), Create, || Ok(())).unwrap();
        let audit = std::fs::read_to_string(dir.path().join("trial.audit")).unwrap();
        assert!(audit.contains(&format!("replace unknown {}\n", id(2).tag())));
        assert!(!audit.contains("private detail"));
    }

    #[test]
    fn capacity_never_evicts_reservations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trial.audit");
        let mut history = String::from("v2\n");
        for n in 0..MAX_IDS {
            history.push_str(&format!("create reserved {n:064x}\n"));
        }
        std::fs::write(&path, &history).unwrap();
        let mut journal = Journal::open(dir.path()).unwrap();
        assert!(journal
            .mutate(OperationId([1; 16]), Mutation::Delete, || panic!())
            .is_err());
        drop(journal);
        history.push_str(&format!("create reserved {MAX_IDS:064x}\n"));
        std::fs::write(path, history).unwrap();
        assert!(Journal::open(dir.path()).is_err());
    }

    #[test]
    fn reject_torn_or_invalid_history() {
        let dir = tempfile::tempdir().unwrap();
        let tag = OperationId([1; 16]).tag();
        for history in [
            String::new(),
            "v1\ncreate reserved\n".into(),
            "v2\ncreate reserved short\n".into(),
            format!("v2\ncreate reserved {}\n", "A".repeat(64)),
            format!("v2\ncreate ok {tag}\n"),
            format!("v2\ncreate reserved {tag}"),
            format!("v2\ncreate reserved {tag}\ndelete ok {tag}\n"),
            format!("v2\ncreate reserved {tag}\nreplace reserved {tag}\n"),
            format!("v2\ncreate reserved {tag}\ncreate unknown {tag}\ncreate ok {tag}\n"),
        ] {
            std::fs::write(dir.path().join("trial.audit"), history).unwrap();
            assert!(Journal::open(dir.path()).is_err());
        }
    }
}
