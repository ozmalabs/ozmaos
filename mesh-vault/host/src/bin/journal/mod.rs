//! One synthetic create per journal. Only closed event codes reach disk.
use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Seek, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

#[derive(Clone, Copy)]
pub(super) enum Event {
    CreateDenied,
    ReadDenied,
    ReadOk,
    ReadUnknown,
    StatusDenied,
    StatusOk,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Fresh,
    Pending,
    Unknown,
    Done,
}

pub(super) struct Journal {
    file: File,
    state: State,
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
            file.write_all(b"v1\n")?;
            file.sync_all()?;
            file.rewind()?;
        }
        File::open(dir)?.sync_all()?;
        let mut state = State::Fresh;
        let mut reader = BufReader::new(&file);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line != "v1\n" {
            return Err(io::ErrorKind::InvalidData.into());
        }
        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            match line.as_str() {
                "create reserved\n" if state == State::Fresh => state = State::Pending,
                "create ok\n" if state == State::Pending => state = State::Done,
                "create unknown\n" if state == State::Pending => state = State::Unknown,
                "create denied\n" | "read denied\n" | "read ok\n" | "read unknown\n"
                | "status denied\n" | "status ok\n" => (),
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        Ok(Self { file, state })
    }

    fn append(&mut self, record: &'static [u8]) -> io::Result<()> {
        self.file.write_all(record)?;
        self.file.sync_all()
    }

    pub(super) fn record(&mut self, event: Event) -> io::Result<()> {
        self.append(match event {
            Event::CreateDenied => b"create denied\n",
            Event::ReadDenied => b"read denied\n",
            Event::ReadOk => b"read ok\n",
            Event::ReadUnknown => b"read unknown\n",
            Event::StatusDenied => b"status denied\n",
            Event::StatusOk => b"status ok\n",
        })
    }

    pub(super) fn create(&mut self, dispatch: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        if self.state != State::Fresh {
            self.record(Event::CreateDenied)?;
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "create already reserved",
            ));
        }
        self.state = State::Pending;
        self.append(b"create reserved\n")?;
        match dispatch() {
            Ok(()) => {
                self.append(b"create ok\n")?;
                self.state = State::Done;
                Ok(())
            }
            Err(e) => {
                self.append(b"create unknown\n")?;
                self.state = State::Unknown;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncertain_dispatch_stays_reserved() {
        let dir = tempfile::tempdir().unwrap();
        let mut journal = Journal::open(dir.path()).unwrap();
        assert!(Journal::open(dir.path()).is_err());
        assert!(journal
            .create(|| Err(io::Error::other("private detail")))
            .is_err());
        assert!(journal.create(|| panic!()).is_err());
        drop(journal);
        let mut reopened = Journal::open(dir.path()).unwrap();
        assert!(reopened.create(|| panic!()).is_err());
        assert_eq!(
            std::fs::read(dir.path().join("trial.audit")).unwrap(),
            b"v1\ncreate reserved\ncreate unknown\ncreate denied\ncreate denied\n"
        );
    }

    #[test]
    fn reject_torn_or_invalid_history() {
        let dir = tempfile::tempdir().unwrap();
        for history in [
            "",
            "v1\ncreate ok\n",
            "v1\ncreate reserved",
            "v1\nother\n",
            "v1\ncreate reserved\ncreate reserved\n",
        ] {
            std::fs::write(dir.path().join("trial.audit"), history).unwrap();
            assert!(Journal::open(dir.path()).is_err());
        }
    }
}
