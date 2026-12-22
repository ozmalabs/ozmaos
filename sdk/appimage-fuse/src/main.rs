//! Guest-only flat file provider for the AppImage development profile.
#![forbid(unsafe_code)]
use fuser::*;
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    time::{Duration, SystemTime},
};

const TTL: Duration = Duration::ZERO;
const DOCS: u64 = 2;
const SETTINGS: u64 = 3;
const LIMIT: usize = 64 * 1024;

type Files = BTreeMap<u64, (String, Vec<u8>)>;
struct Home {
    files: Files,
    next: u64,
    channel: File,
    failed: bool,
}

fn name(s: &OsStr) -> Result<String, i32> {
    let n = s.to_str().ok_or(libc::EINVAL)?;
    if !(1..=64).contains(&n.len())
        || !n.as_bytes()[0].is_ascii_alphanumeric()
        || !n
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(libc::EINVAL);
    }
    Ok(n.to_owned())
}

fn encode(files: &Files) -> Result<Vec<u8>, i32> {
    let mut rows = BTreeMap::new();
    let mut total = 0;
    for (_, (n, data)) in files.range(4..) {
        total += data.len();
        if total > LIMIT || rows.len() >= 32 {
            return Err(libc::ENOSPC);
        }
        if rows.insert(n, data).is_some() {
            return Err(libc::EEXIST);
        }
    }
    let settings = &files[&SETTINGS].1;
    if settings.len() > 4096 {
        return Err(libc::ENOSPC);
    }
    let mut out = format!("sync\n@{}\n", hex::encode(settings));
    for (n, data) in rows {
        out.push_str(&format!("{n}:{}\n", hex::encode(data)));
    }
    out.push_str(".\n");
    Ok(out.into_bytes())
}

impl Home {
    fn commit(&mut self, files: Files) -> Result<(), i32> {
        if self.failed {
            return Err(libc::EIO);
        }
        if self.files == files {
            return Ok(());
        }
        let frame = encode(&files)?;
        let mut ack = [0; 10];
        if self
            .channel
            .write_all(&frame)
            .and_then(|_| self.channel.read_exact(&mut ack))
            .is_err()
            || &ack != b"committed\n"
        {
            self.failed = true;
            return Err(libc::EIO);
        }
        self.files = files;
        Ok(())
    }
    fn find(&self, parent: u64, n: &OsStr) -> Option<u64> {
        match parent {
            1 if n == "Documents" => Some(DOCS),
            1 if n == "ozma-state" => Some(SETTINGS),
            DOCS => self
                .files
                .range(4..)
                .find(|(_, (file, _))| OsStr::new(file) == n)
                .map(|(&id, _)| id),
            _ => None,
        }
    }
    fn attr(&self, ino: u64) -> Option<FileAttr> {
        let dir = ino == 1 || ino == DOCS;
        let size = if dir {
            0
        } else {
            self.files.get(&ino)?.1.len() as u64
        };
        let t = SystemTime::UNIX_EPOCH;
        Some(FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: t,
            mtime: t,
            ctime: t,
            crtime: t,
            kind: if dir {
                FileType::Directory
            } else {
                FileType::RegularFile
            },
            perm: if dir { 0o700 } else { 0o600 },
            nlink: if dir { 2 } else { 1 },
            uid: 65534,
            gid: 65534,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }
}

impl Filesystem for Home {
    fn lookup(&mut self, _: &Request<'_>, parent: u64, n: &OsStr, r: ReplyEntry) {
        match self.find(parent, n).and_then(|i| self.attr(i)) {
            Some(a) => r.entry(&TTL, &a, 0),
            None => r.error(libc::ENOENT),
        }
    }
    fn getattr(&mut self, _: &Request<'_>, ino: u64, _: Option<u64>, r: ReplyAttr) {
        match self.attr(ino) {
            Some(a) => r.attr(&TTL, &a),
            None => r.error(libc::ENOENT),
        }
    }
    fn readdir(&mut self, _: &Request<'_>, ino: u64, _: u64, offset: i64, mut r: ReplyDirectory) {
        let mut ids = vec![(ino, "."), (1, "..")];
        if ino == 1 {
            ids.extend([(DOCS, "Documents"), (SETTINGS, "ozma-state")]);
        } else if ino == DOCS {
            ids.extend(self.files.range(4..).map(|(&id, (n, _))| (id, n.as_str())));
        } else {
            return r.error(libc::ENOTDIR);
        }
        for (i, (id, n)) in ids.into_iter().enumerate().skip(offset as usize) {
            if r.add(id, (i + 1) as i64, self.attr(id).unwrap().kind, n) {
                break;
            }
        }
        r.ok()
    }
    fn open(&mut self, _: &Request<'_>, ino: u64, _: i32, r: ReplyOpen) {
        r.opened(ino, 1)
    }
    fn read(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        size: u32,
        _: i32,
        _: Option<u64>,
        r: ReplyData,
    ) {
        let Some((_, data)) = self.files.get(&ino) else {
            return r.error(libc::ENOENT);
        };
        let start = (offset as usize).min(data.len());
        r.data(&data[start..data.len().min(start + size as usize)])
    }
    fn write(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        offset: i64,
        data: &[u8],
        _: u32,
        _: i32,
        _: Option<u64>,
        r: ReplyWrite,
    ) {
        let mut files = self.files.clone();
        let Some((_, bytes)) = files.get_mut(&ino) else {
            return r.error(libc::ENOENT);
        };
        let end = (offset as usize).saturating_add(data.len());
        if end > LIMIT {
            return r.error(libc::ENOSPC);
        }
        bytes.resize(end.max(bytes.len()), 0);
        bytes[offset as usize..end].copy_from_slice(data);
        match self.commit(files) {
            Ok(()) => r.written(data.len() as u32),
            Err(e) => r.error(e),
        }
    }
    fn setattr(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _: Option<TimeOrNow>,
        _: Option<TimeOrNow>,
        _: Option<SystemTime>,
        _: Option<u64>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<u32>,
        r: ReplyAttr,
    ) {
        if mode.is_some() || uid.is_some() || gid.is_some() {
            return r.error(libc::EPERM);
        }
        let mut files = self.files.clone();
        let Some((_, data)) = files.get_mut(&ino) else {
            return r.error(libc::ENOENT);
        };
        if let Some(len) = size {
            if len > LIMIT as u64 {
                return r.error(libc::ENOSPC);
            }
            data.resize(len as usize, 0);
        }
        match self.commit(files) {
            Ok(()) => r.attr(&TTL, &self.attr(ino).unwrap()),
            Err(e) => r.error(e),
        }
    }
    fn create(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        n: &OsStr,
        _: u32,
        _: u32,
        _: i32,
        r: ReplyCreate,
    ) {
        if parent != DOCS {
            return r.error(libc::EPERM);
        }
        let Ok(n) = name(n) else {
            return r.error(libc::EINVAL);
        };
        let mut files = self.files.clone();
        let ino = self.next;
        files.insert(ino, (n, vec![]));
        match self.commit(files) {
            Ok(()) => {
                self.next += 1;
                r.created(&TTL, &self.attr(ino).unwrap(), 0, ino, 1)
            }
            Err(e) => r.error(e),
        }
    }
    fn unlink(&mut self, _: &Request<'_>, parent: u64, n: &OsStr, r: ReplyEmpty) {
        if parent != DOCS {
            return r.error(libc::EPERM);
        }
        let Some(ino) = self.find(parent, n) else {
            return r.error(libc::ENOENT);
        };
        let mut files = self.files.clone();
        files.remove(&ino);
        match self.commit(files) {
            Ok(()) => r.ok(),
            Err(e) => r.error(e),
        }
    }
    fn rename(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        n: &OsStr,
        newparent: u64,
        new: &OsStr,
        flags: u32,
        r: ReplyEmpty,
    ) {
        if parent != DOCS || newparent != DOCS || flags != 0 {
            return r.error(libc::EINVAL);
        }
        let Some(id) = self.find(parent, n) else {
            return r.error(libc::ENOENT);
        };
        let Ok(target) = name(new) else {
            return r.error(libc::EINVAL);
        };
        let mut files = self.files.clone();
        if let Some(old) = self.find(parent, new) {
            if old == id {
                return r.ok();
            }
            files.remove(&old);
        }
        files.get_mut(&id).unwrap().0 = target;
        match self.commit(files) {
            Ok(()) => r.ok(),
            Err(e) => r.error(e),
        }
    }
    fn fsync(&mut self, _: &Request<'_>, _: u64, _: u64, _: bool, r: ReplyEmpty) {
        if self.failed {
            r.error(libc::EIO)
        } else {
            r.ok()
        }
    }
}

fn main() -> std::io::Result<()> {
    let mut files = BTreeMap::new();
    files.insert(SETTINGS, ("ozma-state".into(), fs::read("/settings")?));
    let mut next = 4;
    for entry in fs::read_dir("/documents")? {
        let entry = entry?;
        let n = name(&entry.file_name()).map_err(std::io::Error::from_raw_os_error)?;
        files.insert(next, (n, fs::read(entry.path())?));
        next += 1;
    }
    encode(&files).map_err(std::io::Error::from_raw_os_error)?;
    let channel = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ttyS1")?;
    fuser::mount2(
        Home {
            files,
            next,
            channel,
            failed: false,
        },
        "/tmp/home",
        &[
            MountOption::AllowOther,
            MountOption::DefaultPermissions,
            MountOption::NoDev,
            MountOption::NoSuid,
            MountOption::NoExec,
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_sorted_and_binary_safe() {
        let files = Files::from([
            (SETTINGS, ("ozma-state".into(), vec![255])),
            (4, ("z".into(), vec![])),
            (5, ("a".into(), vec![0, 10])),
        ]);
        assert_eq!(encode(&files).unwrap(), b"sync\n@ff\na:000a\nz:\n.\n");
    }

    #[test]
    fn budgets_are_independent() {
        let mut files = Files::from([
            (SETTINGS, ("ozma-state".into(), vec![0; 4096])),
            (4, ("full".into(), vec![0; LIMIT])),
        ]);
        for id in 5..36 {
            files.insert(id, (id.to_string(), vec![]));
        }
        assert!(encode(&files).is_ok());
        for id in [SETTINGS, 5] {
            files.get_mut(&id).unwrap().1.push(0);
            assert_eq!(encode(&files), Err(libc::ENOSPC));
            files.get_mut(&id).unwrap().1.clear();
        }
        files.insert(36, ("extra".into(), vec![]));
        assert_eq!(encode(&files), Err(libc::ENOSPC));
    }
}
