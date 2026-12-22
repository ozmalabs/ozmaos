//! Guest-only document tree provider for the AppImage development profile.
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
    sequence: u64,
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

fn validate(files: &Files) -> Result<(), i32> {
    let mut rows = BTreeMap::new();
    let mut total = 0;
    for (_, (n, data)) in files.range(4..) {
        total += data.len();
        if total > LIMIT || rows.len() >= 32 {
            return Err(libc::ENOSPC);
        }
        let path = n.trim_end_matches('/');
        if n.len() > 120 || path.split('/').count() > 8 {
            return Err(libc::ENAMETOOLONG);
        }
        if rows.insert(path, data).is_some() {
            return Err(libc::EEXIST);
        }
    }
    let settings = &files[&SETTINGS].1;
    if settings.len() > 4096 {
        return Err(libc::ENOSPC);
    }
    Ok(())
}

// A directory rename changes descendants too. Send only the shortest changed path.
fn delta(before: &Files, after: &Files, seq: u64) -> Result<String, i32> {
    validate(after)?;
    if let Some((old, new)) = after
        .iter()
        .filter_map(|(id, (n, _))| {
            let old = &before.get(id)?.0;
            (old != n).then_some((old, n))
        })
        .min_by_key(|(old, _)| old.len())
    {
        return Ok(format!("{seq}:rename:{old}:{new}\n"));
    }
    for (&id, (n, data)) in after {
        let Some((_, old)) = before.get(&id) else {
            return Ok(format!("{seq}:create:{n}\n"));
        };
        if old == data {
            continue;
        }
        let key = if id == SETTINGS { "@" } else { n.as_str() };
        // Resize zero-fills extensions, so sparse writes need no gap payload.
        let mut base = old.clone();
        base.resize(data.len(), 0);
        let mut changed = base
            .iter()
            .zip(data)
            .enumerate()
            .filter(|(_, (a, b))| a != b);
        let bytes = if let Some((first, _)) = changed.next() {
            let last = changed.next_back().map_or(first, |(i, _)| i);
            (first, hex::encode(&data[first..=last]))
        } else {
            (0, String::new())
        };
        return Ok(format!(
            "{seq}:patch:{key}:{}:{}:{}\n",
            data.len(),
            bytes.0,
            bytes.1
        ));
    }
    let (_, (n, _)) = before
        .iter()
        .find(|(id, _)| !after.contains_key(id))
        .ok_or(libc::EINVAL)?;
    Ok(format!("{seq}:delete:{n}\n"))
}

impl Home {
    fn prefix(&self, ino: u64) -> Option<&str> {
        if ino == DOCS {
            return Some("");
        }
        let path = self.files.get(&ino)?.0.as_str();
        path.ends_with('/').then_some(path)
    }
    fn path(&self, parent: u64, n: &OsStr) -> Result<String, i32> {
        Ok(format!(
            "{}{}",
            self.prefix(parent).ok_or(libc::EPERM)?,
            name(n)?
        ))
    }
    fn commit(&mut self, files: Files) -> Result<(), i32> {
        if self.failed {
            return Err(libc::EIO);
        }
        if self.files == files {
            return Ok(());
        }
        let frame = delta(&self.files, &files, self.sequence)?;
        let mut ack = [0; 10];
        if self
            .channel
            .write_all(frame.as_bytes())
            .and_then(|_| self.channel.read_exact(&mut ack))
            .is_err()
            || &ack != b"committed\n"
        {
            self.failed = true;
            return Err(libc::EIO);
        }
        self.files = files;
        self.sequence += 1;
        Ok(())
    }
    fn find(&self, parent: u64, n: &OsStr) -> Option<u64> {
        match parent {
            1 if n == "Documents" => Some(DOCS),
            1 if n == "ozma-state" => Some(SETTINGS),
            _ => {
                let path = self.path(parent, n).ok()?;
                self.files
                    .range(4..)
                    .find(|(_, (file, _))| file.trim_end_matches('/') == path)
                    .map(|(&id, _)| id)
            }
        }
    }
    fn attr(&self, ino: u64) -> Option<FileAttr> {
        let dir = ino == 1 || self.prefix(ino).is_some();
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
        } else if let Some(prefix) = self.prefix(ino) {
            if ino != DOCS {
                let parent =
                    prefix
                        .trim_end_matches('/')
                        .rsplit_once('/')
                        .map_or(DOCS, |(p, _)| {
                            self.files
                                .range(4..)
                                .find(|(_, (n, _))| n.strip_suffix('/') == Some(p))
                                .map_or(DOCS, |(&id, _)| id)
                        });
                ids[1].0 = parent;
            }
            ids.extend(self.files.range(4..).filter_map(|(&id, (n, _))| {
                let child = n.strip_prefix(prefix)?.trim_end_matches('/');
                (!child.is_empty() && !child.contains('/')).then_some((id, child))
            }));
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
        if self.prefix(ino).is_some() || mode.is_some() || uid.is_some() || gid.is_some() {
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
        let Ok(n) = self.path(parent, n) else {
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
    fn mkdir(&mut self, _: &Request<'_>, parent: u64, n: &OsStr, _: u32, _: u32, r: ReplyEntry) {
        let Ok(path) = self.path(parent, n) else {
            return r.error(libc::EINVAL);
        };
        let mut files = self.files.clone();
        let id = self.next;
        files.insert(id, (format!("{path}/"), vec![]));
        match self.commit(files) {
            Ok(()) => {
                self.next += 1;
                r.entry(&TTL, &self.attr(id).unwrap(), 0)
            }
            Err(e) => r.error(e),
        }
    }
    fn rmdir(&mut self, _: &Request<'_>, parent: u64, n: &OsStr, r: ReplyEmpty) {
        let Some(id) = self.find(parent, n) else {
            return r.error(libc::ENOENT);
        };
        if id <= SETTINGS {
            return r.error(libc::EPERM);
        }
        let Some(prefix) = self.prefix(id) else {
            return r.error(libc::ENOTDIR);
        };
        let mut files = self.files.clone();
        files.remove(&id);
        if files.range(4..).any(|(_, (p, _))| p.starts_with(prefix)) {
            return r.error(libc::ENOTEMPTY);
        }
        match self.commit(files) {
            Ok(()) => r.ok(),
            Err(e) => r.error(e),
        }
    }
    fn unlink(&mut self, _: &Request<'_>, parent: u64, n: &OsStr, r: ReplyEmpty) {
        if self.prefix(parent).is_none() {
            return r.error(libc::EPERM);
        }
        let Some(ino) = self.find(parent, n) else {
            return r.error(libc::ENOENT);
        };
        if self.prefix(ino).is_some() {
            return r.error(libc::EISDIR);
        }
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
        if self.prefix(parent).is_none() || flags != 0 {
            return r.error(libc::EINVAL);
        }
        let Some(id) = self.find(parent, n) else {
            return r.error(libc::ENOENT);
        };
        let Ok(mut target) = self.path(newparent, new) else {
            return r.error(libc::EINVAL);
        };
        let mut files = self.files.clone();
        let dir = self.prefix(id);
        if dir.is_some() {
            target.push('/');
        }
        if let Some(old) = self.find(newparent, new) {
            if old == id {
                return r.ok();
            }
            files.remove(&old);
            if self.prefix(old).is_some() != dir.is_some() {
                return r.error(if dir.is_some() {
                    libc::ENOTDIR
                } else {
                    libc::EISDIR
                });
            }
            if dir.is_some() && files.range(4..).any(|(_, (p, _))| p.starts_with(&target)) {
                return r.error(libc::ENOTEMPTY);
            }
        }
        if let Some(prefix) = dir {
            if target.starts_with(prefix) {
                return r.error(libc::EINVAL);
            }
            for (path, _) in files.values_mut() {
                if let Some(rest) = path.strip_prefix(prefix) {
                    *path = format!("{target}{rest}");
                }
            }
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

fn load(files: &mut Files, prefix: &str) -> std::io::Result<()> {
    for entry in fs::read_dir(format!("/documents/{prefix}"))? {
        let entry = entry?;
        let n = name(&entry.file_name()).map_err(std::io::Error::from_raw_os_error)?;
        let id = files.len() as u64 + 3;
        if entry.file_type()?.is_dir() {
            let path = format!("{prefix}{n}/");
            files.insert(id, (path.clone(), vec![]));
            load(files, &path)?;
        } else {
            files.insert(id, (format!("{prefix}{n}"), fs::read(entry.path())?));
        }
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let mut files = BTreeMap::new();
    files.insert(SETTINGS, ("ozma-state".into(), fs::read("/settings")?));
    load(&mut files, "")?;
    let next = files.len() as u64 + 3;
    validate(&files).map_err(std::io::Error::from_raw_os_error)?;
    let channel = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ttyS1")?;
    fuser::mount2(
        Home {
            files,
            next,
            channel,
            sequence: 1,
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
    fn tiny_edit_and_rename_do_not_resend_payload() {
        let mut files = Files::from([
            (SETTINGS, ("ozma-state".into(), vec![255])),
            (4, ("z".into(), vec![])),
            (5, ("a".into(), vec![10; LIMIT])),
        ]);
        let mut next = files.clone();
        next.get_mut(&5).unwrap().1[32768] = 255;
        assert_eq!(
            delta(&files, &next, 1).unwrap(),
            "1:patch:a:65536:32768:ff\n"
        );
        files.clone_from(&next);
        files.remove(&4);
        files.get_mut(&5).unwrap().0 = "z".into();
        assert_eq!(delta(&next, &files, 2).unwrap(), "2:rename:a:z\n");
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
        assert!(validate(&files).is_ok());
        for id in [SETTINGS, 5] {
            files.get_mut(&id).unwrap().1.push(0);
            assert_eq!(validate(&files), Err(libc::ENOSPC));
            files.get_mut(&id).unwrap().1.clear();
        }
        files.insert(36, ("extra".into(), vec![]));
        assert_eq!(validate(&files), Err(libc::ENOSPC));
    }
}
