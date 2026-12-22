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
const LIMIT: usize = 256 * 1024;

type Files = BTreeMap<u64, (String, Vec<u8>)>;
struct Home {
    files: Files,
    next: u64,
    channel: File,
    sequence: u64,
    failed: bool,
    handles: Handles,
    metadata: BTreeMap<u64, (u16, SystemTime)>,
}

// FUSE issues one release per successful open/create, including when the
// application duplicates a descriptor. Inode numbers are never reused.
#[derive(Default)]
struct Handles {
    quota: Option<usize>,
    opens: BTreeMap<u64, usize>,
    detached: BTreeMap<u64, Vec<u8>>,
}

impl Handles {
    fn open(&mut self, ino: u64) {
        *self.opens.entry(ino).or_default() += 1;
    }

    fn release(&mut self, ino: u64) -> Result<(), i32> {
        let count = self.opens.get_mut(&ino).ok_or(libc::EBADF)?;
        *count -= 1;
        if *count == 0 {
            self.opens.remove(&ino);
            self.detached.remove(&ino);
        }
        Ok(())
    }

    fn check_budget(&self, files: &Files, replacement: Option<(u64, usize)>) -> Result<(), i32> {
        let linked: usize = files.range(4..).map(|(_, (_, data))| data.len()).sum();
        let hidden: usize = self
            .detached
            .iter()
            .map(|(&id, data)| {
                replacement
                    .filter(|(ino, _)| *ino == id)
                    .map_or(data.len(), |(_, len)| len)
            })
            .sum();
        if linked + hidden > self.quota.unwrap_or(LIMIT)
            || files.range(4..).count() + self.detached.len() > 32
        {
            return Err(libc::ENOSPC);
        }
        Ok(())
    }

    fn detach_removed(&mut self, before: &mut Files, after: &Files) {
        for (&id, (_, data)) in before.range_mut(4..) {
            if self.opens.contains_key(&id) && !after.contains_key(&id) {
                self.detached.insert(id, std::mem::take(data));
            }
        }
    }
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
        self.publish(files, None)
    }
    fn publish(&mut self, files: Files, attrs: Option<(u64, u16, SystemTime)>) -> Result<(), i32> {
        if self.failed {
            return Err(libc::EIO);
        }
        if self.files == files && attrs.is_none() {
            return Ok(());
        }
        let mut frame = if self.files == files {
            let id = attrs.ok_or(libc::EINVAL)?.0;
            format!(
                "{}:attr:{}\n",
                self.sequence,
                files.get(&id).ok_or(libc::ENOENT)?.0
            )
        } else {
            delta(&self.files, &files, self.sequence)?
        };
        if let Some((_, mode, time)) = attrs {
            let ns = time
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|_| libc::EINVAL)?
                .as_nanos();
            if ns > i64::MAX as u128 {
                return Err(libc::EOVERFLOW);
            }
            frame = format!("!{mode:03o}:{ns} {frame}");
        }
        self.handles.check_budget(&files, None)?;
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
        // Keep the old inode only once unlink/rename is durably acknowledged.
        self.handles.detach_removed(&mut self.files, &files);
        self.metadata
            .retain(|id, _| files.contains_key(id) || self.handles.detached.contains_key(id));
        if let Some((id, mode, time)) = attrs {
            self.metadata.insert(id, (mode, time));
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
    fn contents(&self, ino: u64) -> Option<&Vec<u8>> {
        self.files
            .get(&ino)
            .map(|(_, data)| data)
            .or_else(|| self.handles.detached.get(&ino))
    }

    fn update_bytes(
        &mut self,
        ino: u64,
        size: usize,
        offset: usize,
        data: &[u8],
    ) -> Result<(), i32> {
        if size > LIMIT {
            return Err(libc::ENOSPC);
        }
        if self.failed {
            return Err(libc::EIO);
        }
        let update = |bytes: &mut Vec<u8>| {
            bytes.resize(size, 0);
            bytes[offset..offset + data.len()].copy_from_slice(data);
        };
        if self.handles.detached.contains_key(&ino) {
            self.handles.check_budget(&self.files, Some((ino, size)))?;
            update(self.handles.detached.get_mut(&ino).unwrap());
            return Ok(());
        }
        let mut files = self.files.clone();
        update(&mut files.get_mut(&ino).ok_or(libc::ENOENT)?.1);
        let attrs = if ino > SETTINGS && self.files != files {
            Some((
                ino,
                self.attr(ino).ok_or(libc::ENOENT)?.perm,
                SystemTime::now(),
            ))
        } else {
            None
        };
        self.publish(files, attrs)
    }

    fn attr(&self, ino: u64) -> Option<FileAttr> {
        let dir = ino == 1 || self.prefix(ino).is_some();
        let size = if dir {
            0
        } else {
            self.contents(ino)?.len() as u64
        };
        let t = SystemTime::UNIX_EPOCH;
        let (perm, mtime) = self
            .metadata
            .get(&ino)
            .copied()
            .unwrap_or((if dir { 0o700 } else { 0o600 }, t));
        Some(FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: t,
            mtime,
            ctime: t,
            crtime: t,
            kind: if dir {
                FileType::Directory
            } else {
                FileType::RegularFile
            },
            perm,
            nlink: if dir {
                2
            } else {
                u32::from(!self.handles.detached.contains_key(&ino))
            },
            uid: 65534,
            gid: 65534,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }
}

impl Filesystem for Home {
    fn statfs(&mut self, _: &Request<'_>, _: u64, reply: ReplyStatfs) {
        let capacity = self.handles.quota.unwrap_or(LIMIT);
        let linked: usize = self.files.range(4..).map(|(_, (_, data))| data.len()).sum();
        let hidden: usize = self.handles.detached.values().map(Vec::len).sum();
        let free = (capacity.saturating_sub(linked + hidden) / 512) as u64;
        let entries = self.files.range(4..).count() + self.handles.detached.len();
        reply.statfs(
            (capacity / 512) as u64,
            free,
            free,
            32,
            32 - entries as u64,
            512,
            64,
            512,
        );
    }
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
        if self.prefix(ino).is_some() || ino == 1 {
            return r.error(libc::EISDIR);
        }
        if !self.files.contains_key(&ino) {
            return r.error(libc::ENOENT);
        }
        self.handles.open(ino);
        r.opened(ino, 1)
    }
    fn release(
        &mut self,
        _: &Request<'_>,
        ino: u64,
        _: u64,
        _: i32,
        _: Option<u64>,
        _: bool,
        r: ReplyEmpty,
    ) {
        match self.handles.release(ino) {
            Ok(()) => {
                if !self.files.contains_key(&ino) && !self.handles.detached.contains_key(&ino) {
                    self.metadata.remove(&ino);
                }
                r.ok()
            }
            Err(e) => r.error(e),
        }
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
        let Some(data) = self.contents(ino) else {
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
        let Some(bytes) = self.contents(ino) else {
            return r.error(libc::ENOENT);
        };
        let end = (offset as usize).saturating_add(data.len());
        match self.update_bytes(ino, end.max(bytes.len()), offset as usize, data) {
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
        mtime: Option<TimeOrNow>,
        _: Option<SystemTime>,
        _: Option<u64>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<u32>,
        r: ReplyAttr,
    ) {
        if uid.is_some() || gid.is_some() || (size.is_some() && self.prefix(ino).is_some()) {
            return r.error(libc::EPERM);
        }
        if ino > SETTINGS && (mode.is_some() || mtime.is_some()) {
            let Some(old) = self.attr(ino) else {
                return r.error(libc::ENOENT);
            };
            let perm = mode.map_or(old.perm, |m| (m & 0o700) as u16);
            let time = match mtime {
                Some(TimeOrNow::SpecificTime(t)) => t,
                Some(TimeOrNow::Now) => SystemTime::now(),
                None if size.is_some() => SystemTime::now(),
                None => old.mtime,
            };
            if self.handles.detached.contains_key(&ino) {
                if let Some(len) = size {
                    if let Err(e) = self.update_bytes(ino, len as usize, 0, &[]) {
                        return r.error(e);
                    }
                }
                self.metadata.insert(ino, (perm, time));
            } else {
                let mut files = self.files.clone();
                if let Some(len) = size {
                    if len > LIMIT as u64 {
                        return r.error(libc::ENOSPC);
                    }
                    files.get_mut(&ino).unwrap().1.resize(len as usize, 0);
                }
                if let Err(e) = self.publish(files, Some((ino, perm, time))) {
                    return r.error(e);
                }
            }
            return r.attr(&TTL, &self.attr(ino).unwrap());
        }
        if mode.is_some() {
            return r.error(libc::EPERM);
        }
        if let Some(len) = size {
            if let Err(e) = self.update_bytes(ino, len as usize, 0, &[]) {
                return r.error(e);
            }
        }
        match self.attr(ino) {
            Some(attr) => r.attr(&TTL, &attr),
            None => r.error(libc::ENOENT),
        }
    }
    fn create(
        &mut self,
        _: &Request<'_>,
        parent: u64,
        n: &OsStr,
        mode: u32,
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
        match self.publish(files, Some((ino, (mode & 0o700) as u16, SystemTime::now()))) {
            Ok(()) => {
                self.next += 1;
                self.handles.open(ino);
                r.created(&TTL, &self.attr(ino).unwrap(), 0, ino, 1)
            }
            Err(e) => r.error(e),
        }
    }
    fn mkdir(&mut self, _: &Request<'_>, parent: u64, n: &OsStr, mode: u32, _: u32, r: ReplyEntry) {
        let Ok(path) = self.path(parent, n) else {
            return r.error(libc::EINVAL);
        };
        let mut files = self.files.clone();
        let id = self.next;
        files.insert(id, (format!("{path}/"), vec![]));
        match self.publish(files, Some((id, (mode & 0o700) as u16, SystemTime::now()))) {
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
    // Keep POSIX byte-range locks local to the single guest kernel. Do not
    // negotiate FUSE_POSIX_LOCKS without a cross-client lock provider.
    fn flush(&mut self, req: &Request<'_>, ino: u64, fh: u64, _: u64, r: ReplyEmpty) {
        self.fsync(req, ino, fh, false, r)
    }

    fn fsyncdir(&mut self, req: &Request<'_>, ino: u64, fh: u64, data: bool, r: ReplyEmpty) {
        self.fsync(req, ino, fh, data, r)
    }

    // All linked mutations wait for host publication before returning.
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
    let quota = fs::read_to_string("/quota")?
        .parse::<usize>()
        .map_err(|_| std::io::Error::other("invalid quota"))?;
    if !(16384..=LIMIT).contains(&quota) || quota % 1024 != 0 {
        return Err(std::io::Error::other("invalid quota"));
    }
    let handles = Handles {
        quota: Some(quota),
        ..Default::default()
    };
    handles
        .check_budget(&files, None)
        .map_err(std::io::Error::from_raw_os_error)?;
    let mut metadata = BTreeMap::new();
    for row in fs::read_to_string("/metadata")?.lines() {
        let invalid = || std::io::Error::other("invalid document metadata");
        let (path, attrs) = row.split_once(':').ok_or_else(invalid)?;
        let (mode, ns) = attrs.split_once(':').ok_or_else(invalid)?;
        let (&id, _) = files
            .range(4..)
            .find(|(_, (p, _))| p == path)
            .ok_or_else(invalid)?;
        let perm = u16::from_str_radix(mode, 8).map_err(|_| invalid())?;
        let time =
            SystemTime::UNIX_EPOCH + Duration::from_nanos(ns.parse().map_err(|_| invalid())?);
        if perm & !0o700 != 0 || metadata.insert(id, (perm, time)).is_some() {
            return Err(invalid());
        }
    }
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
            handles,
            metadata,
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
    fn detached_data_counts_until_last_release() {
        let mut before = Files::from([(4, ("old".into(), vec![1; LIMIT]))]);
        let mut after = Files::from([(5, ("old".into(), vec![2]))]);
        let mut handles = Handles::default();
        handles.open(4);
        handles.open(4);
        handles.detach_removed(&mut before, &after);
        handles.release(4).unwrap();
        assert_eq!(handles.check_budget(&after, None), Err(libc::ENOSPC));
        assert!(handles.check_budget(&after, Some((4, LIMIT - 1))).is_ok());
        after.get_mut(&5).unwrap().1.clear();
        for id in 6..37 {
            after.insert(id, (id.to_string(), vec![]));
        }
        assert_eq!(handles.check_budget(&after, None), Err(libc::ENOSPC));
        handles.release(4).unwrap();
        assert!(handles.check_budget(&after, None).is_ok());
        assert!(handles.detached.is_empty());
        assert_eq!(handles.release(4), Err(libc::EBADF));
    }

    #[test]
    fn detached_truncate_and_write_do_not_reach_channel() {
        let mut home = Home {
            files: Files::from([(5, ("new".into(), vec![42]))]),
            next: 6,
            channel: File::open("/dev/null").unwrap(),
            sequence: 7,
            failed: false,
            handles: Handles::default(),
            metadata: BTreeMap::new(),
        };
        home.handles.open(4);
        home.handles.detached.insert(4, vec![1, 2, 3]);
        assert_eq!(home.attr(4).unwrap().nlink, 0);
        home.update_bytes(4, 1, 0, &[]).unwrap();
        home.update_bytes(4, 3, 2, &[7]).unwrap();
        assert_eq!(home.contents(4).unwrap(), &[1, 0, 7]);
        assert_eq!(home.contents(5).unwrap(), &[42]);
        assert_eq!(home.sequence, 7);
        home.handles.release(4).unwrap();
        assert!(home.attr(4).is_none());
    }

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
            "1:patch:a:262144:32768:ff\n"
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
