//! Broker-startup policy for the disposable Linux fixture only.
use crate::{invalid, item_replies, pinned, remaining, replies};
use rustix::process::Pid;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    time::Instant,
};

struct Profile {
    digest: [u8; 32],
    commands: Vec<String>,
}

#[derive(Default)]
pub(super) struct Policy {
    cli: Option<Profile>,
    browser: Option<Profile>,
}

impl Policy {
    pub(super) fn load() -> io::Result<Option<Self>> {
        let Some(value) = env::var_os("OZMA_SYNTHETIC_ALLOWLIST") else {
            if env::var_os("OZMA_SYNTHETIC_STORE").is_some() {
                return Err(invalid());
            }
            return Ok(None);
        };
        if env::var_os("OZMA_SYNTHETIC_STORE").as_deref() != Some("fixture".as_ref()) {
            return Err(invalid());
        }
        Self::parse(value.to_str().ok_or_else(invalid)?).map(Some)
    }

    fn parse(value: &str) -> io::Result<Self> {
        let mut policy = Self::default();
        for entry in value.split(';') {
            let (name, rest) = entry.split_once(':').ok_or_else(invalid)?;
            let (hex, ops) = rest.split_once(':').ok_or_else(invalid)?;
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            let mut digest = [0; 32];
            for (i, byte) in digest.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
            }
            let mut commands = Vec::new();
            for op in ops.split(',') {
                if name == "cli" {
                    replies(op)?;
                } else {
                    item_replies(op)?;
                }
                if commands.iter().any(|v| v == op) {
                    return Err(invalid());
                }
                commands.push(op.to_owned());
            }
            let slot = match name {
                "cli" => &mut policy.cli,
                "browser" => &mut policy.browser,
                _ => return Err(invalid()),
            };
            if slot.replace(Profile { digest, commands }).is_some() {
                return Err(invalid());
            }
        }
        if let (Some(a), Some(b)) = (&policy.cli, &policy.browser)
            && a.digest == b.digest
        {
            return Err(invalid());
        }
        Ok(policy)
    }

    pub(super) fn authorize(
        &self,
        caller: Caller,
        command: &str,
        end: Instant,
    ) -> Option<[u8; 32]> {
        let digest = caller.digest(end).ok()?;
        [&self.cli, &self.browser]
            .into_iter()
            .flatten()
            .find(|p| p.digest == digest && p.commands.iter().any(|op| op == command))
            .map(|p| p.digest)
    }
}

pub(super) struct Caller {
    executable: File,
    proc_dir: File,
}

impl Caller {
    pub(super) fn open(pid: Pid) -> io::Result<Self> {
        // Retain the proc directory across frame reception so a recycled
        // numeric PID cannot redirect the final executable check.
        let proc_dir = File::open(format!("/proc/{pid}"))?;
        let executable = File::open(pinned(&proc_dir).join("exe"))?;
        Ok(Self {
            executable,
            proc_dir,
        })
    }

    fn digest(mut self, end: Instant) -> io::Result<[u8; 32]> {
        let meta = self.executable.metadata()?;
        if !meta.is_file() || meta.len() > 256 * 1024 * 1024 {
            return Err(invalid());
        }
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            remaining(end)?;
            let n = self.executable.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        let current = std::fs::metadata(pinned(&self.proc_dir).join("exe"))?;
        if (meta.dev(), meta.ino()) != (current.dev(), current.ino()) {
            return Err(invalid());
        }
        Ok(hash.finalize().into())
    }
}
