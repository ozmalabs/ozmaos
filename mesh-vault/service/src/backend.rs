//! Fixed synthetic fixtures only.
use ozma_mesh_vault::{
    broker::{Action, Binding, Broker, Grant, Outcome},
    contract::{Error, Provider, Reference, Secret},
    native::Native,
    pinned::Pinned,
    routing::{Capabilities, Route},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant},
};

const SCOPE: &str = "demo/service/synthetic";
const MARKER: &[u8] = b"mesh-vault-service-v1\n";

fn present(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn database(dir: &Path, factor: Secret) -> io::Result<Native> {
    let store = dir.join("store");
    let marker = dir.join("initialized");
    match (present(&store)?, present(&marker)?) {
        (false, false) => {
            let db = Native::create(&store, SCOPE, factor).map_err(io::Error::other)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(marker)?;
            file.write_all(MARKER)?;
            file.sync_all()?;
            File::open(dir)?.sync_all()?;
            Ok(db)
        }
        (true, true) => {
            let meta = marker.symlink_metadata()?;
            if !meta.is_file()
                || meta.nlink() != 1
                || meta.mode() & 0o7777 != 0o600
                || meta.uid() != rustix::process::geteuid().as_raw()
                || meta.len() != MARKER.len() as u64
                || fs::read(marker)? != MARKER
            {
                return Err(io::Error::other("invalid initialization marker"));
            }
            Native::open(&store, SCOPE, factor).map_err(io::Error::other)
        }
        _ => Err(io::Error::other("incomplete vault initialization")),
    }
}

struct Entry {
    item: Reference,
    revision: Option<u64>,
    values: [&'static [u8]; 2],
}

impl Entry {
    fn load(provider: &Pinned<'_>, name: &str, values: [&'static [u8]; 2]) -> Result<Self, Error> {
        let item = Reference::parse(name)?;
        let revision = match provider.revision(&item) {
            Ok(n @ 1..=2) => Some(n),
            Ok(_) => return Err(Error::Denied),
            // Native hides retired items. Create-only writes still reject tombstones.
            Err(Error::Unavailable) => None,
            Err(e) => return Err(e),
        };
        Ok(Self {
            item,
            revision,
            values,
        })
    }
}

pub struct Backend {
    locked: bool,
    broker: Broker<Pinned<'static>>,
    alpha: Entry,
    beta: Entry,
}

impl Backend {
    pub fn open(dir: &Path, factor: Secret) -> io::Result<Self> {
        let route = Route {
            namespace: SCOPE,
            provider: "native",
            generation: 1,
        };
        let provider = Pinned::new(
            route,
            Capabilities::FULL,
            database(dir, factor)?,
            Duration::from_secs(86400),
        )
        .map_err(io::Error::other)?;
        let alpha = Entry::load(
            &provider,
            "vault://synthetic/alpha",
            [b"synthetic-alpha-one", b"synthetic-alpha-two"],
        )
        .map_err(io::Error::other)?;
        let beta = Entry::load(
            &provider,
            "vault://synthetic/beta",
            [b"synthetic-beta-one", b"synthetic-beta-two"],
        )
        .map_err(io::Error::other)?;
        let broker =
            Broker::new(provider, "demo", "service", "synthetic").map_err(io::Error::other)?;
        Ok(Self {
            locked: false,
            broker,
            alpha,
            beta,
        })
    }

    pub fn lock(&mut self) {
        self.locked = true;
        self.broker.lock();
    }

    pub fn locked(&self) -> bool {
        self.locked
    }

    #[cfg(test)]
    pub fn apply(&mut self, command: &str) -> &'static str {
        self.apply_as(command, [1; 32])
    }

    pub fn apply_as(&mut self, command: &str, app_digest: [u8; 32]) -> &'static str {
        let result = self.dispatch(command, app_digest);
        self.broker.revoke_all();
        if matches!(result, Err(Error::OutcomeUnknown)) {
            self.lock();
        }
        result.unwrap_or("denied")
    }

    fn dispatch(&mut self, command: &str, app_digest: [u8; 32]) -> Result<&'static str, Error> {
        let (verb, entry) = if let Some(verb) = command.strip_suffix("alpha") {
            (verb, &mut self.alpha)
        } else if let Some(verb) = command.strip_suffix("beta") {
            (verb, &mut self.beta)
        } else {
            return Err(Error::Denied);
        };
        let (action, input) = match (verb, entry.revision) {
            ("save", None) => (Action::Create, Some(Secret::new(entry.values[0].to_vec())?)),
            ("update", Some(1)) => (
                Action::Replace(1),
                Some(Secret::new(entry.values[1].to_vec())?),
            ),
            ("verify", Some(n)) => (Action::Deliver(n), None),
            ("verifysecond", Some(2)) => (Action::Deliver(2), None),
            ("deletesecond", Some(2)) => (Action::Delete(2), None),
            ("delete", Some(n)) => (Action::Delete(n), None),
            _ => return Err(Error::Denied),
        };
        let binding = Binding {
            mesh: "demo".into(),
            tenant: "service".into(),
            principal: "tester".into(),
            device: "local".into(),
            session_generation: 1,
            app_digest,
            instance: [2; 16],
            destination_id: [3; 16],
            destination_generation: 1,
            item: entry.item.clone(),
            purpose: "synthetic-test".into(),
            audience: "service".into(),
            action,
        };
        self.broker.install(vec![Grant {
            binding: binding.clone(),
            expires: Instant::now() + Duration::from_secs(5),
        }])?;
        let handle = self.broker.authorize(&binding, true)?;
        match (action, self.broker.consume(&handle, &binding, true, input)?) {
            (Action::Create, Outcome::Written(1)) => {
                entry.revision = Some(1);
                Ok("saved")
            }
            (Action::Replace(1), Outcome::Written(2)) => {
                entry.revision = Some(2);
                Ok("updated")
            }
            (Action::Deliver(n), Outcome::Delivered(value))
                if value.expose() == entry.values[n as usize - 1] =>
            {
                Ok("verified")
            }
            (Action::Delete(_), Outcome::Deleted) => {
                entry.revision = None;
                Ok("deleted")
            }
            _ => Err(Error::Denied),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn random_factor() -> impl Fn() -> Secret {
        let mut key = zeroize::Zeroizing::new([0; 32]);
        getrandom::fill(&mut *key).unwrap();
        move || Secret::new(key.to_vec()).unwrap()
    }

    fn private() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn lifecycle_and_restart() {
        let dir = private();
        let factor = random_factor();
        let open = || Backend::open(dir.path(), factor()).unwrap();
        let mut b = open();
        for bad in [
            "",
            "save",
            "savegamma",
            "savealpha value",
            " savealpha",
            "savealpha\n",
            "verifyalpha",
            "updatebeta",
            "deletealpha",
        ] {
            assert_eq!(b.apply(bad), "denied");
        }
        assert_eq!(b.broker.counters().issued, 0);
        assert_eq!(b.apply("savealpha"), "saved");
        assert_eq!(b.apply("verifysecondalpha"), "denied");
        assert_eq!(b.apply("deletesecondalpha"), "denied");
        assert_eq!(b.apply("savealpha"), "denied");
        assert_eq!(b.apply("verifyalpha"), "verified");
        assert_eq!(b.apply("savebeta"), "saved");
        assert_eq!(b.apply("updatealpha"), "updated");
        assert_eq!(b.broker.counters().issued, 4);
        assert_eq!(b.broker.counters().dispatched, 4);
        b.lock();
        assert_eq!(b.apply("verifyalpha"), "denied");
        assert_eq!(b.apply("deletebeta"), "denied");
        drop(b);

        let mut b = open();
        assert_eq!(b.apply("verifyalpha"), "verified");
        assert_eq!(b.apply("updatealpha"), "denied");
        assert_eq!(b.apply("verifybeta"), "verified");
        assert_eq!(b.apply("deletealpha"), "deleted");
        assert_eq!(b.apply("savealpha"), "denied");
        assert_eq!(b.apply("updatebeta"), "updated");
        assert_eq!(b.apply("verifybeta"), "verified");
        assert_eq!(b.apply("deletebeta"), "deleted");
        drop(b);

        let mut b = open();
        for command in [
            "savealpha",
            "verifyalpha",
            "updatealpha",
            "deletealpha",
            "savebeta",
            "verifybeta",
        ] {
            assert_eq!(b.apply(command), "denied");
        }
    }

    #[test]
    fn stale_revision_and_wrong_fixture_are_denied() {
        let dir = private();
        let factor = random_factor();
        let mut db = database(dir.path(), factor()).unwrap();
        let item = Reference::parse("vault://synthetic/alpha").unwrap();
        let wrong = || Secret::new(b"wrong fixture".to_vec()).unwrap();
        db.put(&item, None, wrong()).unwrap();
        let mut b = Backend::open(dir.path(), factor()).unwrap();
        assert_eq!(b.apply("verifyalpha"), "denied");
        db.put(&item, Some(1), wrong()).unwrap();
        for command in ["verifyalpha", "updatealpha", "deletealpha"] {
            assert_eq!(b.apply(command), "denied");
        }
        assert_eq!(db.revision(&item), Ok(2));
    }

    #[test]
    fn incomplete_or_invalid_state_is_never_reinitialized() {
        let dir = private();
        let factor = random_factor();
        let open = || Backend::open(dir.path(), factor());
        let store = dir.path().join("store");
        let marker = dir.path().join("initialized");
        let sidecar = dir.path().join("store-wal");
        fs::write(&sidecar, []).unwrap();
        assert!(open().is_err());
        assert!(!store.exists() && !marker.exists());
        fs::remove_file(sidecar).unwrap();
        drop(open().unwrap());
        fs::write(&marker, vec![0; MARKER.len()]).unwrap();
        assert!(open().is_err());
        fs::remove_file(&marker).unwrap();
        assert!(open().is_err());
        assert!(!marker.exists());
        let other = dir.path().join("other");
        fs::write(&other, MARKER).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&other, &marker).unwrap();
        assert!(open().is_err());
        fs::remove_file(&marker).unwrap();
        fs::rename(other, &marker).unwrap();
        fs::remove_file(&store).unwrap();
        assert!(open().is_err());
        assert!(!store.exists());
    }
}
