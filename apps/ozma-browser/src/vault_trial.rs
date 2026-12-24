//! Opt-in native toolbar trial. No page inputs, JavaScript bridge or DOM access.
use super::*;
use ozma_mesh_vault::{
    broker::{Action, Binding, Broker, Grant, Outcome},
    contract::{Error, Reference, Secret},
    destination::{check, Document},
    native::Native,
};
use std::os::unix::fs::PermissionsExt;

const ORIGIN: &str = "https://127.0.0.1:8443";
const PAGE: &str = "https://127.0.0.1:8443/a";

#[derive(Default)]
pub(super) struct Trial {
    generation: Cell<u64>,
    committed: Cell<bool>,
    session: RefCell<Option<Session>>,
}
struct Session {
    broker: Broker<Native>,
    _dir: tempfile::TempDir,
    binding: Binding,
}
impl Session {
    fn new(generation: u64) -> Result<Self, Error> {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|_| Error::Unavailable)?;
        let provider = Native::create(
            &dir.path().join("fixture"),
            "demo/test/private",
            Secret::new(rand::random::<[u8; 32]>().to_vec())?,
        )?;
        Ok(Self {
            broker: Broker::new(provider, "demo", "test", "private")?,
            _dir: dir,
            binding: Binding {
                mesh: "demo".into(),
                tenant: "test".into(),
                principal: "fixture".into(),
                device: "local".into(),
                session_generation: 1,
                app_digest: [1; 32],
                instance: rand::random(),
                destination_id: rand::random(),
                item: Reference::parse("vault://private/fixture")?,
                purpose: "simulation".into(),
                audience: "loopback".into(),
                destination_generation: generation,
                action: Action::Create,
            },
        })
    }
}
impl Trial {
    pub(super) fn invalidate(&self) {
        self.committed.set(false);
        self.session.take();
        self.generation.set(self.generation.get().saturating_add(1));
    }
    pub(super) fn load(&self, event: i32) {
        match event {
            0 | 1 => self.invalidate(),
            2 => self.committed.set(true),
            3 => {}
            _ => self.invalidate(),
        }
    }
    fn step(&self, live: impl Fn() -> bool) -> Result<&'static str, Error> {
        let generation = self.generation.get();
        let valid = || {
            generation != 0
                && generation != u64::MAX
                && self.committed.get()
                && self.generation.get() == generation
                && live()
        };
        if !valid() {
            self.session.take();
            return Err(Error::Denied);
        }
        let mut session = match self.session.take() {
            Some(s) => s,
            None => Session::new(generation)?,
        };
        let b = &mut session.binding;
        if b.destination_generation != generation {
            return Err(Error::Denied);
        }
        let input = match b.action {
            Action::Create => Some(Secret::new(vec![1])?),
            Action::Replace(1) => Some(Secret::new(vec![2])?),
            _ => None,
        };
        session.broker.install(vec![Grant {
            binding: b.clone(),
            expires: Instant::now() + Duration::from_secs(5),
        }])?;
        let h = session.broker.authorize(b, valid())?;
        let result = session.broker.consume(&h, b, valid(), input)?;
        session.broker.revoke_all();
        let (next, message) = match (b.action, result) {
            (Action::Create, Outcome::Written(1)) => (
                Action::Replace(1),
                "Test marker saved. Click Vault test to update.",
            ),
            (Action::Replace(1), Outcome::Written(2)) => (
                Action::Deliver(2),
                "Test marker updated. Click Vault test to verify.",
            ),
            (Action::Deliver(2), Outcome::Delivered(v)) if v.expose() == [2] => (
                Action::Delete(2),
                "Test marker verified internally. Click Vault test to delete.",
            ),
            (Action::Delete(2), Outcome::Deleted) => {
                return Ok("Test marker deleted. Trial closed.")
            }
            _ => return Err(Error::Unavailable),
        };
        b.action = next;
        self.session.replace(Some(session));
        Ok(message)
    }
}

pub(super) unsafe fn clicked(s: &Ui) {
    let result = s.vault.step(|| {
        if !s.alive.get()
            || s.provisional.get()
            || s.browser
                .upgrade()
                .is_none_or(|browser| browser.current_page() != s.page)
            || webkit_web_view_is_loading(s.view) != 0
        {
            return false;
        }
        let uri = text(webkit_web_view_get_uri(s.view));
        let mut cert = ptr::null_mut();
        let mut errors = 0;
        let tls = webkit_web_view_get_tls_info(s.view, &mut cert, &mut errors) != 0
            && !cert.is_null()
            && errors == 0;
        let generation = s.vault.generation.get();
        uri == PAGE
            && check(
                ORIGIN,
                generation,
                Document {
                    committed: &uri,
                    action: PAGE,
                    generation,
                    main_frame: true,
                    tls_verified: tls,
                    mixed_content: false,
                    opaque: false,
                },
            )
            .is_ok()
    });
    let message =
        result.unwrap_or("Vault test unavailable. Requires the verified local HTTPS fixture.");
    println!("vault-trial: {message}");
    s.message(message);
}

#[test]
fn lifecycle_and_navigation() {
    let trial = Trial::default();
    assert_eq!(trial.step(|| true), Err(Error::Denied));
    trial.load(0);
    trial.load(2);
    assert_eq!(trial.step(|| false), Err(Error::Denied));
    for expected in ["saved", "updated", "verified", "deleted"] {
        assert!(trial.step(|| true).unwrap().contains(expected));
    }
    assert!(trial.session.borrow().is_none());
    trial.step(|| true).unwrap();
    trial.invalidate();
    assert!(trial.session.borrow().is_none());
    assert_eq!(trial.step(|| true), Err(Error::Denied));
}
