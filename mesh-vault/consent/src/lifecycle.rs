//! Isolated UI-to-provider test. No WebKit access or external inputs.
use super::{check, prompt, Document, ExitCode, Fixture};
use ozma_mesh_vault::{
    broker::*,
    contract::{Error, Reference, Secret},
    native::Native,
};
use std::{
    ffi::CStr,
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(super) enum Step {
    Save,
    Update,
    Navigate,
    Verify,
    Remove,
}
impl Step {
    pub(super) fn title(self) -> &'static CStr {
        match self {
            Self::Save => c"Vault trial - Save",
            Self::Update => c"Vault trial - Update",
            Self::Navigate => c"Vault trial - Navigate",
            Self::Verify => c"Vault trial - Verify",
            Self::Remove => c"Vault trial - Remove",
        }
    }
    pub(super) fn label(self) -> &'static CStr {
        match self {
            Self::Save=>c"Example Browser • https://login.example.test\nSave a disposable test marker?",
            Self::Update=>c"Example Browser • https://login.example.test\nReplace the test marker at revision 1?",
            Self::Navigate=>c"Example Browser • https://login.example.test\nSimulate navigation during approval? Verification must be refused.",
            Self::Verify=>c"Example Browser • https://login.example.test\nVerify revision 2 inside this simulation once?",
            Self::Remove=>c"Example Browser • https://login.example.test\nDelete revision 2 from the simulation?",
        }
    }
}
pub(super) fn valid(generation: u64) -> bool {
    check(
        "https://login.example.test",
        1,
        Document {
            committed: "https://login.example.test/sign-in",
            action: "https://login.example.test/submit",
            generation,
            main_frame: true,
            tls_verified: true,
            mixed_content: false,
            opaque: false,
        },
    )
    .is_ok()
}
fn exercise() -> Result<(), Error> {
    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|_| Error::Unavailable)?;
    let provider = Native::create(
        &root.path().join("demo"),
        "demo/test/private",
        Secret::new(rand::random::<[u8; 32]>().to_vec())?,
    )?;
    let mut broker = Broker::new(provider, "demo", "test", "private")?;
    let mut b = Binding {
        mesh: "demo".into(),
        tenant: "test".into(),
        principal: "example".into(),
        device: "local".into(),
        session_generation: 1,
        app_digest: [1; 32],
        instance: [2; 16],
        destination_id: [3; 16],
        item: Reference::parse("vault://private/marker")?,
        purpose: "simulation".into(),
        audience: "login.example.test".into(),
        destination_generation: 1,
        action: Action::Create,
    };
    use Step::*;
    for step in [Save, Update, Navigate, Verify, Remove] {
        b.action = match step {
            Save => Action::Create,
            Update => Action::Replace(1),
            Navigate | Verify => Action::Deliver(2),
            Remove => Action::Delete(2),
        };
        broker.install(vec![Grant {
            binding: b.clone(),
            expires: Instant::now() + Duration::from_secs(15),
        }])?;
        if !prompt(Fixture::Trial(step)) {
            broker.lock();
            return Err(Error::Denied);
        }
        let h = broker.authorize(&b, valid(1))?;
        let input = match step {
            Save => Some(Secret::new(vec![1])?),
            Update => Some(Secret::new(vec![2])?),
            _ => None,
        };
        let observed = if matches!(step, Navigate) { 2 } else { 1 };
        match (step, broker.consume(&h, &b, valid(observed), input)) {
            (Save, Ok(Outcome::Written(1)))
            | (Update, Ok(Outcome::Written(2)))
            | (Navigate, Err(Error::Denied))
            | (Remove, Ok(Outcome::Deleted)) => {}
            (Verify, Ok(Outcome::Delivered(v))) if v.expose() == [2] => {}
            _ => return Err(Error::Unavailable),
        }
        if !matches!(broker.consume(&h, &b, true, None), Err(Error::Spent)) {
            return Err(Error::Unavailable);
        }
    }
    broker.lock();
    if broker.counters().dispatched != 4 {
        return Err(Error::Unavailable);
    }
    drop(broker);
    root.close().map_err(|_| Error::Unavailable)
}
pub(super) fn run() -> ExitCode {
    unsafe { super::alarm(75) };
    if exercise().is_ok() {
        println!("SIMULATION lifecycle verified");
        ExitCode::SUCCESS
    } else {
        println!("SIMULATION stopped");
        ExitCode::FAILURE
    }
}
