//! Disposable two-client exercise. No arguments, user secrets, or persistent state.
use ozma_mesh_vault::{broker::*, contract::*, native::Native};
use rand::{rngs::OsRng, RngCore};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

fn main() -> Result<(), Error> {
    if std::env::args_os().len() != 1 {
        return Err(Error::InvalidRequest);
    }
    let mut temp = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = temp.tempdir().map_err(|_| Error::Unavailable)?;
    let db = dir.path().join("fixture.db");
    let mut factor = Zeroizing::new([0; 32]);
    OsRng
        .try_fill_bytes(&mut *factor)
        .map_err(|_| Error::Unavailable)?;
    let key = || Secret::new(factor.to_vec());
    let mut binding = Binding {
        mesh: "demo".into(),
        tenant: "team".into(),
        principal: "test".into(),
        device: "device".into(),
        session_generation: 1,
        app_digest: [1; 32],
        instance: [1; 16],
        destination_id: [2; 16],
        item: Reference::parse("vault://private/entry")?,
        purpose: "desktop-save".into(),
        audience: "demo-service".into(),
        destination_generation: 1,
        action: Action::Create,
    };
    let namespace = "demo/team/private";
    let mut old = None;
    for action in [Action::Create, Action::Deliver(1)] {
        let writing = action == Action::Create;
        let provider = if writing {
            Native::create(&db, namespace, key()?)?
        } else {
            binding.app_digest = [2; 32];
            binding.instance = [2; 16];
            binding.purpose = "cli-use".into();
            binding.action = action;
            Native::open(&db, namespace, key()?)?
        };
        let mut b = Broker::new(provider, "demo", "team", "private")?;
        b.install(vec![Grant {
            binding: binding.clone(),
            expires: Instant::now() + Duration::from_secs(30),
        }])?;
        if let Some(ref previous) = old {
            assert!(matches!(
                b.consume(previous, &binding, true, None),
                Err(Error::Spent)
            ));
        }
        let h = b.authorize(&binding, true)?;
        let input = if writing {
            Some(Secret::new(b"synthetic-only".to_vec())?)
        } else {
            None
        };
        match b.consume(&h, &binding, true, input)? {
            Outcome::Written(1) if writing => println!("desktop fixture: created revision 1"),
            Outcome::Delivered(v) if !writing && v.expose() == b"synthetic-only" => {
                println!("CLI fixture: verified revision 1 after reopen")
            }
            _ => return Err(Error::Unavailable),
        }
        old = Some(b.authorize(&binding, true)?);
        b.lock();
    }
    dir.close().map_err(|_| Error::Unavailable)?;
    println!("Prior handle refused; vault locked and fixture removed.");
    Ok(())
}
