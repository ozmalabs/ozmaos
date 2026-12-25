//! Synthetic toolbar profile. Only fixed control bytes cross the private socket.
use super::*;
use ozma_mesh_vault::{
    broker::{Action, Binding, Broker, Grant, Outcome},
    contract::{Error, Reference, Secret},
    destination::{check, Document},
    native::Native,
    pinned::Pinned,
    routing::{Capabilities, Route},
};
use std::{
    io::{self, Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::{fs::PermissionsExt, net::UnixStream},
    },
    process::{Child, Command, Stdio},
};

const PAGE: &str = "https://127.0.0.1:8443/a";
const DENIED: &str = "Vault test unavailable. Requires the verified local HTTPS fixture.";
const RECEIPTS: [&str; 4] = [
    "Test marker saved. Click Vault test to update.",
    "Test marker updated. Click Vault test to verify.",
    "Test marker verified internally. Click Vault test to delete.",
    "Test marker deleted. Trial closed.",
];

/// The helper receives no URLs, file paths, credential values or caller identities.
/// It owns a single disposable provider. The parent supplies a generation and
/// confirms each step only after checking the current view again.
pub(crate) fn serve() -> Result<(), Error> {
    let unavailable = |_: io::Error| Error::Unavailable;
    let mut sock = UnixStream::from(
        io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(unavailable)?,
    );
    sock.set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(unavailable)?;
    let mut header = [0; 8];
    sock.read_exact(&mut header).map_err(unavailable)?;
    let generation = u64::from_be_bytes(header);
    if generation == 0 || generation == u64::MAX {
        return Err(Error::Denied);
    }
    let dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(unavailable)?;
    let provider = Native::create(
        &dir.path().join("fixture"),
        "demo/test/private",
        Secret::new(rand::random::<[u8; 32]>().to_vec())?,
    )?;
    let provider = Pinned::new(
        Route {
            namespace: "demo/test/private",
            provider: "native",
            generation: 1,
        },
        Capabilities::FULL,
        provider,
        Duration::from_secs(120),
    )?;
    let mut broker = Broker::new(provider, "demo", "test", "private")?;
    let mut binding = Binding {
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
    };
    for (step, action) in [
        Action::Create,
        Action::Replace(1),
        Action::Deliver(2),
        Action::Delete(2),
    ]
    .into_iter()
    .enumerate()
    {
        let mut request = [0];
        if sock.read(&mut request).map_err(unavailable)? == 0 {
            return Ok(());
        }
        if request[0] != step as u8 {
            return Err(Error::Denied);
        }
        binding.action = action;
        broker.install(vec![Grant {
            binding: binding.clone(),
            expires: Instant::now() + Duration::from_secs(5),
        }])?;
        let handle = broker.authorize(&binding, true)?;
        sock.write_all(b"?").map_err(unavailable)?;
        sock.read_exact(&mut request).map_err(unavailable)?;
        if request != *b"!" {
            return Err(Error::Denied);
        }
        let input = match step {
            0 | 1 => Some(Secret::new(vec![step as u8 + 1])?),
            _ => None,
        };
        match (step, broker.consume(&handle, &binding, true, input)?) {
            (0, Outcome::Written(1)) | (1, Outcome::Written(2)) | (3, Outcome::Deleted) => {}
            (2, Outcome::Delivered(v)) if v.expose() == [2] => {}
            _ => return Err(Error::Unavailable),
        }
        broker.revoke_all();
        sock.write_all(&[step as u8]).map_err(unavailable)?;
    }
    broker.lock();
    Ok(())
}

// Bound simultaneous Argon2 allocations, including helpers still being reaped.
static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        BUSY.store(false, std::sync::atomic::Ordering::Release);
    }
}
struct Peer {
    permit: Option<Permit>,
    child: Option<Child>,
    socket: UnixStream,
    step: u8,
}
impl Peer {
    fn start(generation: u64) -> io::Result<Self> {
        if BUSY.swap(true, std::sync::atomic::Ordering::Acquire) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let permit = Permit;
        let (mut socket, other) = UnixStream::pair()?;
        socket.set_nonblocking(true)?;
        socket.write_all(&generation.to_be_bytes())?;
        let child = Command::new(std::env::current_exe()?)
            .arg("--vault-fixture-child")
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(other)))
            .stdout(Stdio::null())
            .spawn()?;
        Ok(Self {
            permit: Some(permit),
            child: Some(child),
            socket,
            step: 0,
        })
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        // Reap off the main loop, including cancellation during Argon2.
        if let Some(mut child) = self.child.take() {
            let permit = self.permit.take();
            thread::spawn(move || {
                let _permit = permit;
                let end = Instant::now() + Duration::from_secs(5);
                while Instant::now() < end {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                let _ = child.kill();
                let _ = child.wait();
            });
        }
    }
}

#[derive(Default)]
pub(super) struct Trial {
    generation: Cell<u64>,
    committed: Cell<bool>,
    peer: RefCell<Option<Peer>>,
    timer: Cell<u32>,
    prompt: Cell<Obj>,
}
impl Trial {
    pub(super) fn cancel(&self) {
        let prompt = self.prompt.get();
        if !prompt.is_null() {
            unsafe {
                gtk_dialog_response(prompt, -6);
            }
        }
        let id = self.timer.replace(0);
        if id != 0 {
            unsafe {
                g_source_remove(id);
            }
        }
        self.peer.take();
    }
    pub(super) fn invalidate(&self) {
        self.cancel();
        self.committed.set(false);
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
}
impl Drop for Trial {
    fn drop(&mut self) {
        self.cancel();
    }
}

unsafe fn live(s: &Ui, generation: u64) -> bool {
    if !s.alive.get()
        || !s.vault.committed.get()
        || generation == u64::MAX
        || s.provisional.get()
        || s.browser
            .upgrade()
            .is_none_or(|b| b.current_page() != s.page)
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
    uri == PAGE
        && check(
            "https://127.0.0.1:8443",
            generation,
            Document {
                committed: &uri,
                action: PAGE,
                generation: s.vault.generation.get(),
                main_frame: true,
                tls_verified: tls,
                mixed_content: false,
                opaque: false,
            },
        )
        .is_ok()
}
struct Pending {
    ui: Weak<Ui>,
    generation: u64,
    deadline: Instant,
    confirmed: Cell<bool>,
}
unsafe extern "C" fn release_pending(data: Obj) {
    drop(Box::from_raw(data.cast::<Pending>()));
}
unsafe fn report(s: &Ui, msg: &str) {
    println!("vault-trial: {msg}");
    s.message(msg);
}
unsafe extern "C" fn tick(data: Obj) -> i32 {
    let pending = &*data.cast::<Pending>();
    let Some(s) = pending.ui.upgrade() else {
        return 0;
    };
    let mut message = DENIED;
    if Instant::now() < pending.deadline && live(&s, pending.generation) {
        if let Some(peer) = s.vault.peer.borrow_mut().as_mut() {
            let mut reply = [0];
            match peer.socket.read(&mut reply) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return 1,
                Ok(1) if reply == *b"?" && !pending.confirmed.replace(true) => {
                    if peer.socket.write_all(b"!").is_ok() {
                        return 1;
                    }
                }
                Ok(1) if pending.confirmed.get() && reply[0] == peer.step => {
                    message = RECEIPTS[peer.step as usize];
                    peer.step += 1;
                }
                _ => {}
            }
        }
    }
    s.vault.timer.set(0);
    if message == DENIED || message == RECEIPTS[3] {
        s.vault.peer.take();
    }
    if s.alive.get() {
        report(&s, message);
    }
    0
}

unsafe extern "C" {
    fn gtk_dialog_new() -> Obj;
    fn gtk_dialog_get_content_area(dialog: Obj) -> Obj;
    fn gtk_dialog_add_button(dialog: Obj, text: Str, response: i32) -> Obj;
    fn gtk_dialog_set_default_response(dialog: Obj, response: i32);
    fn gtk_dialog_run(dialog: Obj) -> i32;
    fn gtk_dialog_response(dialog: Obj, response: i32);
    fn gtk_window_set_transient_for(dialog: Obj, parent: Obj);
}

unsafe extern "C" fn expire(dialog: Obj) -> i32 {
    gtk_dialog_response(dialog, -6);
    1
}

unsafe fn approve(s: &Ui) -> bool {
    let Some(browser) = s.browser.upgrade() else {
        return false;
    };
    let step = s.vault.peer.borrow().as_ref().map_or(0, |p| p.step);
    let (title, request) = match step {
        0 => (c"Vault trial - Save", c"Save a disposable test marker?"),
        1 => (
            c"Vault trial - Update",
            c"Replace the saved test marker at revision 1?",
        ),
        2 => (
            c"Vault trial - Verify",
            c"Verify revision 2 inside the broker?",
        ),
        3 => (
            c"Vault trial - Delete",
            c"Delete revision 2 and close the trial?",
        ),
        _ => return false,
    };
    let dialog = gtk_dialog_new();
    gtk_window_set_transient_for(dialog, browser.window);
    gtk_window_set_title(dialog, title.as_ptr());
    let area = gtk_dialog_get_content_area(dialog);
    gtk_container_set_border_width(area, 24);
    for text in [
        c"Ozma Browser · simulation only",
        c"https://127.0.0.1:8443/a",
        request,
        c"Denies automatically after 10 seconds.",
    ] {
        gtk_container_add(area, gtk_label_new(text.as_ptr()));
    }
    let deny = gtk_dialog_add_button(dialog, c"Deny".as_ptr(), -6);
    gtk_dialog_add_button(dialog, c"Allow once".as_ptr(), 1);
    gtk_dialog_set_default_response(dialog, -6);
    gtk_widget_grab_focus(deny);
    s.vault.prompt.set(dialog);
    let deadline = Instant::now() + Duration::from_secs(10);
    let source = g_timeout_add(10_000, expire, dialog);
    gtk_widget_show_all(dialog);
    let approved = source != 0 && gtk_dialog_run(dialog) == 1 && Instant::now() < deadline;
    s.vault.prompt.set(ptr::null_mut());
    if source != 0 {
        g_source_remove(source);
    }
    gtk_widget_destroy(dialog);
    approved
}

pub(super) unsafe fn clicked(s: &Rc<Ui>) {
    let generation = s.vault.generation.get();
    if s.vault.timer.get() != 0 || !s.vault.prompt.get().is_null() {
        return;
    }
    if !live(s, generation) {
        s.vault.cancel();
        report(s, DENIED);
        return;
    }
    // GTK runs a nested loop while prompting. Recheck the view and generation
    // before starting any helper or sending a request, including after denial.
    let approved = approve(s);
    if !s.alive.get() {
        return;
    }
    if !approved || !live(s, generation) {
        report(s, "Operation denied.");
        return;
    }
    let sent = {
        let mut slot = s.vault.peer.borrow_mut();
        if slot.is_none() {
            *slot = Peer::start(generation).ok();
        }
        slot.as_mut()
            .is_some_and(|p| p.socket.write_all(&[p.step]).is_ok())
    };
    if !sent {
        s.vault.cancel();
        report(s, DENIED);
        return;
    }
    let pending = Box::new(Pending {
        ui: Rc::downgrade(s),
        generation,
        deadline: Instant::now() + Duration::from_secs(10),
        confirmed: Cell::new(false),
    });
    let id = g_timeout_add_full(0, 20, tick, Box::into_raw(pending).cast(), release_pending);
    s.vault.timer.set(id);
    s.message("Waiting for the disposable vault broker…");
}

#[test]
fn navigation_invalidates_commit() {
    let trial = Trial::default();
    trial.load(0);
    trial.load(2);
    let before = trial.generation.get();
    assert!(trial.committed.get());
    trial.invalidate();
    assert!(!trial.committed.get());
    assert_ne!(before, trial.generation.get());
}
