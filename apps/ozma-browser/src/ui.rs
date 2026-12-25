//! One GTK main loop, one ephemeral WebKit context. All callbacks run on the
//! GTK thread. No web content receives a reference to shell state.
#[path = "ffi.rs"]
mod ffi;
#[path = "residency.rs"]
mod residency;
#[path = "tabs.rs"]
mod tabs;
#[cfg(feature = "vault-trial")]
#[path = "vault_trial.rs"]
pub(crate) mod vault_trial;
use crate::policy;
use ffi::*;
use residency::{Home, Pressure};
use std::{
    cell::{Cell, RefCell},
    ffi::{CStr, CString},
    ptr,
    rc::{Rc, Weak},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use tabs::Tabs;

struct Browser {
    window: Obj,
    book: Obj,
    context: Obj,
    javascript: bool,
    home: CString,
    native_home: Option<CString>,
    alive: Cell<bool>,
    tabs: RefCell<Tabs<Rc<Slot>>>,
    pressure: Option<RefCell<Pressure>>,
}

// The page and its header survive suspension. Dropping the entire inner
// shell keeps old signal closures isolated from any replacement view.
struct Slot {
    browser: Weak<Browser>,
    page: Obj,
    label: Obj,
    alive: Cell<bool>,
    content: RefCell<Option<Rc<Ui>>>,
}

struct Ui {
    browser: Weak<Browser>,
    page: Obj,
    root: Obj,
    label: Obj,
    view: Obj,
    // A native shell is replaced wholesale on first accepted navigation.
    native: bool,
    back: Obj,
    forward: Obj,
    reload: Obj,
    address: Obj,
    progress: Obj,
    status: Obj,
    alive: Cell<bool>,
    home: Cell<Home>,
    loading_home: Cell<bool>,
    provisional: Cell<bool>,
    #[cfg(feature = "vault-trial")]
    vault: vault_trial::Trial,
    committed: RefCell<String>,
    retry: RefCell<Option<String>>,
}

// Each GClosure holds one strong reference, including during reentrant signal
// emission. Widgets are borrowed from the window hierarchy only while alive.
unsafe extern "C" fn release<T>(data: Obj, _: Obj) {
    drop(Rc::from_raw(data.cast::<T>()));
}

// GCallback erases the function signature. Each connection below specifies
// the signal's ABI, excluding the instance and trailing user_data pointers.
macro_rules! on {
    ($ui:expr, $object:expr, $signal:literal, |$s:ident $(, $arg:ident: $ty:ty)*| -> $ret:ty $body:block) => {{
        on!(Ui; $ui, $object, $signal, |$s $(, $arg: $ty)*| -> $ret $body);
    }};
    ($kind:ty; $ui:expr, $object:expr, $signal:literal, |$s:ident $(, $arg:ident: $ty:ty)*| -> $ret:ty $body:block) => {{
        unsafe extern "C" fn callback(_: Obj, $($arg: $ty,)* data: Obj) -> $ret {
            let data = data.cast::<$kind>();
            Rc::increment_strong_count(data);
            let $s = Rc::from_raw(data);
            if !$s.alive.get() { return Default::default(); }
            $body
        }
        g_signal_connect_data($object, concat!($signal, "\0").as_ptr().cast(),
            std::mem::transmute::<*const (), Callback>(callback as *const ()),
            Rc::into_raw(Rc::clone($ui)).cast_mut().cast(), release::<$kind>, 0);
    }};
}

unsafe fn text(value: Str) -> String {
    if value.is_null() {
        String::new()
    } else {
        CStr::from_ptr(value).to_string_lossy().into_owned()
    }
}

unsafe fn named(widget: Obj, name: &CStr) -> Obj {
    gtk_widget_set_name(widget, name.as_ptr());
    widget
}

unsafe fn button(row: Obj, name: &CStr, label: &CStr, tip: &CStr) -> Obj {
    let widget = named(gtk_button_new_with_label(label.as_ptr()), name);
    gtk_widget_set_tooltip_text(widget, tip.as_ptr());
    gtk_box_pack_start(row, widget, 0, 1, 0);
    widget
}

#[derive(Debug, PartialEq)]
enum Shell<'a> {
    Native(&'a CStr),
    Web,
    Restore,
}

impl<'a> Shell<'a> {
    fn new(heading: Option<&'a CStr>, initial: Option<&str>) -> Self {
        match (heading, initial) {
            (Some(heading), None) => Self::Native(heading),
            _ => Self::Web,
        }
    }
}

fn js_status(enabled: bool) -> &'static str {
    if enabled {
        "Enabled"
    } else {
        "Disabled"
    }
}

const LINKS: [(&CStr, &str); 3] = [
    (c"OzmaOS", "https://github.com/ozmalabs/ozmaos"),
    (c"MDN Web Docs", "https://developer.mozilla.org/"),
    (c"Wikipedia", "https://www.wikipedia.org/"),
];

unsafe fn style_home(window: Obj) {
    let provider = gtk_css_provider_new();
    let css = include_str!("home.css");
    gtk_css_provider_load_from_data(
        provider,
        css.as_ptr().cast(),
        css.len() as isize,
        ptr::null_mut(),
    );
    gtk_style_context_add_provider_for_screen(gtk_widget_get_screen(window), provider, 600);
    g_object_unref(provider);
}

unsafe fn build_home(ui: &Rc<Ui>, heading: &CStr, javascript: bool) {
    unsafe fn label(parent: Obj, name: &CStr, value: &CStr) {
        let child = named(gtk_label_new(value.as_ptr()), name);
        gtk_label_set_xalign(child, 0.0);
        gtk_box_pack_start(parent, child, 0, 1, 0);
    }
    gtk_widget_set_can_focus(ui.view, 1);
    let column = named(gtk_box_new(1, 0), c"ozma-home-column");
    gtk_widget_set_halign(column, 3); // GTK_ALIGN_CENTER
    gtk_box_pack_start(ui.view, column, 0, 1, 0);
    let brand = gtk_box_new(0, 14);
    gtk_box_pack_start(column, brand, 0, 1, 0);
    label(brand, c"ozma-mark", c"");
    label(brand, c"ozma-brand", c"OZMA BROWSER");
    label(column, c"ozma-greeting", heading);
    let hint = gtk_box_new(0, 5);
    gtk_box_pack_start(column, hint, 0, 1, 0);
    label(hint, c"ozma-hint", c"Press");
    label(hint, c"ozma-key", c"Ctrl");
    label(hint, c"ozma-hint", c"+");
    label(hint, c"ozma-key", c"L");
    label(hint, c"ozma-hint", c"to enter a web address.");
    let nav = named(gtk_box_new(0, 16), c"ozma-links");
    gtk_box_pack_start(column, nav, 0, 1, 0);
    // Ordinary buttons keep activation inside the shell's HTTP(S) policy.
    macro_rules! link {
        ($i:literal) => {{
            let (caption, uri) = LINKS[$i];
            let link = button(
                nav,
                c"ozma-start-link",
                caption,
                &CString::new(uri).unwrap(),
            );
            on!(ui, link, "clicked", |s| -> () { s.navigate(LINKS[$i].1) });
        }};
    }
    link!(0);
    link!(1);
    link!(2);
    let footer = CString::new(format!(
        "Temporary session   ·   Page JavaScript: {}",
        js_status(javascript)
    ))
    .unwrap();
    label(column, c"ozma-footer", &footer);
}

impl Ui {
    unsafe fn eligible(&self) -> bool {
        self.alive.get()
            && !self.native
            && self.home.get() == Home::Ready
            && !self.loading_home.get()
            && !self.provisional.get()
            && self.retry.borrow().is_none()
            && self.committed.borrow().is_empty()
            && text(gtk_entry_get_text(self.address)).is_empty()
            && webkit_web_view_is_loading(self.view) == 0
            && webkit_web_view_can_go_back(self.view) == 0
            && webkit_web_view_can_go_forward(self.view) == 0
            && text(webkit_web_view_get_uri(self.view)) == "about:blank"
            && text(webkit_web_view_get_title(self.view)) == "Home"
    }

    unsafe fn title(&self, active: bool) {
        let raw = if self.native {
            "Home".into()
        } else {
            text(webkit_web_view_get_title(self.view))
        };
        let title: String = raw
            .chars()
            .filter(|c| {
                !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
            .take(160)
            .collect();
        let title = title.trim();
        let label = if title.is_empty() { "New tab" } else { title };
        if let Ok(label) = CString::new(label) {
            gtk_label_set_text(self.label, label.as_ptr());
        }
        if active {
            if let Some(browser) = self.browser.upgrade() {
                if title.is_empty() {
                    gtk_window_set_title(browser.window, c"Ozma Browser".as_ptr());
                } else if let Ok(title) = CString::new(format!("{title} — Ozma Browser")) {
                    gtk_window_set_title(browser.window, title.as_ptr());
                }
            }
        }
    }

    unsafe fn message(&self, message: &str) {
        if message.is_empty() {
            gtk_widget_hide(self.status);
        } else if let Ok(message) = CString::new(message) {
            gtk_label_set_text(self.status, message.as_ptr());
            gtk_widget_show(self.status);
        }
    }

    unsafe fn focus_address(&self) {
        gtk_widget_grab_focus(self.address);
        gtk_editable_select_region(self.address, 0, -1);
    }

    unsafe fn restore_address(&self) {
        let uri = self.committed.borrow().clone();
        if let Ok(uri) = CString::new(uri) {
            gtk_entry_set_text(self.address, uri.as_ptr());
        }
    }

    unsafe fn update_uri(&self) {
        let uri = text(webkit_web_view_get_uri(self.view));
        if uri == "about:blank" || policy::allowed(&uri) {
            self.committed.replace(if uri == "about:blank" {
                String::new()
            } else {
                uri
            });
            if gtk_widget_has_focus(self.address) == 0 {
                self.restore_address();
            }
        }
    }

    unsafe fn controls(&self) {
        if self.native {
            gtk_widget_set_sensitive(self.back, 0);
            gtk_widget_set_sensitive(self.forward, 0);
            return;
        }
        gtk_widget_set_sensitive(self.back, webkit_web_view_can_go_back(self.view));
        gtk_widget_set_sensitive(self.forward, webkit_web_view_can_go_forward(self.view));
        let busy = webkit_web_view_is_loading(self.view) != 0;
        let label = if busy { c"Stop" } else { c"Reload" };
        gtk_button_set_label(self.reload, label.as_ptr());
        gtk_progress_bar_set_fraction(
            self.progress,
            if busy {
                webkit_web_view_get_estimated_load_progress(self.view)
            } else {
                0.0
            },
        );
    }

    unsafe fn navigate(&self, uri: &str) {
        self.home.set(Home::Protected);
        if !policy::allowed(uri) {
            self.message("Blocked address. Only HTTP and HTTPS are available.");
            return;
        }
        if self.native {
            let Some(browser) = self.browser.upgrade() else {
                return;
            };
            let Some(slot) = browser.find(self.page) else {
                return;
            };
            self.alive.set(false);
            let web = browser.populate(&slot, Shell::Web);
            gtk_widget_destroy(self.root);
            web.title(browser.current_page() == self.page);
            web.navigate(uri);
            return;
        }
        if let Ok(uri) = CString::new(uri) {
            self.loading_home.set(false);
            gtk_widget_grab_focus(self.view);
            self.restore_address();
            webkit_web_view_load_uri(self.view, uri.as_ptr());
        }
    }

    unsafe fn submit(&self) {
        match policy::normalize(&text(gtk_entry_get_text(self.address))) {
            Ok(uri) => self.navigate(&uri),
            Err(error) => {
                self.message(&error);
                self.focus_address();
            }
        }
    }

    unsafe fn show_home(&self) {
        self.home.set(Home::Protected);
        self.load_home();
    }

    unsafe fn load_home(&self) {
        if self.native {
            self.message("");
            self.restore_address();
            self.focus_address();
            return;
        }
        webkit_web_view_stop_loading(self.view);
        self.loading_home.set(true);
        let Some(browser) = self.browser.upgrade() else {
            return;
        };
        webkit_web_view_load_html(self.view, browser.home.as_ptr(), c"about:blank".as_ptr());
        gtk_entry_set_text(self.address, c"".as_ptr());
        self.focus_address();
    }

    unsafe fn reload(&self) {
        self.home.set(Home::Protected);
        let retry = self.retry.take();
        if let Some(uri) = retry {
            self.navigate(&uri);
        } else if self.committed.borrow().is_empty() {
            self.show_home();
        } else {
            gtk_widget_grab_focus(self.view);
            webkit_web_view_reload(self.view);
        }
    }

    unsafe fn history(&self, back: bool) {
        if self.native {
            return;
        }
        self.home.set(Home::Protected);
        gtk_widget_grab_focus(self.view);
        if back {
            webkit_web_view_go_back(self.view);
        } else {
            webkit_web_view_go_forward(self.view);
        }
    }

    unsafe fn key(self: &Rc<Self>, state: u32, key: u32) -> i32 {
        const CTRL: u32 = 4;
        const ALT: u32 = 8;
        match (state, key) {
            #[cfg(feature = "vault-trial")]
            (0, 0xffc5) if !self.native => vault_trial::clicked(self), // F8
            (CTRL, 0x6c) | (ALT, 0x64) | (0, 0xffc3) => self.focus_address(), // L, D, F6
            (CTRL, 0x72) | (0, 0xffc2) => self.reload(),                      // R, F5
            (ALT, 0xff51) => self.history(true),
            (ALT, 0xff53) => self.history(false),
            (ALT, 0xff50) => self.show_home(),
            (0, 0xff1b) => {
                if gtk_widget_has_focus(self.address) != 0 {
                    self.restore_address();
                    gtk_widget_grab_focus(self.view);
                } else if !self.native && webkit_web_view_is_loading(self.view) != 0 {
                    self.home.set(Home::Protected);
                    webkit_web_view_stop_loading(self.view);
                } else {
                    return 0;
                }
            }
            _ => return 0,
        }
        1
    }

    unsafe fn decide(&self, decision: Obj, kind: i32) -> i32 {
        let permit = match kind {
            0 => {
                // WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION
                let action = webkit_navigation_policy_decision_get_navigation_action(decision);
                let request = webkit_navigation_action_get_request(action);
                let uri = text(webkit_uri_request_get_uri(request));
                let host = uri == "about:blank" && self.loading_home.replace(false);
                if !host {
                    self.home.set(Home::Protected);
                }
                policy::allowed(&uri) || host
            }
            2 => webkit_response_policy_decision_is_mime_type_supported(decision) != 0,
            _ => false, // new windows and unknown decisions
        };
        if permit {
            webkit_policy_decision_use(decision);
        } else {
            self.home.set(Home::Protected);
            webkit_policy_decision_ignore(decision);
            self.message(match kind {
                0 => "Blocked navigation. Only HTTP and HTTPS are available.",
                1 => "Pop-up blocked.",
                _ => "Downloads are disabled.",
            });
        }
        1
    }
}

unsafe fn connect(ui: &Rc<Ui>, home: Obj, go: Obj) {
    if !ui.native && ui.home.get() == Home::Requested {
        on!(ui, ui.address, "changed", |s| -> () {
            if !text(gtk_entry_get_text(s.address)).is_empty() {
                s.home.set(Home::Protected);
            }
        });
        // Protect input before a link activation or drop can reach WebKit,
        // even if its asynchronous policy decision has yet to arrive.
        macro_rules! protect_input {
            ($signal:literal) => {
                on!(ui, ui.view, $signal, |s, _event: Obj| -> i32 {
                    s.home.set(Home::Protected);
                    0
                })
            };
        }
        protect_input!("button-press-event");
        protect_input!("key-press-event");
        protect_input!("scroll-event");
        protect_input!("touch-event");
        on!(ui, ui.view, "drag-drop", |s,
                                       _context: Obj,
                                       _x: i32,
                                       _y: i32,
                                       _time: u32|
         -> i32 {
            s.home.set(Home::Protected);
            0
        });
    }
    on!(ui, ui.address, "activate", |s| -> () { s.submit() });
    on!(ui, go, "clicked", |s| -> () { s.submit() });
    on!(ui, home, "clicked", |s| -> () { s.show_home() });
    on!(ui, ui.back, "clicked", |s| -> () { s.history(true) });
    on!(ui, ui.forward, "clicked", |s| -> () { s.history(false) });
    on!(ui, ui.reload, "clicked", |s| -> () {
        s.home.set(Home::Protected);
        if !s.native && webkit_web_view_is_loading(s.view) != 0 {
            webkit_web_view_stop_loading(s.view);
        } else {
            s.reload();
        }
    });
    if ui.native {
        return;
    }
    let view = ui.view;
    on!(ui, view, "focus-in-event", |s, _event: Obj| -> i32 {
        s.restore_address();
        0
    });
    on!(ui, view, "notify::title", |s, _spec: Obj| -> () {
        if let Some(browser) = s.browser.upgrade() {
            s.title(browser.current_page() == s.page);
        }
    });
    on!(ui, view, "notify::estimated-load-progress", |s,
                                                      _spec: Obj|
     -> () {
        s.controls()
    });
    on!(ui, view, "notify::is-loading", |s, _spec: Obj| -> () {
        s.controls()
    });
    on!(ui, view, "notify::uri", |s, _spec: Obj| -> () {
        #[cfg(feature = "vault-trial")]
        s.vault.invalidate();
        if s.home.get() != Home::Protected && text(webkit_web_view_get_uri(s.view)) != "about:blank"
        {
            s.home.set(Home::Protected);
        }
        // pushState, replaceState and fragment navigations can skip load-changed.
        if !s.provisional.get() && webkit_web_view_is_loading(s.view) == 0 {
            s.update_uri();
        }
        s.controls();
    });
    on!(ui, view, "load-changed", |s, event: i32| -> () {
        #[cfg(feature = "vault-trial")]
        s.vault.load(event);
        s.home.set(s.home.get().load(event));
        match event {
            0 => {
                s.provisional.set(true);
                s.retry.take();
                s.message("");
            }
            2 => {
                s.provisional.set(false);
                s.loading_home.set(false);
                s.update_uri();
            }
            3 if !s.provisional.replace(false) => s.update_uri(),
            _ => {}
        }
        s.controls();
    });
    on!(ui, view, "load-failed", |s,
                                  _event: i32,
                                  uri: Str,
                                  error: *const GError|
     -> i32 {
        s.home.set(Home::Protected);
        let error = &*error;
        #[cfg(feature = "vault-trial")]
        s.vault.invalidate();
        // Cancellation and policy interruptions also fire for ordinary navigation.
        if !(error.domain == webkit_network_error_quark() && error.code == 302
            || error.domain == webkit_policy_error_quark() && error.code == 102)
        {
            let uri = text(uri);
            s.retry.replace(policy::allowed(&uri).then_some(uri));
            s.message(&format!(
                "Load failed. Reload to retry. {}",
                text(error.message)
            ));
        }
        if gtk_widget_has_focus(s.address) == 0 {
            s.restore_address();
        }
        1 // suppress WebKit's replacement error document
    });
    on!(ui, view, "web-process-terminated", |s,
                                             _reason: i32|
     -> () {
        s.home.set(Home::Protected);
        s.provisional.set(false);
        s.loading_home.set(false);
        s.message("Web process stopped. Reload to restart, or choose Home.");
        #[cfg(feature = "vault-trial")]
        s.vault.invalidate();
        s.controls();
    });
    on!(ui, view, "decide-policy", |s,
                                    decision: Obj,
                                    kind: i32|
     -> i32 {
        s.decide(decision, kind)
    });
    on!(ui, view, "permission-request", |_s, request: Obj| -> i32 {
        webkit_permission_request_deny(request);
        1
    });
    on!(ui, view, "run-file-chooser", |_s, request: Obj| -> i32 {
        webkit_file_chooser_request_cancel(request);
        1
    });
    on!(ui, view, "authenticate", |_s, request: Obj| -> i32 {
        webkit_authentication_request_cancel(request);
        1
    });
    on!(ui, view, "create", |_s, _action: Obj| -> Obj {
        ptr::null_mut()
    });
    on!(ui, view, "script-dialog", |_s, _dialog: Obj| -> i32 { 1 });
    on!(ui, view, "print", |_s, _operation: Obj| -> i32 { 1 });
    on!(ui, view, "context-menu", |_s,
                                   _menu: Obj,
                                   _event: Obj,
                                   _hit: Obj|
     -> i32 { 1 });
}

impl Slot {
    fn ui(&self) -> Option<Rc<Ui>> {
        self.content.borrow().clone()
    }

    fn invalidate(&self) {
        self.alive.set(false);
        if let Some(ui) = self.ui() {
            ui.alive.set(false);
            #[cfg(feature = "vault-trial")]
            ui.vault.invalidate();
        }
    }
}

struct Monitor {
    browser: Rc<Browser>,
    label: Obj,
    native: bool,
    displayed: Cell<Option<u64>>,
    requests: mpsc::SyncSender<Instant>,
    samples: mpsc::Receiver<(Instant, Option<u64>)>,
}

impl Monitor {
    unsafe fn display(&self, sample: Option<u64>) {
        // Match the reviewed formatter's domain and half-up display precision.
        let tenths = sample
            .filter(|&k| u32::try_from(k).is_ok())
            .map(|k| (k * 10 + 512) / 1024);
        if self.displayed.replace(tenths) == tenths {
            return;
        }
        let value = tenths
            .and(sample)
            .and_then(|k| crate::memory_format::format_pss(k, self.native).ok())
            .and_then(|s| CString::new(s).ok())
            .unwrap_or_default();
        gtk_label_set_text(self.label, value.as_ptr());
    }

    unsafe extern "C" fn tick(data: Obj) -> i32 {
        let m = &*data.cast::<Monitor>();
        let browser = &m.browser;
        if !browser.alive.get() {
            return 1;
        }
        let now = Instant::now();
        // Never queue a second scan behind a slow or stalled one. Missed
        // ticks clear the display and cannot authorize a suspension.
        let result = m.samples.try_recv().ok();
        if result.is_some() {
            let _ = m.requests.try_send(now);
        }
        let sample = result
            .filter(|(start, _)| now.duration_since(*start) <= Duration::from_secs(1))
            .and_then(|(_, kib)| kib);
        m.display(sample);
        if let Some(p) = &browser.pressure {
            let relieve = p.borrow_mut().sample(sample, now);
            if relieve && browser.alive.get() {
                browser.suspend_one(p);
            }
        }
        1
    }
}

unsafe fn monitor(browser: &Rc<Browser>, label: Obj, native: bool) {
    let (requests, work) = mpsc::sync_channel(1);
    let (results, samples) = mpsc::sync_channel(1);
    let worker = thread::Builder::new()
        .name("ozma-pss".into())
        .spawn(move || {
            while let Ok(start) = work.recv() {
                let kib = crate::memory::tree_pss_kib();
                if results.try_send((start, kib)).is_err() {
                    break;
                }
            }
        });
    let _ = requests.try_send(Instant::now());
    let state = Monitor {
        browser: browser.clone(),
        label,
        native,
        displayed: Cell::new(None),
        requests,
        samples,
    };
    // The source runs only on this thread. Remove it before dropping its
    // borrowed state; closing the request channel wakes the idle worker.
    let source = g_timeout_add(500, Monitor::tick, ptr::from_ref(&state).cast_mut().cast());
    gtk_main();
    g_source_remove(source);
    drop(state);
    if let Ok(handle) = worker {
        let _ = handle.join();
    }
}

/// Called once from main. GTK owns the widget tree until window destruction.
pub fn run(
    initial: Option<String>,
    greeting: impl FnOnce() -> Result<String, String>,
    javascript: bool,
    budget_mib: Option<u32>,
    native_format: bool,
    native_home: bool,
) -> Result<(), String> {
    unsafe {
        if gtk_init_check(ptr::null_mut(), ptr::null_mut()) == 0 {
            return Err("Cannot open a GTK display.".into());
        }
        let context = webkit_web_context_new_ephemeral();
        webkit_web_context_set_sandbox_enabled(context, 1);
        if webkit_web_context_get_sandbox_enabled(context) == 0 {
            g_object_unref(context);
            return Err("WebKit sandbox unavailable.".into());
        }
        // WebKit must initialize its main-loop integration before standalone JSC.
        let (markup, heading) = match greeting().and_then(|s| {
            let html = include_str!("home.html")
                .replace("{{greeting}}", &s)
                .replace("{{js}}", js_status(javascript));
            let markup = CString::new(html).map_err(|_| "Invalid home markup")?;
            Ok((
                markup,
                native_home.then(|| CString::new(format!("{s}.")).unwrap()),
            ))
        }) {
            Ok(value) => value,
            Err(error) => {
                g_object_unref(context);
                return Err(error);
            }
        };
        let manager = webkit_web_context_get_website_data_manager(context);
        webkit_website_data_manager_set_tls_errors_policy(manager, 1); // FAIL
        let window = named(gtk_window_new(0), c"ozma-browser");
        if native_home {
            style_home(window);
        }
        gtk_window_set_title(window, c"Ozma Browser".as_ptr());
        gtk_window_set_default_size(window, 1100, 760);
        let book = named(gtk_notebook_new(), c"ozma-tabs");
        gtk_notebook_set_scrollable(book, 1);
        gtk_container_add(window, book);
        let new = named(gtk_button_new_with_label(c"+".as_ptr()), c"ozma-new-tab");
        gtk_widget_set_tooltip_text(new, c"New tab (Ctrl+T)".as_ptr());
        let mut pss = ptr::null_mut();
        let action = if budget_mib.is_some() {
            let row = gtk_box_new(0, 6);
            pss = named(gtk_label_new(ptr::null()), c"ozma-pss");
            gtk_widget_set_tooltip_text(pss, c"Browser process tree PSS".as_ptr());
            gtk_box_pack_start(row, pss, 0, 1, 0);
            gtk_box_pack_start(row, new, 0, 1, 0);
            row
        } else {
            new
        };
        gtk_notebook_set_action_widget(book, action, 1); // GTK_PACK_END
        gtk_widget_show_all(action); // notebook action widgets are internal children
        let browser = Rc::new(Browser {
            window,
            book,
            context,
            javascript,
            home: markup,
            native_home: heading,
            alive: Cell::new(true),
            tabs: RefCell::default(),
            pressure: budget_mib.map(|mib| RefCell::new(Pressure::new(mib))),
        });
        browser.connect(new);
        gtk_widget_show_all(window);
        browser.open(initial);
        if let Some(pressure) = &browser.pressure {
            monitor(&browser, pss, native_format);
            let p = pressure.borrow();
            eprintln!(
                "OZMA_RESIDENCY suspended={} restored={} missing={} pressure={}",
                p.suspended, p.restored, p.missing, p.pressure
            );
        } else {
            gtk_main();
        }
        g_object_unref(context);
    }
    Ok(())
}

impl Browser {
    unsafe fn suspend_one(&self, pressure: &RefCell<Pressure>) {
        let index = gtk_notebook_get_current_page(self.book);
        if index < 0 {
            return;
        }
        let current = gtk_notebook_get_nth_page(self.book, index);
        if self.find(current).is_none() {
            return;
        }
        let slots = self.tabs.borrow().live().to_vec();
        for slot in slots {
            if slot.page == current {
                continue;
            }
            let Some(ui) = slot.ui() else {
                continue;
            };
            if ui.eligible() && self.current_page() == current {
                // The empty GtkBox remains a selectable notebook child. Old
                // callbacks must be inert before synchronous destroy signals.
                ui.alive.set(false);
                slot.content.take();
                pressure.borrow_mut().suspend(Instant::now());
                gtk_widget_destroy(ui.root);
                break;
            }
        }
    }

    unsafe fn current_page(&self) -> Obj {
        gtk_notebook_get_nth_page(self.book, gtk_notebook_get_current_page(self.book))
    }

    fn find(&self, page: Obj) -> Option<Rc<Slot>> {
        self.tabs
            .borrow()
            .live()
            .iter()
            .find(|tab| tab.page == page)
            .cloned()
    }

    unsafe fn connect(self: &Rc<Self>, new: Obj) {
        on!(Browser; self, self.window, "destroy", |s| -> () {
            s.alive.set(false);
            for tab in s.tabs.take().live() { tab.invalidate(); }
            gtk_main_quit();
        });
        on!(Browser; self, self.window, "key-press-event", |s, event: Obj| -> i32 {
            s.key(event)
        });
        on!(Browser; self, new, "clicked", |s| -> () { s.open(None) });
        on!(Browser; self, self.book, "switch-page", |s, page: Obj, _index: u32| -> () {
            #[cfg(feature = "vault-trial")]
            if let Ok(tabs)=s.tabs.try_borrow(){
                for slot in tabs.live(){if let Some(ui)=slot.ui(){ui.vault.cancel();}}
            }
            if let Some(tab) = s.find(page) {
                if let Some(ui) = tab.ui() {
                    ui.title(true);
                } else if let Some(p) = &s.pressure {
                    s.populate(&tab, Shell::Restore);
                    p.borrow_mut().restored += 1;
                }
            }
        });
        on!(Browser; self, self.context, "download-started", |s, download: Obj| -> () {
            let view = webkit_download_get_web_view(download);
            webkit_download_cancel(download);
            let tab = s.tabs.borrow().live().iter().filter_map(|tab| tab.ui()).find(|tab| !tab.native && tab.view == view);
            if let Some(tab) = tab { tab.message("Downloads are disabled."); }
        });
    }

    unsafe fn key(self: &Rc<Self>, event: Obj) -> i32 {
        let (mut key, mut state) = (0, 0);
        gdk_event_get_keyval(event, &mut key);
        gdk_event_get_state(event, &mut state);
        let key = gdk_keyval_to_lower(key);
        const CTRL: u32 = 4;
        const CTRL_SHIFT: u32 = CTRL | 1;
        let state = state & (CTRL_SHIFT | 8);
        let Some(tab) = self.find(self.current_page()) else {
            return 0;
        };
        match (state, key) {
            (CTRL, 0x71) => gtk_window_close(self.window), // Q
            (CTRL, 0x77) => self.close(&tab),              // W
            (CTRL, 0x74) => self.open(None),               // T
            (CTRL_SHIFT, 0x74) => {
                let uri = self.tabs.borrow_mut().reopen();
                if uri.is_some() {
                    self.open(uri);
                }
            }
            (CTRL, 0xff55 | 0xff56) => {
                let current = gtk_notebook_get_current_page(self.book);
                let index = self.tabs.borrow().cycle(current, key == 0xff56);
                if let Some(index) = index {
                    gtk_notebook_set_current_page(self.book, index);
                }
            }
            _ => return tab.ui().map_or(0, |ui| ui.key(state, key)),
        }
        1
    }

    unsafe fn close(&self, tab: &Rc<Slot>) {
        let mut tabs = self.tabs.borrow_mut();
        let Some(index) = tabs.live().iter().position(|item| Rc::ptr_eq(item, tab)) else {
            return;
        };
        if tabs.live().len() == 1 {
            drop(tabs);
            gtk_window_close(self.window);
            return;
        }
        // GTK can emit signals synchronously while removing the selected page.
        tab.invalidate();
        let committed = tab
            .ui()
            .map(|ui| ui.committed.borrow().clone())
            .unwrap_or_default();
        tabs.close(index, &committed);
        drop(tabs);
        gtk_widget_destroy(tab.page);
    }

    unsafe fn open(self: &Rc<Self>, initial: Option<String>) {
        if self.tabs.borrow().full() {
            if let Some(tab) = self.find(self.current_page()).and_then(|tab| tab.ui()) {
                tab.message("Tab limit reached. Close a tab first.");
            }
            return;
        }
        let header = gtk_box_new(0, 4);
        let label = named(gtk_label_new(c"New tab".as_ptr()), c"ozma-tab-title");
        gtk_label_set_ellipsize(label, 3);
        gtk_label_set_width_chars(label, 18);
        gtk_box_pack_start(header, label, 1, 1, 0);
        let close = button(header, c"ozma-close-tab", c"×", c"Close tab (Ctrl+W)");
        let page = gtk_box_new(1, 0);
        let slot = Rc::new(Slot {
            browser: Rc::downgrade(self),
            page,
            label,
            alive: Cell::new(true),
            content: RefCell::default(),
        });
        on!(Slot; &slot, close, "clicked", |s| -> () {
            if let Some(browser) = s.browser.upgrade() { browser.close(&s); }
        });
        let ui = self.populate(
            &slot,
            Shell::new(self.native_home.as_deref(), initial.as_deref()),
        );
        gtk_widget_show_all(header);
        gtk_widget_show(page);
        self.tabs.borrow_mut().push(slot);
        let index = gtk_notebook_append_page(self.book, page, header);
        gtk_notebook_set_current_page(self.book, index);
        if let Some(uri) = initial {
            ui.navigate(&uri);
        } else {
            ui.load_home();
        }
    }

    unsafe fn web_view(&self) -> Obj {
        let view = named(
            webkit_web_view_new_with_context(self.context),
            c"ozma-web-view",
        );
        let settings = webkit_web_view_get_settings(view);
        webkit_settings_set_enable_javascript(settings, self.javascript.into());
        webkit_settings_set_enable_media_stream(settings, 0);
        webkit_settings_set_enable_webrtc(settings, 0);
        webkit_settings_set_enable_fullscreen(settings, 0);
        webkit_settings_set_javascript_can_open_windows_automatically(settings, 0);
        webkit_settings_set_javascript_can_access_clipboard(settings, 0);
        view
    }

    unsafe fn populate(self: &Rc<Self>, slot: &Slot, shell: Shell<'_>) -> Rc<Ui> {
        let native = matches!(shell, Shell::Native(_));
        let view = if native {
            named(gtk_box_new(1, 0), c"ozma-native-home")
        } else {
            self.web_view()
        };
        let root = named(gtk_box_new(1, 0), c"ozma-shell");
        gtk_box_pack_start(slot.page, root, 1, 1, 0);
        let row = named(gtk_box_new(0, 6), c"ozma-navigation");
        gtk_container_set_border_width(row, 8);
        gtk_box_pack_start(root, row, 0, 1, 0);
        let back = button(row, c"ozma-back", c"Back", c"Back (Alt+Left)");
        let forward = button(row, c"ozma-forward", c"Forward", c"Forward (Alt+Right)");
        let reload = button(
            row,
            c"ozma-reload",
            c"Reload",
            c"Reload (Ctrl+R) or stop (Escape)",
        );
        let home = button(row, c"ozma-home", c"Home", c"Home (Alt+Home)");
        let address = named(gtk_entry_new(), c"ozma-address");
        gtk_entry_set_placeholder_text(address, c"Enter a web address (Ctrl+L)".as_ptr());
        gtk_widget_set_tooltip_text(address, c"Web address (Ctrl+L)".as_ptr());
        gtk_box_pack_start(row, address, 1, 1, 0);
        let go = button(row, c"ozma-go", c"Go", c"Open address (Enter)");
        let progress = named(gtk_progress_bar_new(), c"ozma-progress");
        gtk_box_pack_start(root, progress, 0, 1, 0);
        let status = named(gtk_label_new(ptr::null()), c"ozma-status");
        gtk_label_set_ellipsize(status, 3);
        gtk_label_set_xalign(status, 0.02);
        gtk_box_pack_start(root, status, 0, 1, 6);
        gtk_box_pack_start(root, view, 1, 1, 0);
        let ui = Rc::new(Ui {
            browser: Rc::downgrade(self),
            page: slot.page,
            root,
            label: slot.label,
            view,
            native,
            back,
            forward,
            reload,
            address,
            progress,
            status,
            alive: Cell::new(true),
            loading_home: Cell::new(false),
            home: Cell::new(if !native && self.pressure.is_some() {
                Home::Requested
            } else {
                Home::Protected
            }),
            provisional: Cell::new(false),
            #[cfg(feature = "vault-trial")]
            vault: vault_trial::Trial::default(),
            committed: RefCell::default(),
            retry: RefCell::default(),
        });
        slot.content.replace(Some(ui.clone()));
        connect(&ui, home, go);
        #[cfg(feature = "vault-trial")]
        if !native {
            let trial = button(
                row,
                c"ozma-vault-trial",
                c"Vault test",
                c"Run one synthetic vault step on the local HTTPS fixture only",
            );
            on!(&ui, trial, "clicked", |s| -> () {
                vault_trial::clicked(&s)
            });
            on!(&ui, view, "insecure-content-detected", |s,
                                                         _event: i32|
             -> () {
                s.vault.invalidate()
            });
        }
        if let Shell::Native(heading) = shell {
            build_home(&ui, heading, self.javascript);
        }
        ui.controls();
        gtk_widget_show_all(root);
        gtk_widget_hide(status);
        if matches!(shell, Shell::Restore) {
            ui.title(true);
            ui.load_home();
        }
        ui
    }
}

#[cfg(test)]
mod home_tests {
    use super::*;

    #[test]
    fn only_opted_in_new_blank_tabs_start_native() {
        let heading = c"Good morning.";
        assert_eq!(Shell::new(Some(heading), None), Shell::Native(heading));
        assert_eq!(Shell::new(None, None), Shell::Web);
        assert_eq!(
            Shell::new(Some(heading), Some("https://example.org/")),
            Shell::Web
        );
    }

    #[test]
    fn start_links_match_web_home_and_pass_policy() {
        let html = include_str!("home.html");
        assert_eq!(html.matches("<a href=").count(), LINKS.len());
        for (caption, uri) in LINKS {
            assert!(policy::allowed(uri));
            assert!(html.contains(&format!(
                "<a href=\"{uri}\">{}</a>",
                caption.to_str().unwrap()
            )));
        }
    }
}
