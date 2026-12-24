//! One GTK main loop, one ephemeral WebKit view. All callbacks run on the
//! GTK thread. No web content receives a reference to shell state.
#[path = "ffi.rs"]
mod ffi;
use crate::policy;
use ffi::*;
use std::{
    cell::{Cell, RefCell},
    ffi::{CStr, CString},
    ptr,
    rc::Rc,
};

struct Ui {
    window: Obj,
    view: Obj,
    back: Obj,
    forward: Obj,
    reload: Obj,
    address: Obj,
    progress: Obj,
    status: Obj,
    home: CString,
    alive: Cell<bool>,
    loading_home: Cell<bool>,
    provisional: Cell<bool>,
    committed: RefCell<String>,
    retry: RefCell<Option<String>>,
}

// Each GClosure holds one strong reference, including during reentrant signal
// emission. Widgets are borrowed from the window hierarchy only while alive.
unsafe extern "C" fn release(data: Obj, _: Obj) {
    drop(Rc::from_raw(data.cast::<Ui>()));
}

// GCallback erases the function signature. Each connection below specifies
// the signal's ABI, excluding the instance and trailing user_data pointers.
macro_rules! on {
    ($ui:expr, $object:expr, $signal:literal, |$s:ident $(, $arg:ident: $ty:ty)*| -> $ret:ty $body:block) => {{
        unsafe extern "C" fn callback(_: Obj, $($arg: $ty,)* data: Obj) -> $ret {
            let $s = &*data.cast::<Ui>();
            if !$s.alive.get() { return Default::default(); }
            $body
        }
        g_signal_connect_data($object, concat!($signal, "\0").as_ptr().cast(),
            std::mem::transmute::<*const (), Callback>(callback as *const ()),
            Rc::into_raw(Rc::clone(&$ui)).cast_mut().cast(), release, 0);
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

impl Ui {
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
        if !policy::allowed(uri) {
            self.message("Blocked address. Only HTTP and HTTPS are available.");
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
        webkit_web_view_stop_loading(self.view);
        self.loading_home.set(true);
        webkit_web_view_load_html(self.view, self.home.as_ptr(), c"about:blank".as_ptr());
        gtk_entry_set_text(self.address, c"".as_ptr());
        self.focus_address();
    }

    unsafe fn reload(&self) {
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
        gtk_widget_grab_focus(self.view);
        if back {
            webkit_web_view_go_back(self.view);
        } else {
            webkit_web_view_go_forward(self.view);
        }
    }

    unsafe fn key(&self, event: Obj) -> i32 {
        let (mut key, mut state) = (0, 0);
        gdk_event_get_keyval(event, &mut key);
        gdk_event_get_state(event, &mut state);
        const CTRL: u32 = 4;
        const ALT: u32 = 8;
        match (state & (CTRL | ALT | 1), gdk_keyval_to_lower(key)) {
            (CTRL, 0x6c) | (ALT, 0x64) | (0, 0xffc3) => self.focus_address(), // L, D, F6
            (CTRL, 0x72) | (0, 0xffc2) => self.reload(),                      // R, F5
            (CTRL, 0x71 | 0x77) => gtk_window_close(self.window),             // Q, W
            (ALT, 0xff51) => self.history(true),
            (ALT, 0xff53) => self.history(false),
            (ALT, 0xff50) => self.show_home(),
            (0, 0xff1b) => {
                if gtk_widget_has_focus(self.address) != 0 {
                    self.restore_address();
                    gtk_widget_grab_focus(self.view);
                } else if webkit_web_view_is_loading(self.view) != 0 {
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
                policy::allowed(&uri) || (uri == "about:blank" && self.loading_home.replace(false))
            }
            2 => webkit_response_policy_decision_is_mime_type_supported(decision) != 0,
            _ => false, // new windows and unknown decisions
        };
        if permit {
            webkit_policy_decision_use(decision);
        } else {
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

unsafe fn connect(ui: &Rc<Ui>, context: Obj, home: Obj, go: Obj) {
    on!(ui, ui.window, "destroy", |s| -> () {
        s.alive.set(false);
        gtk_main_quit();
    });
    on!(ui, ui.window, "key-press-event", |s, event: Obj| -> i32 {
        s.key(event)
    });
    on!(ui, ui.address, "activate", |s| -> () { s.submit() });
    on!(ui, go, "clicked", |s| -> () { s.submit() });
    on!(ui, home, "clicked", |s| -> () { s.show_home() });
    on!(ui, ui.back, "clicked", |s| -> () { s.history(true) });
    on!(ui, ui.forward, "clicked", |s| -> () { s.history(false) });
    on!(ui, ui.reload, "clicked", |s| -> () {
        if webkit_web_view_is_loading(s.view) != 0 {
            webkit_web_view_stop_loading(s.view);
        } else {
            s.reload();
        }
    });
    let view = ui.view;
    on!(ui, view, "focus-in-event", |s, _event: Obj| -> i32 {
        s.restore_address();
        0
    });
    on!(ui, view, "notify::title", |s, _spec: Obj| -> () {
        let title: String = text(webkit_web_view_get_title(s.view))
            .chars()
            .filter(|c| {
                !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
            .take(160)
            .collect();
        if title.trim().is_empty() {
            gtk_window_set_title(s.window, c"Ozma Browser".as_ptr());
        } else if let Ok(title) = CString::new(format!("{} — Ozma Browser", title.trim())) {
            gtk_window_set_title(s.window, title.as_ptr());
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
        // pushState, replaceState and fragment navigations can skip load-changed.
        if !s.provisional.get() && webkit_web_view_is_loading(s.view) == 0 {
            s.update_uri();
        }
        s.controls();
    });
    on!(ui, view, "load-changed", |s, event: i32| -> () {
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
        let error = &*error;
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
        s.provisional.set(false);
        s.loading_home.set(false);
        s.message("Web process stopped. Reload to restart, or choose Home.");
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
    on!(ui, context, "download-started", |s, download: Obj| -> () {
        webkit_download_cancel(download);
        s.message("Downloads are disabled.");
    });
}

/// Called once from main. GTK owns the widget tree until window destruction.
pub fn run(
    initial: Option<String>,
    home_html: impl FnOnce() -> Result<String, String>,
    javascript: bool,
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
        let markup = match home_html()
            .and_then(|s| CString::new(s).map_err(|_| "Invalid home markup".into()))
        {
            Ok(value) => value,
            Err(error) => {
                g_object_unref(context);
                return Err(error);
            }
        };
        let manager = webkit_web_context_get_website_data_manager(context);
        webkit_website_data_manager_set_tls_errors_policy(manager, 1); // FAIL
        let view = named(webkit_web_view_new_with_context(context), c"ozma-web-view");
        let settings = webkit_web_view_get_settings(view);
        webkit_settings_set_enable_javascript(settings, javascript.into());
        webkit_settings_set_enable_media_stream(settings, 0);
        webkit_settings_set_enable_webrtc(settings, 0);
        webkit_settings_set_enable_fullscreen(settings, 0);
        webkit_settings_set_javascript_can_open_windows_automatically(settings, 0);
        webkit_settings_set_javascript_can_access_clipboard(settings, 0);

        let window = named(gtk_window_new(0), c"ozma-browser");
        gtk_window_set_title(window, c"Ozma Browser".as_ptr());
        gtk_window_set_default_size(window, 1100, 760);
        let root = named(gtk_box_new(1, 0), c"ozma-shell");
        gtk_container_add(window, root);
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
            window,
            view,
            back,
            forward,
            reload,
            address,
            progress,
            status,
            home: markup,
            alive: Cell::new(true),
            loading_home: Cell::new(false),
            provisional: Cell::new(false),
            committed: RefCell::default(),
            retry: RefCell::default(),
        });
        connect(&ui, context, home, go);
        g_object_unref(context); // the view owns its own reference
        ui.controls();
        gtk_widget_show_all(window);
        gtk_widget_hide(status);
        if let Some(uri) = initial {
            ui.navigate(&uri);
        } else {
            ui.show_home();
        }
        gtk_main();
    }
    Ok(())
}
