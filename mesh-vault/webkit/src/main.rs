//! Fixed in-memory and loopback pages. No renderer bridge or vault operations.
use ozma_mesh_vault::destination::{check, Document};
use std::cell::Cell;
use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::ptr::null_mut;

const ORIGIN: &str = "https://trial.invalid";
const ACTION: &str = "https://trial.invalid/submit";
const PAGES: [&CStr; 2] = [c"https://trial.invalid/a", c"https://trial.invalid/b"];
const LIVE: [&CStr; 2] = [c"https://127.0.0.1:8443/a", c"https://127.0.0.1:8443/b"];
const UNTRUSTED: &CStr = c"https://127.0.0.1:8444/a";
const UNKNOWN_CA: c_uint = 1; // G_TLS_CERTIFICATE_UNKNOWN_CA

// URI and generation derive from live events. The caller labels the TLS
// source; action, frame, mixed content and opacity are always fixtures.
fn accepted(live: bool, pending: u64, current: u64, uri: &str, tls_verified: bool) -> bool {
    let (origin, action) = if live && uri.as_bytes() == UNTRUSTED.to_bytes() {
        ("https://127.0.0.1:8444", "https://127.0.0.1:8444/submit")
    } else if live {
        ("https://127.0.0.1:8443", "https://127.0.0.1:8443/submit")
    } else {
        (ORIGIN, ACTION)
    };
    check(
        origin,
        pending,
        Document {
            committed: uri,
            action,
            generation: current,
            main_frame: true,
            tls_verified,
            mixed_content: false,
            opaque: false,
        },
    )
    .is_ok()
}

type Ptr = *mut c_void;
type Callback = unsafe extern "C" fn();
type LoadChanged = unsafe extern "C" fn(Ptr, c_int, Ptr);
type TlsFailed = unsafe extern "C" fn(Ptr, *const c_char, Ptr, c_uint, Ptr) -> c_int;
#[link(name = "libgtk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn gtk_init_check(argc: Ptr, argv: Ptr) -> c_int;
    fn gtk_main();
    fn gtk_main_quit();
    fn gtk_window_new(kind: c_int) -> Ptr;
    fn gtk_container_add(container: Ptr, child: Ptr);
    fn gtk_widget_show_all(widget: Ptr);
    fn gtk_widget_destroy(widget: Ptr);
}
#[link(name = "libgobject-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn g_object_unref(object: Ptr);
    fn g_signal_connect_data(
        object: Ptr,
        signal: *const c_char,
        callback: Callback,
        data: Ptr,
        destroy: Ptr,
        flags: c_uint,
    ) -> std::ffi::c_ulong;
}
#[link(
    name = "libwebkit2gtk-4.1.so.0",
    kind = "dylib",
    modifiers = "+verbatim"
)]
extern "C" {
    fn webkit_web_context_new_ephemeral() -> Ptr;
    fn webkit_web_context_set_sandbox_enabled(context: Ptr, enabled: c_int);
    fn webkit_web_context_get_sandbox_enabled(context: Ptr) -> c_int;
    fn webkit_web_view_new_with_context(context: Ptr) -> Ptr;
    fn webkit_web_view_is_ephemeral(view: Ptr) -> c_int;
    fn webkit_web_view_get_settings(view: Ptr) -> Ptr;
    fn webkit_settings_set_enable_javascript(settings: Ptr, enabled: c_int);
    fn webkit_web_view_load_html(view: Ptr, html: *const c_char, base: *const c_char);
    fn webkit_web_view_load_uri(view: Ptr, uri: *const c_char);
    fn webkit_web_context_get_tls_errors_policy(context: Ptr) -> c_int;
    fn webkit_web_view_get_uri(view: Ptr) -> *const c_char;
    fn webkit_web_view_get_tls_info(view: Ptr, certificate: *mut Ptr, errors: *mut c_uint)
        -> c_int;
}

#[derive(Copy, Clone, Default)]
struct Trial {
    generation: u64,
    pending: Option<u64>,
    committed: bool,
    tls_failed: bool,
}

impl Trial {
    fn started(&mut self) {
        self.generation = self.generation.checked_add(1).unwrap();
        self.committed = false;
    }

    fn pending_valid(&self) -> bool {
        self.committed && self.pending == Some(self.generation)
    }
}

thread_local! { static STATE: Cell<Trial> = Cell::default(); }

unsafe extern "C" fn tls_failed(
    _: Ptr,
    uri: *const c_char,
    cert: Ptr,
    errors: c_uint,
    _: Ptr,
) -> c_int {
    let mut state = STATE.get();
    assert_eq!(state.generation, 5);
    assert!(!state.committed && !state.tls_failed && !state.pending_valid());
    assert!(!uri.is_null() && !cert.is_null());
    let uri = CStr::from_ptr(uri);
    assert_eq!(uri, UNTRUSTED);
    assert_eq!(errors, UNKNOWN_CA);
    let current = state.generation;
    assert!(!accepted(
        true,
        current,
        current,
        uri.to_str().unwrap(),
        false
    ));
    state.tls_failed = true;
    STATE.set(state);
    println!("observed: {uri:?} unknown CA, no commit, current denied");
    1 // Handle the failure without showing an error page or retrying.
}

// GTK dispatches this signal on the main thread. Fail closed on unexpected
// sequences; a failed assertion in this C callback aborts the trial.
unsafe extern "C" fn load_changed(view: Ptr, event: c_int, _: Ptr) {
    let mut state = STATE.get();
    match event {
        0 => {
            // WEBKIT_LOAD_STARTED
            state.started();
            assert!(state.generation <= 5);
            assert!(!state.pending_valid());
            println!(
                "observed: started generation={} pending_valid=false",
                state.generation
            );
        }
        2 => {
            // WEBKIT_LOAD_COMMITTED
            assert!(!state.committed);
            let uri = webkit_web_view_get_uri(view);
            assert!(!uri.is_null());
            let uri = CStr::from_ptr(uri);
            let live = state.generation > 2;
            assert_eq!(
                Some(uri),
                PAGES
                    .into_iter()
                    .chain(LIVE)
                    .nth(state.generation as usize - 1)
            );
            let uri = uri.to_str().unwrap();
            let mut cert = null_mut();
            let mut errors = c_uint::MAX;
            let info = webkit_web_view_get_tls_info(view, &mut cert, &mut errors) != 0;
            let verified = info && !cert.is_null() && errors == 0;
            println!(
                "observed: committed {uri} tls_info={info} certificate={} errors={:?}",
                !cert.is_null(),
                info.then_some(errors)
            );
            assert_eq!(verified, live);
            let current = state.generation;
            let allowed = accepted(live, current, current, uri, verified);
            assert_eq!(allowed, live);
            println!("policy: current accepted={allowed}");
            state.committed = true;
            let (source, control_tls) = if live {
                ("observed", verified)
            } else {
                ("synthetic", true)
            };
            assert!(accepted(live, current, current, uri, control_tls));
            if let Some(old) = state.pending {
                assert!(!state.pending_valid());
                assert!(!accepted(live, old, current, uri, control_tls));
                println!(
                    "{source} verified TLS: current accepted, pending generation {old} denied"
                );
            } else {
                state.pending = Some(current);
                assert!(state.pending_valid());
                println!("{source} verified TLS: staged mock approval generation {current}");
            }
        }
        3 => {
            // WEBKIT_LOAD_FINISHED
            if state.generation == 5 {
                assert!(state.tls_failed && !state.committed && !state.pending_valid());
            } else {
                assert!(state.committed);
            }
            gtk_main_quit();
        }
        _ => panic!("unexpected redirect or load event"),
    }
    STATE.set(state);
}

fn main() {
    assert!(std::env::var_os("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS").is_none());
    // All GTK objects stay on this thread. The window owns the floating view;
    // signal arguments and TLS certificate are borrowed only during callbacks.
    unsafe {
        assert_ne!(gtk_init_check(null_mut(), null_mut()), 0);
        let context = webkit_web_context_new_ephemeral();
        assert!(!context.is_null());
        webkit_web_context_set_sandbox_enabled(context, 1);
        assert_ne!(webkit_web_context_get_sandbox_enabled(context), 0);
        assert_eq!(webkit_web_context_get_tls_errors_policy(context), 1); // WEBKIT_TLS_ERRORS_POLICY_FAIL
        let view = webkit_web_view_new_with_context(context);
        assert!(!view.is_null());
        assert_ne!(webkit_web_view_is_ephemeral(view), 0);
        webkit_settings_set_enable_javascript(webkit_web_view_get_settings(view), 0);
        let window = gtk_window_new(0);
        gtk_container_add(window, view);
        gtk_widget_show_all(window);
        // GObject erases signal-specific C signatures to GCallback.
        assert_ne!(
            g_signal_connect_data(
                view,
                c"load-failed-with-tls-errors".as_ptr(),
                std::mem::transmute::<TlsFailed, Callback>(tls_failed),
                null_mut(),
                null_mut(),
                0
            ),
            0
        );
        assert_ne!(
            g_signal_connect_data(
                view,
                c"load-changed".as_ptr(),
                std::mem::transmute::<LoadChanged, Callback>(load_changed),
                null_mut(),
                null_mut(),
                0
            ),
            0
        );
        for (page, html) in PAGES.into_iter().zip([c"<p>First</p>", c"<p>Second</p>"]) {
            webkit_web_view_load_html(view, html.as_ptr(), page.as_ptr());
            gtk_main();
        }
        assert_eq!(STATE.get().generation, 2);
        assert_eq!(STATE.get().pending, Some(1));
        // Retire the synthetic control without reusing its generation numbers.
        STATE.set(Trial {
            pending: None,
            ..STATE.get()
        });
        for page in LIVE {
            webkit_web_view_load_uri(view, page.as_ptr());
            gtk_main();
        }
        assert_eq!(STATE.get().generation, 4);
        assert_eq!(STATE.get().pending, Some(3));
        STATE.set(Trial {
            pending: Some(4),
            ..STATE.get()
        });
        assert!(STATE.get().pending_valid());
        webkit_web_view_load_uri(view, UNTRUSTED.as_ptr());
        gtk_main();
        assert!(STATE.get().tls_failed && !STATE.get().pending_valid());
        gtk_widget_destroy(window);
        g_object_unref(context);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_policy_gates() {
        for (live, pages) in [(false, PAGES), (true, LIVE)] {
            let uri = pages[1].to_str().unwrap();
            assert!(accepted(live, 2, 2, uri, true));
            assert!(!accepted(live, 1, 2, uri, true));
            assert!(!accepted(live, 2, 2, uri, false));
        }
    }
    #[test]
    fn untrusted_fixture_denied_with_matching_origin_and_generation() {
        let uri = UNTRUSTED.to_str().unwrap();
        assert!(accepted(true, 5, 5, uri, true));
        assert!(!accepted(true, 5, 5, uri, false));
    }
    #[test]
    fn invalid_even_before_new_commit() {
        let mut state = Trial {
            generation: 1,
            pending: Some(1),
            committed: true,
            tls_failed: false,
        };
        assert!(state.pending_valid());
        state.started();
        assert!(!state.pending_valid());
        state.committed = true;
        assert!(!state.pending_valid());
    }
}
