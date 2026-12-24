use ozma_mesh_vault::destination::{check, Document};
mod lifecycle;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::process::ExitCode;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

type Widget = *mut c_void;
const DENY: c_int = -6; // GTK_RESPONSE_CANCEL
const ONCE: c_int = 1;
const LIMIT: Duration = Duration::from_secs(10);

#[link(name = "libgtk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn gtk_init_check(argc: *mut c_int, argv: *mut *mut *mut c_char) -> c_int;
    fn gtk_dialog_new() -> Widget;
    fn gtk_window_set_title(window: Widget, title: *const c_char);
    fn gtk_dialog_get_content_area(dialog: Widget) -> Widget;
    fn gtk_container_set_border_width(container: Widget, width: u32);
    fn gtk_container_add(container: Widget, child: Widget);
    fn gtk_label_new(text: *const c_char) -> Widget;
    fn gtk_dialog_add_button(dialog: Widget, text: *const c_char, response: c_int) -> Widget;
    fn gtk_dialog_set_default_response(dialog: Widget, response: c_int);
    fn gtk_widget_grab_focus(widget: Widget);
    fn gtk_widget_show_all(widget: Widget);
    fn gtk_widget_destroy(widget: Widget);
    fn gtk_dialog_run(dialog: Widget) -> c_int;
    fn gtk_dialog_response(dialog: Widget, response: c_int);
}

#[link(name = "libglib-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn g_timeout_add(ms: u32, callback: unsafe extern "C" fn(Widget) -> c_int, data: Widget)
        -> u32;
    fn alarm(seconds: u32) -> u32;
    fn g_source_remove(id: u32) -> c_int;
}

unsafe extern "C" fn expire(dialog: Widget) -> c_int {
    gtk_dialog_response(dialog, DENY);
    1 // kept until gtk_dialog_run returns and the caller removes it
}

#[derive(Clone, Copy)]
enum Fixture {
    Desktop,
    Browser,
    Trial(lifecycle::Step),
}

impl Fixture {
    fn valid(&self) -> bool {
        match self {
            Self::Desktop => true,
            Self::Trial(_) => lifecycle::valid(1),
            Self::Browser => check(
                "https://login.example.test",
                1,
                Document {
                    committed: "https://login.example.test/sign-in",
                    action: "https://login.example.test/submit",
                    generation: 1,
                    main_frame: true,
                    tls_verified: true,
                    mixed_content: false,
                    opaque: false,
                },
            )
            .is_ok(),
        }
    }

    fn labels(&self) -> (&'static CStr, &'static CStr) {
        match self {
            Self::Trial(step) => (c"Consent demo - Vault",step.label()),
            Self::Desktop => (
                c"Consent demo - Desktop",
                c"Desktop app: Example Notes (test.example.Notes)\nRequest: simulate signing in to Example Sync once.",
            ),
            Self::Browser => (
                c"Consent demo - Browser",
                c"Browser: Example Browser (main frame)\nPage and form origin: https://login.example.test\nRequest: simulate one sign-in at this origin.",
            ),
        }
    }
}

fn prompt(fixture: Fixture) -> bool {
    if !fixture.valid() {
        return false;
    }
    let (title, request) = fixture.labels();
    // Single GTK thread. Remove the timer before destroying each dialog.
    unsafe {
        if gtk_init_check(null_mut(), null_mut()) == 0 {
            return false;
        }
        let dialog = gtk_dialog_new();
        gtk_window_set_title(dialog, title.as_ptr());
        let area = gtk_dialog_get_content_area(dialog);
        gtk_container_set_border_width(area, 24);
        for line in [
            c"Simulation only — no access will be granted.\n",
            request,
            c"\nNo choice is saved. Denies automatically after 10 seconds.",
        ] {
            gtk_container_add(area, gtk_label_new(line.as_ptr()));
        }
        let deny = gtk_dialog_add_button(dialog, c"Deny".as_ptr(), DENY);
        gtk_dialog_add_button(dialog, c"Allow once".as_ptr(), ONCE);
        gtk_dialog_set_default_response(dialog, DENY);
        gtk_widget_grab_focus(deny);
        let start = Instant::now();
        let timer = g_timeout_add(LIMIT.as_millis() as u32, expire, dialog);
        if timer == 0 {
            gtk_widget_destroy(dialog);
            return false;
        }
        gtk_widget_show_all(dialog);
        let response = gtk_dialog_run(dialog);
        g_source_remove(timer);
        gtk_widget_destroy(dialog);
        response == ONCE && fixture.valid() && start.elapsed() < LIMIT
    }
}

fn main() -> ExitCode {
    // Bound even a stuck display connection. Abnormal termination is a denial.
    unsafe { alarm(15) };
    let mut args = std::env::args_os().skip(1);
    let fixture = match (args.next().as_deref(), args.next()) {
        (Some(arg), None) if arg == "vault" => return lifecycle::run(),
        (Some(arg), None) if arg == "desktop" => Some(Fixture::Desktop),
        (Some(arg), None) if arg == "browser" => Some(Fixture::Browser),
        _ => None,
    };
    if fixture.is_some_and(prompt) {
        println!("SIMULATION allow-once");
        ExitCode::SUCCESS
    } else {
        println!("SIMULATION deny");
        ExitCode::FAILURE
    }
}
