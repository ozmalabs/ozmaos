//! Linux GTK3 / WebKitGTK 4.1 ABI subset. Objects are opaque, borrowed unless
//! documented by the constructor; gboolean and C enums occupy an int.
use std::ffi::{c_char, c_int, c_void};

pub type Obj = *mut c_void;
pub type Str = *const c_char;
pub type Callback = unsafe extern "C" fn();

#[link(name = "libglib-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    pub fn g_timeout_add(
        interval: u32,
        callback: unsafe extern "C" fn(Obj) -> i32,
        data: Obj,
    ) -> u32;
    pub fn g_source_remove(id: u32) -> i32;
    #[cfg(feature = "vault-trial")]
    pub fn g_timeout_add_full(
        priority: i32,
        interval: u32,
        callback: unsafe extern "C" fn(Obj) -> i32,
        data: Obj,
        destroy: unsafe extern "C" fn(Obj),
    ) -> u32;
}

#[repr(C)]
pub struct GError {
    pub domain: u32,
    pub code: c_int,
    pub message: Str,
}

#[link(name = "libgobject-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    pub fn g_signal_connect_data(
        object: Obj,
        signal: Str,
        callback: Callback,
        data: Obj,
        destroy: unsafe extern "C" fn(Obj, Obj),
        flags: u32,
    ) -> usize;
    pub fn g_object_unref(object: Obj);
}

#[link(name = "libgdk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    pub fn gdk_event_get_keyval(event: Obj, key: *mut u32) -> i32;
    pub fn gdk_event_get_state(event: Obj, state: *mut u32) -> i32;
    pub fn gdk_keyval_to_lower(key: u32) -> u32;
}

#[link(name = "libgtk-3.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    pub fn gtk_init_check(argc: *mut i32, argv: *mut *mut *mut c_char) -> i32;
    pub fn gtk_main();
    pub fn gtk_main_quit();
    pub fn gtk_window_new(kind: i32) -> Obj;
    pub fn gtk_window_set_default_size(window: Obj, width: i32, height: i32);
    pub fn gtk_window_set_title(window: Obj, title: Str);
    pub fn gtk_window_close(window: Obj);
    pub fn gtk_notebook_new() -> Obj;
    pub fn gtk_notebook_set_scrollable(book: Obj, enabled: i32);
    pub fn gtk_notebook_set_action_widget(book: Obj, widget: Obj, pack: i32);
    pub fn gtk_notebook_append_page(book: Obj, child: Obj, label: Obj) -> i32;
    pub fn gtk_notebook_get_current_page(book: Obj) -> i32;
    pub fn gtk_notebook_set_current_page(book: Obj, index: i32);
    pub fn gtk_notebook_get_nth_page(book: Obj, index: i32) -> Obj;
    pub fn gtk_widget_destroy(widget: Obj);
    pub fn gtk_box_new(orientation: i32, spacing: i32) -> Obj;
    pub fn gtk_box_pack_start(parent: Obj, child: Obj, expand: i32, fill: i32, padding: u32);
    pub fn gtk_container_add(parent: Obj, child: Obj);
    pub fn gtk_container_set_border_width(container: Obj, width: u32);
    pub fn gtk_widget_set_name(widget: Obj, name: Str);
    pub fn gtk_widget_set_halign(widget: Obj, align: i32);
    pub fn gtk_widget_set_can_focus(widget: Obj, focus: i32);
    pub fn gtk_widget_get_screen(widget: Obj) -> Obj;
    pub fn gtk_css_provider_new() -> Obj;
    pub fn gtk_css_provider_load_from_data(
        provider: Obj,
        data: Str,
        len: isize,
        error: *mut *mut GError,
    ) -> i32;
    pub fn gtk_style_context_add_provider_for_screen(screen: Obj, provider: Obj, priority: u32);
    pub fn gtk_widget_set_tooltip_text(widget: Obj, text: Str);
    pub fn gtk_widget_set_sensitive(widget: Obj, sensitive: i32);
    pub fn gtk_widget_show_all(widget: Obj);
    pub fn gtk_widget_show(widget: Obj);
    pub fn gtk_widget_hide(widget: Obj);
    pub fn gtk_widget_grab_focus(widget: Obj);
    pub fn gtk_widget_has_focus(widget: Obj) -> i32;
    pub fn gtk_button_new_with_label(label: Str) -> Obj;
    pub fn gtk_button_set_label(button: Obj, label: Str);
    pub fn gtk_entry_new() -> Obj;
    pub fn gtk_entry_set_placeholder_text(entry: Obj, text: Str);
    pub fn gtk_entry_set_text(entry: Obj, text: Str);
    pub fn gtk_entry_get_text(entry: Obj) -> Str;
    pub fn gtk_editable_select_region(entry: Obj, start: i32, end: i32);
    pub fn gtk_progress_bar_new() -> Obj;
    pub fn gtk_progress_bar_set_fraction(bar: Obj, fraction: f64);
    pub fn gtk_label_new(text: Str) -> Obj;
    pub fn gtk_label_set_text(label: Obj, text: Str);
    pub fn gtk_label_set_width_chars(label: Obj, count: i32);
    pub fn gtk_label_set_ellipsize(label: Obj, mode: i32);
    pub fn gtk_label_set_xalign(label: Obj, align: f32);
}

#[link(
    name = "libwebkit2gtk-4.1.so.0",
    kind = "dylib",
    modifiers = "+verbatim"
)]
unsafe extern "C" {
    pub fn webkit_web_context_new_ephemeral() -> Obj;
    pub fn webkit_web_context_set_sandbox_enabled(context: Obj, enabled: i32);
    pub fn webkit_web_context_get_sandbox_enabled(context: Obj) -> i32;
    pub fn webkit_web_context_get_website_data_manager(context: Obj) -> Obj;
    pub fn webkit_website_data_manager_set_tls_errors_policy(manager: Obj, policy: i32);
    pub fn webkit_web_view_new_with_context(context: Obj) -> Obj;
    pub fn webkit_web_view_get_settings(view: Obj) -> Obj;
    pub fn webkit_settings_set_enable_javascript(settings: Obj, enabled: i32);
    pub fn webkit_settings_set_enable_media_stream(settings: Obj, enabled: i32);
    pub fn webkit_settings_set_enable_webrtc(settings: Obj, enabled: i32);
    pub fn webkit_settings_set_enable_fullscreen(settings: Obj, enabled: i32);
    pub fn webkit_settings_set_javascript_can_open_windows_automatically(
        settings: Obj,
        enabled: i32,
    );
    pub fn webkit_settings_set_javascript_can_access_clipboard(settings: Obj, enabled: i32);
    pub fn webkit_web_view_load_html(view: Obj, content: Str, base: Str);
    pub fn webkit_web_view_load_uri(view: Obj, uri: Str);
    pub fn webkit_web_view_get_uri(view: Obj) -> Str;
    #[cfg(feature = "vault-trial")]
    pub fn webkit_web_view_get_tls_info(view: Obj, certificate: *mut Obj, errors: *mut u32) -> i32;
    pub fn webkit_web_view_get_title(view: Obj) -> Str;
    pub fn webkit_web_view_get_estimated_load_progress(view: Obj) -> f64;
    pub fn webkit_web_view_is_loading(view: Obj) -> i32;
    pub fn webkit_web_view_can_go_back(view: Obj) -> i32;
    pub fn webkit_web_view_can_go_forward(view: Obj) -> i32;
    pub fn webkit_web_view_go_back(view: Obj);
    pub fn webkit_web_view_go_forward(view: Obj);
    pub fn webkit_web_view_stop_loading(view: Obj);
    pub fn webkit_web_view_reload(view: Obj);
    pub fn webkit_navigation_policy_decision_get_navigation_action(decision: Obj) -> Obj;
    pub fn webkit_navigation_action_get_request(action: Obj) -> Obj;
    pub fn webkit_uri_request_get_uri(request: Obj) -> Str;
    pub fn webkit_response_policy_decision_is_mime_type_supported(decision: Obj) -> i32;
    pub fn webkit_policy_decision_ignore(decision: Obj);
    pub fn webkit_policy_decision_use(decision: Obj);
    pub fn webkit_permission_request_deny(request: Obj);
    pub fn webkit_download_cancel(download: Obj);
    pub fn webkit_download_get_web_view(download: Obj) -> Obj;
    pub fn webkit_file_chooser_request_cancel(request: Obj);
    pub fn webkit_authentication_request_cancel(request: Obj);
    pub fn webkit_network_error_quark() -> u32;
    pub fn webkit_policy_error_quark() -> u32;
}
