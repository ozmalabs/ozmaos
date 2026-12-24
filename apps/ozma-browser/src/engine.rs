//! Owned start-page operation. This context has no WebView or host bindings.
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_int, c_void};

#[path = "profile.rs"]
mod diagnostics;
pub use diagnostics::profile;

pub const START_JS: &str = include_str!("start.js");
const REVIEWED_SHA256: &str = "9771263a74981476244c6a5d63462daeb0589cf66aa5c9a8b8c214bd7645b55f";

fn verify(source: &str) -> Result<(), String> {
    if format!("{:x}", Sha256::digest(source.as_bytes())) != REVIEWED_SHA256 {
        return Err("unreviewed start.js".into());
    }
    Ok(())
}

struct Minute(u16);

impl Minute {
    fn new(value: u16) -> Result<Self, String> {
        if value >= 1440 {
            return Err("minute outside 0..=1439".into());
        }
        Ok(Self(value))
    }

    fn native(&self) -> &'static str {
        match self.0 {
            300..=719 => "Good morning",
            720..=1079 => "Good afternoon",
            _ => "Good evening",
        }
    }
}

pub fn greeting(minutes: u16, native: bool) -> Result<String, String> {
    let minute = Minute::new(minutes)?;
    verify(START_JS)?;
    if native {
        Ok(minute.native().into())
    } else {
        Script::compile(START_JS)?.call(&minute)
    }
}

pub fn self_test() -> Result<(), String> {
    verify(START_JS)?;
    let script = Script::compile(START_JS)?;
    check_parity(&script)
}

fn check_parity(script: &Script) -> Result<(), String> {
    for value in 0..1440 {
        let minute = Minute::new(value)?;
        if script.call(&minute)? != minute.native() {
            return Err(format!("JSC and Rust differ at minute {value}"));
        }
    }
    Ok(())
}

type Ptr = *mut c_void;

#[link(
    name = "libjavascriptcoregtk-4.1.so.0",
    kind = "dylib",
    modifiers = "+verbatim"
)]
extern "C" {
    fn jsc_context_new() -> Ptr;
    fn jsc_context_evaluate(context: Ptr, code: *const c_char, length: isize) -> Ptr;
    fn jsc_context_get_exception(context: Ptr) -> Ptr;
    fn jsc_value_is_function(value: Ptr) -> c_int;
    fn jsc_value_new_number(context: Ptr, number: f64) -> Ptr;
    fn jsc_value_function_callv(function: Ptr, count: u32, args: *mut Ptr) -> Ptr;
    fn jsc_value_is_string(value: Ptr) -> c_int;
    fn jsc_value_to_string_as_bytes(value: Ptr) -> Ptr;
}

#[link(name = "libgobject-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn g_object_unref(object: Ptr);
}

#[link(name = "libglib-2.0.so.0", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn g_bytes_get_data(bytes: Ptr, length: *mut usize) -> *const u8;
    fn g_bytes_unref(bytes: Ptr);
}

// Only transfer-full JSCContext and JSCValue references go into Object.
struct Object(Ptr);

impl Drop for Object {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { g_object_unref(self.0) }
        }
    }
}

impl Object {
    fn check_exception(&self) -> Result<(), String> {
        // The exception is borrowed from the context, even when JSC also
        // returns an owned undefined value. Never retry a failed operation.
        if unsafe { jsc_context_get_exception(self.0) }.is_null() {
            Ok(())
        } else {
            Err("start.js threw a JavaScript exception".into())
        }
    }
}

struct Script {
    function: Object,
    context: Object,
}

impl Script {
    // Only the verified embedded script and fixed unit-test literals enter JSC.
    fn compile(source: &'static str) -> Result<Self, String> {
        unsafe {
            let context = Object(jsc_context_new());
            if context.0.is_null() {
                return Err("could not create JSC context".into());
            }
            let function = Object(jsc_context_evaluate(
                context.0,
                source.as_ptr().cast(),
                source.len() as isize,
            ));
            context.check_exception()?;
            if function.0.is_null() || jsc_value_is_function(function.0) == 0 {
                return Err("start.js did not produce a function".into());
            }
            Ok(Self { function, context })
        }
    }

    fn call(&self, minute: &Minute) -> Result<String, String> {
        self.call_observed(minute, || {})
    }

    // Observe successful transfer-full JSCValue acquisitions, not allocations.
    fn call_observed(&self, minute: &Minute, acquired: impl FnMut()) -> Result<String, String> {
        self.call_number(minute.0.into(), acquired)
    }

    fn call_number(&self, number: u32, mut acquired: impl FnMut()) -> Result<String, String> {
        unsafe {
            let arg = Object(jsc_value_new_number(self.context.0, f64::from(number)));
            if arg.0.is_null() {
                return Err("could not create JSC number".into());
            }
            acquired();
            let result = Object(jsc_value_function_callv(
                self.function.0,
                1,
                [arg.0].as_mut_ptr(),
            ));
            self.context.check_exception()?;
            if result.0.is_null() || jsc_value_is_string(result.0) == 0 {
                return Err("start.js did not return a string".into());
            }
            acquired();
            // Preserve embedded NULs so a prefix cannot pass comparison.
            let bytes = jsc_value_to_string_as_bytes(result.0);
            if bytes.is_null() {
                return Err("could not read JSC string".into());
            }
            let mut len = 0;
            let data = g_bytes_get_data(bytes, &mut len);
            let text = if data.is_null() || len > "Good afternoon".len() {
                Err("invalid greeting length".into())
            } else {
                std::str::from_utf8(std::slice::from_raw_parts(data, len))
                    .map(str::to_owned)
                    .map_err(|e| e.to_string())
            };
            g_bytes_unref(bytes);
            text
        }
    }
}

// Keep the general evaluator private. Both operations fit the 14-byte cap.
pub(crate) struct MemoryScript(Script);

impl MemoryScript {
    pub(crate) fn compile() -> Result<Self, String> {
        Script::compile(crate::memory_format::verified_source()?)
            .map(Self)
            .map_err(|_| "could not compile memory.js".into())
    }

    pub(crate) fn call(&self, kib: u32) -> Result<String, String> {
        self.0
            .call_number(kib, || {})
            .map_err(|_| "memory.js call failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differential() {
        self_test().unwrap();
    }

    #[test]
    fn boundaries_and_refusals() {
        for native in [false, true] {
            for (minute, expected) in [
                (0, "Good evening"),
                (299, "Good evening"),
                (300, "Good morning"),
                (719, "Good morning"),
                (720, "Good afternoon"),
                (1079, "Good afternoon"),
                (1080, "Good evening"),
                (1439, "Good evening"),
            ] {
                assert_eq!(greeting(minute, native).unwrap(), expected);
            }
            assert!(greeting(1440, native).is_err());
            assert!(greeting(u16::MAX, native).is_err());
        }
        assert!(verify(&format!("{START_JS} ")).is_err());
        assert!(verify(&START_JS.replace("300", "301")).is_err());
    }

    #[test]
    fn exceptions_and_wrong_types() {
        assert!(matches!(Script::compile("throw 1"), Err(e) if e.contains("exception")));
        assert!(Script::compile("42").is_err());
        let minute = Minute::new(0).unwrap();
        let throwing = Script::compile("() => { throw 1; }").unwrap();
        assert!(throwing.call(&minute).unwrap_err().contains("exception"));
        assert!(Script::compile("() => 42").unwrap().call(&minute).is_err());
    }
}
