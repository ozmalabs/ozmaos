mod engine;
mod policy;
mod ui;

const USAGE: &str = "ozma-browser [--no-js] [--native-start] [URL]\nOzma Browser for Linux · ephemeral web session\n  --no-js         Disable JavaScript in web content\n  --native-start  Request reviewed native start-page formatting\n  --self-test     Check the owned JS operation without a display\n  --profile-js    Profile only the built-in greeting and emit JSON";

fn local_minute() -> u16 {
    // SAFETY: localtime_r writes to the caller-owned tm only on success.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut t = std::mem::MaybeUninit::uninit();
        if libc::localtime_r(&now, t.as_mut_ptr()).is_null() {
            return 720;
        }
        let t = t.assume_init();
        (t.tm_hour * 60 + t.tm_min) as u16
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    if args == ["--profile-js"] {
        println!("{}", engine::profile()?);
        return Ok(());
    }
    if args == ["--self-test"] {
        engine::self_test()?;
        println!("Ozma Browser: start-page JavaScriptCore checks passed");
        return Ok(());
    }
    let mut native = false;
    let mut javascript = true;
    let mut initial = None;
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--native-start" => native = true,
            "--no-js" => javascript = false,
            _ if arg.starts_with('-') || initial.is_some() => return Err(USAGE.into()),
            _ => initial = Some(policy::normalize(&arg)?),
        }
    }
    if std::env::var_os("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS").is_some() {
        return Err("Remove the WebKit sandbox override to start Ozma Browser.".into());
    }
    ui::run(
        initial,
        || {
            let greeting = engine::greeting(local_minute(), native)?;
            Ok(include_str!("home.html")
                .replace("{{greeting}}", &greeting)
                .replace("{{js}}", if javascript { "Enabled" } else { "Disabled" }))
        },
        javascript,
    )
}

fn main() -> std::process::ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ozma-browser: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_arguments_never_start_webkit() {
        for args in [
            vec!["--unsupported"],
            vec!["--self-test", "--no-js"],
            vec!["a.org", "b.org"],
            vec!["--native-start", "data:text/plain,hi"],
            vec!["https://user:secret@example.org"],
        ] {
            let error = run(args.into_iter().map(String::from).collect()).unwrap_err();
            assert!(!error.contains("secret"));
            assert!(error == USAGE || error.starts_with("Enter an HTTP"));
        }
    }
}
