mod engine;
mod memory;
mod memory_format;
mod policy;
mod ui;

const USAGE: &str =
    "ozma-browser [--no-js] [--native-start] [--native-home] [--memory-budget-mib N] [URL]
Ozma Browser for Linux · ephemeral web session
  --no-js                  Disable JavaScript in web content
  --native-start           Request reviewed native formatting
  --native-home            Show new Home tabs in GTK until navigation
  --memory-budget-mib N    Reclaim inactive pristine Home views under pressure
  --self-test              Check the owned JS operation without a display
  --profile-js             Profile only the built-in greeting and emit JSON
  --profile-memory-format  Compare the owned memory formatter paths
  --memory-status          Show this diagnostic process tree's PSS and exit";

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
    #[cfg(feature = "vault-trial")]
    if args == ["--vault-fixture-child"] {
        return ui::vault_trial::serve().map_err(|_| "Vault fixture stopped".into());
    }
    if args == ["--profile-memory-format"] {
        println!("{}", memory_format::profile()?);
        return Ok(());
    }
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
    let mut native_home = false;
    let mut javascript = true;
    let mut initial = None;
    let mut budget = None;
    let mut status = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--native-start" => native = true,
            "--native-home" if !native_home => native_home = true,
            "--memory-status" if !status => status = true,
            "--memory-budget-mib" if budget.is_none() => {
                let limit = args
                    .next()
                    .ok_or(USAGE)?
                    .parse::<u32>()
                    .map_err(|_| USAGE)?;
                if limit == 0 {
                    return Err(USAGE.into());
                }
                budget = Some(limit);
            }
            "--no-js" => javascript = false,
            _ if arg.starts_with('-') || initial.is_some() => return Err(USAGE.into()),
            _ => initial = Some(policy::normalize(&arg)?),
        }
    }
    if status {
        if initial.is_some() || budget.is_some() || !javascript || native_home {
            return Err(USAGE.into());
        }
        let kib = memory::tree_pss_kib().ok_or("Process tree memory unavailable")?;
        println!(
            "Diagnostic process tree PSS: {}",
            memory_format::format_pss(kib, native)?
        );
        return Ok(());
    }
    if std::env::var_os("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS").is_some() {
        return Err("Remove the WebKit sandbox override to start Ozma Browser.".into());
    }
    ui::run(
        initial,
        || engine::greeting(local_minute(), native),
        javascript,
        budget,
        native,
        native_home,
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
            vec!["--memory-budget-mib", "0"],
            vec!["--memory-budget-mib", "-1"],
            vec!["--memory-budget-mib", "16", "--memory-budget-mib", "32"],
            vec!["--memory-status", "a.org"],
            vec!["--memory-status", "--native-home"],
            vec!["--native-home", "--native-home"],
            vec!["--native-home", "javascript:alert(1)"],
            vec!["--profile-memory-format", "a.org"],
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
