#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(any(windows, test))]
fn parse_handles(args: &[std::ffi::OsString]) -> Option<[usize; 3]> {
    if args.len() != 3 {
        return None;
    }
    let mut handles = [0usize; 3];
    for (handle, arg) in handles.iter_mut().zip(args) {
        let value = arg
            .to_str()
            .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))?
            .parse::<usize>()
            .ok()?;
        if value == 0 {
            return None;
        }
        *handle = value;
    }
    (handles[0] != handles[1] && handles[0] != handles[2] && handles[1] != handles[2])
        .then_some(handles)
}

#[cfg(windows)]
fn main() {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{SetEvent, WaitForSingleObject, INFINITE};

    let Some([job, release, ready]) =
        parse_handles(&std::env::args_os().skip(1).collect::<Vec<_>>())
    else {
        std::process::exit(2);
    };
    let job = job as HANDLE;
    let release = release as HANDLE;
    let ready = ready as HANDLE;
    let job_wait = unsafe { WaitForSingleObject(job, 0) };
    let result = if job_wait == WAIT_OBJECT_0 || job_wait == WAIT_TIMEOUT {
        if unsafe { SetEvent(ready) } != 0
            && unsafe { WaitForSingleObject(release, INFINITE) } == WAIT_OBJECT_0
        {
            0
        } else {
            1
        }
    } else {
        1
    };
    unsafe {
        CloseHandle(ready);
        CloseHandle(release);
        CloseHandle(job);
    }
    if result != 0 {
        std::process::exit(result);
    }
}

#[cfg(not(windows))]
fn main() {}

#[cfg(test)]
mod tests {
    use super::parse_handles;
    use std::ffi::OsString;

    #[test]
    fn helper_accepts_exactly_three_distinct_positive_handles() {
        assert_eq!(
            parse_handles(&[
                OsString::from("11"),
                OsString::from("22"),
                OsString::from("33")
            ]),
            Some([11, 22, 33])
        );
        for args in [
            vec![],
            vec!["11"],
            vec!["11", "22"],
            vec!["11", "22", "33", "44"],
            vec!["0", "22", "33"],
            vec!["+11", "22", "33"],
            vec!["11", "11", "33"],
            vec!["11", "22", "22"],
        ] {
            let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
            assert_eq!(parse_handles(&args), None, "{args:?}");
        }
    }
}
