//! Synthetic guest driver for the test-only private settings provider.
//! This does not bind settings to an authenticated Ozma app runtime.
#[cfg(not(feature = "qemu-smoke"))]
compile_error!("private-settings-qemu-smoke requires the qemu-smoke feature");

use ozmad::private_settings::{
    HostBinding, ManifestSettingsLimits, PrivateSettingsStore, PutRequest, SettingsError,
};
use serde_json::json;
use std::{env, process};

fn main() {
    let result = run();
    if let Err(error) = result {
        eprintln!("private-settings-smoke-error={error:?}");
        process::exit(1);
    }
}

fn run() -> Result<(), SettingsError> {
    let phase = env::args().nth(1).unwrap_or_default();
    let mut store = PrivateSettingsStore::open("/state/private-settings.json")?;
    let binding = HostBinding::from_trusted_host(
        "org.ozma.smoke-app",
        "default",
        "synthetic-instance-1",
        ManifestSettingsLimits {
            max_value_bytes: 1024,
            max_total_bytes: Some(4096),
        },
        &["org.ozma.app.settings.private".to_owned()],
        true,
    )?;
    match phase.as_str() {
        "active" => match store.get(&binding, "theme") {
            Err(SettingsError::NotFound) => {
                let receipt = store.put(
                    &binding,
                    &PutRequest {
                        request_id: "seed-r1".into(),
                        key: "theme".into(),
                        value: json!("0x05"),
                        expected_revision: 0,
                    },
                )?;
                assert_eq!(receipt.revision, 1);
                println!("settings-seed=committed revision=1 value=0x05");
            }
            Ok(setting) => {
                assert_eq!(setting.revision, 2);
                assert_eq!(setting.value, json!("0x06"));
                let receipt = store.lookup(&binding, "trial-r2")?;
                assert_eq!(receipt.revision, 2);
                println!("settings-fallback-verified revision=2 value=0x06 receipt=trial-r2");
            }
            Err(error) => return Err(error),
        },
        "trial-write" => {
            let _receipt = store.put(
                &binding,
                &PutRequest {
                    request_id: "trial-r2".into(),
                    key: "theme".into(),
                    value: json!("0x06"),
                    expected_revision: 1,
                },
            )?;
            // Deliberately discard the receipt as if the caller lost the reply.
            println!("settings-trial-commit=durable reply=discarded");
        }
        "verify" => {
            let setting = store.get(&binding, "theme")?;
            assert_eq!(setting.revision, 2);
            assert_eq!(setting.value, json!("0x06"));
            let receipt = store.lookup(&binding, "trial-r2")?;
            assert_eq!(receipt.revision, 2);
            println!("settings-recovery-verified revision=2 value=0x06 receipt=trial-r2");
        }
        _ => return Err(SettingsError::InvalidRequest),
    }
    Ok(())
}
