//! Fixed service integration client. The parent releases the launch gate.
use std::io::{self, Read};
fn main() -> io::Result<()> {
    let mut gate = [0];
    io::stdin().read_exact(&mut gate)?;
    let cmd = std::env::var("TRIAL_OP").unwrap_or_default();
    if gate != *b"!" || !matches!(cmd.as_str(), "savealpha" | "verifyalpha" | "shutdown") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    println!("{}", mesh_vault_service::client(&cmd)?);
    Ok(())
}
