fn main() -> std::io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next();
    let Some(command @ ("health" | "status" | "lock" | "shutdown")) = command
        .as_deref()
        .and_then(|s| s.to_str())
        .filter(|_| args.next().is_none())
    else {
        return Err(std::io::Error::other(
            "usage: mesh-vault-ctl health|status|lock|shutdown",
        ));
    };
    println!("{}", mesh_vault_service::client(command)?);
    Ok(())
}
