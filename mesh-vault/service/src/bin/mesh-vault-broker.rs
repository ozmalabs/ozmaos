fn main() -> std::io::Result<()> {
    if std::env::args_os().len() != 1 {
        return Err(std::io::Error::other("no arguments accepted"));
    }
    mesh_vault_service::serve()
}
