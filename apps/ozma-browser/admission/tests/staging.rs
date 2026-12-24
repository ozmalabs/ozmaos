use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use ozmad::portable_app::ManifestTrustKey;
use sha2::{Digest, Sha256};
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const FILES: [(&str, u32); 3] = [
    ("usr/bin/ozma-browser", 0o755),
    ("usr/share/applications/ozma-browser.desktop", 0o644),
    (
        "usr/share/icons/hicolor/scalable/apps/ozma-browser.svg",
        0o644,
    ),
];

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Private, quiescent fixture. Inspect each parent before descending; never
// canonicalize or follow a staged link. Only expected path prefixes may exist.
fn walk(root: &Path, dir: &Path, count: &mut usize) -> io::Result<()> {
    let meta = dir.symlink_metadata()?;
    let mode = if dir == root { 0o700 } else { 0o755 };
    if !meta.is_dir() || meta.mode() & 0o7777 != mode {
        return Err(io::Error::other("directory type or mode"));
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let rel = path.strip_prefix(root).unwrap();
        if let Some((_, mode)) = FILES.iter().find(|(name, _)| rel == Path::new(name)) {
            let meta = path.symlink_metadata()?;
            if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o7777 != *mode {
                return Err(io::Error::other("file type, links or mode"));
            }
            *count += 1;
        } else if FILES
            .iter()
            .any(|(name, _)| Path::new(name).starts_with(rel))
        {
            walk(root, &path, count)?;
        } else {
            return Err(io::Error::other("unexpected entry"));
        }
    }
    Ok(())
}

fn inventory(root: &Path) -> io::Result<Vec<u8>> {
    let mut count = 0;
    walk(root, root, &mut count)?;
    if count != FILES.len() {
        return Err(io::Error::other("missing file"));
    }
    let mut bytes = b"org.ozma.browser/staging-test/v1\n".to_vec();
    for (name, mode) in FILES {
        let digest = Sha256::digest(fs::read(root.join(name))?);
        writeln!(bytes, "{mode:04o} {digest:x} {name}")?;
    }
    Ok(bytes)
}

fn sign(key: &PqdsaKeyPair, bytes: &[u8]) -> Vec<u8> {
    let mut sig = vec![0; 3309]; // ML-DSA-65
    key.sign(bytes, &mut sig).unwrap();
    sig
}

fn verify(
    root: &Path,
    signer: &ManifestTrustKey,
    pin: [u8; 32],
    manifest: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    if signer.fingerprint() != pin {
        return Err("pin");
    }
    let ManifestTrustKey::MlDsa65(public) = signer;
    UnparsedPublicKey::new(&ML_DSA_65, public)
        .verify(manifest, signature)
        .map_err(|_| "signature")?;
    if inventory(root).map_err(|_| "tree")? != manifest {
        return Err("content");
    }
    Ok(())
}

#[test]
#[ignore = "requires B6_BROWSER release ELF; separate from the five admission checks"]
fn detached_stage() -> io::Result<()> {
    let browser = PathBuf::from(std::env::var_os("B6_BROWSER").expect("set B6_BROWSER"));
    let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../packaging");
    let path = std::env::temp_dir().join(format!("ozma-stage-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let scratch = Scratch(path);
    let root = scratch.0.join("payload");
    assert!(Command::new("sh")
        .arg(assets.join("stage.sh"))
        .arg(&browser)
        .env("DESTDIR", &root)
        .status()?
        .success());

    let manifest = inventory(&root)?;
    for ((name, _), source) in FILES.into_iter().zip([
        browser,
        assets.join("ozma-browser.desktop"),
        assets.join("ozma-browser.svg"),
    ]) {
        let bytes = fs::read(source)?;
        if name == FILES[0].0 {
            assert!(bytes.starts_with(b"\x7fELF"));
        }
        assert!(bytes == fs::read(root.join(name))?);
    }

    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let signer = ManifestTrustKey::MlDsa65(key.public_key().as_ref().to_vec());
    let pin = signer.fingerprint();
    let signature = sign(&key, &manifest);
    drop(key);
    let check = || verify(&root, &signer, pin, &manifest, &signature);
    assert_eq!(check(), Ok(()));
    println!("{}", std::str::from_utf8(&manifest).unwrap());

    let other = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let foreign = ManifestTrustKey::MlDsa65(other.public_key().as_ref().to_vec());
    let wrong = sign(&other, &manifest);
    assert_eq!(verify(&root, &foreign, pin, &manifest, &wrong), Err("pin"));
    assert_eq!(
        verify(&root, &signer, pin, &manifest, &wrong),
        Err("signature")
    );
    let mut changed = manifest.clone();
    changed[0] ^= 1;
    assert_eq!(
        verify(&root, &signer, pin, &changed, &signature),
        Err("signature")
    );
    let mut damaged = signature.clone();
    damaged[0] ^= 1;
    assert_eq!(
        verify(&root, &signer, pin, &manifest, &damaged),
        Err("signature")
    );

    for (name, mode) in FILES {
        let file = root.join(name);
        let mut bytes = fs::read(&file)?;
        bytes[0] ^= 1;
        fs::write(&file, &bytes)?;
        assert_eq!(check(), Err("content"));
        bytes[0] ^= 1;
        fs::write(&file, bytes)?;
        fs::set_permissions(&file, Permissions::from_mode(mode | 0o4000))?;
        assert_eq!(check(), Err("tree"));
        fs::set_permissions(&file, Permissions::from_mode(mode))?;
    }
    let extra = root.join("usr/extra");
    fs::write(&extra, b"")?;
    assert_eq!(check(), Err("tree"));
    fs::remove_file(&extra)?;
    fs::create_dir(&extra)?;
    assert_eq!(check(), Err("tree"));
    fs::remove_dir(extra)?;

    let saved = scratch.0.join("saved");
    let file = root.join(FILES[1].0);
    fs::rename(&file, &saved)?;
    assert_eq!(check(), Err("tree"));
    symlink(&saved, &file)?;
    assert_eq!(check(), Err("tree"));
    fs::remove_file(&file)?;
    fs::hard_link(&saved, &file)?;
    assert_eq!(check(), Err("tree"));
    fs::remove_file(&saved)?;
    let dir = root.join("usr/bin");
    fs::rename(&dir, &saved)?;
    symlink(&saved, &dir)?;
    assert_eq!(check(), Err("tree"));
    fs::remove_file(&dir)?;
    fs::rename(&saved, &dir)?;
    fs::set_permissions(&dir, Permissions::from_mode(0o777))?;
    assert_eq!(check(), Err("tree"));
    fs::set_permissions(&dir, Permissions::from_mode(0o755))?;
    assert_eq!(check(), Ok(()));
    Ok(())
}
