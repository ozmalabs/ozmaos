//! Minimal mutually authenticated TLS 1.3 native attachment for connected
//! QEMU virtio-serial streams. Certificate files are DER; revocations contain
//! one lowercase/uppercase SHA-256 certificate fingerprint per line.
//!
//! One instance per guest uses a connected stream on stdin and stdout:
//! `native-attachment --role initiator --cert local.der --key local-key.der --peer-cert peer.der --revocations revoked.txt --codec codec.bin --secret-out /run/ozma/attachment.secret`

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, Connection, DigitallySignedStruct, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroizing;
#[path = "native/negotiation.rs"]
mod negotiation;

const LABEL: &[u8] = b"EXPORTER-OzmaOS-Native-Attachment-v1";

#[derive(Clone, Debug)]
struct PinVerifier {
    pin: [u8; 32],
    revoked: Vec<[u8; 32]>,
}

fn fingerprint(cert: &[u8]) -> [u8; 32] {
    Sha256::digest(cert).into()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl PinVerifier {
    fn accept(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let id = fingerprint(cert.as_ref());
        if id != self.pin || self.revoked.contains(&id) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        Ok(())
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.accept(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ClientCertVerifier for PinVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.accept(cert)?;
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct Args {
    role: String,
    cert: PathBuf,
    key: PathBuf,
    peer: PathBuf,
    revocations: PathBuf,
    codec: PathBuf,
    output: PathBuf,
}
fn args() -> Result<Args, String> {
    let mut a = env::args().skip(1);
    let mut values = std::collections::BTreeMap::new();
    while let Some(k) = a.next() {
        if !k.starts_with("--") {
            return Err(format!("unexpected argument {k}"));
        }
        let v = a.next().ok_or_else(|| format!("missing value for {k}"))?;
        if values.insert(k, v).is_some() {
            return Err("duplicate option".into());
        }
    }
    let get = |k: &str| values.get(k).cloned().ok_or_else(|| format!("missing {k}"));
    let role = get("--role")?;
    if role != "initiator" && role != "responder" {
        return Err("--role must be initiator or responder".into());
    }
    if values.len() != 7 {
        return Err("expected seven options".into());
    }
    Ok(Args {
        role,
        cert: get("--cert")?.into(),
        key: get("--key")?.into(),
        peer: get("--peer-cert")?.into(),
        revocations: get("--revocations")?.into(),
        codec: get("--codec")?.into(),
        output: get("--secret-out")?.into(),
    })
}
struct Channel;
impl Read for Channel {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        // Do not leave post-READY bytes in a buffered stdin wrapper.
        let n = unsafe { libc::read(0, b.as_mut_ptr().cast(), b.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}
impl Write for Channel {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut out = io::stdout().lock();
        out.write_all(b)?;
        out.flush()?;
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}
// Offline offers and credentials are checked against an independently provisioned
// issuer key. The certificate fingerprint is the node ID for this fixture.
fn verify_members(
    first: [u8; 32],
    second: [u8; 32],
    codec: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    use ozmad::enrollment::{EnrollmentIdentity, NodeId, PublicKeyFingerprint};
    use ozmad::mesh_enrollment_protocol::{
        DevelopmentEnrollmentCredential, EnrollmentCompatibilityOffer,
    };
    let authority: [u8; 32] = fs::read("authority")?
        .try_into()
        .map_err(|_| "invalid authority")?;
    let members: [u8; 336] = fs::read("members")?
        .try_into()
        .map_err(|_| "invalid membership records")?;
    let start = u64::from_be_bytes(members[..8].try_into()?);
    let end = u64::from_be_bytes(members[8..16].try_into()?);
    if end <= start || end - start > 1200 {
        return Err("invalid enrollment lifetime".into());
    }
    for (i, id) in [first, second].into_iter().enumerate() {
        let record = &members[16 + 160 * i..16 + 160 * (i + 1)];
        let key: [u8; 32] = record[..32].try_into()?;
        let identity = EnrollmentIdentity {
            node_id: NodeId(hex(&id)),
            public_key_fingerprint: PublicKeyFingerprint(format!(
                "sha256:{}",
                hex(&fingerprint(&key))
            )),
        };
        let offer = EnrollmentCompatibilityOffer {
            request_id: format!("native-{}", i + 1),
            node_id: identity.node_id.clone(),
            public_key_fingerprint: identity.public_key_fingerprint.clone(),
            node_public_key: key,
            supported_versions: vec![1],
            capabilities: vec![format!(
                "ozma.native.{}.{}",
                8001 + i,
                hex(&fingerprint(codec))
            )],
            nonce: id,
            issued_at_unix: start,
            expires_at_unix: end,
            signature: record[32..96].try_into()?,
        };
        let credential = DevelopmentEnrollmentCredential {
            request_id: offer.request_id.clone(),
            identity,
            node_public_key: key,
            protocol_version: 1,
            capabilities: offer.capabilities.clone(),
            serial: hex(&id),
            not_before_unix: start,
            not_after_unix: end,
            authority_signature: record[96..].try_into()?,
        };
        credential
            .verify(authority, &offer, std::time::SystemTime::now())
            .map_err(|e| format!("enrollment rejected: {e:?}"))?;
    }
    Ok(())
}
fn check_policy(
    a: &Args,
    local: [u8; 32],
    peer: [u8; 32],
    codec: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(&a.revocations)?;
    if raw.len() > 65536 {
        return Err("revocation file too large".into());
    }
    for entry in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let pin = decode_hex(entry)?;
        if pin == local || pin == peer {
            return Err("attachment revoked".into());
        }
    }
    if a.role == "initiator" {
        verify_members(local, peer, codec)
    } else {
        verify_members(peer, local, codec)
    }
}

fn supervise(
    a: &Args,
    conn: &mut Connection,
    local: [u8; 32],
    peer: [u8; 32],
    codec: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut byte = [0];
    loop {
        check_policy(a, local, peer, codec)?;
        if std::path::Path::new("retire").try_exists()? {
            return Ok(());
        }
        match conn.reader().read(&mut byte) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Ok(0) => return Ok(()),
            _ => return Err("unexpected bootstrap data".into()),
        }
        let mut fd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized descriptor is writable for this call.
        match unsafe { libc::poll(&mut fd, 1, 100) } {
            -1 => return Err(io::Error::last_os_error().into()),
            0 => continue,
            _ => {
                if fd.revents != libc::POLLIN || conn.read_tls(&mut Channel)? == 0 {
                    return Err("bootstrap disconnected".into());
                }
                let state = conn.process_new_packets()?;
                if state.plaintext_bytes_to_read() > 0 {
                    return Err("unexpected bootstrap data".into());
                }
                if state.peer_has_closed() {
                    return Ok(());
                }
            }
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Bound negotiation even if a peer stops halfway through a TLS record.
    unsafe {
        libc::alarm(20);
    }
    let a = args().map_err(io::Error::other)?;
    let cert_bytes = fs::read(&a.cert)?;
    let peer_bytes = fs::read(&a.peer)?;
    let codec = fs::read(&a.codec)?;
    let cert = CertificateDer::from(cert_bytes.clone());
    let local_id = fingerprint(&cert_bytes);
    let peer_id = fingerprint(&peer_bytes);
    let revoked: Vec<[u8; 32]> = fs::read_to_string(&a.revocations)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let b = decode_hex(l.trim())?;
            b.try_into()
                .map_err(|_| io::Error::other("revocation ID must be 32-byte SHA-256"))
        })
        .collect::<Result<_, io::Error>>()?;
    if revoked.contains(&local_id) || revoked.contains(&peer_id) {
        return Err("local or pinned peer certificate is revoked".into());
    }
    let verifier = Arc::new(PinVerifier {
        pin: peer_id,
        revoked,
    });
    let key = PrivateKeyDer::try_from(fs::read(&a.key)?)?;
    let builder = rustls::crypto::aws_lc_rs::default_provider();
    let versions = [&rustls::version::TLS13];
    let config = Arc::new(builder);
    if local_id == peer_id || codec.is_empty() || codec.len() > 4096 {
        return Err("invalid attachment".into());
    }
    let initiator = a.role == "initiator";
    if initiator {
        verify_members(local_id, peer_id, &codec)?;
    } else {
        verify_members(peer_id, local_id, &codec)?;
    }
    let protocol = b"ozma-native-dev/1".to_vec();
    let mut conn = if initiator {
        let name = rustls::pki_types::ServerName::try_from("ozma-attachment.invalid")?;
        let mut cfg = ClientConfig::builder_with_provider(config.clone())
            .with_protocol_versions(&versions)?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_client_auth_cert(vec![cert], key)?;
        cfg.alpn_protocols = vec![protocol.clone()];
        Connection::Client(rustls::ClientConnection::new(Arc::new(cfg), name)?)
    } else {
        let mut cfg = ServerConfig::builder_with_provider(config)
            .with_protocol_versions(&versions)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert], key)?;
        cfg.alpn_protocols = vec![protocol.clone()];
        cfg.send_tls13_tickets = 0;
        Connection::Server(rustls::ServerConnection::new(Arc::new(cfg))?)
    };
    let mut channel = Channel;
    while conn.is_handshaking() {
        conn.complete_io(&mut channel)?;
    }
    if conn.alpn_protocol() != Some(protocol.as_slice()) {
        return Err("ALPN mismatch".into());
    }
    let (first, second) = if initiator {
        (local_id, peer_id)
    } else {
        (peer_id, local_id)
    };
    let mut ctx = b"ozmaos/native-attachment/context/v1\0".to_vec();
    for (id, service) in [(first, 8001u16), (second, 8002u16)] {
        ctx.extend_from_slice(&id);
        ctx.extend_from_slice(&service.to_be_bytes());
    }
    let supervised = env::var_os("OZMA_SUPERVISE").is_some();
    let profiles = if supervised {
        let ops = env::var_os("OZMA_REQUIRE_OPS").is_some();
        if codec.len() != if ops { 192 } else { 128 } {
            return Err("unexpected local mapping bundle".into());
        }
        let mut keys = Vec::new();
        for index in 0..2 {
            let mut descriptor = codec[index * 64..index * 64 + 64].to_vec();
            if ops {
                let digest = fingerprint(&fs::read(format!("/{}.bpf.o", 1024 >> index))?);
                if digest != codec[128 + 32 * index..160 + 32 * index] {
                    return Err("untrusted struct_ops program".into());
                }
                descriptor.extend_from_slice(&digest);
            }
            keys.push(fingerprint(&descriptor));
        }
        keys
    } else {
        vec![fingerprint(&codec)]
    };
    let admitted = match env::var("OZMA_MAPPING_POLICY").as_deref() {
        Ok("compact") if profiles.len() == 2 => &profiles[1..],
        Err(env::VarError::NotPresent) | Ok("all") => &profiles[..],
        _ => return Err("invalid local mapping policy".into()),
    };
    let context = ozmad::mapping_bootstrap::ChannelContext {
        fresh: true,
        authenticated: true,
        ordered: true,
        reliable: true,
        bidirectional: true,
        attachment: hex(&fingerprint(&ctx)),
        service_instance: format!("{}:8002", hex(&second)),
        caller_scope: format!("{}:8001", hex(&first)),
    };
    let recheck =
        || check_policy(&a, local_id, peer_id, &codec).map_err(|e| io::Error::other(e.to_string()));
    let (selected, transcript) = match &mut conn {
        Connection::Client(c) => negotiation::negotiate(
            &mut rustls::Stream::new(c, &mut channel),
            true,
            admitted,
            context,
            recheck,
        )?,
        Connection::Server(c) => negotiation::negotiate(
            &mut rustls::Stream::new(c, &mut channel),
            false,
            admitted,
            context,
            recheck,
        )?,
    };
    check_policy(&a, local_id, peer_id, &codec)?;
    ctx.extend_from_slice(&selected);
    ctx.extend_from_slice(&transcript);
    let secret = Zeroizing::new(
        conn.export_keying_material([0u8; 32], LABEL, Some(&ctx))
            .map_err(|_| "exporter failed")?,
    );
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&a.output)?;
    writeln!(
        out,
        "secret={} local_node={} peer_node={}",
        Zeroizing::new(hex(secret.as_ref())).as_str(),
        hex(&local_id),
        hex(&peer_id)
    )?;
    out.sync_all()?;
    drop(out);
    drop(secret);
    if supervised {
        let directory = if env::var_os("OZMA_THIRD_PEER").is_some() {
            "/third"
        } else if env::var_os("OZMA_SECOND_PEER").is_some() {
            "/second"
        } else {
            "/"
        };
        if a.output != std::path::Path::new(directory).join("attachment")
            || env::current_dir()? != std::path::Path::new(directory)
        {
            return Err("unexpected parameter path".into());
        }
        let index = profiles
            .iter()
            .position(|k| *k == selected)
            .ok_or("unadmitted mapping")?;
        let status = std::process::Command::new("/loader")
            .arg(index.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()?;
        if !status.success() {
            return Err("kernel admission failed".into());
        }
        unsafe {
            libc::alarm(55);
        }
        fs::write("active.new", format!("{index}\n"))?;
        fs::rename("active.new", "active")?;
        let result = supervise(&a, &mut conn, local_id, peer_id, &codec);
        conn.send_close_notify();
        while conn.wants_write() {
            if conn.write_tls(&mut channel).is_err() {
                break;
            }
        }
        result?;
    }
    Ok(())
}
fn decode_hex(s: &str) -> Result<Vec<u8>, io::Error> {
    if s.len() != 64 || !s.is_ascii() {
        return Err(io::Error::other("invalid fingerprint"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(io::Error::other))
        .collect()
}
fn main() {
    if let Err(e) = run() {
        eprintln!("native-attachment: {e}");
        std::process::exit(1);
    }
}
