//! Test-only TLS carrier for the 0D/1A bootstrap schedule.
//!
//! This uses loopback TCP and a repository-local fake PKI. It demonstrates a
//! fresh mutually authenticated ordered stream and context binding in tests;
//! it is not a runtime carrier or a production trust profile.

use crate::broker::{BrokerFault, BrokerRequest, Operation, RequestHandler, StrictJson};
use crate::mapping_bootstrap::{ChannelContext, ProfileKey};
use crate::mapping_bootstrap_broker::{MappingBootstrapBrokerService, MappingBootstrapPolicy};
use crate::status_authorization_model::StatusSubscriptionEndpoint;
use crate::status_wire_model::{PacketResult, SnapshotPacket};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const HELLO_MAGIC: &[u8; 4] = b"OZMC";
const ACK_MAGIC: &[u8; 4] = b"OZMA";
const CARRIER_DOMAIN: &[u8] = b"ozmaos/test-mapping-carrier/v1\0";
const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-OzmaOS-Mapping-Bootstrap-Test-v1";
const MAX_RECORD_BYTES: usize = 521;
const MAX_HELLO_BYTES: usize = 4 + 1 + 32 + 3 * (2 + 256);
const MAX_REPLAY_ENTRIES: usize = 64;

const TEST_CA: &[u8] = include_bytes!("../tests/fixtures/mapping_tls/ca.der");
const TEST_SERVER_CERT: &[u8] = include_bytes!("../tests/fixtures/mapping_tls/server.der");
const TEST_SERVER_KEY: &[u8] = include_bytes!("../tests/fixtures/mapping_tls/server-key.der");
const TEST_CLIENT_CERT: &[u8] = include_bytes!("../tests/fixtures/mapping_tls/client.der");
const TEST_CLIENT_KEY: &[u8] = include_bytes!("../tests/fixtures/mapping_tls/client-key.der");
const STATUS_MAPPING_DESCRIPTOR: &[u8] =
    include_bytes!("../tests/fixtures/status_mapping_descriptor_v1.json");
const SDK_STATUS_MAPPING_DESCRIPTOR: &[u8] =
    include_bytes!("../../../sdk/c-abi/contracts/status-mapping-descriptor-v1.json");
const STATUS_SNAPSHOT_BYTES: usize = 8 + 8 + 1;

#[test]
fn sdk_status_mapping_descriptor_is_the_core_carrier_fixture() {
    assert_eq!(STATUS_MAPPING_DESCRIPTOR, SDK_STATUS_MAPPING_DESCRIPTOR);
    let digest = Sha256::digest(SDK_STATUS_MAPPING_DESCRIPTOR)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        digest,
        "b78f7dc40b6d5ee98f3bf57a29e9760c2cac2bd55e0d8b4c7353aad8d0f108b4"
    );
}

fn encode_status_snapshot(packet: SnapshotPacket) -> [u8; STATUS_SNAPSHOT_BYTES] {
    let mut encoded = [0; STATUS_SNAPSHOT_BYTES];
    encoded[..8].copy_from_slice(&packet.generation.to_be_bytes());
    encoded[8..16].copy_from_slice(&packet.sequence.to_be_bytes());
    encoded[16] = packet.payload;
    encoded
}

fn decode_status_snapshot(encoded: &[u8]) -> Result<SnapshotPacket, CarrierError> {
    if encoded.len() != STATUS_SNAPSHOT_BYTES {
        return Err(CarrierError::MalformedFrame);
    }
    Ok(SnapshotPacket {
        generation: u64::from_be_bytes(encoded[..8].try_into().unwrap()),
        sequence: u64::from_be_bytes(encoded[8..16].try_into().unwrap()),
        payload: encoded[16],
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustedBinding {
    attachment: String,
    service_instance: String,
    caller_scope: String,
}

impl TrustedBinding {
    fn context(&self, exporter: &[u8; 32]) -> ChannelContext {
        let exporter_hex = exporter
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        ChannelContext {
            fresh: true,
            authenticated: true,
            ordered: true,
            reliable: true,
            bidirectional: true,
            attachment: self.attachment.clone(),
            service_instance: self.service_instance.clone(),
            caller_scope: format!("{}#tls-exporter:{exporter_hex}", self.caller_scope),
        }
    }

    fn validate(&self) -> Result<(), CarrierError> {
        for field in [&self.attachment, &self.service_instance] {
            if field.is_empty() || field.len() > 256 || field.chars().any(char::is_control) {
                return Err(CarrierError::InvalidBinding);
            }
        }
        // Keep the derived channel caller value within ChannelContext's limit.
        if self.caller_scope.is_empty()
            || self.caller_scope.len() > 178
            || self.caller_scope.chars().any(char::is_control)
        {
            return Err(CarrierError::InvalidBinding);
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CarrierError {
    Io,
    Tls,
    InvalidBinding,
    BindingMismatch,
    PeerIdentityMismatch,
    Replay,
    ReplayCapacity,
    MalformedFrame,
    NotReady,
}

#[derive(Default)]
struct ReplayGuard {
    seen: BTreeSet<([u8; 32], [u8; 32])>,
}

impl ReplayGuard {
    fn accept(&mut self, peer: [u8; 32], nonce: [u8; 32]) -> Result<(), CarrierError> {
        if nonce == [0; 32] {
            return Err(CarrierError::Replay);
        }
        let key = (peer, nonce);
        if self.seen.contains(&key) {
            return Err(CarrierError::Replay);
        }
        if self.seen.len() >= MAX_REPLAY_ENTRIES {
            return Err(CarrierError::ReplayCapacity);
        }
        self.seen.insert(key);
        Ok(())
    }
}

struct TestCarrier<S> {
    stream: S,
    binding: TrustedBinding,
    exporter: [u8; 32],
}

impl<S: Read + Write> TestCarrier<S> {
    fn channel_context(&self) -> ChannelContext {
        self.binding.context(&self.exporter)
    }

    fn send_control(&mut self, record: &[u8]) -> Result<(), CarrierError> {
        write_frame(&mut self.stream, record, MAX_RECORD_BYTES)
    }

    fn receive_control(&mut self) -> Result<Vec<u8>, CarrierError> {
        read_frame(&mut self.stream, MAX_RECORD_BYTES)
    }

    fn send_status(
        &mut self,
        endpoint: &StatusSubscriptionEndpoint,
        packet: SnapshotPacket,
    ) -> Result<(), CarrierError> {
        if !endpoint.payload_ready() {
            return Err(CarrierError::NotReady);
        }
        let encoded = encode_status_snapshot(packet);
        write_frame(&mut self.stream, &encoded, STATUS_SNAPSHOT_BYTES)
    }

    fn send_raw_status_frame(&mut self, payload: &[u8]) -> Result<(), CarrierError> {
        let len = u16::try_from(payload.len()).map_err(|_| CarrierError::MalformedFrame)?;
        self.stream
            .write_all(&len.to_be_bytes())
            .and_then(|_| self.stream.write_all(payload))
            .and_then(|_| self.stream.flush())
            .map_err(|_| CarrierError::Io)
    }

    fn receive_status(
        &mut self,
        endpoint: &mut StatusSubscriptionEndpoint,
    ) -> Result<PacketResult, CarrierError> {
        self.receive_status_result(endpoint)?
            .map_err(|_| CarrierError::MalformedFrame)
    }

    fn receive_status_result(
        &mut self,
        endpoint: &mut StatusSubscriptionEndpoint,
    ) -> Result<
        Result<PacketResult, crate::status_authorization_model::StatusGateError>,
        CarrierError,
    > {
        if !endpoint.payload_ready() {
            return Err(CarrierError::NotReady);
        }
        let payload = read_frame(&mut self.stream, STATUS_SNAPSHOT_BYTES)?;
        let packet = decode_status_snapshot(&payload)?;
        Ok(endpoint.accept_snapshot(packet))
    }
}

fn server_config() -> Arc<ServerConfig> {
    let ca = CertificateDer::from(TEST_CA.to_vec());
    let mut client_roots = RootCertStore::empty();
    client_roots.add(ca).expect("test CA parses");
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(client_roots))
        .build()
        .expect("test client verifier builds");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_SERVER_KEY.to_vec()));
    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![CertificateDer::from(TEST_SERVER_CERT.to_vec())], key)
        .expect("test server certificate and key match");
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Arc::new(config)
}

fn client_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(TEST_CA.to_vec()))
        .expect("test CA parses");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_CLIENT_KEY.to_vec()));
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![CertificateDer::from(TEST_CLIENT_CERT.to_vec())], key)
        .expect("test client certificate and key match");
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

fn client_pin() -> [u8; 32] {
    Sha256::digest(TEST_CLIENT_CERT).into()
}

fn server_pin() -> [u8; 32] {
    Sha256::digest(TEST_SERVER_CERT).into()
}

fn client_carrier(
    address: std::net::SocketAddr,
    binding: TrustedBinding,
    nonce: [u8; 32],
) -> Result<TestCarrier<rustls::StreamOwned<ClientConnection, TcpStream>>, CarrierError> {
    binding.validate()?;
    let stream = TcpStream::connect(address).map_err(|_| CarrierError::Io)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| CarrierError::Io)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| CarrierError::Io)?;
    let name = ServerName::try_from("localhost".to_owned()).map_err(|_| CarrierError::Tls)?;
    let connection = ClientConnection::new(client_config(), name).map_err(|_| CarrierError::Tls)?;
    let mut carrier = TestCarrier {
        stream: rustls::StreamOwned::new(connection, stream),
        binding,
        exporter: [0; 32],
    };
    let hello = encode_hello(&carrier.binding, nonce)?;
    write_frame(&mut carrier.stream, &hello, MAX_HELLO_BYTES)?;
    let exporter = exporter_client(&carrier.stream.conn, &nonce)?;
    let ack = read_frame(&mut carrier.stream, 4 + 32 + 32)?;
    if ack != encode_ack(&carrier.binding, &nonce, &exporter)? {
        return Err(CarrierError::BindingMismatch);
    }
    if peer_pin_client(&carrier.stream.conn)? != server_pin() {
        return Err(CarrierError::PeerIdentityMismatch);
    }
    carrier.exporter = exporter;
    Ok(carrier)
}

fn accept_carrier(
    stream: TcpStream,
    expected: TrustedBinding,
    expected_client_pin: [u8; 32],
    replay_guard: &Mutex<ReplayGuard>,
) -> Result<TestCarrier<rustls::StreamOwned<ServerConnection, TcpStream>>, CarrierError> {
    expected.validate()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| CarrierError::Io)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| CarrierError::Io)?;
    let connection = ServerConnection::new(server_config()).map_err(|_| CarrierError::Tls)?;
    let mut carrier = TestCarrier {
        stream: rustls::StreamOwned::new(connection, stream),
        binding: expected.clone(),
        exporter: [0; 32],
    };
    // The first application bytes are only the bounded binding preface. Rustls
    // completes mutual authentication before exposing them to this reader.
    let hello = read_frame(&mut carrier.stream, MAX_HELLO_BYTES)?;
    let (presented, nonce) = decode_hello(&hello)?;
    let identity = peer_pin_server(&carrier.stream.conn)?;
    if identity != expected_client_pin {
        return Err(CarrierError::PeerIdentityMismatch);
    }
    replay_guard
        .lock()
        .map_err(|_| CarrierError::Tls)?
        .accept(identity, nonce)?;
    if presented != expected {
        return Err(CarrierError::BindingMismatch);
    }
    let exporter = exporter_server(&carrier.stream.conn, &nonce)?;
    write_frame(
        &mut carrier.stream,
        &encode_ack(&expected, &nonce, &exporter)?,
        4 + 32 + 32,
    )?;
    carrier.exporter = exporter;
    Ok(carrier)
}

fn peer_pin_client(connection: &ClientConnection) -> Result<[u8; 32], CarrierError> {
    let certificate = connection
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .ok_or(CarrierError::PeerIdentityMismatch)?;
    Ok(Sha256::digest(certificate.as_ref()).into())
}

fn peer_pin_server(connection: &ServerConnection) -> Result<[u8; 32], CarrierError> {
    let certificate = connection
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .ok_or(CarrierError::PeerIdentityMismatch)?;
    Ok(Sha256::digest(certificate.as_ref()).into())
}

fn exporter_client(
    connection: &ClientConnection,
    nonce: &[u8; 32],
) -> Result<[u8; 32], CarrierError> {
    connection
        .export_keying_material([0; 32], TLS_EXPORTER_LABEL, Some(nonce))
        .map_err(|_| CarrierError::Tls)
}

fn exporter_server(
    connection: &ServerConnection,
    nonce: &[u8; 32],
) -> Result<[u8; 32], CarrierError> {
    connection
        .export_keying_material([0; 32], TLS_EXPORTER_LABEL, Some(nonce))
        .map_err(|_| CarrierError::Tls)
}

fn encode_hello(binding: &TrustedBinding, nonce: [u8; 32]) -> Result<Vec<u8>, CarrierError> {
    binding.validate()?;
    let mut out = Vec::new();
    out.extend_from_slice(HELLO_MAGIC);
    out.push(1);
    out.extend_from_slice(&nonce);
    for field in [
        &binding.attachment,
        &binding.service_instance,
        &binding.caller_scope,
    ] {
        let len = u16::try_from(field.len()).map_err(|_| CarrierError::InvalidBinding)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    Ok(out)
}

fn decode_hello(input: &[u8]) -> Result<(TrustedBinding, [u8; 32]), CarrierError> {
    if input.len() < 4 + 1 + 32 + 3 * 2 || input.len() > MAX_HELLO_BYTES {
        return Err(CarrierError::MalformedFrame);
    }
    if &input[..4] != HELLO_MAGIC || input[4] != 1 {
        return Err(CarrierError::MalformedFrame);
    }
    let nonce: [u8; 32] = input[5..37]
        .try_into()
        .map_err(|_| CarrierError::MalformedFrame)?;
    let mut offset = 37;
    let mut fields = Vec::with_capacity(3);
    for _ in 0..3 {
        let len_bytes: [u8; 2] = input
            .get(offset..offset + 2)
            .ok_or(CarrierError::MalformedFrame)?
            .try_into()
            .map_err(|_| CarrierError::MalformedFrame)?;
        offset += 2;
        let len = u16::from_be_bytes(len_bytes) as usize;
        if len == 0 || len > 256 {
            return Err(CarrierError::InvalidBinding);
        }
        let bytes = input
            .get(offset..offset + len)
            .ok_or(CarrierError::MalformedFrame)?;
        let field = std::str::from_utf8(bytes).map_err(|_| CarrierError::InvalidBinding)?;
        if field.chars().any(char::is_control) {
            return Err(CarrierError::InvalidBinding);
        }
        fields.push(field.to_owned());
        offset += len;
    }
    if offset != input.len() {
        return Err(CarrierError::MalformedFrame);
    }
    Ok((
        TrustedBinding {
            attachment: fields.remove(0),
            service_instance: fields.remove(0),
            caller_scope: fields.remove(0),
        },
        nonce,
    ))
}

fn encode_ack(
    binding: &TrustedBinding,
    nonce: &[u8; 32],
    exporter: &[u8; 32],
) -> Result<Vec<u8>, CarrierError> {
    let context = binding.context(exporter);
    let binding_key = context
        .binding_key()
        .map_err(|_| CarrierError::InvalidBinding)?;
    let mut digest = Sha256::new();
    digest.update(CARRIER_DOMAIN);
    digest.update(binding_key.0);
    digest.update(nonce);
    digest.update(exporter);
    let channel_binding: [u8; 32] = digest.finalize().into();
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(ACK_MAGIC);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&channel_binding);
    Ok(out)
}

fn write_frame(stream: &mut impl Write, bytes: &[u8], max: usize) -> Result<(), CarrierError> {
    if bytes.is_empty() || bytes.len() > max || bytes.len() > u16::MAX as usize {
        return Err(CarrierError::MalformedFrame);
    }
    stream
        .write_all(&(bytes.len() as u16).to_be_bytes())
        .and_then(|_| stream.write_all(bytes))
        .and_then(|_| stream.flush())
        .map_err(|_| CarrierError::Io)
}

fn read_frame(stream: &mut impl Read, max: usize) -> Result<Vec<u8>, CarrierError> {
    let mut header = [0; 2];
    stream
        .read_exact(&mut header)
        .map_err(|_| CarrierError::Io)?;
    let len = u16::from_be_bytes(header) as usize;
    if len == 0 || len > max {
        return Err(CarrierError::MalformedFrame);
    }
    let mut bytes = vec![0; len];
    stream
        .read_exact(&mut bytes)
        .map_err(|_| CarrierError::Io)?;
    Ok(bytes)
}

fn random_nonce() -> Result<[u8; 32], CarrierError> {
    let mut nonce = [0; 32];
    File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut nonce))
        .map_err(|_| CarrierError::Io)?;
    Ok(nonce)
}

fn test_binding() -> TrustedBinding {
    TrustedBinding {
        attachment: "attachment:test-1".into(),
        service_instance: "status-service:test-1".into(),
        caller_scope: "dashboard-instance:test-1".into(),
    }
}

struct TlsBootstrapPolicy {
    channel: ChannelContext,
    grants: Vec<String>,
    offer: Vec<ProfileKey>,
    selected: ProfileKey,
    now: u64,
}

impl MappingBootstrapPolicy<()> for TlsBootstrapPolicy {
    fn granted_capabilities(&self, _: &()) -> &[String] {
        &self.grants
    }

    fn channel_context(&self, _: &()) -> Result<ChannelContext, BrokerFault> {
        Ok(self.channel.clone())
    }

    fn profile_offer(&self, _: &()) -> Result<(Vec<ProfileKey>, ProfileKey), BrokerFault> {
        Ok((self.offer.clone(), self.selected))
    }

    fn now_ms(&self, _: &()) -> Result<u64, BrokerFault> {
        Ok(self.now)
    }
}

fn bootstrap_request(id: &str, record: Option<Vec<u8>>) -> BrokerRequest {
    BrokerRequest {
        protocol_version: 1,
        request_id: id.into(),
        operation: Operation::MappingBootstrap,
        payload: StrictJson(json!({ "record": record })),
    }
}

fn bootstrap_response_record(value: &Value) -> Vec<u8> {
    serde_json::from_value(value["record"].clone()).expect("broker response includes byte record")
}

fn accept_and_run_status(
    listener: TcpListener,
    expected: TrustedBinding,
) -> Result<PacketResult, CarrierError> {
    let (stream, _) = listener.accept().map_err(|_| CarrierError::Io)?;
    let replay = Mutex::new(ReplayGuard::default());
    let mut carrier = accept_carrier(stream, expected, client_pin(), &replay)?;
    let context = carrier.channel_context();
    let binding = context
        .binding_key()
        .map_err(|_| CarrierError::InvalidBinding)?;
    let selected =
        crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(STATUS_MAPPING_DESCRIPTOR);
    let mut endpoint =
        StatusSubscriptionEndpoint::respond(context, binding, selected, [selected], true)
            .map_err(|_| CarrierError::BindingMismatch)?;
    let offer = carrier.receive_control()?;
    let select = endpoint
        .receive_control(&offer)
        .map_err(|_| CarrierError::MalformedFrame)?;
    carrier.send_control(&select)?;
    let confirm = carrier.receive_control()?;
    let ready = endpoint
        .receive_control(&confirm)
        .map_err(|_| CarrierError::MalformedFrame)?;
    let packet = SnapshotPacket {
        generation: 4,
        sequence: 9,
        payload: 0x05,
    };
    assert_eq!(
        carrier.send_status(&endpoint, packet),
        Err(CarrierError::NotReady)
    );
    carrier.send_control(&ready)?;
    endpoint
        .ready_sent()
        .map_err(|_| CarrierError::MalformedFrame)?;
    carrier.receive_status(&mut endpoint)
}

fn accept_and_run_status_schedule(
    listener: TcpListener,
    expected: TrustedBinding,
    packet_count: usize,
) -> Result<
    Vec<Result<PacketResult, crate::status_authorization_model::StatusGateError>>,
    CarrierError,
> {
    let (stream, _) = listener.accept().map_err(|_| CarrierError::Io)?;
    let replay = Mutex::new(ReplayGuard::default());
    let mut carrier = accept_carrier(stream, expected, client_pin(), &replay)?;
    let context = carrier.channel_context();
    let binding = context
        .binding_key()
        .map_err(|_| CarrierError::InvalidBinding)?;
    let selected =
        crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(STATUS_MAPPING_DESCRIPTOR);
    let mut endpoint =
        StatusSubscriptionEndpoint::respond(context, binding, selected, [selected], true)
            .map_err(|_| CarrierError::BindingMismatch)?;
    let offer = carrier.receive_control()?;
    let select = endpoint
        .receive_control(&offer)
        .map_err(|_| CarrierError::MalformedFrame)?;
    carrier.send_control(&select)?;
    let confirm = carrier.receive_control()?;
    let ready = endpoint
        .receive_control(&confirm)
        .map_err(|_| CarrierError::MalformedFrame)?;
    carrier.send_control(&ready)?;
    endpoint
        .ready_sent()
        .map_err(|_| CarrierError::MalformedFrame)?;
    (0..packet_count)
        .map(|_| carrier.receive_status_result(&mut endpoint))
        .collect()
}

#[test]
fn dashboard_status_descriptor_is_pinned_to_canonical_bytes() {
    let digest = Sha256::digest(STATUS_MAPPING_DESCRIPTOR);
    let hex = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        hex,
        "b78f7dc40b6d5ee98f3bf57a29e9760c2cac2bd55e0d8b4c7353aad8d0f108b4"
    );
    assert_eq!(STATUS_MAPPING_DESCRIPTOR.last(), Some(&b'}'));
}

#[test]
fn dashboard_status_snapshot_uses_the_pinned_u64be_u64be_flags_layout() {
    let packet = SnapshotPacket {
        generation: 4,
        sequence: 9,
        payload: 0x05,
    };
    let expected = [
        0, 0, 0, 0, 0, 0, 0, 4, // generation
        0, 0, 0, 0, 0, 0, 0, 9, // sequence
        0x05,
    ];
    assert_eq!(encode_status_snapshot(packet), expected);
    assert_eq!(decode_status_snapshot(&expected), Ok(packet));
    assert_eq!(
        decode_status_snapshot(&expected[..16]),
        Err(CarrierError::MalformedFrame)
    );
}

#[test]
fn mutual_tls_channel_binds_bootstrap_to_fresh_context_and_status_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let binding = test_binding();
    let expected = binding.clone();
    let server = thread::spawn(move || accept_and_run_status(listener, expected));

    let nonce = random_nonce().unwrap();
    let mut carrier = client_carrier(address, binding.clone(), nonce).unwrap();
    let context = carrier.channel_context();
    let binding_key = context.binding_key().unwrap();
    let other = crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(b"other descriptor");
    let selected =
        crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(STATUS_MAPPING_DESCRIPTOR);
    let (mut endpoint, offer) = StatusSubscriptionEndpoint::start(
        context,
        binding_key,
        selected,
        vec![other, selected],
        [other, selected],
        true,
    )
    .unwrap();
    carrier.send_control(&offer).unwrap();
    let select = carrier.receive_control().unwrap();
    let confirm = endpoint.receive_control(&select).unwrap();
    carrier.send_control(&confirm).unwrap();
    let ready = carrier.receive_control().unwrap();
    endpoint.receive_control(&ready).unwrap();
    assert!(endpoint.payload_ready());
    carrier
        .send_status(
            &endpoint,
            SnapshotPacket {
                generation: 4,
                sequence: 9,
                payload: 0x05,
            },
        )
        .unwrap();
    assert_eq!(
        server.join().unwrap().unwrap(),
        PacketResult::Accepted(crate::status_wire_model::FlagsV1 {
            online: true,
            muted: false,
            charging: true,
        })
    );
}

#[test]
fn mutual_tls_carrier_relays_local_mapping_bootstrap_broker_exchange() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let expected = test_binding();
    let server = thread::spawn(move || accept_and_run_status(listener, expected));

    let binding = test_binding();
    let mut carrier = client_carrier(address, binding, random_nonce().unwrap()).unwrap();
    let selected = ProfileKey::from_descriptor_octets(STATUS_MAPPING_DESCRIPTOR);
    let other = ProfileKey::from_descriptor_octets(b"other descriptor");
    let policy = TlsBootstrapPolicy {
        channel: carrier.channel_context(),
        grants: vec!["org.ozma.mapping.bootstrap".into()],
        offer: vec![other, selected],
        selected,
        now: 10,
    };
    let mut service = MappingBootstrapBrokerService::new(policy);

    let start = service
        .handle(&(), &bootstrap_request("tls-map-start", None))
        .unwrap();
    assert_eq!(start["ready"], false);
    let offer = bootstrap_response_record(&start);
    carrier.send_control(&offer).unwrap();

    let select = carrier.receive_control().unwrap();
    let selection = service
        .handle(&(), &bootstrap_request("tls-map-select", Some(select)))
        .unwrap();
    assert_eq!(selection["ready"], false);
    let confirm = bootstrap_response_record(&selection);
    carrier.send_control(&confirm).unwrap();

    let ready = carrier.receive_control().unwrap();
    let activation = service
        .handle(&(), &bootstrap_request("tls-map-ready", Some(ready)))
        .unwrap();
    assert_eq!(activation["ready"], true);
    assert_eq!(activation["record"], json!([]));

    // The local broker reports activation only after consuming the complete
    // READY record. Status is sent over TLS only after that gate opens.
    carrier
        .send_raw_status_frame(&encode_status_snapshot(SnapshotPacket {
            generation: 4,
            sequence: 9,
            payload: 0x05,
        }))
        .unwrap();
    assert_eq!(
        server.join().unwrap().unwrap(),
        PacketResult::Accepted(crate::status_wire_model::FlagsV1 {
            online: true,
            muted: false,
            charging: true,
        })
    );
}

#[test]
fn mutual_tls_status_schedule_accepts_latest_and_rejects_stale_or_invalid_snapshots() {
    use crate::status_authorization_model::StatusGateError;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let binding = test_binding();
    let expected = binding.clone();
    let server = thread::spawn(move || accept_and_run_status_schedule(listener, expected, 8));

    let mut carrier = client_carrier(address, binding.clone(), random_nonce().unwrap()).unwrap();
    let context = carrier.channel_context();
    let binding_key = context.binding_key().unwrap();
    let other = crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(b"other descriptor");
    let selected =
        crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(STATUS_MAPPING_DESCRIPTOR);
    let (mut endpoint, offer) = StatusSubscriptionEndpoint::start(
        context,
        binding_key,
        selected,
        vec![other, selected],
        [other, selected],
        true,
    )
    .unwrap();
    carrier.send_control(&offer).unwrap();
    let select = carrier.receive_control().unwrap();
    let confirm = endpoint.receive_control(&select).unwrap();
    carrier.send_control(&confirm).unwrap();
    let ready = carrier.receive_control().unwrap();
    endpoint.receive_control(&ready).unwrap();
    assert!(endpoint.payload_ready());

    for packet in [
        SnapshotPacket {
            generation: 4,
            sequence: 9,
            payload: 0x01,
        },
        SnapshotPacket {
            generation: 4,
            sequence: 11,
            payload: 0x05,
        },
        SnapshotPacket {
            generation: 4,
            sequence: 11,
            payload: 0x05,
        },
        SnapshotPacket {
            generation: 4,
            sequence: 11,
            payload: 0x02,
        },
        SnapshotPacket {
            generation: 4,
            sequence: 10,
            payload: 0x03,
        },
        SnapshotPacket {
            generation: 3,
            sequence: 99,
            payload: 0x01,
        },
        SnapshotPacket {
            generation: 4,
            sequence: 12,
            payload: 0x08,
        },
        SnapshotPacket {
            generation: 4,
            sequence: 12,
            payload: 0x05,
        },
    ] {
        carrier.send_status(&endpoint, packet).unwrap();
    }

    let results = server.join().unwrap().unwrap();
    assert_eq!(
        results[0].as_ref().unwrap(),
        &PacketResult::Accepted(crate::status_wire_model::FlagsV1::decode(0x01).unwrap())
    );
    assert_eq!(
        results[1].as_ref().unwrap(),
        &PacketResult::Accepted(crate::status_wire_model::FlagsV1::decode(0x05).unwrap())
    );
    assert_eq!(
        results[2].as_ref().unwrap(),
        &PacketResult::DuplicateIdempotent
    );
    assert_eq!(
        results[3],
        Err(StatusGateError::PacketRejected(
            crate::status_wire_model::RejectReason::ConflictingDuplicate
        ))
    );
    assert_eq!(
        results[4],
        Err(StatusGateError::PacketRejected(
            crate::status_wire_model::RejectReason::StaleSequence
        ))
    );
    assert_eq!(
        results[5],
        Err(StatusGateError::PacketRejected(
            crate::status_wire_model::RejectReason::StaleGeneration
        ))
    );
    assert_eq!(
        results[6],
        Err(StatusGateError::PacketRejected(
            crate::status_wire_model::RejectReason::InvalidPayload(
                crate::status_wire_model::CodecError::ReservedBitsSet
            )
        ))
    );
    assert_eq!(
        results[7].as_ref().unwrap(),
        &PacketResult::Accepted(crate::status_wire_model::FlagsV1::decode(0x05).unwrap())
    );
}

#[test]
fn mutual_tls_carrier_rejects_empty_and_trailing_snapshot_frames() {
    for malformed in [Vec::new(), vec![0; STATUS_SNAPSHOT_BYTES + 1]] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let binding = test_binding();
        let expected = binding.clone();
        let server = thread::spawn(move || accept_and_run_status(listener, expected));

        let mut carrier =
            client_carrier(address, binding.clone(), random_nonce().unwrap()).unwrap();
        let context = carrier.channel_context();
        let binding_key = context.binding_key().unwrap();
        let selected =
            crate::mapping_bootstrap::ProfileKey::from_descriptor_octets(STATUS_MAPPING_DESCRIPTOR);
        let (mut endpoint, offer) = StatusSubscriptionEndpoint::start(
            context,
            binding_key,
            selected,
            vec![selected],
            [selected],
            true,
        )
        .unwrap();
        carrier.send_control(&offer).unwrap();
        let select = carrier.receive_control().unwrap();
        let confirm = endpoint.receive_control(&select).unwrap();
        carrier.send_control(&confirm).unwrap();
        let ready = carrier.receive_control().unwrap();
        endpoint.receive_control(&ready).unwrap();
        assert!(endpoint.payload_ready());
        carrier.send_raw_status_frame(&malformed).unwrap();

        assert_eq!(server.join().unwrap(), Err(CarrierError::MalformedFrame));
    }
}

#[test]
fn rejects_context_mismatch_and_reused_peer_nonce_before_bootstrap_payload() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let expected = test_binding();
    let server_expected = expected.clone();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        accept_carrier(
            stream,
            server_expected,
            client_pin(),
            &Mutex::new(ReplayGuard::default()),
        )
        .map(|_| ())
    });
    let mut mismatch = expected.clone();
    mismatch.caller_scope = "dashboard-instance:other".into();
    assert!(matches!(
        client_carrier(address, mismatch, random_nonce().unwrap()),
        Err(CarrierError::Io | CarrierError::BindingMismatch)
    ));
    assert_eq!(server.join().unwrap(), Err(CarrierError::BindingMismatch));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_expected = test_binding();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        accept_carrier(
            stream,
            server_expected,
            [0xa5; 32],
            &Mutex::new(ReplayGuard::default()),
        )
        .map(|_| ())
    });
    assert!(matches!(
        client_carrier(address, test_binding(), random_nonce().unwrap()),
        Err(CarrierError::Io | CarrierError::BindingMismatch)
    ));
    assert_eq!(
        server.join().unwrap(),
        Err(CarrierError::PeerIdentityMismatch)
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_expected = expected.clone();
    let replay = Arc::new(Mutex::new(ReplayGuard::default()));
    let server_replay = Arc::clone(&replay);
    let server = thread::spawn(move || {
        let (first, _) = listener.accept().unwrap();
        accept_carrier(first, server_expected.clone(), client_pin(), &server_replay).unwrap();
        let (second, _) = listener.accept().unwrap();
        accept_carrier(second, server_expected, client_pin(), &server_replay).map(|_| ())
    });
    let nonce = random_nonce().unwrap();
    drop(client_carrier(address, expected.clone(), nonce).unwrap());
    let replay_result = client_carrier(address, expected, nonce);
    assert!(replay_result.is_err());
    assert_eq!(server.join().unwrap(), Err(CarrierError::Replay));
}
