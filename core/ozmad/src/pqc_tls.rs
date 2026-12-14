//! Explicit PQC-required TLS profile for Ozma-controlled HTTPS clients.
//!
//! Ureq currently exposes the rustls provider through an unstable API. Keep
//! this profile explicit so tests and dependency updates catch API drift.

use std::sync::Arc;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

pub(crate) fn hybrid_required_config() -> TlsConfig {
    TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(hybrid_required_provider())
        .build()
}

fn hybrid_required_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    // Ureq selects ALL_VERSIONS internally. Retaining only TLS 1.3 suites makes
    // TLS 1.2 unusable while the single KX group denies classical TLS 1.3 peers.
    provider
        .cipher_suites
        .retain(|suite| suite.version() == &rustls::version::TLS13);
    Arc::new(provider)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    const CERT: &[u8] = include_bytes!("../tests/fixtures/pqc_tls_server_cert.der");
    const KEY: &[u8] = include_bytes!("../tests/fixtures/pqc_tls_server_key.der");

    fn client_config() -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(CERT.to_vec())).unwrap();
        // Ureq 3.6 builds clients with ALL_VERSIONS; mirror that behavior so
        // the TLS 1.2 denial test verifies the provider restriction itself.
        ClientConfig::builder_with_provider(hybrid_required_provider())
            .with_protocol_versions(rustls::ALL_VERSIONS)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    fn server_config(hybrid: bool) -> ServerConfig {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if hybrid {
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        } else {
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        }
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(CERT.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
            )
            .unwrap()
    }

    fn handshake(server: ServerConfig) -> (Result<(), String>, Result<(), String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server_thread = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut connection = ServerConnection::new(Arc::new(server)).unwrap();
            connection
                .complete_io(&mut socket)
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
        let mut socket = TcpStream::connect(address).unwrap();
        let name = ServerName::try_from("localhost").unwrap().to_owned();
        let mut connection = ClientConnection::new(Arc::new(client_config()), name).unwrap();
        let client = connection
            .complete_io(&mut socket)
            .map(|_| ())
            .map_err(|error| error.to_string());
        let server = server_thread.join().unwrap();
        (client, server)
    }

    #[test]
    fn hybrid_tls_profile_completes_with_hybrid_peer_and_denies_classical_only_peer() {
        let (client, server) = handshake(server_config(true));
        assert!(client.is_ok(), "hybrid client handshake failed: {client:?}");
        assert!(server.is_ok(), "hybrid server handshake failed: {server:?}");

        let (client, server) = handshake(server_config(false));
        assert!(
            client.is_err() || server.is_err(),
            "classical-only peer negotiated"
        );
    }

    #[test]
    fn hybrid_ureq_config_keeps_platform_roots_and_only_hybrid_kx() {
        let config = hybrid_required_config();
        assert!(matches!(config.root_certs(), RootCerts::PlatformVerifier));
        let provider = config
            .unversioned_rustls_crypto_provider()
            .as_ref()
            .unwrap();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.name()
        );
        assert!(!provider.cipher_suites.is_empty());
        assert!(provider
            .cipher_suites
            .iter()
            .all(|suite| suite.version() == &rustls::version::TLS13));
    }

    #[test]
    fn ozmafs_https_clients_construct_with_opt_in_profile() {
        let _origin = crate::ozmafs_remote_origin::HttpReadOnlyObjectOrigin::new_pqc_required(
            "https://localhost/",
            std::time::Duration::from_secs(1),
        )
        .unwrap();
        assert!(
            crate::ozmafs_remote_origin::HttpReadOnlyObjectOrigin::new_pqc_required(
                "http://localhost/",
                std::time::Duration::from_secs(1),
            )
            .is_err()
        );
        let _items = crate::ozmafs_http::UreqHttpTransport::new_pqc_required();
    }

    #[test]
    fn pqc_required_item_transport_rejects_http_downgrade() {
        use crate::ozmafs_http::{
            HttpGet, HttpItemError, HttpTransport, RedirectPolicy, UreqHttpTransport,
        };
        use std::time::Instant;

        let mut transport = UreqHttpTransport::new_pqc_required();
        let request = HttpGet {
            url: "http://localhost/item",
            authorization: None,
            deadline: Instant::now() + std::time::Duration::from_secs(1),
            max_response_bytes: 1024,
            redirect_policy: RedirectPolicy::Deny,
        };
        assert!(matches!(
            transport.get(request),
            Err(HttpItemError::InvalidUrl)
        ));
    }

    #[test]
    fn classical_tls12_peer_is_denied() {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let server = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(CERT.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
            )
            .unwrap();
        let (client, server) = handshake(server);
        assert!(
            client.is_err() || server.is_err(),
            "TLS 1.2 peer negotiated"
        );
    }
}
