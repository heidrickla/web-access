//! The TLS provider every connection uses: the HTTPS listener and the RDP and directory clients.
//! AWS-LC prefers the X25519MLKEM768 hybrid; X25519, P-256, P-384 and TLS 1.2 stay on offer for
//! older Windows hosts and domain controllers.

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use std::sync::Arc;

pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

pub(crate) fn client_builder(
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()
}

pub(crate) fn server_builder(
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{version, NamedGroup, ProtocolVersion, SupportedProtocolVersion};

    /// What `client` agrees on with a server for localhost that has only `groups` and `versions`.
    pub(crate) async fn agreed(
        client: Arc<rustls::ClientConfig>,
        groups: &[NamedGroup],
        versions: &[&'static SupportedProtocolVersion],
    ) -> (NamedGroup, ProtocolVersion) {
        let mut offered = aws_lc_rs::default_provider();
        offered.kx_groups.retain(|g| groups.contains(&g.name()));
        assert_eq!(offered.kx_groups.len(), groups.len());
        let cert = include_str!("../tests/fixtures/server-cert.pem");
        let key = include_str!("../tests/fixtures/server-key.pem");
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(offered))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap();
        let (near, far) = tokio::io::duplex(16 * 1024);
        let (client, server) = tokio::join!(
            tokio_rustls::TlsConnector::from(client)
                .connect(ServerName::try_from("localhost").unwrap(), near),
            tokio_rustls::TlsAcceptor::from(Arc::new(server)).accept(far),
        );
        server.unwrap();
        let client = client.unwrap();
        let session = client.get_ref().1;
        (
            session.negotiated_key_exchange_group().unwrap().name(),
            session.protocol_version().unwrap(),
        )
    }

    /// A current peer agrees on the hybrid; one with a single classical group, or only TLS 1.2, connects.
    pub(crate) async fn prefers_the_hybrid_and_falls_back(client: Arc<rustls::ClientConfig>) {
        use {NamedGroup::*, ProtocolVersion::*};
        let current = [X25519MLKEM768, X25519, secp256r1, secp384r1];
        let modern = rustls::ALL_VERSIONS;
        assert_eq!(
            agreed(Arc::clone(&client), &current, modern).await,
            (X25519MLKEM768, TLSv1_3)
        );
        for group in [X25519, secp256r1, secp384r1] {
            for (versions, version) in [(modern, TLSv1_3), (&[&version::TLS12][..], TLSv1_2)] {
                assert_eq!(
                    agreed(Arc::clone(&client), &[group], versions).await,
                    (group, version)
                );
            }
        }
    }
}
