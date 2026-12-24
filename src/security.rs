//! Ephemeral TLS identities and certificate-fingerprint pinning for QUIC peers.

use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use ring::digest;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring::cipher_suite, CryptoProvider},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};

use crate::{protocol::ALPN, transport::lan_transport_config};

/// Ephemeral self-signed receiver identity paired with its QUIC server configuration.
pub struct Identity {
    /// QUIC server configuration presenting this identity's certificate.
    pub server_config: quinn::ServerConfig,
    /// SHA-256 fingerprint of the generated certificate DER bytes.
    pub fingerprint: [u8; 32],
}

/// Errors produced when generating certificates or building TLS/QUIC configurations.
#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    /// Self-signed certificate generation failed.
    #[error("failed to generate ephemeral certificate: {0}")]
    Certificate(#[from] rcgen::Error),

    /// `rustls` server or client configuration failed.
    #[error("failed to configure TLS: {0}")]
    Tls(#[from] rustls::Error),

    /// Converting TLS configuration into a Quinn QUIC configuration failed.
    #[error("failed to configure QUIC TLS: {0}")]
    Quic(String),
}

/// Builds the TLS crypto provider ordered for high-throughput LAN transfers.
///
/// Prefers AES-128-GCM (fast hardware AES-NI / ARMv8 Crypto) before ChaCha20-Poly1305 and
/// AES-256-GCM.
fn preferred_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
    ];
    Arc::new(provider)
}

fn sha256_fingerprint(bytes: &[u8]) -> [u8; 32] {
    let computed = digest::digest(&digest::SHA256, bytes);
    let mut out = [0_u8; 32];
    out.copy_from_slice(computed.as_ref());
    out
}

impl Identity {
    /// Generates a fresh ephemeral self-signed certificate and matching QUIC server config.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError`] if certificate generation or TLS/QUIC configuration fails.
    pub fn generate() -> Result<Self, SecurityError> {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["gitler.local".to_owned()])?;
        let certificate = CertificateDer::from(cert);
        let fingerprint = sha256_fingerprint(certificate.as_ref());
        let private_key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());

        let provider = preferred_crypto_provider();
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key.into())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];

        let crypto = QuicServerConfig::try_from(tls)
            .map_err(|error| SecurityError::Quic(error.to_string()))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server_config.transport_config(lan_transport_config());
        server_config.max_incoming(64);

        Ok(Self {
            server_config,
            fingerprint,
        })
    }
}

/// Builds a QUIC client configuration that trusts only the given SHA-256 certificate fingerprint.
///
/// # Errors
///
/// Returns [`SecurityError`] if TLS or Quinn crypto configuration fails.
pub fn pinned_client_config(
    expected_fingerprint: [u8; 32],
) -> Result<quinn::ClientConfig, SecurityError> {
    let provider = preferred_crypto_provider();
    let verifier = FingerprintVerifier::new(expected_fingerprint, Arc::clone(&provider));
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];

    let crypto =
        QuicClientConfig::try_from(tls).map_err(|error| SecurityError::Quic(error.to_string()))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
    client_config.transport_config(lan_transport_config());
    Ok(client_config)
}

#[derive(Debug)]
struct FingerprintVerifier {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl FingerprintVerifier {
    fn new(expected: [u8; 32], provider: Arc<CryptoProvider>) -> Arc<Self> {
        Arc::new(Self { expected, provider })
    }
}

fn verify_fingerprint(
    certificate: &CertificateDer<'_>,
    expected: [u8; 32],
) -> Result<(), rustls::Error> {
    let actual = sha256_fingerprint(certificate.as_ref());
    if actual != expected {
        return Err(rustls::Error::General(
            "receiver certificate fingerprint does not match mDNS advertisement".to_owned(),
        ));
    }

    Ok(())
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        verify_fingerprint(end_entity, self.expected)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use rustls::{pki_types::CertificateDer, CipherSuite};

    use super::{preferred_crypto_provider, sha256_fingerprint, verify_fingerprint};

    fn certificate() -> Result<CertificateDer<'static>, rcgen::Error> {
        let rcgen::CertifiedKey { cert, .. } =
            rcgen::generate_simple_self_signed(vec!["gitler.local".to_owned()])?;
        Ok(CertificateDer::from(cert))
    }

    #[test]
    fn preferred_crypto_provider_should_order_tls13_ciphers_for_lan() {
        let provider = preferred_crypto_provider();
        let suites: Vec<CipherSuite> = provider
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect();

        assert_eq!(
            suites,
            vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
            ]
        );
    }

    #[test]
    fn verify_fingerprint_should_accept_matching_certificate(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let certificate = certificate()?;
        let fingerprint = sha256_fingerprint(certificate.as_ref());

        verify_fingerprint(&certificate, fingerprint)?;

        Ok(())
    }

    #[test]
    fn verify_fingerprint_should_reject_mismatch() -> Result<(), Box<dyn std::error::Error>> {
        let certificate = certificate()?;
        let mut fingerprint = sha256_fingerprint(certificate.as_ref());
        fingerprint[0] ^= 1;

        let error = verify_fingerprint(&certificate, fingerprint).unwrap_err();

        assert!(error
            .to_string()
            .contains("receiver certificate fingerprint does not match mDNS advertisement"));
        Ok(())
    }
}
