use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::error::ScannerError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PqcPosture {
    /// Handshake succeeded with PQC-preferring provider enabled; verify wire KeyShare
    /// if strict cryptographic proof of X25519MLKEM768 selection is required.
    HybridPqcCapableHandshake,
    /// TLS 1.3/1.2 handshake succeeded only with classic provider config.
    ClassicOnly,
    /// Neither PQC-preferring nor classic probe completed a handshake.
    Unconfirmed,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModernProbeResult {
    pub protocol: Option<String>,
    pub cipher_suite: Option<String>,
    pub pqc_posture: PqcPosture,
    pub tcp_connect_ms: Option<u128>,
    pub tls_handshake_ms: Option<u128>,
    pub handshake_ms: Option<u128>,
    pub cert_chain_der: Vec<Vec<u8>>,
    pub pqc_error: Option<String>,
    pub classic_error: Option<String>,
}

#[derive(Debug)]
struct ChainCaptureVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    captured_chain: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ChainCaptureVerifier {
    fn new(
        provider: Arc<rustls::crypto::CryptoProvider>,
        captured_chain: Arc<Mutex<Vec<Vec<u8>>>>,
    ) -> Self {
        Self {
            provider,
            captured_chain,
        }
    }
}

impl ServerCertVerifier for ChainCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut chain = Vec::with_capacity(1 + intermediates.len());
        chain.push(end_entity.as_ref().to_vec());
        for cert in intermediates {
            chain.push(cert.as_ref().to_vec());
        }
        if let Ok(mut guard) = self.captured_chain.lock() {
            *guard = chain;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
    captured_chain: Arc<Mutex<Vec<Vec<u8>>>>,
) -> Result<Arc<ClientConfig>, ScannerError> {
    let verifier = Arc::new(ChainCaptureVerifier::new(
        Arc::clone(&provider),
        captured_chain,
    ));

    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ScannerError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    cfg.enable_sni = true;
    Ok(Arc::new(cfg))
}

struct HandshakeMetrics {
    protocol: String,
    cipher_suite: String,
    tcp_ms: u128,
    tls_ms: u128,
}

async fn attempt_handshake(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    config: Arc<ClientConfig>,
) -> Result<HandshakeMetrics, ScannerError> {
    let server_name: ServerName<'static> = ServerName::try_from(host.to_string())
        .map_err(|_| ScannerError::InvalidTarget(host.to_string()))?;

    let addr = format!("{host}:{port}");
    let tcp_start = Instant::now();
    let tcp = timeout(connect_timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| ScannerError::Timeout {
            timeout_ms: connect_timeout.as_millis() as u64,
        })?
        .map_err(|source| ScannerError::TcpConnect {
            addr: addr.clone(),
            source,
        })?;
    let tcp_ms = tcp_start.elapsed().as_millis();

    let connector = tokio_rustls::TlsConnector::from(config);
    let tls_start = Instant::now();
    let stream = timeout(connect_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| ScannerError::Timeout {
            timeout_ms: connect_timeout.as_millis() as u64,
        })?
        .map_err(|e| ScannerError::TlsHandshake(e.to_string()))?;
    let tls_ms = tls_start.elapsed().as_millis();

    let (_, conn) = stream.get_ref();
    let protocol = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "unknown".to_string());

    Ok(HandshakeMetrics {
        protocol,
        cipher_suite,
        tcp_ms,
        tls_ms,
    })
}

pub async fn probe_modern(
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> ModernProbeResult {
    let captured_chain = Arc::new(Mutex::new(Vec::new()));

    let pqc_provider = Arc::new(aws_lc_rs::default_provider());
    let pqc_attempt = match build_config(Arc::clone(&pqc_provider), Arc::clone(&captured_chain)) {
        Ok(cfg) => attempt_handshake(host, port, connect_timeout, cfg).await,
        Err(e) => Err(e),
    };

    if let Ok(m) = pqc_attempt {
        let chain = captured_chain.lock().map(|g| g.clone()).unwrap_or_default();
        return ModernProbeResult {
            protocol: Some(m.protocol),
            cipher_suite: Some(m.cipher_suite),
            pqc_posture: PqcPosture::HybridPqcCapableHandshake,
            tcp_connect_ms: Some(m.tcp_ms),
            tls_handshake_ms: Some(m.tls_ms),
            handshake_ms: Some(m.tcp_ms + m.tls_ms),
            cert_chain_der: chain,
            pqc_error: None,
            classic_error: None,
        };
    }

    let pqc_error = pqc_attempt.err().map(|e| e.to_string());

    let classic_provider = Arc::new(aws_lc_rs::default_provider());
    let classic_attempt =
        match build_config(Arc::clone(&classic_provider), Arc::clone(&captured_chain)) {
            Ok(cfg) => attempt_handshake(host, port, connect_timeout, cfg).await,
            Err(e) => Err(e),
        };

    let chain = captured_chain.lock().map(|g| g.clone()).unwrap_or_default();

    match classic_attempt {
        Ok(m) => ModernProbeResult {
            protocol: Some(m.protocol),
            cipher_suite: Some(m.cipher_suite),
            pqc_posture: PqcPosture::ClassicOnly,
            tcp_connect_ms: Some(m.tcp_ms),
            tls_handshake_ms: Some(m.tls_ms),
            handshake_ms: Some(m.tcp_ms + m.tls_ms),
            cert_chain_der: chain,
            pqc_error,
            classic_error: None,
        },
        Err(e) => ModernProbeResult {
            protocol: None,
            cipher_suite: None,
            pqc_posture: PqcPosture::Unconfirmed,
            tcp_connect_ms: None,
            tls_handshake_ms: None,
            handshake_ms: None,
            cert_chain_der: chain,
            pqc_error,
            classic_error: Some(e.to_string()),
        },
    }
}
