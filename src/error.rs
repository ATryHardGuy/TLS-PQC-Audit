use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("invalid target: {0}")]
    InvalidTarget(String),

    #[error("DNS resolution failed for {host}:{port}: {source}")]
    DnsResolution {
        host: String,
        port: u16,
        #[source]
        source: std::io::Error,
    },

    #[error("TCP connection failed to {addr}: {source}")]
    TcpConnect {
        addr: String,
        #[source]
        source: std::io::Error,
    },

    #[error("probe timed out after {timeout_ms}ms")]
    Timeout { timeout_ms: u64 },

    #[error("TLS handshake failed: {0}")]
    TlsHandshake(String),

    #[error("rustls configuration error: {0}")]
    TlsConfig(String),
}
