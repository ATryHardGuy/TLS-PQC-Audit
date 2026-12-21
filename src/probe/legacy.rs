use std::time::Duration;

use serde::Serialize;
use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, TlsRecordType, TlsVersion, parse_tls_extensions,
    parse_tls_plaintext,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::catalog::{Weakness, lookup_cipher, weak_cipher_candidates};
use crate::error::ScannerError;

#[derive(Debug, Clone, Serialize)]
pub struct CipherObservation {
    pub code: u16,
    pub name: String,
    pub weakness: Option<Weakness>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LegacyProbeResult {
    pub tls10_supported: bool,
    pub tls11_supported: bool,
    pub tls10_detail: String,
    pub tls11_detail: String,
    pub accepted_weak_ciphers: Vec<CipherObservation>,
}

pub fn build_client_hello(
    host: &str,
    record_legacy_version: u16,
    client_version: u16,
    cipher_suites: &[u16],
) -> Vec<u8> {
    let mut extensions = Vec::new();

    // server_name (SNI) extension: type 0x0000
    let host_bytes = host.as_bytes();
    let name_entry_len = 1 + 2 + host_bytes.len();
    let sni_list_len = name_entry_len;
    let sni_ext_len = 2 + sni_list_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(host_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&client_version.to_be_bytes());
    body.extend_from_slice(&[0x5A; 32]);
    body.push(0x00);
    let cipher_bytes_len = (cipher_suites.len() * 2) as u16;
    body.extend_from_slice(&cipher_bytes_len.to_be_bytes());
    for suite in cipher_suites {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.push(0x01);
    body.push(0x00);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    let len_bytes = (body.len() as u32).to_be_bytes();
    handshake.extend_from_slice(&len_bytes[1..4]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.extend_from_slice(&record_legacy_version.to_be_bytes());
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[derive(Debug, PartialEq, Eq)]
struct ServerHelloObservation {
    version: TlsVersion,
    cipher: u16,
    has_supported_versions_ext: bool,
    downgrade_sentinel: Option<&'static str>,
}

enum ProbeOutcome {
    ServerHello(ServerHelloObservation),
    AlertOrClose(String),
}

fn parse_effective_server_version(
    legacy_version: TlsVersion,
    ext_bytes: Option<&[u8]>,
) -> (TlsVersion, bool) {
    if let Some(raw) = ext_bytes {
        if let Ok((_, exts)) = parse_tls_extensions(raw) {
            for ext in exts {
                if let TlsExtension::SupportedVersions(versions) = ext {
                    if let Some(&v) = versions.first() {
                        return (v, true);
                    }
                }
            }
        }
    }
    (legacy_version, false)
}

fn detect_downgrade_sentinel(random: &[u8]) -> Option<&'static str> {
    if random.len() < 32 {
        return None;
    }
    match &random[24..32] {
        b"DOWNGRD\x01" => Some("DOWNGRD_1_2"),
        b"DOWNGRD\x00" => Some("DOWNGRD_1_1_OR_LOWER"),
        _ => None,
    }
}

async fn send_client_hello(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    record_legacy_version: u16,
    client_version: u16,
    ciphers: &[u16],
) -> Result<ProbeOutcome, ScannerError> {
    let addr = format!("{host}:{port}");
    let mut stream = timeout(connect_timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| ScannerError::Timeout {
            timeout_ms: connect_timeout.as_millis() as u64,
        })?
        .map_err(|source| ScannerError::TcpConnect {
            addr: addr.clone(),
            source,
        })?;

    let frame = build_client_hello(host, record_legacy_version, client_version, ciphers);
    timeout(connect_timeout, stream.write_all(&frame))
        .await
        .map_err(|_| ScannerError::Timeout {
            timeout_ms: connect_timeout.as_millis() as u64,
        })?
        .map_err(|e| ScannerError::TlsHandshake(e.to_string()))?;

    let mut buf = vec![0u8; 4096];
    let n = match timeout(connect_timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Ok(ProbeOutcome::AlertOrClose(format!("read error: {e}"))),
        Err(_) => return Ok(ProbeOutcome::AlertOrClose("read timeout".to_string())),
    };

    if n == 0 {
        return Ok(ProbeOutcome::AlertOrClose("EOF / connection closed".to_string()));
    }

    match parse_tls_plaintext(&buf[..n]) {
        Ok((_rem, record)) => {
            if record.hdr.record_type == TlsRecordType::Alert {
                return Ok(ProbeOutcome::AlertOrClose("TLS alert received".to_string()));
            }
            for msg in record.msg {
                if let TlsMessage::Handshake(TlsMessageHandshake::ServerHello(sh)) = msg {
                    let downgrade_sentinel = detect_downgrade_sentinel(sh.random);
                    let (version, has_supported_versions_ext) =
                        parse_effective_server_version(sh.version, sh.ext);
                    return Ok(ProbeOutcome::ServerHello(ServerHelloObservation {
                        version,
                        cipher: sh.cipher.0,
                        has_supported_versions_ext,
                        downgrade_sentinel,
                    }));
                }
            }
            Ok(ProbeOutcome::AlertOrClose("no ServerHello in record".to_string()))
        }
        Err(e) => Ok(ProbeOutcome::AlertOrClose(format!("parse error: {e:?}"))),
    }
}

pub async fn probe_legacy(
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> LegacyProbeResult {
    let legacy_ciphers = [0x002F_u16, 0x0035, 0xC013, 0xC014, 0x000A, 0x0005];

    let (tls10_supported, tls10_detail) = match send_client_hello(
        host,
        port,
        connect_timeout,
        0x0301,
        0x0301,
        &legacy_ciphers,
    )
    .await
    {
        Ok(ProbeOutcome::ServerHello(obs)) if obs.downgrade_sentinel.is_some() => (
            false,
            format!(
                "downgrade sentinel {} (TLS 1.3 capable)",
                obs.downgrade_sentinel.unwrap_or("DOWNGRD")
            ),
        ),
        Ok(ProbeOutcome::ServerHello(obs))
            if obs.version == TlsVersion::Tls10 && !obs.has_supported_versions_ext =>
        {
            (true, format!("ServerHello TLS 1.0 (0x{:04X})", obs.cipher))
        }
        Ok(ProbeOutcome::ServerHello(obs)) => (
            false,
            format!("rejected TLS 1.0; negotiated {:?}", obs.version),
        ),
        Ok(ProbeOutcome::AlertOrClose(reason)) => (false, reason),
        Err(e) => (false, e.to_string()),
    };

    let (tls11_supported, tls11_detail) = match send_client_hello(
        host,
        port,
        connect_timeout,
        0x0302,
        0x0302,
        &legacy_ciphers,
    )
    .await
    {
        Ok(ProbeOutcome::ServerHello(obs)) if obs.downgrade_sentinel.is_some() => (
            false,
            format!(
                "downgrade sentinel {} (TLS 1.3 capable)",
                obs.downgrade_sentinel.unwrap_or("DOWNGRD")
            ),
        ),
        Ok(ProbeOutcome::ServerHello(obs))
            if obs.version == TlsVersion::Tls11 && !obs.has_supported_versions_ext =>
        {
            (true, format!("ServerHello TLS 1.1 (0x{:04X})", obs.cipher))
        }
        Ok(ProbeOutcome::ServerHello(obs)) => (
            false,
            format!("rejected TLS 1.1; negotiated {:?}", obs.version),
        ),
        Ok(ProbeOutcome::AlertOrClose(reason)) => (false, reason),
        Err(e) => (false, e.to_string()),
    };

    let mut accepted_weak_ciphers = Vec::new();
    for code in weak_cipher_candidates() {
        if let Ok(ProbeOutcome::ServerHello(obs)) =
            send_client_hello(host, port, connect_timeout, 0x0303, 0x0303, &[code]).await
        {
            if obs.downgrade_sentinel.is_some() {
                continue;
            }
            let is_legacy_or_tls12 = matches!(
                obs.version,
                TlsVersion::Tls10 | TlsVersion::Tls11 | TlsVersion::Tls12
            );
            if is_legacy_or_tls12 && obs.cipher == code {
                let meta = lookup_cipher(obs.cipher);
                accepted_weak_ciphers.push(CipherObservation {
                    code: obs.cipher,
                    name: meta
                        .map(|m| m.name.to_string())
                        .unwrap_or_else(|| format!("UNKNOWN_0x{:04X}", obs.cipher)),
                    weakness: meta.map(|m| m.weakness),
                });
            }
        }
    }

    LegacyProbeResult {
        tls10_supported,
        tls11_supported,
        tls10_detail,
        tls11_detail,
        accepted_weak_ciphers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_encodes_sni_and_ciphers() {
        let frame = build_client_hello("example.com", 0x0301, 0x0301, &[0x002F, 0x0035]);
        assert_eq!(frame[0], 0x16);
        assert_eq!(&frame[1..3], &[0x03, 0x01]);
        assert_eq!(frame[5], 0x01);
        assert!(frame.windows(b"example.com".len()).any(|w| w == b"example.com"));
    }

    #[test]
    fn detects_downgrade_sentinels() {
        let mut r0 = [0u8; 32];
        r0[24..32].copy_from_slice(b"DOWNGRD\x00");
        assert_eq!(detect_downgrade_sentinel(&r0), Some("DOWNGRD_1_1_OR_LOWER"));

        let mut r1 = [0u8; 32];
        r1[24..32].copy_from_slice(b"DOWNGRD\x01");
        assert_eq!(detect_downgrade_sentinel(&r1), Some("DOWNGRD_1_2"));
    }
}
