use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::net::lookup_host;
use tokio::time::timeout;

use crate::error::ScannerError;

#[derive(Debug, Clone, Serialize)]
pub struct DnsResolutionInfo {
    pub host: String,
    pub port: u16,
    pub lookup_ms: u128,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub addresses: Vec<SocketAddr>,
}

pub async fn resolve_target(
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> Result<DnsResolutionInfo, ScannerError> {
    let start = Instant::now();
    let addrs: Vec<SocketAddr> = timeout(connect_timeout, lookup_host((host, port)))
        .await
        .map_err(|_| ScannerError::Timeout {
            timeout_ms: connect_timeout.as_millis() as u64,
        })?
        .map_err(|source| ScannerError::DnsResolution {
            host: host.to_string(),
            port,
            source,
        })?
        .collect();

    if addrs.is_empty() {
        return Err(ScannerError::DnsResolution {
            host: host.to_string(),
            port,
            source: std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no A/AAAA records returned",
            ),
        });
    }

    let lookup_ms = start.elapsed().as_millis();
    let mut ipv4_addrs = Vec::new();
    let mut ipv6_addrs = Vec::new();

    for addr in &addrs {
        match addr {
            SocketAddr::V4(_) => ipv4_addrs.push(addr.to_string()),
            SocketAddr::V6(_) => ipv6_addrs.push(addr.to_string()),
        }
    }

    Ok(DnsResolutionInfo {
        host: host.to_string(),
        port,
        lookup_ms,
        ipv4_addrs,
        ipv6_addrs,
        addresses: addrs,
    })
}
