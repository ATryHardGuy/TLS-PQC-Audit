use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "tls-pqc-audit",
    version,
    about = "Concurrent TLS/SSL and Post-Quantum Cryptography (PQC) scanner"
)]
pub struct CliArgs {
    /// Target hostnames or host:port pairs (e.g. cloudflare.com or example.com:8443)
    #[arg(required = true, num_args = 1..)]
    pub targets: Vec<String>,

    /// Default port when omitted on a target
    #[arg(short, long, default_value_t = 443)]
    pub default_port: u16,

    /// Per-probe timeout in seconds
    #[arg(short, long, default_value_t = 5)]
    pub timeout_secs: u64,

    /// Maximum concurrent target scans
    #[arg(short, long, default_value_t = 4)]
    #[arg(alias = "max-inflight")]
    pub concurrency: usize,

    /// Emit machine-readable JSON instead of table output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedTarget {
    pub host: String,
    pub port: u16,
}

pub fn parse_target(raw: &str, default_port: u16) -> ParsedTarget {
    let trimmed = raw.trim();
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.contains(':') && !host.is_empty() {
            if let Ok(port) = port_str.parse::<u16>() {
                return ParsedTarget {
                    host: host.to_string(),
                    port,
                };
            }
        }
    }
    ParsedTarget {
        host: trimmed.to_string(),
        port: default_port,
    }
}
