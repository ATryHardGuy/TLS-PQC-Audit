use colored::Colorize;
use comfy_table::{Attribute, Cell, Color, ContentArrangement, Table, presets::UTF8_FULL};
use serde::Serialize;

use crate::probe::{CertChainAudit, LegacyProbeResult, ModernProbeResult};
use crate::report::grade::GradeReport;

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub host: String,
    pub port: u16,
    pub modern: ModernProbeResult,
    pub legacy: LegacyProbeResult,
    pub cert_audit: CertChainAudit,
    pub grade_report: GradeReport,
    #[serde(default)]
    pub dns: Option<crate::probe::dns::DnsResolutionInfo>,
    #[serde(default)]
    pub transport_audit: Option<crate::transport_audit::TransportAudit>,
}

pub fn print_json(reports: &[ScanReport]) {
    let out = serde_json::to_string_pretty(reports).expect("serialize scan reports");
    println!("{out}");
}

pub fn print_table(reports: &[ScanReport]) {
    for r in reports {
        let grade_colored = match r.grade_report.grade.as_str() {
            "A+" | "A" => r.grade_report.grade.green().bold().to_string(),
            "B" => r.grade_report.grade.cyan().bold().to_string(),
            "C" => r.grade_report.grade.yellow().bold().to_string(),
            _ => r.grade_report.grade.red().bold().to_string(),
        };

        println!();
        println!(
            "{} {}:{}  |  Grade: {} ({}/100)  |  PQC: {}",
            "Target".bold(),
            r.host,
            r.port,
            grade_colored,
            r.grade_report.score,
            r.grade_report.pqc_label
        );

        let mut table = Table::new();
        table
            .load_preset(UTF8_FULL)
            .set_content_arrangement(ContentArrangement::Dynamic)
            .set_header(vec![
                Cell::new("Check").add_attribute(Attribute::Bold),
                Cell::new("Status").add_attribute(Attribute::Bold),
                Cell::new("Detail").add_attribute(Attribute::Bold),
            ]);

        let modern_proto = r.modern.protocol.clone().unwrap_or_else(|| "none".to_string());
        let modern_suite = r
            .modern
            .cipher_suite
            .clone()
            .unwrap_or_else(|| "none".to_string());
        table.add_row(vec![
            Cell::new("Modern TLS"),
            Cell::new(&modern_proto).fg(Color::Green),
            Cell::new(format!(
                "suite={modern_suite}, rtt={}ms",
                r.modern
                    .handshake_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string())
            )),
        ]);

        table.add_row(vec![
            Cell::new("TLS 1.0"),
            Cell::new(if r.legacy.tls10_supported { "ENABLED" } else { "disabled" })
                .fg(if r.legacy.tls10_supported { Color::Red } else { Color::Green }),
            Cell::new(&r.legacy.tls10_detail),
        ]);

        table.add_row(vec![
            Cell::new("TLS 1.1"),
            Cell::new(if r.legacy.tls11_supported { "ENABLED" } else { "disabled" })
                .fg(if r.legacy.tls11_supported { Color::Red } else { Color::Green }),
            Cell::new(&r.legacy.tls11_detail),
        ]);

        let weak_names: Vec<String> = r
            .legacy
            .accepted_weak_ciphers
            .iter()
            .map(|c| format!("{} (0x{:04X})", c.name, c.code))
            .collect();
        table.add_row(vec![
            Cell::new("Weak Ciphers"),
            Cell::new(r.legacy.accepted_weak_ciphers.len().to_string()).fg(if r.legacy.accepted_weak_ciphers.is_empty() {
                Color::Green
            } else {
                Color::Yellow
            }),
            Cell::new(if weak_names.is_empty() {
                "none observed".to_string()
            } else {
                weak_names.join(", ")
            }),
        ]);

        if let Some(leaf) = r.cert_audit.certificates.first() {
            table.add_row(vec![
                Cell::new("Leaf Cert"),
                Cell::new(if r.cert_audit.hostname_matches_san && !leaf.is_expired {
                    "OK"
                } else {
                    "WARN"
                })
                .fg(if r.cert_audit.hostname_matches_san && !leaf.is_expired {
                    Color::Green
                } else {
                    Color::Red
                }),
                Cell::new(format!(
                    "{} ({} sig, {}d left, chain={})",
                    leaf.public_key_algorithm,
                    leaf.signature_algorithm,
                    leaf.days_until_expiry,
                    r.cert_audit.chain_length
                )),
            ]);
        }

        println!("{table}");

        if !r.grade_report.remediations.is_empty() {
            println!("  Remediations:");
            for rem in &r.grade_report.remediations {
                println!("    - {rem}");
            }
        }
    }
}
