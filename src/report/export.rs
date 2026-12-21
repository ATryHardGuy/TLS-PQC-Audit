use chrono::Local;
use serde::Serialize;

use crate::report::format::ScanReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
    Markdown,
}

impl ExportFormat {
    pub fn ext(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Markdown => "md",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Csv => "CSV",
            Self::Markdown => "Markdown",
        }
    }
}

pub fn timestamped_filename(fmt: ExportFormat) -> String {
    let ts = Local::now().format("%Y%m%d-%H%M%S");
    format!("tls-pqc-audit-{ts}.{}", fmt.ext())
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn render_csv(reports: &[ScanReport]) -> String {
    let mut out = String::from(
        "host,port,grade,score,pqc_label,protocol,cipher_suite,weak_ciphers,leaf_sha256,rtt_ms,findings_count\n",
    );
    for r in reports {
        let proto = r.modern.protocol.as_deref().unwrap_or("none");
        let suite = r.modern.cipher_suite.as_deref().unwrap_or("none");
        let weak_count = r.legacy.accepted_weak_ciphers.len();
        let leaf_fp = r
            .modern
            .cert_chain_der
            .first()
            .map(|d| crate::cert_helpers::sha256_colon_hex(d))
            .unwrap_or_default();
        let rtt_ms = String::new();

        let row = [
            csv_escape(&r.host),
            r.port.to_string(),
            csv_escape(&r.grade_report.grade),
            r.grade_report.score.to_string(),
            csv_escape(&r.grade_report.pqc_label),
            csv_escape(proto),
            csv_escape(suite),
            weak_count.to_string(),
            csv_escape(&leaf_fp),
            rtt_ms,
            r.grade_report.findings.len().to_string(),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

pub fn render_markdown(reports: &[ScanReport]) -> String {
    let mut out = String::from("# TLS PQC Audit Report\n\n");
    out.push_str("| Target | Grade | Score | PQC | Protocol | Weak Ciphers | RTT (ms) |\n");
    out.push_str("|---|---:|---:|---|---|---:|---:|\n");
    for r in reports {
        let proto = r.modern.protocol.as_deref().unwrap_or("none");
        let weak = r.legacy.accepted_weak_ciphers.len();
        let rtt = "-".to_string();
        out.push_str(&format!(
            "| {}:{} | {} | {} | {} | {} | {} | {} |\n",
            r.host, r.port, r.grade_report.grade, r.grade_report.score, r.grade_report.pqc_label, proto, weak, rtt
        ));
    }
    out.push('\n');
    for r in reports {
        if r.grade_report.findings.is_empty() && r.grade_report.remediations.is_empty() {
            continue;
        }
        out.push_str(&format!("## {}:{} ({})\n", r.host, r.port, r.grade_report.grade));
        for f in &r.grade_report.findings {
            out.push_str(&format!("- Finding: {f}\n"));
        }
        for rem in &r.grade_report.remediations {
            out.push_str(&format!("- Remediation: {rem}\n"));
        }
        out.push('\n');
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportDiff {
    pub left_target: String,
    pub right_target: String,
    pub score_delta: i32,
    pub left_grade: String,
    pub right_grade: String,
    pub pqc_changed: bool,
    pub protocol_changed: bool,
    pub leaf_sha256_match: bool,
    pub added_weak_ciphers: Vec<String>,
    pub removed_weak_ciphers: Vec<String>,
}

pub fn diff_reports(left: &ScanReport, right: &ScanReport) -> ReportDiff {
    let left_fp = left
        .modern
        .cert_chain_der
        .first()
        .map(|d| crate::cert_helpers::sha256_colon_hex(d));
    let right_fp = right
        .modern
        .cert_chain_der
        .first()
        .map(|d| crate::cert_helpers::sha256_colon_hex(d));

    let left_weak: Vec<String> = left
        .legacy
        .accepted_weak_ciphers
        .iter()
        .map(|c| format!("{c:?}"))
        .collect();
    let right_weak: Vec<String> = right
        .legacy
        .accepted_weak_ciphers
        .iter()
        .map(|c| format!("{c:?}"))
        .collect();
    let added_weak_ciphers: Vec<String> = right_weak
        .iter()
        .filter(|c| !left_weak.contains(c))
        .cloned()
        .collect();
    let removed_weak_ciphers: Vec<String> = left_weak
        .iter()
        .filter(|c| !right_weak.contains(c))
        .cloned()
        .collect();

    ReportDiff {
        left_target: format!("{}:{}", left.host, left.port),
        right_target: format!("{}:{}", right.host, right.port),
        score_delta: right.grade_report.score - left.grade_report.score,
        left_grade: left.grade_report.grade.clone(),
        right_grade: right.grade_report.grade.clone(),
        pqc_changed: left.grade_report.pqc_label != right.grade_report.pqc_label,
        protocol_changed: left.modern.protocol != right.modern.protocol,
        leaf_sha256_match: left_fp.is_some() && left_fp == right_fp,
        added_weak_ciphers,
        removed_weak_ciphers,
    }
}

pub fn save_with_dialog(fmt: ExportFormat, reports: &[ScanReport]) -> Result<Option<std::path::PathBuf>, String> {
    let payload = match fmt {
        ExportFormat::Json => serde_json::to_string_pretty(reports).map_err(|e| e.to_string())?,
        ExportFormat::Csv => render_csv(reports),
        ExportFormat::Markdown => render_markdown(reports),
    };
    let default_name = timestamped_filename(fmt);
    let Some(path) = rfd::FileDialog::new()
        .set_file_name(&default_name)
        .save_file()
    else {
        return Ok(None);
    };
    std::fs::write(&path, payload).map_err(|e| e.to_string())?;
    Ok(Some(path))
}
