use serde::Serialize;

use crate::catalog::Weakness;
use crate::probe::{CertChainAudit, LegacyProbeResult, ModernProbeResult, PqcPosture};

#[derive(Debug, Clone, Serialize)]
pub struct GradeReport {
    pub grade: String,
    pub score: i32,
    pub pqc_label: String,
    pub findings: Vec<String>,
    pub remediations: Vec<String>,
}

pub fn evaluate_grade(
    modern: &ModernProbeResult,
    legacy: &LegacyProbeResult,
    cert: &CertChainAudit,
) -> GradeReport {
    evaluate_grade_with_transport(modern, legacy, cert, None)
}


pub fn apply_transport_audit_penalties(
    score: &mut i32,
    cap: &mut i32,
    findings: &mut Vec<String>,
    audit: &crate::transport_audit::TransportAudit,
) {
    if audit.cipher_families.cbc_count > 0 {
        *score -= 20 * audit.cipher_families.cbc_count as i32;
        *cap = (*cap).min(70);
        findings.push("CBC cipher suite observed in audit".to_string());
    }
    if matches!(
        audit.pqc_wire_status,
        crate::transport_audit::PqcWireStatus::ClassicFallback
    ) {
        *cap = (*cap).min(92);
        findings.push("CLASSIC-FALLBACK: X25519 or non-ML-KEM key share".to_string());
    }
}

pub fn evaluate_grade_with_transport(
    modern: &ModernProbeResult,
    legacy: &LegacyProbeResult,
    cert: &CertChainAudit,
    transport: Option<&crate::transport_audit::TransportAudit>,
) -> GradeReport {
    let mut score: i32 = 100;
    let mut cap: i32 = 100;
    let mut findings = Vec::new();
    let mut remediations = Vec::new();

    if modern.protocol.is_none() {
        score -= 60;
        cap = cap.min(40);
        findings.push("No modern TLS 1.2/1.3 handshake completed".to_string());
        remediations.push("Enable TLS 1.2 and TLS 1.3 with valid X.509 certificate presentation".to_string());
    }

    if legacy.tls10_supported {
        score -= 25;
        cap = cap.min(65);
        findings.push("Deprecated TLS 1.0 accepted".to_string());
        remediations.push("Disable TLS 1.0 at the termination/edge layer".to_string());
    }

    if legacy.tls11_supported {
        score -= 20;
        cap = cap.min(70);
        findings.push("Deprecated TLS 1.1 accepted".to_string());
        remediations.push("Disable TLS 1.1; enforce TLS 1.2 minimum and TLS 1.3 preferred".to_string());
    }

    for c in &legacy.accepted_weak_ciphers {
        match c.weakness {
            Some(Weakness::NullOrExport) => {
                score -= 50;
                cap = cap.min(20);
                findings.push(format!("NULL/EXPORT cipher accepted: {}", c.name));
            }
            Some(Weakness::Rc4) | Some(Weakness::TripleDes) => {
                score -= 30;
                cap = cap.min(50);
                findings.push(format!("Broken stream/block cipher accepted: {}", c.name));
            }
            Some(Weakness::CbcMode) => {
                score -= 10;
                cap = cap.min(85);
                findings.push(format!("CBC-mode cipher accepted: {}", c.name));
            }
            Some(Weakness::NoForwardSecrecy) => {
                score -= 15;
                cap = cap.min(80);
                findings.push(format!("Cipher without forward secrecy accepted: {}", c.name));
            }
            None => {}
        }
    }

    if cert.has_expired_cert {
        score -= 40;
        cap = cap.min(40);
        findings.push("Certificate chain contains expired or not-yet-valid certificate".to_string());
        remediations.push("Renew and rotate expired certificates immediately".to_string());
    }

    if !cert.hostname_matches_san && cert.chain_length > 0 {
        score -= 30;
        cap = cap.min(50);
        findings.push("Leaf SAN does not match target hostname".to_string());
        remediations.push("Reissue certificate with matching DNS SAN entry".to_string());
    }

    if cert.has_weak_signature {
        score -= 35;
        cap = cap.min(45);
        findings.push("Weak certificate signature algorithm (MD5/SHA-1) detected".to_string());
        remediations.push("Replace SHA-1/MD5-signed certificates with SHA-256/SHA-384 or ECDSA".to_string());
    }

    if !cert.parse_errors.is_empty() {
        score -= 15;
        findings.push(format!("{} X.509 parse error(s) in chain", cert.parse_errors.len()));
    }

    let pqc_label = match modern.pqc_posture {
        PqcPosture::HybridPqcCapableHandshake => {
            "Quantum-Safe (Hybrid PQC)".to_string()
        }
        PqcPosture::ClassicOnly => {
            remediations.push(
                "Enable hybrid X25519MLKEM768 key exchange on TLS 1.3 endpoints to mitigate harvest-now-decrypt-later".to_string(),
            );
            "Classic Only (Vulnerable to Harvest-Now-Decrypt-Later)".to_string()
        }
        PqcPosture::Unconfirmed => "Unconfirmed".to_string(),
    };

    if !legacy.accepted_weak_ciphers.is_empty() {
        remediations.push("Disable static RSA, 3DES, RC4, and CBC suites; prefer AEAD + ECDHE".to_string());
    }

    if let Some(audit) = transport {
        apply_transport_audit_penalties(&mut score, &mut cap, &mut findings, audit);
    }

    let final_score = score.clamp(0, 100).min(cap);
    let grade = match final_score {
        98..=100 if modern.pqc_posture == PqcPosture::HybridPqcCapableHandshake => "A+",
        93..=100 => "A",
        85..=92 => "B",
        75..=84 => "C",
        60..=74 => "D",
        _ => "F",
    }
    .to_string();

    GradeReport {
        grade,
        score: final_score,
        pqc_label,
        findings,
        remediations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::CertAuditEntry;

    fn base_modern() -> ModernProbeResult {
        ModernProbeResult {
            protocol: Some("TLSv1_3".to_string()),
            cipher_suite: Some("TLS13_AES_256_GCM_SHA384".to_string()),
            pqc_posture: PqcPosture::ClassicOnly,
            tcp_connect_ms: Some(10),
            tls_handshake_ms: Some(20),
            handshake_ms: Some(30),
            cert_chain_der: Vec::new(),
            pqc_error: None,
            classic_error: None,
        }
    }

    fn base_legacy() -> LegacyProbeResult {
        LegacyProbeResult {
            tls10_supported: false,
            tls11_supported: false,
            tls10_detail: "disabled".to_string(),
            tls11_detail: "disabled".to_string(),
            accepted_weak_ciphers: Vec::new(),
        }
    }

    fn base_cert() -> CertChainAudit {
        CertChainAudit {
            chain_length: 1,
            hostname_matches_san: true,
            has_expired_cert: false,
            has_weak_signature: false,
            has_aia_ocsp: true,
            has_crl: false,
            has_valid_chain_signatures: true,
            parse_errors: Vec::new(),
            certificates: vec![CertAuditEntry {
                index: 0,
                subject: "CN=example.com".to_string(),
                issuer: "CN=CA".to_string(),
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: "2027-01-01T00:00:00Z".to_string(),
                days_until_expiry: 90,
                is_expired: false,
                san_dns_names: vec!["example.com".to_string()],
                public_key_algorithm: "ECDSA".to_string(),
                public_key_bits: Some(256),
                signature_algorithm: "ecdsa-with-SHA256".to_string(),
                is_weak_signature: false,
                key_usages: vec!["digitalSignature".to_string()],
                extended_key_usages: vec!["serverAuth".to_string()],
                ocsp_urls: vec!["http://ocsp.example.com".to_string()],
                crl_urls: Vec::new(),
            }],
        }
    }

    #[test]
    fn grade_cap_boundary_b() {
        let modern = base_modern();
        let mut legacy = base_legacy();
        legacy.accepted_weak_ciphers.push(crate::probe::CipherObservation {
            code: 0x009C,
            name: "TLS_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            weakness: Some(Weakness::NoForwardSecrecy),
        });
        let report = evaluate_grade(&modern, &legacy, &base_cert());
        assert_eq!(report.grade, "C");
        assert!(report.score <= 80);
    }

    #[test]
    fn grade_cap_boundary_c_on_tls11() {
        let modern = base_modern();
        let mut legacy = base_legacy();
        legacy.tls11_supported = true;
        let report = evaluate_grade(&modern, &legacy, &base_cert());
        assert!(matches!(report.grade.as_str(), "C" | "D" | "F"));
        assert!(report.score <= 70);
    }

    #[test]
    fn grade_cap_boundary_f_on_expired_cert() {
        let modern = base_modern();
        let legacy = base_legacy();
        let mut cert = base_cert();
        cert.has_expired_cert = true;
        let report = evaluate_grade(&modern, &legacy, &cert);
        assert_eq!(report.grade, "F");
        assert!(report.score <= 40);
    }

    #[test]
    fn transport_audit_cbc_penalizes_and_caps_at_70() {
        let modern = base_modern();
        let legacy = base_legacy();
        let cert = base_cert();
        let mut audit = crate::transport_audit::TransportAudit::from_probe_results(
            &modern,
            Some(&legacy),
            None,
            None,
        );
        audit.cipher_families.cbc_count = 2;
        audit.pqc_wire_status = crate::transport_audit::PqcWireStatus::MlKemWire;

        let report = evaluate_grade_with_transport(&modern, &legacy, &cert, Some(&audit));
        assert!(report.score <= 70, "expected score <= 70, got {}", report.score);
        assert!(
            report.findings.iter().any(|f| f.contains("CBC")),
            "expected CBC finding, got {:?}",
            report.findings
        );
    }

    #[test]
    fn transport_audit_classic_fallback_caps_at_92() {
        let modern = base_modern();
        let legacy = base_legacy();
        let cert = base_cert();
        let mut audit = crate::transport_audit::TransportAudit::from_probe_results(
            &modern,
            Some(&legacy),
            None,
            None,
        );
        audit.cipher_families.cbc_count = 0;
        audit.pqc_wire_status = crate::transport_audit::PqcWireStatus::ClassicFallback;

        let report = evaluate_grade_with_transport(&modern, &legacy, &cert, Some(&audit));
        assert!(report.score <= 92, "expected score <= 92, got {}", report.score);
        assert!(
            report.findings.iter().any(|f| f.contains("CLASSIC-FALLBACK")),
            "expected CLASSIC-FALLBACK finding, got {:?}",
            report.findings
        );
    }
}
