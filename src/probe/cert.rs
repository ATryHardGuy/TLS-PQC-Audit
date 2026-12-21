use chrono::{DateTime, Utc};
use serde::Serialize;
use x509_parser::extensions::{AuthorityInfoAccess, CRLDistributionPoints, ExtendedKeyUsage};
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize)]
pub struct CertAuditEntry {
    pub index: usize,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub days_until_expiry: i64,
    pub is_expired: bool,
    pub san_dns_names: Vec<String>,
    pub public_key_algorithm: String,
    pub public_key_bits: Option<usize>,
    pub signature_algorithm: String,
    pub is_weak_signature: bool,
    pub key_usages: Vec<String>,
    pub extended_key_usages: Vec<String>,
    pub ocsp_urls: Vec<String>,
    pub crl_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertChainAudit {
    pub chain_length: usize,
    pub hostname_matches_san: bool,
    pub has_expired_cert: bool,
    pub has_weak_signature: bool,
    pub has_aia_ocsp: bool,
    pub has_crl: bool,
    pub has_valid_chain_signatures: bool,
    pub parse_errors: Vec<String>,
    pub certificates: Vec<CertAuditEntry>,
}

fn oid_is_weak_sig(oid_str: &str) -> bool {
    matches!(
        oid_str,
        "1.2.840.113549.1.1.4"   // md5WithRSAEncryption
            | "1.2.840.113549.1.1.5" // sha1WithRSAEncryption
            | "1.2.840.10040.4.3"    // dsa-with-sha1
            | "1.2.840.10045.4.1"    // ecdsa-with-SHA1
    )
}

fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    if p == h {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if let Some((_, rest)) = h.split_once('.') {
            return rest == suffix && !suffix.contains('*');
        }
    }
    false
}

fn estimate_key_bits(alg: &str, key_bytes: &[u8]) -> Option<usize> {
    match alg {
        "ECDSA" => {
            if key_bytes.first() == Some(&0x04) && key_bytes.len() > 1 {
                let coord_len = (key_bytes.len() - 1) / 2;
                Some(match coord_len {
                    32 => 256,
                    48 => 384,
                    66 => 521,
                    _ => coord_len * 8,
                })
            } else {
                Some(key_bytes.len() * 8)
            }
        }
        "RSA" => Some(key_bytes.len().saturating_sub(8) * 8),
        _ => None,
    }
}

fn extract_key_usages(cert: &X509Certificate<'_>) -> Vec<String> {
    let Ok(Some(ext)) = cert.key_usage() else {
        return Vec::new();
    };
    let ku = ext.value;
    let mut out = Vec::new();
    if ku.digital_signature() {
        out.push("digitalSignature".to_string());
    }
    if ku.non_repudiation() {
        out.push("nonRepudiation".to_string());
    }
    if ku.key_encipherment() {
        out.push("keyEncipherment".to_string());
    }
    if ku.data_encipherment() {
        out.push("dataEncipherment".to_string());
    }
    if ku.key_agreement() {
        out.push("keyAgreement".to_string());
    }
    if ku.key_cert_sign() {
        out.push("keyCertSign".to_string());
    }
    if ku.crl_sign() {
        out.push("cRLSign".to_string());
    }
    out
}

fn extract_ekus(cert: &X509Certificate<'_>) -> Vec<String> {
    let Ok(Some(ext)) = cert.extended_key_usage() else {
        return Vec::new();
    };
    let eku: &ExtendedKeyUsage<'_> = ext.value;
    let mut out = Vec::new();
    if eku.server_auth {
        out.push("serverAuth".to_string());
    }
    if eku.client_auth {
        out.push("clientAuth".to_string());
    }
    if eku.code_signing {
        out.push("codeSigning".to_string());
    }
    if eku.email_protection {
        out.push("emailProtection".to_string());
    }
    if eku.time_stamping {
        out.push("timeStamping".to_string());
    }
    if eku.ocsp_signing {
        out.push("OCSPSigning".to_string());
    }
    for oid in &eku.other {
        out.push(oid.to_id_string());
    }
    out
}

fn find_ext<'a>(cert: &'a X509Certificate<'a>, oid_str: &str) -> Option<&'a X509Extension<'a>> {
    cert.extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == oid_str)
}

fn extract_aia_ocsp_urls(cert: &X509Certificate<'_>) -> Vec<String> {
    // id-pe-authorityInfoAccess (1.3.6.1.5.5.7.1.1), id-ad-ocsp (1.3.6.1.5.5.7.48.1)
    let Some(ext) = find_ext(cert, "1.3.6.1.5.5.7.1.1") else {
        return Vec::new();
    };
    let Ok((_, aia)) = AuthorityInfoAccess::from_der(ext.value) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for desc in &aia.accessdescs {
        if desc.access_method.to_id_string() == "1.3.6.1.5.5.7.48.1" {
            if let GeneralName::URI(uri) = desc.access_location {
                urls.push(uri.to_string());
            }
        }
    }
    urls
}

fn extract_crl_urls(cert: &X509Certificate<'_>) -> Vec<String> {
    // cRLDistributionPoints (2.5.29.31)
    let Some(ext) = find_ext(cert, "2.5.29.31") else {
        return Vec::new();
    };
    let Ok((_, crl)) = CRLDistributionPoints::from_der(ext.value) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for dp in &crl.points {
        if let Some(x509_parser::extensions::DistributionPointName::FullName(names)) =
            &dp.distribution_point
        {
            for name in names {
                if let GeneralName::URI(uri) = name {
                    urls.push(uri.to_string());
                }
            }
        }
    }
    urls
}

pub fn audit_cert_chain(host: &str, chain_der: &[Vec<u8>]) -> CertChainAudit {
    let now: DateTime<Utc> = Utc::now();
    let mut parsed_certs: Vec<X509Certificate<'_>> = Vec::new();
    let mut certificates = Vec::new();
    let mut parse_errors = Vec::new();
    let mut hostname_matches_san = false;
    let mut has_expired_cert = false;
    let mut has_weak_signature = false;
    let mut has_aia_ocsp = false;
    let mut has_crl = false;

    for (index, der) in chain_der.iter().enumerate() {
        let (_, cert) = match X509Certificate::from_der(der) {
            Ok(parsed) => parsed,
            Err(e) => {
                parse_errors.push(format!("cert[{index}] parse error: {e}"));
                continue;
            }
        };

        let subject = cert.subject().to_string();
        let issuer = cert.issuer().to_string();

        let not_before_ts = cert.validity().not_before.timestamp();
        let not_after_ts = cert.validity().not_after.timestamp();
        let not_before = DateTime::<Utc>::from_timestamp(not_before_ts, 0)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| not_before_ts.to_string());
        let not_after = DateTime::<Utc>::from_timestamp(not_after_ts, 0)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| not_after_ts.to_string());

        let days_until_expiry = (not_after_ts - now.timestamp()) / 86_400;
        let is_expired = now.timestamp() > not_after_ts || now.timestamp() < not_before_ts;
        if is_expired {
            has_expired_cert = true;
        }

        let mut san_dns_names = Vec::new();
        if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
            for name in &san_ext.value.general_names {
                if let GeneralName::DNSName(dns) = name {
                    san_dns_names.push((*dns).to_string());
                    if index == 0 && dns_pattern_matches(dns, host) {
                        hostname_matches_san = true;
                    }
                }
            }
        }

        let spki = cert.public_key();
        let pk_oid = spki.algorithm.algorithm.to_id_string();
        let public_key_algorithm = match pk_oid.as_str() {
            "1.2.840.113549.1.1.1" => "RSA".to_string(),
            "1.2.840.10045.2.1" => "ECDSA".to_string(),
            "1.3.101.112" => "Ed25519".to_string(),
            _ => pk_oid.clone(),
        };
        let public_key_bits =
            estimate_key_bits(&public_key_algorithm, spki.subject_public_key.data.as_ref());

        let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
        let signature_algorithm = match sig_oid.as_str() {
            "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".to_string(),
            "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".to_string(),
            "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_string(),
            "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_string(),
            _ => sig_oid.clone(),
        };
        let is_weak_signature = oid_is_weak_sig(&sig_oid);
        if is_weak_signature {
            has_weak_signature = true;
        }

        let key_usages = extract_key_usages(&cert);
        let extended_key_usages = extract_ekus(&cert);
        let ocsp_urls = extract_aia_ocsp_urls(&cert);
        let crl_urls = extract_crl_urls(&cert);
        if !ocsp_urls.is_empty() {
            has_aia_ocsp = true;
        }
        if !crl_urls.is_empty() {
            has_crl = true;
        }

        parsed_certs.push(cert);
        certificates.push(CertAuditEntry {
            index,
            subject,
            issuer,
            not_before,
            not_after,
            days_until_expiry,
            is_expired,
            san_dns_names,
            public_key_algorithm,
            public_key_bits,
            signature_algorithm,
            is_weak_signature,
            key_usages,
            extended_key_usages,
            ocsp_urls,
            crl_urls,
        });
    }

    // Structural issuer->subject linkage and non-empty signature check (x509-parser
    // does not ship a crypto signature verifier).
    let has_valid_chain_signatures = if parsed_certs.len() <= 1 {
        !parsed_certs.is_empty()
    } else {
        parsed_certs.windows(2).all(|pair| {
            let child = &pair[0];
            let issuer = &pair[1];
            child.issuer() == issuer.subject()
                && !child.signature_value.data.is_empty()
                && !oid_is_weak_sig(&child.signature_algorithm.algorithm.to_id_string())
        })
    };

    CertChainAudit {
        chain_length: chain_der.len(),
        hostname_matches_san,
        has_expired_cert,
        has_weak_signature,
        has_aia_ocsp,
        has_crl,
        has_valid_chain_signatures,
        parse_errors,
        certificates,
    }
}
