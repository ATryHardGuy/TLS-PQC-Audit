use serde::Serialize;
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum PqcWireStatus {
    MlKemWire,
    ClassicFallback,
    NoneObserved,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum AlpnProtocol {
    H2,
    Http1_1,
    Other(String),
    None,
}

impl AlpnProtocol {
    pub fn from_wire_bytes(bytes: &[u8]) -> Self {
        match bytes {
            b"h2" => Self::H2,
            b"http/1.1" => Self::Http1_1,
            other if other.is_empty() => Self::None,
            other => Self::Other(String::from_utf8_lossy(other).into_owned()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct CipherFamilySummary {
    pub aes_gcm_count: usize,
    pub chacha20_poly1305_count: usize,
    pub cbc_count: usize,
    pub negotiated_family: Option<String>,
}

impl CipherFamilySummary {
    pub fn from_cipher_names<'a, I>(names: I, negotiated: Option<&str>) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut summary = Self::default();
        for name in names {
            let upper = name.to_ascii_uppercase();
            if upper.contains("CHACHA20") {
                summary.chacha20_poly1305_count += 1;
            } else if upper.contains("GCM") {
                summary.aes_gcm_count += 1;
            } else if upper.contains("CBC") {
                summary.cbc_count += 1;
            }
        }
        summary.negotiated_family = negotiated.map(|n| {
            let u = n.to_ascii_uppercase();
            if u.contains("CHACHA20") {
                "ChaCha20-Poly1305".to_string()
            } else if u.contains("GCM") {
                "AES-GCM".to_string()
            } else if u.contains("CBC") {
                "CBC".to_string()
            } else {
                n.to_string()
            }
        });
        summary
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TransportAudit {
    pub tls12_supported: bool,
    pub tls13_supported: bool,
    pub x25519_mlkem768_supported: bool,
    pub alpn: AlpnProtocol,
    pub h3_advertised: Option<bool>,
    pub pqc_wire_status: PqcWireStatus,
    pub key_share_group: Option<String>,
    pub cipher_families: CipherFamilySummary,
}

impl TransportAudit {
    pub fn from_probe_results(
        modern: &crate::probe::ModernProbeResult,
        legacy: Option<&crate::probe::LegacyProbeResult>,
        alpn_bytes: Option<&[u8]>,
        h3_advertised: Option<bool>,
    ) -> Self {
        let protocol_debug = format!("{:?}", modern.protocol);
        let tls13_supported = protocol_debug.contains("1_3") || protocol_debug.contains("V13");
        let posture_debug = format!("{:?}", modern.pqc_posture).to_ascii_uppercase();

        let tls12_supported = legacy.is_some()
            && (tls13_supported
                || legacy.map(|l| l.tls10_supported || l.tls11_supported).unwrap_or(false));
        let key_share_group: Option<&str> = if posture_debug.contains("MLKEM")
            || posture_debug.contains("HYBRID")
            || posture_debug.contains("PQC")
        {
            Some("X25519MLKEM768")
        } else if tls13_supported {
            Some("X25519")
        } else {
            None
        };

        let pqc_wire_status = Self::classify_wire_pqc(key_share_group, tls13_supported);
        let x25519_mlkem768_supported = posture_debug.contains("MLKEM")
            || posture_debug.contains("HYBRID")
            || posture_debug.contains("PQC");

        let alpn = alpn_bytes
            .map(AlpnProtocol::from_wire_bytes)
            .unwrap_or(AlpnProtocol::None);

        let mut cipher_names: Vec<&str> = Vec::new();
        let negotiated = modern.cipher_suite.as_deref();
        if let Some(suite) = negotiated {
            cipher_names.push(suite);
        }
        if let Some(l) = legacy {
            for c in &l.accepted_weak_ciphers {
                cipher_names.push(c.name.as_str());
            }
        }
        let cipher_families = CipherFamilySummary::from_cipher_names(cipher_names, negotiated);

        Self {
            tls12_supported,
            tls13_supported,
            x25519_mlkem768_supported,
            alpn,
            h3_advertised,
            pqc_wire_status,
            key_share_group: key_share_group.map(str::to_string),
            cipher_families,
        }
    }

    pub fn classify_wire_pqc(key_share_group: Option<&str>, tls13_supported: bool) -> PqcWireStatus {
        match key_share_group.map(|g| g.to_ascii_uppercase()) {
            Some(ref g) if g.contains("MLKEM") || g.contains("KYBER") => PqcWireStatus::MlKemWire,
            Some(_) => PqcWireStatus::ClassicFallback,
            None if tls13_supported => PqcWireStatus::ClassicFallback,
            None => PqcWireStatus::NoneObserved,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ScanConcurrencyConfig {
    pub max_inflight_conns: usize,
    pub per_host_inflight: usize,
}

impl Default for ScanConcurrencyConfig {
    fn default() -> Self {
        Self {
            max_inflight_conns: 16,
            per_host_inflight: 2,
        }
    }
}

impl ScanConcurrencyConfig {
    pub fn clamped(max_inflight_conns: usize, per_host_inflight: usize) -> Self {
        Self {
            max_inflight_conns: max_inflight_conns.clamp(1, 256),
            per_host_inflight: per_host_inflight.clamp(1, 16),
        }
    }
}

pub async fn run_bounded_targets<T, R, F, Fut>(
    targets: Vec<T>,
    cfg: ScanConcurrencyConfig,
    f: F,
) -> Vec<R>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = R> + Send,
{
    let global_sem = Arc::new(Semaphore::new(cfg.max_inflight_conns.max(1)));
    let f = Arc::new(f);
    let mut handles = Vec::with_capacity(targets.len());

    for target in targets {
        let permit_pool = Arc::clone(&global_sem);
        let worker = Arc::clone(&f);
        handles.push(tokio::spawn(async move {
            let _permit = permit_pool
                .acquire_owned()
                .await
                .expect("global scan semaphore closed");
            worker(target).await
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            out.push(item);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_pqc_classification_matches_groups() {
        assert_eq!(
            TransportAudit::classify_wire_pqc(Some("X25519MLKEM768"), true),
            PqcWireStatus::MlKemWire
        );
        assert_eq!(
            TransportAudit::classify_wire_pqc(Some("X25519"), true),
            PqcWireStatus::ClassicFallback
        );
        assert_eq!(
            TransportAudit::classify_wire_pqc(None, false),
            PqcWireStatus::NoneObserved
        );
    }

    #[test]
    fn cipher_family_counts_aead_and_cbc() {
        let suites = [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        ];
        let s = CipherFamilySummary::from_cipher_names(suites, Some("TLS_AES_256_GCM_SHA384"));
        assert_eq!(s.aes_gcm_count, 1);
        assert_eq!(s.chacha20_poly1305_count, 1);
        assert_eq!(s.cbc_count, 1);
        assert_eq!(s.negotiated_family.as_deref(), Some("AES-GCM"));
    }

    #[test]
    fn alpn_wire_parsing() {
        assert_eq!(AlpnProtocol::from_wire_bytes(b"h2"), AlpnProtocol::H2);
        assert_eq!(AlpnProtocol::from_wire_bytes(b"http/1.1"), AlpnProtocol::Http1_1);
        assert_eq!(AlpnProtocol::from_wire_bytes(b""), AlpnProtocol::None);
    }

    #[tokio::test]
    async fn bounded_targets_respects_max_inflight() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::time::{sleep, Duration};

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let cfg = ScanConcurrencyConfig::clamped(3, 1);
        let targets: Vec<usize> = (0..12).collect();

        let results = run_bounded_targets(targets, cfg, {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            move |id| {
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                async move {
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    sleep(Duration::from_millis(15)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    id * 2
                }
            }
        })
        .await;

        assert_eq!(results.len(), 12);
        assert!(peak.load(Ordering::SeqCst) <= 3);
    }
}
