use serde::Serialize;
use tls_parser::{TlsExtension, parse_tls_extensions};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum WireGroup {
    X25519MlKem768,
    MlKem768,
    MlKem1024,
    X25519,
    Secp256r1,
    Secp384r1,
    Unknown(u16),
}

impl WireGroup {
    pub fn from_iana(code: u16) -> Self {
        match code {
            0x11EC => Self::X25519MlKem768,
            0x0201 => Self::MlKem768,
            0x0203 => Self::MlKem1024,
            0x001D => Self::X25519,
            0x0017 => Self::Secp256r1,
            0x0018 => Self::Secp384r1,
            other => Self::Unknown(other),
        }
    }

    pub fn is_hybrid_or_pqc(self) -> bool {
        matches!(self, Self::X25519MlKem768 | Self::MlKem768 | Self::MlKem1024)
    }
}

/// Parses TLS 1.3 ServerHello `key_share` (0x0033) selected group ID from raw extension bytes.
pub fn parse_server_hello_key_share_group(ext_bytes: &[u8]) -> Option<WireGroup> {
    if let Ok((_, exts)) = parse_tls_extensions(ext_bytes) {
        for ext in exts {
            if let TlsExtension::KeyShare(ks) = ext {
                // tls-parser KeyShare variants differ slightly by version; handle raw fallback below if needed.
                let _ = ks;
            }
        }
    }

    // Wire-format fallback for ServerHello KeyShareEntry: group(2) + key_exchange_length(2)
    let mut i = 0;
    while i + 4 <= ext_bytes.len() {
        let ext_type = u16::from_be_bytes([ext_bytes[i], ext_bytes[i + 1]]);
        let ext_len = u16::from_be_bytes([ext_bytes[i + 2], ext_bytes[i + 3]]) as usize;
        i += 4;
        if i + ext_len > ext_bytes.len() {
            break;
        }
        if ext_type == 0x0033 && ext_len >= 4 {
            let group = u16::from_be_bytes([ext_bytes[i], ext_bytes[i + 1]]);
            return Some(WireGroup::from_iana(group));
        }
        i += ext_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_x25519_mlkem768_key_share() {
        // Extension 0x0033, len 6, group 0x11EC, key_len 2, bytes [0xAA, 0xBB]
        let raw = [0x00, 0x33, 0x00, 0x06, 0x11, 0xEC, 0x00, 0x02, 0xAA, 0xBB];
        let group = parse_server_hello_key_share_group(&raw).expect("key_share group");
        assert_eq!(group, WireGroup::X25519MlKem768);
        assert!(group.is_hybrid_or_pqc());
    }

    #[test]
    fn decodes_classic_x25519_key_share() {
        let raw = [0x00, 0x33, 0x00, 0x05, 0x00, 0x1D, 0x00, 0x01, 0x7F];
        let group = parse_server_hello_key_share_group(&raw).expect("key_share group");
        assert_eq!(group, WireGroup::X25519);
        assert!(!group.is_hybrid_or_pqc());
    }
}
