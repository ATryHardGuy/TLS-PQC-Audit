use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Weakness {
    NullOrExport,
    Rc4,
    TripleDes,
    CbcMode,
    NoForwardSecrecy,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct CipherMeta {
    pub code: u16,
    pub name: &'static str,
    pub weakness: Weakness,
}

const CIPHER_TABLE: &[CipherMeta] = &[
    CipherMeta {
        code: 0x002F,
        name: "TLS_RSA_WITH_AES_128_CBC_SHA",
        weakness: Weakness::NoForwardSecrecy,
    },
    CipherMeta {
        code: 0x0035,
        name: "TLS_RSA_WITH_AES_256_CBC_SHA",
        weakness: Weakness::NoForwardSecrecy,
    },
    CipherMeta {
        code: 0x009C,
        name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
        weakness: Weakness::NoForwardSecrecy,
    },
    CipherMeta {
        code: 0x009D,
        name: "TLS_RSA_WITH_AES_256_GCM_SHA384",
        weakness: Weakness::NoForwardSecrecy,
    },
    CipherMeta {
        code: 0x000A,
        name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        weakness: Weakness::TripleDes,
    },
    CipherMeta {
        code: 0xC012,
        name: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        weakness: Weakness::TripleDes,
    },
    CipherMeta {
        code: 0x0004,
        name: "TLS_RSA_WITH_RC4_128_MD5",
        weakness: Weakness::Rc4,
    },
    CipherMeta {
        code: 0x0005,
        name: "TLS_RSA_WITH_RC4_128_SHA",
        weakness: Weakness::Rc4,
    },
    CipherMeta {
        code: 0xC011,
        name: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        weakness: Weakness::Rc4,
    },
    CipherMeta {
        code: 0xC013,
        name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        weakness: Weakness::CbcMode,
    },
    CipherMeta {
        code: 0xC014,
        name: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        weakness: Weakness::CbcMode,
    },
    CipherMeta {
        code: 0x0000,
        name: "TLS_NULL_WITH_NULL_NULL",
        weakness: Weakness::NullOrExport,
    },
    CipherMeta {
        code: 0x0003,
        name: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
        weakness: Weakness::NullOrExport,
    },
];

pub fn lookup_cipher(code: u16) -> Option<CipherMeta> {
    CIPHER_TABLE.iter().copied().find(|c| c.code == code)
}

pub fn weak_cipher_candidates() -> Vec<u16> {
    CIPHER_TABLE
        .iter()
        .filter(|c| c.code != 0x0000)
        .map(|c| c.code)
        .collect()
}
