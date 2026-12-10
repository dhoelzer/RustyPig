//! `protocols/eapol.h` (89 L, md5 `d06ff0d3daa5f7c8c4c07a23c71fa8e8`).
//!
//! EAPOL protocol structures.
//! Ground: `/opt/data/snort3-src/src/protocols/eapol.h`.
//!
//! Deviations:
//! - The C `EtherEapol`, `EAPHdr`, `EapolKey` structs — the Rust landing integrates these into this module.
//! - The C namespace `snort::eapol` — folded into the module namespace.

/// `EtherEapol` (eapol.h:26-30).
/// Ethernet EAPOL.
#[repr(C, packed)]
pub struct EtherEapol {
    /// `version` (eapol.h:27).
    pub version: u8,
    /// `eaptype` (eapol.h:28).
    pub eaptype: u8,
    /// `len` (eapol.h:29).
    pub len: u16,
}

/// `EAPHdr` (eapol.h:32-36).
/// EAP header.
#[repr(C, packed)]
pub struct EapHdr {
    /// `code` (eapol.h:33).
    pub code: u8,
    /// `id` (eapol.h:34).
    pub id: u8,
    /// `len` (eapol.h:35).
    pub len: u16,
}

/// `EapolKey` (eapol.h:38-45).
/// EAPOL key.
#[repr(C, packed)]
pub struct EapolKey {
    /// `type` (eapol.h:39).
    pub type_: u8,
    /// `length` (eapol.h:40).
    pub length: [u8; 2],
    /// `counter` (eapol.h:41).
    pub counter: [u8; 8],
    /// `iv` (eapol.h:42).
    pub iv: [u8; 16],
    /// `index` (eapol.h:43).
    pub index: u8,
    /// `sig` (eapol.h:44).
    pub sig: [u8; 16],
}
