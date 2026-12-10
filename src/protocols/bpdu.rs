//! `protocols/bpdu.h` (52 L, md5 `e5961c62a39ef78f6ac27759df425edc`).
//!
//! Represents the BPDU (bridge protocol data unit) payload used for Spanning Tree Protocol.
//! Ground: `/opt/data/snort3-src/src/protocols/bpdu.h`.
//!
//! Deviations:
//! - The C `BPDUData` struct — the Rust landing integrates this into this module.
//! - The C `isBPDU` function — the Rust landing integrates this into this module.
//! - The C namespace `snort::bpdu` — folded into the module namespace.

/// `BPDU_TYPE_TOPCHANGE` (bpdu.h:24).
pub const BPDU_TYPE_TOPCHANGE: u8 = 0x80;

/// `BPDU_DEST` (bpdu.h:26).
pub const BPDU_DEST: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x00];

/// `BPDUData` (bpdu.h:30-34).
/// BPDU data.
#[repr(C, packed)]
pub struct BpduData {
    /// `id` (bpdu.h:31).
    pub id: u16,
    /// `version` (bpdu.h:32).
    pub version: u8,
    /// `type` (bpdu.h:33).
    pub type_: u8,
}

/// `isBPDU` (bpdu.h:37-40).
pub fn is_bpdu(mac: &[u8; 6]) -> bool {
    mac == &BPDU_DEST
}
