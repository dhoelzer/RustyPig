//! `protocols/token_ring.h` (107 L, md5 `ab7e44e5167cca5a2c70ae6d8f0fbb9b`).
//!
//! Token Ring protocol structures.
//! Ground: `/opt/data/snort3-src/src/protocols/token_ring.h`.
//!
//! Deviations:
//! - The C `Trh_llc` struct — the Rust landing integrates this into this module.
//! - The C namespace `snort::token_ring` — folded into the module namespace.

/// `Trh_llc` (token_ring.h:29-35).
/// LLC structure.
#[repr(C, packed)]
pub struct TrhLlc {
    /// `dsap` (token_ring.h:31).
    pub dsap: u8,
    /// `ssap` (token_ring.h:32).
    pub ssap: u8,
    /// `protid` (token_ring.h:33).
    pub protid: [u8; 3],
    /// `ether_type` (token_ring.h:34).
    pub ether_type: u16,
}
