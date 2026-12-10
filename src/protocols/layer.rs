//! `protocols/layer.h` (224 L, md5 `4f02062b833180307b4e6518da00cfb1`).
//!
//! Packet contains a Layer for each decoded encapsulation.
//! Ground: `/opt/data/snort3-src/src/protocols/layer.h`.
//!
//! Deviations:
//! - The C `Layer` struct — the Rust landing integrates this into this module.
//! - `ProtocolId` — folded as u32 per the KD sections.

use std::os::raw::c_void;

/// `Layer` (layer.h:31-35).
/// Layer structure.
#[repr(C)]
pub struct Layer {
    /// `start` (layer.h:32).
    pub start: *const u8,
    /// `prot_id` (layer.h:33).
    pub prot_id: u32,
    /// `length` (layer.h:34).
    pub length: u16,
}
