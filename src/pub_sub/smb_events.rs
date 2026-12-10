//! `pub_sub/smb_events.h` (56 L, md5 `7860f52f7d66b7bc13c47d13cbce0f74`).
//!
//! SMB events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/smb_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :25) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :27, :41) — folded as raw pointer.

use std::os::raw::c_void;

/// `FpSMBDataEvent` (smb_events.h:25-45).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct FpSMBDataEvent {
    pkt: *const c_void, // const snort::Packet* (ground :41)
    major_version: u32, // (ground :42)
    minor_version: u32, // (ground :43)
    flags: u32, // (ground :44)
}

impl FpSMBDataEvent {
    /// Constructor (smb_events.h:27-28).
    pub fn new(p: *const c_void, major: u32, minor: u32, fl: u32) -> Self {
        Self { pkt: p, major_version: major, minor_version: minor, flags: fl }
    }

    /// `get_packet` (smb_events.h:30-31, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `get_fp_smb_major` (smb_events.h:33-34).
    pub fn get_fp_smb_major(&self) -> u32 {
        self.major_version
    }

    /// `get_fp_smb_minor` (smb_events.h:36-37).
    pub fn get_fp_smb_minor(&self) -> u32 {
        self.minor_version
    }

    /// `get_fp_smb_flags` (smb_events.h:39-40).
    pub fn get_fp_smb_flags(&self) -> u32 {
        self.flags
    }
}
