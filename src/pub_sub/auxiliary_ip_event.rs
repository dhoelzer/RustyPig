//! `pub_sub/auxiliary_ip_event.h` (38 L, md5 `bd799edb32d5167d73e29eb4c88cad09`).
//!
//! Auxiliary IP event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/auxiliary_ip_event.h`.
//!
//! Deviations:
//! - The C `AuxiliaryIpEvent` class inherits from `snort::DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `AuxiliaryIpEvent` (auxiliary_ip_event.h:28-35).
/// Auxiliary IP event.
pub struct AuxiliaryIpEvent {
    /// `p` (auxiliary_ip_event.h:33).
    p: *mut c_void,
}

impl AuxiliaryIpEvent {
    /// `get_packet` (auxiliary_ip_event.h:31-32).
    pub fn get_packet(&self) -> *mut c_void {
        self.p
    }
}
