//! `protocols/wlan.h` (87 L, md5 `73659be29a8bf8644c5ac83bfe648281`).
//!
//! Wireless Header (IEEE 802.11).
//! Ground: `/opt/data/snort3-src/src/protocols/wlan.h`.
//!
//! Deviations:
//! - The C `WifiHdr` struct — the Rust landing integrates this into this module.
//! - The C namespace `snort::wlan` — folded into the module namespace.

/// `WifiHdr` (wlan.h:29-37).
/// Wireless header.
#[repr(C, packed)]
pub struct WifiHdr {
    /// `frame_control` (wlan.h:30).
    pub frame_control: u16,
    /// `duration_id` (wlan.h:31).
    pub duration_id: u16,
    /// `addr1` (wlan.h:32).
    pub addr1: [u8; 6],
    /// `addr2` (wlan.h:33).
    pub addr2: [u8; 6],
    /// `addr3` (wlan.h:34).
    pub addr3: [u8; 6],
    /// `seq_control` (wlan.h:35).
    pub seq_control: u16,
    /// `addr4` (wlan.h:36).
    pub addr4: [u8; 6],
}
