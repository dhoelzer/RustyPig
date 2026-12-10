//! `protocols/cdp.h` (67 L, md5 `694d5f182b50c705e9656c66917c3fe8`).
//!
//! Represents the CDP (Cisco Discovery Protocol) frame format.
//! Ground: `/opt/data/snort3-src/src/protocols/cdp.h`.
//!
//! Deviations:
//! - The C `RNA_CDP` struct — the Rust landing integrates this into this module.
//! - The C `is_cdp` function — the Rust landing integrates this into this module.
//! - The C namespace `snort::cdp` — folded into the module namespace.

/// `CDP_HDLC_PROTOCOL_TYPE` (cdp.h:26).
pub const CDP_HDLC_PROTOCOL_TYPE: u16 = 0x2000;

/// `RNA_CDP_ADDRESS_TYPE` (cdp.h:29).
pub const RNA_CDP_ADDRESS_TYPE: u16 = 0x0002;

/// `RNA_CDP_CAPABILITIES_TYPE` (cdp.h:30).
pub const RNA_CDP_CAPABILITIES_TYPE: u16 = 0x0004;

/// `RNA_CDP_CAPABILITIES_ROUTER` (cdp.h:32).
pub const RNA_CDP_CAPABILITIES_ROUTER: u16 = 0x0001;

/// `RNA_CDP_CAPABILITIES_SWITCH` (cdp.h:33).
pub const RNA_CDP_CAPABILITIES_SWITCH: u16 = 0x000A;

/// `RNA_CDP_CAPABILITIES_MASK` (cdp.h:34).
pub const RNA_CDP_CAPABILITIES_MASK: u16 = RNA_CDP_CAPABILITIES_ROUTER | RNA_CDP_CAPABILITIES_SWITCH;

/// `CDP_DEST` (cdp.h:36).
pub const CDP_DEST: [u8; 6] = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC];

/// `RNA_CDP` (cdp.h:40-48).
/// CDP data.
#[repr(C, packed)]
pub struct RnaCdp {
    /// `org_code` (cdp.h:41).
    pub org_code: [u8; 3],
    /// `pid` (cdp.h:42).
    pub pid: u16,
    /// `version` (cdp.h:43).
    pub version: u8,
}

/// `is_cdp` (cdp.h:51-54).
pub fn is_cdp(mac: &[u8; 6]) -> bool {
    mac == &CDP_DEST
}
