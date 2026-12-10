//! `protocols/ipv4_options.h` (150 L, md5 `cc4f7b4ab7c966ae5b516789a32ae9f1`).
//!
//! IPv4 options.
//! Ground: `/opt/data/snort3-src/src/protocols/ipv4_options.h`.
//!
//! Deviations:
//! - The C `IPOptionCodes` enum — the Rust landing integrates this into this module.
//! - The C namespace `snort::ip` — folded into the module namespace.

/// `IPOptionCodes` (ipv4_options.h:30-42).
/// IP option codes.
#[repr(u8)]
pub enum IpoOptionCodes {
    /// `EOL` (ipv4_options.h:32).
    Eol = 0x00,
    /// `NOP` (ipv4_options.h:33).
    Nop = 0x01,
    /// `RR` (ipv4_options.h:34).
    Rr = 0x07,
    /// `TS` (ipv4_options.h:35).
    Ts = 0x44,
    /// `SECURITY` (ipv4_options.h:36).
    Security = 0x82,
    /// `LSRR` (ipv4_options.h:37).
    Lsrr = 0x83,
    /// `LSRR_E` (ipv4_options.h:38).
    LsrrE = 0x84,
    /// `ESEC` (ipv4_options.h:39).
    Esec = 0x85,
    /// `SATID` (ipv4_options.h:40).
    Satid = 0x88,
    /// `SSRR` (ipv4_options.h:41).
    Ssrr = 0x89,
    /// `RTRALT` (ipv4_options.h:42).
    Rtralt = 0x94,
    /// `ANY` (ipv4_options.h:43).
    Any = 0xff,
}
