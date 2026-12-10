//! `protocols/tcp_options.h` (181 L, md5 `68f3fc3b024290ebbb928c7a217e2c47`).
//!
//! TCP options.
//! Ground: `/opt/data/snort3-src/src/protocols/tcp_options.h`.
//!
//! Deviations:
//! - The C `TcpOptCode` enum — the Rust landing integrates this into this module.
//! - The C namespace `snort::tcp` — folded into the module namespace.

/// `TcpOptCode` (tcp_options.h:36-80).
/// TCP option codes.
#[repr(u8)]
pub enum TcpOptCode {
    /// `EOL` (tcp_options.h:38).
    Eol = 0,
    /// `NOP` (tcp_options.h:39).
    Nop = 1,
    /// `MAXSEG` (tcp_options.h:40).
    Maxseg = 2,
    /// `WSCALE` (tcp_options.h:41).
    Wscale = 3,
    /// `SACKOK` (tcp_options.h:42).
    Sackok = 4,
    /// `SACK` (tcp_options.h:43).
    Sack = 5,
    /// `ECHO` (tcp_options.h:44).
    Echo = 6,
    /// `ECHOREPLY` (tcp_options.h:45).
    Echoreply = 7,
    /// `TIMESTAMP` (tcp_options.h:46).
    Timestamp = 8,
    /// `PARTIAL_PERM` (tcp_options.h:47).
    PartialPerm = 9,
    /// `PARTIAL_SVC` (tcp_options.h:48).
    PartialSvc = 10,
    /// `CC` (tcp_options.h:49).
    Cc = 11,
    /// `CC_NEW` (tcp_options.h:50).
    CcNew = 12,
    /// `CC_ECHO` (tcp_options.h:51).
    CcEcho = 13,
}
