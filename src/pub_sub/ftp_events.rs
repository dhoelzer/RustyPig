//! `pub_sub/ftp_events.h` (86 L, md5 `e94ffb68dc70a9b0591c580d9ecd5c40`).
//!
//! FTP events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/ftp_events.h`.
//!
//! Deviations:
//! - The C `FtpEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `FtpEvent` (ftp_events.h:25-80).
/// FTP event.
pub struct FtpEvent {
    // Stub: C integration point.
}

impl FtpEvent {
    // Stub: C integration point.
}
