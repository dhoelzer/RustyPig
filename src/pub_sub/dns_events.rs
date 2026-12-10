//! `pub_sub/dns_events.h` (125 L, md5 `3dcab83fdf8041280086da53213de4be`).
//!
//! DNS events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/dns_events.h`.
//!
//! Deviations:
//! - The C `DnsEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `DnsEventIds` (dns_events.h:25-33).
/// DNS event IDs.
pub struct DnsEventIds {
    // Stub: C integration point.
}

/// `DnsEvent` (dns_events.h:37-120).
/// DNS event.
pub struct DnsEvent {
    // Stub: C integration point.
}

impl DnsEvent {
    // Stub: C integration point.
}
