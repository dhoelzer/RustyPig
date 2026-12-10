//! `pub_sub/dns_payload_event.h` (75 L, md5 `d20bbe130b2091fe8bd7e7a5ef2c309c`).
//!
//! DNS payload event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/dns_payload_event.h`.
//!
//! Deviations:
//! - The C `DnsPayloadEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `DnsPayloadEvent` (dns_payload_event.h:25-70).
/// DNS payload event.
pub struct DnsPayloadEvent {
    // Stub: C integration point.
}

impl DnsPayloadEvent {
    // Stub: C integration point.
}
