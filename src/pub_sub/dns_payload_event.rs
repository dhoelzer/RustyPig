// dns_payload_event helpers - ported from pub_sub/dns_payload_event.h
use std::os::raw::c_void;

pub struct DnsPayloadEvent {
    // Stub: C integration point.
}

impl DnsPayloadEvent {
    pub fn new() -> Self {
        Self {}
    }
}
