// dns_events helpers - ported from pub_sub/dns_events.h
use std::os::raw::c_void;

pub struct DnsEvents {
    // Stub: C integration point.
}

impl DnsEvents {
    pub fn new() -> Self {
        Self {}
    }
}
