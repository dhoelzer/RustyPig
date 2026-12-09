// dns_patterns helpers - ported from network_inspectors/appid/detector_plugins/dns_patterns.h
use std::os::raw::c_void;

pub struct DnsPatterns {
    // Stub: C integration point.
}

impl DnsPatterns {
    pub fn new() -> Self {
        Self {}
    }
}
