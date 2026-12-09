// icmp_module helpers - ported from stream/icmp/icmp_module.h
use std::os::raw::c_void;

pub struct IcmpModule {
    // Stub: C integration point.
}

impl IcmpModule {
    pub fn new() -> Self {
        Self {}
    }
}
