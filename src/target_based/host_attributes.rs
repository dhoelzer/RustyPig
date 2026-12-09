// host_attributes helpers - ported from target_based/host_attributes.h
use std::os::raw::c_void;

pub struct HostAttributes {
    // Stub: C integration point.
}

impl HostAttributes {
    pub fn new() -> Self {
        Self {}
    }
}
