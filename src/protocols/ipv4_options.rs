// ipv4_options helpers - ported from protocols/ipv4_options.h
use std::os::raw::c_void;

pub struct Ipv4Options {
    // Stub: C integration point.
}

impl Ipv4Options {
    pub fn new() -> Self {
        Self {}
    }
}
