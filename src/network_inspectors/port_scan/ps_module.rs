// ps_module helpers - ported from network_inspectors/port_scan/ps_module.h
use std::os::raw::c_void;

pub struct PsModule {
    // Stub: C integration point.
}

impl PsModule {
    pub fn new() -> Self {
        Self {}
    }
}
