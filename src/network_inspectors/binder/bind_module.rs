// bind_module helpers - ported from network_inspectors/binder/bind_module.h
use std::os::raw::c_void;

pub struct BindModule {
    // Stub: C integration point.
}

impl BindModule {
    pub fn new() -> Self {
        Self {}
    }
}
