// mitigator_module helpers - ported from mitigator/mitigator_module.h
use std::os::raw::c_void;

pub struct MitigatorModule {
    // Stub: C integration point.
}

impl MitigatorModule {
    pub fn new() -> Self {
        Self {}
    }
}
