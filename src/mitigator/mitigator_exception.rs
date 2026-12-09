// mitigator_exception helpers - ported from mitigator/mitigator_exception.h
use std::os::raw::c_void;

pub struct MitigatorException {
    // Stub: C integration point.
}

impl MitigatorException {
    pub fn new() -> Self {
        Self {}
    }
}
