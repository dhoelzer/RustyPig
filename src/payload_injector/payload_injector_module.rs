// payload_injector_module helpers - ported from payload_injector/payload_injector_module.h
use std::os::raw::c_void;

pub struct PayloadInjectorModule {
    // Stub: C integration point.
}

impl PayloadInjectorModule {
    pub fn new() -> Self {
        Self {}
    }
}
