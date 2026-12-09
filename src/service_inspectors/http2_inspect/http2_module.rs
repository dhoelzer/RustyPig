// http2_module helpers - ported from service_inspectors/http2_inspect/http2_module.h
use std::os::raw::c_void;

pub struct Http2Module {
    // Stub: C integration point.
}

impl Http2Module {
    pub fn new() -> Self {
        Self {}
    }
}
