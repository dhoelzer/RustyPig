// ssl_inspector helpers - ported from service_inspectors/ssl/ssl_inspector.h
use std::os::raw::c_void;

pub struct SslInspector {
    // Stub: C integration point.
}

impl SslInspector {
    pub fn new() -> Self {
        Self {}
    }
}
