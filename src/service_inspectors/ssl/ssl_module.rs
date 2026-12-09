// ssl_module helpers - ported from service_inspectors/ssl/ssl_module.h
use std::os::raw::c_void;

pub struct SslModule {
    // Stub: C integration point.
}

impl SslModule {
    pub fn new() -> Self {
        Self {}
    }
}
