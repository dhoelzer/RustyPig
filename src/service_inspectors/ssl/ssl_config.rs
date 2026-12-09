// ssl_config helpers - ported from service_inspectors/ssl/ssl_config.h
use std::os::raw::c_void;

pub struct SslConfig {
    // Stub: C integration point.
}

impl SslConfig {
    pub fn new() -> Self {
        Self {}
    }
}
