// socks_module helpers - ported from service_inspectors/socks/socks_module.h
use std::os::raw::c_void;

pub struct SocksModule {
    // Stub: C integration point.
}

impl SocksModule {
    pub fn new() -> Self {
        Self {}
    }
}
