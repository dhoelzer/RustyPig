// service_regtest helpers - ported from network_inspectors/appid/service_plugins/service_regtest.h
use std::os::raw::c_void;

pub struct ServiceRegtest {
    // Stub: C integration point.
}

impl ServiceRegtest {
    pub fn new() -> Self {
        Self {}
    }
}
