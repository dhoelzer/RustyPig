// service_dcerpc helpers - ported from network_inspectors/appid/service_plugins/service_dcerpc.h
use std::os::raw::c_void;

pub struct ServiceDcerpc {
    // Stub: C integration point.
}

impl ServiceDcerpc {
    pub fn new() -> Self {
        Self {}
    }
}
