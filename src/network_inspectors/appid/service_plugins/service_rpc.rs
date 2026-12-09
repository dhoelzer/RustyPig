// service_rpc helpers - ported from network_inspectors/appid/service_plugins/service_rpc.h
use std::os::raw::c_void;

pub struct ServiceRpc {
    // Stub: C integration point.
}

impl ServiceRpc {
    pub fn new() -> Self {
        Self {}
    }
}
