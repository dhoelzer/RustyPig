// service_state helpers - ported from network_inspectors/appid/service_state.h
use std::os::raw::c_void;

pub struct ServiceState {
    // Stub: C integration point.
}

impl ServiceState {
    pub fn new() -> Self {
        Self {}
    }
}
