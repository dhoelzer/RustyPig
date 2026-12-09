// dce_context_data helpers - ported from service_inspectors/dce_rpc/dce_context_data.h
use std::os::raw::c_void;

pub struct DceContextData {
    // Stub: C integration point.
}

impl DceContextData {
    pub fn new() -> Self {
        Self {}
    }
}
