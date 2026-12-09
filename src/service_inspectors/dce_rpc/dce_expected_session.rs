// dce_expected_session helpers - ported from service_inspectors/dce_rpc/dce_expected_session.h
use std::os::raw::c_void;

pub struct DceExpectedSession {
    // Stub: C integration point.
}

impl DceExpectedSession {
    pub fn new() -> Self {
        Self {}
    }
}
