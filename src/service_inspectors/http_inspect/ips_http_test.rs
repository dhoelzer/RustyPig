// ips_http_test helpers - ported from service_inspectors/http_inspect/ips_http_test.h
use std::os::raw::c_void;

pub struct IpsHttpTest {
    // Stub: C integration point.
}

impl IpsHttpTest {
    pub fn new() -> Self {
        Self {}
    }
}
