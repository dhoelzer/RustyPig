// mp_unix_transport_module helpers - ported from mp_transport/mp_unix_transport/mp_unix_transport_module.h
use std::os::raw::c_void;

pub struct MpUnixTransportModule {
    // Stub: C integration point.
}

impl MpUnixTransportModule {
    pub fn new() -> Self {
        Self {}
    }
}
