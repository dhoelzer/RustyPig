// capture_module helpers - ported from network_inspectors/packet_capture/capture_module.h
use std::os::raw::c_void;

pub struct CaptureModule {
    // Stub: C integration point.
}

impl CaptureModule {
    pub fn new() -> Self {
        Self {}
    }
}
