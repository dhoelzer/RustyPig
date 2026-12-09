// deviceinfo_events helpers - ported from pub_sub/deviceinfo_events.h
use std::os::raw::c_void;

pub struct DeviceinfoEvents {
    // Stub: C integration point.
}

impl DeviceinfoEvents {
    pub fn new() -> Self {
        Self {}
    }
}
