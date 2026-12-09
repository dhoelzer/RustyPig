// dcerpc_events helpers - ported from pub_sub/dcerpc_events.h
use std::os::raw::c_void;

pub struct DcerpcEvents {
    // Stub: C integration point.
}

impl DcerpcEvents {
    pub fn new() -> Self {
        Self {}
    }
}
