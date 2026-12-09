// expect_events helpers - ported from pub_sub/expect_events.h
use std::os::raw::c_void;

pub struct ExpectEvents {
    // Stub: C integration point.
}

impl ExpectEvents {
    pub fn new() -> Self {
        Self {}
    }
}
