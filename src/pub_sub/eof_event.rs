// eof_event helpers - ported from pub_sub/eof_event.h
use std::os::raw::c_void;

pub struct EofEvent {
    // Stub: C integration point.
}

impl EofEvent {
    pub fn new() -> Self {
        Self {}
    }
}
