// Backtrace helpers — ported from helpers/backtrace.h
use std::os::raw::c_void;

pub struct Backtrace {
    // Stub: C integration point.
}

impl Backtrace {
    pub fn new() -> Self {
        Self {}
    }
}
