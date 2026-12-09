// sigsafe helpers - ported from helpers/sigsafe.h
use std::os::raw::c_void;

pub struct Sigsafe {
    // Stub: C integration point.
}

impl Sigsafe {
    pub fn new() -> Self {
        Self {}
    }
}
