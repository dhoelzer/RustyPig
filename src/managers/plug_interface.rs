// plug_interface helpers - ported from managers/plug_interface.h
use std::os::raw::c_void;

pub struct PlugInterface {
    // Stub: C integration point.
}

impl PlugInterface {
    pub fn new() -> Self {
        Self {}
    }
}
