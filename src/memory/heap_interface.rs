// heap_interface helpers - ported from memory/heap_interface.h
use std::os::raw::c_void;

pub struct HeapInterface {
    // Stub: C integration point.
}

impl HeapInterface {
    pub fn new() -> Self {
        Self {}
    }
}
