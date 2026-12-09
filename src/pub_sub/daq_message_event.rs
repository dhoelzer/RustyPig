// daq_message_event helpers - ported from pub_sub/daq_message_event.h
use std::os::raw::c_void;

pub struct DaqMessageEvent {
    // Stub: C integration point.
}

impl DaqMessageEvent {
    pub fn new() -> Self {
        Self {}
    }
}
