// side_channel_module helpers - ported from side_channel/side_channel_module.h
use std::os::raw::c_void;

pub struct SideChannelModule {
    // Stub: C integration point.
}

impl SideChannelModule {
    pub fn new() -> Self {
        Self {}
    }
}
