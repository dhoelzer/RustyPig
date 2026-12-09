// host_tracker_module helpers - ported from host_tracker/host_tracker_module.h
use std::os::raw::c_void;

pub struct HostTrackerModule {
    // Stub: C integration point.
}

impl HostTrackerModule {
    pub fn new() -> Self {
        Self {}
    }
}
