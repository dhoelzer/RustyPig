//! `flow/dump_flows_serializer.h` (55 L, md5 `46c2cb596d4757dee702d920cd68ab17`).
//!
//! The dump flows serializer interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/dump_flows_serializer.h`.
//!
//! Deviations:
//! - The C `DumpFlowsSerializer` class — the Rust landing integrates this into this module.
//! - `snort::Flow`, `timeval` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `DumpFlowsSerializer` (dump_flows_serializer.h:32-52).
#[derive(Default)]
pub struct DumpFlowsSerializer {
    pub initialized: bool,
}

impl DumpFlowsSerializer {
    /// `initialize` (dump_flows_serializer.h:35-40).
    pub fn initialize(&mut self, _flow: &c_void, _timeval: &c_void) {
        // Stub: C integration point.
        self.initialized = true;
    }

    /// `serialize` (dump_flows_serializer.h:42-48).
    ///
    /// # Safety
    /// Caller must ensure `stream` is a valid pointer or null.
    pub unsafe fn serialize(&self, _stream: &mut c_void) -> bool {
        // Stub: C integration point.
        true
    }
}
