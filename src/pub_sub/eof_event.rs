#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/eof_event.h` (42 L, md5 `860ce7b8bb9c5492d1ca5d7536113170`).
//!
//! EOF event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/eof_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :29) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `Flow` (ground :30) — folded as raw pointer (framework/flow.h not landed in this module).

use std::os::raw::c_void;

/// `EofEvent` (eof_event.h:29-39).
/// Inherits from `snort::DataEvent` — base NOT landed; flow folded as raw pointer.
pub struct EofEvent {
    f: *const c_void, // const Flow* (ground :30)
    history: String, // mutable std::string (ground :31)
    state: String, // mutable std::string (ground :32)
}

impl EofEvent {
    /// Constructor (eof_event.h:34).
    pub fn new(flow: *const c_void) -> Self {
        Self { f: flow, history: String::new(), state: String::new() }
    }

    /// `get_history` (eof_event.h:36).
    pub fn get_history(&self) -> &str {
        &self.history
    }

    /// `get_state` (eof_event.h:37).
    pub fn get_state(&self) -> &str {
        &self.state
    }
}