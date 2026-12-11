#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/detection_events.h` (76 L, md5 `252df5e36c3ea2da9278546792392e0e`).
//!
//! Detection events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/detection_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :38, :54) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Event` base class (ground :38, :54) — NOT landed (events/event.h not ported); folded as raw pointer.
//! - `SigInfo` (ground :56) — folded as raw pointer.
//! - `snort::PubKey de_pub_key` (ground :36) — NOT landed (needs data_bus).

use std::os::raw::c_void;

/// `DetectionEventIds` (detection_events.h:26-34).
/// Detection event IDs (anonymous enum `: unsigned`).
pub struct DetectionEventIds;

impl DetectionEventIds {
    pub const IPS_LOGGING: u32 = 0;     // before IPS loggers invoked
    pub const CONTEXT_LOGGING: u32 = 1; // in an IPS logger
    pub const BUILTIN: u32 = 2;         // built-in event added in the event queue
    pub const MAX: u32 = 3;
}

/// `IpsRuleEvent` (detection_events.h:38-50).
/// Inherits from `snort::DataEvent` and `snort::Event` — bases NOT landed; folded as raw pointers.
pub struct IpsRuleEvent {
    event_base: *mut c_void,           // Event* (ground :40)
    references: Vec<*mut c_void>,      // std::vector<const char*> (ground :48)
    stripped_msg: String,              // mutable std::string (ground :47)
}

impl IpsRuleEvent {
    /// Constructor from Event (ground :40).
    pub fn new(event_base: *mut c_void) -> Self {
        Self { event_base, references: Vec::new(), stripped_msg: String::new() }
    }

    /// `get_stripped_msg` (detection_events.h:44).
    pub fn get_stripped_msg(&self) -> &str {
        &self.stripped_msg
    }

    /// `get_references` (detection_events.h:46).
    pub fn get_references(&self) -> &Vec<*mut c_void> {
        &self.references
    }
}

/// `IpsQueuingEvent` (detection_events.h:54-62).
/// Inherits from `snort::DataEvent` and `snort::Event` — bases NOT landed; folded as raw pointers.
pub struct IpsQueuingEvent {
    event_base: *mut c_void,  // Event* (ground :56)
    stripped_msg: String,     // mutable std::string (ground :60)
}

impl IpsQueuingEvent {
    /// Constructor from SigInfo (ground :56).
    pub fn new(sig_info: *mut c_void) -> Self {
        Self { event_base: sig_info as *mut c_void, stripped_msg: String::new() }
    }

    /// `get_stripped_msg` (detection_events.h:58).
    pub fn get_stripped_msg(&self) -> &str {
        &self.stripped_msg
    }
}