// active_action.rs — Phase 1, Step 4 (row 1030).
// Ground: packet_io/active_action.h 63 L / 1924 B / md5 c7dd1e3997b30b5e20358b59152f0d81.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// struct Packet; // in snort::Packet

/// Action priority enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionPriority {
    AP_LOCAL,
    AP_MODIFY,
    AP_PROXY,
    AP_RESET,
    AP_REMOTE,
    AP_MAX,
}

/// Active action for packet injection.
pub struct ActiveAction {
    action: ActionPriority,
}

impl ActiveAction {
    pub fn new(action: ActionPriority) -> Self {
        ActiveAction { action }
    }

    pub fn delayed_exec(&self, _pkt: *mut c_void) {
        // Stub for now
    }

    pub fn get_action(&self) -> ActionPriority {
        self.action
    }
}

impl Default for ActiveAction {
    fn default() -> Self {
        ActiveAction {
            action: ActionPriority::AP_MAX,
        }
    }
}
