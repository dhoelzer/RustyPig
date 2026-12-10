//! `pub_sub/active_events.h` (59 L, md5 `0622ff7cc427e3f9b9f0d7a181434b65`).
//!
//! Active action events published to notify clients of state change in
//! the active action for the packet.
//! Ground: `/opt/data/snort3-src/src/pub_sub/active_events.h`.
//!
//! Deviations:
//! - The C `ActiveEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Active::ActiveActionType` — folded as u32 per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `ActiveEvent` (active_events.h:30-49).
/// Active action events published to notify clients of state change in
/// the active action for the packet.
pub struct ActiveEvent {
    /// `current_action` (active_events.h:44).
    current_action: u32,
    /// `previous_action` (active_events.h:45).
    previous_action: u32,
    /// `pkt` (active_events.h:46).
    pkt: *const c_void,
}

impl ActiveEvent {
    /// `get_current_action` (active_events.h:37-38).
    pub fn get_current_action(&self) -> u32 {
        self.current_action
    }

    /// `get_previous_action` (active_events.h:41-42).
    pub fn get_previous_action(&self) -> u32 {
        self.previous_action
    }

    /// `get_packet` (active_events.h:44-45).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }
}