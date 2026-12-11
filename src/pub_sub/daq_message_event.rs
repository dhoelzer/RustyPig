#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/daq_message_event.h` (66 L, md5 `fe3b8e72e1382def4281739174e5bc84`).
//!
//! DAQ message event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/daq_message_event.h`.
//!
//! Deviations:
//! - The C `DaqMessageEvent` class inherits from `snort::DataEvent` — folded as raw pointer per the KD sections.
//! - `DAQ_Msg_h`, `DAQ_Verdict`, `DAQ_MsgType` — folded as raw pointers per the KD sections.

use std::os::raw::c_void;

/// `DaqMessageEvent` (daq_message_event.h:24-50).
/// DAQ message event.
pub struct DaqMessageEvent {
    /// `msg` (daq_message_event.h:48).
    msg: *mut c_void,
    /// `verdict` (daq_message_event.h:49).
    verdict: *mut c_void,
}

impl DaqMessageEvent {
    /// `get_message` (daq_message_event.h:27-28).
    pub fn get_message(&self) -> *mut c_void {
        self.msg
    }

    /// `get_type` (daq_message_event.h:30-31).
    pub fn get_type(&self) -> u32 {
        // Stub: C integration point.
        0
    }

    /// `get_header_length` (daq_message_event.h:34-35).
    pub fn get_header_length(&self) -> usize {
        // Stub: C integration point.
        0
    }

    /// `get_header` (daq_message_event.h:37-38).
    pub fn get_header(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_data_length` (daq_message_event.h:41-42).
    pub fn get_data_length(&self) -> u32 {
        // Stub: C integration point.
        0
    }
}
