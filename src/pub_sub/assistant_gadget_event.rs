//! `pub_sub/assistant_gadget_event.h` (55 L, md5 `f0cfeb9613bfbd0f90ddf855807b1bf2`).
//!
//! A flow is setting up assistant inspector.
//! For example used by HTTP2 to set NHI as assistant inspector.
//! Ground: `/opt/data/snort3-src/src/pub_sub/assistant_gadget_event.h`.
//!
//! Deviations:
//! - The C `AssistantGadgetEvent` class inherits from `snort::DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.
//! - `std::string` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `AssistantGadgetEvent` (assistant_gadget_event.h:30-43).
/// A flow is setting up assistant inspector.
pub struct AssistantGadgetEvent {
    /// `p` (assistant_gadget_event.h:40).
    p: *mut c_void,
    /// `service` (assistant_gadget_event.h:41).
    service: *const i8,
}

impl AssistantGadgetEvent {
    /// `get_packet` (assistant_gadget_event.h:36-37).
    pub fn get_packet(&self) -> *mut c_void {
        self.p
    }

    /// `get_service` (assistant_gadget_event.h:39-40).
    pub fn get_service(&self) -> *const i8 {
        self.service
    }
}
