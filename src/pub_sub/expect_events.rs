//! `pub_sub/expect_events.h` (85 L, md5 `bbfc30d06c608b80610909a682c8539f`).
//!
//! Expect events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/expect_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :43, :72) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :44, :74) — folded as raw pointer.
//! - `snort::ExpectFlow` (ground :38-40) — folded as raw pointer (service_inspectors/expect not landed).
//! - `snort::FlowData` (ground :39) — folded as raw pointer.

use std::os::raw::c_void;

/// `EXPECT_EVENT_TYPE_EARLY_SESSION_CREATE_KEY` (expect_events.h:32).
pub const EXPECT_EVENT_TYPE_EARLY_SESSION_CREATE_KEY: &str = "expect_event_type_early_session_create";

/// `EXPECT_EVENT_TYPE_HANDLE_FLOWS` (expect_events.h:66).
pub const EXPECT_EVENT_TYPE_HANDLE_FLOWS: &str = "expect.handle_flows";

/// `ExpectEvent` (expect_events.h:43-64).
/// Inherits from `snort::DataEvent` — base NOT landed; packet/expect_flow/flow_data folded as raw pointers.
pub struct ExpectEvent {
    p: *const c_void, // const snort::Packet* (ground :44)
    expect_flow: *mut c_void, // snort::ExpectFlow* (ground :45)
    flow_data: *const c_void, // const snort::FlowData* (ground :46)
}

impl ExpectEvent {
    /// Constructor (expect_events.h:47-48).
    pub fn new(ctrl_packet: *const c_void, ef: *mut c_void, fd: *const c_void) -> Self {
        Self { p: ctrl_packet, expect_flow: ef, flow_data: fd }
    }

    /// `get_packet` (expect_events.h:51-52, override).
    pub fn get_packet(&self) -> *const c_void {
        self.p
    }

    /// `get_expect_flow` (expect_events.h:54).
    pub fn get_expect_flow(&self) -> *mut c_void {
        self.expect_flow
    }

    /// `get_flow_data` (expect_events.h:57).
    pub fn get_flow_data(&self) -> *const c_void {
        self.flow_data
    }
}

/// `ExpectedFlowsEvent` (expect_events.h:72-84).
/// Inherits from `snort::DataEvent` — base NOT landed; expected_flows/pkt folded as raw pointers.
pub struct ExpectedFlowsEvent {
    expected_flows: *mut *mut c_void, // std::vector<snort::ExpectFlow*>& (ground :80)
    pkt: *const c_void, // const snort::Packet& (ground :81)
}

impl ExpectedFlowsEvent {
    /// Constructor (expect_events.h:75-76).
    pub fn new(expected_flows: *mut *mut c_void, p: *const c_void) -> Self {
        Self { expected_flows, pkt: p }
    }

    /// `get_expected_flows` (expect_events.h:79).
    pub fn get_expected_flows(&self) -> *mut *mut c_void {
        self.expected_flows
    }

    /// `get_packet` (expect_events.h:82-83, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }
}