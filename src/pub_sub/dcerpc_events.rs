//! `pub_sub/dcerpc_events.h` (65 L, md5 `76b65f478a316721dda346be5ac68b8e`).
//!
//! DCE RPC events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/dcerpc_events.h`.
//!
//! Deviations:
//! - The C `DceExpectedSessionEvent` class inherits from `snort::DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet`, `SfIp` — folded as raw pointers per the KD sections.
//! - `IpProtocol`, `SnortProtocolId` — folded as u32 per the KD sections.

use std::os::raw::c_void;

/// `DceExpectedSessionEvent` (dcerpc_events.h:16-43).
/// DCE RPC expected session event.
pub struct DceExpectedSessionEvent {
    /// `p` (dcerpc_events.h:41).
    p: *const c_void,
    /// `src_ip` (dcerpc_events.h:42).
    src_ip: *const c_void,
    /// `src_port` (dcerpc_events.h:43).
    src_port: u16,
    /// `dst_ip` (dcerpc_events.h:44).
    dst_ip: *const c_void,
    /// `dst_port` (dcerpc_events.h:45).
    dst_port: u16,
    /// `proto` (dcerpc_events.h:46).
    proto: u32,
    /// `protocol_id` (dcerpc_events.h:47).
    protocol_id: u32,
}

impl DceExpectedSessionEvent {
    /// `get_packet` (dcerpc_events.h:21-22).
    pub fn get_packet(&self) -> *const c_void {
        self.p
    }

    /// `get_src_ip` (dcerpc_events.h:24-25).
    pub fn get_src_ip(&self) -> *const c_void {
        self.src_ip
    }

    /// `get_dst_ip` (dcerpc_events.h:27-28).
    pub fn get_dst_ip(&self) -> *const c_void {
        self.dst_ip
    }

    /// `get_src_port` (dcerpc_events.h:30-31).
    pub fn get_src_port(&self) -> u16 {
        self.src_port
    }

    /// `get_dst_port` (dcerpc_events.h:33-34).
    pub fn get_dst_port(&self) -> u16 {
        self.dst_port
    }

    /// `get_proto_id` (dcerpc_events.h:36-37).
    pub fn get_proto_id(&self) -> u32 {
        self.protocol_id
    }

    /// `get_ip_proto` (dcerpc_events.h:39-40).
    pub fn get_ip_proto(&self) -> u32 {
        self.proto
    }
}
