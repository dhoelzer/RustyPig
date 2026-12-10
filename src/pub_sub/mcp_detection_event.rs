//! `pub_sub/mcp_detection_event.h` (53 L, md5 `cbd6cc648e9d6ba74606f4fc9af58349`).
//!
//! MCP detection event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/mcp_detection_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :25) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :27, :46) — folded as raw pointer.

use std::os::raw::c_void;

/// `McpDetectionEvent` (mcp_detection_event.h:25-50).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct McpDetectionEvent {
    packet: *const c_void, // const snort::Packet& (ground :46)
    stream_id: i64, // (ground :47)
    method: String, // (ground :48)
}

impl McpDetectionEvent {
    /// Constructor (mcp_detection_event.h:27-29).
    pub fn new(packet: *const c_void, stream_id: i64, method: &str) -> Self {
        Self { packet, stream_id, method: method.to_string() }
    }

    /// `get_packet` (mcp_detection_event.h:31-32, override).
    pub fn get_packet(&self) -> *const c_void {
        self.packet
    }

    /// `get_stream_id` (mcp_detection_event.h:34-35).
    pub fn get_stream_id(&self) -> i64 {
        self.stream_id
    }

    /// `is_httpx` (mcp_detection_event.h:37-38).
    pub fn is_httpx(&self) -> bool {
        self.stream_id >= 0
    }

    /// `get_method` (mcp_detection_event.h:40-41).
    pub fn get_method(&self) -> &str {
        &self.method
    }
}
