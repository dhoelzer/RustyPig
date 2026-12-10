//! `pub_sub/eve_process_event.h` (112 L, md5 `5b20bd0d12b635e12bf36064c3304449`).
//!
//! EVE process event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/eve_process_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :23) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :25, :92) — folded as raw pointer.
//! - `snort::Flow` (ground :93) — folded as raw pointer.

use std::os::raw::c_void;

/// `EveProcessEvent` (eve_process_event.h:23-100).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct EveProcessEvent {
    p: *const c_void, // const snort::Packet& (ground :92)
    process_name: String, // (ground :93)
    process_confidence: u8, // (ground :94)
    server_name: String, // (ground :95)
    user_agent: String, // (ground :96)
    alpn: Vec<String>, // (ground :97)
    is_quic: bool, // (ground :98)
    client_process_mapping: bool, // (ground :99)
}

impl EveProcessEvent {
    /// Constructor with process info (eve_process_event.h:25-26).
    pub fn new_with_process(p: *const c_void, process: &str, process_conf: u8) -> Self {
        Self {
            p,
            process_name: process.to_string(),
            process_confidence: process_conf,
            server_name: String::new(),
            user_agent: String::new(),
            alpn: Vec::new(),
            is_quic: false,
            client_process_mapping: true,
        }
    }

    /// Constructor with server name (eve_process_event.h:28).
    pub fn new_with_server(p: *const c_void, server: &str) -> Self {
        Self {
            p,
            process_name: String::new(),
            process_confidence: 0,
            server_name: server.to_string(),
            user_agent: String::new(),
            alpn: Vec::new(),
            is_quic: false,
            client_process_mapping: true,
        }
    }

    /// Constructor with packet only (eve_process_event.h:30).
    pub fn new(p: *const c_void) -> Self {
        Self {
            p,
            process_name: String::new(),
            process_confidence: 0,
            server_name: String::new(),
            user_agent: String::new(),
            alpn: Vec::new(),
            is_quic: false,
            client_process_mapping: true,
        }
    }

    /// `get_packet` (eve_process_event.h:32, override).
    pub fn get_packet(&self) -> *const c_void {
        self.p
    }

    /// `get_process_name` (eve_process_event.h:34-37).
    pub fn get_process_name(&self) -> &str {
        &self.process_name
    }

    /// `get_process_confidence` (eve_process_event.h:39-42).
    pub fn get_process_confidence(&self) -> u8 {
        self.process_confidence
    }

    /// `get_server_name` (eve_process_event.h:44-47).
    pub fn get_server_name(&self) -> &str {
        &self.server_name
    }

    /// `set_server_name` (eve_process_event.h:49-52).
    pub fn set_server_name(&mut self, server: &str) {
        self.server_name = server.to_string();
    }

    /// `get_user_agent` (eve_process_event.h:54-57).
    pub fn get_user_agent(&self) -> &str {
        &self.user_agent
    }

    /// `set_user_agent` (eve_process_event.h:59-62).
    pub fn set_user_agent(&mut self, u_a: &str) {
        self.user_agent = u_a.to_string();
    }

    /// `get_alpn` (eve_process_event.h:64-67).
    pub fn get_alpn(&self) -> &[String] {
        &self.alpn
    }

    /// `set_alpn` (eve_process_event.h:69-72).
    pub fn set_alpn(&mut self, alpn_vec: Vec<String>) {
        if !alpn_vec.is_empty() {
            self.alpn = alpn_vec;
        }
    }

    /// `set_quic` (eve_process_event.h:74-77).
    pub fn set_quic(&mut self, flag: bool) {
        self.is_quic = flag;
    }

    /// `is_flow_quic` (eve_process_event.h:79-82).
    pub fn is_flow_quic(&self) -> bool {
        self.is_quic
    }

    /// `is_client_process_mapping` (eve_process_event.h:84-87).
    pub fn is_client_process_mapping(&self) -> bool {
        self.client_process_mapping
    }

    /// `set_client_process_mapping` (eve_process_event.h:89-92).
    pub fn set_client_process_mapping(&mut self, flag: bool) {
        self.client_process_mapping = flag;
    }
}
