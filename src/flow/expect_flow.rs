//! `flow/expect_flow.h` (95 L, md5 `1a33cce235a58c8a9736ee32a41d63ee`).
//!
//! The expect flow interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/expect_flow.h`.
//!
//! Deviations:
//! - The C data structures (node, list, flow data) — the Rust landing integrates these into this module.
//! - `snort::Flow`, `ExpectFlow`, `FlowData` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `ExpectNode` (expect_flow.h:50-70).
/// Represents a node in the expect cache hash table.
#[derive(Default)]
pub struct ExpectNode {
    pub key: [u32; 4],  // IP address and port pairs
    pub next: *mut c_void,  // Next node in hash chain
}

/// `ExpectList` (expect_flow.h:72-85).
/// Represents a list of flow data for a node.
#[derive(Default)]
pub struct ExpectList {
    pub flow_data: Vec<*mut c_void>,  // List of flow data pointers
    pub next: *mut c_void,  // Next list in chain
}

/// `ExpectFlowKey` (expect_flow.h:87-95).
/// The key for expect flow lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExpectFlowKey {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
}
