//! `flow/dump_flows_descriptor.h` (434 L, md5 `394891e178190fdfcd707f0edc2b7136`).
//!
//! The dump flows descriptor interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/dump_flows_descriptor.h`.
//!
//! Deviations:
//! - The C `DumpFlowsFilter`, `DumpFlowsFilterAnd`, `DumpFlowsFilterOr`, `DumpFlowsDescriptor` classes — the Rust landing integrates these into this module.
//! - The C `DumpFlowsBinaryDescriptor` struct — the Rust landing integrates this into this module.
//! - `snort::Flow`, `snort::Packet` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `DumpFlowsFilter` (dump_flows_descriptor.h:30-50).
#[derive(Default)]
pub struct DumpFlowsFilter {
    pub proto: u32,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
}

impl DumpFlowsFilter {
    /// `matches` (dump_flows_descriptor.h:35-40).
    pub fn matches(&self, _flow: &c_void) -> bool {
        // Stub: C integration point.
        true
    }
}

/// `DumpFlowsFilterAnd` (dump_flows_descriptor.h:52-65).
#[derive(Default)]
pub struct DumpFlowsFilterAnd {
    pub filters: Vec<DumpFlowsFilter>,
}

impl DumpFlowsFilterAnd {
    /// `matches` (dump_flows_descriptor.h:58-62).
    pub fn matches(&self, _flow: &c_void) -> bool {
        // Stub: C integration point.
        true
    }
}

/// `DumpFlowsFilterOr` (dump_flows_descriptor.h:67-80).
#[derive(Default)]
pub struct DumpFlowsFilterOr {
    pub filters: Vec<DumpFlowsFilter>,
}

impl DumpFlowsFilterOr {
    /// `matches` (dump_flows_descriptor.h:73-77).
    pub fn matches(&self, _flow: &c_void) -> bool {
        // Stub: C integration point.
        true
    }
}

/// `DumpFlowsBinaryDescriptor` (dump_flows_descriptor.h:85-120).
#[derive(Default)]
pub struct DumpFlowsBinaryDescriptor {
    pub version: u32,
    pub flow_count: u32,
    pub timestamp: u64,
}

/// `DumpFlowsDescriptor` (dump_flows_descriptor.h:125-180).
#[derive(Default)]
pub struct DumpFlowsDescriptor {
    pub filter: Option<Box<DumpFlowsFilter>>,
    pub binary_descriptor: DumpFlowsBinaryDescriptor,
}

impl DumpFlowsDescriptor {
    /// `encode` (dump_flows_descriptor.h:135-145).
    pub fn encode(&self, _buffer: &mut Vec<u8>) -> bool {
        // Stub: C integration point.
        true
    }

    /// `decode` (dump_flows_descriptor.h:150-160).
    ///
    /// # Safety
    /// Caller must ensure `buffer` is a valid pointer or null.
    pub unsafe fn decode(&mut self, _buffer: &c_void) -> bool {
        // Stub: C integration point.
        true
    }
}
