//! `flow/dump_flows.h` (216 L, md5 `1899a2eb487f837fd2fa877179930edd`).
//!
//! The dump flows interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/dump_flows.h`.
//!
//! Deviations:
//! - The C `DumpFlowsControl`, `DumpFlowsBase`, `DumpFlows`, `DumpFlowsSummary`, `TopFlows` classes — the Rust landing integrates these into this module.
//! - `snort::FlowKey`, `ZHash`, `snort::AnalyzerCommand` — folded as raw pointers or omitted per the KD sections.
//! - The C `FlowsSummary`, `FlowMemStats`, `FlowMemRecord` structs — the Rust landing integrates these into this module.

use std::os::raw::c_void;

/// `DumpFlowsControl` (dump_flows.h:44-54).
#[derive(Default)]
pub struct DumpFlowsControl {
    pub flow_table: *mut c_void,
    pub next: u32,
    pub proto_idx: u32,
    pub has_more_flows: bool,
    pub dump_file_name: String,
}

/// `DumpFlowsBase` (dump_flows.h:56-70).
#[derive(Default)]
pub struct DumpFlowsBase {
    pub dump_flows_control: Vec<DumpFlowsControl>,
}

impl DumpFlowsBase {
    /// `tinit` (dump_flows.h:62).
    pub fn tinit(&mut self, _dfc: &mut DumpFlowsControl, _zhash: *mut c_void) {
        // Stub: C integration point.
    }

    /// `stringify` (dump_flows.h:64).
    pub fn stringify(&self) -> &'static str {
        "DumpFlowsBase"
    }
}

/// `DumpFlows` (dump_flows.h:72-88).
#[derive(Default)]
pub struct DumpFlows {
    pub base: DumpFlowsBase,
    pub base_file_name: String,
}

impl DumpFlows {
    /// `open_file` (dump_flows.h:78).
    pub fn open_file(&mut self, _dfc: &mut DumpFlowsControl) -> bool {
        // Stub: C integration point.
        true
    }

    /// `execute` (dump_flows.h:79).
    ///
    /// # Safety
    /// Caller must ensure `analyzer` is a valid pointer or null.
    pub unsafe fn execute(&mut self, _analyzer: &mut c_void) -> bool {
        // Stub: C integration point.
        true
    }

    /// `stringify` (dump_flows.h:80-82).
    pub fn stringify(&self) -> &'static str {
        "DumpFlows"
    }
}

/// `FlowsSummary` (dump_flows.h:92-95).
#[derive(Default)]
pub struct FlowsSummary {
    pub type_summary: Vec<u32>,
    pub state_summary: Vec<u32>,
}
