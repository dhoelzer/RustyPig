//! `latency/latency_module.h` (48 L, md5 `7334efc4fdfcefd0492ffb77fbbe8eb7`).
//!
//! Latency module.
//! Ground: `/opt/data/snort3-src/src/latency/latency_module.h`.
//!
//! Deviations:
//! - The C `LatencyModule` struct — the Rust landing integrates this into this module.

use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};

/// cc:47 `#define s_name "latency"`.
pub const S_NAME: &str = "latency";

/// cc:48-:49 `#define s_help "packet and rule latency monitoring and control"`.
pub const S_HELP: &str = "packet and rule latency monitoring and control";

/// cc:91-:99 `static const Parameter s_params[]` — TWO PT_TABLE rows
/// (`packet` -> s_packet_params cc:51, `rule` -> s_rule_params cc:67) + the
/// `{ nullptr, Parameter::PT_MAX, ... }` terminator (:98). The nested tables
/// are CITED-IN-COMMENT, NOT landed as Rust arrays (the modules.rs:455/:679
/// precedent — the landed Parameter face carries no nested-Parameter* seat).
pub static S_PARAMS: [Parameter; 3] = [
    Parameter { name: Some("packet"), ptype: PtType::PtTable, deflt: None }, // cc:93 nested s_packet_params cc:51
    Parameter { name: Some("rule"), ptype: PtType::PtTable, deflt: None },   // cc:96 nested s_rule_params cc:67
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },             // cc:98 sentinel
];

/// `LatencyModule` (latency_module.h:25-44). The ctor is zero-arg
/// (latency_module.cc:207 `LatencyModule::LatencyModule() :
/// Module(s_name, s_help, s_params) { }` — EMPTY body). The landed
/// composition seat (base: Module, the memory_module.rs:203 precedent).
pub struct LatencyModule
{
    /// the landed `Module` base (framework/module.rs:276).
    pub base: Module,
}

impl LatencyModule
{
    /// cc:207 `LatencyModule::LatencyModule() : Module(s_name, s_help,
    /// s_params) { }` — the params ctor face (the module.cc :65-:70
    /// is_list=false NSDMI face; the memory_module.rs:214 precedent).
    pub fn new() -> LatencyModule {
        LatencyModule {
            base: Module::new_params(S_NAME, S_HELP, Some(&S_PARAMS), false),
        }
    }
}
