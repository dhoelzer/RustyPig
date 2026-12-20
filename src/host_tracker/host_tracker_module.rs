//! `host_tracker/host_tracker_module.h` (69 L, md5 `dd48a12028198679701954ad44d487fa`).
//!
//! Host tracker module.
//! Ground: `/opt/data/snort3-src/src/host_tracker/host_tracker_module.h`.
//!
//! Deviations:
//! - The C `HostTrackerModule` struct — the Rust landing integrates this into this module.


/// cc:39 `#define HOST_TRACKER_NAME "host_tracker"`.
pub const HOST_TRACKER_NAME: &str = "host_tracker";

/// h:40-:41 `#define host_tracker_help "configure hosts"`.
pub const HOST_TRACKER_HELP: &str = "configure hosts";

use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};

/// cc:54-:61 `const Parameter HostTrackerModule::host_tracker_params[]` —
/// TWO named rows + the `{ nullptr, Parameter::PT_MAX, ... }` terminator
/// (:60). The `services` PT_LIST row cites the nested `service_params[]`
/// table in a comment — the landed Parameter face carries no
/// nested-Parameter* seat (the modules.rs:455/:679 precedent).
pub static HOST_TRACKER_PARAMS: [Parameter; 3] = [
    Parameter { name: Some("ip"), ptype: PtType::PtAddr, deflt: None },      // cc:56
    Parameter { name: Some("services"), ptype: PtType::PtList, deflt: None }, // cc:58 nested service_params
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },              // cc:60 sentinel
];

/// `HostTrackerModule` (host_tracker_module.h:25-64). The ctor is zero-arg
/// (host_tracker_module.h:44-:45 `HostTrackerModule() :
/// snort::Module(HOST_TRACKER_NAME, host_tracker_help, host_tracker_params,
/// true) { }` — NOTE the is_list=TRUE arg, the rare list-mode arm). The
/// landed composition seat (base: Module, the memory_module.rs:203
/// precedent).
pub struct HostTrackerModule
{
    /// the landed `Module` base (framework/module.rs:276).
    pub base: Module,
}

impl HostTrackerModule
{
    /// host_tracker_module.h:44-:45 `HostTrackerModule() :
    /// snort::Module(HOST_TRACKER_NAME, host_tracker_help,
    /// host_tracker_params, true) { }` — the params ctor face with
    /// is_list=TRUE (the module.cc :65-:70 list-mode arm; the
    /// memory_module.rs:214 precedent).
    pub fn new() -> HostTrackerModule {
        HostTrackerModule {
            base: Module::new_params(HOST_TRACKER_NAME, HOST_TRACKER_HELP, Some(&HOST_TRACKER_PARAMS), true),
        }
    }
}
