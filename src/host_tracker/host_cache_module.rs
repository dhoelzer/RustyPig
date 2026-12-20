//! `host_tracker/host_cache_module.h` (105 L, md5 `e31b14ca9cb73a83d40af2c270a33c4d`).
//!
//! Host cache module.
//! Ground: `/opt/data/snort3-src/src/host_tracker/host_cache_module.h`.
//!
//! Deviations:
//! - The C `HostCacheModule` struct — the Rust landing integrates this into this module.


/// h:36 `#define HOST_CACHE_NAME "host_cache"`.
pub const HOST_CACHE_NAME: &str = "host_cache";

/// h:37 `#define HOST_CACHE_HELP "global LRU cache of host_tracker data about hosts"`.
pub const HOST_CACHE_HELP: &str = "global LRU cache of host_tracker data about hosts";

use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};

/// cc:332-:343 `static const Parameter host_cache_params[]` — THREE named
/// rows + the `{ nullptr, Parameter::PT_MAX, ... }` terminator (:342). Range
/// strings ride cited comments (the landed Parameter face omits the range
/// seat; memory_module.rs:128 precedent).
pub static HOST_CACHE_PARAMS: [Parameter; 4] = [
    Parameter { name: Some("dump_file"), ptype: PtType::PtString, deflt: None },   // cc:334
    Parameter { name: Some("memcap"), ptype: PtType::PtInt, deflt: Some("8388608") }, // cc:337 range "512:maxSZ"
    Parameter { name: Some("segments"), ptype: PtType::PtInt, deflt: Some("4") },  // cc:340 range "1:32"
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },                   // cc:342 sentinel
];

/// `HostCacheModule` (host_cache_module.h:25-100). The ctor is zero-arg
/// (host_cache_module.cc:395-:396 `HostCacheModule::HostCacheModule() :
/// Module(HOST_CACHE_NAME, HOST_CACHE_HELP, host_cache_params) { }` — EMPTY
/// body). The landed composition seat (base: Module, the memory_module.rs:203
/// precedent).
pub struct HostCacheModule
{
    /// the landed `Module` base (framework/module.rs:276).
    pub base: Module,
}

impl HostCacheModule
{
    /// host_cache_module.cc:395-:396 `HostCacheModule::HostCacheModule() :
    /// Module(HOST_CACHE_NAME, HOST_CACHE_HELP, host_cache_params) { }` — the
    /// params ctor face (the module.cc :65-:70 is_list=false NSDMI face; the
    /// memory_module.rs:214 precedent). EMPTY body: nothing beyond the base
    /// ctor runs.
    pub fn new() -> HostCacheModule {
        HostCacheModule {
            base: Module::new_params(HOST_CACHE_NAME, HOST_CACHE_HELP, Some(&HOST_CACHE_PARAMS), false),
        }
    }
}
