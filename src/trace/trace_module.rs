//! `trace/trace_module.h` (59 L, md5 `f6e246584f7a88b245543c359a40448e`).
//!
//! Trace module — Phase 2 unit 18 (the dependent-module wave): the
//! `TraceModule` ctor face + registration leg. Ground:
//! `/opt/data/snort3-src/src/trace/trace_module.{h,cc}`.
//!
//! Ground ctor (trace_module.cc:122):
//! ```text
//! TraceModule::TraceModule() : Module(s_name, trace_help) { }
//! ```
//! The TWO-ARG Module ctor — NO params table at construction. The C face
//! builds `trace_params` DYNAMICALLY in `init()` (generate_params(),
//! cc:128-131) from the module list, so the landed ctor carries NO params
//! (the params seat stays None until init runs; the init() face rides the
//! caller-threaded seam — the sfdaq_module.rs precedent).
//!
//! Names (trace_module.cc:67-68):
//! ```text
//! #define trace_help "configure trace log messages"
//! #define s_name "trace"
//! ```
//!
//! Deviations:
//! - The C `~TraceModule` dtor (`delete trace_parser`, cc:124-127) rides
//!   Drop — the trace_parser face is the existing landed trace_parser.rs.
//! - The C `generate_params()` dynamic table build (cc:157-180) is NOT
//!   landed (it reads the live module list; the ctor face is the
//!   registration unit).
//! - The C `get_usage()` override (trace_module.h GLOBAL, module.h:216
//!   ordinal 0) rides the module-owned C_USAGE_GLOBAL const (the
//!   codec_module.rs:273 precedent).

use crate::framework::module::Module;

/// trace_module.cc:68 `#define s_name "trace"` — the registration id
/// (modules.cc:2419 `PluginManager::add_module(new TraceModule)`).
pub const S_NAME: &str = "trace";

/// trace_module.cc:67 `#define trace_help "configure trace log messages"`.
pub const TRACE_HELP: &str = "configure trace log messages";

/// module.h:216 `enum Usage { GLOBAL, CONTEXT, INSPECT, DETECT }` ordinal 0
/// (the codec_module.rs:273 module-owned-const precedent).
pub const C_USAGE_GLOBAL: u32 = 0;

/// `TraceModule` (trace_module.h:28-55).
/// The C class extends snort::Module with the TWO-ARG ctor face (cc:122);
/// the Rust twin rides the composition seat (the memory_module.rs:203
/// precedent).
pub struct TraceModule {
    pub base: Module,
}

impl TraceModule {
    /// cc:122 `TraceModule::TraceModule() : Module(s_name, trace_help) { }`
    /// — the TWO-ARG Module ctor (framework/module.rs:309 face). EMPTY body.
    pub fn new() -> TraceModule {
        TraceModule {
            base: Module::new(S_NAME, TRACE_HELP),
        }
    }

    /// trace_module.h GLOBAL usage (module.h:216 ordinal 0).
    pub fn get_usage() -> u32 {
        C_USAGE_GLOBAL
    }
}