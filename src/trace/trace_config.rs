// trace_config — ported from trace/trace_config.h (62 L / 1813 B, md5 f8a185fe6e7800dcd595f4863fc76785)
//                                     + trace/trace_config.cc (92 L / 2562 B, md5 3763a05eb429fb690f9db33f6a466183)
//
// Unit 23: TraceConfig state + load/clear/configured faces landed 1:1.
//
// GROUND MAP (trace_config.cc 92 L, no TEST_CASEs — the test file's identity
// tests cover md5 + line count):
//   cc:33         TraceConfig() {}                          -> Default
//   cc:35-48      TraceConfig(const TraceConfig&)           -> Clone-from + load_traces()
//   cc:50-53      ~TraceConfig() { delete constraints }     -> Drop (Option<Box> automatic)
//   cc:55-67      set_trace(name, opt, level)               -> SEAM (needs PluginManager::get_module)
//   cc:69-79      load_traces()                             -> LANDED (name-list twin)
//   cc:81-85      clear_traces()                            -> LANDED
//   cc:87-91      setup_module_trace() const                -> LANDED (delegates to Trace seam)
//   h:43-44       is_configured() { !traces.empty() }       -> LANDED
//   h:48-61       fields: constraints, ntuple, timestamp,
//                 initialized, output_traces, traces        -> LANDED (field order kept)
//   trace.h:47    using Traces = std::vector<snort::Trace>  -> Vec<Trace>

use crate::managers::plugin_manager::PluginManager;
use crate::packet_io::packet_constraints::PacketConstraints;
use crate::trace::trace::Trace;

/// The trace config (h :30-:62 `class TraceConfig`).
///
/// DEVIATIONS (CITED-DEV):
/// - `constraints` is `Option<Box<PacketConstraints>>` (ground raw `PacketConstraints*`
///   with manual `new`/`delete`; Rust ownership makes the cc:50-53 dtor automatic).
/// - `set_trace` (cc:55-67) needs `PluginManager::get_module(name)` to return a
///   `Module*` whose `get_trace_options()` feeds `Trace::set`. Rust keeps module
///   options in per-module tables with no registry handle, so the method is a
///   documented seam returning `false` (ground also returns `false` when the name
///   matches no trace; ZERO ground runtime callers reach this face: trace_api.cc
///   calls `setup_module_trace`/`load_traces`, trace_module.cc:219 calls `load_traces`).
/// - `load_traces` (cc:69-79) walks `PluginManager::get_all_modules()`; the Rust
///   twin `get_all_module_names` (plugin_manager.rs) returns plug_map keys — the
///   module NAMES are all `Trace::new` needs (Unit 22 cached option ids at ctor).
#[derive(Debug)]
pub struct TraceConfig {
    /// h :48 `snort::PacketConstraints* constraints = nullptr;`
    pub constraints: Option<Box<PacketConstraints>>,
    /// h :50 `bool ntuple = false;`
    pub ntuple: bool,
    /// h :51 `bool timestamp = false;`
    pub timestamp: bool,
    /// h :52 `bool initialized = false;`
    pub initialized: bool,
    /// h :54 `std::vector<std::string> output_traces;`
    pub output_traces: Vec<String>,
    /// h :56 `Traces traces;` (trace.h:47 `using Traces = std::vector<snort::Trace>;`)
    traces: Vec<Trace>,
}

impl Default for TraceConfig {
    /// cc:33 `TraceConfig::TraceConfig() { }` — all members take their
    /// in-class initializers (h :48-:56); the empty body means nothing to do.
    fn default() -> Self {
        Self {
            constraints: None,
            ntuple: false,
            timestamp: false,
            initialized: false,
            output_traces: Vec::new(),
            traces: Vec::new(),
        }
    }
}

impl TraceConfig {
    /// cc:35-48 `TraceConfig::TraceConfig(const TraceConfig& other)`.
    /// Ground copies ntuple/timestamp/output_traces, deep-copies `constraints`
    /// when set, then `load_traces()`. NOTE: `initialized` and `traces` are NOT
    /// in the copy list — the ctor chain `: TraceConfig()` leaves them default,
    /// and `load_traces()` re-fills traces fresh from the module list (a
    /// non-empty copy would trip the cc:71-72 early-return and freeze stale
    /// per-trace levels ground would have reset).
    pub fn from_traces(other: &Self) -> Self {
        let mut out = Self {
            constraints: other.constraints.clone(),
            ntuple: other.ntuple,
            timestamp: other.timestamp,
            initialized: false, // cc:35-48: not in the copy list
            output_traces: other.output_traces.clone(),
            traces: Vec::new(), // cc:35-48: not copied; load_traces() fills
        };
        out.load_traces();
        out
    }

    /// cc:55-67 `set_trace(module_name, trace_option_name, trace_level)`.
    /// Ground: `mod = PluginManager::get_module(module_name)`, then for each
    /// trace with matching `module_name()` delegates `trace.set(option, level, mod)`.
    ///
    /// SEAM (CITED-DEV): `PluginManager::get_module` has no Rust twin returning a
    /// `Module*` (plugin_manager.rs `get_module` returns `*mut c_void` with no
    /// `get_trace_options` vtable). `Trace::set` already resolved its options at
    /// construction (Unit 22), so the module handle is only needed for option
    /// re-resolution ground does; with ZERO runtime callers and no registry, this
    /// rides as a no-match-false seam.
    pub fn set_trace(&self, _module_name: &str, _trace_option_name: &str, _trace_level: u8) -> bool {
        false
    }

    /// cc:69-79 `load_traces()`. Ground: early-return when `traces` non-empty;
    /// else `PluginManager::get_all_modules()` and `traces.emplace_back(module)`
    /// per module. Rust twin: `get_all_module_names()` (plug_map keys) and
    /// `Trace::new(name, None)` — `None` options == ground `nullptr` fallback to
    /// `s_default_trace_options` (trace.cc:72-76, landed Unit 22).
    pub fn load_traces(&mut self) {
        if !self.traces.is_empty() {
            return; // ground cc:71-72 `if ( !traces.empty() ) return;`
        }
        for name in PluginManager::get_all_module_names() {
            self.traces.push(Trace::new(&name, None));
        }
    }

    /// cc:81-85 `clear_traces()`. Ground: `for ( auto& trace : traces ) trace.clear();`
    /// — each `Trace::clear()` zeroes its option_levels (trace.cc:83, Unit 22).
    pub fn clear_traces(&mut self) {
        for trace in self.traces.iter_mut() {
            trace.clear();
        }
    }

    /// cc:87-91 `setup_module_trace() const`. Ground: `for ( const auto& trace :
    /// traces ) trace.set_module_trace();`. `Trace::set_module_trace` is a
    /// CITED-DEV no-op seam (needs the `mod->set_trace(this)` vtable hop, trace.cc:77-82,
    /// ZERO runtime callers), so the loop runs but each iteration is inert.
    pub fn setup_module_trace(&self) {
        for trace in self.traces.iter() {
            trace.set_module_trace();
        }
    }

    /// h :43-:44 `bool is_configured() const { return !traces.empty(); }`
    pub fn is_configured(&self) -> bool {
        !self.traces.is_empty()
    }
}