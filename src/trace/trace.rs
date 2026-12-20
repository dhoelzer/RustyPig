//! trace.h — trace facility (row 993).
//!
//! Ground: trace.h :20-:100 (101 L),
//! trace.cc :1-:195 (195 L).

use std::sync::LazyLock;

/// DEFAULT_TRACE_LOG_LEVEL (trace.h :31).
pub const DEFAULT_TRACE_LOG_LEVEL: u8 = 1;

/// TRACE_CRITICAL_LEVEL (trace.h :32).
pub const TRACE_CRITICAL_LEVEL: u8 = 2;

/// TRACE_ERROR_LEVEL (trace.h :33).
pub const TRACE_ERROR_LEVEL: u8 = 3;

/// TRACE_WARNING_LEVEL (trace.h :34).
pub const TRACE_WARNING_LEVEL: u8 = 4;

/// TRACE_INFO_LEVEL (trace.h :35).
pub const TRACE_INFO_LEVEL: u8 = 6;

/// TRACE_DEBUG_LEVEL (trace.h :36).
pub const TRACE_DEBUG_LEVEL: u8 = 7;

/// DEFAULT_TRACE_OPTION_ID (trace.h :37).
pub const DEFAULT_TRACE_OPTION_ID: u8 = 0;

/// DEFAULT_TRACE_OPTION_NAME (trace.h :38).
pub const DEFAULT_TRACE_OPTION_NAME: &str = "all";

/// TraceOptionID (trace.h :45).
pub type TraceOptionID = u8;

/// TraceLevel (trace.h :46).
pub type TraceLevel = u8;

/// TraceOption (trace.h :55-:63).
#[derive(Debug, Clone)]
pub struct TraceOption {
    pub name: String,
    pub id: TraceOptionID,
    pub help: String,
}

impl TraceOption {
    pub fn new(name: &str, id: TraceOptionID, help: &str) -> Self {
        Self {
            name: name.to_string(),
            id,
            help: help.to_string(),
        }
    }
}

/// `s_default_trace_options` (trace.cc:33-38) — ONE real row (`"all"`, id 0,
/// "default trace options"). The C table's trailing null-name sentinel is
/// expressed by the ctor walk terminating on an empty name, so no sentinel row
/// is needed here.
static S_DEFAULT_TRACE_OPTIONS: LazyLock<Vec<TraceOption>> = LazyLock::new(|| {
    vec![TraceOption::new(DEFAULT_TRACE_OPTION_NAME, DEFAULT_TRACE_OPTION_ID, "default trace options")]
});

/// `Trace::get_trace_options` (trace.cc:72-76) — `(options and options->name)
/// ? options : s_default_trace_options`. A `None` table (ground `nullptr`) or a
/// table whose first name is empty (ground's null-name sentinel) falls back to
/// the default.
pub fn resolve_trace_options<'a>(module_options: Option<&'a [TraceOption]>) -> &'a [TraceOption] {
    match module_options {
        Some(opts) if opts.first().map(|o| !o.name.is_empty()).unwrap_or(false) => opts,
        _ => S_DEFAULT_TRACE_OPTIONS.as_slice(),
    }
}

/// Trace (trace.h :65-:97).
///
/// DEVIATION (CITED-DEV): ground's `Trace` has exactly three members
/// (`mod_name`, `option_levels`, `option_names`, trace.h:93-95) and `set()`
/// re-resolves the options table from the `Module*` it is handed (trace.cc:55).
/// Rust has no `Module*` vtable handle here, so the option ids are cached at
/// construction (`option_ids`) — behaviorally identical: `set()` still indexes
/// `option_levels[option_id]` exactly as ground does.
#[derive(Debug)]
pub struct Trace {
    mod_name: String,
    option_levels: Vec<TraceLevel>,
    option_names: Vec<String>,
    option_ids: Vec<TraceOptionID>, // DEVIATION: cached ids (ground re-derives via mod)
}

impl Trace {
    /// Create a new Trace (trace.cc:40-51). Ground: `mod_name(mod->get_name())`,
    /// walks `get_trace_options(mod)` collecting names until the null-name
    /// sentinel, then `option_levels.resize(options_size, 0)`.
    ///
    /// `module_options` is what `Module::get_trace_options()` returns: `None`
    /// == ground `nullptr`; a table whose first name is empty == ground's
    /// null-name sentinel; both fall back to `S_DEFAULT_TRACE_OPTIONS`
    /// (trace.cc:72-76).
    pub fn new(module_name: &str, module_options: Option<&[TraceOption]>) -> Self {
        let options = resolve_trace_options(module_options);
        let mut option_names: Vec<String> = Vec::new();
        let mut option_ids: Vec<TraceOptionID> = Vec::new();
        for opt in options {
            if opt.name.is_empty() {
                break; // ground: while ( options->name )
            }
            option_names.push(opt.name.clone());
            option_ids.push(opt.id);
        }
        let option_levels = vec![0; option_names.len()]; // ground resize(options_size, 0)
        Self {
            mod_name: module_name.to_string(),
            option_levels,
            option_names,
            option_ids,
        }
    }

    /// Set option (trace.cc:53-68). Ground: for each `index <
    /// option_levels.size()`, if `option_name == option_name(index)`, set
    /// `option_levels[options[index].id] = trace_level` and return true; else
    /// false. Rust caches the ids (struct deviation) so no `Module*` is needed.
    pub fn set(&mut self, option_name: &str, option_level: u8) -> bool {
        let size = self.option_levels.len();
        for index in 0..size {
            if option_name == self.option_names[index] {
                let option_id = self.option_ids[index] as usize;
                if option_id < size {
                    self.option_levels[option_id] = option_level;
                }
                return true;
            }
        }
        false
    }

    /// Set module trace (trace.cc:77-82). Ground: `mod =
    /// PluginManager::get_module(mod_name); mod->set_trace(this)`. Rust has no
    /// vtable handle from the `*mut c_void` module pointer and ground has ZERO
    /// runtime callers of this face, so it rides as a documented no-op seam.
    pub fn set_module_trace(&self) {
        // CITED-DEV no-op seam — see doc.
    }

    /// Clear (trace.cc:83). Ground `std::fill(option_levels, 0)` zeroes the
    /// levels ONLY; `option_names`/`option_ids` are kept (the previous Rust
    /// body over-cleared both vectors).
    pub fn clear(&mut self) {
        for level in self.option_levels.iter_mut() {
            *level = 0;
        }
    }

    /// Module name (trace.h :75-:76).
    pub fn module_name(&self) -> &str {
        &self.mod_name
    }

    /// Option name (trace.h :78-:82).
    pub fn option_name(&self, index: usize) -> Option<&str> {
        self.option_names.get(index).map(|s| s.as_str())
    }

    /// Enabled (trace.h :84-:88).
    pub fn enabled(&self, trace_option_id: TraceOptionID, log_level: TraceLevel) -> bool {
        self.option_levels
            .get(trace_option_id as usize)
            .map(|&level| level >= log_level)
            .unwrap_or(false)
    }
}
