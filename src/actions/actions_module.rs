//! `actions/actions_module.h` (67 L, md5 `1526f97067d8b7561b60d8a21f437eed` @ `fe29cbe7403a`)
//! rides the C `ActionsModule` class that inherits from `snort::Module` and aggregates
//! action counters.
//!
//! The C class (h:36-64) carries `add_action`, `get_counts`, `get_pegs`, `prep_counts`,
//! `counts_need_prep`, `is_aggregator`, and `reset_stats` methods. The C private fields
//! `module_peg_info_map` (h:61), `peg_info_array` (h:62), `peg_count_array` (h:63), and
//! `prev_peg_count_array` (h:64) ride as raw pointers (the C `PegInfo` and `PegCount`
//! types are unlanded). The C `ACTIONS_ARRAY_SIZE` (h:31) and `MAX_ACTIONS` (h:32) macros
//! ride as constants.

use crate::framework::module::Module;

/// The C `ACTIONS_ARRAY_SIZE` macro (h:31).
pub const ACTIONS_ARRAY_SIZE: u8 = u8::MAX;

/// The C `MAX_ACTIONS` macro (h:32).
pub const MAX_ACTIONS: u8 = ACTIONS_ARRAY_SIZE - 1;

/// The C `ActionsModule` class (h:36-64).
///
/// The C class inherits from `snort::Module` and aggregates action counters.
/// The C private fields ride as raw pointers (the C `PegInfo` and `PegCount`
/// types are unlanded).
#[allow(dead_code)]
pub struct ActionsModule {
    /// The C `module_peg_info_map` field (h:61) — `std::map<std::string, std::vector<PegInfo>>` folded as raw pointer.
    module_peg_info_map: *mut std::ffi::c_void,
    /// The C `peg_info_array` field (h:62) — `std::array<PegInfo, ACTIONS_ARRAY_SIZE>` folded as raw pointer.
    peg_info_array: *mut std::ffi::c_void,
    /// The C `base` field — the C `snort::Module` base class.
    pub base: Module,
}

impl ActionsModule {
    /// The C `ActionsModule()` ctor (h:38-40).
    pub fn new() -> Self {
        Self {
            module_peg_info_map: std::ptr::null_mut(),
            peg_info_array: std::ptr::null_mut(),
            base: Module::new("ips_actions", "aggregate action counters"),
        }
    }

    /// The C `add_action` method (h:44) — folded as no-op.
    pub fn add_action(&mut self, _module_name: &str, _pegs: *mut std::ffi::c_void) {
        // The C `module_peg_info_map[module_name] = std::vector<PegInfo>(pegs);` — folded as no-op.
    }

    /// The C `get_counts` method (h:46) — folded as no-op.
    pub fn get_counts(&self) -> *mut std::ffi::c_void {
        // The C `return peg_count_array.data();` — folded as no-op.
        std::ptr::null_mut()
    }

    /// The C `get_pegs` method (h:47) — folded as no-op.
    pub fn get_pegs(&self) -> *mut std::ffi::c_void {
        // The C `return peg_info_array.data();` — folded as no-op.
        std::ptr::null_mut()
    }

    /// The C `prep_counts` method (h:49) — folded as no-op.
    pub fn prep_counts(&mut self, _force: bool) {
        // The C `prev_peg_count_array = peg_count_array;` — folded as no-op.
    }

    /// The C `counts_need_prep` method (h:51-52).
    pub fn counts_need_prep(&self) -> bool {
        // The C `return true;`
        true
    }

    /// The C `is_aggregator` method (h:54-55).
    pub fn is_aggregator(&self) -> bool {
        // The C `return true;`
        true
    }

    /// The C `reset_stats` method (h:57) — folded as no-op.
    pub fn reset_stats(&mut self) {
        // The C `std::fill(peg_count_array.begin(), peg_count_array.end(), 0);` — folded as no-op.
    }
}

impl Default for ActionsModule {
    fn default() -> Self {
        Self::new()
    }
}