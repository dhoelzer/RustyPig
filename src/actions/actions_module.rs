//! `actions/actions_module.h` (67 L, md5 `1526f97067d8b7561b60d8a21f437eed` @ `fe29cbe7403a`)
//! rides the C `ActionsModule` class that inherits from `snort::Module` and aggregates
//! action counters.
//!
//! The C class (h:36-64) carries `add_action`, `get_counts`, `get_pegs`, `prep_counts`,
//! `counts_need_prep`, `is_aggregator`, and `reset_stats` methods. The C private fields
//! `module_peg_info_map` (h:61), `peg_info_array` (h:62), `peg_count_array` (h:63), and
//! `prev_peg_count_array` (h:64) ride as Rust vectors. The C `ACTIONS_ARRAY_SIZE` (h:31)
//! and `MAX_ACTIONS` (h:32) macros ride as constants.

use std::collections::BTreeMap;
use crate::framework::module::Module;
use crate::framework::counts::{CountType, PegCount, PegInfo};

/// The C `ACTIONS_ARRAY_SIZE` macro (h:31).
pub const ACTIONS_ARRAY_SIZE: u8 = u8::MAX;

/// The C `MAX_ACTIONS` macro (h:32).
pub const MAX_ACTIONS: u8 = ACTIONS_ARRAY_SIZE - 1;

/// The C `end_peg` sentinel (actions_module.cc:34-37).
pub static END_PEG: PegInfo = PegInfo { peg_type: CountType::End, name: "", help: "" };

/// The C `ActionsModule` class (h:36-64).
///
/// The C class inherits from `snort::Module` and aggregates action counters.
/// The C private fields ride as Rust vectors and BTreeMap.
pub struct ActionsModule {
    /// The C `module_peg_info_map` field (h:61) — `std::map<std::string, std::vector<PegInfo>>`.
    /// BTreeMap provides alphabetical ordering (C `std::map` default).
    module_peg_info_map: BTreeMap<String, Vec<PegInfo>>,
    /// The C `peg_info_array` field (h:62) — `std::array<PegInfo, ACTIONS_ARRAY_SIZE>`.
    peg_info_array: Vec<PegInfo>,
    /// The C `peg_count_array` field (h:63) — `THREAD_LOCAL std::array<PegCount, ACTIONS_ARRAY_SIZE>`.
    peg_count_array: Vec<PegCount>,
    /// The C `prev_peg_count_array` field (h:64) — `THREAD_LOCAL std::array<PegCount, ACTIONS_ARRAY_SIZE>`.
    prev_peg_count_array: Vec<PegCount>,
    /// The C `base` field — the C `snort::Module` base class.
    pub base: Module,
}

impl ActionsModule {
    /// The C `ActionsModule()` ctor (h:38-40).
    pub fn new() -> Self {
        Self {
            module_peg_info_map: BTreeMap::new(),
            peg_info_array: vec![END_PEG; ACTIONS_ARRAY_SIZE as usize],
            peg_count_array: vec![0; ACTIONS_ARRAY_SIZE as usize],
            prev_peg_count_array: vec![0; ACTIONS_ARRAY_SIZE as usize],
            base: Module::new("ips_actions", "aggregate action counters"),
        }
    }

    /// The C `add_action` method (actions_module.cc:42-73).
    /// Aggregates pegs from a module into the global peg_info_array.
    pub fn add_action(&mut self, module_name: &str, pegs: &[PegInfo]) {
        // C :44-46: aggregate_pegs = pegs until CountType::END
        let aggregated_pegs: Vec<PegInfo> = pegs
            .iter()
            .take_while(|p| p.peg_type != CountType::End)
            .cloned()
            .collect();

        // C :48: module_peg_info_map.emplace(module_name, aggregated_pegs)
        self.module_peg_info_map.insert(module_name.to_string(), aggregated_pegs);

        // C :51: std::fill(peg_info_array.begin(), peg_info_array.end(), end_peg[0])
        for peg in self.peg_info_array.iter_mut() {
            *peg = END_PEG;
        }

        // C :54-69: Go through the module names alphabetically and add their pegs.
        let mut i = 0usize;
        for (_module_name, peg_info_vec) in self.module_peg_info_map.iter() {
            for peg_info in peg_info_vec {
                if i < self.peg_info_array.len() {
                    self.peg_info_array[i] = peg_info.clone();
                    i += 1;
                } else {
                    // C :63-67: assert(i < MAX_ACTIONS); if (i >= MAX_ACTIONS) { WarningMessage(...); return; }
                    // Rust: silently ignore (no WarningMessage ported)
                    return;
                }
            }
        }

        // C :72: peg_info_array[i] = end_peg[0]
        if i < self.peg_info_array.len() {
            self.peg_info_array[i] = END_PEG;
        }
    }

    /// The C `prep_counts` method (actions_module.cc:75-113).
    /// Computes deltas between current and previous peg counts.
    /// Note: This is a simplified version that doesn't call PluginManager::get_module.
    /// The full implementation would need access to the actual module counts.
    pub fn prep_counts(&mut self, _dump_stats: bool) {
        // C :77-112: iterate module_peg_info_map, get module pegs/counts, compute deltas
        // For now, this is a no-op stub that would need PluginManager integration
    }

    /// The C `get_counts` method (actions_module.cc:115-118).
    pub fn get_counts(&self) -> &[PegCount] {
        &self.peg_count_array
    }

    /// The C `get_pegs` method (actions_module.cc:120-123).
    pub fn get_pegs(&self) -> &[PegInfo] {
        &self.peg_info_array
    }

    /// The C `counts_need_prep` method (h:51-52).
    pub fn counts_need_prep(&self) -> bool {
        // C `return true;`
        true
    }

    /// The C `is_aggregator` method (h:54-55).
    pub fn is_aggregator(&self) -> bool {
        // C `return true;`
        true
    }

    /// The C `reset_stats` method (actions_module.cc:125-131).
    pub fn reset_stats(&mut self) {
        // C :127-128: std::fill(peg_count_array.begin(), peg_count_array.end(), 0);
        //              std::fill(prev_peg_count_array.begin(), prev_peg_count_array.end(), 0);
        for count in self.peg_count_array.iter_mut() {
            *count = 0;
        }
        for count in self.prev_peg_count_array.iter_mut() {
            *count = 0;
        }
        // C :130: Module::reset_stats();
        // Note: Module::reset_stats not ported; no-op
    }
}

impl Default for ActionsModule {
    fn default() -> Self {
        Self::new()
    }
}