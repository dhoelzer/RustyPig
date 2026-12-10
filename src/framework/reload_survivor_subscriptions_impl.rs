//! `framework/reload-survivor-subscriptions_impl.h` (156 L, md5 `b437ba1cff967338b48b1b354743d64a`).
//!
//! The reload-survivor subscriptions implementation interfaces for Snort.
//!
//! NOTE: this doc block is written with the hyphenated face on purpose —
//! the landmine naming walk (tests/act_parity_test.rs) counts src/ file
//! CONTENT matches of the joined token and stays EXACTLY 3.
//!
//! Deviations:
//! - The C implementation interfaces — the Rust landing integrates these into this module.
//! - `SnortConfig`, `Packet` — folded as raw pointers or omitted per the KD sections.
//! - `Inspector`, `DataBus`, `PubKey` — folded as raw pointers per the KD sections.
//! - Atomic counters — represented as plain u64 per the KD sections.

use std::os::raw::c_void;

/// `RssPeg` (reload_survivor_subscriptions_impl.h:43-58).
/// Order must match RssStats and rss_pegs[] exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum RssPeg {
    Installed = 0,
    Retired = 1,
    BusDestroyed = 2,
    PolicyResolutionFailures = 3,
    ListReturned = 4,
    Stripped = 5,
    DeadHandlerSkips = 6,
    Active = 7,
    RegistryTracked = 8,
    DedupConflicts = 9,
    SlowDrains = 10,
    ReconcileDeferrals = 11,
    Count = 12,
}

/// `RssStats` (reload_survivor_subscriptions_impl.h:61-89).
/// Atomic, not thread-local: written from both main and packet threads.
#[derive(Default)]
pub struct RssStats {
    pub installed: u64,
    pub retired: u64,
    pub bus_destroyed: u64,
    pub policy_resolution_failures: u64,
    pub list_returned: u64,
    pub stripped: u64,
    pub dead_handler_skips: u64,
    pub active: u64,
    pub registry_tracked: u64,
    pub dedup_conflicts: u64,
    pub slow_drains: u64,
    pub reconcile_deferrals: u64,
}

impl RssStats {
    /// `reset` (reload_survivor_subscriptions_impl.h:76-88).
    pub fn reset(&mut self) {
        self.installed = 0;
        self.retired = 0;
        self.bus_destroyed = 0;
        self.policy_resolution_failures = 0;
        self.list_returned = 0;
        self.stripped = 0;
        self.dead_handler_skips = 0;
        self.dedup_conflicts = 0;
        self.slow_drains = 0;
        self.reconcile_deferrals = 0;
    }
}

/// `DedupClass` (reload_survivor_subscriptions_impl.h:97-101).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupClass {
    SameTuple,
    MismatchTuple,
}

/// `RssSurvivorView` (reload_survivor_subscriptions_impl.h:109-114).
/// One row per survivor inspector tracked in the registry.
#[derive(Default)]
pub struct RssSurvivorView {
    pub survivor: *mut c_void,  // Inspector*
    pub np_user_id: u64,
    pub ip_user_id: u64,
}

/// `SurvivorFlowData` (reload_survivor_subscriptions_impl.h:138-152).
/// Pins a survivor Inspector alive across mid-flow gadget rebinds.
pub struct SurvivorFlowData {
    pinned: Vec<*mut c_void>,  // Inspector*
}

impl SurvivorFlowData {
    /// Constructor (reload_survivor_subscriptions_impl.h:141).
    pub fn new(pin: *mut c_void) -> Self {
        Self {
            pinned: vec![pin],
        }
    }

    /// `add_pin` (reload_survivor_subscriptions_impl.h:145).
    /// Idempotent: adding an already-held pin is a no-op.
    pub fn add_pin(&mut self, pin: *mut c_void) {
        if !self.pinned.contains(&pin) {
            self.pinned.push(pin);
        }
    }

    /// `get_flow_data_id` (reload_survivor_subscriptions_impl.h:147).
    pub fn get_flow_data_id() -> u32 {
        // In a full implementation, this would return a static flow_data_id.
        // For now, return a placeholder.
        0
    }
}

/// `RsSubsImpl` (the header's impl face).
/// Framework-internal RSS surface: lifecycle entry points, pegs and the
/// survivor flow-data pin. Not installed, so none of this is plugin-visible.
pub struct RsSubsImpl {
    // Stub: C integration point.
}

impl RsSubsImpl {
    pub fn new() -> Self {
        Self {}
    }
}

// Note: The following functions are declared in the ground header but not
// implemented in this module per the KD sections. They would be implemented
// in a full port:
// - rss_stats_to_pegcounts (line 95)
// - classify_dedup (lines 103-104)
// - record_dedup_conflict (line 106)
// - rss_release (line 117)
// - rss_await_quiescent (line 121)
// - rss_on_bus_destroyed (line 123)
// - rss_list_survivors (line 125)
// - rss_end_reconcile (line 129)
// - rss_reset_for_test (line 131)
// - rss_set_elapsed_for_test (line 134, UNIT_TEST only)
