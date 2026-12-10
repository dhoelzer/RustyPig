// memory_cap.rs — Phase 1, Step 5 (row 1031).
// Ground: memory/memory_cap.h 103 L / 3047 B / md5 bbcfbbce7aeddf9ba6efa60fba765b49.

#![allow(dead_code)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// struct MemoryConfig; // landed in memory_config.rs
// class ControlConn; // un-landed
// struct HeapInterface; // landed in heap_interface.rs

/// Memory statistics (20 PegCount fields).
#[derive(Debug, Clone, Default)]
pub struct MemoryCounts {
    pub start_up_use: u64,
    pub cur_in_use: u64,
    pub max_in_use: u64,
    pub epochs: u64,
    pub allocated: u64,
    pub deallocated: u64,
    pub reap_cycles: u64,
    pub reap_attempts: u64,
    pub reap_failures: u64,
    pub reap_aborts: u64,
    pub reap_decrease: u64,
    pub reap_increase: u64,
    // reporting only
    pub app_all: u64,
    pub active: u64,
    pub resident: u64,
    pub retained: u64,
    // shim stats
    pub dpf_n_added: u64,
    pub dpf_n_freed: u64,
    pub dpf_n_overwrites: u64,
    pub dpf_n_bytes_buffered: u64,
}

/// Prune handler function pointer type.
pub type PruneHandler = fn() -> bool;

/// Memory cap static class (all static methods).
pub struct MemoryCap;

impl MemoryCap {
    // main thread
    pub fn init(_num_threads: u32) {
        // Stub for now
    }

    pub fn term() {
        // Stub for now
    }

    // main thread - in configure
    pub fn set_heap_interface(_hi: *mut c_void) {
        // Stub for now
    }

    pub fn set_pruner(_handler: PruneHandler) {
        // Stub for now
    }

    // main thread - after configure
    pub fn start(_config: &MemoryConfig, _handler: PruneHandler) {
        // Stub for now
    }

    pub fn stop() {
        // Stub for now
    }

    pub fn print(_verbose: bool, _initial_report: bool) {
        // Stub for now
    }

    // packet threads
    pub fn thread_init() {
        // Stub for now
    }

    pub fn thread_term() {
        // Stub for now
    }

    pub fn free_space() {
        // Stub for now
    }

    pub fn reset_thread_stats() {
        // Stub for now
    }

    // main and packet threads
    pub fn get_mem_stats() -> MemoryCounts {
        // Stub for now — would return the thread-local stats
        MemoryCounts::default()
    }

    pub fn get_global_stats() -> MemoryCounts {
        // Stub for now — would return the global stats
        MemoryCounts::default()
    }

    pub fn update_global_stats(_dump_stats: bool) {
        // Stub for now
    }

    pub fn refresh_stats() {
        // Stub for now
    }

    pub fn dump_mem_stats(_cc: *mut c_void) {
        // Stub for now
    }

    pub fn heap_profile_config(_enable: bool, _sample_rate: u64) {
        // Stub for now
    }

    pub fn dump_heap_profile(_cc: *mut c_void) {
        // Stub for now
    }

    pub fn show_heap_profile_config(_cc: *mut c_void) {
        // Stub for now
    }

    // REG_TEST || UNIT_TEST block not landed (test-only)
}

/// Convenience alias for the memory config (imported from memory_config module).
pub use crate::memory::memory_config::MemoryConfig;
