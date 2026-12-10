// memory_config.rs — Phase 1, Step 3 (row 1029).
// Ground: memory/memory_config.h 38 L / 1382 B / md5 87b02cee65906174d05b7c0cf3bc5e5d.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

/// Memory configuration structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryConfig {
    pub cap: usize,
    pub threshold: u32,
    pub interval: u32,
    pub prune_target: u32,
    pub enabled: bool,
}

impl MemoryConfig {
    pub fn new() -> Self {
        MemoryConfig {
            cap: 0,
            threshold: 0,
            interval: 1000,
            prune_target: 1048576,
            enabled: false,
        }
    }
}

impl Default for MemoryConfig {
    fn default() -> Self {
        MemoryConfig::new()
    }
}
