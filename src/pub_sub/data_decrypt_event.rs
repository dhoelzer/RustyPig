#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! `pub_sub/data_decrypt_event.h` (46 L, md5 `75ca35b6a1bf01bdde51499953f2d3b5`).
//!
//! Data decrypt event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/data_decrypt_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :28) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.

/// `DataDecryptEvent` (data_decrypt_event.h:28-43).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct DataDecryptEvent {
    m_type: u16, // StateEventType (ground :40)
}

impl DataDecryptEvent {
    /// Constructor (data_decrypt_event.h:37).
    pub fn new(ty: u16) -> Self {
        Self { m_type: ty }
    }

    /// `get_type` (data_decrypt_event.h:38).
    pub fn get_type(&self) -> u16 {
        self.m_type
    }
}

/// `StateEventType` enum (data_decrypt_event.h:30-36).
/// C++ enum `: uint16_t` — data decrypt state event types.
pub enum StateEventType {
    DATA_DECRYPT_MONITOR_EVENT = 0,
    DATA_DECRYPT_DO_NOT_DECRYPT_EVENT = 1,
    DATA_DECRYPT_BLOCK_EVENT = 2,
    DATA_DECRYPT_BLOCK_WITH_RESET_EVENT = 3,
    DATA_DECRYPT_START_EVENT = 4,
}
