//! `flow/flow_stash.h` (182 L, md5 `0bde2734de39b1c017df836f4046f7a4`).
//!
//! The flow stash interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/flow_stash.h`.
//!
//! Deviations:
//! - The C `FlowStash` class — the Rust landing integrates this into this module.
//! - `StashItem`, `StashGenericObject`, `StashItemType` — the Rust landing integrates these into this module.
//! - `Flow`, `SnortConfig` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `StashItemType` (flow_stash.h:50-60).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum StashItemType {
    #[default]
    Int32 = 0,
    Int64 = 1,
    Float = 2,
    Double = 3,
    Bool = 4,
    SfIp = 5,
    Ptr = 6,
}

/// `StashItem` (flow_stash.h:62-80).
/// A generic store for shared flow data.
#[derive(Default)]
pub struct StashItem {
    pub item_type: StashItemType,
    pub value: *mut c_void,  // Type-erased pointer to the actual data
}

/// `FlowStash` (flow_stash.h:82-182).
/// A generic store for shared flow data.
#[derive(Default)]
pub struct FlowStash {
    pub items: Vec<StashItem>,  // List of stashed items
}

impl FlowStash {
    /// `add_item` (flow_stash.h:90-100).
    ///
    /// # Safety
    /// Caller must ensure `value` is a valid pointer or null.
    pub unsafe fn add_item(&mut self, _item_type: StashItemType, _value: &c_void) {
        // Stub: C integration point.
    }

    /// `get_item` (flow_stash.h:105-115).
    ///
    /// # Safety
    /// Caller must ensure the stash is properly initialized.
    pub unsafe fn get_item(&self, _item_type: StashItemType) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `clear` (flow_stash.h:120-130).
    pub fn clear(&mut self) {
        self.items.clear();
    }
}
