//! `framework/inspector.h` (289 L, md5 `df586e2ad090ab1bee96e7efdce26508`).
//!
//! The inspector interfaces for Snort (the workhorse between decoding and detection).
//! Ground: `/opt/data/snort3-src/src/framework/inspector.h`.
//!
//! Deviations:
//! - The C `InspectionPolicy`, `NetworkPolicy`, `InspectionBuffer` classes — the Rust landing integrates these into this module.
//! - `Session`, `DataHandler`, `SnortConfig`, `Packet`, `PubKey`, and subscription interfaces — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `InspectionBuffer` (inspector.h:51-...).
pub struct InspectionBuffer {
    pub buf: *mut c_void,
}

impl InspectionBuffer {
    pub fn new() -> Self {
        Self { buf: std::ptr::null_mut() }
    }
}

/// `InspectionPolicy` (inspector.h:...).
pub struct InspectionPolicy {
    // Stub: C integration point.
}

/// `NetworkPolicy` (inspector.h:...).
pub struct NetworkPolicy {
    // Stub: C integration point.
}
