// flow - ported from flow/flow.h (637 L) - STUB
// Original: 637 lines, md5: 765663d466f59ac9af76344d4ba1de9b @ fe29cbe7403a
//
// Flow represents a network connection (TCP, UDP, ICMP, etc.).
// This is a STUB - the full Flow implementation is complex and not yet ported.
//
// Deviations (documented):
// - This is a minimal stub to satisfy dependencies.
// - Full Flow implementation deferred to future work.

/// Flow - ground: flow/flow.h (class Flow)
/// Rust: STUB - minimal struct to satisfy dependencies.
pub struct Flow {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl Flow {
    /// Create a new Flow (stub)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for Flow {
    fn default() -> Self {
        Self::new()
    }
}
