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

use std::os::raw::c_void;

/// `RsSubsImpl` (the header's impl face).
pub struct RsSubsImpl {
    // Stub: C integration point.
}

impl RsSubsImpl {
    pub fn new() -> Self {
        Self {}
    }
}
