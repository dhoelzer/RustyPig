//! `flow/deferred_trust.h` (90 L, md5 `e65076b86023775a6120ecaa743d49a7`).
//!
//! The deferred trust interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/deferred_trust.h`.
//!
//! Deviations:
//! - The C `DeferredTrust` class — the Rust landing integrates this into this module.
//! - `snort::Active`, `snort::Flow`, `snort::Packet` — folded as raw pointers or omitted per the KD sections.
//! - The C `DeferredTrustState` enum — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `DeferredTrustState` (deferred_trust.h:55-60).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeferredTrustState {
    #[default]
    Off = 0,
    On = 1,
    Deferring = 2,
    DoTrust = 3,
}

/// `DeferredTrust` (deferred_trust.h:62-86).
#[derive(Default)]
pub struct DeferredTrust {
    pub deferred_trust_modules: Vec<u32>,
    pub deferred_trust: DeferredTrustState,
}

impl DeferredTrust {
    /// `set_deferred_trust` (deferred_trust.h:64).
    pub fn set_deferred_trust(&mut self, _module_id: u32, _on: bool) {
        // Stub: C integration point.
    }

    /// `is_active` (deferred_trust.h:65-66).
    pub fn is_active(&self) -> bool {
        matches!(self.deferred_trust, DeferredTrustState::On | DeferredTrustState::Deferring)
    }

    /// `try_trust` (deferred_trust.h:67-71).
    pub fn try_trust(&mut self) -> bool {
        if self.deferred_trust == DeferredTrustState::On {
            self.deferred_trust = DeferredTrustState::Deferring;
        }
        self.deferred_trust != DeferredTrustState::Deferring
    }

    /// `is_deferred` (deferred_trust.h:72-73).
    pub fn is_deferred(&self) -> bool {
        self.deferred_trust == DeferredTrustState::Deferring
    }

    /// `clear` (deferred_trust.h:74-77).
    pub fn clear(&mut self) {
        self.deferred_trust = DeferredTrustState::Off;
        self.deferred_trust_modules.clear();
    }

    /// `finalize` (deferred_trust.h:78).
    ///
    /// # Safety
    /// Caller must ensure `active` is a valid pointer or null.
    pub unsafe fn finalize(&mut self, _active: &mut c_void) {
        // Stub: C integration point.
    }
}
