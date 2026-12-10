// deferred_trust — ported from flow/deferred_trust.h (90 L / 3563 B, md5 e65076b86023775a6120ecaa743d49a7)
//                                                    + flow/deferred_trust.cc (76 L / 2731 B, md5 ca2ad647a9728ab69be8e58799b738ca)
//
// FACES LANDED (row 958):
//   DeferredTrustState enum (h :55-:60 — the deferred trust state)
//     Off, On, Deferring, DoTrust
//   DeferredTrust struct (h :62-:86 — the deferred trust class)
//     set_deferred_trust(module_id, on) (h :64; cc :25-:53)
//     is_active() (h :65-:66)
//     try_trust() (h :67-:71)
//     is_deferred() (h :72-:73)
//     clear() (h :74-:77)
//     finalize(active) (h :78; cc :55-:76)
//
// DEVIATIONS (row 958):
//   - Active (h :33; cc :25-:53, :55-:76) not landed — the C face has Active references; the Rust face
//     uses *mut c_void placeholders.
//   - The C face uses forward_list<u32> for deferred_trust_modules; the Rust face uses Vec<u32>.

/// The deferred trust state (h :55-:60 `enum class DeferredTrustState`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeferredTrustState {
    #[default]
    Off = 0,
    On = 1,
    Deferring = 2,
    DoTrust = 3,
}

/// The deferred trust class (h :62-:86 `class DeferredTrust`)
/// cc :25-:76 — the implementation
/// This class is used to delay session trust. A module calls set_deferred_trust with the on parameter
/// true to begin deferring, or false to stop deferring. When all modules have stopped deferring, the
/// state is checked and the session is trusted if appropriate.
#[derive(Default)]
pub struct DeferredTrust {
    pub deferred_trust_modules: Vec<u32>,
    pub deferred_trust: DeferredTrustState,
}

impl DeferredTrust {
    /// Set deferred trust (h :64 `void set_deferred_trust(unsigned module_id, bool on);`)
    /// cc :25-:53 — the set_deferred_trust implementation
    pub fn set_deferred_trust(&mut self, module_id: u32, on: bool) {
        if on {
            if self.deferred_trust_modules.is_empty() {
                if self.deferred_trust == DeferredTrustState::DoTrust {
                    self.deferred_trust = DeferredTrustState::Deferring;
                } else {
                    self.deferred_trust = DeferredTrustState::On;
                }
            }
            if !self.deferred_trust_modules.contains(&module_id) {
                self.deferred_trust_modules.push(module_id);
            }
        } else if !self.deferred_trust_modules.is_empty() {
            self.deferred_trust_modules.retain(|&id| id != module_id);
            if self.deferred_trust_modules.is_empty() {
                if self.deferred_trust == DeferredTrustState::Deferring {
                    self.deferred_trust = DeferredTrustState::DoTrust;
                } else {
                    self.deferred_trust = DeferredTrustState::Off;
                }
            }
        }
    }

    /// Is active (h :65-:66 `bool is_active() const`)
    pub fn is_active(&self) -> bool {
        matches!(self.deferred_trust, DeferredTrustState::On | DeferredTrustState::Deferring)
    }

    /// Try trust (h :67-:71 `bool try_trust()`)
    pub fn try_trust(&mut self) -> bool {
        if self.deferred_trust == DeferredTrustState::On {
            self.deferred_trust = DeferredTrustState::Deferring;
        }
        self.deferred_trust != DeferredTrustState::Deferring
    }

    /// Is deferred (h :72-:73 `bool is_deferred() const`)
    pub fn is_deferred(&self) -> bool {
        self.deferred_trust == DeferredTrustState::Deferring
    }

    /// Clear (h :74-:77 `void clear()`)
    pub fn clear(&mut self) {
        self.deferred_trust = DeferredTrustState::Off;
        self.deferred_trust_modules.clear();
    }

    /// Finalize (h :78 `void finalize(Active& active);`)
    /// cc :55-:76 — the finalize implementation
    /// The C face checks if the session was blocked or allowed and then trusts or clears accordingly;
    /// the Rust face is a placeholder (the Active is not yet ported).
    pub fn finalize(&mut self, _active: *mut std::os::raw::c_void) {
        // placeholder: the Active is not yet ported
    }
}