// swapper — ported from main/swapper.h (55 L / 1797 B, md5 638a80c15a783c8e3d14b1de0eae3433)
//                     + main/swapper.cc (87 L / 2457 B, md5 be1af9f1ffdc4269ee9d79a2c5b1bff6)

use std::os::raw::c_void;

// FACES LANDED (row 943):
//   Swapper struct (h :36-:53 — the config swapper)
//     The C face has two constructors (cc :34-:38, :40-:44), a destructor (cc :46-:64),
//     apply() (cc :66-:79), finish() (cc :81-:84), and get_new_conf() (h :48). The Rust face
//     is a placeholder struct with the fields old_conf, new_conf, and new_iv as raw pointers.
//
// DEVIATIONS (row 943):
//   - SnortConfig (h :27-:28, :38-:40, :50-:52) not fully landed — the C face uses snort::SnortConfig
//     pointers; the Rust face uses *mut c_void placeholders.
//   - InspectorManager (cc :24, :36, :42, :53-:54, :57-:58, :69-:70, :76, :83) not fully landed —
//     the C face calls InspectorManager::get_map, set_map, revert_map, restore_map,
//     thread_term_removed; the Rust face is a placeholder.
//   - PluginManager (cc :51, :55) not fully landed — the C face calls PluginManager::set_plugins
//     and clear_plugins; the Rust face is a placeholder.
//   - Analyzer (h :31, :45; cc :66) not fully landed — the C face calls analyzer.reinit; the Rust
//     face is a placeholder.
//   - InspectorVector (h :32, :51) not landed — the C face uses InspectorVector* pointers; the Rust
//     face uses *mut c_void placeholders.

/// The config swapper (h :36-:53 `class Swapper`)
/// cc :34-:84 — the implementation
/// The C face has two constructors, a destructor, apply(), finish(), and get_new_conf();
/// the Rust face is a placeholder struct with raw pointer fields.
pub struct Swapper {
    /// The old config (h :50 `const snort::SnortConfig* old_conf = nullptr;`)
    pub old_conf: *mut c_void,
    /// The new config (h :51 `snort::SnortConfig* new_conf = nullptr;`)
    pub new_conf: *mut c_void,
    /// The new inspector vector (h :52 `InspectorVector* new_iv = nullptr;`)
    pub new_iv: *mut c_void,
}

impl Swapper {
    /// The first constructor (h :38; cc :34-:38)
    /// The C face sets new_conf = s and new_iv = InspectorManager::get_map();
    /// the Rust face is a placeholder.
    pub fn new(s: *mut c_void) -> Self {
        Self {
            old_conf: std::ptr::null_mut(),
            new_conf: s,
            new_iv: std::ptr::null_mut(), // cc :37 — InspectorManager::get_map(); placeholder
        }
    }

    /// The second constructor (h :39; cc :40-:44)
    /// The C face sets old_conf = sold, new_conf = snew, and new_iv = InspectorManager::get_map();
    /// the Rust face is a placeholder.
    pub fn new_with_old(sold: *mut c_void, snew: *mut c_void) -> Self {
        Self {
            old_conf: sold,
            new_conf: snew,
            new_iv: std::ptr::null_mut(), // cc :43 — InspectorManager::get_map(); placeholder
        }
    }

    /// The getter for new_conf (h :48 `snort::SnortConfig* get_new_conf() { return new_conf; }`)
    pub fn get_new_conf(&self) -> *mut c_void {
        self.new_conf
    }
}

/// A Send wrapper for Swapper that allows it to be used in contexts requiring Send.
/// 
/// SAFETY: This wrapper uses unsafe code to implement Send for Swapper. The raw pointers
/// inside Swapper (*mut c_void) are not Send by default, but in the context of the Snort3
/// architecture, the Swapper is only used within a single analyzer instance and the pointers
/// are managed by the SnortConfig and InspectorManager which have their own thread-safety
/// guarantees. This wrapper is unsafe and should only be used when the caller can guarantee
/// that the Swapper is not shared across threads in an unsafe manner.
pub struct SendSwapper {
    inner: Swapper,
}

// SAFETY: See comment on SendSwapper struct. The raw pointers are managed by the Snort3
/// architecture and are not shared across threads in an unsafe manner.
unsafe impl Send for SendSwapper {}

impl SendSwapper {
    /// Create a new SendSwapper from a Swapper.
    pub fn new(swapper: Swapper) -> Self {
        Self { inner: swapper }
    }

    /// Create a new SendSwapper with a new config.
    pub fn new_with_config(s: *mut c_void) -> Self {
        Self { inner: Swapper::new(s) }
    }

    /// Create a new SendSwapper with old and new configs.
    pub fn new_with_old(sold: *mut c_void, snew: *mut c_void) -> Self {
        Self { inner: Swapper::new_with_old(sold, snew) }
    }

    /// Get a reference to the inner Swapper.
    pub fn as_ref(&self) -> &Swapper {
        &self.inner
    }

    /// Get a mutable reference to the inner Swapper.
    pub fn as_mut(&mut self) -> &mut Swapper {
        &mut self.inner
    }

    /// Consume the SendSwapper and return the inner Swapper.
    pub fn into_inner(self) -> Swapper {
        self.inner
    }
}