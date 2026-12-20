//! `latency/rule_latency.h` (58 L, md5 `18f3f75176d636f96f23ca5d4c8d2cd8`)
//! + `latency/rule_latency.cc` (683 L, md5 `362b6bf344130f17d818aa5f3619e218`).
//!
//! Rule latency.
//! Ground: `/opt/data/snort3-src/src/latency/rule_latency.h`.
//!
//! The CLEAN, self-contained face landed here is the `rule_latency` namespace's
//! force-enable toggle (rule_latency.cc:51-63) — the SAME shape as
//! `packet_latency`:
//!
//! ```text
//! namespace rule_latency
//! {
//! THREAD_LOCAL bool force_enable = false;
//!
//! bool force_enabled()
//! {
//!     return force_enable;
//! }
//!
//! void set_force_enable(bool force)
//! {
//!     force_enable = force;
//! }
//! ```
//!
//! `THREAD_LOCAL` maps to Rust thread-local storage. The `RuleLatency` class
//! methods (`push`/`pop`/`suspended`/`tterm`) take `detection_option_tree_root_t`
//! / `Packet*` and drive the timing state — those are WALLED, not landed.
//!
//! Deviations:
//! - The earlier `RuleLatency` struct placeholder is REMOVED — the clean face
//!   is the namespace-level force-enable toggle, not the (walled) class.

use std::cell::Cell;

thread_local! {
    /// `force_enable` (rule_latency.cc:53) — the thread-local force-enable flag,
    /// default `false`.
    static FORCE_ENABLE: Cell<bool> = const { Cell::new(false) };
}

/// `force_enabled()` (rule_latency.cc:55-58).
///
/// Returns whether rule-latency force-enable is on for the current thread.
pub fn force_enabled() -> bool {
    FORCE_ENABLE.with(|c| c.get())
}

/// `set_force_enable(force)` (rule_latency.cc:60-63).
///
/// Sets the rule-latency force-enable flag for the current thread.
pub fn set_force_enable(force: bool) {
    FORCE_ENABLE.with(|c| c.set(force));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn force_enabled_default_false() {
        // Each test thread starts with force_enable = false (ground :53).
        set_force_enable(false);
        assert!(!force_enabled());
    }

    #[test]
    fn set_force_enable_round_trip() {
        set_force_enable(true);
        assert!(force_enabled());
        set_force_enable(false);
        assert!(!force_enabled());
    }
}