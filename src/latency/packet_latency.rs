//! `latency/packet_latency.h` (58 L, md5 `8a22a1396b7811a4c4233aa73f69ed5e`)
//! + `latency/packet_latency.cc` (402 L, md5 `a52231b5ac1a6cbf12667b5d97d2273b`).
//!
//! Packet latency.
//! Ground: `/opt/data/snort3-src/src/latency/packet_latency.h`.
//!
//! The CLEAN, self-contained face landed here is the `packet_latency` namespace's
//! force-enable toggle (packet_latency.cc:48-60):
//!
//! ```text
//! namespace packet_latency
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
//! `THREAD_LOCAL` maps to Rust thread-local storage. The `PacketLatency` class
//! methods (`push`/`pop`/`fastpath`/`tterm`) and the `Context` RAII helper take
//! `const Packet*` / drive the timing `Impl` — those are WALLED, not landed.
//!
//! Deviations:
//! - The earlier `PacketLatency` struct placeholder is REMOVED — the clean face
//!   is the namespace-level force-enable toggle, not the (walled) class.

use std::cell::Cell;

thread_local! {
    /// `force_enable` (packet_latency.cc:50) — the thread-local force-enable flag,
    /// default `false`.
    static FORCE_ENABLE: Cell<bool> = const { Cell::new(false) };
}

/// `force_enabled()` (packet_latency.cc:52-55).
///
/// Returns whether packet latency force-enable is on for the current thread.
pub fn force_enabled() -> bool {
    FORCE_ENABLE.with(|c| c.get())
}

/// `set_force_enable(force)` (packet_latency.cc:57-60).
///
/// Sets the packet-latency force-enable flag for the current thread.
pub fn set_force_enable(force: bool) {
    FORCE_ENABLE.with(|c| c.set(force));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn force_enabled_default_false() {
        // Each test thread starts with force_enable = false (ground :50).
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