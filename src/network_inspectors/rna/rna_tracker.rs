//! `rna_tracker.h` — the `RnaTracker` alias (U5 of the host_tracker
//! substrate campaign).
//!
//! Ground (measured 2026-12-25 @ HEAD bda17c51):
//!   `network_inspectors/rna/rna_tracker.h` :1-:29 (29 L, md5
//!   `6882963942b1c9c3a2674d9d44e2af61`). NO `.cc` file (measured).
//!
//! Ground body (rna_tracker.h:22-28):
//! ```cpp
//! #include "host_tracker/host_tracker.h"
//!
//! using RnaTracker = std::shared_ptr<snort::HostTracker>;
//! ```
//!
//! FOLD (cited): C `std::shared_ptr<snort::HostTracker>` rides Rust
//! `std::sync::Arc<HostTracker>` — the house shared_ptr analogue. The port
//! HostTracker lives at `crate::host_tracker::host_tracker::HostTracker`
//! (src/host_tracker/host_tracker.rs:603; U1-U4 landed, FULLY ported —
//! MEASURED path).
//!
//! The C shared_ptr's `nullptr` state is NOT carried by the alias itself —
//! an `Arc` is never null. The nullable face rides `Option<RnaTracker>` at
//! the RNAFlow field/method faces (rna_flow.rs dev 4), the faithful Rust
//! fold for a nullable shared_ptr.

/// Ground rna_tracker.h:26 `using RnaTracker = std::shared_ptr<snort::HostTracker>;`
/// — Rust fold: `Arc<HostTracker>` (the shared_ptr analogue).
pub type RnaTracker = std::sync::Arc<crate::host_tracker::host_tracker::HostTracker>;