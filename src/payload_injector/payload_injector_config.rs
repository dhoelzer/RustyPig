//! `payload_injector/payload_injector_config.h` (28 L, md5 `e1cb48bdd20692c8b2ce3997b245784b`).
//!
//! Payload injector config.
//! Ground: `/opt/data/snort3-src/src/payload_injector/payload_injector_config.h`.
//!
//! Deviations:
//! - The C `PayloadInjectorConfig` struct (payload_injector_config.h:24-26) is an
//!   EMPTY struct in the ground header — the Rust landing mirrors it empty.

/// `PayloadInjectorConfig` (payload_injector_config.h:24-26).
/// Payload injector config — empty in the ground header.
pub struct PayloadInjectorConfig {
    // Stub: C integration point.
}