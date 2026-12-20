//! `main/snort_types.h` (82 L, md5 `ac24606d6048c00e1a3786b65ec132e5`).
//!
//! Common type definitions shared across Snort. Ground:
//! `/opt/data/snort3-src/src/main/snort_types.h`.
//!
//! The ground header is almost entirely preprocessor macros (format-portability
//! `STDu64`/`FMTu64`/`STDi64`/`FMTi64`/`STDx64`/`FMTx64`, `UNUSED`,
//! `NORETURN_ASSERT`, `SO_PUBLIC`/`SO_PRIVATE` visibility, `THREAD_LOCAL`,
//! `__attribute__` shim) — these are C/C++ preprocessor constructs with no Rust
//! analogue and are NOT ported. The one real type is:
//!
//! ```text
//! typedef uint16_t Port;   // snort_types.h:29
//! ```
//!
//! which is landed below as a Rust type alias. `Port` is used across 36 ground
//! files as the canonical 16-bit port type.
//!
//! Deviations:
//! - The preprocessor macros are not ported (no Rust analogue; format strings,
//!   visibility attributes, and `THREAD_LOCAL` are handled idiomatically in Rust
//!   at each use site).
//! - `Port` is landed as `pub type Port = u16` (the ground's `typedef uint16_t`).

/// `Port` — the canonical 16-bit port type (snort_types.h:29, `typedef uint16_t Port`).
pub type Port = u16;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_is_u16() {
        let p: Port = 8080;
        assert_eq!(p, 8080u16);
        assert_eq!(std::mem::size_of::<Port>(), 2);
    }
}