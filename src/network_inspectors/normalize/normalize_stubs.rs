// normalize_stubs.rs — Normalize_IsEnabled / Normalize_GetMode stubs
//
// Ground reads from the Normalize inspector's network policy and inspection policy.
// Rust Normalize inspector not yet landed; these stubs return test-seam defaults.
// When the Normalize inspector lands, replace with real config reads.

/// ground: bool Normalize_IsEnabled(NormFlags nf) (normalize.cc:252-268)
///
/// DEVIATION (stub): ground reads `t_flags` and `get_inspection_policy()->policy_mode`;
/// Rust normalize inspector not yet ported. Stub returns `true` (all flags enabled)
/// as the permissive default for normalizer unit tests. When normalize lands, wire
/// to the real `t_flags` and `policy_mode` reads.
pub fn normalize_is_enabled(_nf: u32) -> bool {
    // Stub: all flags enabled permissive default
    true
}

/// ground: NormMode Normalize_GetMode(NormFlags nf) (normalize.cc:270-279)
///
/// DEVIATION (stub): ground checks `Normalize_IsEnabled(nf)` then inspects policy mode.
/// Rust stub returns `NORM_MODE_ON` if enabled (matches ground INLINE-mode behavior).
/// When normalize lands, wire to the real policy-mode inspection.
pub fn normalize_get_mode(nf: u32) -> crate::network_inspectors::normalize::normalize::NormMode {
    if normalize_is_enabled(nf) {
        crate::network_inspectors::normalize::normalize::NormMode::On
    } else {
        crate::network_inspectors::normalize::normalize::NormMode::Test
    }
}