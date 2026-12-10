// Infractions — ported from helpers/infractions.h (58 L, md5
// e8c678856991138004ab22303c3751ef @ fe29cbe7403a) — row 897 dependency.
//
// Ground shape (infractions.h:45-54):
//     template <int MAX_VALUE>
//     class Infractions
//     {
//     public:
//         Infractions() = default;
//         bool is_infraction_recorded(int inf) { assert((inf > 0) && (inf <= MAX_VALUE)); return infractions[inf-1]; }
//         void record_infraction(int inf) { assert((inf > 0) && (inf <= MAX_VALUE)); infractions[inf-1] = true; }
//     protected:
//         std::bitset<MAX_VALUE> infractions = 0;
//     };
//
// DEVIATION (std-only house law, no bitvec dep): ground `std::bitset<MAX_VALUE>`
// becomes a fixed-size `[bool; MAX_VALUE]` — same semantics (index = inf-1,
// zero-init false, bounds assert 1..=MAX_VALUE), different backing store. The
// bitset's `count()`/raw-word faces are NOT ported (no consumer needs them);
// only is_infraction_recorded + record_infraction are the ground public faces.

/// Mirrors ground `template <int MAX_VALUE> class Infractions` — a per-SID
/// "was this infraction already recorded" bitset with the 1..=MAX_VALUE bounds
/// assert. Const-generic N rides the MAX_VALUE template param exactly as the
/// C++ MAX_VALUE does.
pub struct Infractions<const N: usize>
{
    /// Ground infractions.h:54 `std::bitset<MAX_VALUE> infractions = 0` — the
    /// backing store, zero-init (all-false). Deviation: [bool; N] not bitset.
    infractions: [bool; N],
}

impl<const N: usize> Default for Infractions<N>
{
    /// Ground infractions.h:49 `Infractions() = default` — the bitset member
    /// zero-inits, so the struct is a plain default (all-false).
    #[inline]
    fn default() -> Self
    {
        Self { infractions: [false; N] }
    }
}

impl<const N: usize> Infractions<N>
{
    /// Ground infractions.h:51 `is_infraction_recorded(int inf)` — reads
    /// `infractions[inf-1]` behind the (inf > 0) && (inf <= MAX_VALUE) assert.
    #[inline]
    pub fn is_infraction_recorded(&self, inf: i32) -> bool
    {
        assert!((inf > 0) && ((inf as usize) <= N), "Infractions::is_infraction_recorded: {} out of 1..={}", inf, N);
        self.infractions[(inf - 1) as usize]
    }

    /// Ground infractions.h:52 `record_infraction(int inf)` — sets
    /// `infractions[inf-1] = true` behind the same bounds assert.
    #[inline]
    pub fn record_infraction(&mut self, inf: i32)
    {
        assert!((inf > 0) && ((inf as usize) <= N), "Infractions::record_infraction: {} out of 1..={}", inf, N);
        self.infractions[(inf - 1) as usize] = true;
    }
}