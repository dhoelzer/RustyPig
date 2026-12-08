//! `helpers/flag_context.h` (36 L, md5 `56a45ae99c545efe014e1ab16afe7f74` @ `fe29cbe7403a`)
//! rides the RAII flag-set/clear guard: the C template `FlagContext<T>`
//! sets flags on construction and clears them on destruction.
//!
//! The C `T& dst` member is the flags reference; the C `T flags` member
//! is the flag mask. The C ctor does `dst |= flags`; the C dtor does
//! `dst &= ~flags`. The Rust face rides a `&'a mut T` reference and the
//! `Drop` trait for the clear-on-scope-exit semantics.
//!
//! The C template parameter `T` is typically an integer type (bitflags);
//! the Rust face rides `T: Copy + BitOrAssign<T> + Not<Output = T> +
//! BitAndAssign<T>` (the trait bounds that make `|=` and `& ~` work —
//! the bounds ride the struct face so the inherent impl and the Drop
//! impl agree — the E0367 posture).

use std::marker::PhantomData;

/// The RAII flag-set/clear guard (h:26-35).
///
/// The C ctor sets `dst |= flags`; the C dtor clears `dst &= ~flags`.
/// The Rust `new` does the set; the Rust `Drop` impl does the clear.
/// The C `T& dst` member is a reference; the Rust face rides `&'a mut T`.
pub struct FlagContext<'a, T>
where
    T: Copy + std::ops::BitOrAssign<T> + std::ops::Not<Output = T> + std::ops::BitAndAssign<T>,
{
    dst: &'a mut T,
    flags: T,
    _marker: PhantomData<T>,
}

impl<'a, T> FlagContext<'a, T>
where
    T: Copy + std::ops::BitOrAssign<T> + std::ops::Not<Output = T> + std::ops::BitAndAssign<T>,
{
    /// The C ctor (h:28-30): set `dst |= flags`.
    pub fn new(dst: &'a mut T, flags: T) -> Self {
        *dst |= flags;
        Self {
            dst,
            flags,
            _marker: PhantomData,
        }
    }

    /// The C `dst` member (h:33): the flags reference.
    pub fn dst(&self) -> &T {
        self.dst
    }

    /// The C `flags` member (h:34): the flag mask.
    pub fn flags(&self) -> T {
        self.flags
    }
}

impl<T> Drop for FlagContext<'_, T>
where
    T: Copy + std::ops::BitOrAssign<T> + std::ops::Not<Output = T> + std::ops::BitAndAssign<T>,
{
    /// The C dtor (h:31-32): clear `dst &= ~flags`.
    fn drop(&mut self) {
        *self.dst &= !self.flags;
    }
}