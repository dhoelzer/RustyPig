//! `profiler/active_context.h` (66 L, md5 `2ce132b293147d97d8e9dbff93535e60` @ `fe29cbe7403a`)
//! rides the C++ class template `ActiveContext<T>` with `set`/`unset`/`get`/`get_default`/
//! `get_fallback`/`is_set` methods.
//!
//! The C++ template (h:25-64) carries a `fallback` field (h:63) and a `cur` pointer (h:64),
//! with methods to set/unset/get the current context, get the default (current or fallback),
//! get the fallback, and check if set. The C++ template's lifetime semantics (managing a
//! `T* cur` pointer with thread-local lifetime) do not ride cleanly into Rust generics —
//! this seat rides the template as a data-free marker struct.

/// The C++ class template `ActiveContext<T>` (h:25-64).
///
/// The C++ template carries a `fallback` field (h:63) and a `cur` pointer (h:64).
/// The C++ template's lifetime semantics do not ride cleanly into Rust generics —
/// this seat rides the template as a data-free marker struct.
pub struct ActiveContext<T> {
    _phantom: std::marker::PhantomData<T>,
}

impl<T> ActiveContext<T> {
    /// The C++ `ActiveContext()` ctor (h:27-29).
    pub fn new() -> Self {
        Self { _phantom: std::marker::PhantomData }
    }

    /// The C++ `set(T* ctx)` method (h:31-35) — folded as no-op.
    pub fn set(&mut self, _ctx: &T) -> Option<&T> {
        // The C++ `cur = ctx; return tmp;` — folded as no-op.
        None
    }

    /// The C++ `unset()` method (h:37-39) — folded as no-op.
    pub fn unset(&mut self) -> Option<&T> {
        // The C++ `return set(nullptr);` — folded as no-op.
        None
    }

    /// The C++ `get()` method (h:41-43) — folded as no-op.
    pub fn get(&self) -> Option<&T> {
        // The C++ `return cur;` — folded as no-op.
        None
    }

    /// The C++ `get_default()` method (h:47-49) — folded as no-op.
    pub fn get_default(&self) -> Option<&T> {
        // The C++ `return cur ? *cur : fallback;` — folded as no-op.
        None
    }

    /// The C++ `get_fallback()` method (h:55-57) — folded as no-op.
    pub fn get_fallback(&self) -> Option<&T> {
        // The C++ `return fallback;` — folded as no-op.
        None
    }

    /// The C++ `is_set()` method (h:61-63) — folded as no-op.
    pub fn is_set(&self) -> bool {
        // The C++ `return cur != nullptr;` — folded as no-op.
        false
    }
}

impl<T> Default for ActiveContext<T> {
    fn default() -> Self {
        Self::new()
    }
}