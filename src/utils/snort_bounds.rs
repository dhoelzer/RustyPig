//! `utils/snort_bounds.h` (31 L, md5 `503a3b1429a297ad816a92be61af8124`).
//!
//! Bounds checking for pointers to buffers.
//! Ground: `/opt/data/snort3-src/src/utils/snort_bounds.h`.
//!
//! Ground (snort_bounds.h:25-28):
//!
//! ```text
//! inline bool inBounds(const uint8_t* start, const uint8_t* end, const void* p)
//! {
//!     return (start <= p) and (p < end);
//! }
//! ```
//!
//! Deviations:
//! - The earlier `SnortBounds` struct placeholder is REMOVED — the ground has no
//!   such struct; `inBounds` is a free inline function. The Rust twin is the
//!   free function `in_bounds` below.
//! - The ground takes `const uint8_t*` for the buffer and `const void*` for the
//!   probe. The Rust twin compares raw addresses, so it takes the buffer as a
//!   byte-slice pair (`*const u8` start / end) and the probe as `*const u8` —
//!   matching the ground's `(start <= p) and (p < end)` address comparison.

/// `inBounds` (snort_bounds.h:25-28).
///
/// Returns true when the probe pointer `p` lies in `[start, end)`.
/// Mirrors the ground's `(start <= p) and (p < end)`.
#[inline]
pub fn in_bounds(start: *const u8, end: *const u8, p: *const u8) -> bool {
    (start <= p) && (p < end)
}