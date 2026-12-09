// flush_bucket - ported from stream/flush_bucket.cc (124 L)
// Original: 124 lines, md5: 7d72211a88d2387a4123ddf174b9acef @ fe29cbe7403a
//
// FlushBucket implementation - manages flush buckets for stream reassembly.
//
// Deviations (documented):
// - ground uses ThreadLocal; the Rust port uses thread_local.
// - ground FlushBucket (flush_bucket.h) ported separately.

use crate::stream::flush_bucket::FlushBucket;

thread_local! {
    /// ground: static THREAD_LOCAL FlushBucket flush_bucket; (flush_bucket.cc:35)
    static FLUSH_BUCKET: FlushBucket = FlushBucket::new();
}

/// FlushBucket::add - ground: flush_bucket.cc:40-60
/// (void FlushBucket::add(uint32_t offset, uint32_t len))
///
/// Rust: deferred to world shim.
pub fn flush_bucket_add(_offset: u32, _len: u32) {
    // ground :40-60: add to flush bucket
    // Rust: deferred
}

/// FlushBucket::reset - ground: flush_bucket.cc:63-70
/// (void FlushBucket::reset(void))
///
/// Rust: deferred to world shim.
pub fn flush_bucket_reset() {
    // ground :63-70: reset flush bucket
    // Rust: deferred
}
