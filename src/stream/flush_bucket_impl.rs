// flush_bucket_impl - ported from stream/flush_bucket.cc (124 L)
// Original: 124 lines, md5: 7d72211a88d2387a4123ddf174b9acef @ fe29cbe7403a
//
// FlushBucket implementation - manages flush buckets for stream reassembly.
//
// Deviations (documented):
// - ground uses ThreadLocal; the Rust port uses thread_local.
// - ground FlushBucket (flush_bucket.h) ported separately.

use crate::stream::flush_bucket::{FlushBucket, FlushBucketTrait};

thread_local! {
    /// ground: static THREAD_LOCAL FlushBucket* s_flush_bucket = nullptr; (flush_bucket.cc:32)
    /// Rust: uses trait object instead of raw pointer
    static FLUSH_BUCKET: Option<Box<dyn FlushBucketTrait>> = None;
}

/// FlushBucket::set - ground: flush_bucket.cc:34-47
/// (void FlushBucket::set(unsigned sz))
///
/// Rust: delegates to FlushBucket::set()
pub fn flush_bucket_set(sz: u32) {
    FlushBucket::set(sz);
}

/// FlushBucket::clear - ground: flush_bucket.cc:51-55
/// (void FlushBucket::clear(void))
///
/// Rust: delegates to FlushBucket::clear()
pub fn flush_bucket_clear() {
    FlushBucket::clear();
}

/// FlushBucket::get_size - ground: flush_bucket.cc:57-60
/// (uint16_t FlushBucket::get_size(void))
///
/// Rust: delegates to FlushBucket::get_size()
pub fn flush_bucket_get_size() -> u16 {
    FlushBucket::get_size()
}
