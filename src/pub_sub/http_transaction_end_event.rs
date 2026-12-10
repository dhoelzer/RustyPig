//! `pub_sub/http_transaction_end_event.h` (70 L, md5 `d32a1a1bd8f57a6251355b05854f4649`).
//!
//! HTTP transaction end event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/http_transaction_end_event.h`.
//!
//! Deviations:
//! - The C `HttpTransactionEndEvent` class inherits from `DataEvent` — folded as raw pointer per the KD sections.
//! - `Packet` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;

/// `HttpTransactionEndEvent` (http_transaction_end_event.h:25-65).
/// HTTP transaction end event.
pub struct HttpTransactionEndEvent {
    // Stub: C integration point.
}

impl HttpTransactionEndEvent {
    // Stub: C integration point.
}
