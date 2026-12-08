//! Row 125 — port of snort3 `pub_sub/http_event_ids.h` (51 L / 1635 B,
//! md5 `465e4dd4d79024477880b3342b3e35e3`) — the HTTP publish-subscribe
//! event-id seat; C names VERBATIM (the misc9 :461 naming-landmine law):
//! `HttpEventIds`, `REQUEST_HEADER`, `RESPONSE_HEADER`, `REQUEST_BODY`,
//! `BODY`, `DOH_BODY`, `END_OF_TRANSACTION`, `HTTP_PUBLISH_LENGTH`,
//! `MIME_FORM_DATA`, `num_ids`, `http_pub_key`. Row 125 is the SEVENTH
//! `pub_sub/` row (row 75 opened the chapter; row 80 landed cip_events;
//! row 83 landed ssh_events; row 122 landed external_event_ids; row 123
//! landed appid_event_ids; row 124 landed stream_event_ids).
//!
//! Ground test: NONE dedicated (no http_event_ids unit test; the C
//! enumerators are the common values between the Http inspector and its
//! subscribers, per the h:21-:22 comment; the row-80 cip_paf_test.cc /
//! row-83 ssh_kexinit_test.cc / row-122 / row-123 / row-124 precedent).
//! The twin tests/http_event_ids_parity_test.rs rides the ground-header
//! md5 identity + line counts + the enum-constant faces + the pub-key
//! tuple face.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 125):
//! - The h:27 `#include "framework/data_bus.h"` leg pulls ONLY the C
//!   `snort::PubKey` struct (framework/data_bus.h:44-:48), which has NO
//!   Rust analog in the ported code (the file_log.rs:101 / row-80
//!   cip_events.rs:32 / row-83 ssh_events.rs:32 / row-122 / row-123 /
//!   row-124 precedents record the same absence), so the h:47
//!   namespace-scope `const PubKey http_pub_key { "http_inspect",
//!   HttpEventIds::num_ids };` rides `pub const HTTP_PUB_KEY: (&str,
//!   u32) = ("http_inspect", HTTP_EVENT_IDS_NUM_IDS);` — the tuple seat
//!   carries the two C fields verbatim. (The C pub-key string is
//!   "http_inspect", NOT "http" — a naming detail the C source fixes.)
//! - The C `enum : unsigned` anonymous enumerators (h:33-:45) ride
//!   `pub const` faces (the house enum-constant convention, the row-80
//!   cip_events.rs:38 / row-83 ssh_events.rs:50 / row-122 / row-123 /
//!   row-124 precedents); `num_ids` rides `pub const
//!   HTTP_EVENT_IDS_NUM_IDS: u32 = 8;` (the C `num_ids` is the
//!   count-of-enumerators sentinel; suffixed to avoid a bare-`num_ids`
//!   collision inside the module).

/// C `struct HttpEventIds { enum : unsigned { REQUEST_HEADER,
/// RESPONSE_HEADER, REQUEST_BODY, BODY, DOH_BODY, END_OF_TRANSACTION,
/// HTTP_PUBLISH_LENGTH, MIME_FORM_DATA, num_ids }; };` (h:32-:45). The
/// eight enumerator names + the `num_ids` sentinel ride `pub const`
/// faces (the house enum-constant convention); the struct itself is a
/// marker seat (the C struct declares nothing but the anonymous enum).
pub struct HttpEventIds;

impl HttpEventIds {
    /// h:35 `REQUEST_HEADER` — the first enumerator (C ordinal 0).
    pub const REQUEST_HEADER: u32 = 0;
    /// h:36 `RESPONSE_HEADER` (C ordinal 1).
    pub const RESPONSE_HEADER: u32 = 1;
    /// h:37 `REQUEST_BODY` (C ordinal 2).
    pub const REQUEST_BODY: u32 = 2;
    /// h:38 `BODY` (C ordinal 3).
    pub const BODY: u32 = 3;
    /// h:39 `DOH_BODY` (C ordinal 4).
    pub const DOH_BODY: u32 = 4;
    /// h:40 `END_OF_TRANSACTION` (C ordinal 5).
    pub const END_OF_TRANSACTION: u32 = 5;
    /// h:41 `HTTP_PUBLISH_LENGTH` (C ordinal 6).
    pub const HTTP_PUBLISH_LENGTH: u32 = 6;
    /// h:42 `MIME_FORM_DATA` (C ordinal 7).
    pub const MIME_FORM_DATA: u32 = 7;
    /// h:44 `num_ids` — the count-of-enumerators sentinel (C value 8);
    /// suffixed to avoid a bare-`num_ids` collision inside the module.
    pub const HTTP_EVENT_IDS_NUM_IDS: u32 = 8;
}

/// C h:47 `const PubKey http_pub_key { "http_inspect",
/// HttpEventIds::num_ids };` — the C `PubKey` struct (framework/
/// data_bus.h:44-:48) has NO Rust analog (the file_log.rs:101 / row-80
/// cip_events.rs:32 / row-83 ssh_events.rs:32 / row-122 / row-123 /
/// row-124 precedents); the tuple seat carries the two C fields
/// verbatim. The C pub-key string is "http_inspect" (not "http") — a
/// naming detail the C source fixes.
pub const HTTP_PUB_KEY: (&str, u32) = ("http_inspect", HttpEventIds::HTTP_EVENT_IDS_NUM_IDS);
