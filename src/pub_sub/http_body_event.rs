//! Row 75 — port of snort3 `pub_sub/http_body_event.cc` (32 L / 1289 B,
//! md5 `0abf9864ce769b90290323fd8bbe0700`) + `pub_sub/http_body_event.h`
//! (49 L / 2153 B, md5 `3e14ceb1800350b254c62db4551e170c`) — ONE module for
//! the `.cc`+`.h` pair; C names VERBATIM (the misc9 :461 naming-landmine
//! law): `HttpBodyEvent`, `get_body`, `is_data_from_client`,
//! `is_last_piece`. Row 75 OPENS the `pub_sub/` chapter (the 22nd).
//!
//! Ground test: `pub_sub/test/pub_sub_http_body_event_test.cc` (81 L /
//! 2847 B, md5 `9239609638b2120b34e4cc671a5fc65d`) — TWO CppUTest cases
//! (`regular_event` test:38-:57 + `empty_data_event` test:59-:75); the
//! twin mirrors both.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 75):
//! - The C base `snort::DataEvent` (framework/data_bus.h:47-:67) has NO
//!   Rust analog in the ported code (the file_cache_share.rs:95 precedent
//!   records the same absence), so the struct rides STANDALONE with the
//!   base omitted. The h:44 `virtual ~HttpBodyEvent()` and the inherited
//!   vtables never cross the wall: nothing in the port publishes or
//!   subscribes data-bus events yet.
//! - The C `const uint8_t*` member (h:42) rides `Vec<u8>` (the house
//!   owned-byte-buffer model, e.g. file_segment.rs:55); the h:64
//!   `nullptr` sentinel rides `Vec::new()` — an empty buffer IS the null
//!   body, and `get_body` returns `None` iff the buffer is empty,
//!   mirroring the ground test's null/empty equivalence (test:71-:72).
//! - The C consumed out-param `int32_t& length` (h:37, cc:30) rides
//!   `&mut i32` (the row-73 `bytes_consumed` precedent).

/// C `class SO_PUBLIC HttpBodyEvent : public snort::DataEvent`
/// (h:30-:46). The h:28-:29 comment kept verbatim: this event is
/// published each time new request or response body data is received by
/// http_inspect for HTTP traffic; the body may be published in several
/// pieces, concluded by the publication with `last_piece == true`.
pub struct HttpBodyEvent {
    http_body_ptr: Vec<u8>, // h:42 `const uint8_t* http_body_ptr;`
    http_body_length: i32,  // h:43 `const int32_t http_body_length;`
    is_data_originates_from_client: bool, // h:44
    last_piece: bool,       // h:45
}

impl HttpBodyEvent {
    /// h:33-:36 ctor `HttpBodyEvent(const uint8_t* http_body_ptr,
    /// const int32_t http_body_length, const bool is_data_originates_from_client,
    /// const bool last_piece)`.
    ///
    /// STRUCTURALLY FORCED: the C raw pointer (h:42) cannot be retained
    /// safely, so the body bytes are COPIED into the owned `Vec<u8>`
    /// (the house owned-byte-buffer model, file_segment.rs:55). The C
    /// `nullptr` body (ground test test:64) rides an empty buffer.
    pub fn new(
        http_body_ptr: Option<&[u8]>,
        http_body_length: i32,
        is_data_originates_from_client: bool,
        last_piece: bool,
    ) -> Self {
        Self {
            http_body_ptr: http_body_ptr.map(<[u8]>::to_vec).unwrap_or_default(),
            http_body_length,
            is_data_originates_from_client,
            last_piece,
        }
    }

    /// h:37 `const uint8_t* get_body(int32_t& length) const;` +
    /// cc:28-:32 body `{ length = http_body_length; return http_body_ptr; }`.
    ///
    /// The C consumed out-param rides `&mut i32` (the row-73 precedent);
    /// the C pointer return rides `Option<&[u8]>` — `None` iff the body
    /// is empty, which IS the C `nullptr` face (ground test test:71-:72:
    /// `out_message == nullptr` <-> `out_message_length == 0`).
    pub fn get_body(&self, length: &mut i32) -> Option<&[u8]> {
        *length = self.http_body_length; // cc:30
        if self.http_body_ptr.is_empty() {
            None // the C nullptr sentinel (h:42)
        } else {
            Some(&self.http_body_ptr) // cc:31
        }
    }

    /// h:38 `bool is_data_from_client() const { return is_data_originates_from_client; }`
    pub fn is_data_from_client(&self) -> bool {
        self.is_data_originates_from_client
    }

    /// h:39 `bool is_last_piece() const { return last_piece; }`
    pub fn is_last_piece(&self) -> bool {
        self.last_piece
    }
}