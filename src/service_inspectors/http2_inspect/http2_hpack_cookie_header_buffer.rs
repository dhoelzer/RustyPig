//! Row 95: service_inspectors/http2_inspect/http2_hpack_cookie_header_buffer.cc
//! (75 L, md5 `da74079864e74b93e72fbab0f55e8c0a`) +
//! http2_hpack_cookie_header_buffer.h (54 L, md5
//! `1b1ae3c57d7bde64407027b59a86c8f5`) -> this module. Second http2 row
//! (after row 93's http2_utils).
//!
//! C names ride VERBATIM per the frozen `misc9 :461` gate:
//! Http2CookieHeaderBuffer, append_value, append_header_in_decoded_headers,
//! has_headers, is_cookie, cookie_key, cookie_key_size,
//! initial_buffer_size, buffer, INF_DECODED_HEADER_BUFF_OUT_OF_SPACE,
//! Http2Infractions.
//!
//! Ground faces:
//! - h:29-:52 `class Http2CookieHeaderBuffer final` -> `pub struct
//!   Http2CookieHeaderBuffer` (final class; no base).
//! - h:31-:35 `append_value` / `append_header_in_decoded_headers` /
//!   `has_headers` -> the REAL methods.
//! - h:37-:41 `static bool is_cookie(start, length)` -> `pub fn is_cookie`
//!   (static; compares against the LOCAL cookie_key seat).
//! - h:44 `std::string buffer` -> `pub buffer: Vec<u8>` (the C's
//!   `std::string<uint8_t>` folds to a byte Vec; the C's string-model is
//!   buffer+length per the house C-string law).
//! - h:46-:48 `initial_buffer_size = 1024` / `cookie_key = "cookie"` /
//!   `cookie_key_size = 6` -> LOCAL seat consts + a LOCAL cookie_key.
//! - cc:20-:36 append_value: the `"; "` join + `"cookie: "` init + the
//!   reserve face ride the Vec.
//! - cc:38-:71 append_header_in_decoded_headers: the C's `*infractions +=`
//!   ride the LOCAL Http2Infractions seat (helpers/infractions.h NEVER
//!   landed); the INF_DECODED_HEADER_BUFF_OUT_OF_SPACE ordinal (6) rides a
//!   LOCAL const (http2_enum.h never landed). The C's `uint32_t&` out-param
//!   rides a `pub unsafe fn` raw-pointer face + `# Safety`.
//! - DEVIATIONS: `Http2Infractions` (h:27 alias for
//!   `Infractions<INF__MAX_VALUE, INF__NONE>`) rides a LOCAL seat — the C's
//!   `helpers/infractions.h` NEVER landed. The C's `std::copy` rides
//!   `slice::from_raw_parts` + `copy_from_nonoverlapping`.
//! - The C header's `http2_enum.h` include is UNUSED by the cookie key
//!   (only the infraction ordinal is referenced) and never landed.

/// http2_enum.h:125 `INF_DECODED_HEADER_BUFF_OUT_OF_SPACE = 6` — LOCAL seat
/// (http2_enum.h never landed).
pub const INF_DECODED_HEADER_BUFF_OUT_OF_SPACE: i32 = 6;

/// h:46 `static const uint32_t initial_buffer_size = 1024` — LOCAL seat.
pub const INITIAL_BUFFER_SIZE: usize = 1024;

/// h:48 `static const uint32_t cookie_key_size = 6` — LOCAL seat.
pub const COOKIE_KEY_SIZE: u32 = 6;

/// cc:20 `const uint8_t* cookie_key = "cookie"` — LOCAL seat (the C's
/// static byte-key; the house C-string model is buffer+length).
pub static COOKIE_KEY: &[u8] = b"cookie";

/// h:27 `using Http2Infractions = Infractions<INF__MAX_VALUE, INF__NONE>` —
/// LOCAL seat (helpers/infractions.h NEVER landed). The C's `*infractions +=`
/// accumulates infraction ordinals; the Rust face folds the accumulator to a
/// `Vec<i32>` seat.
#[derive(Debug, Default)]
pub struct Http2Infractions {
    /// the accumulated infraction ordinals (the C's `+=` face).
    pub ordinals: Vec<i32>,
}

impl Http2Infractions {
    /// the C's `*infractions += inf` face.
    pub fn add(&mut self, ordinal: i32) {
        self.ordinals.push(ordinal);
    }
}

/// h:29-:52 `class Http2CookieHeaderBuffer final` — the HPACK cookie header
/// buffer. Final class; no base.
#[derive(Debug, Default)]
pub struct Http2CookieHeaderBuffer {
    /// h:44 `std::string buffer` — the C's `std::string<uint8_t>` folds to a
    /// byte Vec (the house C-string model is buffer+length).
    pub buffer: Vec<u8>,
}

impl Http2CookieHeaderBuffer {
    /// cc:22-:36 `append_value(start, length)` — the RFC 7230 3.2.6 value
    /// join. The C's `"; "` separator, the `"cookie: "` init + reserve face
    /// ride the Vec.
    ///
    /// # Safety
    ///
    /// `start` must point to at least `length` readable bytes (the C reads
    /// the range unguarded).
    pub unsafe fn append_value(&mut self, start: *const u8, length: i32) {
        if !self.buffer.is_empty() {
            self.buffer.extend_from_slice(b"; ");
        } else {
            // cc:31 the C's buffer.reserve(initial_buffer_size) face — the
            // Vec's reserve rides (the C's std::string<uint8_t> fold).
            self.buffer.reserve(INITIAL_BUFFER_SIZE);
            self.buffer.extend_from_slice(b"cookie: ");
        }
        // cc:35 buffer.append((const char*)start, length)
        self.buffer
            .extend_from_slice(unsafe { std::slice::from_raw_parts(start, length as usize) });
    }

    /// cc:38-:71 `append_header_in_decoded_headers(...)` — the C's
    /// `uint32_t& bytes_written` out-param + `Http2Infractions* const` ride
    /// raw-pointer faces.
    ///
    /// # Safety
    ///
    /// `decoded_header_buffer` must point to at least `capacity` writable
    /// bytes; `bytes_written` and `infractions` must be non-null (the C
    /// dereferences all three unguarded).
    pub unsafe fn append_header_in_decoded_headers(
        &mut self,
        decoded_header_buffer: *mut u8,
        decoded_header_length: u32,
        decoded_header_capacity: u32,
        bytes_written: *mut u32,
        infractions: *mut Http2Infractions,
    ) -> bool {
        if !self.buffer.is_empty() {
            // cc:42 buffer += "\r\n"
            self.buffer.extend_from_slice(b"\r\n");
        }
        // cc:44-:45 the C's std::string& in / in_length faces.
        let in_length = self.buffer.len();

        // cc:47 bytes_written = 0
        unsafe { *bytes_written = 0 };

        // cc:49-:52 the capacity check; the C's `*infractions +=` rides the
        // LOCAL Http2Infractions seat.
        let new_decoded_header_length = decoded_header_length + in_length as u32;
        if new_decoded_header_length > decoded_header_capacity {
            unsafe {
                (*infractions).add(INF_DECODED_HEADER_BUFF_OUT_OF_SPACE);
            }
            return false;
        }

        // cc:55-:58 the C's std::copy(in.begin(), in.end(), dst + length)
        // face — the Vec fold rides from_raw_parts + copy_from_nonoverlapping.
        unsafe {
            std::ptr::copy_nonoverlapping(
                self.buffer.as_ptr(),
                decoded_header_buffer.add(decoded_header_length as usize),
                in_length,
            );
            *bytes_written = in_length as u32;
        }
        true
    }

    /// cc:73-:76 `has_headers()` — the C's `!buffer.empty()` face.
    pub fn has_headers(&self) -> bool {
        !self.buffer.is_empty()
    }

    /// h:37-:41 `static bool is_cookie(start, length)` — the C's
    /// `std::equal(start, start + length, cookie_key)` face against the
    /// LOCAL cookie_key seat.
    ///
    /// # Safety
    ///
    /// `start` must point to at least `length` readable bytes when
    /// `length > 0` (the C's std::equal reads the range unguarded).
    pub unsafe fn is_cookie(start: *const u8, length: i32) -> bool {
        length > 0
            && length as u32 == COOKIE_KEY_SIZE
            && unsafe { std::slice::from_raw_parts(start, length as usize) } == COOKIE_KEY
    }
}
