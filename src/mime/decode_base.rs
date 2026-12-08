//! Row 91: mime/decode_base.cc (76 L, md5
//! `2ec49e6df5a4b494d643a0c29e32e3ef`) + decode_base.h (61 L, md5
//! `028a58875fbab8b5b32febe765702c69`) -> this module. SECOND `mime/` row
//! (row 84 = file_mime_form_data).
//!
//! C names ride VERBATIM per the frozen `misc9 :461` gate: DataDecode,
//! DecodeResult, decode_data, get_decoded_data,
//! decode_data, get_decoded_data, reset_decoded_bytes, reset_decode_state,
//! get_detection_depth, decoded_bytes, decode_bytes_read, decode_ptr,
//! detection_depth.
//!
//! Ground faces:
//! - h:27-:32 `enum DecodeResult { DECODE_SUCCESS, DECODE_EXCEEDED,
//!   DECODE_FAIL }` -> `pub enum DecodeResult` with PascalCase variants +
//!   C-name comments (house C-enum precedent, src/detection/dtn.rs:139).
//! - h:34-:58 `class DataDecode` (pure-virtual base, `decode_data` = 0) ->
//!   `pub struct DataDecode` with the protected fields pub (the C `protected`
//!   visibility is only meaningful to subclasses; the pure-virtual
//!   `decode_data` rides an open `pub fn` hook seat per the house
//!   no-inheritance law — subclasses land as composed field/seat rows later).
//! - cc:27-:31 `reset_decoded_bytes()` -> `pub fn reset_decoded_bytes`.
//! - cc:33-:37 `reset_decode_state()` -> `pub fn reset_decode_state`.
//! - cc:39-:53 `get_detection_depth()` -> `pub fn get_detection_depth` with
//!   the C's EXACT int64 comparison ladder (unlimited / exceeded / lower /
//!   cut-off arms).
//! - cc:55-:68 `get_decoded_data(buf, size)` -> `pub fn get_decoded_data`
//!   returning `Option<u32>` for the C's int return (0 = fail) and writing
//!   the buffer pointer/size through the raw-pointer faces (the house
//!   C-pointer model).
//! - cc:70-:75 `DataDecode(int max_depth, int detect_depth)` -> `pub fn new`
//!   with the C's field-init order.
//! - DEVIATIONS: the C `virtual ~DataDecode() = default` rides Rust drop.
//!   The C `int` return of get_decoded_data/get_detection_depth rides
//!   `Option<u32>` / `i64` per the house int-face law; both pin the C
//!   control flow exactly.

/// h:27-:32 `enum DecodeResult { DECODE_SUCCESS, DECODE_EXCEEDED, DECODE_FAIL }`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum DecodeResult {
    /// h:29 `DECODE_SUCCESS`
    DecodeSuccess = 0,
    /// h:30 `DECODE_EXCEEDED, // Decode Complete when we reach the max depths`
    DecodeExceeded = 1,
    /// h:31 `DECODE_FAIL`
    DecodeFail = 2,
}

/// h:34-:58 `class DataDecode` — the abstract base for the email-attachment
/// decoders. The C pure virtual `decode_data` (h:41) is NOT landed here
/// (no-inheritance composition law: subclasses land as composed seats);
/// this row lands the CONCRETE base faces verbatim.
#[derive(Debug)]
pub struct DataDecode {
    /// h:54 `uint32_t decoded_bytes = 0;` (C protected)
    pub decoded_bytes: u32,
    /// h:55 `uint32_t decode_bytes_read;` (C protected)
    pub decode_bytes_read: u32,
    /// h:56 `const uint8_t* decodePtr = nullptr;` (C protected) — the C
    /// camelCase field rides snake_case per the house zero-allow posture
    /// (non_snake_case); the C name is cited here and in KNOWN DEVIATIONS.
    pub decode_ptr: *const u8,
    /// h:57 `int detection_depth;` (C protected)
    pub detection_depth: i32,
}

impl DataDecode {
    /// cc:70-:75 `DataDecode::DataDecode(int max_depth, int detect_depth)` —
    /// the C ctor ignores max_depth (the base keeps no field for it) and
    /// zeroes the counters.
    pub fn new(_max_depth: i32, detect_depth: i32) -> Self {
        Self {
            decoded_bytes: 0,
            decode_bytes_read: 0,
            decode_ptr: std::ptr::null(),
            detection_depth: detect_depth,
        }
    }

    /// cc:27-:31 `void DataDecode::reset_decoded_bytes()`
    pub fn reset_decoded_bytes(&mut self) {
        self.decode_ptr = std::ptr::null();
        self.decoded_bytes = 0;
    }

    /// cc:33-:37 `void DataDecode::reset_decode_state()`
    pub fn reset_decode_state(&mut self) {
        self.reset_decoded_bytes();
        self.decode_bytes_read = 0;
    }

    /// cc:39-:53 `int DataDecode::get_detection_depth()` — the C's four-arm
    /// int64 ladder, verbatim.
    pub fn get_detection_depth(&self) -> i64 {
        // cc:42-:43 unlimited
        if self.detection_depth == 0 {
            return self.decoded_bytes as i64;
        }
        // cc:45-:46 exceeded depth before
        if (self.detection_depth as i64) < (self.decode_bytes_read as i64) - (self.decoded_bytes as i64) {
            return 0;
        }
        // cc:48-:49 lower than depth
        if (self.detection_depth as i64) > self.decode_bytes_read as i64 {
            return self.decoded_bytes as i64;
        }
        // cc:51-:52 cut off
        (self.detection_depth as i64) + (self.decoded_bytes as i64) - (self.decode_bytes_read as i64)
    }

    /// cc:55-:68 `int DataDecode::get_decoded_data(const uint8_t** buf,
    /// uint32_t* size)` — the C returns the size on success, 0 on fail, and
    /// writes through the two out-pointers. The Rust face returns
    /// `Option<u32>` (None = the C's 0 return) and fills the two seats.
    ///
    /// # Safety
    ///
    /// `buf` and `size` must be valid, writable pointers (the C out-pointers);
    /// the caller must keep `buf`'s target alive for the duration of the call.
    pub unsafe fn get_decoded_data(&self, buf: *mut *const u8, size: *mut u32) -> Option<u32> {
        // cc:57-:60
        if self.decoded_bytes > 0 {
            unsafe { *size = self.decoded_bytes };
        } else {
            return None;
        }
        // cc:62-:65
        if !self.decode_ptr.is_null() {
            unsafe { *buf = self.decode_ptr };
        } else {
            return None;
        }
        // cc:67
        unsafe { Some(*size) }
    }
}
