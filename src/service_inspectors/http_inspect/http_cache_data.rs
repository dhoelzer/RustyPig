//! http_cache_data — ported from service_inspectors/http_inspect/http_cache_data.h
//!
//! Ground: http_cache_data.h 89 L / 2715 B / md5 57af70d0e2156776f2bd18b48bbaa07f
//! @ fe29cbe7403a.  No .cc sibling (header-only).
//!
//! Row 902.  The HTTP cache-data seat: 5 consumers; gates http_context_data
//! (12 cons) + http_uri_norm (5 cons) -> http_uri (5) -> http_msg_request (12).
//!
//! Faces landed:
//!   - MAX_REQUEST_LINE_LOG_LEN = 256 (h:31)
//!   - HX_REQUEST_LINE_SUFFIX_LEN = 7 (h:32, sizeof(" HTTP/1.1") - 1)
//!   - HTTP_FIRST_TMP_BUFFER (h:33) and HTTP_TMP_BUFFER_CNT (h:34-:35)
//!   - get_tmp_buffer_index<BUFFER_TYPE>() constexpr (h:37-:43)
//!   - HttpTmpBuffer struct (h:45-:57): Field + String + u32, with clear()
//!   - HttpTmpBufferCache struct (h:59-:87): Vec<HttpTmpBuffer> + 4 Field
//!     sidecars, with clear()
//!
//! Deviations:
//!   - The C `std::array<std::unique_ptr<HttpTmpBuffer>, HTTP_TMP_BUFFER_CNT>`
//!     becomes `Vec<HttpTmpBuffer>` (the Rust seat owns the data directly;
//!     no unique_ptr indirection).  The clear() face iterates the Vec.
//!   - The C `template<unsigned BUFFER_TYPE> constexpr unsigned
//!     get_tmp_buffer_index()` becomes a `const fn` (Rust has no constexpr
//!     template; the index computation is `buffer_type - HTTP_FIRST_TMP_BUFFER`).
//!   - The C `static_assert(index < HTTP_TMP_BUFFER_CNT)` becomes a
//!     debug_assert (Rust const fn cannot assert at compile time without
//!     unstable features).

use crate::service_inspectors::http_inspect::http_enum::{
    HttpRuleOpt, HTTP__BUFFER_MAX, HTTP__TMP_BUFFER_MAX,
};
use crate::service_inspectors::http_inspect::http_field::Field;

/// h:31 `static constexpr int32_t MAX_REQUEST_LINE_LOG_LEN = 256;`
pub const MAX_REQUEST_LINE_LOG_LEN: i32 = 256;

/// h:32 `static constexpr int32_t HX_REQUEST_LINE_SUFFIX_LEN =
/// static_cast<int32_t>(sizeof(" HTTP/1.1")) - 1;`
/// = 8 - 1 = 7.
pub const HX_REQUEST_LINE_SUFFIX_LEN: i32 = 7;

/// h:33 `static constexpr unsigned HTTP_FIRST_TMP_BUFFER =
/// HttpEnums::HTTP__BUFFER_MAX + 1;`
/// HTTP__BUFFER_MAX = BUFFER_VBA_DATA = 21 (HttpRuleOpt).  The C sentinel
/// is an enum value; the Rust const is computed from it.
pub const HTTP_FIRST_TMP_BUFFER: u32 = 22; // HTTP__BUFFER_MAX (21) + 1

/// h:34-:35 `static constexpr unsigned HTTP_TMP_BUFFER_CNT =
/// HttpEnums::HTTP__TMP_BUFFER_MAX - HttpEnums::HTTP__BUFFER_MAX;`
/// = 39 - 21 = 18.
pub const HTTP_TMP_BUFFER_CNT: u32 = 18;

/// h:37-:43 `template<unsigned BUFFER_TYPE> constexpr unsigned
/// get_tmp_buffer_index()`.  The C face uses a template parameter + static_assert;
/// the Rust face is a const fn with a debug_assert.
pub const fn get_tmp_buffer_index(buffer_type: u32) -> u32 {
    let index = buffer_type - HTTP_FIRST_TMP_BUFFER;
    debug_assert!(index < HTTP_TMP_BUFFER_CNT, "buffer_type out of range");
    index
}

/// h:45-:57 `struct HttpTmpBuffer`.
pub struct HttpTmpBuffer {
    /// h:54 `Field field;`
    pub field: Field,
    /// h:55 `std::string text;`
    pub text: String,
    /// h:56 `uint32_t num = 0;`
    pub num: u32,
}

impl HttpTmpBuffer {
    /// h:47-:52 `void clear()`.
    pub fn clear(&mut self) {
        self.field.reset();
        self.text.clear();
        self.num = 0;
    }
}

/// h:59-:87 `struct HttpTmpBufferCache`.
pub struct HttpTmpBufferCache {
    /// h:74 `std::array<std::unique_ptr<HttpTmpBuffer>, HTTP_TMP_BUFFER_CNT>
    /// tmp_bufs;` — the Rust face is a Vec (owned directly; no unique_ptr).
    pub tmp_bufs: Vec<HttpTmpBuffer>,
    /// h:77 `Field decoded_path;` — sidecar for decoded URI path.
    pub decoded_path: Field,
    /// h:80 `Field long_value_header;` — sidecar for DETAIL_119_302.
    pub long_value_header: Field,
    /// h:83 `Field unsafe_header;` — sidecar for DETAIL_119_304.
    pub unsafe_header: Field,
    /// h:86 `Field malformed_header;` — sidecar for DETAIL_119_305.
    pub malformed_header: Field,
}

impl HttpTmpBufferCache {
    /// h:61-:72 `void clear()`.  Clears each tmp_buf slot + the 4 sidecars.
    pub fn clear(&mut self) {
        for slot in &mut self.tmp_bufs {
            slot.clear();
        }
        self.decoded_path.reset();
        self.long_value_header.reset();
        self.unsafe_header.reset();
        self.malformed_header.reset();
    }

    /// Create a new cache with HTTP_TMP_BUFFER_CNT slots.
    pub fn new() -> Self {
        Self {
            tmp_bufs: {
                let mut v = Vec::with_capacity(HTTP_TMP_BUFFER_CNT as usize);
                for _ in 0..HTTP_TMP_BUFFER_CNT {
                    v.push(HttpTmpBuffer::default());
                }
                v
            },
            decoded_path: Field::new(),
            long_value_header: Field::new(),
            unsafe_header: Field::new(),
            malformed_header: Field::new(),
        }
    }
}
impl Default for HttpTmpBuffer {
    fn default() -> Self {
        Self {
            field: Field::new(),
            text: String::new(),
            num: 0,
        }
    }
}

impl Default for HttpTmpBufferCache {
    fn default() -> Self {
        Self::new()
    }
}
