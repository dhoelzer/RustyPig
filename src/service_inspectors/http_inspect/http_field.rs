// http_field - ported from service_inspectors/http_inspect/http_field.h (83 L)
//              +           service_inspectors/http_inspect/http_field.cc (116 L)
// Original header: 83 lines, md5: 1305b414349761d82a4cafc4a85cb578 @ fe29cbe7403a
// Original source: 116 lines, md5: e4d4c96eea088fe27b4ca6d5ddbdbeab @ fe29cbe7403a
//
// Row 895 — the HTTP Field seat. The ground `Field` class (h:36-:69) is
// the borrowed-pointer / status-code carrier for a single parsed piece
// of the HTTP message. The header comment (h:33-:35) states the law:
// "Length values <= 0 are StatusCode values and imply that the start
// pointer is meaningless. Never use the start pointer without verifying
// that length > 0."
//
// Ground test: NONE dedicated (the ground http_inspect/test/ carries no
// http_field test). The twin tests/http_field_parity_test.rs rides the
// ground-pair md5 identity + line counts + the landed faces.
//
// Deviations (documented):
// - The C++ `Field` models a BORROWED pointer (const uint8_t* strt) with
//   an optional owned-buffer flag (own_the_buffer). Rust has no borrowed
//   raw pointer with lifetime elision that survives copy, so the port
//   models the borrowed face as `start: Option<*const u8>` (the raw
//   pointer is only meaningful when len > 0, per the h:33-:35 law) and
//   the owned-buffer face as `owned: Option<Vec<u8>>` (the Drop law: the
//   owned Vec frees its buffer when the Field drops, mirroring the C++
//   ~Field() { if (own_the_buffer) delete[] strt; } at cc:48).
// - The C++ `Field& operator=(const Field&) = delete` (h:46) rides the
//   Rust non-Copy + non-Clone derivation (the port does not impl Clone;
//   assignment of a borrowed Field is a compile error, matching the
//   C++ deleted-assignment law).
// - The C++ `Field()` default constructor (h:43) sets len =
//   STAT_NOT_COMPUTE, strt = nullptr, own_the_buffer = false,
//   was_accumulated = false (h:64-:68 field initializers). The Rust
//   `Field::new()` reproduces these defaults; `Default` rides new().
// - The C++ `static const Field FIELD_NULL` (h:39, cc:33) is
//   `Field { STAT_NO_SOURCE }` — the Rust `Field::FIELD_NULL` const
//   reproduces this (len = STAT_NO_SOURCE = -16, start = None,
//   owned = None).
// - The C++ `set(int32_t, const uint8_t*, bool)` / `set(const Field&)` /
//   `set(StatusCode)` / `set(int32_t)` overloads (h:51-:54) ride Rust
//   `set_borrowed` / `set_from` / `set_status` / `set_status_i32`
//   methods (the Rust no-overload law; the house naming law).
// - The C++ `reset()` (cc:70-:78) frees the owned buffer if present,
//   then resets all fields. The Rust `reset()` mirrors this (drops the
//   owned Vec — the Drop law — then resets len/start/was_accumulated).
// - The C++ `print()` (cc:80-:114, REG_TEST only) is DEFERRED (the
//   REG_TEST face depends on HttpTestManager::get_print_amount() /
//   get_print_hex(), which are not yet ported; the cite is at the site
//   below).
// - The `MimeBufs` struct (h:71-:79) and `MimeFormData` alias (h:81)
//   ride Rust faces (the C++ struct-of-two-Fields + the
//   vector-of-pairs alias).

use crate::service_inspectors::http_inspect::http_common::StatusCode;

/// The C++ `Field` class (h:36-:69) — the borrowed-pointer / status-code
/// carrier for a single parsed piece of the HTTP message. C names
/// VERBATIM.
///
/// The h:33-:35 law: "Length values <= 0 are StatusCode values and imply
/// that the start pointer is meaningless. Never use the start pointer
/// without verifying that length > 0."
pub struct Field {
    /// h:64 `const uint8_t* strt = nullptr` — the borrowed start pointer.
    /// Only meaningful when len > 0 (the h:33-:35 law). The Rust face is
    /// `Option<*const u8>` (the raw pointer is only present when a buffer
    /// is borrowed or owned).
    start: Option<*const u8>,
    /// h:65 `int32_t len = HttpCommon::STAT_NOT_COMPUTE` — the length, or
    /// a StatusCode when <= 0.
    len: i32,
    /// h:66 `bool own_the_buffer = false` — the owned-buffer flag. The
    /// Rust face is `Option<Vec<u8>>` (the Drop law: the owned Vec frees
    /// its buffer when the Field drops, mirroring the C++ ~Field() at
    /// cc:48).
    owned: Option<Vec<u8>>,
    /// h:68 `bool was_accumulated = false` — the accumulation flag. The
    /// cc:67 FIXIT-M comment ("find better place for the attribute,
    /// replace it with actual number of bytes processed") is carried.
    was_accumulated: bool,
}

impl Field {
    /// h:39 `static const Field FIELD_NULL` (cc:33 `Field { STAT_NO_SOURCE }`)
    /// — the Rust const face reproduces this (len = STAT_NO_SOURCE = -16,
    /// start = None, owned = None).
    pub const FIELD_NULL: Field = Field {
        start: None,
        len: StatusCode::STAT_NO_SOURCE as i32,
        owned: None,
        was_accumulated: false,
    };

    /// h:43 `Field() = default` with the h:64-:68 field initializers:
    /// len = STAT_NOT_COMPUTE, strt = nullptr, own_the_buffer = false,
    /// was_accumulated = false.
    pub fn new() -> Self {
        Self {
            start: None,
            len: StatusCode::STAT_NOT_COMPUTE as i32,
            owned: None,
            was_accumulated: false,
        }
    }

    /// h:41 `Field(int32_t data_length, const uint8_t* data_start, bool
    /// own_the_buffer_ = false)` — the borrowed-pointer constructor. The
    /// cc:38-:39 asserts (data_start == nullptr iff data_length <= 0,
    /// and data_start != nullptr iff data_length >= 0) ride the Rust
    /// debug_assert. The owned case takes ownership of the caller's
    /// heap buffer (the C++ delete[] correspondence: Vec::from_raw_parts).
    pub fn new_borrowed(data_length: i32, data_start: *const u8, own_the_buffer: bool) -> Self {
        debug_assert!(!((data_start.is_null()) && (data_length > 0)));
        debug_assert!(!((!data_start.is_null()) && (data_length < 0)));
        let owned = if own_the_buffer && data_length > 0 {
            Some(unsafe {
                Vec::from_raw_parts(
                    data_start as *mut u8,
                    data_length as usize,
                    data_length as usize,
                )
            })
        } else {
            None
        };
        Self {
            start: Some(data_start),
            len: data_length,
            owned,
            was_accumulated: false,
        }
    }

    /// h:42 `explicit Field(int32_t length) : len(length) { assert(length<=0); }`
    /// — the status-code-only constructor.
    pub fn new_status(length: i32) -> Self {
        debug_assert!(length <= 0);
        Self {
            start: None,
            len: length,
            owned: None,
            was_accumulated: false,
        }
    }

    /// h:49 `int32_t length() const { return len; }`
    pub fn length(&self) -> i32 {
        self.len
    }

    /// h:50 `const uint8_t* start() const { return strt; }` — the borrowed
    /// start pointer. The h:33-:35 law: only meaningful when length() > 0.
    pub fn start(&self) -> Option<*const u8> {
        self.start
    }

    /// h:51 `void set(int32_t data_length, const uint8_t* data_start, bool
    /// own_the_buffer_ = false)` — the cc:42-:51 asserts ride the Rust
    /// debug_assert (len == STAT_NOT_COMPUTE, strt == nullptr,
    /// data_start != nullptr, data_length >= 0).
    pub fn set_borrowed(&mut self, data_length: i32, data_start: *const u8, own_the_buffer: bool) {
        debug_assert!(self.len == StatusCode::STAT_NOT_COMPUTE as i32);
        debug_assert!(self.start.is_none());
        debug_assert!(!data_start.is_null());
        debug_assert!(data_length >= 0);
        self.start = Some(data_start);
        self.len = data_length;
        if own_the_buffer && data_length > 0 {
            self.owned = Some(unsafe {
                Vec::from_raw_parts(
                    data_start as *mut u8,
                    data_length as usize,
                    data_length as usize,
                )
            });
        }
    }

    /// h:52 `void set(const Field& f)` — the cc:61-:68 copy face. The C++
    /// does NOT copy own_the_buffer (cc:67: "Both Fields cannot be
    /// responsible for deleting the buffer so do not copy own_the_buffer").
    pub fn set_from(&mut self, f: &Field) {
        debug_assert!(self.len == StatusCode::STAT_NOT_COMPUTE as i32);
        debug_assert!(self.start.is_none());
        self.start = f.start;
        self.len = f.len;
        // own_the_buffer NOT copied (cc:67).
    }

    /// h:53 `void set(HttpCommon::StatusCode stat_code)` — the cc:53-:59
    /// status-code face. The asserts ride the Rust debug_assert.
    pub fn set_status(&mut self, stat_code: StatusCode) {
        debug_assert!(self.len == StatusCode::STAT_NOT_COMPUTE as i32);
        debug_assert!(self.start.is_none());
        debug_assert!((stat_code as i32) <= 0);
        self.len = stat_code as i32;
    }

    /// h:54 `void set(int32_t data_length) { set(static_cast<HttpCommon::StatusCode>(data_length)); }`
    /// — the C++ static_cast rides a transmute (the repr(i32) enum seat).
    pub fn set_status_i32(&mut self, data_length: i32) {
        let code = if data_length == StatusCode::STAT_NO_SOURCE as i32 {
            StatusCode::STAT_NO_SOURCE
        } else if data_length == StatusCode::STAT_NOT_CONFIGURED as i32 {
            StatusCode::STAT_NOT_CONFIGURED
        } else if data_length == StatusCode::STAT_NOT_COMPUTE as i32 {
            StatusCode::STAT_NOT_COMPUTE
        } else if data_length == StatusCode::STAT_PROBLEMATIC as i32 {
            StatusCode::STAT_PROBLEMATIC
        } else if data_length == StatusCode::STAT_NOT_PRESENT as i32 {
            StatusCode::STAT_NOT_PRESENT
        } else if data_length == StatusCode::STAT_EMPTY_STRING as i32 {
            StatusCode::STAT_EMPTY_STRING
        } else if data_length == StatusCode::STAT_OTHER as i32 {
            StatusCode::STAT_OTHER
        } else {
            // The C++ static_cast is a reinterpret; out-of-range values
            // are UB in C++ and ride the STAT_NOT_COMPUTE fallback here
            // (the safe-seat law).
            StatusCode::STAT_NOT_COMPUTE
        };
        self.set_status(code);
    }

    /// h:55 `void reset()` — the cc:70-:78 face. Frees the owned buffer if
    /// present, then resets all fields.
    pub fn reset(&mut self) {
        self.owned = None; // Drop frees the owned buffer (the C++ delete[])
        self.start = None;
        self.len = StatusCode::STAT_NOT_COMPUTE as i32;
        self.was_accumulated = false;
    }

    /// h:56 `void set_accumulation(bool is_accum) { was_accumulated = is_accum; }`
    pub fn set_accumulation(&mut self, is_accum: bool) {
        self.was_accumulated = is_accum;
    }

    /// h:57 `bool is_accumulated() const { return was_accumulated; }`
    pub fn is_accumulated(&self) -> bool {
        self.was_accumulated
    }
}

impl Default for Field {
    fn default() -> Self {
        Self::new()
    }
}

/// h:71-:79 `struct MimeBufs` — the C++ struct-of-two-Fields. The Rust
/// face reproduces the two-Field struct + the constructor.
pub struct MimeBufs {
    /// h:73 `Field file`
    pub file: Field,
    /// h:74 `Field vba`
    pub vba: Field,
}

impl MimeBufs {
    /// h:75-:78 the MimeBufs constructor (file(file_len, file_buf,
    /// file_own), vba(vba_len, vba_buf, vba_own)).
    pub fn new(
        file_len: i32,
        file_buf: *const u8,
        file_own: bool,
        vba_len: i32,
        vba_buf: *const u8,
        vba_own: bool,
    ) -> Self {
        Self {
            file: Field::new_borrowed(file_len, file_buf, file_own),
            vba: Field::new_borrowed(vba_len, vba_buf, vba_own),
        }
    }
}

/// h:81 `using MimeFormData = std::vector<std::pair<std::string, std::string>>`
/// — the Rust type alias.
pub type MimeFormData = Vec<(String, String)>;

// ---------------------------------------------------------------------------
// DEFERRED faces
// ---------------------------------------------------------------------------
// cc:80-:114 `Field::print(FILE*, const char*)` (REG_TEST only) — the
// REG_TEST face depends on HttpTestManager::get_print_amount() /
// get_print_hex(), which are not yet ported. DEFERRED (cited here).