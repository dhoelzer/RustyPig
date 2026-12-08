//! Row 92: mime/decode_bit.cc (70 L, md5
//! `88c5963b59ac105b7624645659370c98`) + decode_bit.h (42 L, md5
//! `a256b6028d65324ac9fd780d67be6d5e`) -> this module. THIRD `mime/` row
//! (row 84 = file_mime_form_data, row 91 = decode_base).
//!
//! C names ride VERBATIM per the frozen `misc9 :461` gate: BitDecode,
//! decode_data, reset_decode_state, decode_depth.
//!
//! Ground faces:
//! - h:27-:39 `class BitDecode : public DataDecode` -> `pub struct
//!   BitDecode` COMPOSING the row-91 `DataDecode` seat (no-inheritance
//!   composition law: the C base field lands as a named base field).
//! - h:38 `int decode_depth` -> `pub decode_depth: i32`.
//! - cc:27-:30 `reset_decode_state()` -> `pub fn reset_decode_state`
//!   (rides the base reset_decoded_bytes).
//! - cc:32-:61 `decode_data(start, end, decode_buf)` -> `pub fn
//!   decode_data(&mut self, start: *const u8, end: *const u8) ->
//!   DecodeResult`; the C's third param `uint8_t*` is UNUSED in the body
//!   (cc:32) so the Rust face omits it, cited in KNOWN DEVIATIONS. The
//!   C's `end - start` pointer diff rides `end.offset_from(start)`
//!   (unsigned-safe usize).
//! - cc:63-:68 ctor -> `pub fn new(max_depth, detect_depth)` composing
//!   `DataDecode::new(max_depth, detect_depth)` then the C's three
//!   field writes.
//! - DEVIATIONS: the C `override` keywords ride Rust's plain method names
//!   (no vtable to override in composition).

use super::decode_base::{DataDecode, DecodeResult};

/// h:27-:39 `class BitDecode : public DataDecode` — the bit-level email
/// attachment decoder.
#[derive(Debug)]
pub struct BitDecode {
    /// h:54-:57 the composed row-91 base seat (C `public DataDecode`).
    pub base: DataDecode,
    /// h:38 `int decode_depth;` (C private)
    pub decode_depth: i32,
}

impl BitDecode {
    /// cc:63-:68 `BitDecode::BitDecode(int max_depth, int detect_depth) :
    /// DataDecode(max_depth, detect_depth)` — the C then zeroes
    /// decode_bytes_read and decoded_bytes (already zero from the base
    /// ctor) and stores decode_depth = max_depth.
    pub fn new(max_depth: i32, detect_depth: i32) -> Self {
        Self {
            base: DataDecode::new(max_depth, detect_depth),
            decode_depth: max_depth,
        }
    }

    /// cc:27-:30 `void BitDecode::reset_decode_state()` — rides the base
    /// `reset_decoded_bytes` (the C override calls exactly that).
    pub fn reset_decode_state(&mut self) {
        self.base.reset_decoded_bytes();
    }

    /// cc:32-:61 `DecodeResult BitDecode::decode_data(const uint8_t* start,
    /// const uint8_t* end, uint8_t*)` — the C's unused third param is
    /// omitted (KNOWN DEVIATIONS). Returns the row-91 DecodeResult.
    ///
    /// # Safety
    ///
    /// `start` and `end` must be valid pointers into the same allocation
    /// with `end >= start` (the C's `end - start` pointer diff, cc:35).
    pub unsafe fn decode_data(&mut self, start: *const u8, end: *const u8) -> DecodeResult {
        // cc:34-:35
        let act_size: u32 = unsafe { end.offset_from(start) } as u32;

        // cc:37-:49 (the C's bytes_avail initialiser at cc:34 is dead —
        // every path assigns before use or returns; rustc dead_assign.
        // Landed as a single-assignment if/else expression per clippy
        // unneeded_late_init.)
        let bytes_avail: u32 = if self.decode_depth == 0 {
            act_size
        } else if (self.decode_depth as u32) > self.base.decode_bytes_read {
            (self.decode_depth as u32) - self.base.decode_bytes_read
        } else {
            self.reset_decode_state();
            return DecodeResult::DecodeExceeded;
        };

        // cc:51-:54
        let act_size = if act_size > bytes_avail { bytes_avail } else { act_size };

        // cc:56-:58
        self.base.decoded_bytes = act_size;
        self.base.decode_ptr = start;
        self.base.decode_bytes_read += act_size;

        // cc:60
        DecodeResult::DecodeSuccess
    }
}
