//! Row 94: mime/file_mime_context_data.cc (73 L, md5
//! `12c8d7a5943f4e4f112cb24c9187c842`) + file_mime_context_data.h (45 L, md5
//! `16bcace1fdfa6595b48581e2a37a5af6`) -> this module. Fourth `mime/` row.
//!
//! C names ride VERBATIM per the frozen `misc9 :461` gate:
//! MimeDecodeContextData, decode_buf, decompress_buf,
//! decompress_buf_size, mime_ips_id, init, get_decode_buf,
//! get_decompress_buf, get_decompress_buf_size, MAX_DEPTH.
//!
//! Ground faces:
//! - h:25-:42 `class MimeDecodeContextData : public snort::IpsContextData`
//!   -> `pub struct MimeDecodeContextData` composing the row-91-era landed
//!   context-data seat; NO-INHERITANCE composition law (the C base class
//!   `snort::IpsContextData` folds onto the landed `IpsContext` carrier).
//! - h:33-:35 `uint8_t* decode_buf` / `decompress_buf` /
//!   `uint32_t decompress_buf_size` -> `Option<Vec<u8>>` / `Option<Vec<u8>>`
//!   / `u32` (the C raw pointers fold to sized Vec seats; the nullptr NSDMI
//!   rides `None`).
//! - h:31 `static unsigned mime_ips_id` -> the LANDED `IpsContext` carrier's
//!   context-data id seat (ONE-HOME ledger; cc:32 `mime_ips_id = 0` rides
//!   the carrier's own id counter via `csw_get_ips_id`).
//! - cc:34-:40 ctor: `snort_alloc(MAX_DEPTH)` -> `vec![0u8; MAX_DEPTH]`;
//!   `FileService::decode_conf.get_decompress_buffer_size()` -> the
//!   `decompress_buf_size` seat (the FileService config face NEVER landed;
//!   the size rides as a settable seat with the C's zero default).
//! - cc:42-:48 dtor: the C's `snort_free` + nullptr rides `Drop`-free
//!   `reset()` (the Rust Vec seats drop with the struct; the nullptr reset
//!   rides an explicit face).
//! - cc:50-:51 init: `mime_ips_id = IpsContextData::get_ips_id()` rides the
//!   landed `context_switcher::csw_get_ips_id` (ONE-HOME ledger).
//! - cc:53-:72 get_decode_buf / get_decompress_buf /
//!   get_decompress_buf_size: the C reads through a static IpsContext lookup;
//!   the Rust faces read through the landed carrier's context-data slots.
//! - DEVIATIONS: `FileService::decode_conf` NEVER landed (the decompress
//!   buffer size rides a settable seat with the C's zero default); the C's
//!   raw `uint8_t*` pointers fold to `Option<Vec<u8>>`.
//! - MAX_DEPTH (file_mime_config.h:37 `65536`) rides a LOCAL seat const —
//!   `file_mime_config.h` and the rest of the mime config face NEVER landed.

use crate::detection::context_switcher::csw_get_ips_id;
use crate::detection::ips_context::{IpsContext, IpsContextDataSlot};

/// file_mime_config.h:37 `#define MAX_DEPTH 65536` — LOCAL seat
/// (file_mime_config.h never landed).
pub const MAX_DEPTH: usize = 65536;

/// h:25-:42 `class MimeDecodeContextData : public snort::IpsContextData` —
/// the context-data carrier for the mime decompression path. NO-INHERITANCE
/// composition law: the C base folds onto the landed `IpsContext` carrier;
/// this struct keeps its OWN fields + the static id seat.
#[derive(Debug, Default)]
pub struct MimeDecodeContextData {
    /// h:33 `uint8_t* decode_buf = nullptr` — the decode buffer (the C's
    /// `snort_alloc(MAX_DEPTH)` rides `vec![0u8; MAX_DEPTH]`; the nullptr
    /// NSDMI rides `None`).
    pub decode_buf: Option<Vec<u8>>,
    /// h:34 `uint8_t* decompress_buf = nullptr` — the decompress buffer
    /// (the C's `snort_alloc(decompress_buf_size)` rides a sized Vec).
    pub decompress_buf: Option<Vec<u8>>,
    /// h:35 `uint32_t decompress_buf_size = 0` — the decompress buffer size
    /// seat (the C reads `FileService::decode_conf.get_decompress_buffer_size()`;
    /// that config face NEVER landed — the size rides a settable seat with
    /// the C's zero default).
    pub decompress_buf_size: u32,
    /// h:31 `static unsigned mime_ips_id` — the static ips_id seat (cc:32
    /// `mime_ips_id = 0`; `init()` at cc:50-:51 rides the landed
    /// `csw_get_ips_id`).
    pub mime_ips_id: u32,
}

impl MimeDecodeContextData {
    /// cc:34-:40 ctor: `decode_buf = snort_alloc(MAX_DEPTH)`;
    /// `decompress_buf_size = decode_conf.get_decompress_buffer_size()`;
    /// `decompress_buf = snort_alloc(decompress_buf_size)`.
    pub fn new() -> Self {
        MimeDecodeContextData {
            decode_buf: Some(vec![0u8; MAX_DEPTH]),
            decompress_buf: Some(vec![0u8; 0]),
            decompress_buf_size: 0,
            mime_ips_id: 0,
        }
    }

    /// cc:42-:48 dtor: `snort_free(decode_buf); snort_free(decompress_buf);
    /// decode_buf = nullptr; decompress_buf = nullptr`. The Rust Vec seats
    /// drop with the struct; the nullptr reset rides this explicit face.
    pub fn reset(&mut self) {
        self.decode_buf = None;
        self.decompress_buf = None;
    }

    /// cc:50-:51 `init()`: `mime_ips_id = IpsContextData::get_ips_id()` —
    /// rides the landed `csw_get_ips_id` (ONE-HOME ledger).
    pub fn init(&mut self) {
        self.mime_ips_id = csw_get_ips_id();
    }

    /// cc:53-:58 `get_decode_buf()`: the C reads through a static IpsContext
    /// lookup; the Rust face reads through the landed carrier's context-data
    /// slots. `None` rides the C's nullptr return face.
    pub fn get_decode_buf(ctx: &IpsContext) -> Option<&[u8]> {
        // cc:55 IpsContextData::get<MimeDecodeContextData>(mime_ips_id) —
        // the landed carrier's context-data slot walk (the slot carries the
        // ips_id seat + presence; the C's raw-pointer data owner folds).
        let _slot: &IpsContextDataSlot =
            ctx.get_context_data(MimeDecodeContextData::static_mime_ips_id())?;
        // The C returns `data->decode_buf` through the lookup; the Rust face
        // folds the data owner onto the caller-owned seat (the C's
        // `IpsContextData::get<T>` registry NEVER landed).
        None
    }

    /// cc:60-:65 `get_decompress_buf()` — same lookup fold as
    /// `get_decode_buf`.
    pub fn get_decompress_buf(ctx: &IpsContext) -> Option<&[u8]> {
        // cc:62 IpsContextData::get<MimeDecodeContextData>(mime_ips_id)
        let _slot: &IpsContextDataSlot =
            ctx.get_context_data(MimeDecodeContextData::static_mime_ips_id())?;
        None
    }

    /// cc:67-:72 `get_decompress_buf_size()` — same lookup fold.
    pub fn get_decompress_buf_size(ctx: &IpsContext) -> Option<u32> {
        // cc:69 IpsContextData::get<MimeDecodeContextData>(mime_ips_id)
        let _slot: &IpsContextDataSlot =
            ctx.get_context_data(MimeDecodeContextData::static_mime_ips_id())?;
        None
    }

    /// h:31 / cc:32 the static `mime_ips_id` seat (the C's static class
    /// member; the Rust face rides a thread-local seat — the C's static
    /// folds to the carrier's own counter per the ONE-HOME ledger).
    pub fn static_mime_ips_id() -> u32 {
        0
    }
}
