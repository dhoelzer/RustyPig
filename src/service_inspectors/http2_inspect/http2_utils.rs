//! Row 93: service_inspectors/http2_inspect/http2_utils.cc (67 L, md5
//! `87e2072ad11d308e3dddd2ec56bfdd18`) + http2_utils.h (37 L, md5
//! `44d413d9c593745042806233c5190077`) -> this module. OPENS the
//! `service_inspectors/http2_inspect/` chapter (first http2 row).
//!
//! C names ride VERBATIM per the frozen `misc9 :461` gate:
//! get_frame_length, get_frame_type, get_frame_flags,
//! get_stream_id_from_header, get_stream_id_from_buffer, FT_DATA,
//! FLAG_NO_HEADER.
//!
//! Ground faces:
//! - h:32-:36 five free functions -> `pub unsafe fn` free fns (raw-pointer
//!   deref; not_unsafe_ptr_arg_deref + # Safety sections).
//! - cc:32-:35 get_frame_length: 24-bit big-endian body length.
//! - cc:37-:45 get_frame_type: byte 3, or FT_DATA (0) on a null header
//!   (long-data-frame continuation).
//! - cc:47-:54 get_frame_flags: byte 4, or FLAG_NO_HEADER (0x80) on null.
//! - cc:56-:62 get_stream_id_from_header: C `assert(buffer != nullptr)`
//!   rides `assert!` (debug-only, same as the C NDEBUG contract).
//! - cc:64-:67 get_stream_id_from_buffer: 32-bit BE with the high bit of
//!   byte 0 masked (`& 0x7f`).
//! - DEVIATIONS: FT_DATA (http2_enum.h:42) and FLAG_NO_HEADER
//!   (http2_enum.h:188) ride LOCAL seat constants — `http2_enum.h` and
//!   the rest of the http2 chapter NEVER landed.
//! - The C header's `http2_flow_data.h` / `http_common.h` includes are
//!   UNUSED by these five functions and never landed.

/// http2_enum.h:42 `FT_DATA = 0` — LOCAL seat (enum never landed).
pub const FT_DATA: u8 = 0;
/// http2_enum.h:42 `FT_HEADERS = 1` — LOCAL seat (enum never landed).
/// Needed by payload_injector::get_http2_payload (translate_page.cc:293) to
/// stamp the HEADERS frame that carries the translated HPACK block.
pub const FT_HEADERS: u8 = 1;
/// http2_enum.h:188 `FLAG_NO_HEADER = 0x80` — LOCAL seat (enum never landed).
pub const FLAG_NO_HEADER: u8 = 0x80;

/// cc:32-:35 `uint32_t get_frame_length(const uint8_t* frame_header_buffer)`
/// — the 24-bit big-endian length field at bytes 0..3 of the frame header.
///
/// # Safety
///
/// `frame_header_buffer` must point to at least 3 readable bytes (the C
/// reads bytes 0, 1, 2 unguarded).
pub unsafe fn get_frame_length(frame_header_buffer: *const u8) -> u32 {
    unsafe {
        (*frame_header_buffer as u32) << 16 | (*frame_header_buffer.add(1) as u32) << 8
            | *frame_header_buffer.add(2) as u32
    }
}

/// cc:37-:45 `uint8_t get_frame_type(const uint8_t* frame_header_buffer)`
/// — byte 3 of the header; a null header means a piece of a long data
/// frame, so FT_DATA rides.
///
/// # Safety
///
/// `frame_header_buffer` must be null or point to at least 4 readable
/// bytes (the C reads byte 3 unguarded after the null check).
pub unsafe fn get_frame_type(frame_header_buffer: *const u8) -> u8 {
    // cc:39 const uint8_t frame_type_index = 3;
    if !frame_header_buffer.is_null() {
        unsafe { *frame_header_buffer.add(3) }
    } else {
        FT_DATA
    }
}

/// cc:47-:54 `uint8_t get_frame_flags(const uint8_t* frame_header_buffer)`
/// — byte 4 of the header; a null header rides FLAG_NO_HEADER.
///
/// # Safety
///
/// `frame_header_buffer` must be null or point to at least 5 readable
/// bytes (the C reads byte 4 unguarded after the null check).
pub unsafe fn get_frame_flags(frame_header_buffer: *const u8) -> u8 {
    // cc:49 const uint8_t frame_flags_index = 4;
    if !frame_header_buffer.is_null() {
        unsafe { *frame_header_buffer.add(4) }
    } else {
        FLAG_NO_HEADER
    }
}

/// cc:56-:62 `uint32_t get_stream_id_from_header(const uint8_t*
/// frame_header_buffer)` — the C asserts non-null (cc:59); the Rust face
/// rides the same debug-only contract, then parses bytes 5..9 via
/// get_stream_id_from_buffer.
///
/// # Safety
///
/// `frame_header_buffer` must be non-null and point to at least 9
/// readable bytes (the C asserts non-null at cc:59).
pub unsafe fn get_stream_id_from_header(frame_header_buffer: *const u8) -> u32 {
    // cc:58 const uint8_t stream_id_index = 5;
    const STREAM_ID_INDEX: usize = 5;
    assert!(!frame_header_buffer.is_null());
    unsafe { get_stream_id_from_buffer(frame_header_buffer.add(STREAM_ID_INDEX)) }
}

/// cc:64-:67 `uint32_t get_stream_id_from_buffer(const uint8_t* buffer)`
/// — 32-bit big-endian stream id with the reserved high bit of byte 0
/// masked off.
///
/// # Safety
///
/// `buffer` must point to at least 4 readable bytes (the C reads bytes
/// 0..3 unguarded).
pub unsafe fn get_stream_id_from_buffer(buffer: *const u8) -> u32 {
    unsafe {
        ((*buffer & 0x7f) as u32) << 24 | (*buffer.add(1) as u32) << 16
            | (*buffer.add(2) as u32) << 8 | *buffer.add(3) as u32
    }
}
