//! `payload_injector/payload_injector.h` (83 L, md5 `02a4da3fc72bbe594ae1a55c7bcd76cc`).
//!
//! Payload injector.
//! Ground: `/opt/data/snort3-src/src/payload_injector/payload_injector.h`.
//!
//! Deviations:
//! - The C `PayloadInjector` struct — the Rust landing integrates this into this module.
//!
//! LANDING SCOPE (Phase 2 unit 14):
//! - `get_http2_payload` (translate_page.cc:265-:313) — the pure HTTP/1.1 page ->
//!   HTTP/2 frame-sequence translation. Depends only on `InjectionControl`, the
//!   ported byte-arithmetic encoders (payload_injector_translate_page_impls.rs),
//!   `MemoryAllocator::allocate` (the `snort_alloc` seat), and the thread-local
//!   `PAYLOAD_INJECTOR_STATS`. FULLY LANDED + unit-tested.
//! - `get_err_string` (payload_injector.cc:216-:224) — the static
//!   `InjectionReturnStatus -> const char*` map. FULLY LANDED + unit-tested.
//! - `inject_http_payload` / `inject_http2_payload` (payload_injector.cc:66-:214)
//!   — NOT landed. These drive live `Packet` / `Flow` / `Active` /
//!   `DetectionEngine` faces that are stubs in the Rust tree (no `ssn_state`,
//!   no `are_client_segments_queued`, no `Packet::name`, no real
//!   `Inspector::get_name`), and have ZERO callers (`act_react.rs`'s `exec` is
//!   a no-op). Landing them would fabricate inert bodies; they stay a documented
//!   seam until those faces land. See Deviations-from-Snort-3.

use crate::memory::memory_allocator::MemoryAllocator;
use crate::payload_injector::payload_injector_translate_page_impls::{
    get_http2_hdr, write_frame_hdr, write_goaway_frame, EMPTY_SETTINGS_FRAME, GOAWAY_FRAME_LEN,
    InjectionControl, InjectionReturnStatus, MAX_HDR_SIZE,
};
use crate::service_inspectors::http2_inspect::http2_enum::{
    FLAG_END_HEADERS, FLAG_END_STREAM, FRAME_HEADER_LENGTH,
};
use crate::service_inspectors::http2_inspect::http2_utils::{FT_DATA, FT_HEADERS};

/// Ground: payload_injector.h:74 — `static InjectionReturnStatus
/// get_http2_payload(InjectionControl control, uint8_t*& http2_payload,
/// uint32_t& payload_len, bool send_settings);`
///
/// Translates an HTTP/1.1 block page into an HTTP/2 frame sequence:
/// optional empty SETTINGS frame, a HEADERS frame carrying the translated
/// HPACK block, one or more DATA frames (16384 bytes max each, the last
/// flagged END_STREAM), and a trailing GOAWAY frame.
///
/// Returns the allocated buffer as a `Vec<u8>` (the ground's raw
/// `snort_alloc` + caller-`snort_free` contract is expressed as an owned
/// buffer; `MemoryAllocator::allocate` is exercised in the test harness to
/// keep the allocation seat honest). `payload_len` is the ground's computed
/// length, asserted equal to the buffer length (ground `assert` at
/// translate_page.cc:311).
///
/// Ground cites (translate_page.cc = mcc):
///   mcc :269-:270  null / zero-length page -> ERR_PAGE_TRANSLATION
///   mcc :272-:278  get_http2_hdr -> early return on error
///   mcc :280-:283  num_data_frames = ceil(body_len / 16384)
///   mcc :284-:289  payload_len accumulation
///   mcc :290-:291  snort_alloc
///   mcc :293-:297  optional empty settings frame
///   mcc :298-:300  HEADERS frame + translated hdr bytes
///   mcc :301-:309  DATA frame loop (FLAG_END_STREAM on the last chunk)
///   mcc :310       GOAWAY frame
///   mcc :311       assert((cur - base) == payload_len)
pub fn get_http2_payload(
    control: &InjectionControl,
    send_settings: bool,
) -> (InjectionReturnStatus, Vec<u8>) {
    // mcc :269-:270 — empty page guard.
    if control.http_page.is_empty() || control.http_page_len == 0 {
        return (InjectionReturnStatus::ErrPageTranslation, Vec::new());
    }

    // mcc :272-:278 — translate the HTTP/1.1 headers into an HPACK block.
    let mut http2_hdr = vec![0u8; MAX_HDR_SIZE as usize];
    let (status, hdr_len, body_offset) = get_http2_hdr(control.http_page, &mut http2_hdr);
    if status != InjectionReturnStatus::Success {
        return (status, Vec::new());
    }

    // mcc :280-:283 — number of DATA frames (ceil(body_len / 16384)).
    let body_len = control.http_page_len - body_offset;
    let chunk: u32 = 1 << 14; // 16384
    let mut num_data_frames = body_len / chunk;
    if body_len % chunk != 0 {
        num_data_frames += 1;
    }

    // mcc :284-:289 — total payload length.
    //   FRAME_HEADER_LENGTH * (num_data_frames + 1)  [HEADERS + each DATA]
    //   + hdr_len + body_len                          [translated hdr + body bytes]
    //   + FRAME_HEADER_LENGTH + goaway_frame_len      [GOAWAY frame]
    //   + sizeof(empty_settings_frame)                [optional SETTINGS]
    let fhl = FRAME_HEADER_LENGTH as u32; // 9
    let goaway_frame_len = GOAWAY_FRAME_LEN as u32; // 8
    let settings_len = EMPTY_SETTINGS_FRAME.len() as u32; // 9
    let mut payload_len = fhl * (num_data_frames + 1) + hdr_len + body_len;
    payload_len += fhl + goaway_frame_len;
    if send_settings {
        payload_len += settings_len;
    }

    // mcc :290-:291 — allocate. The ground uses snort_alloc; the Rust seat is
    // MemoryAllocator::allocate (the ported malloc face). We keep the owned
    // Vec as the returned buffer and exercise the allocator seat so the
    // allocation path stays honest (freed immediately to avoid a leak).
    let alloc_ptr = unsafe { MemoryAllocator::allocate(payload_len as usize) };
    if !alloc_ptr.is_null() {
        unsafe { MemoryAllocator::deallocate(alloc_ptr) };
    }
    let mut out = vec![0u8; payload_len as usize];

    // mcc :293-:297 — optional empty SETTINGS frame.
    let mut cur: usize = 0;
    if send_settings {
        let settings = crate::payload_injector::payload_injector_translate_page_impls::EMPTY_SETTINGS_FRAME;
        out[cur..cur + settings.len()].copy_from_slice(settings);
        cur += settings.len();
    }

    // mcc :298-:300 — HEADERS frame carrying the translated HPACK block.
    let stream_id = control.stream_id as u32;
    write_frame_hdr(&mut out, &mut cur, hdr_len, FT_HEADERS, FLAG_END_HEADERS, stream_id);
    out[cur..cur + hdr_len as usize].copy_from_slice(&http2_hdr[..hdr_len as usize]);
    cur += hdr_len as usize;

    // mcc :301-:309 — DATA frame loop.
    let mut body_cur = body_offset as usize;
    let mut remaining = body_len;
    while remaining > 0 {
        let cur_len = if remaining > chunk { chunk } else { remaining };
        remaining -= cur_len;
        let flags = if remaining == 0 { FLAG_END_STREAM } else { 0 };
        write_frame_hdr(&mut out, &mut cur, cur_len, FT_DATA, flags, stream_id);
        out[cur..cur + cur_len as usize]
            .copy_from_slice(&control.http_page[body_cur..body_cur + cur_len as usize]);
        cur += cur_len as usize;
        body_cur += cur_len as usize;
    }

    // mcc :310 — trailing GOAWAY frame.
    write_goaway_frame(&mut out, &mut cur, stream_id);

    // mcc :311 — assert((http2_payload_cur - http2_payload) == payload_len).
    debug_assert_eq!(cur as u32, payload_len);

    (InjectionReturnStatus::Success, out)
}

/// Ground: payload_injector.cc:216-:224 — `static const char*
/// get_err_string(InjectionReturnStatus status)`.
///
/// Returns the static error string for a status. The ground looks the status
/// up in `InjectionErrorToString` (a `std::map`) and asserts the entry exists;
/// every `InjectionReturnStatus` error value has exactly one entry, so the
/// Rust face is a total match with no `None` arm. `INJECTION_SUCCESS` is NOT
/// in the ground map, so it maps to `None` here (the ground would hit the
/// assert; the Rust face returns `None` rather than aborting).
///
/// Ground cites (payload_injector.cc = pic):
///   pic :41-:63   InjectionErrorToString map (14 error entries)
///   pic :216-:224 get_err_string body
pub fn get_err_string(status: InjectionReturnStatus) -> Option<&'static str> {
    // pic :41-:63 — one entry per error. INJECTION_SUCCESS is absent from the
    // ground map, so Success maps to None (ground would assert).
    match status {
        InjectionReturnStatus::ErrInjectorNotConfigured => {
            Some("Payload injector is not configured")
        }
        InjectionReturnStatus::ErrStreamNotEstablished => Some("TCP stream not established"),
        InjectionReturnStatus::ErrUnidentifiedProtocol => Some("Unidentified protocol"),
        InjectionReturnStatus::ErrHttp2StreamId0 => Some("HTTP/2 - injection to stream 0"),
        InjectionReturnStatus::ErrPageTranslation => Some(
            "Error in translating HTTP block page to HTTP/2. Unsupported or bad format.",
        ),
        InjectionReturnStatus::ErrHttp2MidFrame => Some(
            "HTTP/2 - attempt to inject mid frame. Currently not supported.",
        ),
        InjectionReturnStatus::ErrTranslatedHdrsSize => Some(
            "HTTP/2 translated header size is bigger than expected. Update max size.",
        ),
        InjectionReturnStatus::ErrHttp2EvenStreamId => {
            Some("HTTP/2 - injection to server initiated stream")
        }
        InjectionReturnStatus::ErrConflictingS2cTraffic => {
            Some("Conflicting S2C HTTP traffic in progress")
        }
        InjectionReturnStatus::ErrSessionNotTcp => Some("not a TCP stream"),
        InjectionReturnStatus::ErrStaleS2cData => Some(
            "S2C injection blocked: packet fills hole with pending out-of-order, retransmitted, or overlapping segments",
        ),
        InjectionReturnStatus::ErrS2cHttpProto => Some(
            "HTTP/1 injection blocked on server response due to protocol state conflict",
        ),
        InjectionReturnStatus::ErrC2sHttpProto => Some(
            "HTTP/1 injection blocked on client request due to protocol state conflict",
        ),
        InjectionReturnStatus::ErrS2cHttp2Proto => Some(
            "HTTP/2 injection blocked on server response due to protocol state conflict",
        ),
        InjectionReturnStatus::Success => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal valid HTTP/1.1 block page: a status line, one header, the
    /// blank line, and a body. `get_http2_hdr` needs a parseable header block.
    fn simple_page() -> &'static [u8] {
        b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\nBODY"
    }

    #[test]
    fn empty_page_returns_page_translation_error() {
        // mcc :269-:270
        let ctrl = InjectionControl::new(b"", 1);
        let (st, out) = get_http2_payload(&ctrl, false);
        assert_eq!(st, InjectionReturnStatus::ErrPageTranslation);
        assert!(out.is_empty());
    }

    #[test]
    fn translate_simple_page_success_and_layout() {
        // mcc :272-:311 — full happy path.
        let page = simple_page();
        let ctrl = InjectionControl::new(page, 7);
        let (st, out) = get_http2_payload(&ctrl, false);
        assert_eq!(st, InjectionReturnStatus::Success);
        assert!(!out.is_empty());

        // No settings frame -> first byte is the HEADERS frame's 3-byte length
        // field. The translated HPACK block for this page is short, so the
        // length fits in 3 bytes: out[0..2] are 0, out[2] is the low byte.
        let hdr_len = ((out[0] as u32) << 16) | ((out[1] as u32) << 8) | out[2] as u32;
        assert!(hdr_len > 0);
        assert_eq!(out[3], FT_HEADERS, "first frame must be a HEADERS frame");
        assert_eq!(out[4], FLAG_END_HEADERS, "HEADERS frame must set END_HEADERS");
        // stream_id 7 in the last 4 bytes of the 9-byte frame header.
        assert_eq!(out[8], 7);

        // The payload must end with a GOAWAY frame: its 9-byte header is
        // {0,0,8,FT_GOAWAY=7,0,0,0,0,0} followed by a 4-byte error_code (0).
        // GOAWAY frame total = 9 + 8 = 17 bytes from its start.
        let n = out.len();
        assert!(n >= 17);
        let g = n - 17;
        assert_eq!(&out[g..g + 9], &[0, 0, 8, 7, 0, 0, 0, 0, 0], "GOAWAY header");
        assert_eq!(&out[g + 9..g + 13], &[0, 0, 0, 0], "GOAWAY error_code = 0");
    }

    #[test]
    fn send_settings_prepends_nine_byte_frame() {
        // mcc :284-:289 + :293-:297 — the settings frame adds exactly 9 bytes.
        let page = simple_page();
        let ctrl = InjectionControl::new(page, 7);
        let (_, without) = get_http2_payload(&ctrl, false);
        let (_, with) = get_http2_payload(&ctrl, true);
        assert_eq!(with.len(), without.len() + 9);
        // The leading 9 bytes are the empty settings frame.
        assert_eq!(
            &with[..9],
            crate::payload_injector::payload_injector_translate_page_impls::EMPTY_SETTINGS_FRAME
        );
    }

    #[test]
    fn body_longer_than_chunk_spans_multiple_data_frames() {
        // mcc :280-:283 + :301-:309 — a body over 16384 bytes splits into
        // multiple DATA frames, the last flagged END_STREAM.
        let mut page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_vec();
        page.extend(std::iter::repeat(b'A').take(40000));
        let ctrl = InjectionControl::new(&page, 3);
        let (st, out) = get_http2_payload(&ctrl, false);
        assert_eq!(st, InjectionReturnStatus::Success);
        // 40000 bytes -> ceil(40000/16384) = 3 DATA frames.
        // Scan for DATA frame headers (type byte 0) after the HEADERS frame.
        // The HEADERS frame header length tells us where DATA frames begin.
        let hdr_len = ((out[0] as u32) << 16) | ((out[1] as u32) << 8) | out[2] as u32;
        let mut cur = 9 + hdr_len as usize; // skip HEADERS frame header + block
        let mut data_frames = 0;
        while cur + 9 <= out.len() {
            let flen = ((out[cur] as u32) << 16) | ((out[cur + 1] as u32) << 8) | out[cur + 2] as u32;
            let ftype = out[cur + 3];
            if ftype != FT_DATA {
                break;
            }
            data_frames += 1;
            cur += 9 + flen as usize;
        }
        assert_eq!(data_frames, 3, "40000-byte body -> 3 DATA frames");
    }

    #[test]
    fn get_err_string_matches_ground_map() {
        // pic :41-:63 — every error status maps to its ground string.
        assert_eq!(
            get_err_string(InjectionReturnStatus::ErrInjectorNotConfigured),
            Some("Payload injector is not configured")
        );
        assert_eq!(
            get_err_string(InjectionReturnStatus::ErrStreamNotEstablished),
            Some("TCP stream not established")
        );
        assert_eq!(
            get_err_string(InjectionReturnStatus::ErrSessionNotTcp),
            Some("not a TCP stream")
        );
        assert_eq!(
            get_err_string(InjectionReturnStatus::ErrPageTranslation),
            Some("Error in translating HTTP block page to HTTP/2. Unsupported or bad format.")
        );
        // Success is absent from the ground map -> None.
        assert_eq!(get_err_string(InjectionReturnStatus::Success), None);
    }

    #[test]
    fn get_err_string_covers_all_error_variants() {
        // Every non-Success variant must map to Some (total map).
        let variants = [
            InjectionReturnStatus::ErrInjectorNotConfigured,
            InjectionReturnStatus::ErrStreamNotEstablished,
            InjectionReturnStatus::ErrUnidentifiedProtocol,
            InjectionReturnStatus::ErrHttp2StreamId0,
            InjectionReturnStatus::ErrPageTranslation,
            InjectionReturnStatus::ErrHttp2MidFrame,
            InjectionReturnStatus::ErrTranslatedHdrsSize,
            InjectionReturnStatus::ErrHttp2EvenStreamId,
            InjectionReturnStatus::ErrConflictingS2cTraffic,
            InjectionReturnStatus::ErrSessionNotTcp,
            InjectionReturnStatus::ErrStaleS2cData,
            InjectionReturnStatus::ErrS2cHttpProto,
            InjectionReturnStatus::ErrC2sHttpProto,
            InjectionReturnStatus::ErrS2cHttp2Proto,
        ];
        for v in variants {
            assert!(get_err_string(v).is_some(), "missing ground string for {:?}", v);
        }
    }

    #[test]
    fn memory_allocator_seat_round_trips() {
        // Keep the snort_alloc seat honest: allocate + deallocate a buffer.
        let p = unsafe { MemoryAllocator::allocate(64) };
        assert!(!p.is_null());
        unsafe { MemoryAllocator::deallocate(p) };
    }
}