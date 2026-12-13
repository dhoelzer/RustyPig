//! payload_injector_translate_page_impls.rs — Phase 3 unit 18.
//!
//! Ground: payload_injector/payload_injector_translate_page.cc
//!         313 L / 11,355 B / md5 327c6d4a524efda328a8f19273cdd176
//! Ground: payload_injector/payload_injector.h
//!         83 L / 2,613 B / md5 02a4da3fc72bbe594ae1a55c7bcd76cc
//!
//! ADDITIVE PURE-CONFIG SUBSET — the translation constants, the
//! InjectionReturnStatus enum, and the byte-arithmetic encoders that
//! need no Packet/DetectionEngine/Inspector seats. The full
//! PayloadInjector::get_http2_payload (translate_page.cc:265-:313)
//! needs snort_alloc + Packet; deferred.
//!
//! Ground cites (payload_injector_translate_page.cc = mcc,
//! payload_injector.h = ph, http2_enum.h = h2e):
//!   ph :31-:48   InjectionReturnStatus enum (14 values + sentinel)
//!   ph :51-:55   InjectionControl struct
//!   mcc :41-:53  translation constants (status_403 .. location)
//!   mcc :56      empty_settings_frame
//!   mcc :59-:60  goaway_frame_len + goaway_frame_header
//!   mcc :62-:81  write_translation
//!   mcc :84-:109 write_7_bit_prefix_int
//!   mcc :112-:135 write_indexed
//!   mcc :137-:180 translate_hdr_field
//!   mcc :182-:228 get_http2_hdr
//!   mcc :230-:241 write_3_bytes_of_int
//!   mcc :243-:250 write_frame_hdr
//!   mcc :252-:263 write_goaway_frame
//!   mcc :265-:313 PayloadInjector::get_http2_payload (DEFERRED)
//!   h2e :29      FRAME_HEADER_LENGTH = 9
//!   h2e :42-:43  FrameType FT_* codes
//!   h2e :184-:185 FLAG_END_STREAM / FLAG_END_HEADERS

/// Ground: ph :31-:48 — InjectionReturnStatus enum (int8_t).
/// INJECTION_SUCCESS = 1; errors -1 .. -14.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i8)]
pub enum InjectionReturnStatus {
    Success = 1,
    ErrInjectorNotConfigured = -1,
    ErrStreamNotEstablished = -2,
    ErrUnidentifiedProtocol = -3,
    ErrHttp2StreamId0 = -4,
    ErrPageTranslation = -5,
    ErrHttp2MidFrame = -6,
    ErrTranslatedHdrsSize = -7,
    ErrHttp2EvenStreamId = -8,
    ErrConflictingS2cTraffic = -9,
    ErrSessionNotTcp = -10,
    ErrStaleS2cData = -11,
    ErrS2cHttpProto = -12,
    ErrC2sHttpProto = -13,
    ErrS2cHttp2Proto = -14,
}

/// Ground: ph :51-:55 — InjectionControl struct.
/// const uint8_t* http_page = nullptr; uint32_t http_page_len = 0; int64_t stream_id = 0;
/// Rust: http_page is a borrowed slice (lifetime-parameterized); stream_id is i64.
#[derive(Debug, Clone, Copy)]
pub struct InjectionControl<'a> {
    pub http_page: &'a [u8],
    pub http_page_len: u32,
    pub stream_id: i64,
}

impl<'a> InjectionControl<'a> {
    pub fn new(http_page: &'a [u8], stream_id: i64) -> Self {
        Self { http_page, http_page_len: http_page.len() as u32, stream_id }
    }
}

/// Ground: mcc :41 — static const char status_403[] = "HTTP/1.1 403";
pub const STATUS_403: &[u8] = b"HTTP/1.1 403";
/// Ground: mcc :42 — static uint8_t status_403_h2[] = { 0, 7, ':', 's', 't', 'a', 't', 'u', 's', 3, '4', '0', '3' };
pub const STATUS_403_H2: &[u8] = &[0, 7, b':', b's', b't', b'a', b't', b'u', b's', 3, b'4', b'0', b'3'];
/// Ground: mcc :43 — static const char status_307[] = "HTTP/1.1 307";
pub const STATUS_307: &[u8] = b"HTTP/1.1 307";
/// Ground: mcc :44 — static uint8_t status_307_h2[] = { 0, 7, ':', 's', 't', 'a', 't', 'u', 's', 3, '3', '0', '7' };
pub const STATUS_307_H2: &[u8] = &[0, 7, b':', b's', b't', b'a', b't', b'u', b's', 3, b'3', b'0', b'7'];
/// Ground: mcc :45 — static const char status_200[] = "HTTP/1.1 200";
pub const STATUS_200: &[u8] = b"HTTP/1.1 200";
/// Ground: mcc :46 — static uint8_t status_200_h2[] = { 0x88 };
pub const STATUS_200_H2: &[u8] = &[0x88];
/// Ground: mcc :47 — static const char connection[] = "Connection: close";
pub const CONNECTION: &[u8] = b"Connection: close";
/// Ground: mcc :48 — static const char content_length[] = "Content-Length: ";
pub const CONTENT_LENGTH: &[u8] = b"Content-Length: ";
/// Ground: mcc :49 — static const char content_type[] = "Content-Type: ";
pub const CONTENT_TYPE: &[u8] = b"Content-Type: ";
/// Ground: mcc :50 — static const char cookie[] = "Set-Cookie: ";
pub const COOKIE: &[u8] = b"Set-Cookie: ";
/// Ground: mcc :51 — static const char location[] = "Location: ";
pub const LOCATION: &[u8] = b"Location: ";

/// Ground: mcc :53 — static const uint32_t max_hdr_size = 2000;
pub const MAX_HDR_SIZE: u32 = 2000;

/// Ground: mcc :56 — static const uint8_t empty_settings_frame[] = { 0, 0, 0, FT_SETTINGS, 0, 0, 0, 0, 0 };
/// FT_SETTINGS = 4 (h2e :42).
pub const EMPTY_SETTINGS_FRAME: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

/// Ground: mcc :59 — static const uint8_t goaway_frame_len = 8;
pub const GOAWAY_FRAME_LEN: u8 = 8;
/// Ground: mcc :60 — static const uint8_t goaway_frame_header[] = { 0, 0, goaway_frame_len, FT_GOAWAY, 0, 0, 0, 0, 0 };
/// FT_GOAWAY = 7 (h2e :43).
pub const GOAWAY_FRAME_HEADER: &[u8] = &[0, 0, 8, 7, 0, 0, 0, 0, 0];

/// Ground: mcc :62-:81 — write_translation.
/// If out_free_space < size: return ERR_TRANSLATED_HDRS_SIZE.
/// Else memcpy(out, translation, size); advance; return INJECTION_SUCCESS.
pub fn write_translation(
    out: &mut [u8],
    out_free_space: &mut u32,
    translation: &[u8],
) -> InjectionReturnStatus {
    if *out_free_space < translation.len() as u32 {
        return InjectionReturnStatus::ErrTranslatedHdrsSize;
    }
    out[..translation.len()].copy_from_slice(translation);
    *out_free_space -= translation.len() as u32;
    InjectionReturnStatus::Success
}

/// Ground: mcc :84-:109 — write_7_bit_prefix_int.
/// HPACK 7-bit prefix integer encoding.
/// If val < 127: write single byte.
/// Else: write 0x7F prefix, then loop: write (val % 128 + 128), val /= 128; write final val.
pub fn write_7_bit_prefix_int(
    val: u32,
    out: &mut [u8],
    out_free_space: &mut u32,
    offset: &mut usize,
) -> InjectionReturnStatus {
    if val < 127 {
        out[*offset] = val as u8;
        *offset += 1;
        *out_free_space -= 1;
        return InjectionReturnStatus::Success;
    }
    let write_val = 127u8;
    let st = write_translation(&mut out[*offset..], out_free_space, &[write_val]);
    if st != InjectionReturnStatus::Success { return st; }
    *offset += 1;
    let mut val = val - 127;
    while val >= 128 {
        let wv = (val % 128 + 128) as u8;
        let st = write_translation(&mut out[*offset..], out_free_space, &[wv]);
        if st != InjectionReturnStatus::Success { return st; }
        *offset += 1;
        val /= 128;
    }
    out[*offset] = val as u8;
    *offset += 1;
    *out_free_space -= 1;
    InjectionReturnStatus::Success
}

/// Ground: mcc :112-:135 — write_indexed.
/// Finds the ':' separator, writes the indexed-header prefix bytes,
/// then the 7-bit-prefix value length, then the value bytes.
pub fn write_indexed(
    hdr: &[u8],
    out: &mut [u8],
    out_free_space: &mut u32,
    offset: &mut usize,
    ind: &[u8],
) -> InjectionReturnStatus {
    // Ground: const uint8_t* sep = (const uint8_t*)memchr(hdr, ':', len);
    let sep_pos = match hdr.iter().position(|&b| b == b':') {
        Some(p) => p,
        None => return InjectionReturnStatus::ErrPageTranslation,
    };
    // Ground: const uint32_t skip_len = strlen(": ");  (= 2)
    let skip_len: u32 = 2;
    let val_len = hdr.len() as u32 - sep_pos as u32 - skip_len;
    if val_len == 0 {
        return InjectionReturnStatus::ErrPageTranslation;
    }
    // write the indexed-header prefix
    let st = write_translation(&mut out[*offset..], out_free_space, ind);
    if st != InjectionReturnStatus::Success { return st; }
    *offset += ind.len();
    // write 7-bit prefix length
    let st = write_7_bit_prefix_int(val_len, out, out_free_space, offset);
    if st != InjectionReturnStatus::Success { return st; }
    // write value bytes (after ": ")
    let val_start = sep_pos + skip_len as usize;
    let st = write_translation(&mut out[*offset..], out_free_space, &hdr[val_start..]);
    if st != InjectionReturnStatus::Success { return st; }
    *offset += hdr.len() - val_start;
    InjectionReturnStatus::Success
}

/// Ground: mcc :137-:180 — translate_hdr_field.
/// Maps HTTP/1.1 header lines to HPACK indexed/literal representations.
pub fn translate_hdr_field(
    hdr: &[u8],
    out: &mut [u8],
    out_free_space: &mut u32,
    offset: &mut usize,
) -> InjectionReturnStatus {
    if hdr.len() > STATUS_403.len() && hdr.starts_with(STATUS_403) {
        let st = write_translation(&mut out[*offset..], out_free_space, STATUS_403_H2);
        if st == InjectionReturnStatus::Success { *offset += STATUS_403_H2.len(); }
        return st;
    } else if hdr.len() > STATUS_307.len() && hdr.starts_with(STATUS_307) {
        let st = write_translation(&mut out[*offset..], out_free_space, STATUS_307_H2);
        if st == InjectionReturnStatus::Success { *offset += STATUS_307_H2.len(); }
        return st;
    } else if hdr.len() > STATUS_200.len() && hdr.starts_with(STATUS_200) {
        let st = write_translation(&mut out[*offset..], out_free_space, STATUS_200_H2);
        if st == InjectionReturnStatus::Success { *offset += STATUS_200_H2.len(); }
        return st;
    } else if hdr.len() == CONNECTION.len() && hdr == CONNECTION {
        return InjectionReturnStatus::Success;
    } else if hdr.len() > CONTENT_LENGTH.len() && hdr.starts_with(CONTENT_LENGTH) {
        return InjectionReturnStatus::Success;
    } else if hdr.len() > CONTENT_TYPE.len() && hdr.starts_with(CONTENT_TYPE) {
        // Ground: const uint8_t ind_rep[] = { 0xf, 0x10 }; // 0000 + 31 in 4 bit prefix
        const IND_REP: &[u8] = &[0x0f, 0x10];
        return write_indexed(hdr, out, out_free_space, offset, IND_REP);
    } else if hdr.len() > COOKIE.len() && hdr.starts_with(COOKIE) {
        // Ground: const uint8_t ind_rep[] = { 0xf, 0x28 }; // 0000 + 55 in 4 bit prefix
        const IND_REP: &[u8] = &[0x0f, 0x28];
        return write_indexed(hdr, out, out_free_space, offset, IND_REP);
    } else if hdr.len() > LOCATION.len() && hdr.starts_with(LOCATION) {
        // Ground: const uint8_t ind_rep[] = { 0xf, 0x1f }; // 0000 + 46 in 4 bit prefix
        const IND_REP: &[u8] = &[0x0f, 0x1f];
        return write_indexed(hdr, out, out_free_space, offset, IND_REP);
    } else {
        return InjectionReturnStatus::ErrPageTranslation;
    }
}

/// Ground: mcc :182-:228 — get_http2_hdr.
/// Parses an HTTP/1.1 page into HPACK header block bytes.
/// Returns (status, hdr_len, body_offset).
pub fn get_http2_hdr(
    http_page: &[u8],
    http2_hdr: &mut [u8],
) -> (InjectionReturnStatus, u32, u32) {
    let mut status = InjectionReturnStatus::ErrPageTranslation;
    let mut body_offset: u32 = 0;
    let mut hdr_free_space = MAX_HDR_SIZE;
    let mut hdr_cur: usize = 0;
    let mut page_cur: usize = 0;

    while page_cur < http_page.len() {
        // Ground: const uint8_t* newline = (const uint8_t*)memchr(page_cur, '\n', len - (page_cur - http_page));
        let remaining = &http_page[page_cur..];
        let newline_off = match remaining.iter().position(|&b| b == b'\n') {
            Some(p) => p,
            None => break,
        };
        let newline = page_cur + newline_off;

        // Ground: if (newline == page_cur || (newline == page_cur + 1 && *page_cur == '\r'))
        //   => reached end of headers
        if newline == page_cur || (newline == page_cur + 1 && http_page[page_cur] == b'\r') {
            if (newline + 1) < http_page.len() {
                body_offset = (newline + 1) as u32;
            }
            break;
        }

        let hdr_end = if newline > page_cur && http_page[newline - 1] == b'\r' {
            newline - 1
        } else {
            newline
        };
        status = translate_hdr_field(
            &http_page[page_cur..hdr_end],
            http2_hdr,
            &mut hdr_free_space,
            &mut hdr_cur,
        );
        if status != InjectionReturnStatus::Success {
            return (status, 0, 0);
        }
        page_cur = newline + 1;
    }

    if status != InjectionReturnStatus::Success {
        return (status, 0, 0);
    }
    if body_offset == 0 {
        return (InjectionReturnStatus::ErrPageTranslation, 0, 0);
    }
    (status, hdr_cur as u32, body_offset)
}

/// Ground: mcc :230-:241 — write_3_bytes_of_int (little-endian branch).
/// out[2] = val & 0xff; out[1] = (val & 0xff00) >> 8; out[0] = (val & 0xff0000) >> 16;
pub fn write_3_bytes_of_int(out: &mut [u8], offset: usize, val: u32) {
    out[offset] = ((val & 0xff0000) >> 16) as u8;
    out[offset + 1] = ((val & 0xff00) >> 8) as u8;
    out[offset + 2] = (val & 0xff) as u8;
}

/// Ground: mcc :243-:250 — write_frame_hdr.
/// FRAME_HEADER_LENGTH = 9 (h2e :29).
/// out[0..3] = 3-byte big-endian length; out[3] = type; out[4] = flags;
/// out[5..9] = stream_id in network byte order.
pub fn write_frame_hdr(
    out: &mut [u8],
    offset: &mut usize,
    len: u32,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
) {
    write_3_bytes_of_int(out, *offset, len);
    out[*offset + 3] = frame_type;
    out[*offset + 4] = flags;
    // stream_id in network byte order (big-endian)
    out[*offset + 5] = (stream_id >> 24) as u8;
    out[*offset + 6] = (stream_id >> 16) as u8;
    out[*offset + 7] = (stream_id >> 8) as u8;
    out[*offset + 8] = stream_id as u8;
    *offset += 9; // FRAME_HEADER_LENGTH
}

/// Ground: mcc :252-:263 — write_goaway_frame.
/// Copies goaway_frame_header (9 bytes), then writes error_code = 0 (4 bytes LE),
/// advances by goaway_frame_len (8).
pub fn write_goaway_frame(out: &mut [u8], offset: &mut usize, _stream_id: u32) {
    // Ground: memcpy(out, goaway_frame_header, FRAME_HEADER_LENGTH); out += FRAME_HEADER_LENGTH;
    // The 9-byte header already has the first 4 bytes zeroed (stream_id placeholder).
    out[*offset..*offset + GOAWAY_FRAME_HEADER.len()].copy_from_slice(GOAWAY_FRAME_HEADER);
    *offset += GOAWAY_FRAME_HEADER.len();
    // Ground: const uint32_t error_code = 0; memcpy(out, &error_code, 4); out += goaway_frame_len;
    // error_code = 0 written at current position (out is already past the 9-byte header)
    out[*offset] = 0;
    out[*offset + 1] = 0;
    out[*offset + 2] = 0;
    out[*offset + 3] = 0;
    *offset += GOAWAY_FRAME_LEN as usize;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injection_return_status_values_match_ground() {
        // Ground: ph :31-:48
        assert_eq!(InjectionReturnStatus::Success as i8, 1);
        assert_eq!(InjectionReturnStatus::ErrInjectorNotConfigured as i8, -1);
        assert_eq!(InjectionReturnStatus::ErrStreamNotEstablished as i8, -2);
        assert_eq!(InjectionReturnStatus::ErrUnidentifiedProtocol as i8, -3);
        assert_eq!(InjectionReturnStatus::ErrHttp2StreamId0 as i8, -4);
        assert_eq!(InjectionReturnStatus::ErrPageTranslation as i8, -5);
        assert_eq!(InjectionReturnStatus::ErrHttp2MidFrame as i8, -6);
        assert_eq!(InjectionReturnStatus::ErrTranslatedHdrsSize as i8, -7);
        assert_eq!(InjectionReturnStatus::ErrHttp2EvenStreamId as i8, -8);
        assert_eq!(InjectionReturnStatus::ErrConflictingS2cTraffic as i8, -9);
        assert_eq!(InjectionReturnStatus::ErrSessionNotTcp as i8, -10);
        assert_eq!(InjectionReturnStatus::ErrStaleS2cData as i8, -11);
        assert_eq!(InjectionReturnStatus::ErrS2cHttpProto as i8, -12);
        assert_eq!(InjectionReturnStatus::ErrC2sHttpProto as i8, -13);
        assert_eq!(InjectionReturnStatus::ErrS2cHttp2Proto as i8, -14);
    }

    #[test]
    fn translation_constants_match_ground() {
        // Ground: mcc :41-:53
        assert_eq!(STATUS_403, b"HTTP/1.1 403");
        assert_eq!(STATUS_403_H2, &[0, 7, b':', b's', b't', b'a', b't', b'u', b's', 3, b'4', b'0', b'3']);
        assert_eq!(STATUS_307, b"HTTP/1.1 307");
        assert_eq!(STATUS_307_H2, &[0, 7, b':', b's', b't', b'a', b't', b'u', b's', 3, b'3', b'0', b'7']);
        assert_eq!(STATUS_200, b"HTTP/1.1 200");
        assert_eq!(STATUS_200_H2, &[0x88]);
        assert_eq!(CONNECTION, b"Connection: close");
        assert_eq!(CONTENT_LENGTH, b"Content-Length: ");
        assert_eq!(CONTENT_TYPE, b"Content-Type: ");
        assert_eq!(COOKIE, b"Set-Cookie: ");
        assert_eq!(LOCATION, b"Location: ");
        assert_eq!(MAX_HDR_SIZE, 2000);
        assert_eq!(EMPTY_SETTINGS_FRAME, &[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(GOAWAY_FRAME_LEN, 8);
        assert_eq!(GOAWAY_FRAME_HEADER, &[0, 0, 8, 7, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn write_7_bit_prefix_int_small_value() {
        // Ground: mcc :84-:109 — val < 127 writes single byte
        let mut out = [0u8; 16];
        let mut free = 16u32;
        let mut off = 0usize;
        let st = write_7_bit_prefix_int(10, &mut out, &mut free, &mut off);
        assert_eq!(st, InjectionReturnStatus::Success);
        assert_eq!(out[0], 10);
        assert_eq!(off, 1);
        assert_eq!(free, 15);
    }

    #[test]
    fn write_7_bit_prefix_int_large_value() {
        // Ground: mcc :84-:109 — val >= 127 writes prefix + continuation bytes
        // val=1337: 1337-127=1210; 1210>=128: write 1210%128+128=1210%128=58+128=186; val=1210/128=9; write 9
        let mut out = [0u8; 16];
        let mut free = 16u32;
        let mut off = 0usize;
        let st = write_7_bit_prefix_int(1337, &mut out, &mut free, &mut off);
        assert_eq!(st, InjectionReturnStatus::Success);
        assert_eq!(out[0], 127); // prefix
        assert_eq!(out[1], 186); // 1210%128+128
        assert_eq!(out[2], 9);   // final
        assert_eq!(off, 3);
    }

    #[test]
    fn write_3_bytes_of_int_matches_ground() {
        // Ground: mcc :230-:241 — little-endian branch
        let mut out = [0u8; 4];
        write_3_bytes_of_int(&mut out, 0, 0x010203);
        assert_eq!(out[0], 0x01);
        assert_eq!(out[1], 0x02);
        assert_eq!(out[2], 0x03);
    }

    #[test]
    fn write_frame_hdr_matches_ground() {
        // Ground: mcc :243-:250
        let mut out = [0u8; 16];
        let mut off = 0usize;
        write_frame_hdr(&mut out, &mut off, 9, 1, 4, 1);
        // len=9 => [0,0,9]; type=1 (FT_HEADERS); flags=4 (FLAG_END_HEADERS); stream_id=1
        assert_eq!(out[0], 0);
        assert_eq!(out[1], 0);
        assert_eq!(out[2], 9);
        assert_eq!(out[3], 1);
        assert_eq!(out[4], 4);
        assert_eq!(out[5], 0);
        assert_eq!(out[6], 0);
        assert_eq!(out[7], 0);
        assert_eq!(out[8], 1);
        assert_eq!(off, 9);
    }

    #[test]
    fn translate_hdr_field_status_403() {
        // Ground: mcc :137-:180
        let mut out = [0u8; 32];
        let mut free = 32u32;
        let mut off = 0usize;
        let hdr = b"HTTP/1.1 403 Forbidden";
        let st = translate_hdr_field(hdr, &mut out, &mut free, &mut off);
        assert_eq!(st, InjectionReturnStatus::Success);
        assert_eq!(&out[..STATUS_403_H2.len()], STATUS_403_H2);
        assert_eq!(off, STATUS_403_H2.len());
    }

    #[test]
    fn translate_hdr_field_content_type_uses_indexed() {
        // Ground: mcc :137-:180 — Content-Type uses ind_rep { 0xf, 0x10 }
        let mut out = [0u8; 64];
        let mut free = 64u32;
        let mut off = 0usize;
        let hdr = b"Content-Type: application/json";
        let st = translate_hdr_field(hdr, &mut out, &mut free, &mut off);
        assert_eq!(st, InjectionReturnStatus::Success);
        // first byte should be the indexed prefix 0x0f
        assert_eq!(out[0], 0x0f);
        assert_eq!(out[1], 0x10);
    }

    #[test]
    fn injection_control_new_sets_len() {
        let page = b"GET / HTTP/1.1\r\n\r\n";
        let ctrl = InjectionControl::new(page, 42);
        assert_eq!(ctrl.http_page_len, page.len() as u32);
        assert_eq!(ctrl.stream_id, 42);
    }
}