//! Unit 28 side-channel format codec parity suite.
//!
//! Ground (read-only): `side_channel/side_channel_format.cc` (400 L, md5
//! `e83490cbc07ddbb732070e4afef4236b`) + `side_channel_format.h` (33 L, md5
//! `4509cbb7dff9702da4c48c04f163b6d2`) + `side_channel.h` (SCMsgHdr :36-:42).
//!
//! Ports the ground Catch sections (cc :173-:398): hdr_to_text,
//! content_to_text, from_text (positive / negative / bounds).

use snort3::framework::connector::ConnectorMsg;
use snort3::side_channel::side_channel_format::{
    from_text, sc_msg_data_to_text, sc_msg_hdr_to_text, ScMsgHdr, SC_MSG_HDR_SIZE, TXT_UNIT_LEN,
};
use std::fs;

// ---- house MD5 (the trace_parser_parity_test.rs block) ----
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

#[expect(non_snake_case)]
fn MODULE_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/side_channel/side_channel_format.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn MODULE_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/side_channel/side_channel_format.h", ground_base())).as_str()
}

// ---- ground identity ----

#[test]
fn ground_format_cc_is_read_only() {
    let bytes = fs::read(MODULE_CC()).expect("ground format cc must exist");
    assert_eq!(bytes.len(), 12585, "format cc byte size");
    assert_eq!(
        md5_hex(&bytes),
        "e83490cbc07ddbb732070e4afef4236b",
        "format cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 400, "format cc line count");
}

#[test]
fn ground_format_h_is_read_only() {
    let bytes = fs::read(MODULE_H()).expect("ground format h must exist");
    assert_eq!(bytes.len(), 1394, "format h byte size");
    assert_eq!(
        md5_hex(&bytes),
        "4509cbb7dff9702da4c48c04f163b6d2",
        "format h md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 33, "format h line count");
}

// ---- constants ----

#[test]
fn constants() {
    assert_eq!(TXT_UNIT_LEN, 3, "h :28 TXT_UNIT_LEN");
    assert_eq!(SC_MSG_HDR_SIZE, 16, "sizeof(SCMsgHdr) packed 16 B");
}

// ---- hdr_to_text (cc :173-:205) ----

#[test]
fn hdr_to_text_basic() {
    // cc :177-:183 SCMsgHdr {1,2,3,4} -> "1:4.3"
    let hdr = ScMsgHdr {
        port: 1,
        sequence: 2,
        time_u_seconds: 3,
        time_seconds: 4,
    };
    assert_eq!(sc_msg_hdr_to_text(Some(&hdr)), "1:4.3");
}

#[test]
fn hdr_to_text_max_values() {
    // cc :187-:193 {UINT16_MAX, UINT16_MAX, UINT32_MAX, UINT64_MAX}
    let hdr = ScMsgHdr {
        port: u16::MAX,
        sequence: u16::MAX,
        time_u_seconds: u32::MAX,
        time_seconds: u64::MAX,
    };
    assert_eq!(
        sc_msg_hdr_to_text(Some(&hdr)),
        "65535:18446744073709551615.4294967295"
    );
}

#[test]
fn hdr_to_text_zeroes() {
    // cc :197-:203 {0,0,0,0} -> "0:0.0"
    let hdr = ScMsgHdr::default();
    assert_eq!(sc_msg_hdr_to_text(Some(&hdr)), "0:0.0");
}

#[test]
fn hdr_to_text_null() {
    // cc :36-:37 null -> empty
    assert_eq!(sc_msg_hdr_to_text(None), "");
}

// ---- content_to_text (cc :207-:254) ----

#[test]
fn content_to_text_basic() {
    // cc :211-:219 {0x00,0x01,0x0a,0xab,0xbb,0xff} -> ",00,01,0A,AB,BB,FF"
    let data = [0x00u8, 0x01, 0x0a, 0xab, 0xbb, 0xff];
    assert_eq!(sc_msg_data_to_text(Some(&data)), ",00,01,0A,AB,BB,FF");
}

#[test]
fn content_to_text_single_value() {
    // cc :225-:233 {0x00} -> ",00"
    let data = [0x00u8];
    assert_eq!(sc_msg_data_to_text(Some(&data)), ",00");
}

#[test]
fn content_to_text_null() {
    // cc :239-:241 nullptr -> empty
    assert_eq!(sc_msg_data_to_text(None), "");
}

#[test]
fn content_to_text_zero_length() {
    // cc :245-:250 length 0 -> empty
    let data = [0x00u8];
    assert_eq!(sc_msg_data_to_text(Some(&data[..0])), "");
}

// ---- from_text positive (cc :258-:300) ----

fn check_cmsg(cmsg: &ConnectorMsg, expected_hdr: &ScMsgHdr, expected_data: &[u8]) {
    assert!(cmsg.get_length() > 0, "CHECK_CMSG get_data non-null");
    assert_eq!(
        cmsg.get_length() as usize,
        SC_MSG_HDR_SIZE + expected_data.len(),
        "CHECK_CMSG length"
    );
    let buf = cmsg.get_data();
    assert_eq!(
        &buf[..SC_MSG_HDR_SIZE],
        unsafe {
            std::slice::from_raw_parts(expected_hdr as *const ScMsgHdr as *const u8, SC_MSG_HDR_SIZE)
        },
        "CHECK_CMSG header bytes"
    );
    assert_eq!(
        &buf[SC_MSG_HDR_SIZE..],
        expected_data,
        "CHECK_CMSG data bytes"
    );
}

fn check_no_cmsg(cmsg: &ConnectorMsg) {
    assert_eq!(cmsg.get_data().len(), 0, "CHECK_NO_CMSG get_data null");
    assert_eq!(cmsg.get_length(), 0, "CHECK_NO_CMSG length 0");
}

#[test]
fn from_text_positive_basic() {
    // cc :262-:268 "1:2.3,00,01,0A,AB,BB,FF"
    let txt = b"1:2.3,00,01,0A,AB,BB,FF";
    let expected_hdr = ScMsgHdr {
        port: 1,
        sequence: 0,
        time_u_seconds: 3,
        time_seconds: 2,
    };
    let expected_data = [0x00u8, 0x01, 0x0a, 0xab, 0xbb, 0xff];
    let cmsg = from_text(Some(txt));
    check_cmsg(&cmsg, &expected_hdr, &expected_data);
}

#[test]
fn from_text_positive_single_char_msg() {
    // cc :272-:278 "1:2.3,00"
    let txt = b"1:2.3,00";
    let expected_hdr = ScMsgHdr {
        port: 1,
        sequence: 0,
        time_u_seconds: 3,
        time_seconds: 2,
    };
    let expected_data = [0x00u8];
    let cmsg = from_text(Some(txt));
    check_cmsg(&cmsg, &expected_hdr, &expected_data);
}

#[test]
fn from_text_positive_header_zero() {
    // cc :282-:288 "0:0.0,00"
    let txt = b"0:0.0,00";
    let expected_hdr = ScMsgHdr::default();
    let expected_data = [0x00u8];
    let cmsg = from_text(Some(txt));
    check_cmsg(&cmsg, &expected_hdr, &expected_data);
}

#[test]
fn from_text_positive_hdr_max_values() {
    // cc :292-:298 "65535:18446744073709551615.4294967295,00"
    let txt = b"65535:18446744073709551615.4294967295,00";
    let expected_hdr = ScMsgHdr {
        port: u16::MAX,
        sequence: 0,
        time_u_seconds: u32::MAX,
        time_seconds: u64::MAX,
    };
    let expected_data = [0x00u8];
    let cmsg = from_text(Some(txt));
    check_cmsg(&cmsg, &expected_hdr, &expected_data);
}

// ---- from_text negative (cc :301-:336) ----

#[test]
fn from_text_negative_empty_string() {
    // cc :305-:306 from_text("", 0) -> empty
    check_no_cmsg(&from_text(Some(b"")));
}

#[test]
fn from_text_negative_too_short() {
    // cc :310-:313 "65535" (no comma) -> empty
    check_no_cmsg(&from_text(Some(b"65535")));
}

#[test]
fn from_text_negative_invalid_hdr_format() {
    // cc :317-:320 "11111,00" -> empty (sscanf != 3)
    check_no_cmsg(&from_text(Some(b"11111,00")));
}

#[test]
fn from_text_negative_no_msg() {
    // cc :324-:327 "1:2.3" (no comma) -> empty
    check_no_cmsg(&from_text(Some(b"1:2.3")));
}

#[test]
fn from_text_negative_invalid_msg_format() {
    // cc :331-:334 "1:2.3.foobar" -> empty
    check_no_cmsg(&from_text(Some(b"1:2.3.foobar")));
}

// ---- from_text bounds (cc :337-:397) ----

#[test]
fn from_text_bounds_single_digit_tokens() {
    // cc :343-:355 "1:2.3" + ",1" x60 -> 60 x 0x01
    let mut txt = b"1:2.3".to_vec();
    let mut expected_data = vec![0x01u8; 60];
    for i in 0..60 {
        txt.extend_from_slice(b",1");
        expected_data[i] = 0x01;
    }
    let expected_hdr = ScMsgHdr {
        port: 1,
        sequence: 0,
        time_u_seconds: 3,
        time_seconds: 2,
    };
    let cmsg = from_text(Some(&txt));
    check_cmsg(&cmsg, &expected_hdr, &expected_data);
}

#[test]
fn from_text_bounds_token_truncated_by_length() {
    // cc :359-:366 "1:2.3,AA,BB" declare 10 -> "1:2.3,AA,B" -> {0xaa, 0x0b}
    let txt = b"1:2.3,AA,BB";
    let expected_hdr = ScMsgHdr {
        port: 1,
        sequence: 0,
        time_u_seconds: 3,
        time_seconds: 2,
    };
    let expected_data = [0xaa, 0x0b];
    let cmsg = from_text(Some(&txt[..10]));
    check_cmsg(&cmsg, &expected_hdr, &expected_data);
}

#[test]
fn from_text_bounds_separator_at_end_of_length() {
    // cc :370-:374 "1:2.3,AA,BB" declare 9 -> "1:2.3,AA," -> empty
    let txt = b"1:2.3,AA,BB";
    check_no_cmsg(&from_text(Some(&txt[..9])));
}

#[test]
fn from_text_bounds_over_long_hex_run() {
    // cc :378-:381 "1:2.3,ABCDEF" -> empty (hex run > 2 digits)
    check_no_cmsg(&from_text(Some(b"1:2.3,ABCDEF")));
}

#[test]
fn from_text_bounds_whitespace_padded_token() {
    // cc :385-:388 "1:2.3, 41" -> empty (space is not a hex digit)
    check_no_cmsg(&from_text(Some(b"1:2.3, 41")));
}

#[test]
fn from_text_bounds_header_longer_than_any_valid_one() {
    // cc :392-:395 "65535:18446744073709551615.42949672950,00" -> empty
    check_no_cmsg(&from_text(Some(
        b"65535:18446744073709551615.42949672950,00",
    )));
}