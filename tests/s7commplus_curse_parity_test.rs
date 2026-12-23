//! tests/s7commplus_curse_parity_test.rs — row 509+ provisional parity twin
//! for service_inspectors/wizard/s7commplus_curse.{h,cc} (the S7CommPlus
//! protocol curse). Reads the ground at runtime (row-61 law); NEVER
//! include_str! the ground.
//!
//! The ground carries NO embedded TEST_CASEs (verified: grep s7commplus_curse.*
//! TEST_CASE → 0). This twin therefore drives the algorithm's state machine
//! through synthetic fixtures that exercise each transition arm in the port,
//! mirroring the ground's switch structure (cc:82-293).
//!
//! DEVIATIONS pinned by this file (full text in the production header):
//!   - curse_book.h:72 declares s7commplus_curse a static CurseBook member;
//!     the CurseBook face is pinned by row 947's curse_book.rs
//!     (off-limits to edit here), so the algorithm lands as the module-level
//!     free function `s7commplus_curse` with the same (data, len, tracker)
//!     shape.
//!   - Ground signature takes CurseTracker* (curse_book.h:35-44 — a six-tracker
//!     bundle incl. the unported opcua/socks/mms trackers); the port narrows
//!     the parameter to &mut S7commplusTracker — the only tracker field the
//!     algorithm touches (s7commplus_curse.cc:69).
//!   - Ground `assert(false)` in the switch default (cc:290) maps to the
//!     unreachable Search arm: Search is the only enum variant without a ground
//!     case label, and the entry guard (cc:74-77) plus the loop's state
//!     assignments make it unreachable in-loop — same as ground.

use std::fs;
use std::path::Path;

use snort3::service_inspectors::wizard::s7commplus_curse::{
    function, is_known_function, pdu_type, protocol_identifier, s7commplus_curse, S7commplusState,
    S7commplusTracker,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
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
                b = b.wrapping_add(
                    a.wrapping_add(f)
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
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/service_inspectors/wizard", ground_base())).as_str()
}

fn ground_bytes(name: &str) -> Vec<u8> {
    read(Path::new(&format!("{}/{name}", GROUND_DIR())))
}

fn ground_text(name: &str) -> String {
    String::from_utf8_lossy(&ground_bytes(name)).into_owned()
}

// ---------------------------------------------------------------------------
// ground identity pins (TWIN PIN LAW: production-file identity; the ground
// pair identity is pinned here instead — the production file is the port)
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let bytes = ground_bytes("s7commplus_curse.h");
    assert_eq!(
        md5_hex(&bytes),
        "f157536adf1755581e1614f59bc9eae8",
        "s7commplus_curse.h md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 60, "s7commplus_curse.h line count");
}

#[test]
fn ground_cc_identity() {
    let bytes = ground_bytes("s7commplus_curse.cc");
    assert_eq!(
        md5_hex(&bytes),
        "370e5b3efd012a5815fca2fc56ee97f0",
        "s7commplus_curse.cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 302, "s7commplus_curse.cc line count");
}

// ---------------------------------------------------------------------------
// mechanical ground re-parse helpers
// ---------------------------------------------------------------------------

/// Parse `NAME = VALUE` / bare `NAME` entries of a ground enum block,
/// computing C sequential discriminants. Returns (name, discriminant) in
/// declaration order.
fn parse_enum_discriminants(text: &str, enum_decl: &str) -> Vec<(String, u32)> {
    let start = text
        .find(enum_decl)
        .unwrap_or_else(|| panic!("enum decl {enum_decl} not found"));
    let open = text[start..].find('{').expect("enum {");
    let close = text[start + open..].find('}').expect("enum }");
    let body = &text[start + open + 1..start + open + close];
    let mut out = Vec::new();
    let mut next: u32 = 0;
    for entry in body.split(',') {
        let entry = entry.split("//").next().unwrap().trim();
        if entry.is_empty() {
            continue;
        }
        let (name, val) = match entry.split_once('=') {
            Some((n, v)) => (n.trim(), Some(v.trim())),
            None => (entry, None),
        };
        let d = match val {
            Some(v) => parse_u32_lit(v),
            None => next,
        };
        next = d + 1;
        out.push((name.to_string(), d));
    }
    out
}

fn parse_u32_lit(v: &str) -> u32 {
    if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or_else(|e| panic!("parse {v}: {e}"))
    } else {
        v.parse::<u32>()
            .unwrap_or_else(|e| panic!("parse {v}: {e}"))
    }
}

/// Look up one entry of a ground cc-level enum block (cc:29-64) by its full
/// ground name, returning its discriminant.
fn ground_enum_value(text: &str, enum_decl: &str, name: &str) -> u32 {
    parse_enum_discriminants(text, enum_decl)
        .iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("enum {enum_decl} has no entry {name}"))
        .1
}

// ---------------------------------------------------------------------------
// face re-parse: S7commplus_State discriminants (ground h :28-:49)
// ---------------------------------------------------------------------------

#[test]
fn s7commplus_state_enum_reparse() {
    let h = ground_text("s7commplus_curse.h");
    let parsed = parse_enum_discriminants(&h, "enum S7commplus_State");
    assert_eq!(parsed.len(), 19, "S7commplus_State variant count (h :28-:49)");
    let names: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names[0], "S7COMMPLUS_STATE__TPKT_VER",
        "first variant (h :30)"
    );
    assert_eq!(
        names[18], "S7COMMPLUS_STATE__NOT_FOUND",
        "last variant (h :48)"
    );
    // every ground discriminant equals the ported variant's discriminant
    let ported: &[(&str, S7commplusState)] = &[
        ("S7COMMPLUS_STATE__TPKT_VER", S7commplusState::TpktVer),
        ("S7COMMPLUS_STATE__TPKT_RES", S7commplusState::TpktRes),
        ("S7COMMPLUS_STATE__TPKT_LEN1", S7commplusState::TpktLen1),
        ("S7COMMPLUS_STATE__TPKT_LEN2", S7commplusState::TpktLen2),
        ("S7COMMPLUS_STATE__COTP_LEN", S7commplusState::CotpLen),
        ("S7COMMPLUS_STATE__COTP_PDU", S7commplusState::CotpPdu),
        ("S7COMMPLUS_STATE__COTP_TPDU_NUM", S7commplusState::CotpTpduNum),
        ("S7COMMPLUS_STATE__PROTO_ID", S7commplusState::ProtoId),
        ("S7COMMPLUS_STATE__PDU_TYPE", S7commplusState::PduType),
        ("S7COMMPLUS_STATE__DATALENGTH_1", S7commplusState::Datalength1),
        ("S7COMMPLUS_STATE__DATALENGTH_2", S7commplusState::Datalength2),
        ("S7COMMPLUS_STATE__OPCODE", S7commplusState::Opcode),
        ("S7COMMPLUS_STATE__RES_1", S7commplusState::Res1),
        ("S7COMMPLUS_STATE__RES_2", S7commplusState::Res2),
        ("S7COMMPLUS_STATE__FUNCTION_1", S7commplusState::Function1),
        ("S7COMMPLUS_STATE__FUNCTION_2", S7commplusState::Function2),
        ("S7COMMPLUS_STATE__FOUND", S7commplusState::Found),
        ("S7COMMPLUS_STATE__SEARCH", S7commplusState::Search),
        ("S7COMMPLUS_STATE__NOT_FOUND", S7commplusState::NotFound),
    ];
    assert_eq!(ported.len(), parsed.len());
    for ((gname, gd), (pname, pvariant)) in parsed.iter().zip(ported.iter()) {
        assert_eq!(gname, pname, "ground/port variant order");
        assert_eq!(
            *gd,
            *pvariant as u32,
            "{gname} discriminant vs ported {pname}"
        );
    }
}

#[test]
fn s7commplus_tracker_defaults_reparse() {
    // ground h :54-:56 — state = TPKT_VER, last_state = TPKT_VER, func = 0
    let t = S7commplusTracker::default();
    assert_eq!(t.state, S7commplusState::TpktVer);
    assert_eq!(t.last_state, S7commplusState::TpktVer);
    assert_eq!(t.func, 0);
}

#[test]
fn protocol_identifier_constants_reparse() {
    // ground cc :29-:33 — enum S7commplus_Protocol_Identifier
    let cc = ground_text("s7commplus_curse.cc");
    let decl = "enum S7commplus_Protocol_Identifier";
    let s7comm = ground_enum_value(
        &cc,
        decl,
        "S7COMMPLUS_PROTOCOL_IDENTIFIER__S7COMM",
    );
    let s7commplus = ground_enum_value(
        &cc,
        decl,
        "S7COMMPLUS_PROTOCOL_IDENTIFIER__S7COMMPLUS",
    );
    assert_eq!(
        s7comm as u8,
        protocol_identifier::S7COMM,
        "S7COMM (cc :31)"
    );
    assert_eq!(
        s7commplus as u8,
        protocol_identifier::S7COMMPLUS,
        "S7COMMPLUS (cc :32)"
    );
}

#[test]
fn pdu_type_constants_reparse() {
    // ground cc :35-:41 — enum S7commplus_Pdu_Type
    let cc = ground_text("s7commplus_curse.cc");
    let decl = "enum S7commplus_Pdu_Type";
    let connect = ground_enum_value(&cc, decl, "S7COMMPLUS_PDU_TYPE__CONNECT");
    let data = ground_enum_value(&cc, decl, "S7COMMPLUS_PDU_TYPE__DATA");
    let data2 = ground_enum_value(&cc, decl, "S7COMMPLUS_PDU_TYPE__DATA2");
    let keepalive = ground_enum_value(&cc, decl, "S7COMMPLUS_PDU_TYPE__KEEPALIVE");
    assert_eq!(connect as u8, pdu_type::CONNECT, "CONNECT (cc :37)");
    assert_eq!(data as u8, pdu_type::DATA, "DATA (cc :38)");
    assert_eq!(data2 as u8, pdu_type::DATA2, "DATA2 (cc :39)");
    assert_eq!(
        keepalive as u8,
        pdu_type::KEEPALIVE,
        "KEEPALIVE (cc :40)"
    );
}

#[test]
fn function_code_constants_reparse() {
    // ground cc :51-:64 — enum S7commplus_Function (the eleven accepted codes)
    let cc = ground_text("s7commplus_curse.cc");
    let decl = "enum S7commplus_Function";
    let expected: &[(&str, u16)] = &[
        ("S7COMMPLUS_FUNCTION__EXPLORE", function::EXPLORE),
        (
            "S7COMMPLUS_FUNCTION__CREATEOBJECT",
            function::CREATEOBJECT,
        ),
        (
            "S7COMMPLUS_FUNCTION__DELETEOBJECT",
            function::DELETEOBJECT,
        ),
        (
            "S7COMMPLUS_FUNCTION__SETVARIABLE",
            function::SETVARIABLE,
        ),
        ("S7COMMPLUS_FUNCTION__GETLINK", function::GETLINK),
        (
            "S7COMMPLUS_FUNCTION__SETMULTIVAR",
            function::SETMULTIVAR,
        ),
        (
            "S7COMMPLUS_FUNCTION__GETMULTIVAR",
            function::GETMULTIVAR,
        ),
        (
            "S7COMMPLUS_FUNCTION__BEGINSEQUENCE",
            function::BEGINSEQUENCE,
        ),
        ("S7COMMPLUS_FUNCTION__ENDSEQUENCE", function::ENDSEQUENCE),
        ("S7COMMPLUS_FUNCTION__INVOKE", function::INVOKE),
        (
            "S7COMMPLUS_FUNCTION__GETVARSUBSTR",
            function::GETVARSUBSTR,
        ),
    ];
    // the ground enum must carry exactly the eleven codes the port declares
    let ground_entries = parse_enum_discriminants(&cc, decl);
    assert_eq!(
        ground_entries.len(),
        expected.len(),
        "ground S7commplus_Function entry count vs ported codes"
    );
    for (name, rust_val) in expected {
        let ground_val = ground_enum_value(&cc, decl, name);
        assert_eq!(
            ground_val as u16,
            *rust_val,
            "ground {name} vs ported {rust_val}"
        );
    }
}

#[test]
fn is_known_function_covers_eleven_codes() {
    // ground cc :245-:268 — switch arms over the eleven function codes
    let all_known = [
        function::EXPLORE,
        function::CREATEOBJECT,
        function::DELETEOBJECT,
        function::SETVARIABLE,
        function::GETLINK,
        function::SETMULTIVAR,
        function::GETMULTIVAR,
        function::BEGINSEQUENCE,
        function::ENDSEQUENCE,
        function::INVOKE,
        function::GETVARSUBSTR,
    ];
    for &code in &all_known {
        assert!(
            is_known_function(code),
            "is_known_function({code:#06x}) must return true"
        );
    }
    // a few negative probes (cc :269-:271 — default: state = NOT_FOUND)
    assert!(!is_known_function(0x0000), "is_known_function(0) must return false");
    assert!(!is_known_function(0xFFFF), "is_known_function(0xFFFF) must return false");
    assert!(!is_known_function(0x04BC), "is_known_function(0x04BC) must return false");
}

// ---------------------------------------------------------------------------
// algorithm tests: drive the state machine through each transition arm
// ---------------------------------------------------------------------------

/// Build a minimal TPKT+COTP+S7COMMPLUS header that exercises the happy path
/// to FOUND. The ground cc:114-130 COTP PDU check requires the high nibble to
/// be 0x0F (DT_DATA); cc:138-155 requires protocol identifier 0x72;
/// cc:157-178 requires one of the four pdu_type codes; cc:192-213 requires one
/// of the four opcode codes; cc:227-271 assembles the function code and checks
/// it against the eleven known codes.
fn build_s7commplus_frame(func_code: u16) -> Vec<u8> {
    vec![
        // TPKT header (4 bytes) — cc:84-106 walks through ver/res/len1/len2
        0x03, // TPKT version
        0x00, // TPKT reserved
        0x00, // TPKT length MSB (dummy, not validated)
        0x1A, // TPKT length LSB (dummy)
        // COTP header (3 bytes) — cc:108-130 walks len/pdu/tpdu_num
        0x11, // COTP length (dummy)
        0xF0, // COTP PDU type — high nibble 0x0F (DT_DATA) per cc:120
        0x00, // COTP TPDU number (dummy)
        // S7COMMPLUS header (rest) — cc:138-271 walks proto_id/pdu_type/
        // datalength1/datalength2/opcode/res1/res2/function1/function2
        protocol_identifier::S7COMMPLUS, // 0x72 (cc :33, validated cc :140)
        pdu_type::CONNECT,               // 0x01 (cc :37, validated cc :162)
        0x00,                            // datalength1 (dummy, cc :182)
        0x00,                            // datalength2 (dummy, cc :188)
        0x31,                            // opcode REQ (cc :45, validated cc :197)
        0x00,                            // res1 (dummy, cc :217)
        0x00,                            // res2 (dummy, cc :223)
        (func_code >> 8) as u8,          // function1 (cc :233, high byte)
        (func_code & 0xFF) as u8,        // function2 (cc :243, low byte)
    ]
}

// Ground semantics that every test below must respect (verified against
// s7commplus_curse.cc): the state machine consumes exactly ONE byte per loop
// iteration, and the FOUND (cc:273-278) / NOT_FOUND (cc:280-285) arms do NOT
// return in the same iteration that assigned them — they set state = TPKT_VER
// and return only when the *next* iteration dispatches on that state. A feed
// that ends on the header's last byte therefore exhausts the loop and falls
// through to the parking tail (cc:298-301): last_state = state, state = SEARCH,
// return false. Reaching the terminal return arms requires one more byte.
const TERMINAL_BYTE: u8 = 0x00;

/// The header plus one trailing byte — the shape that drives the loop into the
/// FOUND / NOT_FOUND dispatch arms (cc:273-285) instead of the parking tail.
fn frame_with_trailing_byte(func_code: u16) -> Vec<u8> {
    let mut frame = build_s7commplus_frame(func_code);
    frame.push(TERMINAL_BYTE);
    frame
}

#[test]
fn curse_detects_s7commplus_found() {
    // drive the happy path: a frame with func_code = EXPLORE (cc:53) must
    // return true. The FOUND arm (cc:273-278) resets state = TPKT_VER (cc:275)
    // and returns true (cc:277), so the tracker does NOT park in FOUND.
    let frame = frame_with_trailing_byte(function::EXPLORE);
    let mut tracker = S7commplusTracker::default();
    let result = s7commplus_curse(&frame, &mut tracker);
    assert!(result, "s7commplus_curse must return true on FOUND");
    assert_eq!(
        tracker.state,
        S7commplusState::TpktVer,
        "FOUND arm resets state to TPKT_VER (cc:275)"
    );
    assert_eq!(
        tracker.func,
        function::EXPLORE,
        "tracker.func must be EXPLORE (cc:233, cc:243)"
    );
}

#[test]
fn curse_header_alone_parks_in_search_not_found() {
    // pin the split-PDU shape: feeding exactly the 16-byte header leaves the
    // machine in FOUND after cc:259 but exhausts the loop, so the tail at
    // cc:298-301 parks it — last_state = FOUND, state = SEARCH, return false.
    let frame = build_s7commplus_frame(function::EXPLORE);
    assert_eq!(frame.len(), 16, "header must be exactly 16 bytes");
    let mut tracker = S7commplusTracker::default();
    let result = s7commplus_curse(&frame, &mut tracker);
    assert!(
        !result,
        "a header-only feed must return false (cc:301 parking tail)"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::Search,
        "tracker.state must be SEARCH (cc:299)"
    );
    assert_eq!(
        tracker.last_state,
        S7commplusState::Found,
        "tracker.last_state must be FOUND (cc:298)"
    );
    assert_eq!(
        tracker.func,
        function::EXPLORE,
        "tracker.func must be EXPLORE even on the parking path"
    );
}

#[test]
fn curse_detects_unknown_function_not_found() {
    // drive the negative path: an unknown func_code (0x1234) hits the default
    // arm at cc:263-267 (state = NOT_FOUND); the NOT_FOUND arm (cc:280-285)
    // resets state = TPKT_VER (cc:282) and returns false (cc:284).
    let frame = frame_with_trailing_byte(0x1234);
    let mut tracker = S7commplusTracker::default();
    let result = s7commplus_curse(&frame, &mut tracker);
    assert!(
        !result,
        "s7commplus_curse must return false on NOT_FOUND"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::TpktVer,
        "NOT_FOUND arm resets state to TPKT_VER (cc:282)"
    );
    assert!(
        !is_known_function(0x1234),
        "0x1234 must not be one of the eleven known codes (cc:245-268)"
    );
}

#[test]
fn curse_detects_wrong_proto_id_not_found() {
    // a frame whose proto_id is S7COMM (cc:31) instead of S7COMMPLUS (cc:32)
    // fails the cc:138-155 check (cc:146) and takes the else arm (cc:150-153).
    // The ground comment at cc:140-145 records that the original s7comm
    // protocol is unsupported and treated as a no-match.
    let mut frame = frame_with_trailing_byte(function::EXPLORE);
    frame[7] = protocol_identifier::S7COMM; // overwrite proto_id (cc:146)
    let mut tracker = S7commplusTracker::default();
    let result = s7commplus_curse(&frame, &mut tracker);
    assert!(
        !result,
        "s7commplus_curse must return false on wrong proto_id"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::TpktVer,
        "NOT_FOUND arm resets state to TPKT_VER (cc:282)"
    );
}

#[test]
fn curse_detects_invalid_cotp_pdu_not_found() {
    // the COTP PDU arm (cc:114-130) requires the high nibble to be 0x0F
    // (DT_DATA, cc:120-122); 0xE0 has high nibble 0x0E and takes cc:124.
    let mut frame = frame_with_trailing_byte(function::EXPLORE);
    frame[5] = 0xE0; // overwrite COTP PDU — high nibble 0x0E != 0x0F
    let mut tracker = S7commplusTracker::default();
    let result = s7commplus_curse(&frame, &mut tracker);
    assert!(
        !result,
        "s7commplus_curse must return false on invalid COTP PDU"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::TpktVer,
        "NOT_FOUND arm resets state to TPKT_VER (cc:282)"
    );
}

#[test]
fn curse_detects_invalid_pdu_type_not_found() {
    // the PDU_TYPE arm (cc:157-178) accepts only the four fallthrough codes
    // CONNECT/DATA/DATA2/KEEPALIVE (cc:161-164); anything else takes the
    // default arm (cc:170-174).
    let mut frame = frame_with_trailing_byte(function::EXPLORE);
    frame[8] = 0xAA; // overwrite pdu_type — not one of the four codes
    let mut tracker = S7commplusTracker::default();
    let result = s7commplus_curse(&frame, &mut tracker);
    assert!(
        !result,
        "s7commplus_curse must return false on invalid pdu_type"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::TpktVer,
        "NOT_FOUND arm resets state to TPKT_VER (cc:282)"
    );
}

#[test]
fn curse_detects_invalid_opcode_not_found() {
    // the OPCODE arm (cc:192-213) accepts only REQ/RES/NOTIFICATION/RES2
    // (cc:196-199); anything else takes the default arm (cc:205-209). The
    // opcode is byte index 11 of the header — index 12 is res1 (cc:215-219),
    // which is not validated, so overwriting it would not fail the walk.
    let mut frame = frame_with_trailing_byte(function::EXPLORE);
    frame[11] = 0xBB; // overwrite opcode — not one of the four codes
    let mut tracker = S7commplusTracker::default();
    let result = s7commplus_curse(&frame, &mut tracker);
    assert!(
        !result,
        "s7commplus_curse must return false on invalid opcode"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::TpktVer,
        "NOT_FOUND arm resets state to TPKT_VER (cc:282)"
    );
}

#[test]
fn curse_partial_frame_parks_in_search() {
    // drive the split-PDU path: a six-byte feed walks TPKT_VER -> TPKT_RES ->
    // TPKT_LEN1 -> TPKT_LEN2 -> COTP_LEN -> COTP_PDU and passes the cc:120
    // high-nibble check on byte 5, landing in COTP_TPDU_NUM (cc:128) before the
    // loop exhausts. The tail (cc:298-301) then parks it.
    let frame = vec![
        0x03, 0x00, 0x00, 0x1A, // TPKT header (cc:84-106)
        0x11, 0xF0, // COTP len + pdu (high nibble 0x0F, cc:120)
    ];
    let mut tracker = S7commplusTracker::default();
    let result = s7commplus_curse(&frame, &mut tracker);
    assert!(
        !result,
        "s7commplus_curse must return false on partial frame"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::Search,
        "tracker.state must be SEARCH (cc:299)"
    );
    assert_eq!(
        tracker.last_state,
        S7commplusState::CotpTpduNum,
        "tracker.last_state must be COTP_TPDU_NUM (cc:128, parked cc:298)"
    );
}

#[test]
fn curse_search_state_restores_last_state() {
    // drive the split-PDU resumption path: after a partial frame parks in
    // SEARCH, the entry guard (cc:74-77) restores last_state so the next
    // invocation continues mid-walk instead of restarting at TPKT_VER.
    let frame = build_s7commplus_frame(function::INVOKE);
    let mut tracker = S7commplusTracker::default();

    // first invocation: six bytes, parking in SEARCH at COTP_TPDU_NUM
    let first = s7commplus_curse(&frame[0..6], &mut tracker);
    assert!(!first, "first invocation must return false");
    assert_eq!(
        tracker.state,
        S7commplusState::Search,
        "first invocation must park in SEARCH (cc:299)"
    );
    assert_eq!(
        tracker.last_state,
        S7commplusState::CotpTpduNum,
        "first invocation must remember COTP_TPDU_NUM (cc:298)"
    );

    // second invocation: the remaining ten header bytes. The entry guard
    // (cc:74-77) restores COTP_TPDU_NUM, the walk completes through
    // FUNCTION_2 (cc:240-271) into FOUND, but the feed ends there so the tail
    // parks again — last_state = FOUND, state = SEARCH, return false.
    let second = s7commplus_curse(&frame[6..], &mut tracker);
    assert!(
        !second,
        "second invocation must return false — the header ends in FOUND (cc:301)"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::Search,
        "second invocation must park in SEARCH (cc:299)"
    );
    assert_eq!(
        tracker.last_state,
        S7commplusState::Found,
        "second invocation must remember FOUND (cc:298)"
    );
    assert_eq!(
        tracker.func,
        function::INVOKE,
        "tracker.func must be INVOKE (cc:233, cc:243)"
    );

    // third invocation: one trailing byte dispatches the FOUND arm (cc:273-278)
    // and the curse finally reports the hit.
    let mut tail = vec![TERMINAL_BYTE];
    let third = s7commplus_curse(&mut tail, &mut tracker);
    assert!(
        third,
        "third invocation must return true once FOUND is dispatched"
    );
    assert_eq!(
        tracker.state,
        S7commplusState::TpktVer,
        "FOUND arm resets state to TPKT_VER (cc:275)"
    );
    assert_eq!(
        tracker.func,
        function::INVOKE,
        "tracker.func must still be INVOKE (cc:62)"
    );
}

// ---------------------------------------------------------------------------
// TWIN PIN LAW — production landing identity (pinned LAST)
// ---------------------------------------------------------------------------

/// Pin the production file's landing identity (size + md5). Any later edit to
/// src/service_inspectors/wizard/s7commplus_curse.rs invalidates this pin and requires re-measure + re-pin + re-run.
#[test]
fn landing_identity() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/service_inspectors/wizard/s7commplus_curse.rs");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(
        bytes.len(),
        12487,
        "src/service_inspectors/wizard/s7commplus_curse.rs byte count drifted — re-measure and re-pin"
    );
    assert_eq!(
        md5_hex(&bytes),
        "663d8870fdc8d69d481574eefa00fe6e",
        "src/service_inspectors/wizard/s7commplus_curse.rs md5 drifted — re-measure and re-pin"
    );
}
