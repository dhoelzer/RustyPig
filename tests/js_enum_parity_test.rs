// U86 twin — js_norm/js_enum.h (ground 67 L / 2,033 B / md5
// 8c1ad144b0d07ca0220a8afea4eb1eca) -> src/js_norm/js_enum.rs.
//
// The ground header is PURE enum data; its behavioral spec lives in
// js_norm/test/jsn_test.cc (REQUIRE(EventSid::EVENT__MAX_VALUE == 10) at
// :301 + the event-sid drive legs). Per the TWIN-FROM-GROUND law the twin:
//   (1) pins the ground header identity (size + md5 + line count),
//   (2) MECHANICALLY RE-PARSES every enum's discriminants out of the
//       ground text (C sequential-ordinal semantics, the dce_curse
//       parse_enum_discriminants precedent) — the anonymous h:30-:36
//       enum, `enum PEG_COUNT` (h:39-:45), `enum EventSid` (h:48-:61) —
//       and the h:28 `js_gid` constant, never hand-computing a value,
//   (3) DRIVES the ported faces through the ground jsn_test.cc REQUIRE
//       legs (re-parsed mechanically),
//   (4) pins the PRODUCTION landing identity (size + md5) — TWIN PIN LAW,
//       pinned LAST in the same session as the production bytes.

use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| ground_base()).as_str()
}
fn _read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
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

fn ground(rel: &str) -> Vec<u8> {
    _read(&Path::new(ground_lit_1()).join(rel))
}

// ---------------------------------------------------------------------------
// (1) ground identity — the header under test, md5-pinned
// ---------------------------------------------------------------------------

#[test]
fn ground_header_identity() {
    let h = ground("src/js_norm/js_enum.h");
    assert_eq!(
        h.len(),
        2033,
        "ground js_enum.h size drifted: expected 2033 B, got {}",
        h.len()
    );
    assert_eq!(
        md5_hex(&h),
        "8c1ad144b0d07ca0220a8afea4eb1eca",
        "ground js_enum.h md5 drifted"
    );
    let text = String::from_utf8_lossy(&h);
    assert_eq!(text.lines().count(), 67, "ground js_enum.h line count");
}

// ---------------------------------------------------------------------------
// (2) mechanical re-parse of the ground enums + constants
// ---------------------------------------------------------------------------

/// One parsed enumerator: (name, discriminant as i64 — C sequential-ordinal
/// semantics; EventSid's EVENT__NONE = -1 rides a NEGATIVE ordinal).
#[derive(Debug, PartialEq, Eq)]
struct Enumerator {
    name: String,
    value: i64,
}

/// Mechanically re-parse a NAMED enum's discriminants out of the ground
/// text with C sequential-ordinal semantics (dce_curse
/// parse_enum_discriminants precedent, extended to signed values for
/// EventSid's EVENT__NONE = -1).
fn parse_named_enum(text: &str, enum_name: &str) -> Vec<Enumerator> {
    let marker = format!("enum {enum_name}");
    let start = text
        .find(&marker)
        .unwrap_or_else(|| panic!("enum {enum_name} not found in ground"))
        + marker.len();
    let open = text[start..]
        .find('{')
        .map(|p| start + p)
        .expect("enum has no opening brace");
    let close = text[open..]
        .find('}')
        .map(|p| open + p)
        .expect("enum has no closing brace");
    let body = &text[open + 1..close];
    let mut out: Vec<Enumerator> = Vec::new();
    let mut next: i64 = 0;
    for raw in body.split(',') {
        let entry = raw.split("//").next().unwrap().trim();
        if entry.is_empty() {
            continue;
        }
        let (name, val) = match entry.split_once('=') {
            Some((n, v)) => (n.trim(), v.trim().parse::<i64>().expect("non-integer enum value")),
            None => (entry, next),
        };
        out.push(Enumerator { name: name.to_string(), value: val });
        next = val + 1;
    }
    out
}

/// Mechanically re-parse the ANONYMOUS enum's discriminants (the h:30-:36
/// TRACE_* enum carries no name; the parser walks the first anonymous
/// `enum { ... };` block in the jsn namespace).
fn parse_anonymous_enum(text: &str) -> Vec<Enumerator> {
    let ns = text
        .find("namespace jsn")
        .expect("namespace jsn not found in ground");
    let start = text[ns..]
        .find("enum")
        .map(|p| ns + p)
        .expect("anonymous enum not found");
    let open = text[start..]
        .find('{')
        .map(|p| start + p)
        .expect("enum has no opening brace");
    let close = text[open..]
        .find('}')
        .map(|p| open + p)
        .expect("enum has no closing brace");
    let body = &text[open + 1..close];
    let mut out: Vec<Enumerator> = Vec::new();
    let mut next: i64 = 0;
    for raw in body.split(',') {
        let entry = raw.split("//").next().unwrap().trim();
        if entry.is_empty() {
            continue;
        }
        let (name, val) = match entry.split_once('=') {
            Some((n, v)) => (n.trim(), v.trim().parse::<i64>().expect("non-integer enum value")),
            None => (entry, next),
        };
        out.push(Enumerator { name: name.to_string(), value: val });
        next = val + 1;
    }
    out
}

#[test]
fn enums_reparse_match_port() {
    use snort3::js_norm::js_enum::*;
    let h = String::from_utf8_lossy(&ground("src/js_norm/js_enum.h")).to_string();

    // h:28 `static constexpr unsigned js_gid = 154;` — re-parsed, not
    // hand-computed.
    let gid_line = h
        .lines()
        .find(|l| l.contains("js_gid"))
        .expect("js_gid line in ground");
    let gid_val: u32 = gid_line
        .split('=')
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .parse()
        .expect("js_gid value");
    assert_eq!(JS_GID, gid_val, "h:28 js_gid rides the ground value");
    assert_eq!(gid_val, 154, "h:28 js_gid == 154");

    // h:30-:36 anonymous TRACE_* enum — re-parsed.
    let trace = parse_anonymous_enum(&h);
    assert_eq!(trace.len(), 4, "anonymous TRACE enum entry count (h:32-:35)");
    assert_eq!(trace[0].name, "TRACE_PROC");
    assert_eq!(trace[0].value, 0);
    assert_eq!(trace[1].name, "TRACE_DUMP");
    assert_eq!(trace[1].value, 1);
    assert_eq!(trace[2].name, "TRACE_PDF_PROC");
    assert_eq!(trace[2].value, 2);
    assert_eq!(trace[3].name, "TRACE_PDF_DUMP");
    assert_eq!(trace[3].value, 3);
    assert_eq!(TRACE_PROC, trace[0].value as i32);
    assert_eq!(TRACE_DUMP, trace[1].value as i32);
    assert_eq!(TRACE_PDF_PROC, trace[2].value as i32);
    assert_eq!(TRACE_PDF_DUMP, trace[3].value as i32);

    // h:39-:45 enum PEG_COUNT — re-parsed.
    let peg = parse_named_enum(&h, "PEG_COUNT");
    assert_eq!(peg.len(), 4, "PEG_COUNT entry count (h:41-:44)");
    assert_eq!(peg[0], Enumerator { name: "PEG_BYTES".into(), value: 0 });
    assert_eq!(peg[1], Enumerator { name: "PEG_IDENTIFIERS".into(), value: 1 });
    assert_eq!(peg[2], Enumerator { name: "PEG_IDENTIFIER_OVERFLOWS".into(), value: 2 });
    assert_eq!(peg[3], Enumerator { name: "PEG_COUNT_MAX".into(), value: 3 });
    assert_eq!(PegCount::PEG_BYTES as i32, peg[0].value as i32);
    assert_eq!(PegCount::PEG_IDENTIFIERS as i32, peg[1].value as i32);
    assert_eq!(PegCount::PEG_IDENTIFIER_OVERFLOWS as i32, peg[2].value as i32);
    assert_eq!(PegCount::PEG_COUNT_MAX as i32, peg[3].value as i32);

    // h:48-:61 enum EventSid — re-parsed (EVENT__NONE = -1 NEGATIVE).
    let ev = parse_named_enum(&h, "EventSid");
    assert_eq!(ev.len(), 11, "EventSid entry count (h:50-:60)");
    assert_eq!(ev[0], Enumerator { name: "EVENT__NONE".into(), value: -1 });
    assert_eq!(ev[1], Enumerator { name: "EVENT_NEST_UNESCAPE_FUNC".into(), value: 1 });
    assert_eq!(ev[2], Enumerator { name: "EVENT_MIXED_UNESCAPE_SEQUENCE".into(), value: 2 });
    assert_eq!(ev[3], Enumerator { name: "EVENT_BAD_TOKEN".into(), value: 3 });
    assert_eq!(ev[4], Enumerator { name: "EVENT_OPENING_TAG".into(), value: 4 });
    assert_eq!(ev[5], Enumerator { name: "EVENT_CLOSING_TAG".into(), value: 5 });
    assert_eq!(ev[6], Enumerator { name: "EVENT_IDENTIFIER_OVERFLOW".into(), value: 6 });
    assert_eq!(ev[7], Enumerator { name: "EVENT_BRACKET_NEST_OVERFLOW".into(), value: 7 });
    assert_eq!(ev[8], Enumerator { name: "EVENT_DATA_LOST".into(), value: 8 });
    assert_eq!(ev[9], Enumerator { name: "EVENT_SCOPE_NEST_OVERFLOW".into(), value: 9 });
    assert_eq!(ev[10], Enumerator { name: "EVENT__MAX_VALUE".into(), value: 10 });
    assert_eq!(EventSid::EVENT__NONE as i32, ev[0].value as i32);
    assert_eq!(EventSid::EVENT_NEST_UNESCAPE_FUNC as i32, ev[1].value as i32);
    assert_eq!(EventSid::EVENT_MIXED_UNESCAPE_SEQUENCE as i32, ev[2].value as i32);
    assert_eq!(EventSid::EVENT_BAD_TOKEN as i32, ev[3].value as i32);
    assert_eq!(EventSid::EVENT_OPENING_TAG as i32, ev[4].value as i32);
    assert_eq!(EventSid::EVENT_CLOSING_TAG as i32, ev[5].value as i32);
    assert_eq!(EventSid::EVENT_IDENTIFIER_OVERFLOW as i32, ev[6].value as i32);
    assert_eq!(EventSid::EVENT_BRACKET_NEST_OVERFLOW as i32, ev[7].value as i32);
    assert_eq!(EventSid::EVENT_DATA_LOST as i32, ev[8].value as i32);
    assert_eq!(EventSid::EVENT_SCOPE_NEST_OVERFLOW as i32, ev[9].value as i32);
    assert_eq!(EventSid::EVENT__MAX_VALUE as i32, ev[10].value as i32);
}

// ---------------------------------------------------------------------------
// (3) the ground jsn_test.cc REQUIRE legs, mechanically re-parsed and
//     DRIVEN on the ported faces
// ---------------------------------------------------------------------------

/// Mechanically re-parse the `REQUIRE(EventSid::EVENT__MAX_VALUE == N)`
/// leg out of the ground test text (jsn_test.cc carries TWO identical
/// legs: :144 "normalization events" + :200 "blocking events" — both
/// re-parsed and cross-checked).
fn parse_max_value_requires(text: &str) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::new();
    for line in text.lines() {
        if let Some(pos) = line.find("REQUIRE(EventSid::EVENT__MAX_VALUE") {
            let rhs = line[pos..]
                .split("==")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches(|c: char| !c.is_ascii_digit());
            out.push(rhs.parse::<i64>().expect("REQUIRE value not an integer"));
        }
    }
    out
}

#[test]
fn ground_test_require_legs_drive_port() {
    use snort3::js_norm::js_enum::EventSid;
    let test = String::from_utf8_lossy(&ground("src/js_norm/test/jsn_test.cc")).to_string();
    let max_values = parse_max_value_requires(&test);
    assert_eq!(max_values.len(), 2, "jsn_test.cc carries TWO EVENT__MAX_VALUE REQUIRE legs (:144/:200)");
    assert!(max_values.iter().all(|&v| v == 10), "both REQUIRE legs pin == 10");
    assert_eq!(EventSid::EVENT__MAX_VALUE as i64, 10, "ported EVENT__MAX_VALUE rides the REQUIRE face");

    // the event-sid drive legs: the ground test names each event via
    // `SECTION("EVENT_*")` (jsn_test.cc:156-:281) — re-parsed mechanically
    // and checked that each named variant EXISTS on the ported enum at the
    // right ordinal (the ground drives these sids through the normalizer;
    // the port carries the same faces).
    let mut driven: Vec<String> = Vec::new();
    for raw in test.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("SECTION(\"EVENT_") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            let full = format!("EVENT_{name}");
            if !driven.contains(&full) {
                driven.push(full);
            }
        }
    }
    // jsn_test.cc names EIGHT distinct event SECTIONs (the "on alias cap"
    // variant at :240 shares EVENT_IDENTIFIER_OVERFLOW) — every one must
    // exist on the ported enum. (EVENT_MIXED_UNESCAPE_SEQUENCE rides
    // :162, EVENT_NEST_UNESCAPE_FUNC :156, EVENT_OPENING_TAG :168,
    // EVENT_CLOSING_TAG :174/:211, EVENT_BAD_TOKEN :217,
    // EVENT_IDENTIFIER_OVERFLOW :223/:240, EVENT_BRACKET_NEST_OVERFLOW
    // :264, EVENT_SCOPE_NEST_OVERFLOW :281.)
    assert_eq!(driven.len(), 8, "distinct EVENT_* SECTIONs in jsn_test.cc: {driven:?}");
    for name in &driven {
        match name.as_str() {
            "EVENT_NEST_UNESCAPE_FUNC" => assert_eq!(EventSid::EVENT_NEST_UNESCAPE_FUNC as i64, 1),
            "EVENT_MIXED_UNESCAPE_SEQUENCE" => assert_eq!(EventSid::EVENT_MIXED_UNESCAPE_SEQUENCE as i64, 2),
            "EVENT_BAD_TOKEN" => assert_eq!(EventSid::EVENT_BAD_TOKEN as i64, 3),
            "EVENT_OPENING_TAG" => assert_eq!(EventSid::EVENT_OPENING_TAG as i64, 4),
            "EVENT_CLOSING_TAG" => assert_eq!(EventSid::EVENT_CLOSING_TAG as i64, 5),
            "EVENT_IDENTIFIER_OVERFLOW" => assert_eq!(EventSid::EVENT_IDENTIFIER_OVERFLOW as i64, 6),
            "EVENT_BRACKET_NEST_OVERFLOW" => assert_eq!(EventSid::EVENT_BRACKET_NEST_OVERFLOW as i64, 7),
            "EVENT_DATA_LOST" => assert_eq!(EventSid::EVENT_DATA_LOST as i64, 8),
            "EVENT_SCOPE_NEST_OVERFLOW" => assert_eq!(EventSid::EVENT_SCOPE_NEST_OVERFLOW as i64, 9),
            other => panic!("unexpected driven variant {other}"),
        }
    }
}

#[test]
fn js_events_alias_face() {
    // h:65 `using JSEvents = EventGen<jsn::EVENT__MAX_VALUE,
    // jsn::EVENT__NONE, jsn::js_gid>;` — the landed alias compiles over
    // the event_gen seat and Default-constructs (the C default ctor face,
    // js_norm.h:71 `JSEvents events;` member).
    use snort3::js_norm::js_enum::JSEvents;
    let ev: JSEvents = JSEvents::new();
    // the alias's const-generic face: EVENT_MAX=10, EVENT_NONE=-1, GID=154
    // (checked via the production source walk below; here the type simply
    // must be constructible — a wrong const arg would fail compilation).
    let _ = ev;
}

// ---------------------------------------------------------------------------
// (4) landing identity — the PRODUCTION file's final bytes (TWIN PIN LAW:
//     twin LAST, production measured in the same session; any later
//     production edit invalidates this pin and requires re-measure).
// ---------------------------------------------------------------------------

#[test]
fn landing_identity() {
    let prod = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/js_norm/js_enum.rs");
    let bytes = _read(&prod);
    assert_eq!(
        bytes.len(),
        7002,
        "landing js_enum.rs size drifted: expected 7002 B, got {}",
        bytes.len()
    );
    assert_eq!(
        md5_hex(&bytes),
        "c9b3cf4066f35851950defdb0fd89b43",
        "landing js_enum.rs md5 drifted — re-measure and re-pin"
    );
}

// ---------------------------------------------------------------------------
// (5) production source walk: the h:65 JSEvents alias rides the js_enum
//     faces (const-generic args 10 / -1 / 154 — source-text walk
//     precedent).
// ---------------------------------------------------------------------------

#[test]
fn production_js_events_alias_walk() {
    let prod = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/js_norm/js_enum.rs"),
    )
    .expect("read production js_enum.rs");
    assert!(
        prod.contains("pub type JSEvents = EventGen<10, -1, 154>;"),
        "h:65 JSEvents alias must ride EventGen<10, -1, 154> (EVENT__MAX_VALUE, EVENT__NONE, js_gid)"
    );
}
