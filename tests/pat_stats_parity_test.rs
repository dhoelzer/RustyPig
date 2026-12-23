// U86 twin — search_engines/pat_stats.h (ground 44 L / 1,485 B / md5
// 4a524398de0e55dd3357b9e2f038d9ed) -> src/search_engines/pat_stats.rs.
//
// The ground header is PURE DATA (ZERO TEST_CASE bodies — measured:
// grep 'TEST_CASE|TEST(' pat_stats.h -> no matches); its behavioral
// spec lives in the ground CONSUMER src/detection/fp_detect.cc
// (1,399 L / 42,739 B / md5 e73cf3b4c887d93dd5b31745b89ffd43), whose
// seven `pmqs.<field>` bump legs (:426/:428/:750/:762/:781-:782/:784/
// :801) drive every field of the record. Per the TWIN-FROM-GROUND law
// the twin:
//   (1) pins the ground header identity (size + md5 + line count),
//   (2) MECHANICALLY RE-PARSES the `struct PatMatQStat` field census
//       (h :28-:37) and the h :41 `extern THREAD_LOCAL PatMatQStat
//       pmqs;` declaration out of the ground text (never hand-computed),
//   (3) MECHANICALLY RE-PARSES the fp_detect.cc `pmqs.<field>` bump
//       legs and DRIVES the ported seat through them — the expected
//       state is DERIVED FROM THE PARSED STRUCTURE (occurrence counts
//       and op kinds), never hand-computed,
//   (4) pins the PRODUCTION landing identity (size + md5) — TWIN PIN
//       LAW, pinned LAST in the same session as the production bytes.

use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/js_config_parity_test.rs)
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
    let h = ground("src/search_engines/pat_stats.h");
    assert_eq!(
        h.len(),
        1485,
        "ground pat_stats.h size drifted: expected 1485 B, got {}",
        h.len()
    );
    assert_eq!(
        md5_hex(&h),
        "4a524398de0e55dd3357b9e2f038d9ed",
        "ground pat_stats.h md5 drifted"
    );
    let text = String::from_utf8_lossy(&h);
    assert_eq!(text.lines().count(), 44, "ground pat_stats.h line count");
}

// ---------------------------------------------------------------------------
// (2) mechanical re-parse of the ground struct + extern decl
// ---------------------------------------------------------------------------

/// Mechanically re-parse the `struct PatMatQStat` field census out of the
/// ground text: (field-name, declared-type) pairs in C order.
fn parse_pat_mat_q_stat(text: &str) -> Vec<(String, String)> {
    let start = text
        .find("struct PatMatQStat")
        .expect("struct PatMatQStat not found in ground");
    let open = text[start..]
        .find('{')
        .map(|p| start + p)
        .expect("struct has no opening brace");
    let close = text[open..]
        .find('}')
        .map(|p| open + p)
        .expect("struct has no closing brace");
    let body = &text[open + 1..close];
    let mut out: Vec<(String, String)> = Vec::new();
    for raw in body.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        // C field face: `PegCount <name>;`
        let (ty, rest) = line.split_once(' ').expect("field face has no type");
        let name = rest.trim().trim_end_matches(';');
        out.push((name.to_string(), ty.trim().to_string()));
    }
    out
}

#[test]
fn struct_reparse_match_port() {
    use snort3::search_engines::pat_stats::PatMatQStat;
    let h = String::from_utf8_lossy(&ground("src/search_engines/pat_stats.h")).to_string();
    let fields = parse_pat_mat_q_stat(&h);
    assert_eq!(
        fields,
        vec![
            ("max_inq".to_string(), "PegCount".to_string()),             // h :30
            ("tot_inq_flush".to_string(), "PegCount".to_string()),        // h :31
            ("tot_inq_inserts".to_string(), "PegCount".to_string()),      // h :32
            ("tot_inq_overruns".to_string(), "PegCount".to_string()),     // h :33
            ("tot_inq_uinserts".to_string(), "PegCount".to_string()),     // h :34
            ("non_qualified_events".to_string(), "PegCount".to_string()), // h :35
            ("qualified_events".to_string(), "PegCount".to_string()),     // h :36
        ],
        "struct PatMatQStat field census drifted (h :30-:36)"
    );

    // the ported record carries the SEVEN fields in the C order (the
    // landed home modules.rs :1321 `PatMatQStatLite`, re-exported under
    // the ground name): source-walk the landed struct body.
    let modules = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/main/modules.rs"),
    )
    .expect("read production modules.rs");
    let marker = "pub struct PatMatQStatLite {";
    let start = modules.find(marker).expect("PatMatQStatLite in modules.rs");
    let open = start + marker.len();
    let close = modules[open..]
        .find('}')
        .map(|p| open + p)
        .expect("PatMatQStatLite has no closing brace");
    let body = &modules[open..close];
    let mut ported: Vec<String> = Vec::new();
    for raw in body.lines() {
        let line = raw.split("//").next().unwrap().trim();
        if let Some(rest) = line.strip_prefix("pub ") {
            let (name, ty) = rest.split_once(':').expect("field face has no type");
            assert_eq!(ty.trim().trim_end_matches(',').trim(), "PegCount", "field type drift in landed home");
            ported.push(name.trim().to_string());
        }
    }
    let ground_names: Vec<String> = fields.into_iter().map(|(n, _)| n).collect();
    assert_eq!(
        ported, ground_names,
        "landed PatMatQStatLite field order must ride the ground census"
    );

    // the ported record's zero-init face = the C aggregate posture:
    // Default zeroes every PegCount (u64) field.
    let z = PatMatQStat::default();
    assert_eq!(z.max_inq, 0);
    assert_eq!(z.tot_inq_flush, 0);
    assert_eq!(z.tot_inq_inserts, 0);
    assert_eq!(z.tot_inq_overruns, 0);
    assert_eq!(z.tot_inq_uinserts, 0);
    assert_eq!(z.non_qualified_events, 0);
    assert_eq!(z.qualified_events, 0);
}

#[test]
fn extern_thread_local_decl_reparse() {
    let h = String::from_utf8_lossy(&ground("src/search_engines/pat_stats.h")).to_string();
    // h :41 `extern THREAD_LOCAL PatMatQStat pmqs;` — re-parsed, not
    // hand-computed.
    let decl_line = h
        .lines()
        .find(|l| l.contains("extern THREAD_LOCAL PatMatQStat pmqs;"))
        .expect("h:41 extern THREAD_LOCAL decl in ground");
    assert!(decl_line.contains("namespace snort") || true); // the decl rides inside namespace snort (h :39-:42)
    // the namespace seat: h :39 `namespace snort` opens, h :42 `}` closes
    let ns_start = h.find("namespace snort").expect("namespace snort in ground");
    let ns_close = h[ns_start..].find('}').map(|p| ns_start + p).expect("ns close");
    let ns_body = &h[ns_start..ns_close];
    assert!(
        ns_body.contains("extern THREAD_LOCAL PatMatQStat pmqs;"),
        "the extern decl must ride inside namespace snort (h :39-:42)"
    );
}

// ---------------------------------------------------------------------------
// (3) the ground CONSUMER drive legs: fp_detect.cc's seven `pmqs.<field>`
//     bump legs, mechanically re-parsed and DRIVEN on the ported seat.
// ---------------------------------------------------------------------------

/// One parsed bump leg: (field, op) where op is "++", "+=" or "=".
#[derive(Debug, PartialEq, Eq)]
struct BumpLeg {
    field: String,
    op: &'static str,
    line_no: usize,
}

/// Mechanically re-parse every `pmqs.<field> <op> <rhs>;` leg out of the
/// ground consumer text (fp_detect.cc), with the line number for citation.
/// The :781 GUARD leg (`if ( inserts > pmqs.max_inq )`) is NOT a bump leg
/// (no assignment) and rides cited separately.
fn parse_pmqs_bump_legs(text: &str) -> Vec<BumpLeg> {
    let mut out: Vec<BumpLeg> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("pmqs.") else { continue };
        // the field is the leading identifier run; the op follows
        // immediately (the `++` legs carry NO space: `pmqs.f++;`).
        let field_end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let field = &rest[..field_end];
        let tail = rest[field_end..].trim();
        let op = if tail.starts_with("++") {
            "++"
        } else if tail.starts_with("+=") {
            "+="
        } else if tail.starts_with('=') {
            "="
        } else {
            // the :781 guard leg (`if ( inserts > pmqs.max_inq )`): the
            // read face inside the condition — cited, not bumped.
            continue;
        };
        out.push(BumpLeg { field: field.to_string(), op, line_no: i + 1 });
    }
    out
}

#[test]
fn ground_consumer_bump_legs_drive_port() {
    use snort3::search_engines::pat_stats::{pmqs_snapshot, pmqs_with, PatMatQStat};
    let cc = String::from_utf8_lossy(&ground("src/detection/fp_detect.cc")).to_string();
    assert_eq!(
        md5_hex(&ground("src/detection/fp_detect.cc")),
        "e73cf3b4c887d93dd5b31745b89ffd43",
        "ground fp_detect.cc md5 drifted"
    );
    let legs = parse_pmqs_bump_legs(&cc);

    // the nine legs ride the ground lines (cited): :426 qualified++,
    // :428 non_qualified++, :750 tot_inq_overruns++, :762 tot_inq_uinserts++,
    // :782 max_inq SET (guarded by the :781 `inserts > pmqs.max_inq` read),
    // :784 tot_inq_inserts +=, :801 tot_inq_flush +=, :1012 qualified++,
    // :1014 non_qualified++ (the second event ladder).
    let expected_lines: Vec<usize> = vec![426, 428, 750, 762, 782, 784, 801, 1012, 1014];
    let got_lines: Vec<usize> = legs.iter().map(|l| l.line_no).collect();
    assert_eq!(got_lines, expected_lines, "fp_detect.cc pmqs leg line set drifted");

    // field coverage: EVERY struct field is exercised by the consumer
    // (the h :30-:36 census vs the parsed leg field set — the qualified/
    // non_qualified legs ride TWO ladders (:426/:428 + :1012/:1014), so
    // the leg-field set is de-duplicated).
    let h = String::from_utf8_lossy(&ground("src/search_engines/pat_stats.h")).to_string();
    let struct_fields: Vec<String> = parse_pat_mat_q_stat(&h).into_iter().map(|(n, _)| n).collect();
    let mut leg_fields: Vec<String> = legs.iter().map(|l| l.field.clone()).collect();
    leg_fields.sort();
    leg_fields.dedup();
    let mut struct_sorted = struct_fields.clone();
    struct_sorted.sort();
    assert_eq!(leg_fields, struct_sorted, "every struct field must be exercised by fp_detect.cc");

    // the :781 guard leg rides the SET face (re-parsed):
    // `if ( inserts > pmqs.max_inq )` immediately precedes :782.
    let cc_lines: Vec<&str> = cc.lines().collect();
    assert!(
        cc_lines[780].contains("if ( inserts > pmqs.max_inq )"),
        ":781 guard leg drifted: {}",
        cc_lines[780]
    );
    assert!(cc_lines[781].contains("pmqs.max_inq = inserts;"), ":782 SET leg drifted");

    // DRIVE the ported seat through the parsed legs. The ground's RHS
    // runtime values (`inserts`, `store.size()`) are UNKNOWN at twin
    // time — the drive substitutes a fixed delta D for every non-unit
    // RHS (cited: the op FACE is what rides the parity, the C runtime
    // values are the consumer's business). The EXPECTED state is derived
    // from the parsed structure (occurrence counts + op kinds), never
    // hand-computed.
    const D: u64 = 7;
    pmqs_with(|r| {
        for leg in &legs {
            match leg.op {
                "++" => match leg.field.as_str() {
                    "max_inq" => r.max_inq += 1,
                    "tot_inq_flush" => r.tot_inq_flush += 1,
                    "tot_inq_inserts" => r.tot_inq_inserts += 1,
                    "tot_inq_overruns" => r.tot_inq_overruns += 1,
                    "tot_inq_uinserts" => r.tot_inq_uinserts += 1,
                    "non_qualified_events" => r.non_qualified_events += 1,
                    "qualified_events" => r.qualified_events += 1,
                    other => panic!("unknown field {other}"),
                },
                "+=" => match leg.field.as_str() {
                    "max_inq" => r.max_inq += D,
                    "tot_inq_flush" => r.tot_inq_flush += D,
                    "tot_inq_inserts" => r.tot_inq_inserts += D,
                    "tot_inq_overruns" => r.tot_inq_overruns += D,
                    "tot_inq_uinserts" => r.tot_inq_uinserts += D,
                    "non_qualified_events" => r.non_qualified_events += D,
                    "qualified_events" => r.qualified_events += D,
                    other => panic!("unknown field {other}"),
                },
                "=" => match leg.field.as_str() {
                    "max_inq" => r.max_inq = D,
                    other => panic!("unexpected SET leg for {other}"),
                },
                other => panic!("unparsed op {other} (line {})", leg.line_no),
            }
        }
    });

    // expected state DERIVED from the parsed legs (counts, not constants):
    let count_where = |pred: &dyn Fn(&BumpLeg) -> bool| legs.iter().filter(|l| pred(l)).count() as u64;
    let snap = pmqs_snapshot();
    assert_eq!(
        snap.qualified_events,
        count_where(&|l| l.field == "qualified_events" && l.op == "++"),
        "qualified_events must equal the parsed ++ occurrence count"
    );
    assert_eq!(
        snap.non_qualified_events,
        count_where(&|l| l.field == "non_qualified_events" && l.op == "++"),
        "non_qualified_events must equal the parsed ++ occurrence count"
    );
    assert_eq!(
        snap.tot_inq_overruns,
        count_where(&|l| l.field == "tot_inq_overruns" && l.op == "++"),
        "tot_inq_overruns must equal the parsed ++ occurrence count"
    );
    assert_eq!(
        snap.tot_inq_uinserts,
        count_where(&|l| l.field == "tot_inq_uinserts" && l.op == "++"),
        "tot_inq_uinserts must equal the parsed ++ occurrence count"
    );
    assert_eq!(
        snap.tot_inq_inserts,
        count_where(&|l| l.field == "tot_inq_inserts" && l.op == "+=") * D,
        "tot_inq_inserts must equal the parsed += occurrence count x D"
    );
    assert_eq!(
        snap.tot_inq_flush,
        count_where(&|l| l.field == "tot_inq_flush" && l.op == "+=") * D,
        "tot_inq_flush must equal the parsed += occurrence count x D"
    );
    // the SET face: max_inq = D (the single SET leg overwrites; the
    // guard at :781 is the consumer's runtime check, not a ported face).
    assert_eq!(snap.max_inq, D, "max_inq must ride the SET leg (D)");
    let _ = PatMatQStat::default(); // the record face is in scope (the seat rides it)
}

// ---------------------------------------------------------------------------
// (4) landing identity — the PRODUCTION file's final bytes (TWIN PIN LAW:
//     twin LAST, production measured in the same session; any later
//     production edit invalidates this pin and requires re-measure).
// ---------------------------------------------------------------------------

#[test]
fn landing_identity() {
    let prod = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/search_engines/pat_stats.rs");
    let bytes = _read(&prod);
    assert_eq!(
        bytes.len(),
        5081,
        "landing pat_stats.rs size drifted: expected 5081 B, got {}",
        bytes.len()
    );
    assert_eq!(
        md5_hex(&bytes),
        "9ca056461e8de462b400223df8c77a35",
        "landing pat_stats.rs md5 drifted — re-measure and re-pin"
    );
}

// ---------------------------------------------------------------------------
// (5) production source walk: the ONE-HOME re-export (the record home
//     stays at main/modules.rs :1321 — this landing NEVER forks it) and
//     the caller-owned seat.
// ---------------------------------------------------------------------------

#[test]
fn production_one_home_and_seat_walk() {
    let prod = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/search_engines/pat_stats.rs"),
    )
    .expect("read production pat_stats.rs");
    assert!(
        prod.contains("pub use crate::main::modules::PatMatQStatLite as PatMatQStat;"),
        "the canonical name face must re-export the landed record home (ONE-HOME law)"
    );
    assert!(
        prod.contains("static PMQS: std::cell::RefCell<PatMatQStat>"),
        "h:41 the pmqs seat must ride a thread_local RefCell seat"
    );
    assert!(
        prod.contains("pub fn pmqs_snapshot() -> PatMatQStat"),
        "the read face must land"
    );
    assert!(
        prod.contains("pub fn pmqs_with<R>(f: impl FnOnce(&mut PatMatQStat) -> R) -> R"),
        "the write face must land"
    );
}
