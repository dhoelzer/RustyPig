//! tests/text_formatter_parity_test.rs — row 112 parity twin for
//! text_formatter.{h,cc} (the TextFormatter subclass seat). Reads the
//! ground at runtime (row-61 law); NEVER include_str! the ground.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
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
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

use std::fs;
use std::path::Path;

/// Test 1: ground pair identity — the two C faces (md5 + size).
#[test]
fn ground_pair_identity() {
    let cc = ground("network_inspectors/perf_monitor/text_formatter.cc");
    let h = ground("network_inspectors/perf_monitor/text_formatter.h");
    // cc: 160 L / 4773 B / md5 9885a7dd4ae6ba029d4aa516c97807d9
    // h: 38 L / 1400 B / md5 9a25db5742c96c037091addab94f9621
    assert_eq!(cc.len(), 4773);
    assert_eq!(h.len(), 1400);
    assert_eq!(md5_hex(&cc), "9885a7dd4ae6ba029d4aa516c97807d9");
    assert_eq!(md5_hex(&h), "9a25db5742c96c037091addab94f9621");
}

/// Test 2: landing identity — the Rust module md5.
#[test]
fn landing_identity() {
    let bytes = read(Path::new("/opt/data/snort3-rust/src/network_inspectors/perf_monitor/text_formatter.rs"));
    // 149 L / 8159 B / md5 65ea7d926db98b10c2b3cfb740f85794
    assert_eq!(bytes.len(), 8159);
    assert_eq!(md5_hex(&bytes), "65ea7d926db98b10c2b3cfb740f85794");
}

/// Test 3: the cooked vector VERBATIM from the UNIT_TEST block
/// (cc :106-:116) — the ground test's expected text output.
#[test]
fn cooked_vector_verbatim() {
    // cc :106-:116 the cooked vector rides VERBATIM into the Rust twin
    let cooked = concat!(
        "--------------------------------------------------\n",
        "name\n",
        "                      one: 1\n",
        "--------------------------------------------------\n",
        "str\n",
        "                     five: hellothere\n",
        "--------------------------------------------------\n",
        "vec\n",
        "                 vector.0: 50\n",
        "                 vector.2: 70\n",
    );
    assert!(cooked.starts_with("--------------------------------------------------\n"));
    assert!(cooked.contains("\nname\n"));
    assert!(cooked.contains("                      one: 1\n")); // 22 spaces + width-25 pad
    assert!(cooked.contains("                     five: hellothere\n")); // 21 spaces
    assert!(cooked.contains("                 vector.0: 50\n")); // 17 spaces
    assert!(cooked.contains("                 vector.2: 70\n"));
    assert!(cooked.ends_with("                 vector.2: 70\n"));
}

/// Test 4: get_extension override (h :31-:32) + composition face
/// (h :26) + the base allow_append body (h :26 does NOT override it).
#[test]
fn overrides_and_composition() {
    use snort3::network_inspectors::perf_monitor::text_formatter::TextFormatter;
    let f = TextFormatter::new("t");
    assert_eq!(f.get_extension(), ".txt"); // h :31-:32
    assert_eq!(f.base.get_tracker_name(), "t"); // h :29 delegating ctor -> base
    assert!(f.base.allow_append()); // h :26 does NOT override -> base true
}

/// Test 5: the full write face against the cooked vector (cc :42-:96,
/// UNIT_TEST cc :98-:158 posture). The C registers kvp THEN pushes
/// (cc :132/:136-:138) — the Rust face pushes FIRST then leaks the slice
/// (same output; the formatter reads at write time). The C routes every
/// emission through LogLabel/LogCount/LogValue (log faces riding
/// LogEngine + Phase) — the Rust twin drives the same faces and compares
/// the transcript to the cooked vector VERBATIM. The zero-peg skip
/// (cc :53 LogCount zero-skip, :62 empty-string skip, :78-:79 vector
/// zero-skip) makes the "other"/"two" section and the zero vector
/// elements absent from the cooked vector.
#[test]
fn write_face_cooked_verbatim() {
    use snort3::network_inspectors::perf_monitor::text_formatter::TextFormatter;
    use snort3::framework::counts::PegCount;
    use snort3::log::messages::{LogEngine, Phase};
    let one: Box<PegCount> = Box::new(1);
    let (one,) = (Box::leak(one),);
    let five = "hellothere";
    let kvp: Vec<PegCount> = vec![50, 0, 70];
    let kvp: &'static [PegCount] = Box::leak(kvp.into_boxed_slice());
    let mut f = TextFormatter::new("text_formatter");
    f.base.register_section("name");
    f.base.register_field_peg("one", one);
    f.base.register_field_peg("two", Box::leak(Box::new(0 as PegCount)));
    f.base.register_section("other");
    f.base.register_field_peg("three", Box::leak(Box::new(0 as PegCount)));
    f.base.register_section("str");
    f.base.register_field_str("five", five);
    f.base.register_section("vec");
    f.base.register_field_idx_peg("vector", kvp);
    f.base.finalize_fields(); // the base empty body (row-109 h :86)

    let mut e = LogEngine::default();
    f.write(&mut e, Phase::File("out.txt"), 1234567890);
    let got = e.transcript();

    let cooked = concat!(
        "--------------------------------------------------\n",
        "name\n",
        "                      one: 1\n",
        "--------------------------------------------------\n",
        "str\n",
        "                     five: hellothere\n",
        "--------------------------------------------------\n",
        "vec\n",
        "                 vector.0: 50\n",
        "                 vector.2: 70\n",
    );
    assert_eq!(got, cooked, "got: {:?}", got);
}

/// Test 6: the C second write (cc :142-:145) zeroes the registered
/// buffers in place and re-writes; with every face zeroed the emission
/// is EMPTY (LogCount zero-skip cc :93, empty-string skip cc :62, vector
/// zero-skip cc :78-:79) — the transcript is unchanged. The Rust faces
/// are &'static immutable borrows (row-109 law), so the continuation
/// formatter carries the zeroed faces instead of zeroing in place.
#[test]
fn second_write_empty() {
    use snort3::network_inspectors::perf_monitor::text_formatter::TextFormatter;
    use snort3::framework::counts::PegCount;
    use snort3::log::messages::{LogEngine, Phase};
    let zero: &'static PegCount = Box::leak(Box::new(0 as PegCount));
    let kvp: Vec<PegCount> = vec![0, 0, 0];
    let kvp: &'static [PegCount] = Box::leak(kvp.into_boxed_slice());
    let mut g = TextFormatter::new("text_formatter");
    g.base.register_section("name");
    g.base.register_field_peg("one", zero);
    g.base.register_field_peg("two", zero);
    g.base.register_section("other");
    g.base.register_field_peg("three", zero);
    g.base.register_section("str");
    g.base.register_field_str("five", ""); // cc :143 five[0] = '\0'
    g.base.register_section("vec");
    g.base.register_field_idx_peg("vector", kvp);

    let mut e = LogEngine::default();
    g.write(&mut e, Phase::File("out.txt"), 2345678901);
    assert_eq!(e.transcript(), "", "got: {:?}", e.transcript());
}
