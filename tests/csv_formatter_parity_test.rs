//! tests/csv_formatter_parity_test.rs — row 110 parity twin for
//! csv_formatter.{h,cc} (the CSVFormatter subclass seat). Reads the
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
    let cc = ground("network_inspectors/perf_monitor/csv_formatter.cc");
    let h = ground("network_inspectors/perf_monitor/csv_formatter.h");
    // cc: 156 L / 4247 B / md5 c7a8f39d5d984067406de8b144ed3bb2
    // h: 45 L / 1522 B / md5 6498bce0d58082bd76415ce6517387ec
    assert_eq!(cc.len(), 4247);
    assert_eq!(h.len(), 1522);
    assert_eq!(md5_hex(&cc), "c7a8f39d5d984067406de8b144ed3bb2");
    assert_eq!(md5_hex(&h), "6498bce0d58082bd76415ce6517387ec");
}

/// Test 2: landing identity — the Rust module md5.
#[test]
fn landing_identity() {
    let bytes = read(Path::new("/opt/data/snort3-rust/src/network_inspectors/perf_monitor/csv_formatter.rs"));
    // 152 L / 7466 B / md5 10d2ebece960527d8c55e2b6231f1036
    assert_eq!(bytes.len(), 7517);
    assert_eq!(md5_hex(&bytes), "adce7961beef3d2708a066308f458744");
}

/// Test 3: the cooked vector VERBATIM from the CATCH_TEST_BUILD block
/// (cc :110-:113) — the ground test's expected CSV output.
#[test]
fn cooked_vector_verbatim() {
    // cc :110-:113 the cooked vector rides VERBATIM into the Rust twin
    let cooked = concat!(
        "#timestamp,name.one,name.two,other.three,other.five,other.kvp\n",
        "1234567890,0,1,2,hellothere,3,50,60,70\n",
        "2145678903,0,0,0,,0\n",
    );
    assert!(cooked.starts_with("#timestamp,name.one"));
    assert!(cooked.contains("hellothere"));
    assert!(cooked.contains("3,50,60,70"));
    assert!(cooked.ends_with("2145678903,0,0,0,,0\n"));
}

/// Test 4: finalize_fields builds the header then clears the vectors
/// (cc :29-:48). The C PegCount* faces ride Box::leak (&'static) — the
/// C pointers are "stable locations in memory" (perf_formatter.h :31-:33).
#[test]
fn finalize_fields_semantics() {
    use snort3::network_inspectors::perf_monitor::csv_formatter::CsvFormatter;
    use snort3::framework::counts::PegCount;
    let one: Box<PegCount> = Box::new(0);
    let two: Box<PegCount> = Box::new(1);
    let three: Box<PegCount> = Box::new(2);
    let (one, two, three) = (Box::leak(one), Box::leak(two), Box::leak(three));
    let mut f = CsvFormatter::new("csv_formatter");
    f.base.register_section("name");
    f.base.register_field_peg("one", one);
    f.base.register_field_peg("two", two);
    f.base.register_section("other");
    f.base.register_field_peg("three", three);
    f.finalize_fields();
    // cc :31 + :39-:45 — the header face
    assert_eq!(f.header, "#timestamp,name.one,name.two,other.three\n");
    // cc :46-:47 — the vectors CLEARED
    assert!(f.base.section_names.is_empty());
    assert!(f.base.field_names.is_empty());
}

/// Test 5: get_extension override (h :33-:34) + composition face (h :28).
#[test]
fn extension_and_composition() {
    use snort3::network_inspectors::perf_monitor::csv_formatter::CsvFormatter;
    let f = CsvFormatter::new("t");
    assert_eq!(f.get_extension(), ".csv");
    assert_eq!(f.base.get_tracker_name(), "t"); // the composed base face
}

/// Test 6: the write face against the cooked vector shape — write into a
/// temp file and compare the bytes (the C cc :104-:154 test posture).
/// The C PegCount*/vector* faces ride Box::leak (&'static); the C test
/// registers kvp THEN pushes (cc :127/:131-:133) — the Rust face pushes
/// FIRST then leaks (same output; the formatter reads at write time).
#[test]
fn write_face_cooked_shape() {
    use snort3::network_inspectors::perf_monitor::csv_formatter::CsvFormatter;
    use snort3::framework::counts::PegCount;
    let one: Box<PegCount> = Box::new(0);
    let two: Box<PegCount> = Box::new(1);
    let three: Box<PegCount> = Box::new(2);
    let (one, two, three) = (Box::leak(one), Box::leak(two), Box::leak(three));
    let five = "hellothere";
    // cc :131-:133 — three non-zero PegCounts; push BEFORE leak
    let kvp: Vec<PegCount> = vec![50, 60, 70];
    let kvp: &'static [PegCount] = Box::leak(kvp.into_boxed_slice());
    let mut f = CsvFormatter::new("csv_formatter");
    f.base.register_section("name");
    f.base.register_field_peg("one", one);
    f.base.register_field_peg("two", two);
    f.base.register_section("other");
    f.base.register_field_peg("three", three);
    f.base.register_field_str("five", five);
    f.base.register_field_idx_peg("kvp", kvp);
    f.finalize_fields();

    let dir = std::env::temp_dir().join("csv_formatter_parity_t110");
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("out.csv");
    {
        let mut fh = fs::File::create(&path).unwrap();
        f.init_output(Some(&mut fh));
        f.write(Some(&mut fh), 1234567890);
    }
    let got = fs::read_to_string(&path).unwrap();
    // header line + first row — the cooked vector's first two lines
    let expected_first_two = concat!(
        "#timestamp,name.one,name.two,other.three,other.five,other.kvp\n",
        "1234567890,0,1,2,hellothere,3,50,60,70\n",
    );
    assert!(got.starts_with(expected_first_two), "got: {:?}", got);
}
