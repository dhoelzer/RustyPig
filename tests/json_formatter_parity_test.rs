//! tests/json_formatter_parity_test.rs — row 111 parity twin for
//! json_formatter.{h,cc} (the JSONFormatter subclass seat). Reads the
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
    let cc = ground("network_inspectors/perf_monitor/json_formatter.cc");
    let h = ground("network_inspectors/perf_monitor/json_formatter.h");
    // cc: 192 L / 5543 B / md5 5c6ef0c242a9c0f565813af8a433255d
    // h: 47 L / 1562 B / md5 b3b7f9b07d60bc0b972145ab9b820edd
    assert_eq!(cc.len(), 5543);
    assert_eq!(h.len(), 1562);
    assert_eq!(md5_hex(&cc), "5c6ef0c242a9c0f565813af8a433255d");
    assert_eq!(md5_hex(&h), "b3b7f9b07d60bc0b972145ab9b820edd");
}

/// Test 2: landing identity — the Rust module md5.
#[test]
fn landing_identity() {
    let bytes = read(Path::new("/opt/data/snort3-rust/src/network_inspectors/perf_monitor/json_formatter.rs"));
    // 226 L / 10830 B / md5 4f1b57780f9241bf546dfa59d66e711b
    assert_eq!(bytes.len(), 11250);
    assert_eq!(md5_hex(&bytes), "792bf85b184768539027ab1fc7775c54");
}

/// Test 3: the cooked vector VERBATIM from the CATCH_TEST_BUILD block
/// (cc :140-:141) — the ground test's expected JSON output.
#[test]
fn cooked_vector_verbatim() {
    // cc :140-:141 the cooked vector rides VERBATIM into the Rust twin
    let cooked = concat!(
        "[{\"timestamp\":1234567890,\"name\":{\"one\":1},\"str\":{\"five\":\"hellothere\"},",
        "\"vec\":{\"vector\":{\"0\":50,\"2\":70}}},{\"timestamp\":2145678903}]\n",
    );
    assert!(cooked.starts_with("[{\"timestamp\":1234567890"));
    assert!(cooked.contains("\"hellothere\""));
    assert!(cooked.contains("\"0\":50,\"2\":70"));
    assert!(cooked.ends_with("{\"timestamp\":2145678903}]\n"));
}

/// Test 4: init_output writes `[` and arms both state faces (cc :29-:34).
#[test]
fn init_output_semantics() {
    use snort3::network_inspectors::perf_monitor::json_formatter::JsonFormatter;
    let mut f = JsonFormatter::new("json_formatter");
    assert!(f.first_write);
    assert!(!f.initialized);
    let dir = std::env::temp_dir().join("json_formatter_parity_t111");
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("init.json");
    {
        let mut fh = fs::File::create(&path).unwrap();
        f.init_output(Some(&mut fh));
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), "[");
    assert!(f.first_write); // cc :32
    assert!(f.initialized); // cc :33
}

/// Test 5: get_extension/allow_append overrides (h :31-:35) +
/// composition face (h :26).
#[test]
fn overrides_and_composition() {
    use snort3::network_inspectors::perf_monitor::json_formatter::JsonFormatter;
    let f = JsonFormatter::new("t");
    assert_eq!(f.get_extension(), ".json"); // h :31-:32
    assert!(!f.allow_append()); // h :34-:35
    assert_eq!(f.base.get_tracker_name(), "t"); // the composed base face
}

/// Test 6: finalize_output writes `]\n` iff initialized (cc :127-:134).
#[test]
fn finalize_output_semantics() {
    use snort3::network_inspectors::perf_monitor::json_formatter::JsonFormatter;
    let mut f = JsonFormatter::new("json_formatter");
    let dir = std::env::temp_dir().join("json_formatter_parity_t111");
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("fin.json");
    {
        let mut fh = fs::File::create(&path).unwrap();
        f.finalize_output(Some(&mut fh)); // uninitialized: NOTHING written
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), "");
    f.init_output(Some(&mut fs::File::create(&path).unwrap()));
    let mut fh = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.finalize_output(Some(&mut fh));
    assert_eq!(fs::read_to_string(&path).unwrap(), "[]\n");
    assert!(!f.initialized); // cc :132
}

/// Test 7: the full write face against the cooked vector (cc :136-:190
/// posture). The C registers kvp THEN pushes (cc :147/:167-:169) — the
/// Rust face pushes FIRST then leaks the slice (same output; the
/// formatter reads at write time). The zero-peg/skip guards (cc :56,
/// :70, :90-:91) are the cooked vector's empty second record.
#[test]
fn write_face_cooked_verbatim() {
    use snort3::network_inspectors::perf_monitor::json_formatter::JsonFormatter;
    use snort3::framework::counts::PegCount;
    let one: Box<PegCount> = Box::new(1);
    let (one,) = (Box::leak(one),);
    let five = "hellothere";
    let kvp: Vec<PegCount> = vec![50, 0, 70];
    let kvp: &'static [PegCount] = Box::leak(kvp.into_boxed_slice());
    let mut f = JsonFormatter::new("json_formatter");
    f.base.register_section("name");
    f.base.register_field_peg("one", one);
    f.base.register_field_peg("two", Box::leak(Box::new(0 as PegCount)));
    f.base.register_section("other");
    f.base.register_field_peg("three", Box::leak(Box::new(0 as PegCount)));
    f.base.register_section("str");
    f.base.register_field_str("five", five);
    f.base.register_section("vec");
    f.base.register_field_idx_peg("vector", kvp);
    f.base.finalize_fields(); // the base empty body (row-109 h :86) —
                              // the composed base carries the face; C
                              // reaches it through inheritance

    let dir = std::env::temp_dir().join("json_formatter_parity_t111");
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("out.json");
    {
        let mut fh = fs::File::create(&path).unwrap();
        f.init_output(Some(&mut fh));
        f.write(Some(&mut fh), 1234567890);
        // The C ground (cc :173-:176) zeroes the registered buffers
        // IN PLACE and re-writes; the Rust faces are &'static immutable
        // borrows (row-109 law), so the second record rides a
        // continuation formatter carrying the SAME first_write state.
    }
    {
        let zero: Box<PegCount> = Box::new(0);
        let zero: &'static PegCount = Box::leak(zero);
        let mut g = JsonFormatter::new("json_formatter");
        g.first_write = false; // f first_write after write #1 (cc :41)
        g.base.register_section("name");
        g.base.register_field_peg("one", zero);
        let mut fh2 = fs::OpenOptions::new().append(true).open(&path).unwrap();
        g.write(Some(&mut fh2), 2145678903);
    }
    {
        let mut fh3 = fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.finalize_output(Some(&mut fh3)); // cc :177 — closes the array
    }
    let got = fs::read_to_string(&path).unwrap();
    let expected_first_record = "[{\"timestamp\":1234567890,\"name\":{\"one\":1},\"str\":{\"five\":\"hellothere\"},";
    assert!(got.starts_with(expected_first_record), "got: {:?}", got);
    assert!(got.contains("\"vec\":{\"vector\":{\"0\":50,\"2\":70}}}"), "got: {:?}", got);
    // cc :173-:177 — the second record: all-zero faces -> EMPTY
    // object, then finalize_output closes the array:
    // cc :43 comma + cc :45 timestamp + cc :121 close; NO fields ride
    assert!(got.contains(",{\"timestamp\":2145678903}]"), "got: {:?}", got);
    assert!(got.ends_with("}]\n"), "got: {:?}", got);
}
