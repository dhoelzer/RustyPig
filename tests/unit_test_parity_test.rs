//! tests/unit_test_parity_test.rs — row 108 parity twin.
//! House std-only MD5 block spliced from tests/rpc_module_parity_test.rs:9-93.

use std::fs;
use std::path::Path;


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

#[test]
fn landing_identity()
{
    let rel = "catch/unit_test.rs";
    let b = read(Path::new(&format!("/opt/data/snort3-rust/src/{rel}")));
    assert_eq!(md5_hex(&b), "374c5fde0e9179ec19fc960a76796db5");
}

#[test]
fn ground_pair_identity()
{
    let cc = ground("catch/unit_test.cc");
    assert_eq!(md5_hex(&cc), "649a89a83b15a11ba4076587c5bc8d34");
    let h = ground("catch/unit_test.h");
    assert_eq!(md5_hex(&h), "f66c6f8fa9e037c2e860c15f207cdf0e");
    let sc = ground("catch/snort_catch.h");
    assert_eq!(md5_hex(&sc), "9d4c41898691fc461b3f45240007803d");
    // wc -l faces (all three trailing newline True, re-measured)
    assert_eq!(cc.iter().filter(|&&c| c == b'\n').count(), 71);
    assert_eq!(h.iter().filter(|&&c| c == b'\n').count(), 34);
    assert_eq!(sc.iter().filter(|&&c| c == b'\n').count(), 72);
}

#[test]
fn mod_rs_wiring()
{
    let p = Path::new("/opt/data/snort3-rust/src/catch/mod.rs");
    let s = fs::read_to_string(p).unwrap();
    assert!(s.contains("pub mod unit_test;"));
    assert_eq!(s.matches("pub mod").count(), 2); // row 1035 added snort_catch
    // lib.rs 29th arm
    let lib = fs::read_to_string("/opt/data/snort3-rust/src/lib.rs").unwrap();
    assert!(lib.contains("pub mod catch;"));
    let arm_count = lib.matches("\npub mod ").count() + if lib.starts_with("pub mod ") { 1 } else { 0 };
    assert_eq!(arm_count, 48); // events/ arm added since row 225 (e6ec994); control/ arm added for lua_bindings
}

#[test]
fn catch_filter_and_test_faces()
{
    // ROW-110 FIX (discovered in the row-110 full-suite run): the C state
    // seat s_catch (cc:31) is a PROCESS-GLOBAL; the two former state tests
    // (catch_filter_semantics / catch_test_faces) raced under cargo's
    // parallel test threads — catch_test_faces asserted catch_enabled()
    // on state leaked from the other test. Merged into ONE deterministic
    // sequence; every C-face assertion is PRESERVED verbatim.
    use snort3::catch::unit_test::{catch_enabled, catch_set_filter, catch_test};
    // cc:34-:39 the "all" guard: catch_set_filter("all") sets the seat
    // but pushes NO tag; catch_set_filter(None) sets the seat, no tag.
    assert!(!catch_enabled());
    catch_set_filter(Some("all"));
    assert!(catch_enabled());
    // cc:36-:37 the non-"all" tag leg
    catch_set_filter(Some("[snort_tests]"));
    assert!(catch_enabled());
    // cc:55-:60 catch_test() returns 0 on the pass path (the C's
    // `session.run() == 0` -> run_catch() true -> return 0)
    assert_eq!(catch_test(), 0);
    assert!(catch_enabled());
}
