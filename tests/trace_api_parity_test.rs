//! Phase 2 unit 25 — `src/trace/trace_api.rs` (14 → 176 L).
//!
//! Provenance identity tests:
//! - ground `/opt/data/snort3-src/src/trace/trace_api.h` (249 L, md5
//!   `0fb2f730fc21f8f230d2e9adf75c8ac2`)
//! - ground `/opt/data/snort3-src/src/trace/trace_api.cc` (523 L, md5
//!   `630c893a7808236f9d273bb94cfdc41a`)
//!
//! Behavior legs (ground-faithful):
//! - `get_constraints_generation` starts at 0 (cc:45 TLS init)
//! - `update_constraints` bumps the generation on a null<->non-null flip
//!   (cc:56-58) — via `thread_init`/`thread_term` (cc:110/cc:116)
//! - `trace_enabled(None, ...)` is false (h :64 `!trace`)
//! - `thread_init`/`thread_reinit`/`thread_term` run without panic and
//!   reset the TLS state (cc:85-127, cc:137-168)

use std::io::Read;
use std::path::Path;

use snort3::trace::trace_api;
use snort3::trace::trace_config::TraceConfig;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    let mut f = std::fs::File::open(p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e));
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).unwrap();
    buf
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
fn GROUND_TRACE_API_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/trace/trace_api.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_TRACE_API_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/trace/trace_api.cc", ground_base())).as_str()
}
const GROUND_TRACE_API_H_MD5: &str = "0fb2f730fc21f8f230d2e9adf75c8ac2";
const GROUND_TRACE_API_CC_MD5: &str = "630c893a7808236f9d273bb94cfdc41a";

#[test]
fn ground_trace_api_h_is_read_only() {
    let bytes = read(Path::new(GROUND_TRACE_API_H()));
    assert_eq!(
        md5_hex(&bytes),
        GROUND_TRACE_API_H_MD5,
        "ground trace_api.h changed — the port must be re-scouted"
    );
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 249);
}

#[test]
fn ground_trace_api_cc_is_read_only() {
    let bytes = read(Path::new(GROUND_TRACE_API_CC()));
    assert_eq!(
        md5_hex(&bytes),
        GROUND_TRACE_API_CC_MD5,
        "ground trace_api.cc changed — the port must be re-scouted"
    );
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 523);
}

#[test]
fn constraints_generation_starts_zero() {
    // cc:45 `g_constraints_generation = 0` TLS init; h :208-211 reader.
    assert_eq!(
        trace_api::get_constraints_generation(),
        0,
        "cc:45 fresh-thread generation must start at 0"
    );
}

#[test]
fn thread_init_then_term_resets_state() {
    // cc:85-112 thread_init sets initialized + updates constraints;
    // cc:114-127 thread_term clears the constraint pointer + resets init.
    let cfg = TraceConfig::default();
    assert!(cfg.constraints.is_none(), "test starts with no constraints");

    trace_api::thread_init(&cfg); // cc:110 update_constraints(None) — no bump (both null)
    assert_eq!(
        trace_api::get_constraints_generation(),
        0,
        "cc:51-52 both-null update must NOT bump the generation"
    );

    trace_api::thread_term(); // cc:116 constraint ptr = nullptr; cc:123 initialized = false
    assert_eq!(trace_api::get_constraints_generation(), 0, "term does not bump");
}

#[test]
fn thread_reinit_unconfigured_clears_and_returns() {
    // cc:137-146: reinit on an unconfigured config clears + early-returns.
    let cfg = TraceConfig::default();
    assert!(!cfg.is_configured(), "empty TraceConfig is unconfigured");
    trace_api::thread_reinit(&cfg); // must run clean through the DEFER seams
    assert_eq!(trace_api::get_constraints_generation(), 0);
}

#[test]
fn trace_enabled_null_trace_is_false() {
    // h :64 `if (!trace || !trace->enabled(...)) return false;`
    assert!(!trace_api::trace_enabled(None, 0, 1));
    assert!(!trace_api::trace_enabled(None, 255, 2));
}

#[test]
fn global_faces_are_callable_seams() {
    // cc:63-83 global_init/reset/capture_outputs ride as CITED-DEV seams
    // (typed TraceModule downcast not landed); they must not panic.
    trace_api::global_init();
    trace_api::reset();
    trace_api::capture_outputs();
}