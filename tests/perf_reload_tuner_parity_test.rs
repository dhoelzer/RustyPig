// perf_reload_tuner_parity_test.rs — Phase 2 unit 48 twin.
// Ground: network_inspectors/perf_monitor/perf_reload_tuner.h
//         51 L / md5 54dc600ca8b138a97037c6b190765877.
//
// U48 landed PerfMonReloadTuner — a snort::ReloadResourceTuner subclass
// (the U47 base) registered as the perf_monitor module's reload handler
// (perf_module.cc:363-365). The header faces (memcap seat, name override,
// the two tune_*_context faces delegating to tune_resources) land; the
// tinit/tune_resources BODIES are walled (PerfMonitor-runtime seats are
// empty stubs in the Rust twin). These tests re-parse the ground header.

#![allow(dead_code)]

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced verbatim from tests/mpse_manager_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/perf_monitor/perf_module.cc", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/perf_monitor/perf_module.h", ground_base())).as_str()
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

#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/perf_monitor", ground_base())).as_str()
}

fn ground(path: &str) -> String {
    fs::read_to_string(format!("{}/{}", GROUND_DIR(), path)).expect("ground header missing")
}

use snort3::main::reload_tuner::{RELOAD_MAX_WORK_PER_PACKET, RELOAD_MAX_WORK_WHEN_IDLE};
use snort3::network_inspectors::perf_monitor::perf_reload_tuner::*;

#[test]
fn ground_header_identity() {
    let path = format!("{}/perf_reload_tuner.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(
        md5_hex(&bytes),
        "54dc600ca8b138a97037c6b190765877",
        "perf_reload_tuner.h md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 51, "perf_reload_tuner.h line count");
}

#[test]
fn ground_class_and_base_match() {
    let text = ground("perf_reload_tuner.h");
    // :26 — the subclass of the U47 base
    assert!(text.contains("class PerfMonReloadTuner : public snort::ReloadResourceTuner"));
    // :28 — explicit ctor seeding memcap
    assert!(text.contains("explicit PerfMonReloadTuner(size_t memcap) : memcap(memcap) { }"));
    // :45 — the memcap seat
    assert!(text.contains("size_t memcap;"));
}

#[test]
fn ground_name_override_match() {
    // :32-33
    let text = ground("perf_reload_tuner.h");
    assert!(text.contains("const char* name() const override"));
    assert!(text.contains("return \"PerfMonReloadTuner\";"));
    assert_eq!(PerfMonReloadTuner::new(0).name(), "PerfMonReloadTuner");
}

#[test]
fn ground_tune_faces_delegate_to_tune_resources() {
    // :36-40 — both tune faces delegate to tune_resources(seat)
    let text = ground("perf_reload_tuner.h");
    assert!(text.contains("bool tune_idle_context() override"));
    assert!(text.contains("return tune_resources(max_work_idle);"));
    assert!(text.contains("bool tune_packet_context() override"));
    assert!(text.contains("return tune_resources(max_work);"));
    // :42 — the static tune_resources decl (body walled in perf_monitor.cc:329)
    assert!(text.contains("static bool tune_resources(unsigned work_limit);"));
}

#[test]
fn ground_registration_site_match() {
    // perf_module.cc:363-365 — the registration site
    let text = fs::read_to_string(
        ground_lit_1(),
    ).expect("ground perf_module.cc missing");
    assert!(text.contains("sc->register_reload_handler(new PerfMonReloadTuner(config->flowip_memcap));"));
    assert!(text.contains("PigPen::snort_is_reloading() && strcmp(fqn, \"perf_monitor\") == 0"));
    // PERF_NAME (perf_module.h:31)
    let modh = fs::read_to_string(
        ground_lit_2(),
    ).expect("ground perf_module.h missing");
    assert!(modh.contains("#define PERF_NAME \"perf_monitor\""));
    assert_eq!(PERF_NAME, "perf_monitor");
}

#[test]
fn rust_ctor_seats_match_ground() {
    // :28 ctor + the inherited base seats (U47 consts)
    let t = PerfMonReloadTuner::new(2048);
    assert_eq!(t.memcap, 2048, "ground :45 memcap seat");
    assert_eq!(t.max_work, RELOAD_MAX_WORK_PER_PACKET, "U47 base :50");
    assert_eq!(t.max_work_idle, RELOAD_MAX_WORK_WHEN_IDLE, "U47 base :51");
    // default mirrors the flowip_memcap NSDMI (perf_module.h:96 = 0)
    let d = PerfMonReloadTuner::default();
    assert_eq!(d.memcap, 0, "perf_module.h:96 flowip_memcap = 0");
}
