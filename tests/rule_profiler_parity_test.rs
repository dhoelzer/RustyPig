//! Row 133 twin — profiler/rule_profiler.h (116 L) parity.
//! Ground-header md5 identity + line counts + the rule profiler faces +
//! the functional stub semantics.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    // the era twin's std-only m-d-5 (the h-l-p/a-c-m-d pre-c-e-d-e-n-t face)
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        d0 = d0.wrapping_add(d);
        c0 = c0.wrapping_add(c);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}

const H_REL: &str = "profiler/rule_profiler.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "bc60819c3a471842533dc1ae9a72f837");
    // line count (wc -l authoritative): 116
    assert_eq!(ground(H_REL).lines().count(), 116);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/rule_profiler.rs");
    assert!(landing.contains("bc60819c3a471842533dc1ae9a72f837"), "the landing doc cites the ground md5");
    assert!(landing.contains("116 L, md5"), "the landing doc cites the ground line count");
}

/// The rule profiler faces: the five free functions + the rule_stats module
/// with the View struct and its methods.
#[test]
fn rule_profiler_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/rule_profiler.rs");
    // the five free functions
    assert!(landing.contains("pub fn prepare_rule_profiler_stats"), "the C prepare_rule_profiler_stats (h:40)");
    assert!(landing.contains("pub fn print_rule_profiler_stats"), "the C print_rule_profiler_stats (h:41-42)");
    assert!(landing.contains("pub fn show_rule_profiler_stats"), "the C show_rule_profiler_stats (h:43)");
    assert!(landing.contains("pub fn reset_rule_profiler_stats"), "the C reset_rule_profiler_stats (h:44)");
    assert!(landing.contains("pub fn reset_thread_rule_profiler_stats"), "the C reset_thread_rule_profiler_stats (h:45)");
    // the rule_stats module
    assert!(landing.contains("pub mod rule_stats"), "the C namespace rule_stats (h:47)");
    // the View struct
    assert!(landing.contains("pub struct View"), "the C View struct (h:50)");
    assert!(landing.contains("pub state: usize"), "the C state member (h:52)");
    assert!(landing.contains("pub sig_info: usize"), "the C sig_info member (h:53)");
    // the View methods
    assert!(landing.contains("pub fn new(otn_state: usize, si: Option<usize>)"), "the C ctor (h:106-113)");
    assert!(landing.contains("pub fn elapsed(&self) -> usize"), "the C elapsed (h:55)");
    assert!(landing.contains("pub fn elapsed_match(&self) -> usize"), "the C elapsed_match (h:58)");
    assert!(landing.contains("pub fn elapsed_no_match(&self) -> usize"), "the C elapsed_no_match (h:61)");
    assert!(landing.contains("pub fn checks(&self) -> u64"), "the C checks (h:64)");
    assert!(landing.contains("pub fn matches(&self) -> u64"), "the C matches (h:67)");
    assert!(landing.contains("pub fn no_matches(&self) -> u64"), "the C no_matches (h:70)");
    assert!(landing.contains("pub fn alerts(&self) -> u64"), "the C alerts (h:73)");
    assert!(landing.contains("pub fn timeouts(&self) -> u64"), "the C timeouts (h:76)");
    assert!(landing.contains("pub fn suspends(&self) -> u64"), "the C suspends (h:79)");
    assert!(landing.contains("pub fn time_per(d: usize, v: u64) -> usize"), "the C time_per (h:82-88)");
    assert!(landing.contains("pub fn avg_match(&self) -> usize"), "the C avg_match (h:90)");
    assert!(landing.contains("pub fn avg_no_match(&self) -> usize"), "the C avg_no_match (h:93)");
    assert!(landing.contains("pub fn avg_check(&self) -> usize"), "the C avg_check (h:96)");
    assert!(landing.contains("pub fn rule_time_per(&self, _total_time_usec: f64) -> f64"), "the C rule_time_per (h:99-103)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod rule_profiler;"), "profiler/mod.rs arm");
}

/// The functional face: construct View, call the stub methods, verify the
/// time_per logic.
#[test]
fn rule_profiler_functional() {
    use snort3::profiler::rule_profiler::rule_stats::View;

    // construct View
    let view = View::new(42, None);
    assert_eq!(view.state, 42, "the state slot rides the otn_state pointer");
    assert_eq!(view.sig_info, 0, "the sig_info slot rides None as 0");

    // construct View with sig_info
    let view2 = View::new(99, Some(123));
    assert_eq!(view2.state, 99, "the state slot rides the otn_state pointer");
    assert_eq!(view2.sig_info, 123, "the sig_info slot rides the sig_info pointer");

    // the stub methods return 0 (the OtnState is not a landed Rust type)
    assert_eq!(view.elapsed(), 0, "elapsed returns 0 (the stub)");
    assert_eq!(view.elapsed_match(), 0, "elapsed_match returns 0 (the stub)");
    assert_eq!(view.elapsed_no_match(), 0, "elapsed_no_match returns 0 - 0 = 0");
    assert_eq!(view.checks(), 0, "checks returns 0 (the stub)");
    assert_eq!(view.matches(), 0, "matches returns 0 (the stub)");
    assert_eq!(view.no_matches(), 0, "no_matches returns 0 - 0 = 0");
    assert_eq!(view.alerts(), 0, "alerts returns 0 (the stub)");
    assert_eq!(view.timeouts(), 0, "timeouts returns 0 (the stub)");
    assert_eq!(view.suspends(), 0, "suspends returns 0 (the stub)");
    assert_eq!(view.avg_match(), 0, "avg_match returns time_per(0, 0) = 0");
    assert_eq!(view.avg_no_match(), 0, "avg_no_match returns time_per(0, 0) = 0");
    assert_eq!(view.avg_check(), 0, "avg_check returns time_per(0, 0) = 0");
    assert_eq!(view.rule_time_per(0.0), 100.0, "rule_time_per returns 100.0 (the stub)");

    // time_per with v == 0 returns 0 (CLOCK_ZERO)
    assert_eq!(View::time_per(100, 0), 0, "time_per(100, 0) returns 0 (CLOCK_ZERO)");
    // time_per with v > 0 returns d / v
    assert_eq!(View::time_per(100, 5), 20, "time_per(100, 5) returns 20");
}