//! Row-120 parity twin — latency/latency_timer.h (the latency/ chapter
//! latency-timer seat; rows 115-119 landed the config triple, GID/SID,
//! stats struct, wrapper traits and rule-latency state). Ground is
//! read at RUNTIME from /opt/data/snort3-src (row-61 law).

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/latency/latency_timer.h", ground_base())).as_str()
}
const LANDING: &str = "/opt/data/snort3-rust/src/latency/latency_timer.rs";

// 62 L / 2282 B / md5 2dfa741c77d967d61c00291130111c64
const LANDING_MD5: &str = "2dfa741c77d967d61c00291130111c64";

// Ground identity @ fe29cbe7403a.
const GROUND_MD5: &str = "8397b223645046473ec80596215d014b";  // latency_timer.h 47 L / 1533 B

/// Deterministic test clock — monotonic counter so elapsed() and
/// timed_out() are reproducible across parallel cargo threads.
pub struct FixedClock;
static TICKS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
impl snort3::time::clock_defs::Clock for FixedClock
{
    fn now() -> snort3::time::clock_defs::HrTime
    {
        TICKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    }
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

use std::fs;
use std::path::Path;

fn sread(p: &str) -> Vec<u8> {
    read(Path::new(p))
}

#[test]
fn t1_ground_identity()
{
    let b = sread(GROUND());
    assert_eq!(md5_hex(&b), GROUND_MD5, "ground latency_timer.h md5");
    assert_eq!(b.len(), 1533, "ground latency_timer.h bytes");
}

#[test]
fn t2_landing_identity()
{
    let b = sread(LANDING);
    assert_eq!(md5_hex(&b), LANDING_MD5, "landing md5");
    assert_eq!(b.len(), 2282, "landing bytes");
    let s = String::from_utf8_lossy(&b);
    assert_eq!(s.matches('\n').count(), 62, "landing lines");
}

#[test]
fn t3_ctor_starts_and_elapsed_monotonic()
{
    use snort3::latency::latency_timer::LatencyTimer;

    // :31-:34 ctor stores cap + starts the stopwatch.
    let t = LatencyTimer::<FixedClock>::new(100);
    let e1 = t.elapsed();  // :36-:37 sw.get()
    let e2 = t.elapsed();
    assert!(e2 > e1, "elapsed is monotonic while running");
}

#[test]
fn t4_timed_out_verbatim()
{
    use snort3::latency::latency_timer::LatencyTimer;

    // :39-:40 (max_time > CLOCK_ZERO) && (elapsed() > max_time)
    let t = LatencyTimer::<FixedClock>::new(0);
    assert!(!t.timed_out(), "zero cap never times out");

    let t = LatencyTimer::<FixedClock>::new(1_000_000);
    assert!(!t.timed_out(), "fresh timer under a huge cap");

    // Negative cap: max_time > CLOCK_ZERO is false -> never times out.
    let t = LatencyTimer::<FixedClock>::new(-5);
    assert!(!t.timed_out(), "negative cap never times out");
}

#[test]
fn t5_ground_faces_present()
{
    let g = String::from_utf8_lossy(&sread(GROUND())).to_string();
    assert!(g.contains("template<typename Clock>"), "ground template");
    assert!(g.contains("class LatencyTimer"), "ground class");
    assert!(g.contains("using duration = typename Clock::duration;"), "ground duration");
    assert!(g.contains("LatencyTimer(duration d) :"), "ground ctor");
    assert!(g.contains("sw.start();"), "ground start-on-construct");
    assert!(g.contains("duration elapsed() const"), "ground elapsed");
    assert!(g.contains("return sw.get();"), "ground get");
    assert!(g.contains("bool timed_out() const"), "ground timed_out");
    assert!(g.contains("(max_time > CLOCK_ZERO) && (elapsed() > max_time)"), "ground cap check");
}
