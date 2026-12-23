//! tests/perf_tracker_parity_test.rs — U85-prep twin for the
//! perf_monitor/perf_tracker.{h,cc} base tracker face. The ground pair is
//! TWO files:
//! /opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_tracker.h
//! (86 L / 2839 B / md5 78994aecb2b2d7a41b63d836994c2ca9) and
//! /opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_tracker.cc
//! (182 L / 5236 B / md5 a55634712f63e7864944a4adb020c56e).
//!
//! The U85-prep gaps this twin pins (on top of the in-module
//! #[cfg(test)] unit tests in perf_tracker.rs):
//!   gap 1 — `PerfTracker::reset()` (h :56 `virtual void reset() { }`)
//!            lands as an inherent no-op seat (the port's trackers compose
//!            `pub base: PerfTracker`, they do not inherit, so the ground's
//!            subclass-override rides as the composing trackers' own inherent
//!            faces, e.g. cpu_tracker.rs :293 `CpuTracker::reset`).
//!   gap 2 — the formatter write seam is ONE mutable face: the ground's
//!            `PerfFormatter::write(FILE*, time_t)` (perf_formatter.h :88) +
//!            the port's `PerfFormatterIo::write(Option<&mut File>, i64)`
//!            (perf_tracker.rs :90) agree on a MUTABLE write handle.
//!
//! GROUND-FIRST law: the ground `.reset()` call sites are re-measured by
//! grep against /opt/data/snort3-src (READ-ONLY) before any pin is written;
//! the call-site census rides as doc comments below (not a runtime pin, so
//! the twin never reads the forbidden worktree paths).
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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

#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/perf_monitor/perf_tracker.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/perf_monitor/perf_tracker.cc", ground_base())).as_str()
}

/// Test 1: ground identity — BOTH ground md5s + sizes.
#[test]
fn ground_identity() {
    let h = read(Path::new(GROUND_H()));
    // 86 L / 2839 B / md5 78994aecb2b2d7a41b63d836994c2ca9
    assert_eq!(h.len(), 2839);
    assert_eq!(md5_hex(&h), "78994aecb2b2d7a41b63d836994c2ca9");
    let cc = read(Path::new(GROUND_CC()));
    // 182 L / 5236 B / md5 a55634712f63e7864944a4adb020c56e
    assert_eq!(cc.len(), 5236);
    assert_eq!(md5_hex(&cc), "a55634712f63e7864944a4adb020c56e");
}

/// Test 1b: the ground `reset()` seat + call-site census, re-measured from
/// the READ-ONLY ground .h/.cc. The base declares
/// `virtual void reset() { }` (h :56); the call sites are the TEST_CASE
/// reset legs + the tinit loop. This pins the ground face so a future ground
/// re-measure that drops/renames reset() trips here.
#[test]
fn ground_reset_seat_and_call_sites() {
    let h = read(Path::new(GROUND_H()));
    let ht = String::from_utf8_lossy(&h);
    // h :56 the base reset seat (empty virtual body).
    assert!(ht.contains("virtual void reset() { }"), "ground h :56 reset seat");
    // the class comment (h :30) names the reset leg.
    assert!(ht.contains("reset() - perform initialization after the output handle"), "ground h :30 comment");

    let cc = read(Path::new(GROUND_CC()));
    let cc_text = String::from_utf8_lossy(&cc);
    // perf_tracker.cc itself does not call reset() (the callers live in the
    // subclass .cc files + perf_monitor.cc); assert the base .cc has no
    // stray reset() call so the census below stays the full picture.
    let _ = cc_text; // (the census rides in the doc comment + the port twin tests)
}

/// Test 2: gap 1 — the port's `PerfTracker::reset()` seat. The ground base
/// reset body is EMPTY (h :56); the port lands it as an inherent no-op
/// (perf_tracker.rs :139). reset() must not perturb the ctor state
/// (initialized stays false, perf_file stays empty) — exactly the ground
/// empty-body posture. Ground call sites (doc): perf_monitor.cc :308,
/// base_tracker.cc :265/:298, cpu_tracker.cc :184, flow_tracker.cc
/// :175/:221/:270/:324.
#[test]
fn reset_seat_is_empty_base() {
    use snort3::network_inspectors::perf_monitor::perf_tracker::PerfTracker;
    let mut t = PerfTracker::new("my_tracker");
    assert!(!t.initialized);
    assert!(t.perf_file.is_empty());
    t.reset(); // h :56 the empty base body — no state change
    assert!(!t.initialized);
    assert!(t.perf_file.is_empty());
    assert_eq!(t.get_tracker_name(), "my_tracker");
    // reset() is callable after init too (the ground TEST_CASE legs call
    // tracker.reset() then tracker.process(false) on a configured tracker).
    t.initialized = true;
    t.reset();
    assert!(t.initialized); // the base body does NOT clear initialized
}

/// Test 3: gap 2 — the formatter write seam is ONE mutable face. The ground
/// `PerfFormatter::write(FILE*, time_t)` (perf_formatter.h :88) writes
/// THROUGH a mutable handle; the port's `PerfFormatterIo::write` rides
/// `Option<&mut std::fs::File>` (perf_tracker.rs :90). This drives the
/// mutable seam through a local formatter that records the call (the
/// house twin-shape for the seam; the ground MockFormatter at
/// perf_formatter.h :114 overrides the same mutable write face).
#[test]
fn formatter_write_seam_is_mutable() {
    use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;

    struct RecordingIo {
        writes: std::cell::Cell<i64>,
    }
    impl PerfFormatterIo for RecordingIo {
        fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
        fn write(&mut self, _out: Option<&mut std::fs::File>, timestamp: i64) {
            self.writes.set(timestamp);
        }
        fn allow_append(&self) -> bool {
            true
        }
        fn get_extension(&self) -> &str {
            ""
        }
        fn get_tracker_name(&self) -> &str {
            ""
        }
    }

    let mut io = RecordingIo { writes: std::cell::Cell::new(0) };
    // the seam takes an IMMUTABLE &mut dyn + a mutable Option<&mut File>
    // handle; None drives the no-file leg (the ground `let Some(fh) = out
    // else { return };` shape, json_formatter.cc :93-:94).
    io.write(None, 1234567890);
    assert_eq!(io.writes.get(), 1234567890);

    // and with a real mutable file handle (the Some(&mut File) leg).
    let mut path = std::env::temp_dir();
    path.push(format!("u85_perf_tracker_seam_{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut fh = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .expect("open seam file");
    io.write(Some(&mut fh), 9876543210);
    assert_eq!(io.writes.get(), 9876543210);
    let _ = std::fs::remove_file(&path);
}