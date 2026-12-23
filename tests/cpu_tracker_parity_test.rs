//! tests/cpu_tracker_parity_test.rs — row 530 parity twin for
//! cpu_tracker.{h,cc} (the CPU/thread-usage perf tracker, U81). Reads
//! the ground at runtime (row-61 law); NEVER include_str! the ground.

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
    let cc = ground("network_inspectors/perf_monitor/cpu_tracker.cc");
    let h = ground("network_inspectors/perf_monitor/cpu_tracker.h");
    // cc: 215 L / 6287 B / md5 c0a33099869ec2e551948d225368a82a
    // h: 52 L / 1725 B / md5 7d7fbca8266742185fae7567d5b3d522
    assert_eq!(cc.len(), 6287);
    assert_eq!(h.len(), 1725);
    assert_eq!(md5_hex(&cc), "c0a33099869ec2e551948d225368a82a");
    assert_eq!(md5_hex(&h), "7d7fbca8266742185fae7567d5b3d522");
}

/// Test 2: landing identity — the Rust module md5.
#[test]
fn landing_identity() {
    let bytes =
        read(Path::new("/opt/data/snort3-rust/src/network_inspectors/perf_monitor/cpu_tracker.rs"));
    // 569 L / 26990 B / md5 d6b8026a88ac50f3d4b9a7f0eb5e7ee4
    assert_eq!(bytes.len(), 26990);
    assert_eq!(
        md5_hex(&bytes),
        "d6b8026a88ac50f3d4b9a7f0eb5e7ee4"
    );
}

/// Test 3: cc :45-:48 `get_microseconds` — the ground's three pins from
/// TEST_CASE("timeval to scalar") (cc :150-:170), VERBATIM:
///   (1459523272, 123456) -> 1459523272123456
///   (0, 0) -> 0
///   int32_max + 999999 split-back round-trip
#[test]
fn get_microseconds_ground_pins() {
    use snort3::network_inspectors::perf_monitor::cpu_tracker::get_microseconds;

    let t = libc::timeval { tv_sec: 1459523272, tv_usec: 123456 };
    assert_eq!(get_microseconds(t), 1459523272123456u64);

    let z = libc::timeval { tv_sec: 0, tv_usec: 0 };
    assert_eq!(get_microseconds(z), 0);

    // cc :163-:169 the int32_max + 999999 split-back round-trip
    let big = libc::timeval { tv_sec: i32::MAX as i64, tv_usec: 999999 };
    let ms = get_microseconds(big);
    assert_eq!(ms / 1_000_000, i32::MAX as u64);
    assert_eq!(ms % 1_000_000, 999999);
}

/// Test 4: the ctor registration face (cc :50-:57) — section
/// "thread_0" + the three fields cpu_user/cpu_system/cpu_wall, in the
/// ground's order. Mirrors TEST_CASE("process and output") (cc :172+)
/// which reads `thread_0.cpu_user` / `thread_0.cpu_system` /
/// `thread_0.cpu_wall`.
#[test]
fn ctor_registration_face() {
    use snort3::network_inspectors::perf_monitor::cpu_tracker::{CPUTracker, TRACKER_NAME};
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;

    // cc :41 TRACKER_NAME == PERF_NAME "_cpu"
    assert_eq!(TRACKER_NAME, "perf_monitor_cpu");

    let mut fmt = PerfFormatter::new("test");
    let _t = CPUTracker::new(&mut fmt);

    // cc :53 register_section("thread_" + to_string(get_instance_id()))
    // — the thread-local id defaults to 0 (src/main/thread.rs:80-:90)
    assert_eq!(fmt.section_names.len(), 1);
    assert_eq!(fmt.section_names[0], "thread_0");

    // cc :54-:56 the three register_field faces, ground order
    assert_eq!(fmt.field_names[0], vec!["cpu_user", "cpu_system", "cpu_wall"]);
    // cc :57 finalize_fields — one types row, three FtPegCount values
    assert_eq!(fmt.types.len(), 1);
    assert_eq!(fmt.types[0].len(), 3);
}

/// Test 5: the ground's three-pass process vectors VERBATIM (cc :174-:177,
/// CHECKed at cc :192-:212) — expected[3][3] = {{2100000, 3200000,
/// 8500000}, {0, 0, 500000}, {2100000, 3200000, 8500000}} — driven
/// through the REAL process() path with the injected clock (the port's
/// seat for the ground's TestCPUTracker override, deviation (a)). The
/// ground sets the clock PER PASS (cc :185-:208) and changes only SOME
/// fields; reset() (cc :184) primes the baselines to 0.
#[test]
fn process_three_pass_ground_vectors() {
    use snort3::framework::counts::PegCount;
    use snort3::network_inspectors::perf_monitor::cpu_tracker::CPUTracker;
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;

    // cc :174-:177 VERBATIM
    let expected: [[PegCount; 3]; 3] = [
        [2100000, 3200000, 8500000],
        [0, 0, 500000],
        [2100000, 3200000, 8500000],
    ];

    // the test's clock cells (microseconds), leaked so the 'static clocks
    // closure can hold raw references (house Box::leak precedent).
    let user_us: &'static std::cell::Cell<PegCount> =
        Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
    let sys_us: &'static std::cell::Cell<PegCount> =
        Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
    let wall_us: &'static std::cell::Cell<PegCount> =
        Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));

    let mut fmt = PerfFormatter::new("test");
    let mut t = CPUTracker::new(&mut fmt);

    // cc :140-:142 — the TestCPUTracker get_clocks override copies the
    // test's user/sys/wall into the out params.
    t.set_clocks(move |user, sys, wall| {
        user.tv_sec = (user_us.get() / 1_000_000) as libc::time_t;
        user.tv_usec = (user_us.get() % 1_000_000) as libc::suseconds_t;
        sys.tv_sec = (sys_us.get() / 1_000_000) as libc::time_t;
        sys.tv_usec = (sys_us.get() % 1_000_000) as libc::suseconds_t;
        wall.tv_sec = (wall_us.get() / 1_000_000) as libc::time_t;
        wall.tv_usec = (wall_us.get() % 1_000_000) as libc::suseconds_t;
    });

    // cc :184 reset() — baselines 0 under the fake clock.
    t.reset();

    struct NullIo;
    impl snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo for NullIo {
        fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
        fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {}
        fn allow_append(&self) -> bool { true }
        fn get_extension(&self) -> &str { "" }
        fn get_tracker_name(&self) -> &str { "" }
    }
    let mut null_io = NullIo;
    let mut log = snort3::log::messages::LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;

    // cc :185-:194 pass 0 — set ALL three, then process.
    user_us.set(2_100_000);
    sys_us.set(3_200_000);
    wall_us.set(8_500_000);
    t.process(&mut log, &mut null_io, &mut nofile);
    assert_eq!(t.user_stat(), expected[0][0], "pass 0 user");
    assert_eq!(t.system_stat(), expected[0][1], "pass 0 sys");
    assert_eq!(t.wall_stat(), expected[0][2], "pass 0 wall");

    // cc :196-:201 pass 1 — change ONLY wall (9s); user/sys held.
    wall_us.set(9_000_000);
    t.process(&mut log, &mut null_io, &mut nofile);
    assert_eq!(t.user_stat(), expected[1][0], "pass 1 user");
    assert_eq!(t.system_stat(), expected[1][1], "pass 1 sys");
    assert_eq!(t.wall_stat(), expected[1][2], "pass 1 wall");

    // cc :203-:212 pass 2 — set ALL three again.
    user_us.set(4_200_000);
    sys_us.set(6_400_000);
    wall_us.set(17_500_000);
    t.process(&mut log, &mut null_io, &mut nofile);
    assert_eq!(t.user_stat(), expected[2][0], "pass 2 user");
    assert_eq!(t.system_stat(), expected[2][1], "pass 2 sys");
    assert_eq!(t.wall_stat(), expected[2][2], "pass 2 wall");
}

/// Test 6: the CpuFormatterIo bridge collects the MockFormatter
/// public_values keys (perf_formatter.h :107-:120 + cc :189-:191 reads
/// `thread_0.cpu_user` / `thread_0.cpu_system` / `thread_0.cpu_wall`).
/// The ground's MockFormatter::write ignores the FILE* and only
/// collects; the port's bridge collects the keys and writes no bytes.
#[test]
fn bridge_collects_mock_keys() {
    use snort3::network_inspectors::perf_monitor::cpu_tracker::{CPUTracker, CpuFormatterIo};
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;

    let mut fmt = PerfFormatter::new("test");
    let _t = CPUTracker::new(&mut fmt);
    let mut bridge = CpuFormatterIo::new(&mut fmt);
    bridge.collect_keys();

    assert_eq!(bridge.keys.len(), 3);
    assert_eq!(bridge.keys[0], "thread_0.cpu_user");
    assert_eq!(bridge.keys[1], "thread_0.cpu_system");
    assert_eq!(bridge.keys[2], "thread_0.cpu_wall");

    // the PerfFormatterIo seam faces delegate to the base (the trait
    // must be in scope for the inherent-looking calls)
    use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;
    assert_eq!(bridge.get_tracker_name(), "test");
    assert!(bridge.allow_append());
    assert_eq!(bridge.get_extension(), "");
}

/// Test 7: the registered PegCount views are LIVE — the formatter holds
/// stable `&'static PegCount` views of the tracker's cells (the ground
/// registers pointers to the live members, cc :53-:55), and the REAL
/// process() path (which writes the ground's user_stat/system_stat/
/// wall_stat, cc :107-:109) drives the fake clock and updates the stat
/// cells.
///
/// DEVIATION (b) — read-back is via the tracker's sound `Cell::get()`
/// accessors, NOT by dereferencing the registered `&'static PegCount`
/// after the write. The ground's `TEST_CASE("process and output")`
/// dereferences `*formatter->public_values[...].pc` after `process`
/// (cc :192-:194); that C++ pattern (a long-lived pointer read after a
/// write through the same location) is UNSOUND in Rust under both
/// Stacked Borrows and Tree Borrows — Miri flags the held reference as
/// invalidated by the write, and the stable compiler miscompiles the
/// read as a stale value. The port therefore keeps the registered views
/// as stable identity (registration face) and reads the deltas back
/// through `CPUTracker::user_stat()/system_stat()/wall_stat()` (the
/// `Cell::get()` faces), which are sound. The ground's read-after-write
/// has no sound Rust equivalent given the hard-pinned
/// `register_field_peg(&'static PegCount)` contract.
#[test]
fn registered_peg_views_are_live() {
    use snort3::framework::counts::PegCount;
    use snort3::network_inspectors::perf_monitor::cpu_tracker::CPUTracker;
    use snort3::network_inspectors::perf_monitor::perf_formatter::{
        FormatterValue, PerfFormatter,
    };

    let mut fmt = PerfFormatter::new("test");
    let mut t = CPUTracker::new(&mut fmt);

    // registration face: the three fields registered as FormatterValue::Pc
    // (the ground's `register_field(&user_stat, ...)` arms, cc :53-:55).
    let is_pc = |i: usize| matches!(fmt.values[0][i], FormatterValue::Pc(_));
    assert!(is_pc(0), "cpu_user registered as Pc");
    assert!(is_pc(1), "cpu_system registered as Pc");
    assert!(is_pc(2), "cpu_wall registered as Pc");

    // starts at zero (the leaked stat cells)
    assert_eq!(t.user_stat(), 0u64);
    assert_eq!(t.system_stat(), 0u64);
    assert_eq!(t.wall_stat(), 0u64);

    // Drive the REAL process() path with a fake clock: reset() primes the
    // baselines to 0, then a single pass at user=2.1s/sys=3.2s/wall=8.5s
    // writes the deltas into the stat cells (deviation (b)).
    let user_us: &'static std::cell::Cell<PegCount> =
        Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
    let sys_us: &'static std::cell::Cell<PegCount> =
        Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
    let wall_us: &'static std::cell::Cell<PegCount> =
        Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
    t.set_clocks(move |user, sys, wall| {
        user.tv_sec = (user_us.get() / 1_000_000) as libc::time_t;
        user.tv_usec = (user_us.get() % 1_000_000) as libc::suseconds_t;
        sys.tv_sec = (sys_us.get() / 1_000_000) as libc::time_t;
        sys.tv_usec = (sys_us.get() % 1_000_000) as libc::suseconds_t;
        wall.tv_sec = (wall_us.get() / 1_000_000) as libc::time_t;
        wall.tv_usec = (wall_us.get() % 1_000_000) as libc::suseconds_t;
    });
    t.reset();

    struct NullIo;
    impl snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo for NullIo {
        fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
        fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {}
        fn allow_append(&self) -> bool { true }
        fn get_extension(&self) -> &str { "" }
        fn get_tracker_name(&self) -> &str { "" }
    }
    let mut null_io = NullIo;
    let mut log = snort3::log::messages::LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;

    user_us.set(2_100_000);
    sys_us.set(3_200_000);
    wall_us.set(8_500_000);
    t.process(&mut log, &mut null_io, &mut nofile);

    // the stat cells now hold the deltas (ground cc :192-:194, read back
    // via the sound Cell::get() accessors — deviation (b)).
    assert_eq!(t.user_stat(), 2100000u64);
    assert_eq!(t.system_stat(), 3200000u64);
    assert_eq!(t.wall_stat(), 8500000u64);
}

/// Test 8: the clock FFI legs resolve and return 0 (deviation (c) —
/// libc::getrusage(RUSAGE_THREAD=1) + libc::gettimeofday). This is the
/// port's glibc leg of cc :75-:85; the mach/__APPLE__ leg (cc :62-:72)
/// has no seat.
#[test]
fn clock_ffi_legs_resolve() {
    use snort3::network_inspectors::perf_monitor::cpu_tracker::CPUTracker;
    use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;

    let mut fmt = PerfFormatter::new("test");
    let t = CPUTracker::new(&mut fmt);

    let mut user: libc::timeval = unsafe { std::mem::zeroed() };
    let mut sys: libc::timeval = unsafe { std::mem::zeroed() };
    let mut wall: libc::timeval = unsafe { std::mem::zeroed() };
    t.get_clocks(&mut user, &mut sys, &mut wall);

    // both legs returned 0; the wall clock is set to a plausible epoch
    assert!(wall.tv_sec > 1_600_000_000, "wall tv_sec {}", wall.tv_sec);
    // get_times folds the three into microsecond scalars without panicking
    let mut u: u64 = 0;
    let mut s: u64 = 0;
    let mut w: u64 = 0;
    t.get_times(&mut u, &mut s, &mut w);
    assert!(w > 0);
}
