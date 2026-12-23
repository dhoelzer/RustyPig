//! tests/base_tracker_parity_test.rs — row 530 parity twin for
//! base_tracker.{h,cc} (the base perf tracker, U83).
//! Reads the ground at runtime (row-61 law); NEVER include_str! the ground.
//!
//! The twin's behavioral tests are the ground's five embedded UNIT_TEST
//! TEST_CASEs (base_tracker.cc :245-:277 "module stats", :279-:304
//! "global module stats", :306-:360 "summary with global proxies waits
//! for and writes fresh stats", :362-:388 "summary without global
//! proxies does not wait for stats mutex", :390-:426 "summary with no
//! selected global pegs skips stats mutex and refresh") driven VERBATIM
//! through the port's BaseTracker seam, with the ground's MockModule
//! (:181-:234) ported over the twin's own Module.
//!
//! DEVIATIONS pinned by this file (full text in the production header):
//!   (b) the ground reads the registered formatter views back after the
//!       write (`*formatter->public_values[...].pc`, cc :272-:274); the
//!       port reads back through the SOUND accessors (the leaked Cell
//!       owners, `Cell::get`) — the row-505 finding, U81/U82 law. The
//!       MockFormatter `public_values` seat has no port equivalent, so
//!       the bridge collects the `section.field` KEYS instead.
//!   (j) the ground's three contention-ordering TEST_CASEs move the
//!       tracker onto a worker thread; the port's tracker rides `&Cell`
//!       owner seats (`&Cell: !Send`, rustc E0277 probe 2026-12-21), so
//!       the same observable sequence is pinned single-threaded.
//!   (k) the ground's bare `Module::sum_stats` for a real module walks
//!       the module's OWN counts row and CLEARS the SUM/MAX cells
//!       (module.cc :206-:208); the port's twin mock delegates
//!       `real_sum_stats` to the REAL ported fold (module.rs :539) and
//!       writes the fold's cleared row back, so the ground's {0,0,0}
//!       second-pass leg is exercised through the same code path.
//!   (m) the ground's `MockModule` is a C++ object the test stack owns
//!       while the tracker borrows it; the port's `ModuleConfig::ptr` is
//!       `Option<&'a dyn ModuleView>` and the tracker stores
//!       `Vec<ModuleConfig<'static>>`, so the twin LEAKS each mock
//!       (`Box::leak`) — the ground frees `mock_counts` in its dtor
//!       (cc :194); the port's leak is the Cell-owner precedent (U81/U82).

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::Path;

use snort3::framework::counts::{CountType, PegCount, PegInfo};
use snort3::framework::module::{Module, ModuleVirt};
use snort3::log::messages::LogEngine;
use snort3::network_inspectors::perf_monitor::base_tracker::{
    BaseFormatterIo, BaseTracker, ModuleConfig, ModuleView, PERF_BASE, TRACKER_NAME,
};
use snort3::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
use snort3::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;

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

// ---------------------------------------------------------------------------
// The ground's MockModule seat (base_tracker.cc :181-:234), ported.
//
// cc :184-:192 the ctor — `Module("mockery", "mockery")`,
// `mock_counts[i] = i` (row [0,1,2,3,4]); the port rides interior
// mutability (`Cell`s + `RefCell<Module>`) because the port's
// `ModuleView` faces are `&self` (production deviation (c)) and the
// ground keeps using the module after handing it to `ModuleConfig`
// (cc :257-:276).
//
// The mock is LEAKED (`Box::leak`) so the tracker's
// `Vec<ModuleConfig<'static>>` can hold it (deviation (m)); the ground
// frees `mock_counts` in its dtor (cc :194).
// ---------------------------------------------------------------------------

/// cc :227-:234 the six-entry peg table. The port's `PegInfo.name` is
/// `&'static str`; the ground's END sentinel is `{ CountType::END,
/// nullptr, nullptr }` — the port models the null name as `""` (the
/// landed sentinel face, module.rs :771-:775 the name-walk stops there,
/// file_log.rs:174-:177 twin).
const MOCK_PEGS: [PegInfo; 6] = [
    PegInfo { peg_type: CountType::Sum, name: "zero", help: "" },
    PegInfo { peg_type: CountType::Sum, name: "one", help: "" },
    PegInfo { peg_type: CountType::Sum, name: "two", help: "" },
    PegInfo { peg_type: CountType::Sum, name: "three", help: "" },
    PegInfo { peg_type: CountType::Sum, name: "four", help: "" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

struct MockModule {
    /// cc :184 the `Module("mockery", "mockery")` base seat. `RefCell`
    /// because the real fold faces (`init_stats`/`sum_stats`) need
    /// `&mut Module` while the `ModuleView` faces take `&self`.
    inner: RefCell<Module>,
    /// cc :189-:192 `mock_counts[i] = i` — the live counts row, `Cell`
    /// seats (deviation (b): the shared-`&self` face needs interior
    /// mutability; the ground's `get_counts()` returns a live pointer).
    counts: [Cell<PegCount>; 5],
    /// cc :185 `global_stats_enabled`.
    global_stats_enabled: bool,
    /// cc :224 `unsigned prep_count = 0`.
    prep_count: Cell<u32>,
    /// cc :205 the `init_stats` gate — the ground calls
    /// `Module::init_stats()` unconditionally; the port gates to keep
    /// the `counts` row append idempotent (the C `emplace_back` would
    /// APPEND a second row on a second call, module.cc :329-:334).
    inited: Cell<bool>,
}

impl MockModule {
    /// cc :184-:192 the ctor.
    fn new(global_stats: bool) -> MockModule {
        MockModule {
            inner: RefCell::new(Module::new("mockery", "mockery")),
            counts: [
                Cell::new(0),
                Cell::new(1),
                Cell::new(2),
                Cell::new(3),
                Cell::new(4),
            ],
            global_stats_enabled: global_stats,
            prep_count: Cell::new(0),
            inited: Cell::new(false),
        }
    }

    /// cc :256 `mod.init_stats(false)` — delegates to the REAL ported
    /// `Module::init_stats` (module.rs :744): the name-walk stops at the
    /// `""` END sentinel (5 named pegs -> `num_counts = 5`), then the
    /// instance row is zero-filled. The mock's OWN `counts` row stays
    /// [0,1,2,3,4] (the ground's `mock_counts` is separate from the
    /// `Module::counts` vector; `real_sum_stats` writes the fold's
    /// cleared row back — deviation (k)).
    fn init_stats(&self) {
        if self.inited.get() {
            return;
        }
        let virt = MockVirt(self);
        self.inner.borrow_mut().init_stats(&virt, false);
        self.inited.set(true);
    }

    /// cc :215-:220 `increment_counts()` — `++mock_counts[i]` x5.
    fn increment_counts(&self) {
        for i in 0..5 {
            self.counts[i].set(self.counts[i].get() + 1);
        }
    }

    /// cc :224 `get_prep_count()`.
    fn get_prep_count(&self) -> u32 {
        self.prep_count.get()
    }

    /// The live counts row COPY (the cc :289 `assign` face + the port's
    /// `get_counts_snapshot` sound copy face).
    fn snapshot(&self) -> Vec<PegCount> {
        (0..5).map(|i| self.counts[i].get()).collect()
    }

    /// cc :207 `real_sum_stats() { Module::sum_stats(false); }` — the
    /// REAL ported fold (module.rs :539) over the mock's live row. The
    /// ground's fold reads the mock's virtual `get_counts()` (the mock
    /// row) and CLEARS the SUM cells (module.cc :207-:208); the port
    /// writes the fold's cleared row back (deviation (k)).
    fn real_sum_stats(&self) {
        let mut p = self.snapshot();
        let virt = MockVirt(self);
        Module::sum_stats(&mut self.inner.borrow_mut(), &virt, &mut p, false);
        for (i, c) in self.counts.iter().enumerate() {
            c.set(p[i]);
        }
    }
}

/// The `ModuleVirt` face the real `Module::sum_stats` / `init_stats`
/// folds need: the mock's pegs + global_stats flag, everything else at
/// the trait defaults (module.rs :138-:268).
struct MockVirt<'a>(&'a MockModule);

impl ModuleVirt for MockVirt<'_> {
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&MOCK_PEGS) // cc :196 (const table -> 'static)
    }
    fn global_stats(&self) -> bool {
        self.0.global_stats_enabled // cc :200
    }
    fn get_instance_id(&self) -> u32 {
        0 // module.rs :212 the default (the harness instance-0 face)
    }
}

/// The tracker's seam face (production `ModuleView`) over the same mock.
impl ModuleView for MockModule {
    fn get_name(&self) -> Option<&'static str> {
        self.inner.borrow().get_name() // cc :184 the Module ctor name
    }
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&MOCK_PEGS) // cc :196
    }
    fn get_counts_snapshot(&self) -> Vec<PegCount> {
        self.snapshot() // cc :198 — the COPY face (deviation (b))
    }
    fn counts_need_prep(&self) -> bool {
        false // module.rs :191 the ModuleVirt default
    }
    fn global_stats(&self) -> bool {
        self.global_stats_enabled // cc :200
    }
    fn stats_are_aggregated(&self) -> bool {
        false // module.rs :242 the ModuleVirt default
    }
    fn is_aggregator(&self) -> bool {
        false // module.rs :247 the ModuleVirt default
    }
    fn prep_counts(&self, _new_thread: bool) {
        // cc :202 `prep_counts(bool) override { ++prep_count; }`
        self.prep_count.set(self.prep_count.get() + 1);
    }
    fn sum_stats(&self, _dump_stats: bool) {
        // cc :204 `sum_stats(bool) override {}` — the ground's mock
        // override is EMPTY (deviation (k)): the process(false) fold
        // must not touch the mock row.
    }
    fn get_num_counts(&self) -> i32 {
        self.inner.borrow().get_num_counts() // cc :159 the concrete Module face
    }
}

// ---------------------------------------------------------------------------
// Test 1: ground pair identity — the two C faces (md5 + size).
// ---------------------------------------------------------------------------
#[test]
fn ground_pair_identity() {
    let cc = ground("network_inspectors/perf_monitor/base_tracker.cc");
    let h = ground("network_inspectors/perf_monitor/base_tracker.h");
    // cc: 428 L / 13076 B / md5 7a21b1e14d1267f8353f02c0c6b19b88
    // h:  52 L /  1745 B / md5 012df60f9ff55970ab0c3256fe4afa2c
    assert_eq!(cc.len(), 13076);
    assert_eq!(h.len(), 1745);
    assert_eq!(md5_hex(&cc), "7a21b1e14d1267f8353f02c0c6b19b88");
    assert_eq!(md5_hex(&h), "012df60f9ff55970ab0c3256fe4afa2c");

    // The seats the twin drives (cc :51-:148, :181-:243).
    let cct = String::from_utf8_lossy(&cc);
    assert!(cct.contains("PERF_NAME \"_base\"")); // cc :51
    assert!(cct.contains("is_first_packet_thread = (get_instance_id() == 0)")); // cc :54
    assert!(cct.contains("class MockModule : public Module")); // cc :181
    assert!(cct.contains("class MockBaseTracker : public BaseTracker")); // cc :236
    let ht = String::from_utf8_lossy(&h);
    assert!(ht.contains("struct GlobalProxy")); // h :32
    assert!(ht.contains("bool has_global_proxies = false;")); // h :46
}

// ---------------------------------------------------------------------------
// Test 2: landing identity — the Rust module md5. FINALIZED LAST (the
// landing-identity chicken-and-egg law).
// ---------------------------------------------------------------------------
#[test]
fn landing_identity() {
    let bytes = read(Path::new(
        "/opt/data/snort3-rust/src/network_inspectors/perf_monitor/base_tracker.rs",
    ));
    // 834 L / 38309 B / md5 07fedfbc545a92763dd366de518b98d8
    assert_eq!(bytes.len(), 38309);
    assert_eq!(
        md5_hex(&bytes),
        "07fedfbc545a92763dd366de518b98d8"
    );
}

// ---------------------------------------------------------------------------
// Test 3: cc :51 the two compile-time pins.
// ---------------------------------------------------------------------------
#[test]
fn tracker_name_const() {
    assert_eq!(TRACKER_NAME, "perf_monitor_base");
    assert_eq!(PERF_BASE, 0x00000001);
}

// ---------------------------------------------------------------------------
// Test 4: cc :245-:277 TEST_CASE("module stats") VERBATIM.
//
// expected[2][5] = { {0,2,4}, {0,0,0} }: pass 0 reads the mock's live
// row [0,1,2,3,4] through the registered views (the live branch: pegs
// {0,2,4} -> zero/two/four); `real_sum_stats()` (cc :207 the base fold,
// module.cc :206-:208 SUM adds into counts[0] then CLEARS the live row)
// empties it, so pass 1 reads {0,0,0}. The mock's `sum_stats` override
// is EMPTY (cc :204), so process(false)'s fold leg never touches it.
// ---------------------------------------------------------------------------
#[test]
fn module_stats_ground_vectors() {
    let mut fmt = PerfFormatter::new("test");
    let modm: &'static MockModule = Box::leak(Box::new(MockModule::new(false))); // cc :255 (deviation (m))
    modm.init_stats(); // cc :256

    let mut cfg = ModuleConfig::new();
    cfg.ptr = Some(modm); // cc :258 (shared seat, deviation (c))
    cfg.pegs = vec![0, 2, 4]; // cc :259
    let mut t = BaseTracker::new(&mut fmt, vec![cfg]);

    let mut io = BaseFormatterIo::new(&mut fmt);
    let mut log = LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;

    // cc :265-:266 pass 0 (the ground's tracker.reset() is a virtual
    // no-op, perf_tracker.h :56 — no port seat, deviation (n)).
    t.process(&mut log, &mut io, &mut nofile, false);
    // cc :267-:269 expected[0] = {0, 2, 4} — read back through the
    // SOUND accessors (deviation (b): never deref the registered views).
    let cells = t.live_cells(0).expect("live branch registers cells");
    assert_eq!(cells[0].get(), 0); // cc :267 "mockery.zero" == 0
    assert_eq!(cells[2].get(), 2); // cc :268 "mockery.two" == 2
    assert_eq!(cells[4].get(), 4); // cc :269 "mockery.four" == 4
    assert_eq!(
        io.keys,
        vec!["mockery.zero", "mockery.two", "mockery.four"],
        "the MockFormatter public_values keys (perf_formatter.h :115-:117)"
    );

    modm.real_sum_stats(); // cc :270

    t.process(&mut log, &mut io, &mut nofile, false); // cc :272
    let cells = t.live_cells(0).unwrap();
    assert_eq!(cells[0].get(), 0); // cc :273 expected[1][0] == 0
    assert_eq!(cells[2].get(), 0); // cc :274 expected[1][1] == 0
    assert_eq!(cells[4].get(), 0); // cc :275 expected[1][2] == 0

    modm.real_sum_stats(); // cc :276 (the fold on an empty row is a no-op)
    let cells = t.live_cells(0).unwrap();
    assert_eq!((cells[0].get(), cells[2].get(), cells[4].get()), (0, 0, 0));
}

// ---------------------------------------------------------------------------
// Test 5: cc :279-:304 TEST_CASE("global module stats") VERBATIM.
//
// The snapshot is assigned BEFORE construction (cc :289): the mock row
// at that point is [0,1,2,3,4] (the ctor row, cc :191-:192).
// increment_counts() (cc :291) then advances the live row to
// [1,2,3,4,5]. The ctor seeds last_seen = snapshot; process's SUM-delta
// refresh (cc :139 `cur >= prev ? cur - prev : cur`) reads the deltas
// 1-0=1, 3-2=1, 5-4=1 — the ground's three `== 1` CHECKs (cc :301-:303).
// ---------------------------------------------------------------------------
#[test]
fn global_module_stats_ground_vectors() {
    let mut fmt = PerfFormatter::new("test");
    let modm: &'static MockModule = Box::leak(Box::new(MockModule::new(true))); // cc :284
    modm.init_stats(); // cc :285

    let mut cfg = ModuleConfig::new();
    cfg.ptr = Some(modm);
    cfg.pegs = vec![0, 2, 4]; // cc :288
    cfg.global_stats_snapshot = modm.snapshot(); // cc :289 — [0,1,2,3,4]
    modm.increment_counts(); // cc :291 — the live row advances to [1,2,3,4,5]

    let mut t = BaseTracker::new(&mut fmt, vec![cfg]);
    assert!(t.has_global_proxies(), "cc :74 the proxy seed face");
    assert_eq!(t.proxy_last_seen(0), vec![0, 1, 2, 3, 4], "cc :73 last_seen = snapshot");

    let mut io = BaseFormatterIo::new(&mut fmt);
    let mut log = LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut io, &mut nofile, false);

    // cc :301-:303 the three CHECKs — the deltas, read back through the
    // SOUND proxy-cell accessors (deviation (b)).
    let pv = t.proxy_values(0);
    assert_eq!(pv[0].get(), 1, "cc :301 mockery.zero == 1");
    assert_eq!(pv[2].get(), 1, "cc :302 mockery.two == 1");
    assert_eq!(pv[4].get(), 1, "cc :303 mockery.four == 1");
    // cc :140 `proxy.last_seen[peg_idx] = cur` — the ground updates
    // last_seen ONLY for the ENABLED pegs {0,2,4} (the cc :123 loop
    // walks the module's pegs, stopping at END — pegs 1,3 are not
    // registered so they keep their snapshot values).
    assert_eq!(t.proxy_last_seen(0), vec![1, 1, 3, 3, 5]);
}

// ---------------------------------------------------------------------------
// Test 6: cc :306-:360 TEST_CASE("summary with global proxies waits for
// and writes fresh stats") — the mutex-ordering seat.
//
// The ground's ordering: the worker blocks on stats_mutex; the test
// increments the counters AFTER the worker reaches the lock and BEFORE
// the unlock, so the summary must see the FRESH stats (deltas 1-0=1,
// 3-2=1, 5-4=1). The port pins the SAME observable sequence
// single-threaded (deviation (j)): the hook fires, the blocking lock
// runs, the fresh-stats refresh happens, the write collects.
// ---------------------------------------------------------------------------
#[test]
fn summary_with_global_proxies_waits_and_writes() {
    let mut fmt = PerfFormatter::new("test");
    let modm: &'static MockModule = Box::leak(Box::new(MockModule::new(true))); // cc :310
    modm.init_stats(); // cc :311

    let mut cfg = ModuleConfig::new();
    cfg.ptr = Some(modm);
    cfg.pegs = vec![0, 2, 4]; // cc :314
    cfg.global_stats_snapshot = modm.snapshot(); // cc :315 — [0,1,2,3,4]
    let mut t = BaseTracker::new(&mut fmt, vec![cfg]);

    // cc :318-:327 the hook: the ground counts the lock attempt; the
    // single-threaded seat counts too (the ordering leg is deviation (j)).
    // The Cell is behind an Rc so the hook closure can share it (the
    // hook needs 'static + shared state; Rc is the twin-local seat).
    let attempts = std::rc::Rc::new(Cell::new(0u32));
    {
        let a = std::rc::Rc::clone(&attempts);
        t.set_summary_lock_attempt_hook(move || {
            a.set(a.get() + 1);
        });
    }

    // cc :337 increment_counts() BEFORE the summary process — the fresh
    // stats the summary must see. The ground increments between the
    // hook and the unlock; the port's seat has no contention, so the
    // same ordering is pinned by sequencing.
    modm.increment_counts(); // the live row -> [1,2,3,4,5]

    let mut io = BaseFormatterIo::new(&mut fmt);
    let mut log = LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut io, &mut nofile, true); // cc :331 the worker leg

    // cc :344 the hook fired exactly once (the blocking-lock seat,
    // cc :101-:108).
    assert_eq!(attempts.get(), 1);
    // cc :346-:348 the three CHECKs — the fresh deltas (deviation (b)
    // read-back).
    let pv = t.proxy_values(0);
    assert_eq!(pv[0].get(), 1, "cc :346 mockery.zero == 1");
    assert_eq!(pv[2].get(), 1, "cc :347 mockery.two == 1");
    assert_eq!(pv[4].get(), 1, "cc :348 mockery.four == 1");
    // cc :140: last_seen advances only for the ENABLED pegs {0,2,4}.
    assert_eq!(t.proxy_last_seen(0), vec![1, 1, 3, 3, 5]);

    // The SUM delta advanced last_seen (cc :140): a second summary with
    // no further increment reads the zero delta.
    t.process(&mut log, &mut io, &mut nofile, true);
    let pv = t.proxy_values(0);
    assert_eq!((pv[0].get(), pv[2].get(), pv[4].get()), (0, 0, 0));
}

// ---------------------------------------------------------------------------
// Test 7: cc :362-:388 TEST_CASE("summary without global proxies does
// not wait for stats mutex") — the early-return seat: a non-global
// module leaves has_global_proxies false, so update_global_proxies
// returns before the lock (cc :93-:94) and process completes even with
// the stats_mutex held by the test.
// ---------------------------------------------------------------------------
#[test]
fn summary_without_global_proxies_does_not_wait() {
    let mut fmt = PerfFormatter::new("test");
    let modm: &'static MockModule = Box::leak(Box::new(MockModule::new(false))); // cc :366 NOT global
    modm.init_stats(); // cc :367

    let mut cfg = ModuleConfig::new();
    cfg.ptr = Some(modm);
    cfg.pegs = vec![0]; // cc :370
    let mut t = BaseTracker::new(&mut fmt, vec![cfg]);
    assert!(!t.has_global_proxies(), "cc :93-:94 the early-return seat");

    // The ground holds stats_mutex while the worker runs process(true)
    // and CHECKs it completes (cc :373-:387). The port's single-threaded
    // seat (deviation (j)): hold the mutex HERE, then process — the
    // early return means the tracker never touches the held mutex, so
    // the process completes with the mutex locked by the test.
    let _held = snort3::managers::module_manager::STATS_MUTEX
        .lock()
        .expect("mutex free");

    let mut io = BaseFormatterIo::new(&mut fmt);
    let mut log = LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    // The process must COMPLETE with the mutex held: the early return
    // (cc :93-:94) means the tracker never tries to lock it. (A blocking
    // lock attempt here would deadlock the test — the completion IS the
    // pin.)
    t.process(&mut log, &mut io, &mut nofile, true);
    // cc :387 CHECK(status == ready) — the process returned; the only
    // observable is that the live branch registered peg 0.
    assert_eq!(io.keys, vec!["mockery.zero"]);
}

// ---------------------------------------------------------------------------
// Test 8: cc :390-:426 TEST_CASE("summary with no selected global pegs
// skips stats mutex and refresh") — the empty-pegs gate (cc :70): the
// proxy stays disabled, the hook never fires, prep never runs, and the
// formatter collects NOTHING (no section registered).
// ---------------------------------------------------------------------------
#[test]
fn summary_with_no_selected_global_pegs_skips() {
    let mut fmt = PerfFormatter::new("test");
    let modm: &'static MockModule = Box::leak(Box::new(MockModule::new(true))); // cc :394
    modm.init_stats(); // cc :395

    let mut cfg = ModuleConfig::new();
    cfg.ptr = Some(modm);
    // cc :396 the snapshot IS assigned (non-empty)...
    cfg.global_stats_snapshot = modm.snapshot();
    // ...but pegs stays EMPTY (cc :397-:398 the two REQUIREs).
    assert!(!cfg.global_stats_snapshot.is_empty()); // cc :397
    assert!(cfg.pegs.is_empty()); // cc :398

    let mut t = BaseTracker::new(&mut fmt, vec![cfg]);
    assert!(!t.has_global_proxies(), "cc :70 the empty-pegs gate");

    let attempts = std::rc::Rc::new(Cell::new(0u32));
    {
        let a = std::rc::Rc::clone(&attempts);
        t.set_summary_lock_attempt_hook(move || {
            a.set(a.get() + 1);
        });
    }

    let mut io = BaseFormatterIo::new(&mut fmt);
    let mut log = LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    t.process(&mut log, &mut io, &mut nofile, true);

    assert_eq!(attempts.get(), 0, "cc :421 the hook must not fire");
    assert_eq!(modm.get_prep_count(), 0, "cc :422 prep must not run");
    assert!(io.keys.is_empty(), "cc :423 public_values empty");
}

// ---------------------------------------------------------------------------
// Test 9: the registered views are LIVE IDENTITY + the sound read-back
// (production deviation (b), the row-505/U82 law) — the global branch's
// proxy cells and the live branch's per-module cells, and the ctor's
// registration table (sections/fields).
// ---------------------------------------------------------------------------
#[test]
fn registered_views_are_live_identity() {
    // The GLOBAL branch: the proxy's values are leaked Cell owners the
    // formatter registered stable views of; read back via proxy_values.
    let mut fmt = PerfFormatter::new("test");
    let modm: &'static MockModule = Box::leak(Box::new(MockModule::new(true)));
    modm.init_stats();
    let mut cfg = ModuleConfig::new();
    cfg.ptr = Some(modm);
    cfg.pegs = vec![0, 2, 4];
    cfg.global_stats_snapshot = modm.snapshot();
    let t = BaseTracker::new(&mut fmt, vec![cfg]);

    // The ctor seeded last_seen = snapshot and registered the three peg
    // names against the proxy cells (cc :73-:79).
    assert_eq!(fmt.section_names, vec!["mockery"]);
    assert_eq!(fmt.field_names[0], vec!["zero", "two", "four"]);
    assert_eq!(t.proxy_last_seen(0), vec![0, 1, 2, 3, 4]);
    assert_eq!(t.proxy_values(0).len(), 5);

    // The LIVE branch: a non-global module registers views of the
    // per-module leaked cells; sync_live_cells refreshes them from the
    // module's live row just before write (production deviation (b)).
    let mut fmt2 = PerfFormatter::new("test");
    let modm2: &'static MockModule = Box::leak(Box::new(MockModule::new(false)));
    modm2.init_stats();
    let mut cfg2 = ModuleConfig::new();
    cfg2.ptr = Some(modm2);
    cfg2.pegs = vec![0, 2, 4];
    let mut t2 = BaseTracker::new(&mut fmt2, vec![cfg2]);

    let mut io = BaseFormatterIo::new(&mut fmt2);
    let mut log = LogEngine::default();
    let mut nofile: Option<std::fs::File> = None;
    t2.process(&mut log, &mut io, &mut nofile, false);

    // The read-back: the leaked cells hold the mock's live row.
    let cells = t2.live_cells(0).expect("live cells registered");
    assert_eq!(cells[0].get(), 0);
    assert_eq!(cells[2].get(), 2);
    assert_eq!(cells[4].get(), 4);
    // And the ground's fold leg: after real_sum_stats the row cleared.
    modm2.real_sum_stats();
    t2.process(&mut log, &mut io, &mut nofile, false);
    let cells = t2.live_cells(0).unwrap();
    assert_eq!((cells[0].get(), cells[2].get(), cells[4].get()), (0, 0, 0));
}

// ---------------------------------------------------------------------------
// Test 10: the BaseFormatterIo bridge collects the MockFormatter
// public_values keys (perf_formatter.h :107-:120) — the port's read-back
// seat (deviation (b)) — plus the PerfFormatterIo seam faces.
// ---------------------------------------------------------------------------
#[test]
fn bridge_collects_mock_keys() {
    let mut fmt = PerfFormatter::new("test");
    let modm: &'static MockModule = Box::leak(Box::new(MockModule::new(false)));
    modm.init_stats();
    let mut cfg = ModuleConfig::new();
    cfg.ptr = Some(modm);
    cfg.pegs = vec![0, 2, 4];
    let _t = BaseTracker::new(&mut fmt, vec![cfg]);

    let mut bridge = BaseFormatterIo::new(&mut fmt);
    bridge.collect_keys();

    // the three section.field keys, ground registration order
    assert_eq!(bridge.keys.len(), 3);
    assert_eq!(bridge.keys[0], "mockery.zero");
    assert_eq!(bridge.keys[1], "mockery.two");
    assert_eq!(bridge.keys[2], "mockery.four");

    assert_eq!(bridge.get_tracker_name(), "test");
    assert!(bridge.allow_append());
    assert_eq!(bridge.get_extension(), "");

    // The PerfFormatterIo write face collects keys exactly like the
    // ground's MockFormatter::write (perf_formatter.h :111-:119): no
    // bytes, keys only.
    bridge.write(None, 0);
    assert_eq!(bridge.keys.len(), 3);
}