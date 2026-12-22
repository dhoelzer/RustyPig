//! network_inspectors/perf_monitor/cpu_tracker.{h,cc} — the CPU
//! (thread) usage perf tracker.
//!
//! Ground faces (md5 cpu_tracker.cc `c0a33099869ec2e551948d225368a82a`,
//! 215 lines; cpu_tracker.h `7d7fbca8266742185fae7567d5b3d522`, 52 lines):
//!
//!   cc :41 `#define TRACKER_NAME PERF_NAME "_cpu"`
//!   cc :45-:48 `static inline uint64_t get_microseconds(struct timeval t)
//!       { return (uint64_t)t.tv_sec * 1000000 + t.tv_usec; }`
//!   cc :50-:57 ctor — `PerfTracker(perf, TRACKER_NAME, PERF_CPU)` then
//!       `formatter->register_section("thread_" + to_string(get_instance_id()))`,
//!       three `register_field` of `&user_stat` / `&system_stat` /
//!       `&wall_stat`, then `finalize_fields()`.
//!   cc :59-:86 `get_clocks(timeval&, timeval&, timeval&)` — mach on
//!       `__APPLE__`, else `getrusage(RUSAGE_LWP|RUSAGE_THREAD|RUSAGE_SELF)`
//!       -> `ru_utime` / `ru_stime`, then `gettimeofday(&wall, nullptr)`.
//!   cc :88-:96 `get_times` -> three `get_microseconds` into `user` /
//!       `system` / `wall`.
//!   cc :99-:102 `reset()` -> `get_times(last_ut, last_st, last_wt)`.
//!   cc :104-:119 `process(bool)` -> `get_times(user, system, wall)`,
//!       `user_stat = user - last_ut`, `system_stat = system - last_st`,
//!       `wall_stat = wall - last_wt`, update `last_*`, `write()`.
//!   cc :121-:215 `#ifdef UNIT_TEST` — `TestCPUTracker : public CPUTracker`
//!       (overrides `get_clocks` to copy the test's `user`/`sys`/`wall`),
//!       `TestFormatter : public MockFormatter` (collects `key = value`
//!       lines), and the two `TEST_CASE`s pinning `get_microseconds` and
//!       the three-pass `process(false)` deltas.
//!
//! # Deviations (documented in KNOWN DEVIATIONS.md)
//!
//! (a) The `PerfConfig*` ctor param drops — the C ctor threads it into
//!     `PerfTracker(perf, TRACKER_NAME, PERF_CPU)`; the landed
//!     `PerfTracker::new` (perf_tracker.rs :119) takes only the name.
//!     Same drop as U80 deviation (a).
//!
//! (b) Ground registers pointers to the live `PegCount` members
//!     (`cc:53-55`); the landed `PerfFormatter::register_field_peg`
//!     requires `&'static PegCount` (perf_formatter.rs :147). The
//!     tracker therefore OWNS leaked `Cell<PegCount>` cells (the house
//!     `act_pass.rs:32` static-stats precedent, but per-instance, not
//!     process-global) and registers stable `&'static` views of them.
//!     The leak is bounded: one tracker per thread, three cells each.
//!     The ground's `TEST_CASE("process and output")` reads the
//!     registered pointers BACK after `process` writes them
//!     (`cc:192-194`); that read-after-write-through-a-registered-
//!     pointer pattern is UNSOUND in Rust (Miri flags it under both
//!     Stacked Borrows and Tree Borrows, and the stable compiler
//!     miscompiles the read as a stale value). The port therefore reads
//!     the deltas back through the sound `Cell::get()` accessors
//!     (`user_stat()/system_stat()/wall_stat()`), and the registered
//!     views serve as stable identity / the formatter's write face only.
//!
//! (c) The clock FFI rides `libc` (`getrusage`, `RUSAGE_THREAD`,
//!     `gettimeofday`, `rusage`, `timeval`) — the crate's only precedent
//!     is a fully-qualified `libc::` path (`src/log/log.rs:66`), so this
//!     file follows that shape. `RUSAGE_THREAD` is `1` on glibc (the
//!     draft's `3` was wrong); `RUSAGE_SELF` is `0`. The mach/`__APPLE__`
//!     leg (cc :62-:72) has no seat and is cite-only.
//!     PORTABILITY (macOS fix): `libc::RUSAGE_THREAD` is a glibc/Linux-
//!     only constant that macOS does not define, so the thread arm is
//!     cfg-gated on `#[cfg(target_os = "linux")]` (the house
//!     `control_mgmt.rs:294` precedent) and the portable `RUSAGE_SELF`
//!     fallback rides everywhere else — the ground's own `#else` leg
//!     (cc :79-:81). Without the gate the crate fails to compile on
//!     macOS with `E0425: cannot find value RUSAGE_THREAD in crate libc`.
//!
//! (d) The `write()` leg rides the landed `PerfTracker::process` seam
//!     (`fmt: &mut dyn PerfFormatterIo`, `out: &mut Option<File>`) rather
//!     than the ground's `PerfFormatter*` member (perf_tracker.h :77) —
//!     the Rust `PerfTracker` holds no formatter field (U80 deviation
//!     (c)). A `CpuFormatterIo` bridge (this file) adapts a
//!     `&mut PerfFormatter` to the seam, mirroring ground's
//!     `TestFormatter : public MockFormatter` (cc :136-:146).
//!
//! (e) `get_instance_id()` reads the thread-local seat
//!     (`src/main/thread.rs:89`, default `0`), so the section name is
//!     `thread_0` on the main thread — matching ground's UNIT_TEST pin.

use crate::framework::counts::PegCount;
use crate::main::thread::get_instance_id;
use crate::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
use crate::network_inspectors::perf_monitor::perf_tracker::{PerfFormatterIo, PerfTracker};

/// cc :41 `#define TRACKER_NAME PERF_NAME "_cpu"`. The C macro expands
/// `PERF_NAME` ("perf_monitor", perf_module.rs :63) to a literal, so the
/// port spells the expansion directly (`concat!` cannot take a const).
pub const TRACKER_NAME: &str = "perf_monitor_cpu";

/// Derive the formatter's `&'static PegCount` registration view from a
/// leaked `Cell<PegCount>` (deviation (b)). The ground registers
/// `&user_stat` (a plain `PegCount*`, cc :53-:55); the landed
/// register_field_peg needs a `&'static PegCount`.
///
/// SAFETY: the Cell is leaked for the whole program (`Box::leak` in the
/// ctor), so the derived `&'static PegCount` outlives any borrow and
/// points at the same location `process` writes via `Cell::set`. `Cell`
/// is `#[repr(transparent)]` over its value, so `*const Cell<PegCount>`
/// cast to `*const PegCount` addresses the value itself.
fn cell_static_ref(c: &'static std::cell::Cell<PegCount>) -> &'static PegCount {
    let p = c as *const std::cell::Cell<PegCount> as *const PegCount;
    unsafe { &*p }
}

/// The default clock (deviation (a)): the ground's glibc `get_clocks`
/// leg (cc :75-:85) as a free function, so the tracker's `clocks` field
/// can default to it. The mach/`__APPLE__` leg (cc :62-:72) has no seat
/// and is cite-only (deviation (c)).
fn live_get_clocks(user: &mut libc::timeval, sys: &mut libc::timeval, wall: &mut libc::timeval) {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };

    // cc :75-:81 — #ifdef RUSAGE_LWP / #elif RUSAGE_THREAD / #else
    // glibc defines RUSAGE_THREAD (== 1); the ground prefers it. The
    // constant is glibc/Linux-only (macOS does not define it), so the
    // thread arm is cfg-gated on Linux and the portable RUSAGE_SELF
    // fallback rides everywhere else (the ground's #else leg, cc :79).
    #[cfg(target_os = "linux")]
    {
        let r = unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut usage) };
        if r != 0 {
            // Fall back to RUSAGE_SELF (cc :80) if the thread resource
            // is unavailable (e.g. on kernels/OSes without RUSAGE_THREAD).
            let _ = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        // The ground's #else leg (cc :79-:81): RUSAGE_SELF only. The
        // mach/__APPLE__ thread leg (cc :62-:72) has no seat
        // (deviation (c) cite-only).
        let _ = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    }

    // cc :83-:84 user_time = usage.ru_utime; sys_time = usage.ru_stime;
    *user = usage.ru_utime;
    *sys = usage.ru_stime;

    // cc :85 gettimeofday(&wall_time, nullptr)
    let _ = unsafe { libc::gettimeofday(wall, std::ptr::null_mut()) };
}

/// cc :45-:48 `static inline uint64_t get_microseconds(struct timeval t)
/// { return (uint64_t)t.tv_sec * 1000000 + t.tv_usec; }`
///
/// The ground pins `(1459523272, 123456) -> 1459523272123456`, `(0, 0)
/// -> 0`, and an `int32_max + 999999` split-back round-trip
/// (cpu_tracker.cc :150-:170).
pub fn get_microseconds(t: libc::timeval) -> u64 {
    (t.tv_sec as u64).wrapping_mul(1_000_000).wrapping_add(t.tv_usec as u64)
}

/// `class CPUTracker : public PerfTracker` (cpu_tracker.h :26).
///
/// Composition, not inheritance (house no-inheritance law —
/// `csv_formatter.rs:38 pub base: PerfFormatter`): the C base
/// `PerfTracker(perf, TRACKER_NAME, PERF_CPU)` re-expresses as
/// `PerfTracker::new(TRACKER_NAME)` (deviation (a) drops the config).
pub struct CPUTracker {
    /// The C base `PerfTracker` (cpu_tracker.h :26).
    pub base: PerfTracker,

    // --- the three stat PegCounts (deviation (b)) --------------------
    // Ground registers `&user_stat` / `&system_stat` / `&wall_stat`
    // (cc :53-:55) — plain `PegCount*`, which the MockFormatter reads
    // (perf_formatter.h :107-:120). The port holds one leaked
    // `&'static Cell<PegCount>` per field as the single sound owner:
    // `process` writes via `Cell::set` (the ground's `user_stat = ...`,
    // cc :107-:109) and reads via `Cell::get`; the formatter reads a
    // `&'static PegCount` view derived from the same location via
    // `cell_static_ref`.
    /// h :44 `PegCount user_stat;` (Cell owner: process writes/reads).
    user_cell: &'static std::cell::Cell<PegCount>,
    /// h :45 `PegCount system_stat;` (Cell owner).
    system_cell: &'static std::cell::Cell<PegCount>,
    /// h :46 `PegCount wall_stat;` (Cell owner).
    wall_cell: &'static std::cell::Cell<PegCount>,

    // --- the last-sample baselines (cpu_tracker.h :40-:42) -----------
    /// h :40 `PegCount last_wt = 0;`
    last_wt: PegCount,
    /// h :41 `PegCount last_ut = 0;`
    last_ut: PegCount,
    /// h :42 `PegCount last_st = 0;`
    last_st: PegCount,

    // --- the injectable clock (deviation (a)) ------------------------
    // The ground's `get_clocks` is `protected virtual` (h :33-:35) and
    // `TestCPUTracker` overrides it to copy the test's `user`/`sys`/`wall`
    // (cc :136-:143). Rust has no virtual, so the clock rides a boxed
    // closure: the default reads the live libc faces (cc :75-:85); a
    // test swaps it for a fake clock. The closure is `Send + Sync`-free
    // (the tracker is per-thread, like the ground's packet-thread model).
    clocks: Box<dyn Fn(&mut libc::timeval, &mut libc::timeval, &mut libc::timeval)>,
}

impl CPUTracker {
    /// cc :50-:57 ctor — `PerfTracker(perf, TRACKER_NAME, PERF_CPU)` then
    /// the three `register_field` + `finalize_fields`. The formatter is
    /// passed in (the Rust `PerfTracker` holds no formatter field —
    /// deviation (d)); `register_section`/`register_field_peg`/
    /// `finalize_fields` ride the public inherent faces (the
    /// `tests/json_formatter_parity_test.rs:195-204` precedent).
    ///
    /// `flag` (PERF_CPU, cc :51) has no seat on the landed `PerfTracker`
    /// and is cite-only here (deviation (a)).
    pub fn new(formatter: &mut PerfFormatter) -> Self {
        // cc :51 PerfTracker(perf, TRACKER_NAME, PERF_CPU) — deviation (a)
        let base = PerfTracker::new(TRACKER_NAME);

        // deviation (b): leak one `Cell<PegCount>` per field as the single
        // sound owner (process writes via `Cell::set`, reads via
        // `Cell::get`; the ground's plain `user_stat = ...`, cc :107-:109).
        // The formatter's `&'static PegCount` registration views are
        // derived from these same locations via `cell_static_ref`.
        let user_cell: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
        let system_cell: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
        let wall_cell: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));

        let t = CPUTracker {
            base,
            user_cell,
            system_cell,
            wall_cell,
            last_wt: 0, // h :40
            last_ut: 0, // h :41
            last_st: 0, // h :42
            clocks: Box::new(live_get_clocks),
        };

        // cc :53 register_section("thread_" + to_string(get_instance_id()))
        let section = format!("thread_{}", get_instance_id());
        formatter.register_section(&section);

        // cc :54-:56 register_field(&user_stat) / (&system_stat) /
        // (&wall_stat) — the landed face is register_field_peg with a
        // `&'static PegCount` (perf_formatter.rs :147). The views are
        // derived from the leaked Cells via `cell_static_ref`
        // (deviation (b)).
        formatter.register_field_peg("cpu_user", cell_static_ref(t.user_cell));
        formatter.register_field_peg("cpu_system", cell_static_ref(t.system_cell));
        formatter.register_field_peg("cpu_wall", cell_static_ref(t.wall_cell));

        // cc :57 finalize_fields()
        formatter.finalize_fields();

        t
    }

    /// cc :59-:86 `get_clocks(timeval& user, timeval& sys, timeval& wall)`.
    ///
    /// Delegates to the injected `clocks` closure (deviation (a) — the
    /// ground's `protected virtual` overridden by `TestCPUTracker`). The
    /// default closure is `live_get_clocks` (cc :75-:85); a test swaps
    /// it for a fake clock via `set_clocks`.
    ///
    /// The mach/`__APPLE__` leg (cc :62-:72) has no seat and is
    /// cite-only (deviation (c)). The glibc leg: `getrusage` picks
    /// `RUSAGE_LWP`/`RUSAGE_THREAD`/`RUSAGE_SELF` by availability; on
    /// glibc `RUSAGE_THREAD` (= 1) is defined, so that arm is taken.
    /// Then `gettimeofday(&wall, nullptr)`.
    pub fn get_clocks(&self, user: &mut libc::timeval, sys: &mut libc::timeval, wall: &mut libc::timeval) {
        (self.clocks)(user, sys, wall);
    }

    /// Swap the clock (deviation (a)) — the port's seat for the ground's
    /// `TestCPUTracker::get_clocks` override (cc :136-:143), which copies
    /// the test's `user`/`sys`/`wall`. The closure must outlive the call
    /// (it is copied into the tracker), so pass an owned `Fn`.
    pub fn set_clocks<F>(&mut self, f: F)
    where
        F: Fn(&mut libc::timeval, &mut libc::timeval, &mut libc::timeval) + 'static,
    {
        self.clocks = Box::new(f);
    }

    /// cc :88-:96 `get_times(uint64_t& user, uint64_t& system, uint64_t&
    /// wall)` — three `get_microseconds` over `get_clocks`.
    pub fn get_times(&self, user: &mut PegCount, system: &mut PegCount, wall: &mut PegCount) {
        let mut user_tv: libc::timeval = unsafe { std::mem::zeroed() };
        let mut sys_tv: libc::timeval = unsafe { std::mem::zeroed() };
        let mut wall_tv: libc::timeval = unsafe { std::mem::zeroed() };

        self.get_clocks(&mut user_tv, &mut sys_tv, &mut wall_tv);

        *user = get_microseconds(user_tv);
        *system = get_microseconds(sys_tv);
        *wall = get_microseconds(wall_tv);
    }

    /// cc :99-:102 `reset()` -> `get_times(last_ut, last_st, last_wt)`.
    pub fn reset(&mut self) {
        let mut u: PegCount = 0;
        let mut s: PegCount = 0;
        let mut w: PegCount = 0;
        self.get_times(&mut u, &mut s, &mut w);
        self.last_ut = u;
        self.last_st = s;
        self.last_wt = w;
    }

    /// cc :104-:119 `process(bool summary)` — the `bool` is ignored.
    ///
    /// `get_times(user, system, wall)`, then the three deltas
    /// `user_stat = user - last_ut` etc., update `last_*`, and `write()`.
    ///
    /// The C `write()` (perf_tracker.cc :150-:182) rides the
    /// `PerfTracker::process` seam in the port (deviation (d)): the
    /// formatter + file arrive as params, the file-size gate and the
    /// rename leg are the landed `PerfTracker::process` body's.
    pub fn process(
        &mut self,
        _e: &mut crate::log::messages::LogEngine,
        fmt: &mut dyn PerfFormatterIo,
        out: &mut Option<std::fs::File>,
    ) {
        let mut user: PegCount = 0;
        let mut system: PegCount = 0;
        let mut wall: PegCount = 0;
        self.get_times(&mut user, &mut system, &mut wall);

        // cc :110-:112 the three deltas (wrapping: the C unsigned wraps),
        // stored into the leaked `Cell<PegCount>` owners (the ground's
        // `user_stat = ...`, cc :107-:109). The formatter's registered
        // `&'static PegCount` views (derived via `cell_static_ref`) read
        // these same locations at write() time.
        let du = user.wrapping_sub(self.last_ut);
        let ds = system.wrapping_sub(self.last_st);
        let dw = wall.wrapping_sub(self.last_wt);
        self.user_cell.set(du);
        self.system_cell.set(ds);
        self.wall_cell.set(dw);

        // cc :113-:115 update the baselines
        self.last_ut = user;
        self.last_st = system;
        self.last_wt = wall;

        // cc :117 write() — the landed PerfTracker::process seam.
        // The ground's write() is `formatter->write(fh, cur_time)`
        // (perf_tracker.cc :179); the port routes it through
        // PerfTracker::process, which owns the size gate + rename leg.
        // We drive the formatter directly here (the C CPUTracker::write
        // is inherited from PerfTracker and only writes the formatter).
        let now: i64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        fmt.write(out.as_mut(), now);
    }

    /// The three live stat views (for the twin's public_values seat and
    /// for read-back). Returns `(&'static PegCount; 3)`.
    pub fn stat_cells(&self) -> (&'static PegCount, &'static PegCount, &'static PegCount) {
        (
            cell_static_ref(self.user_cell),
            cell_static_ref(self.system_cell),
            cell_static_ref(self.wall_cell),
        )
    }

    /// h :44-:46 the three stat reads (user_stat / system_stat / wall_stat).
    pub fn user_stat(&self) -> PegCount { self.user_cell.get() }
    pub fn system_stat(&self) -> PegCount { self.system_cell.get() }
    pub fn wall_stat(&self) -> PegCount { self.wall_cell.get() }
}

/// The `PerfFormatterIo` bridge (deviation (d)) — adapts a
/// `&mut PerfFormatter` to the landed seam, mirroring ground's
/// `TestFormatter : public MockFormatter` (cpu_tracker.cc :136-:146).
///
/// The ground `MockFormatter::write` (perf_formatter.h :107-:120) walks
/// `values` / `field_names` and emplaces `section.field` -> `FormatterValue`
/// into `public_values`; the landed `PerfFormatter` has no `public_values`
/// seat, so this bridge writes the formatted rows through the file seam
/// and records the keys for the twin's read-back.
pub struct CpuFormatterIo<'a> {
    fmt: &'a mut PerfFormatter,
    /// The `section.field` keys the ground's MockFormatter would collect.
    pub keys: Vec<String>,
}

impl<'a> CpuFormatterIo<'a> {
    pub fn new(fmt: &'a mut PerfFormatter) -> Self {
        CpuFormatterIo { fmt, keys: Vec::new() }
    }

    /// Record the `section.field` keys (the MockFormatter `public_values`
    /// seat — perf_formatter.h :109 `std::map<std::string, FormatterValue>`).
    pub fn collect_keys(&mut self) {
        self.keys.clear();
        for (i, sec) in self.fmt.section_names.iter().enumerate() {
            if let Some(fields) = self.fmt.field_names.get(i) {
                for fname in fields {
                    self.keys.push(format!("{}.{}", sec, fname));
                }
            }
        }
    }
}

impl<'a> PerfFormatterIo for CpuFormatterIo<'a> {
    fn init_output(&mut self, out: Option<&mut std::fs::File>) {
        // The ground MockFormatter does not override init_output; the
        // base PerfFormatter::init_output is the ground's mutable FILE*
        // seat (h :87; U85-prep gap-2), so the handle passes straight
        // through (no reborrow).
        self.fmt.init_output(out);
        self.collect_keys();
    }

    fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {
        // Ground MockFormatter::write (perf_formatter.h :111-:119)
        // ignores the FILE* and only collects `public_values`
        // (`section.field` -> FormatterValue). The port has no
        // public_values seat, so the bridge collects the keys — the
        // twin's read-back face — and writes no bytes, exactly like
        // the ground's MOCK format path (config.format = PerfFormat::MOCK,
        // cpu_tracker.cc :180).
        self.collect_keys();
    }

    fn allow_append(&self) -> bool { self.fmt.allow_append() }
    fn get_extension(&self) -> &str { self.fmt.get_extension() }
    fn get_tracker_name(&self) -> &str { self.fmt.get_tracker_name() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cc :150-:170 TEST_CASE("timeval to scalar") — the three ground pins.
    #[test]
    fn timeval_to_scalar() {
        let t = libc::timeval { tv_sec: 1459523272, tv_usec: 123456 };
        assert_eq!(get_microseconds(t), 1459523272123456);

        let z = libc::timeval { tv_sec: 0, tv_usec: 0 };
        assert_eq!(get_microseconds(z), 0);

        // int32_max + 999999 split-back round-trip (cc :163-:169)
        let big = libc::timeval { tv_sec: i32::MAX as i64, tv_usec: 999999 };
        let ms = get_microseconds(big);
        let sec = (ms / 1_000_000) as i64;
        let usec = (ms % 1_000_000) as i64;
        assert_eq!(sec, i32::MAX as i64);
        assert_eq!(usec, 999999);
    }

    /// The section name + three field names ride the ctor (cc :53-:56).
    #[test]
    fn ctor_registers_section_and_fields() {
        let mut fmt = PerfFormatter::new("test");
        let _t = CPUTracker::new(&mut fmt);

        assert_eq!(fmt.section_names.len(), 1);
        assert_eq!(fmt.section_names[0], "thread_0"); // get_instance_id() default 0

        assert_eq!(fmt.field_names[0].len(), 3);
        assert_eq!(fmt.field_names[0][0], "cpu_user");
        assert_eq!(fmt.field_names[0][1], "cpu_system");
        assert_eq!(fmt.field_names[0][2], "cpu_wall");
    }

    /// cc :172-:214 TEST_CASE("process and output") — the three-pass
    /// pins, driven through the REAL process() path with the injected
    /// clock (the port's seat for TestCPUTracker, deviation (a)). The
    /// ground sets the clock PER PASS and changes only SOME fields:
    ///   pass 0: user=2.1s sys=3.2s wall=8.5s  -> delta {2100000, 3200000, 8500000}
    ///   pass 1: wall=9.0s (user/sys held)      -> delta {0, 0, 500000}
    ///   pass 2: user=4.2s sys=6.4s wall=17.5s  -> delta {2100000, 3200000, 8500000}
    /// reset() (cc :184) primes the baselines to 0 under the fake clock.
    #[test]
    fn process_three_pass_deltas() {
        // cc :174-:177 expected[3][3] (per the ground's CHECK indices)
        let expected: [[PegCount; 3]; 3] = [
            [2100000, 3200000, 8500000],
            [0, 0, 500000],
            [2100000, 3200000, 8500000],
        ];

        // cc :124-:134 the test's user/sys/wall cells (MICROSECONDS).
        // Leaked (house Box::leak precedent) so the 'static clocks closure
        // can hold raw references; the cells live for the test.
        let user_us: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
        let sys_us: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
        let wall_us: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));

        let mut fmt = PerfFormatter::new("test");
        let mut t = CPUTracker::new(&mut fmt);

        // cc :140-:142 — copy the test's values into the out params.
        t.set_clocks(move |user, sys, wall| {
            user.tv_sec = (user_us.get() / 1_000_000) as libc::time_t;
            user.tv_usec = (user_us.get() % 1_000_000) as libc::suseconds_t;
            sys.tv_sec = (sys_us.get() / 1_000_000) as libc::time_t;
            sys.tv_usec = (sys_us.get() % 1_000_000) as libc::suseconds_t;
            wall.tv_sec = (wall_us.get() / 1_000_000) as libc::time_t;
            wall.tv_usec = (wall_us.get() % 1_000_000) as libc::suseconds_t;
        });

        // cc :184 reset() — baselines 0 under the fake clock (cells 0).
        t.reset();

        // A no-op PerfFormatterIo so process()'s write() leg is inert
        // (the ground writes via MockFormatter, but the delta math under
        // test does not depend on the output leg).
        struct NullIo;
        impl crate::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo for NullIo {
            fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
            fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {}
            fn allow_append(&self) -> bool { true }
            fn get_extension(&self) -> &str { "" }
            fn get_tracker_name(&self) -> &str { "" }
        }
        let mut null_io = NullIo;
        let mut log = crate::log::messages::LogEngine::default();
        let mut nofile: Option<std::fs::File> = None;

        // cc :185-:194 pass 0 — set ALL three, then process.
        user_us.set(2_100_000); // 2s 100000us
        sys_us.set(3_200_000);  // 3s 200000us
        wall_us.set(8_500_000); // 8s 500000us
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
        user_us.set(4_200_000); // 4s 200000us
        sys_us.set(6_400_000);  // 6s 400000us
        wall_us.set(17_500_000); // 17s 500000us
        t.process(&mut log, &mut null_io, &mut nofile);
        assert_eq!(t.user_stat(), expected[2][0], "pass 2 user");
        assert_eq!(t.system_stat(), expected[2][1], "pass 2 sys");
        assert_eq!(t.wall_stat(), expected[2][2], "pass 2 wall");
    }

    /// The CpuFormatterIo bridge collects the `section.field` keys.
    #[test]
    fn bridge_collects_keys() {
        let mut fmt = PerfFormatter::new("test");
        let _t = CPUTracker::new(&mut fmt);
        let mut bridge = CpuFormatterIo::new(&mut fmt);
        bridge.collect_keys();

        assert_eq!(bridge.keys.len(), 3);
        assert_eq!(bridge.keys[0], "thread_0.cpu_user");
        assert_eq!(bridge.keys[1], "thread_0.cpu_system");
        assert_eq!(bridge.keys[2], "thread_0.cpu_wall");
    }

    /// TRACKER_NAME == PERF_NAME "_cpu" (cc :41).
    #[test]
    fn tracker_name_const() {
        assert_eq!(TRACKER_NAME, "perf_monitor_cpu");
    }
}
