//! time/tsc_clock.cc (46 L) + time/tsc_clock.h (70 L) @ fe29cbe7403a — the
//! TSC-clock calibration leg of the time module.
//!
//! Ground pair (md5 re-measured 2026-12-08 @ fe29cbe):
//!
//! * `tsc_clock.cc` 46 L / 1525 B md5 `8dd002e9d1ac97c9ccbf49cc26dd4b98`
//! * `tsc_clock.h`  70 L / 2558 B md5 `31a85f52f269e9809fc562bb96165186`
//!
//! The C `clock_scale()` is defined in TWO mutually-exclusive branches
//! (`time/clock_defs.h:23-:48`):
//!
//! * the NON-TSC branch, `inline long clock_scale() { return 1; }`
//!   (`clock_defs.h:39`), ALREADY LANDED as `clock_defs::clock_scale`
//!   in row 17j (`src/time/clock_defs.rs:66`);
//! * the TSC branch, the out-of-line definition this module ports
//!   (`tsc_clock.cc:28-:45`), compiled only under `USE_TSC_CLOCK`.
//!
//! The two are never linked together, so the Rust names do not collide:
//! the non-TSC face stays `clock_defs::clock_scale`, and the TSC
//! calibration face lands here as `tsc_clock_scale`. The C `TscClock`
//! struct (`tsc_clock.h:38-:65`) is landed here as `TscClock` with the
//! `counter`/`now` faces.
//!
//! Fidelity notes (canonical list in KNOWN DEVIATIONS.md):
//! - `TscClock::counter()` (`tsc_clock.h:45-:59`) rides the x86-64
//!   `rdtsc` asm branch VERBATIM (`rdtsc` -> `lo:eax`/`hi:edx`, the
//!   64-bit `hi<<32 | lo` fold). The aarch64 `CNTVCT_EL0` branch and
//!   the `#error` fallback are compile-time architecture arms; only the
//!   x86-64 arm is compiled on this host (deviation note).
//! - `TscClock::now()` (`tsc_clock.h:61-:64`) is `counter()` widened to
//!   the `time_point` typedef (both `uint64_t`); the C `duration` and
//!   `time_point` typedefs (`tsc_clock.h:40-:41`) are both `u64`.
//! - `is_steady` (`tsc_clock.h:43`) is `const bool = true` in C; it
//!   rides a `pub const IS_STEADY: bool = true`.
//! - The TSC `clock_scale()` calibrates ticks-per-usec once (`tpus`,
//!   `tsc_clock.cc:33`) by sleeping one second between two `counter()`
//!   reads and folding `(end - start) / 1e6` to a `long`
//!   (`tsc_clock.cc:41`). The C `static long tpus = 0;` lazy-init guard
//!   rides a `OnceLock<i64>`; the sleep rides a native `nanosleep`
//!   binding. The `#ifndef USE_TSC_CLOCK return 1;` arm is NOT ported
//!   here (it is the non-TSC face, landed in `clock_defs`); this module
//!   is the `USE_TSC_CLOCK` branch only.

/// C `TscClock::duration` / `TscClock::time_point` (`tsc_clock.h:40-:41`)
/// — both `uint64_t`.
pub type TscDuration = u64;
/// C `TscClock::time_point` typedef (`tsc_clock.h:41`).
pub type TscTimePoint = u64;

/// C `static const bool is_steady = true;` (`tsc_clock.h:43`).
pub const IS_STEADY: bool = true;

/// C `struct TscClock` (`tsc_clock.h:38-:65`).
pub struct TscClock;

impl TscClock {
    /// C `static uint64_t counter()` (`tsc_clock.h:45-:59`) — the x86-64
    /// `rdtsc` arm VERBATIM: `asm volatile("rdtsc" : "=a"(lo), "=d"(hi))`
    /// then `((uint64_t)hi << 32) | lo`. The aarch64 `CNTVCT_EL0` arm and
    /// the `#error` fallback are compile-time architecture branches; only
    /// x86-64 is compiled on this host (deviation note).
    #[cfg(target_arch = "x86_64")]
    pub fn counter() -> TscDuration {
        let lo: u32;
        let hi: u32;
        // SAFETY: the `rdtsc` instruction clobbers no memory and reads no
        // pointer; it returns the processor time-stamp counter in edx:eax.
        unsafe {
            std::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nostack, nomem)
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }

    /// Non-x86-64 hosts: the C header `#error`s out ("TscClock is not
    /// supported on this architecture!"). The Rust seat keeps the face so
    /// the module compiles, but it is not a faithful counter (deviation
    /// note; the C build never reaches this arm on supported CPUs).
    #[cfg(not(target_arch = "x86_64"))]
    pub fn counter() -> TscDuration {
        0
    }

    /// C `static time_point now() noexcept { return time_point(duration(counter())); }`
    /// (`tsc_clock.h:61-:64`). Both typedefs are `u64`, so `now()` is
    /// `counter()` widened to `TscTimePoint` (identity).
    pub fn now() -> TscTimePoint {
        Self::counter() as TscTimePoint
    }
}

/// C native `nanosleep(const struct timespec*, struct timespec*)`
/// (`<ctime>` pulled in by `tsc_clock.cc:26`). The second argument is
/// `nullptr` at the single call site (`tsc_clock.cc:39`).
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

unsafe extern "C" {
    fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> i32;
}

/// C `long clock_scale()` (`tsc_clock.cc:28-:45`) — the `USE_TSC_CLOCK`
/// branch only. Calibrates ticks-per-usec once into the C `static long
/// tpus = 0;` lazy guard (`tsc_clock.cc:33`) by sleeping one second
/// between two `TscClock::counter()` reads and folding `(end - start) /
/// 1e6` to a `long` (`tsc_clock.cc:41`). The C `#ifndef USE_TSC_CLOCK
/// return 1;` arm (`tsc_clock.cc:30-:31`) is the non-TSC face, landed in
/// `clock_defs::clock_scale`; it is NOT re-declared here.
pub fn tsc_clock_scale() -> i64 {
    static TPUS: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *TPUS.get_or_init(|| {
        // C `struct timespec one_sec = { 1, 0 };` (`tsc_clock.cc:37`).
        let one_sec = Timespec { tv_sec: 1, tv_nsec: 0 };
        // C `uint64_t start = TscClock::counter();` (`tsc_clock.cc:38`).
        let start = TscClock::counter();
        // C `nanosleep(&one_sec, nullptr);` (`tsc_clock.cc:39`).
        // SAFETY: `one_sec` is a valid local `timespec`; `rem` is null,
        // which POSIX `nanosleep` accepts (no remainder written back).
        unsafe {
            nanosleep(&one_sec, std::ptr::null_mut());
        }
        // C `uint64_t end = TscClock::counter();` (`tsc_clock.cc:40`).
        let end = TscClock::counter();
        // C `tpus = (long)((end - start)/1e6);` (`tsc_clock.cc:41`). The
        // C `end - start` is unsigned 64-bit; the `/1e6` is a double
        // division truncated to `long`. Rust mirrors with a wrapping
        // unsigned subtraction then integer division by 1e6 (the C
        // `(long)` cast of a double that is already an exact integer is
        // identity here).
        let elapsed = end.wrapping_sub(start);
        (elapsed / 1_000_000) as i64
    })
}