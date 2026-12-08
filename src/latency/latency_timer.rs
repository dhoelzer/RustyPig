//! Literal port of latency/latency_timer.h (47 L / 1533 B / md5
//! 8397b223645046473ec80596215d014b, @ fe29cbe7403a) — the row-120
//! latency-timer seat of the latency/ chapter (rows 115-119 landed the
//! config triple + GID/SID + stats struct + wrapper traits +
//! rule-latency state).
//!
//! Ground identity (@ fe29cbe7403a):
//! - latency_timer.h  47 L / 1533 B / md5 8397b223645046473ec80596215d014b
//!
//! VERBATIM faces: `template<typename Clock> class LatencyTimer`
//! (:25-:46) — `using duration = typename Clock::duration` (:29),
//! ctor `LatencyTimer(duration d) : max_time(d) { sw.start(); }`
//! (:31-:34), `elapsed()` (:36-:37, `sw.get()`), `timed_out()`
//! (:39-:40, `(max_time > CLOCK_ZERO) && (elapsed() > max_time)`),
//! members `max_time` + `Stopwatch<Clock> sw` (:43-:44).
//! Dependencies LANDED: `Stopwatch<C>` (time/stopwatch.rs :18, start
//! :36 / get :56), `CLOCK_ZERO` (time/clock_defs.rs :56). Users:
//! packet_latency.cc :37 include + rule_latency.cc — both LEFT-OPEN.
//!
//! DEVIATIONS:
//! * The C `typename Clock::duration` nested type rides the house flat
//!   mapping `HrDuration` (time/clock_defs.rs :21) — the landed Clock
//!   trait is a bare `fn now() -> HrTime` with no duration/type
//!   members, so the timer's duration type is the flat alias (the
//!   stopwatch.rs :18 seat takes the same posture).

use std::marker::PhantomData;

use crate::time::clock_defs::{Clock, CLOCK_ZERO, HrDuration};
use crate::time::stopwatch::Stopwatch;

/// :25-:46 `LatencyTimer<Clock>` — start-on-construct latency timer.
pub struct LatencyTimer<C: Clock>
{
    max_time: HrDuration,
    sw: Stopwatch<C>,
    #[allow(dead_code)]
    _clock: PhantomData<C>,
}

impl<C: Clock> LatencyTimer<C>
{
    /// :31-:34 ctor — store the cap, start the stopwatch.
    pub fn new(max_time: HrDuration) -> Self
    {
        let mut sw = Stopwatch::default();
        sw.start();
        LatencyTimer { max_time, sw, _clock: PhantomData }
    }

    /// :36-:37 `elapsed()` — the stopwatch reading.
    pub fn elapsed(&self) -> HrDuration
    {
        self.sw.get()
    }

    /// :39-:40 `timed_out()` — cap check.
    pub fn timed_out(&self) -> bool
    {
        (self.max_time > CLOCK_ZERO) && (self.elapsed() > self.max_time)
    }
}
