//! Literal port of time/packet_time.{cc,h} — the THREAD_LOCAL packet clock.
//!
//! Ground truth: /opt/data/snort3-src @ fe29cbe7403a.
//!   packet_time.cc  84 L / 2682 B  md5 64fd24a783757b4b52739a8ba624b90c
//!   packet_time.h   38 L / 1436 B  md5 52b9273657d8fc7d96292f2476ded5c4
//!   (dependency, NOT a module: time/timersub.h 36 L / 1674 B
//!    md5 364d32e6bcc3e70ad688436e5648d83d — the TIMERSUB macro inlines
//!    into `timersub_ms` below, cc:63-:65.)
//!
//! C shape (h:29-:35): three `namespace snort` faces
//! (packet_gettimeofday/packet_time/timersub_ms) + two free faces
//! (packet_time_update/packet_first_time); cc:40-:41 the two
//! `static THREAD_LOCAL` seats (`s_recent_packet = { 0, 0 }`,
//! `s_first_packet = 0`) ride `std::thread_local!` Cell seats (the
//! periodic.rs :47 / memory_module.rs :195 precedent). C names VERBATIM
//! (misc9 :461): packet_gettimeofday, packet_time, timersub_ms,
//! packet_time_update, packet_first_time.
//!
//! `struct timeval` rides the landed `TimeVal` face
//! (file_api/file_lib.rs:181 — the row-17o clock_defs.h seat,
//! i64/i64, SZ_TIMEVAL=16 on Linux), so this module adds NO new time
//! representation. The file_cache.rs :648-:651 seam comment
//! ("packet_time_update semantics stay driver-side until the
//! packet-time row") is discharged by this landing: the thread-local
//! clock is now the ONE home.
//!
//! Row 106; time/mod.rs 4 -> 5 arms (the pub mod packet_time; wiring
//! line; the 62d6fac cascade law walked — MEASURED zero pins on
//! src/time/mod.rs, so the walk is a no-op census).

use crate::file_api::file_lib::TimeVal;
use std::cell::Cell;

// cc:40  static THREAD_LOCAL struct timeval s_recent_packet = { 0, 0 };
// cc:41  static THREAD_LOCAL uint32_t s_first_packet = 0;
thread_local! {
    static S_RECENT_PACKET: Cell<TimeVal> = const { Cell::new(TimeVal { tv_sec: 0, tv_usec: 0 }) };
    static S_FIRST_PACKET: Cell<u32> = const { Cell::new(0) };
}

/// `void packet_gettimeofday(struct timeval* tv)` (cc:45-:48) —
/// `*tv = s_recent_packet;` (the out-param rides &mut, the
/// RAW-POINTER-OUT-PARAM seat in its honest reference form).
pub fn packet_gettimeofday(tv: &mut TimeVal) {
    *tv = S_RECENT_PACKET.with(|c| c.get());
}

/// `time_t packet_time()` (cc:50-:53) — `return
/// s_recent_packet.tv_sec;` (time_t is i64 on Linux).
pub fn packet_time() -> i64 {
    S_RECENT_PACKET.with(|c| c.get().tv_sec)
}

/// `int64_t timersub_ms(const struct timeval* end, const struct
/// timeval* start)` (cc:55-:66). The C params are nullable (cc:57
/// `if (!end)` substitutes the recent-packet clock; cc:60 `!start`
/// returns 0), so both ride Option<&TimeVal>.
pub fn timersub_ms(end: Option<&TimeVal>, start: Option<&TimeVal>) -> i64 {
    // cc:57-:58  if (!end) end = &s_recent_packet;
    //            // use recent packet time instead when end is null
    let recent_copy;
    let end = match end {
        Some(e) => e,
        None => {
            recent_copy = S_RECENT_PACKET.with(|c| c.get());
            &recent_copy
        }
    };
    // cc:60-:61  if (!start or !start->tv_sec or !end->tv_sec) return 0;
    //            // can't really compare when values are not set
    let start = match start {
        Some(s) => s,
        None => return 0,
    };
    if start.tv_sec == 0 || end.tv_sec == 0 {
        return 0;
    }
    // cc:63-:65  struct timeval difftime; TIMERSUB(end, start,
    //            &difftime); return difftime.tv_sec*1000 +
    //            difftime.tv_usec/1000;  (the TIMERSUB macro,
    //            timersub.h:25-:33, rides its literal normalization)
    let mut sec = end.tv_sec - start.tv_sec;
    let mut usec = end.tv_usec - start.tv_usec;
    if usec < 0 {
        usec += 1_000_000;
        sec -= 1;
    }
    sec * 1000 + usec / 1000
}

/// `void packet_time_update(const struct timeval* cur_tv)`
/// (cc:69-:79). The C `timercmp(&s_recent_packet, cur_tv, <)`
/// (cc:72) is the sec-then-usec less-than; cc:74-:75 latches
/// `s_first_packet = cur_tv->tv_sec` on the FIRST accepted packet
/// (the C uint32_t = time_t narrowing rides `as u32` literally).
pub fn packet_time_update(cur_tv: &TimeVal) {
    let recent = S_RECENT_PACKET.with(|c| c.get());
    if recent.tv_sec < cur_tv.tv_sec
        || (recent.tv_sec == cur_tv.tv_sec && recent.tv_usec < cur_tv.tv_usec)
    {
        if S_FIRST_PACKET.with(|c| c.get()) == 0 {
            S_FIRST_PACKET.with(|c| c.set(cur_tv.tv_sec as u32));
        }
        S_RECENT_PACKET.with(|c| c.set(*cur_tv));
    }
}

/// `uint32_t packet_first_time()` (cc:81-:84) — `return
/// s_first_packet;`
pub fn packet_first_time() -> u32 {
    S_FIRST_PACKET.with(|c| c.get())
}
