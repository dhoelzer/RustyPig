//! `filters/sfthreshold.cc` (165 L, md5 `bf15dbdb7bcdc926eb2fa89de2d3ce21`) +
//! `filters/sfthreshold.h` (51 L, md5 `98a52d4aaf694ccc4f11b038f65099e0`).
//!
//! The per-packet caching layer over the sfthd thresholding core.
//! Ground: `/opt/data/snort3-src/src/filters/sfthreshold.{cc,h}`.
//!
//! Six ground functions:
//! - `ThresholdConfigNew` (h:62-73) — calloc + `sfthd_objs_new` + memcap/enabled defaults.
//! - `ThresholdConfigFree` (h:75-87) — null-check, `sfthd_objs_free`, snort_free.
//! - `sfthreshold_free` (cc:89-95) — `sfthd_free(thd_runtime)`, reset to nullptr.
//! - `sfthreshold_alloc` (cc:97-106) — `sfthd_new(l_memcap, g_memcap)` if not already allocated.
//! - `sfthreshold_create` (cc:109-132) — null/enabled checks, then `sfthd_create_threshold` (11-arg face).
//! - `sfthreshold_test` (cc:144-155) — per-packet cache via `thd_checked`/`thd_answer` statics;
//!   calls `sfthd_test_threshold` once per packet until `sfthreshold_reset`.
//! - `sfthreshold_reset` (cc:162-165) — clears `thd_checked` so the next `sfthreshold_test` re-evaluates.
//!
//! Ground statics (cc:55-58):
//! - `static THREAD_LOCAL THD_STRUCT* thd_runtime = nullptr;` — the per-thread thresholding state.
//! - `static THREAD_LOCAL int thd_checked = 0;` — per-packet cache flag.
//! - `static THREAD_LOCAL int thd_answer = 0;` — per-packet cached answer.
//!
//! Landed faces:
//! - `sfthd_new(lbytes, gbytes) -> ThdStruct` (sfthd.rs:375)
//! - `sfthd_free(thd: ThdStruct)` (sfthd.rs:391)
//! - `sfthd_objs_new() -> ThresholdObjects` (sfthd.rs:401)
//! - `sfthd_objs_free(thd_objs: ThresholdObjects)` (sfthd.rs:463)
//! - `sfthd_create_threshold(sc, thd_objs, ids, trk_typ_pri, cnt_sec, ip_pol) -> i32` (sfthd.rs:811)
//! - `sfthd_test_threshold(thd_objs, thd, ids, ips, curtime, policy_id, counters) -> i32` (sfthd.rs:1259)
//!
//! Deviations:
//! - `SnortConfig* sc` is NOT landed; rides as `()` (row-64 precedent).
//! - `SnortConfig::get_conf()->threshold_config->thd_objs` (cc:150) — the global config seat is NOT landed;
//!   the landed face takes `thd_objs` as a parameter.
//! - `PolicyId` is `u32` (row-64 precedent).
//! - `SfIp` is passed by reference (landed face takes `&SfIp`).
//! - `curtime: long` → `i64` (landed face takes `i64`).
//! - The per-packet cache statics (`thd_checked`, `thd_answer`) ride as `thread_local!` state.

use crate::filters::sfthd::{
    sfthd_create_threshold, sfthd_free, sfthd_new, sfthd_objs_free, sfthd_objs_new,
    sfthd_test_threshold, PolicyId, ThdStruct, ThresholdObjects,
};
use crate::sfip::sf_ip::SfIp;
use crate::sfip::sf_ipvar::SfIpVar;

/// `ThresholdConfig` (sfthreshold.h:33-38).
#[derive(Default)]
pub struct ThresholdConfig {
    pub thd_objs: Option<ThresholdObjects>,
    pub memcap: u32,
    pub enabled: bool,
}

thread_local! {
    /// `static THREAD_LOCAL THD_STRUCT* thd_runtime = nullptr;` (cc:55).
    static THD_RUNTIME: std::cell::RefCell<Option<ThdStruct>> = const { std::cell::RefCell::new(None) };

    /// `static THREAD_LOCAL int thd_checked = 0;` (cc:57).
    static THD_CHECKED: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };

    /// `static THREAD_LOCAL int thd_answer = 0;` (cc:58).
    static THD_ANSWER: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
}

/// `ThresholdConfigNew` (cc:62-73).
pub fn threshold_config_new() -> ThresholdConfig {
    ThresholdConfig {
        thd_objs: Some(sfthd_objs_new()),
        memcap: 1024 * 1024,
        enabled: true,
    }
}

/// `ThresholdConfigFree` (cc:75-87).
pub fn threshold_config_free(mut config: ThresholdConfig) {
    if let Some(objs) = config.thd_objs.take() {
        sfthd_objs_free(objs);
    }
    // snort_free(tc) — ownership drop in Rust.
}

/// `sfthreshold_free` (cc:89-95).
pub fn sfthreshold_free() {
    THD_RUNTIME.with(|rt| {
        if let Some(thd) = rt.borrow_mut().take() {
            sfthd_free(thd);
        }
    });
}

/// `sfthreshold_alloc` (cc:97-106).
pub fn sfthreshold_alloc(l_memcap: u32, g_memcap: u32) -> i32 {
    THD_RUNTIME.with(|rt| {
        if rt.borrow().is_none() {
            let thd = sfthd_new(l_memcap, g_memcap);
            *rt.borrow_mut() = Some(thd);
        }
        0
    })
}

/// `sfthreshold_create` (cc:109-132).
pub fn sfthreshold_create(
    _sc: (),
    thd_config: &mut ThresholdConfig,
    ids: (u32, u32),
    trk_typ_pri_cnt_sec: (i32, i32, i32, i32, u32),
    ip_pol: (Option<SfIpVar>, PolicyId),
) -> i32 {
    if !thd_config.enabled {
        return 0;
    }

    let thd_objs = match thd_config.thd_objs.as_mut() {
        Some(objs) => objs,
        None => return -1,
    };

    let (gen_id, sig_id) = ids;
    let (tracking, type_, priority, count, seconds) = trk_typ_pri_cnt_sec;

    sfthd_create_threshold(
        (),
        thd_objs,
        (gen_id, sig_id),
        (tracking, type_, priority),
        (count, seconds),
        ip_pol,
    )
}

/// `sfthreshold_test` (cc:144-155).
///
/// Per-packet cache: the first call evaluates and caches; subsequent calls
/// return the cached answer until `sfthreshold_reset`.
pub fn sfthreshold_test(
    thd_objs: &ThresholdObjects,
    gen_id: u32,
    sig_id: u32,
    sip: &SfIp,
    dip: &SfIp,
    curtime: i64,
    policy_id: PolicyId,
) -> i32 {
    let checked = THD_CHECKED.with(|c| c.get());

    if checked == 0 {
        THD_CHECKED.with(|c| c.set(1));

        let answer = THD_RUNTIME.with(|rt| {
            let mut rt = rt.borrow_mut();
            let thd = rt.as_mut().unwrap(); // SAFETY: caller guarantees thd_runtime is allocated.

            // The ground calls sfthd_test_threshold with a fresh counters vector.
            let mut counters = Vec::new();
            sfthd_test_threshold(thd_objs, thd, (gen_id, sig_id), (sip, dip), curtime, policy_id, &mut counters)
        });

        THD_ANSWER.with(|a| a.set(answer));
    }

    THD_ANSWER.with(|a| a.get())
}

/// `sfthreshold_reset` (cc:162-165).
pub fn sfthreshold_reset() {
    THD_CHECKED.with(|c| c.set(0));
}