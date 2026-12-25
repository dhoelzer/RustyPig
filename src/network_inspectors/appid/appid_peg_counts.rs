// appid_peg_counts.rs — port of ground appid_peg_counts.h (88L) + .cc (378L).
//
// Ported: inc_*_count methods, init_pegs/cleanup_pegs, AppIdDynamicPeg,
//         DetectorPegs enum, thread-local peg storage.
// Wall notes: collect_stats/sum_stats need stats::Builder — DOCUMENTED-DEFERRED;
//             add_app_peg_info needs app_info_table iteration — DOCUMENTED-DEFERRED.

use std::cell::RefCell;
use std::collections::HashMap;
use crate::network_inspectors::appid::application_ids::AppId;

/// Ground appid_peg_counts.cc:44-51 `enum DetectorPegs`.
pub const SERVICE_DETECTS: usize = 0;
pub const CLIENT_DETECTS: usize = 1;
pub const USER_DETECTS: usize = 2;
pub const PAYLOAD_DETECTS: usize = 3;
pub const MISC_DETECTS: usize = 4;
pub const REFERRED_DETECTS: usize = 5;
pub const NUM_APPID_DETECTOR_PEGS: usize = 6;

/// Ground appid_peg_counts.cc:59-72 `class AppIdDynamicPeg`.
#[derive(Clone, Debug)]
pub struct AppIdDynamicPeg {
    /// Ground h:60 `PegCount stats[NUM_APPID_DETECTOR_PEGS]`.
    pub stats: [u64; NUM_APPID_DETECTOR_PEGS],
}

impl AppIdDynamicPeg {
    /// Ground h:63 `bool all_zeros()`.
    pub fn all_zeros(&self) -> bool {
        self.stats.iter().all(|&v| v == 0)
    }

    /// Ground h:68 `void zero_out()`.
    pub fn zero_out(&mut self) {
        self.stats = [0; NUM_APPID_DETECTOR_PEGS];
    }
}

impl Default for AppIdDynamicPeg {
    fn default() -> Self {
        Self { stats: [0; NUM_APPID_DETECTOR_PEGS] }
    }
}

/// Ground appid_peg_counts.cc:90-99 `class AppIdThreadPegs`.
struct AppIdThreadPegs {
    /// Ground h:96 `AppIdDynamicPeg unknown_appids_peg;`.
    unknown_appids_peg: AppIdDynamicPeg,
    /// Ground h:97 `AppIdPegCountIdMap peg_counts;`.
    peg_counts: HashMap<AppId, AppIdDynamicPeg>,
}

thread_local! {
    static THREAD_PEGS: RefCell<Option<AppIdThreadPegs>> = RefCell::new(None);
}

/// Ground appid_peg_counts.h:67 `class AppIdPegCounts`.
pub struct AppIdPegCounts;

impl AppIdPegCounts {
    /// Ground cc:139-153 `static void init_pegs()`.
    pub fn init_pegs(peg_ids: &HashMap<AppId, String>) {
        THREAD_PEGS.with(|cell| {
            let mut pegs = AppIdThreadPegs {
                unknown_appids_peg: AppIdDynamicPeg::default(),
                peg_counts: HashMap::with_capacity(peg_ids.len()),
            };
            for (id, _name) in peg_ids {
                pegs.peg_counts.insert(*id, AppIdDynamicPeg::default());
            }
            *cell.borrow_mut() = Some(pegs);
        });
    }

    /// Ground cc:155-160 `static void cleanup_pegs()`.
    pub fn cleanup_pegs() {
        THREAD_PEGS.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }

    /// Ground cc:270-279 `static void inc_service_count(AppId id)`.
    pub fn inc_service_count(id: AppId) {
        THREAD_PEGS.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(pegs) = borrow.as_mut() {
                if let Some(peg) = pegs.peg_counts.get_mut(&id) {
                    peg.stats[SERVICE_DETECTS] += 1;
                } else {
                    pegs.unknown_appids_peg.stats[SERVICE_DETECTS] += 1;
                }
            }
        });
    }

    /// Ground cc:281-289 `static void inc_client_count(AppId id)`.
    pub fn inc_client_count(id: AppId) {
        THREAD_PEGS.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(pegs) = borrow.as_mut() {
                if let Some(peg) = pegs.peg_counts.get_mut(&id) {
                    peg.stats[CLIENT_DETECTS] += 1;
                } else {
                    pegs.unknown_appids_peg.stats[CLIENT_DETECTS] += 1;
                }
            }
        });
    }

    /// Ground cc:290-298 `static void inc_payload_count(AppId id)`.
    pub fn inc_payload_count(id: AppId) {
        THREAD_PEGS.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(pegs) = borrow.as_mut() {
                if let Some(peg) = pegs.peg_counts.get_mut(&id) {
                    peg.stats[PAYLOAD_DETECTS] += 1;
                } else {
                    pegs.unknown_appids_peg.stats[PAYLOAD_DETECTS] += 1;
                }
            }
        });
    }

    /// Ground cc:299-307 `static void inc_user_count(AppId id)`.
    pub fn inc_user_count(id: AppId) {
        THREAD_PEGS.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(pegs) = borrow.as_mut() {
                if let Some(peg) = pegs.peg_counts.get_mut(&id) {
                    peg.stats[USER_DETECTS] += 1;
                } else {
                    pegs.unknown_appids_peg.stats[USER_DETECTS] += 1;
                }
            }
        });
    }

    /// Ground cc:308-316 `static void inc_misc_count(AppId id)`.
    pub fn inc_misc_count(id: AppId) {
        THREAD_PEGS.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(pegs) = borrow.as_mut() {
                if let Some(peg) = pegs.peg_counts.get_mut(&id) {
                    peg.stats[MISC_DETECTS] += 1;
                } else {
                    pegs.unknown_appids_peg.stats[MISC_DETECTS] += 1;
                }
            }
        });
    }

    /// Ground cc:317-325 `static void inc_referred_count(AppId id)`.
    pub fn inc_referred_count(id: AppId) {
        THREAD_PEGS.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if let Some(pegs) = borrow.as_mut() {
                if let Some(peg) = pegs.peg_counts.get_mut(&id) {
                    peg.stats[REFERRED_DETECTS] += 1;
                } else {
                    pegs.unknown_appids_peg.stats[REFERRED_DETECTS] += 1;
                }
            }
        });
    }

    // Ground cc:327+ `collect_stats` / `sum_stats` — DOCUMENTED-DEFERRED (need stats::Builder).
}
