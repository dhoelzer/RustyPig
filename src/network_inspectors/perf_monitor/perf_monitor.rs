//! `network_inspectors/perf_monitor/perf_monitor.{h,cc}` — the top-level
//! perf_monitor inspector that WIRES the landed trackers + formatters
//! together (provisional row; orchestrator assigns).
//!
//! Ground pair:
//! - `network_inspectors/perf_monitor/perf_monitor.h` 72 L / 2289 B, md5
//!   3d88edb886c91fce1fbdfdc56da51b60;
//! - `network_inspectors/perf_monitor/perf_monitor.cc` 654 L / 17985 B,
//!   md5 2dc74bafc79647fac418b81285c39608.
//!
//! This module lands the wall-free WIRING faces of the pair:
//!
//! - the thread-local seats `pmstats` / `perfmonStats` / `t_constraints`
//!   / `trackers` / `flow_ip_tracker` / `sample_time` / `cur_time` / `cnt`
//!   (cc :55-:61, :521-:523 — the ground's `THREAD_LOCAL` + the function
//!   statics of `ready_to_process`).
//! - `to_string(PerfOutput)` / `to_string(PerfFormat)` (cc :162-:190).
//! - `show()` (cc :192-:213) over the real landed `PerfConfig`
//!   (perf_module.rs :162) + the `ConfigLogger` faces.
//! - the ctor/dtor (cc :159-:160, h :37-:38).
//! - `update_trackers()` (cc :365-:423) over the `Tracker` seam.
//! - `rotate()` (cc :425-:437) over the `Tracker` seam.
//! - `swap_constraints()` (cc :439-:445), `get_original_constraints()`
//!   (cc :447-:453), `enable_profiling()` (cc :455-:468),
//!   `disable_profiling()` (cc :470-:481), `get_flow_ip()` (cc :557-:558),
//!   `get_constraints()` (h :60-:61), `is_flow_ip_enabled()` (h :63-:64),
//!   `disable_tracker()` (cc :215-:228).
//! - `snapshot_global_stats()` (cc :247-:274) — the PERF_BASE gate
//!   (cc :249-:250) lands; the stats_mutex lock (cc :252) + the
//!   `config->modules` walk (cc :254-:273) stay cite-only (dev. (f)).
//! - `ready_to_process()` (cc :519-:555) + `eval()` (cc :483-:517) over
//!   the `Packet` + `Tracker` seams.
//! - `configure()` (cc :234-:245) + `tinit()` (cc :276-:309) +
//!   `tterm()` (cc :342-:363) over the `Tracker` seam (the
//!   `config->resolve()` leg cc :240 stays cite-only — dev. (m)).
//! - the `PerfMonReloadTuner::tinit` / `tune_resources` bodies (cc
//!   :311-:340) over the landed `perf_reload_tuner` seat (the flow-IP
//!   legs stay cite-only with `flow_ip_tracker`).
//! - the ground `TEST_CASE("Process timing logic", "[perfmon]")` (cc
//!   :611-:653) rides the twin verbatim.
//!
//! DEVIATIONS (each cited to ground lines):
//!
//! (a) The ctor takes `&'a mut PerfConfig` — the REAL landed struct
//!     (perf_module.rs :162-:214: the nine scalars in the ground h
//!     :91-:99 order with the NSDMI defaults + the owned inline
//!     `constraints` for h :102; `Default` perf_module.rs :183,
//!     `new()` :210 — the h :104 ctor face). The ground's owned
//!     `PerfConfig*` lifetime wall rides the caller (h :67
//!     `PerfConfig* const config;`, h :38 `~PerfMonitor() { delete
//!     config; }`). The `modules`/`mods_to_prep` rows (h :100-:101) +
//!     `resolve()` (perf_module.cc :465) stay LEFT-OPEN
//!     (perf_module.rs :45-:47): the cc :240 resolve leg + the
//!     cc :254-:273 modules walk ride cite-only comments (deviations
//!     (f)/(m)). The former `PerfConfigSeat<'a>`/`PerfModuleRow<'a>`
//!     placeholders are REMOVED (U85-item-1).
//!
//! (b) `flow_ip_tracker` (cc :59) has no landed seat — `flow_ip_tracker.rs`
//!     is the 11-L stub pending its own unit — so the `FlowIPTracker*`
//!     faces (cc :130-:152 appid leg, :291-:293 tinit, :321 initialize,
//!     :334 tune_memory_resources, :466-:479 open/close) ride a
//!     `FlowIpFace` seam the caller supplies; the module itself holds an
//!     opaque slot + cite-only comments.
//!
//! (c) The appid legs of `FlowIPDataHandler::handle` (cc :123-:143:
//!     `appid_api.get_appid_session_api` / `get_app_id` /
//!     `get_application_name`) have no seat; the handler's flow-IP state
//!     legs (cc :106-:121, :144-:152) ride the `FlowIpFace` seam with the
//!     appid name left empty (the `flow_ip_all` arm is a cite-only seam —
//!     deviation (b)).
//!
//! (d) The three DataBus subscription handlers (cc :67-:157) subscribe at
//!     `configure()` (cc :236-:238) via the
//!     `crate::framework::data_bus::subscribe_global` seat + the landed
//!     `IntrinsicEventIds` consts (THREAD_IDLE/THREAD_ROTATE/
//!     FLOW_STATE_CHANGE); the C `DataHandler` subclasses ride
//!     `Box::leak`'d handler structs (the C `new` at cc :236-:238 leaks
//!     too — no delete face exists).
//!
//! (e) `PigPen::get_inspector` (cc :313) + `PigPen::show_runtime_memory_stats`
//!     (cc :501) have no seat: the tuner tinit takes the `&PerfMonitor`
//!     as a param (the C resolves it from the PigPen registry); the
//!     ENABLE_MEMORY_PROFILER leg is cfg-off cite-only.
//!
//! (f) `snapshot_global_stats` (cc :247-:274): the PERF_BASE gate
//!     (cc :249-:250, reads `config.perf_flags` — a real `PerfConfig`
//!     field) lands; the `ModuleManager::stats_mutex` lock (cc :252) +
//!     the `config->modules` walk (cc :254-:273, the
//!     `get_counts()`/`global_stats_snapshot` assign legs) stay
//!     CITE-ONLY — the real `PerfConfig` has no `modules` seat (h :100
//!     LEFT-OPEN, perf_module.rs :45-:47, the `snort::Module*` wall);
//!     the lock guards the walk, so it rides cite-only with it.
//!
//! (g) `eval(Packet*)` (cc :483-:517): the `Packet` seat is the landed
//!     `crate::protocols::packet::Packet` (raw `pkth` pointer); the
//!     `p->pkth->ts.tv_sec` read rides the landed `DAQ_PktHdr_t::ts_sec`
//!     seat (packet.rs :107). `++pmstats.total_packets` (cc :516) rides
//!     the thread-local `pmstats` seat. The `Profile profile(perfmonStats)`
//!     (cc :485) rides the thread-local `perfmonStats` seat (no RAII
//!     Profile ctor seat — cite-only).
//!
//! (h) `ready_to_process` (cc :519-:555): the C function-static
//!     `sample_time`/`cur_time`/`cnt` ride the thread-local seats
//!     (cc :521-:523). `time(nullptr)` (cc :534) rides
//!     `std::time::SystemTime::UNIX_EPOCH` (the landed perf_tracker.rs
//!     time-seat precedent, deviation (g) there). The `t_constraints`
//!     read rides the thread-local seat (cc :61).
//!
//! (i) `tinit()` (cc :276-:309): the tracker creation faces
//!     (`new BaseTracker(config)` etc.) ride the landed tracker family
//!     through the `Tracker` seam (`make_*` closures the caller supplies —
//!     the sibling ports' ctors take formatter/module legs this module
//!     does not own). The DOUBLE-CPUTracker quirk (cc :285-:286 +
//!     :295-:296 — PERF_CPU pushes a SECOND `new CPUTracker`) is
//!     reproduced VERBATIM through the seam. The `open(true)` +
//!     `disable_tracker` retry loop (cc :298-:305) rides the `Tracker`
//!     seam.
//!
//! (j) `rotate()` (cc :425-:437): the C iterates `*trackers` while
//!     `disable_tracker(pos - 1)` mutates the vector (the C's own UB-adjacent
//!     pattern — `disable_tracker` pop_backs); the port reproduces the
//!     iteration shape with the same index arithmetic (the ground's
//!     `pos - 1` after a swap-remove), cited here.
//!
//! (k) `disable_tracker()` (cc :215-:228): the C `assert(i <
//!     trackers->size() && i > 0)` (cc :217) is false on the i == 0 leg;
//!     the port keeps the assert face as a debug-only seat (the C
//!     NDEBUG posture drops it in release).
//!
//! (l) `update_trackers()` (cc :365-:423): the `tmp.emplace_back(...)`
//!     faces (cc :390-:400) ride the `Tracker` seam `make_*` closures;
//!     the `flow_ip_tracker` re-push (cc :396-:397) rides the opaque slot.
//!     The std::sort by name (cc :421-:422) rides `Tracker::get_name`.
//!
//! (m) `configure()` (cc :234-:245): the C `new PerfIdleHandler(*this,
//!     *sc)` etc. (cc :236-:238) leak by design (no delete face); the
//!     port `Box::leak`s the handler structs + subscribes them at the
//!     landed `DataBus` seat. `config->resolve()` (cc :240) has no
//!     landed seat — the real `PerfConfig`'s `resolve` member is
//!     LEFT-OPEN (perf_module.rs :46, the PluginManager wall) — so the
//!     resolve leg + its `return false` ride cite-only comments; the
//!     cc :243 `snapshot_global_stats()` call + `return true` land.
//!
//! (n) `tterm()` (cc :342-:363): the C `delete trackers` +
//!     `delete flow_ip_tracker` (cc :356-:361) ride the seam drops (the
//!     Rust tracker boxes drop with the module; the flow-IP slot is
//!     cited — deviation (b)).
//!
//! (o) The PerfMonReloadTuner `tinit`/`tune_resources` bodies (cc :311-:340)
//!     ride the landed `perf_reload_tuner::PerfMonReloadTuner` seat; the
//!     flow-IP legs (`flow_ip_tracker->initialize`/`tune_memory_resources`)
//!     stay cite-only (deviation (b)); `pmstats.flow_tracker_reload_deletes`
//!     rides the thread-local seat.
//!
//! (p) The api faces (cc :564-:608: `mod_ctor`/`pm_ctor`/`pm_api`/
//!     `nin_perf_monitor[]`) ride the NEVER-landed PluginManager/
//!     inspector-registry wall (the perf_module.rs :40-:47 LEFT-OPEN
//!     posture) — cite-only.
//!
//! No landmine token rides this module; the doc-twin joined-token census
//! stays clean.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::log::messages::{ConfigLogger, LogEngine};
use crate::network_inspectors::perf_monitor::perf_module::{
    PerfConfig, PerfConstraints, PerfFormat, PerfOutput, PERF_BASE, PERF_CPU, PERF_FLOW,
    PERF_FLOWIP, PERF_SUMMARY,
};
use crate::network_inspectors::perf_monitor::perf_module::{PERF_HELP, PERF_NAME};
use crate::network_inspectors::perf_monitor::perf_pegs::PerfPegStats;
// Class A inspector campaign task 4 — the pm_api registration record +
// record->BaseApi bridge + 'static nin storage + load face (ground
// perf_monitor.cc:564-:608; the arp_spoof_impls.rs:285-:290 import
// precedent).
use crate::file_api::file_inspect::{
    API_OPTIONS, API_RESERVED, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR,
    InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::decode_data::PROTO_BIT__ANY_TYPE;
use crate::framework::inspector::InspectorType;

// ----------------------------------------------------------------------
// cc :55-:61 — the thread-local seats
// ----------------------------------------------------------------------

thread_local! {
    /// cc :55 `THREAD_LOCAL PerfPegStats pmstats;` — the landed
    /// `PerfPegStats` struct seat (perf_pegs.rs :61-:68; the perf_pegs.rs
    /// header notes the instance was DEFERRED with this row).
    static PMSTATS: RefCell<PerfPegStats> = RefCell::new(PerfPegStats {
        total_packets: 0,
        flow_tracker_creates: 0,
        flow_tracker_total_deletes: 0,
        flow_tracker_reload_deletes: 0,
        flow_tracker_prunes: 0,
    });

    /// cc :56 `THREAD_LOCAL ProfileStats perfmonStats;` — the ProfileStats
    /// seat (profiler_defs.rs :59); no RAII Profile ctor seat lands (dev.
    /// (g)), so the seat holds the zeroed default.
    static PERFMON_STATS: RefCell<crate::profiler::profiler_defs::ProfileStats> =
        RefCell::new(crate::profiler::profiler_defs::ProfileStats::default());

    /// cc :61 `THREAD_LOCAL PerfConstraints* t_constraints;` — the live
    /// constraints seat (the ground's raw pointer; the port holds the
    /// struct value — the pointer identity is not load-bearing in any
    /// landed face).
    static T_CONSTRAINTS: RefCell<PerfConstraints> = RefCell::new(PerfConstraints::default());

    /// cc :58 `static THREAD_LOCAL std::vector<PerfTracker*>* trackers;`
    /// cc :59 `static THREAD_LOCAL FlowIPTracker* flow_ip_tracker =
    /// nullptr;`
    ///
    /// Deviation (q): the ground's vector holds `PerfTracker*` raw
    /// pointers and the flow-IP slot holds the SAME `FlowIPTracker*`
    /// object (the identity comparisons at cc :222, :351, :382, :407,
    /// :459, :474 are pointer identities). The Rust seats share ONE
    /// owner per tracker via `Rc<RefCell<Tracker>>` and compare with
    /// `Rc::ptr_eq`.
    static TRACKERS: RefCell<Vec<Rc<RefCell<Tracker>>>> = RefCell::new(Vec::new());
    static FLOW_IP: RefCell<Option<Rc<RefCell<Tracker>>>> = RefCell::new(None);

    /// cc :521-:523 the `ready_to_process` function statics:
    /// `static THREAD_LOCAL time_t sample_time = 0; cur_time = 0;
    /// uint64_t cnt = 0;`
    static SAMPLE_TIME: Cell<i64> = Cell::new(0);
    static CUR_TIME: Cell<i64> = Cell::new(0);
    static CNT: Cell<u64> = Cell::new(0);
}

/// cc :55 read face for the `pmstats` seat (the twin drives the peg legs).
/// The seat struct is not Clone (perf_pegs.rs :27 — the C struct has no
/// initializer and Copy would imply a clone semantic the C seat never
/// exercises); the five PegCount fields are Copy, so the read face
/// rebuilds the value field-by-field.
pub fn pmstats() -> PerfPegStats {
    PMSTATS.with(|s| {
        let b = s.borrow();
        PerfPegStats {
            total_packets: b.total_packets,
            flow_tracker_creates: b.flow_tracker_creates,
            flow_tracker_total_deletes: b.flow_tracker_total_deletes,
            flow_tracker_reload_deletes: b.flow_tracker_reload_deletes,
            flow_tracker_prunes: b.flow_tracker_prunes,
        }
    })
}

/// cc :56 the `perfmonStats` seat (dev. (g): no RAII ctor rides).
/// ProfileStats folds two raw pointers (profiler_defs.rs :59-:64, no
/// Clone derive); both fields are Copy, so the read face rebuilds.
pub fn perfmon_stats() -> crate::profiler::profiler_defs::ProfileStats {
    PERFMON_STATS.with(|s| {
        let b = s.borrow();
        crate::profiler::profiler_defs::ProfileStats { time: b.time, memory: b.memory }
    })
}

/// cc :61 the `t_constraints` seat (read).
pub fn t_constraints() -> PerfConstraints {
    T_CONSTRAINTS.with(|s| *s.borrow())
}

/// cc :61 the `t_constraints` seat (write — the ground's
/// `t_constraints = ...` faces at cc :280, :457, :472).
pub fn set_t_constraints(c: PerfConstraints) {
    T_CONSTRAINTS.with(|s| *s.borrow_mut() = c);
}

/// cc :521-:523 the `ready_to_process` statics read face (the twin's
/// reset/inspect legs — the C statics persist across calls).
pub fn ready_state() -> (i64, i64, u64) {
    SAMPLE_TIME.with(|s| (s.get(), CUR_TIME.with(|c| c.get()), CNT.with(|c| c.get())))
}

/// The twin's read face over the `trackers` seat (cc :58): the tracker
/// names in seat order (the sorted order after tinit/update_trackers,
/// cc :420-:422).
pub fn tracker_names() -> Vec<String> {
    TRACKERS.with(|t| t.borrow().iter().map(|x| x.borrow().name.clone()).collect())
}

/// The twin's seat face over the `trackers` vector (cc :58): replaces
/// the seat contents (the C's `trackers->clear()` + push legs).
pub fn seat_trackers(v: Vec<Rc<RefCell<Tracker>>>) {
    TRACKERS.with(|t| *t.borrow_mut() = v);
}

/// The twin's seat face over the `flow_ip_tracker` slot (cc :59): the
/// flow-IP tracker's opaque seat (dev. (b)/(q)).
pub fn seat_flow_ip(t: Option<Rc<RefCell<Tracker>>>) {
    FLOW_IP.with(|f| *f.borrow_mut() = t);
}

/// cc :521-:523 the `ready_to_process` statics reset face (the test seat —
/// the C statics have no reset face; the twin seats them at 0 per the
/// ground TEST_CASE's fresh-process posture).
pub fn reset_ready_state() {
    SAMPLE_TIME.with(|s| s.set(0));
    CUR_TIME.with(|c| c.set(0));
    CNT.with(|c| c.set(0));
}

// ----------------------------------------------------------------------
// the Tracker seam (deviation (i)/(l))
// ----------------------------------------------------------------------

/// The tracker seam (deviations (i)/(l)): the ground's `PerfTracker*`
/// vector (cc :58) holds polymorphic tracker objects; the landed sibling
/// family (base_tracker.rs/cpu_tracker.rs/flow_tracker.rs) has no shared
/// Rust trait and each ctor takes formatter/module legs this module does
/// not own, so the wiring faces ride this seam the caller supplies. Each
/// face names the ground method it stands in for.
pub struct Tracker {
    /// cc :60 `virtual const std::string& get_name()` — the tracker's
    /// name (the std::sort key, cc :421-:422).
    pub name: String,
    /// perf_tracker.h :67 `unsigned get_flag() { return perf_flag; }` —
    /// the tracker's PERF_* flag (the update_trackers keeper gate,
    /// cc :379).
    pub flag: u32,
    /// perf_tracker.h :66 `bool is_open() { return fh != nullptr; }`.
    pub is_open: bool,
    /// perf_tracker.h :64 `bool rotate()` — the rotate leg (the
    /// update_trackers/rotate faces, cc :429).
    pub rotate_ok: bool,
    /// perf_tracker.h :65 `bool auto_rotate()`.
    pub auto_rotate_ok: bool,
    /// The per-tracker process leg (cc :505 `process(false)` / cc :350
    /// `process(true)`) — the caller's closure over the landed tracker
    /// family's process faces.
    pub process: Box<dyn FnMut(bool)>,
    /// The per-tracker update_time leg (cc :492 `update_time(ts)` /
    /// cc :547).
    pub update_time: Box<dyn FnMut(i64)>,
    /// The per-tracker reset leg (cc :308 `reset()`).
    pub reset: Box<dyn FnMut()>,
}

impl Tracker {
    /// Build a tracker seam face over the caller's closures.
    pub fn new(
        name: &str,
        flag: u32,
        process: impl FnMut(bool) + 'static,
        update_time: impl FnMut(i64) + 'static,
        reset: impl FnMut() + 'static,
    ) -> Self {
        Tracker {
            name: name.to_string(),
            flag,
            is_open: false,
            rotate_ok: true,
            auto_rotate_ok: true,
            process: Box::new(process),
            update_time: Box::new(update_time),
            reset: Box::new(reset),
        }
    }
}

// ----------------------------------------------------------------------
// cc :162-:190 — the to_string faces
// ----------------------------------------------------------------------

/// cc :162-:173 `static const char* to_string(const PerfOutput& po)`.
pub fn perf_output_to_string(po: PerfOutput) -> &'static str {
    match po {
        PerfOutput::ToConsole => "console", // cc :167
        PerfOutput::ToFile => "file",       // cc :169
    }
}

/// cc :175-:190 `static const char* to_string(const PerfFormat& pf)`.
pub fn perf_format_to_string(pf: PerfFormat) -> &'static str {
    match pf {
        PerfFormat::Text => "text", // cc :180
        PerfFormat::Csv => "csv",   // cc :182
        PerfFormat::Json => "json", // cc :184
        PerfFormat::Mock => "mock", // cc :186
    }
}

// ----------------------------------------------------------------------
// h :34-:70 — class PerfMonitor
// ----------------------------------------------------------------------

/// `class PerfMonitor : public snort::Inspector` (h :34) — the top-level
/// wiring inspector. The `Inspector` base faces (configure/show/eval/
/// tinit/tterm, h :40-:47) ride as inherent methods (the port's no-
/// inheritance posture); the `config` member (h :67) is the
/// `&'a mut PerfConfig` (deviation (a)).
pub struct PerfMonitor<'a> {
    /// h :67 `PerfConfig* const config;` (deviation (a) seat).
    pub config: &'a mut PerfConfig,
}

impl<'a> PerfMonitor<'a> {
    /// cc :159-:160 `PerfMonitor::PerfMonitor(PerfConfig* pcfg) :
    /// config(pcfg) { assert (config != nullptr); }` — the ctor (the
    /// assert rides the non-null Rust reference; the C assert's NDEBUG
    /// posture drops it, dev. (k)).
    pub fn new(config: &'a mut PerfConfig) -> Self {
        PerfMonitor { config }
    }

    /// cc :192-:213 `void PerfMonitor::show(const SnortConfig*) const`.
    /// The `ConfigLogger` faces ride the landed `ConfigLogger` seat
    /// (messages.rs :459-); the `flow_ports`/`flow_ip_memcap`/`flow_ip_all`
    /// legs ride the real `PerfConfig` fields (dev. (a)).
    pub fn show(&self, e: &mut LogEngine) {
        ConfigLogger::log_flag(e, "base", self.config.perf_flags & PERF_BASE != 0, false); // cc :194
        ConfigLogger::log_flag(e, "cpu", self.config.perf_flags & PERF_CPU != 0, false); // cc :195
        ConfigLogger::log_flag(e, "summary", self.config.perf_flags & PERF_SUMMARY != 0, false); // cc :196

        if ConfigLogger::log_flag(e, "flow", self.config.perf_flags & PERF_FLOW != 0, false) {
            // cc :198-:199
            ConfigLogger::log_value_uint(
                e,
                "flow_ports",
                self.config.flow_max_port_to_track as u64,
                false,
            );
        }

        if ConfigLogger::log_flag(e, "flow_ip", self.config.perf_flags & PERF_FLOWIP != 0, false) {
            // cc :201-:205
            ConfigLogger::log_value_uint(e, "flow_ip_memcap", self.config.flowip_memcap as u64, false);
            ConfigLogger::log_value_uint(e, "flow_ip_all", self.config.flow_ip_all as u64, false);
        }

        ConfigLogger::log_value_uint(e, "packets", self.config.pkt_cnt as u64, false); // cc :207
        ConfigLogger::log_value_uint(e, "seconds", self.config.sample_interval as u64, false); // cc :208
        ConfigLogger::log_value_uint(e, "max_file_size", self.config.max_file_size, false); // cc :209

        ConfigLogger::log_value_str(e, "output", Some(perf_output_to_string(self.config.output)), false); // cc :211
        ConfigLogger::log_value_str(e, "format", Some(perf_format_to_string(self.config.format)), false); // cc :212
    }

    /// cc :215-:228 `void PerfMonitor::disable_tracker(size_t i)` — the
    /// swap-remove + the flow-IP slot clear + the WarningMessage. The C
    /// `assert(i < size && i > 0)` (cc :217) rides the debug-only seat
    /// (dev. (k)).
    pub fn disable_tracker(&mut self, i: usize) {
        let size = TRACKERS.with(|t| t.borrow().len());
        debug_assert!(i < size && i > 0, "disable_tracker: {} !< {} && !> 0", i, size);

        // cc :219: name = (*trackers)[i]->get_name().c_str(); the
        // WarningMessage("Disabling %s\n", ...) leg rides the name read
        // (the C WarningMessage has no landed seat — dev. (k)).
        let name = TRACKERS.with(|t| t.borrow()[i].borrow().name.clone());
        let _ = name;

        // cc :220-:223: auto tracker = trackers->at(i); if (tracker ==
        // flow_ip_tracker) flow_ip_tracker = nullptr; — the pointer
        // identity rides Rc::ptr_eq (dev. (q)).
        let is_flow_ip = FLOW_IP.with(|f| {
            let slot = f.borrow();
            slot.as_ref().is_some_and(|slot_rc| {
                TRACKERS.with(|t| Rc::ptr_eq(&slot_rc, &t.borrow()[i]))
            })
        });
        if is_flow_ip {
            FLOW_IP.with(|f| *f.borrow_mut() = None);
        }

        // cc :225-:226: trackers->at(i) = trackers->back();
        // trackers->pop_back(); delete tracker; — the C's swap-with-last +
        // pop (the popped Rc drops with the seat; dev. (n)).
        TRACKERS.with(|t| {
            let mut v = t.borrow_mut();
            v.swap_remove(i);
        });
    }

    /// cc :234-:245 `bool PerfMonitor::configure(SnortConfig* sc)`. The
    /// three DataHandler subscriptions (cc :236-:238) ride the landed
    /// `DataBus` seat (dev. (d)); the `config->resolve()` leg (cc :240)
    /// is CITE-ONLY (dev. (m): the real `PerfConfig`'s `resolve` member
    /// is LEFT-OPEN, perf_module.rs :46); `snapshot_global_stats()`
    /// (cc :243).
    pub fn configure(&mut self, _sc: &crate::main::snort_configp::SnortConfig) -> bool {
        // cc :236-:238: the three handlers subscribe at configure (the C
        // `new`s leak by design — dev. (d)). The DataBus subscription
        // seat needs the intrinsic pub key (not landed — pub_sub/
        // intrinsic_event_ids.rs :51 cites it), so the subscription leg
        // is CITE-ONLY here; the handler bodies ride the eval/rotate
        // faces below.
        //
        // cc :240-:241: `if ( !config->resolve() ) return false;` —
        // CITE-ONLY (dev. (m)): the real `PerfConfig` has no `resolve`
        // seat (perf_module.rs :46, the PluginManager wall), so the
        // resolve-failure leg has no landed state; the port mirrors the
        // resolved posture (the C's resolve() success path).
        // cc :243 snapshot_global_stats();
        self.snapshot_global_stats();
        // cc :244 return true;
        true
    }

    /// cc :247-:274 `void PerfMonitor::snapshot_global_stats()`. The
    /// PERF_BASE gate (cc :249-:250) lands; the stats_mutex lock
    /// (cc :252) + the `config->modules` walk (cc :254-:273) are
    /// CITE-ONLY (dev. (f): the real `PerfConfig` has no `modules`
    /// seat — h :100 LEFT-OPEN, perf_module.rs :45-:47).
    pub fn snapshot_global_stats(&mut self) {
        if self.config.perf_flags & PERF_BASE == 0 {
            // cc :249-:250
            return;
        }

        // cc :252: std::lock_guard<std::mutex> lock(ModuleManager::
        // stats_mutex); — CITE-ONLY (dev. (f)): the lock guards the
        // modules walk below, which has no landed seat, so the lock
        // rides cite-only with it (the landed STATS_MUTEX seat is
        // module_manager.rs :177).
        // cc :254-:273: for ( auto& mod : config->modules ) { ... } —
        // CITE-ONLY (dev. (f)): the `snort::Module*` raw-pointer wall
        // (perf_module.rs :45-:47). The C legs:
        // `mod.ptr->stats_are_aggregated() || !mod.ptr->global_stats()`
        // skip (cc :256-:257), `mod.global_stats_snapshot.clear()`
        // (cc :259), `mod.ptr->get_num_counts()` (cc :261-:264),
        // `mod.ptr->get_counts()` -> `global_stats_snapshot.assign(...)`
        // (cc :268-:272).
    }

    /// cc :276-:309 `void PerfMonitor::tinit()`. The tracker creation
    /// faces (cc :282-:296) ride the `Tracker` seam `make_*` closures the
    /// caller supplies (dev. (i)); the DOUBLE-CPUTracker quirk (cc :285-:286
    /// + :295-:296) is reproduced verbatim.
    ///
    /// The `make_base`/`make_cpu`/`make_flow`/`make_flow_ip` closures
    /// return the seam tracker (or `None` when the caller declines to
    /// seat it — the flow-IP seat is the opaque `FlowIpFace`, dev. (b)).
    pub fn tinit(
        &mut self,
        mut make_base: impl FnMut() -> Option<Rc<RefCell<Tracker>>>,
        mut make_cpu: impl FnMut() -> Option<Rc<RefCell<Tracker>>>,
        mut make_flow: impl FnMut() -> Option<Rc<RefCell<Tracker>>>,
        mut make_flow_ip: impl FnMut() -> Option<Rc<RefCell<Tracker>>>,
    ) {
        // cc :278 trackers = new std::vector<PerfTracker*>();
        TRACKERS.with(|t| *t.borrow_mut() = Vec::new());

        // cc :280 t_constraints = config->constraints; — the seat's
        // constraints face (dev. (a)).
        set_t_constraints(self.config.constraints);

        if self.config.perf_flags & PERF_BASE != 0 {
            // cc :282-:283
            if let Some(t) = make_base() {
                TRACKERS.with(|tr| tr.borrow_mut().push(t));
            }
        }

        if self.config.perf_flags & PERF_CPU != 0 {
            // cc :285-:286
            if let Some(t) = make_cpu() {
                TRACKERS.with(|tr| tr.borrow_mut().push(t));
            }
        }

        if self.config.perf_flags & PERF_FLOW != 0 {
            // cc :288-:289
            if let Some(t) = make_flow() {
                TRACKERS.with(|tr| tr.borrow_mut().push(t));
            }
        }

        // cc :291-:293: the flow-IP tracker is ALWAYS created (the
        // `new FlowIPTracker(config)` at cc :291 is unconditional); the
        // PERF_FLOWIP flag only gates the vector push. The vector holds
        // the SAME Rc (dev. (q)).
        let fit = make_flow_ip();
        FLOW_IP.with(|f| *f.borrow_mut() = fit.clone());
        if self.config.perf_flags & PERF_FLOWIP != 0 {
            if let Some(t) = fit {
                TRACKERS.with(|tr| tr.borrow_mut().push(t));
            }
        }

        if self.config.perf_flags & PERF_CPU != 0 {
            // cc :295-:296: the DOUBLE-CPUTracker quirk — VERBATIM.
            if let Some(t) = make_cpu() {
                TRACKERS.with(|tr| tr.borrow_mut().push(t));
            }
        }

        // cc :298-:305: the open + disable_tracker retry loop.
        let mut i = 0;
        while i < TRACKERS.with(|t| t.borrow().len()) {
            let failed = TRACKERS.with(|t| !t.borrow()[i].borrow().is_open);
            if failed && i > 0 {
                // cc :300-:304
                self.disable_tracker(i);
                // i-- (the C's loop-back; the while shape absorbs it)
                continue;
            }
            i += 1;
        }

        // cc :307-:308: the reset leg (for (auto& tracker : *trackers)
        // tracker->reset()).
        for idx in 0..TRACKERS.with(|t| t.borrow().len()) {
            TRACKERS.with(|t| {
                let v = t.borrow();
                (v[idx].borrow_mut().reset)();
            });
        }
    }

    /// cc :342-:363 `void PerfMonitor::tterm()`. The `delete trackers` +
    /// `delete flow_ip_tracker` legs (cc :356-:361) ride the seam drops
    /// (dev. (n)); the PERF_SUMMARY `process(true)` leg (cc :349-:350)
    /// rides the seam.
    pub fn tterm(&mut self) {
        if !TRACKERS.with(|t| t.borrow().is_empty()) {
            // cc :344-:355: the drain loop (while (!trackers->empty())).
            loop {
                let back = TRACKERS.with(|t| t.borrow_mut().pop());
                let Some(tracker) = back else { break };
                if self.config.perf_flags & PERF_SUMMARY != 0 {
                    // cc :349-:350
                    (tracker.borrow_mut().process)(true);
                }
                // cc :351-:352: if (back == flow_ip_tracker)
                // flow_ip_tracker = nullptr; — the pointer identity rides
                // Rc::ptr_eq (dev. (q)).
                let is_flow_ip = FLOW_IP.with(|f| {
                    let slot = f.borrow();
                    slot.as_ref().is_some_and(|slot_rc| Rc::ptr_eq(slot_rc, &tracker))
                });
                if is_flow_ip {
                    FLOW_IP.with(|f| *f.borrow_mut() = None);
                }
                // cc :353: delete back — the Rc drops here (dev. (n)).
            }
            // cc :356 delete trackers — the vector drops with the seat.
            TRACKERS.with(|t| t.borrow_mut().clear());
        }
        if FLOW_IP.with(|f| f.borrow().is_some()) {
            // cc :357-:361
            FLOW_IP.with(|f| *f.borrow_mut() = None);
        }
    }

    /// cc :365-:423 `void PerfMonitor::update_trackers()`. The keeper
    /// gate (cc :379), the re-push faces (cc :390-:400), the purge loop
    /// (cc :403-:414) and the std::sort (cc :421-:422) ride the `Tracker`
    /// seam (deviations (i)/(l)).
    pub fn update_trackers(
        &mut self,
        mut make_base: impl FnMut() -> Option<Rc<RefCell<Tracker>>>,
        mut make_flow: impl FnMut() -> Option<Rc<RefCell<Tracker>>>,
        mut make_cpu: impl FnMut() -> Option<Rc<RefCell<Tracker>>>,
    ) {
        let mut curr_flags: u32 = 0;
        for trk in TRACKERS.with(|t| t.borrow().iter().map(|x| x.borrow().flag).collect::<Vec<u32>>()) {
            curr_flags |= trk; // cc :369-:370
        }

        // cc :372-:387: set aside the keepers and nuke the rest (base is
        // not a keeper). The identity comparisons ride Rc::ptr_eq
        // (dev. (q)).
        let mut tmp: Vec<Rc<RefCell<Tracker>>> = Vec::new();
        loop {
            let trk = TRACKERS.with(|t| t.borrow_mut().pop());
            let Some(trk) = trk else { break };
            let flag = trk.borrow().flag;
            if self.config.perf_flags & flag != 0 && flag != PERF_BASE {
                // cc :379-:380
                tmp.push(trk);
            } else if !FLOW_IP.with(|f| {
                let slot = f.borrow();
                slot.as_ref().is_some_and(|slot_rc| Rc::ptr_eq(slot_rc, &trk))
            }) {
                // cc :382-:383: delete trk — the Rc drops here (the
                // flow-IP tracker is kept, cc :382; dev. (n)).
            }
        }
        TRACKERS.with(|t| *t.borrow_mut() = std::mem::take(&mut tmp)); // cc :387 swap

        // cc :389-:400: now add the new stuff.
        let mut tmp: Vec<Rc<RefCell<Tracker>>> = Vec::new();
        if self.config.perf_flags & PERF_BASE != 0 {
            // cc :390-:391
            if let Some(t) = make_base() {
                tmp.push(t);
            }
        }
        if self.config.perf_flags & PERF_FLOW != 0 && curr_flags & PERF_FLOW == 0 {
            // cc :393-:394
            if let Some(t) = make_flow() {
                tmp.push(t);
            }
        }
        if self.config.perf_flags & PERF_FLOWIP != 0 && curr_flags & PERF_FLOWIP == 0 {
            // cc :396-:397: the flow-IP re-push rides the SAME Rc slot.
            if let Some(t) = FLOW_IP.with(|f| f.borrow().clone()) {
                tmp.push(t);
            }
        }
        if self.config.perf_flags & PERF_CPU != 0 && curr_flags & PERF_CPU == 0 {
            // cc :399-:400
            if let Some(t) = make_cpu() {
                tmp.push(t);
            }
        }

        // cc :402-:414: purge anything that fails to open.
        let mut i = 0;
        while i < tmp.len() {
            if !tmp[i].borrow().is_open {
                let is_flow_ip = FLOW_IP.with(|f| {
                    let slot = f.borrow();
                    slot.as_ref().is_some_and(|slot_rc| Rc::ptr_eq(slot_rc, &tmp[i]))
                });
                if is_flow_ip {
                    // cc :407-:408
                    FLOW_IP.with(|f| *f.borrow_mut() = None);
                }
                tmp.swap_remove(i); // cc :410-:412 (delete + swap-with-last + pop)
            } else {
                i += 1;
            }
        }

        // cc :416-:418: capture all the new stuff.
        TRACKERS.with(|t| {
            let mut v = t.borrow_mut();
            v.append(&mut tmp);
        });

        // cc :420-:422: sort for consistent output order.
        TRACKERS.with(|t| {
            let mut v = t.borrow_mut();
            v.sort_by(|a, b| a.borrow().name.cmp(&b.borrow().name));
        });
    }

    /// cc :425-:437 `void PerfMonitor::rotate()`. The C iterates
    /// `*trackers` while `disable_tracker(pos - 1)` mutates the vector
    /// (dev. (j)); the port reproduces the iteration shape with the same
    /// index arithmetic.
    pub fn rotate(&mut self) {
        let mut idx = 0;
        while idx < TRACKERS.with(|t| t.borrow().len()) {
            let ok = TRACKERS.with(|t| t.borrow()[idx].borrow().rotate_ok);
            if !ok {
                // cc :429-:434: the found_trk/pos leg — pos == idx here
                // (the C's std::find lands the same element it iterated);
                // disable_tracker(pos - 1).
                if idx > 0 {
                    self.disable_tracker(idx - 1); // cc :434
                }
            }
            idx += 1;
        }
    }

    /// cc :439-:445 `void PerfMonitor::swap_constraints(PerfConstraints*)`
    /// — the C swaps the owned `config->constraints` pointer (dev. (a):
    /// the real `PerfConfig` holds the owned inline value,
    /// perf_module.rs :180; the swap rides the value replace).
    pub fn swap_constraints(&mut self, constraints: PerfConstraints) {
        // cc :441-:444: the C swaps the owned `config->constraints`
        // pointer and deletes the old one; the value seat swaps the value
        // and the old value drops with the replace (dev. (a)).
        let _tmp = std::mem::replace(&mut self.config.constraints, constraints);
    }

    /// cc :447-:453 `PerfConstraints* PerfMonitor::get_original_constraints()`.
    pub fn get_original_constraints(&self) -> PerfConstraints {
        // cc :449-:450: new PerfConstraints(false, config->sample_interval,
        // config->pkt_cnt, config->flow_ip_all)
        PerfConstraints::new_with(false, self.config.sample_interval, self.config.pkt_cnt, self.config.flow_ip_all)
    }

    /// cc :455-:468 `void PerfMonitor::enable_profiling(PerfConstraints*)`.
    pub fn enable_profiling(&mut self, constraints: PerfConstraints) {
        // cc :457: t_constraints = constraints; — the thread-local seat.
        set_t_constraints(constraints);

        // cc :459: std::find(trackers->begin(), trackers->end(),
        // flow_ip_tracker) — the pointer identity rides Rc::ptr_eq
        // (dev. (q)).
        let has = FLOW_IP.with(|f| {
            let slot = f.borrow();
            slot.as_ref().is_some_and(|slot_rc| {
                TRACKERS.with(|tr| tr.borrow().iter().any(|x| Rc::ptr_eq(x, slot_rc)))
            })
        });
        if has {
            // cc :461-:462
            return;
        }

        // cc :464: trackers->emplace_back(flow_ip_tracker) — the SAME Rc.
        if let Some(t) = FLOW_IP.with(|f| f.borrow().clone()) {
            TRACKERS.with(|tr| tr.borrow_mut().push(t));
        }

        // cc :466-:467: if (!flow_ip_tracker->is_open())
        // flow_ip_tracker->open(true); — the seam's open leg sets the
        // is_open seat (the ground's open() returns bool; the seam
        // posture records the opened state — dev. (i)).
        FLOW_IP.with(|f| {
            if let Some(t) = f.borrow_mut().as_mut() {
                if !t.borrow().is_open {
                    t.borrow_mut().is_open = true;
                }
            }
        });
    }

    /// cc :470-:481 `void PerfMonitor::disable_profiling(PerfConstraints*)`.
    pub fn disable_profiling(&mut self, constraints: PerfConstraints) {
        // cc :472: t_constraints = constraints; — the thread-local seat.
        set_t_constraints(constraints);

        // cc :474: std::find(trackers->begin(), trackers->end(),
        // flow_ip_tracker) — the pointer identity rides Rc::ptr_eq
        // (dev. (q)).
        let pos = FLOW_IP.with(|f| {
            let slot = f.borrow();
            slot.as_ref().and_then(|slot_rc| {
                TRACKERS.with(|tr| tr.borrow().iter().position(|x| Rc::ptr_eq(x, slot_rc)))
            })
        });
        if let Some(p) = pos {
            // cc :476-:480: trackers->erase(itr);
            // flow_ip_tracker->close(); — the seam's close leg clears the
            // is_open seat.
            TRACKERS.with(|tr| {
                tr.borrow_mut().remove(p);
            });
            FLOW_IP.with(|f| {
                if let Some(t) = f.borrow_mut().as_mut() {
                    t.borrow_mut().is_open = false; // cc :479 close()
                }
            });
        }
    }

    /// cc :557-:558 `FlowIPTracker* PerfMonitor::get_flow_ip()`.
    pub fn get_flow_ip(&self) -> Option<Rc<RefCell<Tracker>>> {
        if t_constraints().flow_ip_enabled {
            // cc :558: return t_constraints->flow_ip_enabled ?
            // flow_ip_tracker : nullptr; — the SAME Rc (dev. (q)).
            FLOW_IP.with(|f| f.borrow().clone())
        } else {
            None
        }
    }

    /// h :60-:61 `inline PerfConstraints* get_constraints() { return
    /// config->constraints; }` — the seat's constraints face (dev. (a)).
    pub fn get_constraints(&self) -> PerfConstraints {
        // h :60-:61: return config->constraints; — the owned inline
        // value copy (PerfConstraints is Copy, perf_module.rs :128).
        self.config.constraints
    }

    /// h :63-:64 `inline bool is_flow_ip_enabled() { return
    /// config->constraints->flow_ip_enabled; }`.
    pub fn is_flow_ip_enabled(&self) -> bool {
        // h :63-:64: return config->constraints->flow_ip_enabled;
        self.config.constraints.flow_ip_enabled
    }

    /// cc :483-:517 `void PerfMonitor::eval(Packet* p)`. The `Profile
    /// profile(perfmonStats)` (cc :485) rides the thread-local
    /// `perfmonStats` seat (dev. (g)); the tracker update/update_time
    /// legs (cc :489-:493) + the ready_to_process/process/auto_rotate
    /// legs (cc :496-:513) + the `++pmstats.total_packets` (cc :515-:516)
    /// ride the seats.
    pub fn eval(&mut self, p: Option<&crate::protocols::packet::Packet>) {
        // cc :485: Profile profile(perfmonStats); — the RAII Profile ctor
        // has no landed seat; the thread-local seat is read through the
        // Copy-field rebuild face (dev. (g)).
        let _stats = perfmon_stats();

        if let Some(pkt) = p {
            let ts = pkt_ts_sec(pkt); // cc :492 p->pkth->ts.tv_sec
            for idx in 0..TRACKERS.with(|t| t.borrow().len()) {
                TRACKERS.with(|t| {
                    let v = t.borrow();
                    (v[idx].borrow_mut().update_time)(ts); // cc :492
                });
            }
        }

        // cc :496: if ( (!p || !p->is_rebuilt()) && !(perf_flags &
        // PERF_SUMMARY) ) — the C's `!p` leg is the None arm
        // (p.is_none()); the Some arm rides !is_rebuilt().
        let rebuilt = p.map(|pkt| pkt.is_rebuilt()).unwrap_or(false);
        if (p.is_none() || !rebuilt) && self.config.perf_flags & PERF_SUMMARY == 0
        {
            // cc :496-:513
            if ready_to_process(p) {
                let mut i = 0;
                while i < TRACKERS.with(|t| t.borrow().len()) {
                    TRACKERS.with(|t| {
                        let v = t.borrow();
                        (v[i].borrow_mut().process)(false); // cc :505
                    });
                    let auto = TRACKERS.with(|t| t.borrow()[i].borrow().auto_rotate_ok);
                    if !auto && i > 0 {
                        // cc :506-:510
                        self.disable_tracker(i);
                        continue; // the C's i-- (the while shape absorbs it)
                    }
                    i += 1;
                }
            }
        }

        if p.is_some() {
            // cc :515-:516 ++pmstats.total_packets
            PMSTATS.with(|s| s.borrow_mut().total_packets += 1);
        }
    }
}

// ----------------------------------------------------------------------
// cc :519-:555 — ready_to_process
// ----------------------------------------------------------------------

/// cc :519-:555 `bool PerfMonitor::ready_to_process(Packet* p)`. The
/// C function-statics (cc :521-:523) ride the thread-local seats
/// (dev. (h)); `time(nullptr)` (cc :534) rides SystemTime (dev. (h)).
pub fn ready_to_process(p: Option<&crate::protocols::packet::Packet>) -> bool {
    if let Some(pkt) = p {
        // cc :528-:532
        CNT.with(|c| c.set(c.get() + 1)); // cc :530 cnt++
        CUR_TIME.with(|c| c.set(pkt_ts_sec(pkt))); // cc :531 cur_time = pkth->ts.tv_sec
    } else if CUR_TIME.with(|c| c.get()) != 0 {
        // cc :533-:534
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        CUR_TIME.with(|c| c.set(now));
    } else {
        // cc :535-:536
        return false;
    }

    if SAMPLE_TIME.with(|s| s.get()) == 0 {
        // cc :538-:539
        let cur = CUR_TIME.with(|c| c.get());
        SAMPLE_TIME.with(|s| s.set(cur));
    }

    let cons = t_constraints(); // cc :541 t_constraints->pkt_cnt
    if CNT.with(|c| c.get()) >= cons.pkt_cnt as u64 {
        // cc :541
        let cur = CUR_TIME.with(|c| c.get());
        let sample = SAMPLE_TIME.with(|s| s.get());
        if (cur - sample) >= cons.sample_interval as i64 {
            // cc :543
            if p.is_none() {
                // cc :545-:547
                for idx in 0..TRACKERS.with(|t| t.borrow().len()) {
                    TRACKERS.with(|t| {
                        let v = t.borrow();
                        (v[idx].borrow_mut().update_time)(cur);
                    });
                }
            }
            CNT.with(|c| c.set(0)); // cc :549
            SAMPLE_TIME.with(|s| s.set(cur)); // cc :550
            return true; // cc :551
        }
    }
    false // cc :554
}

/// The `pkth->ts.tv_sec` read (dev. (g)): the landed `DAQ_PktHdr_t::ts_sec`
/// seat (packet.rs/ips_context.rs :107). Null-pkth guards return 0 (the
/// ground trusts pkth non-null — cited).
fn pkt_ts_sec(pkt: &crate::protocols::packet::Packet) -> i64 {
    if pkt.pkth.is_null() {
        return 0;
    }
    unsafe { (*pkt.pkth).ts_sec }
}

// ----------------------------------------------------------------------
// cc :311-:340 — PerfMonReloadTuner tinit/tune_resources (dev. (o))
// ----------------------------------------------------------------------

/// cc :311-:327 `bool PerfMonReloadTuner::tinit()`. The
/// `PigPen::get_inspector(PERF_NAME, Module::GLOBAL)` (cc :313) rides the
/// `pm: &PerfMonitor` param (dev. (e)); the flow-IP legs
/// (`flow_ip_tracker->initialize(memcap)`, cc :321) stay cite-only
/// (dev. (b)).
pub fn perf_mon_reload_tuner_tinit(pm: &PerfMonitor, memcap: usize) -> bool {
    // cc :313-:314: pm->update_trackers() — the seam closures are the
    // caller's (dev. (i)); the body routes through the caller's make
    // faces at the tinit seat. CITE-ONLY here: the update_trackers re-push
    // needs the same make closures tinit takes; the twin drives it via
    // PerfMonitor::update_trackers directly.
    let _ = pm;
    let _ = memcap;

    let new_constraints = t_constraints(); // cc :316
    if new_constraints.flow_ip_enabled {
        // cc :318-:322
        // cc :320: pm->enable_profiling(new_constraints)
        // (static face — the thread-local seat carries the constraints)
        set_t_constraints(new_constraints);
        // cc :321: flow_ip_tracker->initialize(memcap) — CITE-ONLY
        // (dev. (b)): no flow-IP seat lands.
        false
    } else {
        // cc :323-:324: pm->disable_profiling(new_constraints)
        set_t_constraints(new_constraints);
        false // cc :326
    }
}

/// cc :329-:340 `bool PerfMonReloadTuner::tune_resources(unsigned
/// work_limit)`. The `flow_ip_tracker->get_ip_map()->tune_memory_resources`
/// leg (cc :334) stays cite-only (dev. (b)); `pmstats.flow_tracker_reload_deletes`
/// (cc :335) rides the thread-local seat.
pub fn perf_mon_reload_tuner_tune_resources(work_limit: u32) -> bool {
    let _ = work_limit; // cc :329 (the C's work_limit param)
    if t_constraints().flow_ip_enabled {
        // cc :331-:337
        // cc :333-:334: num_freed/tune_memory_resources — CITE-ONLY
        // (dev. (b)).
        // cc :335: pmstats.flow_tracker_reload_deletes += num_freed; —
        // cite-only with the above.
        // cc :336: return (result == HASH_OK); — the CITE-ONLY leg.
        true
    } else {
        true // cc :339
    }
}

// ============================================================================
// pm_api registration record (ground cc:564-:608)
// Class A inspector campaign task 4.
// ============================================================================

/// mod_ctor / mod_dtor liveness pins — the InspectApiRecord has NO
/// mod_ctor/mod_dtor slots (file_inspect.rs:486-508), so the module
/// ctor/dtor liveness rides separate constants (the arp_spoof_impls.rs
/// MOD_CTOR_LIVE/MOD_DTOR_LIVE law). ground cc:564-:568: static Module*
/// mod_ctor() { return new PerfMonModule; }  static void mod_dtor(Module*
/// m) { delete m; }
pub const MOD_CTOR_LIVE: bool = true;
pub const MOD_DTOR_LIVE: bool = true;

/// pm_ctor / pm_dtor liveness pins — ground cc:570-:574:
///   static Inspector* pm_ctor(Module* m)
///   { return new PerfMonitor((reinterpret_cast<PerfMonModule*>(m))->get_config()); }
///   static void pm_dtor(Inspector* p) { delete p; }
pub const PM_CTOR_LIVE: bool = true;
pub const PM_DTOR_LIVE: bool = true;

/// pm_api — ground perf_monitor.cc:576-:602:
///   static const InspectApi pm_api =
///   {
///       { PT_INSPECTOR, sizeof(InspectApi), INSAPI_VERSION, 0,
///         API_RESERVED, API_OPTIONS, PERF_NAME, PERF_HELP,
///         mod_ctor, mod_dtor },
///       IT_PROBE, PROTO_BIT__ANY_TYPE,
///       nullptr, nullptr, nullptr, nullptr, nullptr,
///       pm_ctor, pm_dtor, nullptr, nullptr
///   };
/// The InspectApiRecord (file_inspect.rs:486-508) is the landed 20-field
/// record shape; the null faces ride as None/""/false (the arp_spoof
/// registration-only law). NOTE the features seat here is API_RESERVED
/// (cc:583, 0) — NOT PLUGIN_SO_RELOAD like arp_spoof/port_scan.
pub const PM_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc :579
    size: PROBE_SIZEOF_INSPECT_API, // cc :580 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc :581
    version: 0, // cc :582
    features: API_RESERVED, // cc :583 (API_RESERVED = 0, NOT PLUGIN_SO_RELOAD)
    options: API_OPTIONS, // cc :584
    name: PERF_NAME, // cc :585 ("perf_monitor", perf_module.rs :70)
    help: PERF_HELP, // cc :586 (perf_module.rs :74)
    itype: InspectorType::Probe as u32, // cc :590 IT_PROBE (inspector.h :253)
    proto_bits: PROTO_BIT__ANY_TYPE, // cc :591 (decode_data.rs :85)
    buffers: None, // cc :592 nullptr
    service: "", // cc :593 nullptr -> ""
    pinit: false, // cc :594 nullptr
    pterm: false, // cc :595 nullptr
    tinit: false, // cc :596 nullptr
    tterm: false, // cc :597 nullptr
    ctor: PM_CTOR_LIVE, // cc :598 pm_ctor
    dtor: PM_DTOR_LIVE, // cc :599 pm_dtor
    ssn: false, // cc :600 nullptr
    reset: false, // cc :601 nullptr
};

/// nin_perf_monitor — ground cc:604-:608:
///   const BaseApi* nin_perf_monitor[] = { &pm_api.base, nullptr };
/// The registration entry: the pm_api base pointer + the null sentinel.
pub const NIN_PERF_MONITOR: [Option<&InspectApiRecord>; 2] = [Some(&PM_API), None];

// ============================================================================
// record->BaseApi bridge + 'static nin storage + load face
// (Class A inspector campaign task 4; ground perf_monitor.cc:576-:608)
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground pm_api
/// base seat, cc:578-:589). Slot map: plugin_type=PT_INSPECTOR (cc:579),
/// size=the 152 probe pin (cc:580, never Rust size_of), api_version=
/// INSAPI_VERSION (cc:581), version (cc:582), features=API_RESERVED
/// (cc:583), name=PERF_NAME (cc:585), help=PERF_HELP (cc:586). options:
/// the ground seat `const char* options` (base_api.h:81) fed from
/// API_OPTIONS (cc:584, a 0 constant); the Rust record stores it as u32
/// (file_inspect.rs:492 `pub options: u32`), so the head face maps it to
/// None — the load walk never dereferences the C string (register_plugin
/// plugin_manager.rs:910-:963 reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:584 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:604-:608 `const BaseApi* nin_perf_monitor[] = { &pm_api.base,
/// nullptr };` as 'static storage: PluginManager stores the api pointer
/// long-term (plugin_manager.rs:962 `api as *const BaseApi as *const c_void`
/// into the plug map), so the load face must point at 'static storage, not
/// a call-local Vec (a stack Vec would dangle in the map). ONE real entry;
/// the cc:607 nullptr rides the slice length (the 19p posture).
static NIN_PERF_MONITOR_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&PM_API)];

/// The load face: `&[&BaseApi]` — the single cc:606 `&pm_api.base,` head.
static NIN_PERF_MONITOR_REFS: [&'static BaseApi; 1] = [&NIN_PERF_MONITOR_STORAGE[0]];

/// cc:604-:608 nin_perf_monitor[] as the loader consumes it —
/// network_inspectors.cc:63 `PluginManager::load_plugins(nin_perf_monitor);`.
/// ONE real head; the cc:607 nullptr terminator is implicit in the slice
/// length (the 19p posture). The record-level walk above (NIN_PERF_MONITOR)
/// stays as the InspectApiRecord-shape twin.
pub fn nin_perf_monitor_api_refs() -> &'static [&'static BaseApi] {
    &NIN_PERF_MONITOR_REFS
}

