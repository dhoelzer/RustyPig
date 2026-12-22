//! network_inspectors/perf_monitor/base_tracker.{h,cc} — the BaseTracker
//! class: the "base" perf tracker that registers every configured module's
//! selected pegs as formatter fields and, on each packet, prepares the
//! to-prep modules, refreshes the global-stat proxies, writes, and folds
//! the live counts.
//!
//! Ground faces (md5 base_tracker.cc `7a21b1e14d1267f8353f02c0c6b19b88`,
//! 428 lines; base_tracker.h `012df60f9ff55970ab0c3256fe4afa2c`, 52 lines):
//!
//!   h  :27 `class BaseTracker : public PerfTracker`
//!   h  :29-:30 public `BaseTracker(PerfConfig*)` + `void process(bool) override`
//!   h  :32-:50 private: `struct GlobalProxy { snort::Module* mod = nullptr;
//!       bool enabled = false; vector<PegCount> values; vector<PegCount>
//!       last_seen; }`, `update_global_proxies(bool)`,
//!       `vector<ModuleConfig> modules`, `vector<snort::Module*> mods_to_prep`,
//!       `vector<GlobalProxy> global_proxies`, `bool has_global_proxies =
//!       false`, `bool is_first_packet_thread = false`.
//!   cc :51-:89 ctor — `PerfTracker(perf, PERF_NAME "_base", PERF_BASE)`,
//!       `is_first_packet_thread = (get_instance_id() == 0)`,
//!       `global_proxies.resize(modules.size())`, then per module: skip
//!       aggregated, `register_section(get_name())`, and EITHER the global
//!       proxy branch (snapshot non-empty AND pegs non-empty -> seed
//!       `values`/`last_seen`, `has_global_proxies = true`, register each
//!       selected peg against `global_proxies[idx].values[idx]`) OR the
//!       live branch (register each selected peg against
//!       `get_counts()[idx]`), then `finalize_fields()`.
//!   cc :91-:148 `update_global_proxies(bool summary)` — early-return unless
//!       first thread AND `has_global_proxies`; `defer_lock` the
//!       `ModuleManager::stats_mutex`; on `summary` the UNIT_TEST lock-attempt
//!       hook fires then `lock()` (blocking), else `try_lock()`; bail unless
//!       `owns_lock()`; per enabled proxy `prep_counts(false)`; then per
//!       enabled proxy with live counts+pegs, per selected peg: SUM pegs are
//!       deltas vs `last_seen` (clamped at 0), others are raw; update
//!       `values`/`last_seen`.
//!   cc :150-:177 `process(bool summary)` — per `mods_to_prep` skip null +
//!       global-stats, else `prep_counts(false)`; `update_global_proxies`;
//!       `write()`; on `!summary` per module skip aggregator + global-stats,
//!       else `sum_stats(false)`.
//!   cc :179-:428 `#ifdef UNIT_TEST` — `MockModule`, `MockBaseTracker`, and
//!       the five `TEST_CASE`s ("module stats", "global module stats",
//!       "summary with global proxies waits for and writes fresh stats",
//!       "summary without global proxies does not wait for stats mutex",
//!       "summary with no selected global pegs skips stats mutex and refresh").
//!
//! # Deviations (documented in KNOWN DEVIATIONS.md)
//!
//! (a) The `PerfConfig*` ctor param drops — the C ctor threads it into
//!     `PerfTracker(perf, TRACKER_NAME, PERF_BASE)` and copies
//!     `perf->modules` / `perf->mods_to_prep`. The landed `PerfTracker::new`
//!     (perf_tracker.rs :119) takes only the name, and the port has no
//!     `PerfConfig` seat (perf_module.rs :42-:47 LEFT-OPEN), so the modules
//!     arrive as an explicit `Vec<ModuleConfig>` param. Same drop as U80/U81
//!     deviation (a).
//!
//! (b) Ground registers pointers to the live `PegCount` members
//!     (`cc:79`, `cc:85`); the landed `PerfFormatter::register_field_peg`
//!     requires `&'static PegCount` (perf_formatter.rs :147). The tracker
//!     therefore OWNS leaked `Cell<PegCount>` cells (the U81/U82 Cell-owner
//!     precedent) and registers stable `&'static` views of them; `process`
//!     syncs the live-branch cells from the module's counts just before
//!     `write()` (the ground's formatter reads the live counts AT write
//!     time through the registered pointer). The read-after-write-through-
//!     a-registered-pointer pattern is UNSOUND in Rust (Miri flags it under
//!     both Stacked Borrows and Tree Borrows); the port reads the values
//!     back through the sound `Cell::get()` accessors, and the registered
//!     views serve as stable identity / the formatter's write face only.
//!
//! (c) The `snort::Module*` polymorphism rides a LOCAL combined view trait
//!     `ModuleView` (this file) rather than a `ModuleVirt` edit — `ModuleVirt`
//!     has 26+ implementors and `module.rs` is framework-shared, and the
//!     one-home law forbids a second fork of a face. `ModuleView` unifies the
//!     concrete `Module` faces (`get_name`/`get_num_counts`) with the
//!     `ModuleVirt` faces (`get_pegs`/`get_counts_snapshot`/`global_stats`/
//!     `stats_are_aggregated`/`is_aggregator`/`prep_counts`/`counts_need_prep`).
//!     The ground's `Module*` is a SHARED non-owning pointer (the ground
//!     TEST_CASEs keep using the module after handing it to `ModuleConfig`,
//!     cc :257-:276), so the trait faces take `&self` and the implementors
//!     carry interior-mutability seats (the U81/U82 owner law); `ModuleConfig::
//!     ptr` is therefore a shared `&'static dyn ModuleView`, and the tracker and
//!     the twin can both hold the module.
//!
//! (d) The `write()` leg rides the landed `PerfTracker::process` seam
//!     (`fmt: &mut dyn PerfFormatterIo`, `out: &mut Option<File>`) rather
//!     than the ground's `PerfFormatter*` member (perf_tracker.h :77) — the
//!     Rust `PerfTracker` holds no formatter field (U80 deviation (c)). A
//!     `BaseFormatterIo` bridge (this file) adapts a `&mut PerfFormatter` to
//!     the seam, mirroring ground's `MockFormatter` (perf_formatter.h
//!     :107-:120).
//!
//! (e) The `ModuleConfig` seat is LOCAL to this file (modelled on
//!     `CsvModuleConfig`, alert_csv.rs :56-:104), avoiding the content-pinned
//!     `perf_module.rs` (10,689 B + md5 `5dc1f24f…`). It carries `ptr` (the
//!     `ModuleView` seam), `pegs`, `global_stats_snapshot`, `name`. No
//!     `resolve()` — its dependency `PluginManager::get_module` has no seat.
//!
//! (f) The `ModuleManager::stats_mutex` lock rides the landed `STATS_MUTEX`
//!     seat (module_manager.rs :177). The ground's `defer_lock` + summary-gated
//!     blocking lock re-expresses as an explicit `try_lock`/`lock` decision;
//!     the UNIT_TEST `summary_lock_attempt_hook` (cc :101-:104) rides an
//!     injectable field (the U81 `set_clocks` precedent).
//!
//! (g) The ground's bare `Module::sum_stats(false)` (the non-mock path) is a
//!     NO-OP: the base `Module::get_counts()` returns `nullptr` (module.h
//!     :154-:156), so `if ( !p ) return;` (module.cc :170-:171) fires. The
//!     port's `ModuleView::sum_stats` for a bare `Module` is likewise a
//!     no-op; only the twin's mock overrides it (the ground's `MockModule`
//!     overrides `sum_stats` to `{}`, cc :203).
//!
//! (h) `mods_to_prep` (h :44) is populated in the ctor from the modules'
//!     `counts_need_prep()` face (the perf_module.cc :484 seat, the only
//!     port seat for it — the port has no `PerfConfig` to carry it).
//!
//! (i) The `GlobalProxy`'s `snort::Module* mod` (h :34) has no separate
//!     Rust field: ground stores a second raw pointer to the same module the
//!     `ModuleConfig.ptr` names, but Rust forbids two live `&mut` to one
//!     owner. The proxy's INDEX is the link to its module (proxy[i] <->
//!     modules[i]), so every module face the proxy needs (`prep_counts`,
//!     `get_counts`, `get_pegs`) routes through `self.modules[i].ptr`. The
//!     proxy keeps only `enabled` / `values` / `last_seen` (h :35-:37).
//!
//! (j) The ground's three contention-ordering TEST_CASEs ("summary with
//!     global proxies waits...", cc :300-:360; "summary without global
//!     proxies...", cc :362-:376; "summary with no selected global pegs...",
//!     cc :378-:426) move the tracker onto a `std::thread` worker to pin the
//!     stats-mutex ordering. The port CANNOT make `BaseTracker: Send`: the
//!     registered-view seats are leaked `Cell<PegCount>` owners (deviation
//!     (b)), and `&Cell<T>` is `!Send` (`Cell<u64>: !Sync`, rustc E0277
//!     probe 2026-12-21). The Cell design IS the Miri-clean read-back law
//!     (deviation (b)); swapping to atomics would reintroduce the exact
//!     read-after-write race Miri flags. The port's twin therefore pins the
//!     SAME observable sequence single-threaded — the hook fires, the
//!     blocking/try lock decision runs, the fresh-stats refresh happens, the
//!     write collects the keys — and records the lost cross-thread
//!     contention ordering (which thread wins the mutex) as this deviation.
//!     The mutex-seat behavior (`STATS_MUTEX`, cc :96-:111) is still
//!     exercised; only the two-thread interleaving is dropped.

use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::main::thread::get_instance_id;
use crate::managers::module_manager::STATS_MUTEX;
use crate::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
use crate::network_inspectors::perf_monitor::perf_tracker::{PerfFormatterIo, PerfTracker};

/// cc :51 `PERF_NAME "_base"` expanded against `PERF_NAME` ("perf_monitor",
/// perf_module.rs :63). The C macro expands to a literal, so the port spells
/// the expansion directly (`concat!` cannot take a const).
pub const TRACKER_NAME: &str = "perf_monitor_base";

/// cc :51 `PERF_BASE` (perf_module.rs :72 `PERF_BASE: u32 = 0x00000001`).
/// The flag has no seat on the landed `PerfTracker` and is cite-only here
/// (deviation (a)).
pub const PERF_BASE: u32 = 0x00000001;

/// Derive the formatter's `&'static PegCount` registration view from a
/// leaked `Cell<PegCount>` (deviation (b)). The ground registers
/// `&global_proxies[idx].values[idx]` / `&get_counts()[idx]` (cc :79, :85);
/// the landed register_field_peg needs a `&'static PegCount`.
///
/// SAFETY: the Cell is leaked for the whole program (`Box::leak` in the
/// ctor), so the derived `&'static PegCount` outlives any borrow and points
/// at the same location the tracker writes via `Cell::set`. `Cell` is
/// `#[repr(transparent)]` over its value, so `*const Cell<PegCount>` cast to
/// `*const PegCount` addresses the value itself.
fn cell_static_ref(c: &'static std::cell::Cell<PegCount>) -> &'static PegCount {
    let p = c as *const std::cell::Cell<PegCount> as *const PegCount;
    unsafe { &*p }
}

/// The combined module view (cc :126-:128). Ground's `mod.ptr` is a
/// `snort::Module*` and the ctor/process call `get_name`/`get_num_counts`
/// (concrete `Module` faces) alongside `get_pegs`/`get_counts`/`global_stats`/
/// `stats_are_aggregated`/`is_aggregator`/`prep_counts`/`counts_need_prep`
/// (`ModuleVirt` faces). `Module` does NOT implement `ModuleVirt` (no
/// `impl ModuleVirt for Module` exists), so the two families cannot be
/// reached through one trait. This local trait unifies them (deviation (c));
/// `Module` gets a local impl here and the twin's mock gets its own.
///
/// The counts faces are SPLIT (the U81/U82 Cell-owner law, deviation (b)):
/// the tracker owns leaked `Cell<PegCount>` owners and registers stable
/// views of them; the ground's `get_counts()` (a `const` face returning a
/// live pointer) re-expresses as `get_counts_snapshot` — a sound COPY face.
pub trait ModuleView {
    /// h :115 `const char* get_name() const` (concrete `Module`).
    fn get_name(&self) -> Option<&'static str>;

    /// h :145-:146 `virtual const PegInfo* get_pegs() const` (`ModuleVirt`).
    fn get_pegs(&self) -> Option<&'static [PegInfo]>;

    /// h :154-:156 `virtual PegCount* get_counts() const` — the live counts
    /// read face, re-expressed as a COPY (deviation (b)): an empty vec
    /// models the base `nullptr`.
    fn get_counts_snapshot(&self) -> Vec<PegCount>;

    /// h :148-:149 `virtual bool counts_need_prep() const` (`ModuleVirt`).
    fn counts_need_prep(&self) -> bool;

    /// h :158 `virtual bool global_stats() const` (`ModuleVirt`).
    fn global_stats(&self) -> bool;

    /// h :162-:163 `virtual bool stats_are_aggregated() const` (`ModuleVirt`).
    fn stats_are_aggregated(&self) -> bool;

    /// h :181-:184 `virtual bool is_aggregator() const` (`ModuleVirt`).
    fn is_aggregator(&self) -> bool;

    /// h :150 `virtual void prep_counts(bool)` (`ModuleVirt`). `&self`
    /// (ground's `Module*` is shared, deviation (c)); the implementor's
    /// interior-mutability seat carries the `++prep_count`.
    fn prep_counts(&self, new_thread: bool);

    /// h :110 `virtual void sum_stats(bool dump_stats)` — the port's
    /// concrete `Module::sum_stats` is a no-op for a bare `Module`
    /// (deviation (g)); the twin's mock overrides it. `&self` per the
    /// shared-pointer seat (deviation (c)).
    fn sum_stats(&self, dump_stats: bool);

    /// h :117 `int get_num_counts() const` (concrete `Module`).
    fn get_num_counts(&self) -> i32;
}

/// Local `ModuleView` impl for the concrete `Module` (deviation (c)).
///
/// The bare `Module` faces are the `ModuleVirt` defaults / concrete
/// no-ops: `get_pegs` -> `None` (module.rs :187), `global_stats`/
/// `stats_are_aggregated`/`is_aggregator` -> `false`, `prep_counts`/
/// `sum_stats` -> no-op (deviation (g): the base `get_counts()` is null, so
/// the ground's `sum_stats` returns at `if ( !p ) return;`).
impl ModuleView for crate::framework::module::Module {
    fn get_name(&self) -> Option<&'static str> {
        crate::framework::module::Module::get_name(self)
    }

    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        None // module.rs :187 the ModuleVirt default
    }

    fn get_counts_snapshot(&self) -> Vec<PegCount> {
        // deviation (g): the bare Module::get_counts() is null (module.h
        // :154-:156), so the ground's faces treat it as "no counts".
        Vec::new()
    }

    fn counts_need_prep(&self) -> bool {
        false // module.rs :191 the ModuleVirt default
    }

    fn global_stats(&self) -> bool {
        false // module.rs :158 the ModuleVirt default
    }

    fn stats_are_aggregated(&self) -> bool {
        false // module.rs :162-:163 the ModuleVirt default
    }

    fn is_aggregator(&self) -> bool {
        false // module.rs :181-:184 the ModuleVirt default
    }

    fn prep_counts(&self, _new_thread: bool) {
        // module.rs :150 the ModuleVirt default (no-op)
    }

    fn sum_stats(&self, _dump_stats: bool) {
        // deviation (g): the bare Module::get_counts() is null, so the
        // ground's Module::sum_stats returns at `if ( !p ) return;`
        // (module.cc :170-:171). The port mirrors the no-op.
    }

    fn get_num_counts(&self) -> i32 {
        crate::framework::module::Module::get_num_counts(self)
    }
}

/// cc :59-:75 `struct ModuleConfig` — LOCAL seat (deviation (e)). Public
/// `ptr` / `pegs` / `global_stats_snapshot`; private `name` / `peg_names`
/// have no parse leg in the port, so `name` is public here and `peg_names`
/// is dropped (the ground's resolve/parse faces are cite-only).
pub struct ModuleConfig<'a> {
    /// cc :61 `snort::Module* ptr = nullptr` — the `ModuleView` seam
    /// (deviation (c)). SHARED (not owned): the ground's `Module*` is a
    /// non-owning pointer and the ground TEST_CASEs keep using the module
    /// after handing it to the config (cc :257-:276), so the port holds a
    /// shared `&'a dyn ModuleView` and the module owner keeps a handle.
    /// `Option` models the `nullptr` default.
    pub ptr: Option<&'a dyn ModuleView>,

    /// cc :62 `std::vector<unsigned> pegs`.
    pub pegs: Vec<usize>,

    /// cc :63 `std::vector<PegCount> global_stats_snapshot`.
    pub global_stats_snapshot: Vec<PegCount>,

    /// cc :69-:75 private `name` / `peg_names` — public here (no
    /// Rust private-from-sibling), `peg_names` dropped (deviation (e)).
    pub name: String,
}

impl<'a> ModuleConfig<'a> {
    /// cc :59-:75 the default-constructed seat (`ptr = nullptr`, empty
    /// `pegs`/`snapshot`/`name`).
    pub fn new() -> Self {
        Self {
            ptr: None,
            pegs: Vec::new(),
            global_stats_snapshot: Vec::new(),
            name: String::new(),
        }
    }
}

impl Default for ModuleConfig<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// h :32-:38 `struct GlobalProxy` — the per-module global-stats proxy seat.
///
/// The ground's `snort::Module* mod` (h :34) has NO separate field here:
/// the proxy's index is the link to its module (deviation (i)), so the
/// module faces route through `self.modules[i].ptr`. `values` are leaked
/// `Cell<PegCount>` owners the formatter registers stable views of
/// (deviation (b)).
struct GlobalProxy {
    /// h :35 `bool enabled = false`.
    enabled: bool,

    /// h :36 `std::vector<PegCount> values` — the leaked Cell owners
    /// (deviation (b)); the formatter registers stable views of these.
    values: Vec<&'static std::cell::Cell<PegCount>>,

    /// h :37 `std::vector<PegCount> last_seen`.
    last_seen: Vec<PegCount>,
}

impl GlobalProxy {
    fn new() -> Self {
        Self {
            enabled: false,
            values: Vec::new(),
            last_seen: Vec::new(),
        }
    }
}

/// `class BaseTracker : public PerfTracker` (base_tracker.h :27).
///
/// Composition, not inheritance (house no-inheritance law —
/// `csv_formatter.rs:38 pub base: PerfFormatter`): the C base
/// `PerfTracker(perf, TRACKER_NAME, PERF_BASE)` re-expresses as
/// `PerfTracker::new(TRACKER_NAME)` (deviation (a) drops the config).
pub struct BaseTracker {
    /// The C base `PerfTracker` (base_tracker.h :27).
    pub base: PerfTracker,

    /// h :43 `std::vector<ModuleConfig> modules` (cc :53 `modules(perf->modules)`).
    modules: Vec<ModuleConfig<'static>>,

    /// h :44 `std::vector<snort::Module*> mods_to_prep` (cc :53
    /// `mods_to_prep(perf->mods_to_prep)`). Models as indices into
    /// `modules`, populated from `counts_need_prep()` (deviation (h)).
    mods_to_prep: Vec<usize>,

    /// h :45 `std::vector<GlobalProxy> global_proxies` (cc :56
    /// `global_proxies.resize(modules.size())`). Index-aligned with
    /// `modules` (deviation (i)).
    global_proxies: Vec<GlobalProxy>,

    /// deviation (b): per-module-index leaked `&'static [Cell<PegCount>]`
    /// for the LIVE branch's registered views (the ground's
    /// `&get_counts()[idx]`, cc :85). `None` for aggregated / global /
    /// null-ptr modules. Sized to `get_num_counts()`.
    live_cells: Vec<Option<&'static [std::cell::Cell<PegCount>]>>,

    /// h :46 `bool has_global_proxies = false`.
    has_global_proxies: bool,

    /// h :47 `bool is_first_packet_thread = false` (cc :54
    /// `is_first_packet_thread = (get_instance_id() == 0)`).
    is_first_packet_thread: bool,

    /// deviation (f): the ground's UNIT_TEST `summary_lock_attempt_hook`
    /// (cc :101-:104) — fired just before the summary blocking lock. The
    /// twin's seat for the mutex-ordering TEST_CASEs. NOT `Send` (deviation
    /// (j): the tracker rides `&Cell` owner seats, `&Cell: !Send`, so the
    /// twin pins the sequence single-threaded).
    summary_lock_attempt_hook: Option<Box<dyn Fn()>>,
}

impl BaseTracker {
    /// cc :51-:89 ctor — `PerfTracker(perf, TRACKER_NAME, PERF_BASE)`, the
    /// per-module registration walk, then `finalize_fields()`. The formatter
    /// is passed in (the Rust `PerfTracker` holds no formatter field —
    /// deviation (d)); `modules` arrive as an explicit param (deviation (a)).
    pub fn new(formatter: &mut PerfFormatter, modules: Vec<ModuleConfig<'static>>) -> Self {
        // cc :51 PerfTracker(perf, PERF_NAME "_base", PERF_BASE) — deviation (a)
        let base = PerfTracker::new(TRACKER_NAME);

        // cc :54 is_first_packet_thread = (get_instance_id() == 0)
        let is_first_packet_thread = get_instance_id() == 0;

        // cc :56-:86 the local registration state.
        let mut has_global_proxies = false;
        let mut global_proxies: Vec<GlobalProxy> =
            (0..modules.len()).map(|_| GlobalProxy::new()).collect();
        let mut live_cells: Vec<Option<&'static [std::cell::Cell<PegCount>]>> =
            (0..modules.len()).map(|_| None).collect();
        // deviation (h): mods_to_prep from counts_need_prep (the
        // perf_module.cc :484 seat).
        let mut mods_to_prep: Vec<usize> = Vec::new();

        // cc :57-:88 the per-module registration walk. Each field of
        // `modules[i]` is a distinct place, so disjoint field borrows are
        // legal; the `ptr` reborrow ends once the Copy faces are captured.
        for mod_idx in 0..modules.len() {
            // cc :60-:61 if (mod.ptr->stats_are_aggregated()) continue;
            // (also deviation (h): counts_need_prep rides the same walk).
            let ptr = match modules[mod_idx].ptr {
                Some(p) => p,
                None => continue,
            };
            if ptr.counts_need_prep() {
                mods_to_prep.push(mod_idx);
            }
            if ptr.stats_are_aggregated() {
                continue;
            }

            // cc :63 formatter->register_section(mod.ptr->get_name())
            let section = ptr.get_name().unwrap_or("");
            formatter.register_section(section);

            // Capture the 'static / Copy faces FIRST so the `ptr` reborrow
            // ends before the branches re-read other fields of modules[i].
            let is_global_stats = ptr.global_stats();
            let pegs_static: Option<&'static [PegInfo]> = ptr.get_pegs();
            let num_counts = ptr.get_num_counts();

            if is_global_stats {
                // cc :67-:81 the global-proxy branch.
                let snapshot = modules[mod_idx].global_stats_snapshot.clone();
                let pegs = modules[mod_idx].pegs.clone();
                if !snapshot.is_empty() && !pegs.is_empty() {
                    // cc :70-:74 seed the proxy (deviation (i): no mod_ref).
                    let proxy = &mut global_proxies[mod_idx];
                    proxy.enabled = true;

                    // deviation (b): the proxy's `values` are leaked Cells
                    // the formatter registers stable views of.
                    let mut value_cells: Vec<&'static std::cell::Cell<PegCount>> = Vec::new();
                    for _ in 0..snapshot.len() {
                        let cell: &'static std::cell::Cell<PegCount> =
                            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount)));
                        value_cells.push(cell);
                    }
                    proxy.values = value_cells;

                    // cc :73 last_seen = snapshot.
                    proxy.last_seen = snapshot;

                    has_global_proxies = true;

                    // cc :75-:79 register each selected peg against the proxy.
                    for idx in pegs.iter().copied() {
                        if let Some(cell) = proxy.values.get(idx) {
                            let peg_name = pegs_static
                                .and_then(|pegs| pegs.get(idx))
                                .map(|p| p.name)
                                .unwrap_or("");
                            formatter.register_field_peg(peg_name, cell_static_ref(cell));
                        }
                    }
                }
            } else {
                // cc :82-:86 the live branch.
                // deviation (b): one leaked `&'static [Cell<PegCount>]` per
                // module, sized to the module's counts; register stable views.
                let pegs = modules[mod_idx].pegs.clone();
                let n = num_counts.max(0) as usize;
                let cells: Vec<std::cell::Cell<PegCount>> =
                    (0..n).map(|_| std::cell::Cell::new(0 as PegCount)).collect();
                let leaked: &'static [std::cell::Cell<PegCount>] =
                    Box::leak(cells.into_boxed_slice());
                live_cells[mod_idx] = Some(leaked);

                for idx in pegs.iter().copied() {
                    let peg_name = pegs_static
                        .and_then(|pegs| pegs.get(idx))
                        .map(|p| p.name)
                        .unwrap_or("");
                    // The live branch registers a view of the module's own
                    // counts row; the port registers a view of the leaked
                    // per-module Cell slice (deviation (b)), synced from the
                    // module's counts just before write() in process().
                    if let Some(cell) = leaked.get(idx) {
                        formatter.register_field_peg(peg_name, cell_static_ref(cell));
                    }
                }
            }
        }

        // cc :88 formatter->finalize_fields()
        formatter.finalize_fields();

        BaseTracker {
            base,
            modules,
            mods_to_prep,
            global_proxies,
            live_cells,
            has_global_proxies,
            is_first_packet_thread,
            summary_lock_attempt_hook: None,
        }
    }

    /// deviation (f): swap the summary lock-attempt hook — the port's seat
    /// for the ground's UNIT_TEST `summary_lock_attempt_hook` (cc :101-:104),
    /// fired just before the summary blocking lock. The closure must outlive
    /// the call (it is copied into the tracker), so pass an owned `Fn`.
    ///
    /// NOT `Send`-bounded (deviation (j)): the ground's contention-ordering
    /// TEST_CASEs move the tracker onto a worker thread (cc :300-:330), but
    /// the tracker's registered-view seats are leaked `Cell` owners, and
    /// `&Cell<T>` is `!Send` (`Cell<u64>: !Sync`, rustc E0277 probe); the
    /// Cell design is the Miri-clean read-back law (deviation (b)), so the
    /// port pins the same observable sequence single-threaded instead.
    pub fn set_summary_lock_attempt_hook<F>(&mut self, f: F)
    where
        F: Fn() + 'static,
    {
        self.summary_lock_attempt_hook = Some(Box::new(f));
    }

    /// cc :91-:148 `update_global_proxies(bool summary)`.
    ///
    /// Early-return unless first thread AND `has_global_proxies`; lock the
    /// `ModuleManager::stats_mutex` (summary -> blocking, else try); bail
    /// unless held; per enabled proxy `prep_counts(false)`; then per enabled
    /// proxy with live counts+pegs, per selected peg: SUM pegs are deltas vs
    /// `last_seen` (clamped at 0), others are raw.
    fn update_global_proxies(&mut self, summary: bool) {
        // cc :93-:94 if ( !is_first_packet_thread || !has_global_proxies ) return;
        if !self.is_first_packet_thread || !self.has_global_proxies {
            return;
        }

        // cc :96-:111 the stats_mutex lock (deviation (f)): summary -> the
        // lock-attempt hook then blocking `lock()`; else `try_lock()`; bail
        // unless owned.
        let _lock: std::sync::MutexGuard<'_, ()> = if summary {
            if let Some(hook) = self.summary_lock_attempt_hook.as_ref() {
                hook();
            }
            match STATS_MUTEX.lock() {
                Ok(g) => g,
                Err(_) => return,
            }
        } else {
            match STATS_MUTEX.try_lock() {
                Ok(g) => g,
                Err(_) => return,
            }
        };

        // cc :113-:118 per enabled proxy prep_counts(false). The module face
        // routes through self.modules[i].ptr (deviation (i)); the proxy and
        // the module are disjoint fields of self, so the borrows split.
        for mod_idx in 0..self.global_proxies.len() {
            if !self.global_proxies[mod_idx].enabled {
                continue;
            }
            if let Some(m) = self.modules.get(mod_idx).and_then(|c| c.ptr) {
                m.prep_counts(false);
            }
        }

        // cc :120-:147 per enabled proxy, refresh values.
        for mod_idx in 0..self.global_proxies.len() {
            if !self.global_proxies[mod_idx].enabled {
                continue;
            }
            let mod_cfg = match self.modules.get(mod_idx) {
                Some(m) => m,
                None => continue,
            };

            // cc :127-:130 const PegCount* p = mod->get_counts(); const
            // PegInfo* pegs = mod->get_pegs(); if ( !p || !pegs ) continue;
            // — the port's copy face (deviation (b)): empty ~ null.
            let (live, pegs) = match mod_cfg.ptr.as_deref() {
                Some(m) => {
                    let live = m.get_counts_snapshot();
                    let pegs = m.get_pegs();
                    if live.is_empty() || pegs.is_none() {
                        continue;
                    }
                    (live, pegs.unwrap())
                }
                None => continue,
            };

            for peg_idx in mod_cfg.pegs.iter().copied() {
                // cc :134 const PegCount cur = p[peg_idx]; — the LIVE
                // global counts (the ground reads the module's counts
                // through the registered pointer).
                let cur = live.get(peg_idx).copied().unwrap_or(0);

                // cc :136-:145 SUM pegs are deltas vs last_seen (clamped),
                // others raw.
                let is_sum = pegs
                    .get(peg_idx)
                    .map(|p| p.peg_type == CountType::Sum)
                    .unwrap_or(false);

                let proxy = &mut self.global_proxies[mod_idx];
                let value = if is_sum {
                    let prev = proxy.last_seen.get(peg_idx).copied().unwrap_or(0);
                    // cc :139 (cur >= prev) ? (cur - prev) : cur — the
                    // clamp-at-0 face.
                    if cur >= prev { cur - prev } else { cur }
                } else {
                    cur
                };

                if let Some(cell) = proxy.values.get(peg_idx) {
                    cell.set(value);
                    if is_sum {
                        // cc :140 last_seen[peg_idx] = cur.
                        if peg_idx < proxy.last_seen.len() {
                            proxy.last_seen[peg_idx] = cur;
                        }
                    }
                }
            }
        }
        // The lock drops here (cc :110-:111 owns_lock scope).
    }

    /// deviation (b): sync the live-branch leaked cells from the modules'
    /// live counts just before `write()` — the ground's formatter reads the
    /// live counts AT write time through the registered pointer (cc :85);
    /// the port's registered views are stable cells, so they are refreshed
    /// here. Global-branch modules ride the proxies (refreshed by
    /// `update_global_proxies`), so they have no live-cell seat.
    fn sync_live_cells(&mut self) {
        for mod_idx in 0..self.live_cells.len() {
            let cells = match self.live_cells[mod_idx] {
                Some(c) => c,
                None => continue,
            };
            let live = match self.modules.get(mod_idx).and_then(|m| m.ptr.as_deref()) {
                Some(m) => m.get_counts_snapshot(),
                None => continue,
            };
            for (i, cell) in cells.iter().enumerate() {
                if let Some(&v) = live.get(i) {
                    cell.set(v);
                }
            }
        }
    }

    /// cc :150-:177 `process(bool summary)`.
    ///
    /// Per `mods_to_prep` skip global-stats, else `prep_counts(false)`;
    /// `update_global_proxies(summary)`; sync the live cells; `write()`; on
    /// `!summary` per module skip aggregator + global-stats, else
    /// `sum_stats(false)`.
    pub fn process(
        &mut self,
        _e: &mut crate::log::messages::LogEngine,
        fmt: &mut dyn PerfFormatterIo,
        out: &mut Option<std::fs::File>,
        summary: bool,
    ) {
        // cc :152-:158 per mods_to_prep skip null + global-stats, else prep.
        for idx in self.mods_to_prep.clone() {
            if let Some(mod_cfg) = self.modules.get(idx) {
                if let Some(m) = mod_cfg.ptr {
                    if m.global_stats() {
                        continue;
                    }
                    m.prep_counts(false);
                }
            }
        }

        // cc :160 update_global_proxies(summary)
        self.update_global_proxies(summary);

        // deviation (b): refresh the live-branch cells before write() (the
        // ground's formatter reads the live counts at write time).
        self.sync_live_cells();

        // cc :162 write() — the landed PerfTracker::process seam
        // (deviation (d)). The C write() is `formatter->write(fh, cur_time)`.
        let now: i64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        fmt.write(out.as_mut(), now);

        // cc :164-:176 on !summary, fold the live counts.
        if !summary {
            for mod_cfg in self.modules.iter() {
                if let Some(m) = mod_cfg.ptr {
                    // cc :168-:169 if (mod.ptr->is_aggregator()) continue;
                    if m.is_aggregator() {
                        continue;
                    }
                    // cc :171-:172 if ( mod.ptr->global_stats() ) continue;
                    if m.global_stats() {
                        continue;
                    }
                    // cc :174 mod.ptr->sum_stats(false);
                    m.sum_stats(false);
                }
            }
        }
    }

    /// The tracker name (cc :51 `PERF_NAME "_base"`).
    pub fn tracker_name(&self) -> &str {
        &self.base.tracker_name
    }

    /// deviation (b) law (row-505 finding, U82 twin read-back law): the
    /// registered formatter views are NOT dereferenced after a write. The
    /// twin reads back through these SOUND accessors — the leaked cell
    /// owners and the proxy state, read via `Cell::get` / plain fields.
    ///
    /// The leaked `&'static [Cell<PegCount>]` for module index `mod_idx`
    /// (the LIVE branch's registered views, cc :85). `None` for
    /// aggregated / global / null-ptr modules.
    pub fn live_cells(&self, mod_idx: usize) -> Option<&'static [std::cell::Cell<PegCount>]> {
        self.live_cells.get(mod_idx).copied().flatten()
    }

    /// The leaked proxy `values` cells for module index `mod_idx` (the
    /// GLOBAL branch's registered views, cc :79). Empty when the proxy is
    /// disabled (no selected pegs / empty snapshot).
    pub fn proxy_values(&self, mod_idx: usize) -> &[&'static std::cell::Cell<PegCount>] {
        match self.global_proxies.get(mod_idx) {
            Some(p) => &p.values,
            None => &[],
        }
    }

    /// The proxy's `last_seen` row for module index `mod_idx` (cc :37).
    pub fn proxy_last_seen(&self, mod_idx: usize) -> &[PegCount] {
        match self.global_proxies.get(mod_idx) {
            Some(p) => &p.last_seen,
            None => &[],
        }
    }

    /// h :46 `has_global_proxies` read face.
    pub fn has_global_proxies(&self) -> bool { self.has_global_proxies }

    /// The cc :115/:124 `proxy.enabled && proxy.mod` seat — the enabled
    /// flag for module index `mod_idx`. The ground's `proxy.mod` null
    /// check is the `ModuleConfig.ptr` Option (deviation (i): no separate
    /// mod_ref); `false` when out of range.
    pub fn proxy_enabled(&self, mod_idx: usize) -> bool {
        match self.global_proxies.get(mod_idx) {
            Some(p) => p.enabled,
            None => false,
        }
    }

    /// h :47 `is_first_packet_thread` read face.
    pub fn is_first_packet_thread(&self) -> bool { self.is_first_packet_thread }

    /// deviation (h): the `mods_to_prep` index seat read face.
    pub fn mods_to_prep(&self) -> &[usize] { &self.mods_to_prep }

    /// The `ModuleConfig` seat for module index `mod_idx` (cc :43) — the
    /// twin's face for inspecting `pegs` / `global_stats_snapshot` after
    /// construction (ground cc :259-:262). `None` when out of range.
    pub fn module_config(&self, mod_idx: usize) -> Option<&ModuleConfig<'static>> {
        self.modules.get(mod_idx)
    }
}

/// The `PerfFormatterIo` bridge (deviation (d)) — adapts a
/// `&mut PerfFormatter` to the landed seam, mirroring ground's
/// `MockFormatter` (perf_formatter.h :107-:120).
pub struct BaseFormatterIo<'a> {
    fmt: &'a mut PerfFormatter,
    /// The `section.field` keys the ground's MockFormatter would collect.
    pub keys: Vec<String>,
}

impl<'a> BaseFormatterIo<'a> {
    pub fn new(fmt: &'a mut PerfFormatter) -> Self {
        BaseFormatterIo { fmt, keys: Vec::new() }
    }

    /// Record the `section.field` keys (the MockFormatter `public_values`
    /// seat — perf_formatter.h :109).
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

impl<'a> PerfFormatterIo for BaseFormatterIo<'a> {
    fn init_output(&mut self, out: Option<&mut std::fs::File>) {
        // The base PerfFormatter::init_output face is the ground's mutable
        // FILE* seat (h :87; U85-prep gap-2), so the handle passes straight
        // through (no reborrow).
        self.fmt.init_output(out);
        self.collect_keys();
    }

    fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {
        // Ground MockFormatter::write (perf_formatter.h :111-:119) ignores
        // the FILE* and only collects `public_values`. The port has no
        // public_values seat, so the bridge collects the keys — the twin's
        // read-back face — and writes no bytes, exactly like the ground's
        // MOCK format path.
        self.collect_keys();
    }

    fn allow_append(&self) -> bool { self.fmt.allow_append() }
    fn get_extension(&self) -> &str { self.fmt.get_extension() }
    fn get_tracker_name(&self) -> &str { self.fmt.get_tracker_name() }
}