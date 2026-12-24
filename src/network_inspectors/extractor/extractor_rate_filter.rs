//! Port of snort3
//! `network_inspectors/extractor/extractor_rate_filter.h` (44 L /
//! 1440 B / md5 `c5bdb476dc3dff5004a44aeb3d1fce96`) +
//! `network_inspectors/extractor/extractor_rate_filter.cc` (373 L /
//! 11311 B / md5 `c8148d40c7d0110994e3d420ec07f4aa`) — the extractor
//! rate-filter seat. The h:18 author line rides verbatim:
//! `extractor_rate_filter.h author vhorbato@cisco.com` (the cc:18
//! sibling line `extractor_rate_filter.cc author vhorbato@cisco.com`
//! rides the same).
//!
//! FACES LANDED:
//! - config-structs unit: h:31-:35 `struct SamplingConfig` — the THREE
//!   NSDMI defaults (threshold 25 / rate 1000 / duration 600) ride
//!   `Default` (this file's original landing, preserved below).
//! - unit 8 (THIS): cc:38-:147 `namespace builtin` — the builtin rate
//!   filter body: cc:41-:43 the module statics, cc:45-:50
//!   `WeirdRateKey`, cc:52-:58 `WeirdRateEntry`, cc:60-:128
//!   `class RateFilterFlowData : public FlowData` (ctor cc:63,
//!   FLOW_DATA_SIZE_OF_EXTRA cc:65, should_log cc:67-:118,
//!   account_capacity_growth cc:121-:125, entries cc:127), cc:130-:140
//!   `get_rate_filter`, cc:142-:146 the free `should_log` (h:40-:41).
//!
//! DEFERRED SEAT (unit-8 brief §1 decision):
//! - cc:43 `static once_flag entries_limit_once;` + the cc:83-:87
//!   `call_once` LogMessage one-time warning = DOCUMENTED-DEFERRED
//!   seat: the port's log_message_stdout (src/log/messages.rs:373)
//!   requires a `&mut LogEngine` handle, the ground's LogMessage is a
//!   free function, and `should_log` has no LogEngine in scope — adding
//!   one would deviate from the ground signature
//!   `should_log(Flow&, u64, u32, u32, time_t, &SamplingConfig)`. The
//!   return-true cap behavior (cc:88) is ported IN FULL; only the
//!   warning EMISSION is deferred (a comment seat, NEVER a todo macro).
//!
//! DEVIATIONS (all structurally forced; house precedents cited):
//! - ground `time_t` rides `i64` (the house convention; no `pub type
//!   time_t` exists — flow_cache.rs:680 / flow_control.rs:1668
//!   precedent).
//! - cc:41 `static const unsigned flow_data_id = create_flow_data_id();`
//!   rides the OnceLock first-touch idiom (extractor_flow_data.rs:73-:81
//!   `get_data_id` precedent; survivor_flow_data.rs SFD_FLOW_DATA_ID
//!   precedent) — a plain fn would allocate a FRESH id per call and
//!   break the cc:132 stable-id lookup.
//! - cc:60 `: public FlowData` rides `#[repr(C)]` PREFIX EMBEDDING: the
//!   FlowData base is the FIRST field (offset 0), reproducing the C++
//!   base-at-offset-0 layout, so the cc:136 `set_flow_data(state)`
//!   cast `*mut RateFilterFlowData as *mut FlowData` is a SOUND prefix
//!   cast. The port's FlowData is a concrete struct (no trait objects;
//!   flow_data.rs:80-:86 no-virtual-dispatch house law).
//! - the store's add_mem/erase accounting calls FlowData::size_of()
//!   (the BASE size) statically — the RateFilterFlowData::size_of
//!   override face (cc:65) exists for parity + the twin pins, NOT for
//!   store dispatch (the flow_data.rs:80-:86 DEVIATION).
//! - cc:130 `get_rate_filter` is TU-static in the ground; the port is
//!   `pub` so the twin can ride the flow-isolation face (ground cc:358-:365
//!   calls it from the same TU).
//! - the cc:135 `new RateFilterFlowData` allocation rides
//!   `Box::into_raw` (leak): the port's FlowDataStore cannot delete raw
//!   pointers (flow_data.rs:179-:182, :228-:231 DEVIATIONs); the
//!   ground's `delete` rides the store's no-free posture.
//! - the ground class carries NO destructor and NO free_flow_data
//!   override (cc:60-:128 in full = ctor cc:63 + SIZE_OF_EXTRA cc:65 +
//!   should_log cc:67-:118 + account_capacity_growth cc:121-:125 +
//!   entries cc:127 ONLY); free rides Flow::free_flow_data_by_id
//!   (the ground-test cc:346 face).
//!
//! Ground test: the cc:150-:373 catch2 block (guarded
//! `#if defined(UNIT_TEST) && !defined(CATCH_TEST_BUILD)`) is NOT
//! production; the twin tests/extractor_rate_filter_parity_test.rs
//! re-derives its vectors (cc:154-:371) as behavioral pins. The config
//! twin tests/extractor_config_parity_test.rs rides the h identity +
//! the SamplingConfig defaults + the landing identity pin.

/// The C `struct SamplingConfig` (extractor_rate_filter.h :31-:35):
/// the sampling-rate face of the extractor rate filter. The three
/// NSDMI defaults (h :33-:35) ride `Default`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SamplingConfig {
    /// h :33 `uint32_t threshold = 25;`
    pub threshold: u32,
    /// h :34 `uint32_t rate = 1000;`
    pub rate: u32,
    /// h :35 `uint32_t duration = 600;`
    pub duration: u32,
}

impl Default for SamplingConfig {
    /// cc:31-:35 — the NSDMI defaults 25 / 1000 / 600.
    fn default() -> Self {
        SamplingConfig {
            threshold: 25,
            rate: 1000,
            duration: 600,
        }
    }
}

/// cc:38-:148 `namespace builtin` — the builtin rate-filter body.
/// h:40-:41 declares the free `builtin::should_log` face; the cc
/// carries the statics, the key/entry structs, the FlowData subclass,
/// and get_rate_filter.
pub mod builtin {
    use std::sync::OnceLock;

    use crate::flow::flow::Flow;
    use crate::flow::flow_data::FlowData;

    use super::SamplingConfig;

    // cc:41 `static const unsigned flow_data_id = FlowData::create_flow_data_id();`
    // — the C static-storage single allocation rides the house OnceLock
    // first-touch idiom (extractor_flow_data.rs:73-:81 `get_data_id`
    // precedent); the C `unsigned` rides `u32` (the house
    // create_flow_data_id width).
    static BUILTIN_FLOW_DATA_ID: OnceLock<u32> = OnceLock::new();

    /// cc:41 the data-id face: the ONE stable builtin rate-filter flow
    /// data id (the cc:132 lookup key).
    pub fn flow_data_id() -> u32 {
        *BUILTIN_FLOW_DATA_ID.get_or_init(crate::framework::survivor_flow_data::create_flow_data_id)
    }

    /// cc:42 `static constexpr size_t max_rate_entries = 512;`
    pub const MAX_RATE_ENTRIES: usize = 512;

    // cc:43 `static once_flag entries_limit_once;` + the cc:83-:87
    // call_once LogMessage one-time warning = DOCUMENTED-DEFERRED seat
    // (unit-8 brief §1; the module-doc DEFERRED SEAT block carries the
    // full LogEngine-in-scope rationale). NEVER a todo macro: the cap
    // behavior (return true) is ported in full inside should_log.

    /// cc:45-:50 `struct WeirdRateKey` — the per-event rate-filter key.
    /// The C `unsigned` gid/sid ride `u32`; the NSDMI-less key rides
    /// `Default` (value-init zero, cc:54 `WeirdRateKey key{ }`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct WeirdRateKey {
        /// cc:47 `uint64_t binding_id;`
        pub binding_id: u64,
        /// cc:48 `unsigned gid;`
        pub gid: u32,
        /// cc:49 `unsigned sid;`
        pub sid: u32,
    }

    /// cc:52-:58 `struct WeirdRateEntry` — the per-key sampling window.
    /// The ground NSDMI (threshold_count 0 / rate_count 0 /
    /// duration_start 0, cc:55-:57) ride `Default`; the ground
    /// `time_t duration_start` rides `i64` (house convention).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct WeirdRateEntry {
        /// cc:54 `WeirdRateKey key{ };`
        pub key: WeirdRateKey,
        /// cc:55 `uint32_t threshold_count = 0;`
        pub threshold_count: u32,
        /// cc:56 `uint32_t rate_count = 0;`
        pub rate_count: u32,
        /// cc:57 `time_t duration_start = 0;` (time_t -> i64)
        pub duration_start: i64,
    }

    /// cc:60-:128 `class RateFilterFlowData : public FlowData` — the
    /// per-flow rate-filter state. The C base rides `#[repr(C)]`
    /// PREFIX EMBEDDING (the `base` field is FIRST, offset 0), the
    /// C++ base-at-offset-0 layout, so the cc:136 set_flow_data cast
    /// is a sound prefix cast (module-doc DEVIATIONS). The ground
    /// class carries NO destructor and NO free_flow_data override
    /// (cc:60-:128 = ctor + SIZE_OF_EXTRA + should_log +
    /// account_capacity_growth + entries ONLY).
    #[repr(C)]
    pub struct RateFilterFlowData {
        /// cc:63 `: FlowData(builtin::flow_data_id)` — the base seat,
        /// FIRST field (offset 0) for the sound prefix cast.
        base: FlowData,
        /// cc:127 `vector<WeirdRateEntry> entries;`
        entries: Vec<WeirdRateEntry>,
    }

    impl RateFilterFlowData {
        /// cc:63 `RateFilterFlowData() : FlowData(builtin::flow_data_id) { }`
        /// — the base-init rides FlowData::new(flow_data_id())
        /// (flow_data.rs:32, pub-for-subclass per its DEVIATION note).
        pub fn new() -> Self {
            Self {
                base: FlowData::new(flow_data_id()),
                entries: Vec::new(),
            }
        }

        /// cc:65 `FLOW_DATA_SIZE_OF_EXTRA(RateFilterFlowData,
        /// entries.capacity() * sizeof(WeirdRateEntry))` (macro
        /// flow_data.h:87-:88: `size_t size_of() const override {
        /// return sizeof(C) + (EXTRA); }`). Precedent shape:
        /// extractor_flow_data.rs:96. DEVIATION (house law,
        /// flow_data.rs:80-:86): the store calls FlowData::size_of()
        /// statically — no virtual dispatch — so this override face is
        /// parity + twin-pin, NOT store dispatch.
        pub fn size_of(&self) -> usize {
            std::mem::size_of::<RateFilterFlowData>()
                + self.entries.capacity() * std::mem::size_of::<WeirdRateEntry>()
        }

        /// cc:67-:118 `bool should_log(uint64_t binding_id, unsigned gid,
        /// unsigned sid, time_t now, const SamplingConfig& config)` —
        /// the core sampling-window decision.
        pub fn should_log(
            &mut self,
            binding_id: u64,
            gid: u32,
            sid: u32,
            now: i64,
            config: &SamplingConfig,
        ) -> bool {
            // cc:70-:75 the `matches` lambda: entry.key.binding_id ==
            // binding_id and entry.key.gid == gid and entry.key.sid ==
            // sid — field-wise equality, equivalent to WeirdRateKey
            // equality (all three fields compared with ==).
            let key = WeirdRateKey {
                binding_id,
                gid,
                sid,
            };

            // cc:77 `auto entry = find_if(entries.begin(), entries.end(),
            // matches);` — index form (the borrow dance below needs the
            // position, not a held reference).
            let idx;
            match self.entries.iter().position(|e| e.key == key) {
                Some(i) => {
                    idx = i;
                    // cc:97-:103 `else if (config.duration and now >=
                    // entry->duration_start and now - entry->duration_start
                    // >= config.duration)` — the sampling window expired:
                    // re-arm the entry (duration_start = now, counts 0).
                    // The ground's `config.duration` truthiness is the
                    // `!= 0` leg; the i64-vs-u32 compare rides the C
                    // usual arithmetic conversions (duration -> i64).
                    if config.duration != 0 {
                        let duration_start = self.entries[i].duration_start;
                        if now >= duration_start
                            && now - duration_start >= config.duration as i64
                        {
                            let entry = &mut self.entries[i];
                            entry.duration_start = now; // cc:100
                            entry.threshold_count = 0; // cc:101
                            entry.rate_count = 0; // cc:102
                        }
                    }
                }
                None => {
                    // cc:81-:89 the per-flow entry cap: at the limit the
                    // untracked key is logged WITHOUT rate filtering
                    // (return true, no push).
                    if self.entries.len() >= MAX_RATE_ENTRIES {
                        // DOCUMENTED-DEFERRED SEAT (unit-8 brief §1):
                        // the ground wraps a one-time LogMessage in
                        // call_once(entries_limit_once, ...) at cc:83-:87:
                        //   "extractor: WEIRD rate filter reached the
                        //    per-flow entry limit; untracked event keys
                        //    will be logged without rate filtering\n"
                        // The port's log_message_stdout
                        // (src/log/messages.rs:373) requires a &mut
                        // LogEngine handle; the ground's LogMessage is a
                        // free function and should_log has no LogEngine
                        // in scope — adding one would deviate from the
                        // ground signature. The BEHAVIOR (return true at
                        // the cap) is ported in full; only the warning
                        // EMISSION is deferred. NOT a todo macro: the seat
                        // is this comment per the brief's §1 decision.
                        return true;
                    }

                    // cc:91-:95: capture the old capacity, push the new
                    // entry (cc:93 `entries.push_back({{binding_id, gid,
                    // sid}, 0, 0, now})` — duration_start = now at FIRST
                    // sighting), account the vec growth, re-target the
                    // pushed entry.
                    let old_capacity = self.entries.capacity();
                    self.entries.push(WeirdRateEntry {
                        key,
                        threshold_count: 0,
                        rate_count: 0,
                        duration_start: now,
                    });
                    self.account_capacity_growth(old_capacity);
                    idx = self.entries.len() - 1; // cc:95 `entry = prev(entries.end())`
                }
            }

            let entry = &mut self.entries[idx];

            // cc:105-:109 `if (entry->threshold_count < config.threshold)
            // { ++entry->threshold_count; return true; }` — below the
            // threshold, log every event (count up).
            if entry.threshold_count < config.threshold {
                entry.threshold_count += 1; // cc:107
                return true; // cc:108
            }

            // cc:111-:115 `if (++entry->rate_count == config.rate) {
            // entry->rate_count = 0; return true; }` — pre-increment,
            // compare, reset on match: every config.rate-th event after
            // the threshold window is logged.
            entry.rate_count += 1;
            if entry.rate_count == config.rate {
                entry.rate_count = 0; // cc:113
                return true; // cc:114
            }

            false // cc:117
        }

        /// cc:121-:125 private `void account_capacity_growth(size_t
        /// old_capacity)`: `if (owner_flow and entries.capacity() >
        /// old_capacity) owner_flow->add_mem((entries.capacity() -
        /// old_capacity) * sizeof(WeirdRateEntry));` — the vec growth
        /// pushes its delta onto the flow's mem accounting. The port's
        /// FlowData.owner_flow is a raw `*mut Flow` (flow_data.rs:25,
        /// pub), null-guarded per the house idiom (flow_data.rs:192-:197).
        fn account_capacity_growth(&mut self, old_capacity: usize) {
            let new_cap = self.entries.capacity();
            if !self.base.owner_flow.is_null() && new_cap > old_capacity {
                // SAFETY: owner_flow is the Flow self-pointer installed by
                // FlowDataStore::set (flow_data.cc:63 `fd->set_flow(owner_flow)`,
                // ported flow_data.rs:190-:197); the null arm is guarded
                // above. The deref + add_mem mirrors the house raw-pointer
                // idiom verbatim (flow_data.rs:192-:197, FlowDataStore::set).
                // No live overlapping &mut Flow spans the call: get_rate_filter
                // returned a raw pointer into the independent Box allocation,
                // and the caller's Flow borrow ended at that call (NLL).
                unsafe {
                    (*self.base.owner_flow).add_mem(
                        (new_cap - old_capacity) * std::mem::size_of::<WeirdRateEntry>(),
                    );
                }
            }
        }
    }

    impl Default for RateFilterFlowData {
        fn default() -> Self {
            Self::new()
        }
    }

    /// cc:130-:140 `static RateFilterFlowData& get_rate_filter(Flow& flow)`.
    /// DEVIATION: the ground is TU-static; the port is `pub` so the twin
    /// rides the flow-isolation face (ground cc:358-:365). The ground
    /// returns `RateFilterFlowData&`; the port returns the raw pointer
    /// (the free should_log below derefs it).
    pub fn get_rate_filter(flow: &mut Flow) -> *mut RateFilterFlowData {
        // cc:132 `auto* state = static_cast<RateFilterFlowData*>(
        // flow.get_flow_data(flow_data_id));`
        let mut state = flow.get_flow_data(flow_data_id()) as *mut RateFilterFlowData;
        if state.is_null() {
            // cc:135-:136 `state = new RateFilterFlowData;
            // flow.set_flow_data(state);` — Box::into_raw (the house leak
            // convention: the port's FlowDataStore cannot delete raw
            // pointers, flow_data.rs:179-:182 / :228-:231 DEVIATIONs).
            state = Box::into_raw(Box::new(RateFilterFlowData::new()));
            // cc:136 set_flow_data(state): the port's Flow::set_flow_data
            // takes a SINGLE *mut FlowData (flow.rs:743, ground flow.h:195-:199
            // single-arg form). The cast is SOUND: RateFilterFlowData is
            // #[repr(C)] with the FlowData base as its FIRST field
            // (offset 0) — the C++ base-at-offset-0 layout — so the prefix
            // pointer cast is the C-inheritance idiom, not an arbitrary
            // reinterpret. The store then sets owner_flow + add_mem
            // (base size_of) through the cast (flow_data.rs:190-:197).
            flow.set_flow_data(state as *mut FlowData);
        }
        state
    }

    /// cc:142-:146 `bool should_log(Flow& flow, uint64_t binding_id,
    /// unsigned gid, unsigned sid, time_t now, const SamplingConfig&
    /// config)` — h:40-:41 the declared face. The ground
    /// `time_t now` rides `i64` (house convention).
    pub fn should_log(
        flow: &mut Flow,
        binding_id: u64,
        gid: u32,
        sid: u32,
        now: i64,
        config: &SamplingConfig,
    ) -> bool {
        let rf = get_rate_filter(flow);
        // SAFETY: rf is non-null — get_rate_filter allocates on the null
        // arm (cc:133-:137) and returns the stored pointer otherwise.
        // The deref mirrors ground cc:145
        // `get_rate_filter(flow).should_log(binding_id, gid, sid, now, config)`.
        unsafe { (*rf).should_log(binding_id, gid, sid, now, config) }
    }
}
