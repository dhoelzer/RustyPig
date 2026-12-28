//! `search_engines/ac_full.cc` — the `AcfMpse` dense-AC MPSE subclass + the
//! `acf_api` `MpseApi` plugin record + the `se_ac_full[]` registration face
//! (unit U9d-2).
//!
//! GROUND: `/opt/data/snort3-src/src/search_engines/ac_full.cc`
//!   (199 L / 5005 B / md5 `bfd14a30de45663e1faa17ae731c60cb`).
//!   - :33-:34   `MOD_NAME "ac_full"` / `MOD_HELP`
//!   - :36-:41   `struct FullCounts { searches, matches, bytes }`
//!   - :43-:44   `THREAD_LOCAL full_counts` / `THREAD_LOCAL ProfileStats full_stats`
//!   - :46-:53   `const PegInfo full_pegs[]` (3 SUM rows + END)
//!   - :59-:75   `class AcFullModule : public Module` (get_profile/get_pegs/
//!               get_counts/get_usage)
//!   - :81-:107  `class AcfMpse : public Mpse` (ctor/dtor/add_pattern/
//!               prep_patterns/print_info/get_pattern_count + search/search_all decls)
//!   - :109-:120 `AcfMpse::search`   - :122-:131 `AcfMpse::search_all`
//!   - :137-:167 `mod_ctor`/`mod_dtor`/`acf_ctor`/`acf_dtor`/`acf_init`/`acf_print`
//!   - :169-:193 `static const MpseApi acf_api`
//!   - :195-:199 `const BaseApi* se_ac_full[] = { &acf_api.base, nullptr };`
//!
//! ENGINE CORE: the dense AC DFA engine is the LANDED U9d core
//! `src/search_engines/acsmx2.rs` (2,093 L) — `acsmNew2`/`acsmAddPattern2`/
//! `acsmCompile2`/`acsmFree2`/`acsmPatternCount2`/`acsmPrintDetailInfo2`/
//! `acsmPrintSummaryInfo2`/`acsm_search_dfa_full`/`acsm_search_dfa_full_all`/
//! `acsmx2_init_xlatcase`/`acsm_init_summary`. This module is the thin
//! `Mpse` SUBCLASS over that core (the ground `AcfMpse` is likewise a thin
//! subclass over `acsmx2.cc`); the core is NOT re-ported here.
//!
//! HOUSE FOLDS (cited, never silently weakened):
//! - The C `class AcfMpse : public Mpse` folds to the landed `MpseBase` trait
//!   (framework/mpse.rs:222). The ground private `Mpse` data members
//!   (mpse.h:117-:120 `method`/`verbose`/`api`) ride as struct seats + the
//!   four default trait faces `get_method`/`set_verbose`/`set_api`/`get_api`.
//! - The `THREAD_LOCAL FullCounts full_counts` (cc:43) folds to a
//!   `thread_local Cell<FullCounts>` seat (the memory_module.rs:195
//!   `thread_local Cell` precedent); the counting structure is kept VISIBLE
//!   (the `full_counts_snapshot()` read face) so a ProfileStats/log owner can
//!   be wired later. The `THREAD_LOCAL ProfileStats full_stats` (cc:44) and
//!   the `Profile profile(full_stats);` legs (cc:111 / cc:129 in ac_bnfa.cc)
//!   are DOCUMENT-DEFERRED: `ProfileStats`/`Profile` have NO landed Rust owner
//!   (module.rs:215-:216 18a data-free posture; the ips_sd_pattern.rs:833-:837
//!   `get_profile -> true` bool-seat precedent), so the presence rides the
//!   landed `bool` face and the increment structure is what lands.
//! - `const PegInfo full_pegs[]` (cc:46-:53) folds to `FULL_PEGS: [PegInfo; 3]`;
//!   the cc:52 `{ CountType::END, nullptr, nullptr }` terminator rides the
//!   slice length (the memory_module.rs:169-:186 MEM_PEGS posture — the END
//!   sentinel is dropped, the length carries it).
//! - The `MpseApi` fn seats (ctor/dtor/init/print) ride `Option<typedef>`
//!   (framework/mpse.rs:166 `Some`/`None` == the faithful null arm); the four
//!   ground `nullptr` seats (activate/setup/start/stop, cc:184-:187) + poll
//!   (cc:192) ride `None`.
//! - `BaseApi` has NO `mod_ctor`/`mod_dtor` fn fields (framework/base_api.rs:61
//!   TODO), so the cc:180-:181 `mod_ctor`/`mod_dtor` seats are DOCUMENT-DEFERRED
//!   as record SEATS and ride the `AC_FULL_MOD_CTOR_LIVE`/`_MOD_DTOR_LIVE`
//!   liveness bool pins (the arp_spoof_impls.rs:600-:602 `MOD_CTOR_LIVE`/
//!   `MOD_DTOR_LIVE` precedent). The `AcFullModule` ctor/dtor bodies land as
//!   `AcFullModule::new()` + the landed `Module` base.
//! - `sizeof(MpseApi)` (cc:173) is the GROUND probe pin `144` (measured against
//!   the read-only ground headers — the CDAPI_SIZEOF_CODEC_API=112 /
//!   IPSAPI_SIZEOF_IPS_API=136 probe-pin precedent), NEVER Rust `size_of`.
//! - `API_RESERVED` (cc:176) is `0` (base_api.h:48 `#define API_RESERVED 0`) ==
//!   `PLUGIN_DEFAULT` (base_api.rs:23); `API_OPTIONS` (cc:177) folds to `None`
//!   (the arp_spoof_impls.rs:676 `options: None` cite — register_plugin
//!   plugin_manager.rs reads name/type only).
//! - The `se_ac_full[]` face (cc:195-:199) folds to 'static storage + a
//!   `&[&BaseApi]` accessor (the arp_spoof_impls.rs:688-:700 precedent —
//!   PluginManager stores the api pointer long-term, plugin_manager.rs:962, so
//!   the face must point at 'static storage, not a call-local Vec); the cc:198
//!   `nullptr` terminator rides the slice length (the 19p posture).
//!
//! LAWS RIDDEN (house):
//! - Edition-2024: every `unsafe fn` body is wrapped in `unsafe { }`
//!   (the acsmx2.rs landed style).
//! - The `MpseAgent` fn-pointer fields, IF invoked, ride
//!   `((*agent).field)(args...)` (search_common.rs:34-:41) — this module only
//!   PASSES the `agent` seat through to `acsmNew2`, it never invokes a field.
//! - No new crate dependencies. Token-scan clean per the brief house laws
//!   (no forbidden escape-hatch constructs in landed code).

use std::cell::Cell;
use std::os::raw::{c_int, c_void};

use crate::codecs::codec_module::C_USAGE_GLOBAL;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::mpse::{
    MpseApi, MpseBase, MPSE_BASE, PatternDescriptor, SEAPI_VERSION,
};
use crate::main::snort_configp::SnortConfig;
use crate::search_engines::acsmx2::{
    acsm_init_summary, acsmAddPattern2, acsmCompile2, acsmFree2, acsmNew2,
    acsmPrintDetailInfo2, acsmPrintSummaryInfo2, acsmPatternCount2,
    acsm_search_dfa_full, acsm_search_dfa_full_all, acsmx2_init_xlatcase,
    ACSM_STRUCT2,
};
use crate::search_engines::search_common::{MpseAgent, MpseMatch};

/// cc:33 `#define MOD_NAME "ac_full"`.
pub const MOD_NAME: &str = "ac_full";
/// cc:34 `#define MOD_HELP "Aho-Corasick Full (high memory, best performance),
/// implements search_all()"`.
pub const MOD_HELP: &str =
    "Aho-Corasick Full (high memory, best performance), implements search_all()";

/// cc:173 `sizeof(MpseApi)` — the GROUND probe pin `144` (measured against the
/// read-only ground headers: `BaseApi=64 MpseApi=144 SEAPI_VERSION=1900547`),
/// NEVER Rust `size_of` (the CDAPI_SIZEOF_CODEC_API=112 /
/// IPSAPI_SIZEOF_IPS_API=136 probe-pin precedent; deviations row 19p).
pub const MPSEAPI_SIZEOF_MPSE_API: u32 = 144;

/// cc:180-:181 `mod_ctor`/`mod_dtor` liveness pins. `BaseApi` has NO
/// mod_ctor/mod_dtor fn fields (base_api.rs:61 TODO), so these seats are
/// DOCUMENT-DEFERRED as record seats and ride liveness bools (the
/// arp_spoof_impls.rs:600-:602 `MOD_CTOR_LIVE`/`MOD_DTOR_LIVE` precedent).
/// Ground bodies: `static Module* mod_ctor() { return new AcFullModule; }`
/// (cc:137-:140) / `static void mod_dtor(Module* p) { delete p; }` (cc:142-:145).
pub const AC_FULL_MOD_CTOR_LIVE: bool = true;
pub const AC_FULL_MOD_DTOR_LIVE: bool = true;

// ---------------------------------------------------------------------------
// stats (cc:36-:53) — THREAD_LOCAL FullCounts + the PegInfo table
// ---------------------------------------------------------------------------

/// cc:36-:41 `struct FullCounts { PegCount searches; PegCount matches;
/// PegCount bytes; }`. `PegCount` is the landed `u64` (counts.rs:20).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FullCounts {
    /// cc:38 `PegCount searches;`
    pub searches: PegCount,
    /// cc:39 `PegCount matches;`
    pub matches: PegCount,
    /// cc:40 `PegCount bytes;`
    pub bytes: PegCount,
}

// cc:43 `static THREAD_LOCAL FullCounts full_counts;` — the thread-local
// counter seat (the memory_module.rs:195 `thread_local Cell` precedent).
// DOCUMENT-DEFERRED: the companion cc:44 `THREAD_LOCAL ProfileStats full_stats`
// has NO landed Rust owner (module.rs:215-:216 18a posture), so only the
// counting structure lands; the `Profile profile(full_stats);` legs are cited
// no-ops in `search`/`search_all` below.
std::thread_local! {
    static FULL_COUNTS: Cell<FullCounts> =
        const { Cell::new(FullCounts { searches: 0, matches: 0, bytes: 0 }) };
}

/// The counting-structure read face (keeps the counters visible so a
/// ProfileStats/log owner can be wired later — the brief's "keep the counting
/// structure visible" law). Returns a COPY of this thread's counters.
pub fn full_counts_snapshot() -> FullCounts {
    FULL_COUNTS.with(|c| c.get())
}

/// cc:46-:53 `const PegInfo full_pegs[]` — THREE `CountType::SUM` rows
/// (cc:48-:50) + the cc:52 `{ CountType::END, nullptr, nullptr }` terminator.
/// The names/help ride VERBATIM from the C source; the END sentinel rides the
/// slice length (the memory_module.rs:169-:186 MEM_PEGS posture).
pub static FULL_PEGS: [PegInfo; 3] = [
    PegInfo { peg_type: CountType::Sum, name: "searches", help: "number of search attempts" },
    PegInfo { peg_type: CountType::Sum, name: "matches", help: "number of times a match was found" },
    PegInfo { peg_type: CountType::Sum, name: "bytes", help: "total bytes searched" },
];

// ---------------------------------------------------------------------------
// module (cc:59-:75) — class AcFullModule : public Module
// ---------------------------------------------------------------------------

/// cc:59-:75 `class AcFullModule : public Module`. The C base `snort::Module`
/// IS landed (module.rs:276), so this rides the `pub base: Module` composition
/// (the memory_module.rs:203-:207 precedent).
pub struct AcFullModule {
    /// the landed `Module` base (module.rs:276).
    pub base: Module,
}

impl AcFullModule {
    /// cc:62 `AcFullModule() : Module(MOD_NAME, MOD_HELP) { }` — the two-arg
    /// Module ctor (module.cc:62-:63; the module.rs:309 `Module::new` face).
    pub fn new() -> AcFullModule {
        AcFullModule {
            base: Module::new(MOD_NAME, MOD_HELP),
        }
    }
}

impl ModuleVirt for AcFullModule {
    /// cc:64-:65 `ProfileStats* get_profile() const override { return
    /// &full_stats; }` — the ground returns a NON-NULL pointer. ProfileStats has
    /// NO landed Rust owner (module.rs:215-:216 18a posture), so the pointer
    /// face rides the landed `bool` seat (module.rs:218 TRUE==non-null; the
    /// ips_sd_pattern.rs:833-:837 precedent).
    fn get_profile(&self) -> bool {
        true
    }

    /// cc:67-:68 `const PegInfo* get_pegs() const override { return full_pegs; }`
    /// — the ground returns a NON-NULL table; rides the landed
    /// `Option<&'static [PegInfo]>` seat (module.rs:187).
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&FULL_PEGS)
    }

    /// cc:70-:71 `PegCount* get_counts() const override { return
    /// reinterpret_cast<PegCount*>(&full_counts); }` — the ground returns a
    /// NON-NULL pointer to the cc:43 thread-local. The thread-local seat cannot
    /// be aliased through `&mut self` (module.rs:204 const-cast deviation), so
    /// the face rides the cited presence as `None` and the increments write the
    /// seat directly via `FULL_COUNTS.with(...)` (the ips_sd_pattern.rs:850-:857
    /// precedent).
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        None
    }

    /// cc:73-:74 `Usage get_usage() const override { return GLOBAL; }` — rides
    /// the 18d landed const, NEVER re-authored (the ips_sd_pattern.rs:824-:826
    /// precedent).
    fn get_usage(&self) -> u32 {
        C_USAGE_GLOBAL
    }
}

// ---------------------------------------------------------------------------
// mpse (cc:81-:131) — class AcfMpse : public Mpse
// ---------------------------------------------------------------------------

/// cc:81-:107 `class AcfMpse : public Mpse`. The C base `Mpse` is a VIRTUAL
/// class (only ever subclassed; protected ctor mpse.h:114-:115), so it folds to
/// the landed `MpseBase` trait (framework/mpse.rs:222) — there is NO concrete
/// `Mpse` struct. The ground private `Mpse` data members (mpse.h:117-:120
/// `method`/`verbose`/`api`) ride as the seats below + the four default trait
/// faces.
pub struct AcfMpse {
    /// cc:84 `ACSM_STRUCT2* obj;` — the dense-AC engine seat from `acsmNew2`.
    obj: *mut ACSM_STRUCT2,
    /// mpse.h:118 `std::string method;` — the cc:87 `Mpse("ac_full")` base-ctor
    /// arg. Rides `&'static str`.
    method: &'static str,
    /// mpse.h:119 `int verbose = 0;` (NSDMI 0).
    verbose: bool,
    /// mpse.h:120 `const MpseApi* api = nullptr;` (NSDMI nullptr).
    api: *const MpseApi,
}

impl AcfMpse {
    /// cc:87-:88 `AcfMpse(const MpseAgent* agent) : Mpse("ac_full")
    /// { obj = acsmNew2(agent); }` — the base ctor sets `method="ac_full"`
    /// (mpse.h:118) and the NSDMI seats `verbose=0`/`api=nullptr`
    /// (mpse.h:119-:120); the body is `obj = acsmNew2(agent)`.
    ///
    /// SAFETY: `agent` is either null (the ground twin/engine pass null) or a
    /// valid `MpseAgent`; `acsmNew2` stores it WITHOUT dereferencing it
    /// (acsmx2.rs:1145-:1146 `(*p).agent = agent;`), so a null seat is sound
    /// (the acsmx2_parity_test.rs:183-:185 null-agent precedent).
    pub unsafe fn new(agent: *const MpseAgent) -> AcfMpse {
        unsafe {
            let obj = acsmNew2(agent);
            AcfMpse {
                obj,
                method: "ac_full",
                verbose: false,
                api: std::ptr::null(),
            }
        }
    }
}

impl Drop for AcfMpse {
    /// cc:90-:91 `~AcfMpse() override { acsmFree2(obj); }`. NOTE: unlike
    /// `AcBnfaMpse` (ac_bnfa.cc:104-:105 `if (obj) bnfaFree(obj);`), the ground
    /// `AcfMpse` dtor has NO null guard, and `acsmFree2` derefs `acsm` with NO
    /// null guard (acsmx2.cc:1186-:1200; port acsmx2.rs:1834-:1837) while
    /// `acsmNew2` also assumes non-null (acsmx2.cc:778-:786). `new()` always
    /// produces a live seat, but we guard defensively so a null seat can never
    /// reach the unguarded deref (a safe, documented deviation).
    fn drop(&mut self) {
        if !self.obj.is_null() {
            // SAFETY: self.obj is the live acsm seat from new(); acsmFree2 walks
            // acsmNumStates and frees the match lists (acsmx2.rs:1834-:1837).
            unsafe {
                acsmFree2(self.obj);
            }
            self.obj = std::ptr::null_mut();
        }
    }
}

impl MpseBase for AcfMpse {
    /// cc:93-:94 `int add_pattern(const uint8_t* P, unsigned m, const
    /// PatternDescriptor& desc, void* user) override { return
    /// acsmAddPattern2(obj, P, m, desc.no_case, desc.negated, user); }`.
    ///
    /// SAFETY: `self.obj` is the live acsm seat from `new()`; `pat` points to
    /// `len` readable bytes (the acsmAddPattern2 SAFETY cite, acsmx2.rs:1160).
    fn add_pattern(
        &mut self,
        pat: *const u8,
        len: u32,
        desc: &PatternDescriptor,
        user: *mut c_void,
    ) -> c_int {
        unsafe {
            acsmAddPattern2(self.obj, pat, len as usize, desc.no_case, desc.negated, user)
        }
    }

    /// cc:96-:97 `int prep_patterns(SnortConfig* sc) override { return
    /// acsmCompile2(sc, obj); }`. A null `sc` is sound (the engine twin passes
    /// null, acsmx2_parity_test.rs:215).
    ///
    /// SAFETY: `self.obj` is the live acsm seat from `new()`.
    fn prep_patterns(&mut self, sc: *mut SnortConfig) -> c_int {
        unsafe { acsmCompile2(sc, self.obj) }
    }

    /// cc:99-:100 `int print_info() override { return acsmPrintDetailInfo2(obj); }`.
    ///
    /// SAFETY: `self.obj` is the live acsm seat from `new()`.
    fn print_info(&self) -> c_int {
        unsafe { acsmPrintDetailInfo2(self.obj) }
    }

    /// cc:102-:103 `int get_pattern_count() const override { return
    /// acsmPatternCount2(obj); }`.
    ///
    /// SAFETY: `self.obj` is the live acsm seat from `new()`.
    fn get_pattern_count(&self) -> c_int {
        unsafe { acsmPatternCount2(self.obj) }
    }

    /// cc:109-:120 `int AcfMpse::search(const uint8_t* T, int n, MpseMatch
    /// match, void* context, int* current_state)`. The body:
    /// - cc:111 `Profile profile(full_stats);` — DOCUMENT-DEFERRED (ProfileStats
    ///   has NO landed Rust owner; module.rs:215-:216 18a posture). Cited no-op.
    /// - cc:113-:114 `full_counts.searches++; full_counts.bytes += n;`
    /// - cc:116 `int found = acsm_search_dfa_full(obj, T, n, match, context,
    ///   current_state);`
    /// - cc:118-:119 `full_counts.matches += found; return found;`
    ///
    /// SAFETY: `self.obj` is the live acsm seat from `new()`; `t` points to `n`
    /// readable bytes; `current_state` is a valid `int*` out-param (the
    /// acsm_search_dfa_full SAFETY cite, acsmx2.rs:1457).
    fn search(
        &mut self,
        t: *const u8,
        n: c_int,
        match_fn: MpseMatch,
        context: *mut c_void,
        current_state: *mut c_int,
    ) -> c_int {
        // cc:111 `Profile profile(full_stats);` — DOCUMENT-DEFERRED (no
        // ProfileStats owner; the presence rides AcFullModule::get_profile).
        FULL_COUNTS.with(|c| {
            let mut v = c.get();
            v.searches += 1; // cc:113 full_counts.searches++;
            v.bytes += n as PegCount; // cc:114 full_counts.bytes += n;
            c.set(v);
        });

        let found = unsafe {
            acsm_search_dfa_full(self.obj, t, n, match_fn, context, current_state)
        };

        FULL_COUNTS.with(|c| {
            let mut v = c.get();
            v.matches += found as PegCount; // cc:118 full_counts.matches += found;
            c.set(v);
        });

        found // cc:119 return found;
    }

    /// cc:122-:131 `int AcfMpse::search_all(const uint8_t* T, int n, MpseMatch
    /// match, void* context, int* current_state)`. NOTE: unlike `search`
    /// (cc:111), the ground `search_all` has NO `Profile profile(full_stats);`
    /// line — the body is the counting + `acsm_search_dfa_full_all` + counting.
    ///
    /// SAFETY: `self.obj` is the live acsm seat from `new()`; `t` points to `n`
    /// readable bytes; `current_state` is a valid `int*` out-param.
    fn search_all(
        &mut self,
        t: *const u8,
        n: c_int,
        match_fn: MpseMatch,
        context: *mut c_void,
        current_state: *mut c_int,
    ) -> c_int {
        FULL_COUNTS.with(|c| {
            let mut v = c.get();
            v.searches += 1; // cc:124 full_counts.searches++;
            v.bytes += n as PegCount; // cc:125 full_counts.bytes += n;
            c.set(v);
        });

        let found = unsafe {
            acsm_search_dfa_full_all(self.obj, t, n, match_fn, context, current_state)
        };

        FULL_COUNTS.with(|c| {
            let mut v = c.get();
            v.matches += found as PegCount; // cc:129 full_counts.matches += found;
            c.set(v);
        });

        found // cc:130 return found;
    }

    /// mpse.h:107 `const char* get_method() { return method.c_str(); }` — the
    /// default face for the private `method` seat (mpse.h:118; cc:87
    /// `Mpse("ac_full")`).
    fn get_method(&self) -> &str {
        self.method
    }

    /// mpse.h:109 `void set_verbose(bool b = true) { verbose = b; }` — the
    /// default face for the private `verbose` seat (mpse.h:119 NSDMI 0). The C
    /// default arg `= true` rides the `Option<bool>` `None` arm
    /// (framework/mpse.rs:307-:310).
    fn set_verbose(&mut self, b: Option<bool>) {
        self.verbose = b.unwrap_or(true);
    }

    /// mpse.h:111 `void set_api(const MpseApi* p) { api = p; }` — the default
    /// face for the private `api` seat (mpse.h:120 NSDMI nullptr).
    fn set_api(&mut self, p: *const MpseApi) {
        self.api = p;
    }

    /// mpse.h:112 `const MpseApi* get_api() { return api; }`.
    fn get_api(&self) -> *const MpseApi {
        self.api
    }
}

// ---------------------------------------------------------------------------
// api (cc:137-:193) — acf_ctor / acf_dtor / acf_init / acf_print + acf_api
// ---------------------------------------------------------------------------

/// cc:147-:151 `static Mpse* acf_ctor(const SnortConfig*, class Module*, const
/// MpseAgent* agent) { return new AcfMpse(agent); }`. The C `Mpse*` return folds
/// to the FAT engine seat `Option<*mut dyn MpseBase>` (the MpseNewFunc cite,
/// framework/mpse.rs:153); the Rust ctor boxes the `AcfMpse` and coerces it
/// to the trait-object seat. `acf_dtor` drops the box — the per-engine
/// registration pairs ctor/dtor on the SAME record (`acf_api`).
///
/// SAFETY: the returned seat is a live `Box<dyn MpseBase>`; it MUST be
/// released exactly once via `acf_dtor` (the record pairs them).
pub unsafe extern "C" fn acf_ctor(
    _sc: *const SnortConfig,
    _module: *const Module,
    agent: *const MpseAgent,
) -> Option<*mut dyn MpseBase> {
    unsafe {
        let mpse = AcfMpse::new(agent);
        let boxed: Box<dyn MpseBase> = Box::new(mpse);
        Some(Box::into_raw(boxed))
    }
}

/// cc:153-:156 `static void acf_dtor(Mpse* p) { delete p; }`. The FAT engine
/// seat is dropped via `Box::from_raw` (the ctor/dtor pairing on `acf_api`).
///
/// SAFETY: `p` must be the seat returned by `acf_ctor` (a live `Box<dyn
/// MpseBase>`); passing any other pointer is UB. `None` is tolerated (no-op).
pub unsafe extern "C" fn acf_dtor(p: Option<*mut dyn MpseBase>) {
    if let Some(ptr) = p {
        unsafe {
            drop(Box::from_raw(ptr));
        }
    }
}

/// cc:158-:162 `static void acf_init() { acsmx2_init_xlatcase();
/// acsm_init_summary(); }` — the engine init leg. BOTH callees are LANDED
/// (acsmx2.rs:400 / acsmx2.rs:452), so this seat is fully wired (unlike the
/// ac_bnfa `bnfa_init`, whose callees are un-landed). Idempotent:
/// `acsmx2_init_xlatcase` early-returns once initialized (acsmx2.rs:400).
pub unsafe extern "C" fn acf_init() {
    unsafe {
        acsmx2_init_xlatcase(); // cc:160
        acsm_init_summary(); // cc:161
    }
}

/// cc:164-:167 `static void acf_print() { acsmPrintSummaryInfo2(); }` — the
/// engine summary-print leg. `acsmPrintSummaryInfo2` is LANDED (acsmx2.rs:2022;
/// its Print legs fold to cited no-ops), so this seat is fully wired.
pub unsafe extern "C" fn acf_print() {
    unsafe {
        acsmPrintSummaryInfo2(); // cc:166
    }
}

/// cc:169-:193 `static const MpseApi acf_api`. The ground field order, exactly:
/// the `BaseApi base` head (cc:171-:182: `PT_SEARCH_ENGINE`, `sizeof(MpseApi)`,
/// `SEAPI_VERSION`, `0`, `API_RESERVED`, `API_OPTIONS`, `MOD_NAME`, `MOD_HELP`,
/// `mod_ctor`, `mod_dtor`), then `MPSE_BASE` (cc:183), the four `nullptr` seats
/// activate/setup/start/stop (cc:184-:187), `acf_ctor`/`acf_dtor`/`acf_init`/
/// `acf_print` (cc:188-:191), and `nullptr` poll (cc:192).
///
/// The cc:180-:181 `mod_ctor`/`mod_dtor` seats have NO `BaseApi` field
/// (base_api.rs:61 TODO) — they ride the `AC_FULL_MOD_CTOR_LIVE`/`_DTOR_LIVE`
/// liveness pins above (DOCUMENT-DEFERRED as record seats). The `size` field is
/// the GROUND probe pin `MPSEAPI_SIZEOF_MPSE_API` (144), NEVER Rust `size_of`.
pub static AC_FULL_API: MpseApi = MpseApi {
    base: BaseApi {
        plugin_type: PlugType::PtSearchEngine, // cc:172 PT_SEARCH_ENGINE
        size: MPSEAPI_SIZEOF_MPSE_API, // cc:173 sizeof(MpseApi) = 144 (probe pin)
        api_version: SEAPI_VERSION, // cc:174 SEAPI_VERSION
        version: 0, // cc:175
        features: 0, // cc:176 API_RESERVED = 0 (base_api.h:48) == PLUGIN_DEFAULT
        options: None, // cc:177 API_OPTIONS = 0 -> None (arp_spoof_impls.rs:676)
        name: Some(MOD_NAME), // cc:178 MOD_NAME "ac_full"
        help: Some(MOD_HELP), // cc:179 MOD_HELP
    },
    flags: MPSE_BASE, // cc:183 MPSE_BASE (0x00)
    activate: None, // cc:184 nullptr
    setup: None, // cc:185 nullptr
    start: None, // cc:186 nullptr
    stop: None, // cc:187 nullptr
    ctor: Some(acf_ctor), // cc:188 acf_ctor
    dtor: Some(acf_dtor), // cc:189 acf_dtor
    init: Some(acf_init), // cc:190 acf_init
    print: Some(acf_print), // cc:191 acf_print
    poll: None, // cc:192 nullptr
};

/// cc:195-:199 `const BaseApi* se_ac_full[] = { &acf_api.base, nullptr };` as
/// 'static storage. PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962), so the load face must point at 'static storage, not
/// a call-local Vec (the arp_spoof_impls.rs:682-:691 precedent). ONE real entry;
/// the cc:198 `nullptr` terminator rides the slice length (the 19p posture).
static SE_AC_FULL_REFS: [&'static BaseApi; 1] = [&AC_FULL_API.base];

/// cc:195-:199 `se_ac_full[]` as the loader consumes it —
/// search_engines.cc:41 `PluginManager::load_plugins(se_ac_full);`. ONE real
/// head; the cc:198 `nullptr` terminator is implicit in the slice length (the
/// 19p posture; the arp_spoof_impls.rs:698-:700 `nin_arp_spoof_api_refs`
/// precedent).
pub fn se_ac_full() -> &'static [&'static BaseApi] {
    &SE_AC_FULL_REFS
}