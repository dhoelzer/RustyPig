//! `search_engines/ac_bnfa.cc` — the `AcBnfaMpse` binary-NFA MPSE subclass +
//! the `bnfa_api` `MpseApi` plugin record + the `se_ac_bnfa[]` registration
//! face (unit U9d-2).
//!
//! GROUND: `/opt/data/snort3-src/src/search_engines/ac_bnfa.cc`
//!   (207 L / 5040 B / md5 `af00efa4df445021ee9c0499d4e92a2f`).
//!   - :42-:43   `MOD_NAME "ac_bnfa"` / `MOD_HELP`
//!   - :45-:50   `struct BnfaCounts { searches, matches, bytes }`
//!   - :52-:53   `THREAD_LOCAL bnfa_counts` / `THREAD_LOCAL ProfileStats bnfa_stats`
//!   - :55-:62   `const PegInfo bnfa_pegs[]` (3 SUM rows + END)
//!   - :68-:84   `class AcBnfaModule : public Module` (get_profile/get_pegs/
//!               get_counts/get_usage)
//!   - :90-:125  `class AcBnfaMpse : public Mpse` (ctor/dtor/add_pattern/
//!               prep_patterns/get_pattern_count/print_info + search decl;
//!               NO search_all override — cc:124 `//  FIXIT-L Implement
//!               search_all method for AC_BNFA.`)
//!   - :127-:139 `AcBnfaMpse::search`
//!   - :145-:175 `mod_ctor`/`mod_dtor`/`bnfa_ctor`/`bnfa_dtor`/`bnfa_init`/`bnfa_print`
//!   - :177-:201 `static const MpseApi bnfa_api`
//!   - :203-:207 `const BaseApi* se_ac_bnfa[] = { &bnfa_api.base, nullptr };`
//!
//! ENGINE: the BNFA engine is the LANDED STUB `src/search_engines/bnfa_search.rs`
//!   (14 L — a `pub struct BnfaSearch { // Stub }` with ZERO `bnfa_*` fns).
//!   Per the U9d-2 brief ("If it depends on a BnfaSearch face that is still a
//!   stub ... implement the class + its MpseBase wiring and DOCUMENT-DEFER the
//!   stub-backed internals with an explicit cite — do NOT port bnfa_search
//!   itself in this unit"), this module lands the `AcBnfaMpse` class and its
//!   full `MpseBase` wiring, and DOCUMENT-DEFERS every `bnfa_*` engine call
//!   with its exact ground cite. The stub `BnfaSearch` seat (bnfa_search.rs:12)
//!   is the forward-integration point for a future `bnfa_search` unit.
//!
//! DOCUMENT-DEFERRED LEGS (exact ground cites):
//! - ctor `bnfaNew(agent)` — ground ac_bnfa.cc:98 / bnfa_search.cc:1189
//!   (`bnfa_struct_t* bnfaNew(const MpseAgent*)`). Defers to null: the ground
//!   `BNFA_MALLOC` can return null on OOM (bnfa_search.cc:1192-:1194), and the
//!   cc:99 `if (obj) obj->bnfaMethod = 1;` guard is preserved verbatim.
//! - dtor `bnfaFree(obj)` — ground ac_bnfa.cc:104-:105 / bnfa_search.cc:1211.
//!   The ground `if (obj)` null guard rides verbatim.
//! - add_pattern `bnfaAddPattern(obj,P,m,...)` — ground ac_bnfa.cc:109 /
//!   bnfa_search.cc:1279-:1313 (returns 0 success / -1 OOM, cc:1292/:1298/:1313).
//!   Defers to 0 == the ground's success return.
//! - prep_patterns `bnfaCompile(sc,obj)` — ground ac_bnfa.cc:112 /
//!   bnfa_search.cc:1448-:1458 (returns rval / 0). Defers to 0 == success.
//! - search `_bnfa_search_csparse_nfa(obj,T,n,match,ctx,0,&state)` — ground
//!   ac_bnfa.cc:134-:135 / bnfa_search.cc:1571 (returns `unsigned` nfound).
//!   Defers to 0 == the ground's no-match return.
//! - get_pattern_count `bnfaPatternCount(obj)` — ground ac_bnfa.cc:115 /
//!   bnfa_search.cc:1633-:1636 (returns `p->bnfaPatternCnt`). Defers to 0.
//! - print_info `bnfaPrintInfo(obj)` — ground ac_bnfa.cc:119 /
//!   bnfa_search.cc:1676 (void; cc:120 `return 0`). Defers to the cc:120 0.
//! - bnfa_init `bnfa_init_xlatcase()` + `bnfaInitSummary()` — ground
//!   ac_bnfa.cc:168-:169 / bnfa_search.cc:172 / :1686 (both void). Defers to
//!   cited no-ops.
//! - bnfa_print `bnfaPrintSummary()` — ground ac_bnfa.cc:174 /
//!   bnfa_search.cc:1681 (void). Defers to a cited no-op.
//! - The cc:44 `THREAD_LOCAL ProfileStats bnfa_stats` + the cc:129
//!   `Profile profile(bnfa_stats);` leg have NO landed Rust owner
//!   (module.rs:215-:216 18a posture), so the presence rides the landed bool
//!   face and the increment structure is what lands (the ac_full.rs fold).
//!
//! HOUSE FOLDS (cited, never silently weakened):
//! - The C `class AcBnfaMpse : public Mpse` folds to the landed `MpseBase` trait
//!   (framework/mpse.rs:222). The ground private `Mpse` data members
//!   (mpse.h:117-:120 `method`/`verbose`/`api`) ride as struct seats + the
//!   four default trait faces `get_method`/`set_verbose`/`set_api`/`get_api`.
//! - `search_all` is NOT overridden (cc:124 FIXIT-L comment) — the ground
//!   inherits the `Mpse` base default (mpse.h:89-:90, body mpse.cc:48-:53
//!   delegates to `search`), which is exactly the landed `MpseBase::search_all`
//!   default (framework/mpse.rs:251-:260). So `AcBnfaMpse` inherits it too.
//! - The `THREAD_LOCAL BnfaCounts bnfa_counts` (cc:52) folds to a
//!   `thread_local Cell<BnfaCounts>` seat (the memory_module.rs:195 precedent);
//!   the counting structure is kept VISIBLE (the `bnfa_counts_snapshot()` read
//!   face) so a ProfileStats/log owner can be wired later.
//! - `const PegInfo bnfa_pegs[]` (cc:55-:62) folds to `BNFA_PEGS: [PegInfo; 3]`;
//!   the cc:61 `{ CountType::END, nullptr, nullptr }` terminator rides the
//!   slice length (the memory_module.rs:169-:186 MEM_PEGS posture).
//! - The `MpseApi` fn seats (ctor/dtor/init/print) ride `Option<typedef>`
//!   (framework/mpse.rs:166 `Some`/`None` == the faithful null arm); the four
//!   ground `nullptr` seats (activate/setup/start/stop, cc:192-:195) + poll
//!   (cc:200) ride `None`.
//! - `BaseApi` has NO `mod_ctor`/`mod_dtor` fn fields (framework/base_api.rs:61
//!   TODO), so the cc:188-:189 `mod_ctor`/`mod_dtor` seats are DOCUMENT-DEFERRED
//!   as record SEATS and ride the `AC_BNFA_MOD_CTOR_LIVE`/`_MOD_DTOR_LIVE`
//!   liveness bool pins (the arp_spoof_impls.rs:600-:602 precedent).
//! - `sizeof(MpseApi)` (cc:181) is the GROUND probe pin `144` (measured against
//!   the read-only ground headers — the CDAPI_SIZEOF_CODEC_API=112 /
//!   IPSAPI_SIZEOF_IPS_API=136 probe-pin precedent), NEVER Rust `size_of`.
//! - `API_RESERVED` (cc:184) is `0` (base_api.h:48 `#define API_RESERVED 0`) ==
//!   `PLUGIN_DEFAULT` (base_api.rs:23); `API_OPTIONS` (cc:185) folds to `None`
//!   (the arp_spoof_impls.rs:676 `options: None` cite).
//! - The `se_ac_bnfa[]` face (cc:203-:207) folds to 'static storage + a
//!   `&[&BaseApi]` accessor (the arp_spoof_impls.rs:688-:700 precedent —
//!   PluginManager stores the api pointer long-term, plugin_manager.rs:962);
//!   the cc:206 `nullptr` terminator rides the slice length (the 19p posture).
//!
//! LAWS RIDDEN (house):
//! - Edition-2024: every `unsafe fn` body is wrapped in `unsafe { }`
//!   (the acsmx2.rs landed style).
//! - The `MpseAgent` fn-pointer fields, IF invoked, ride
//!   `((*agent).field)(args...)` (search_common.rs:34-:41) — this module only
//!   PASSES the `agent` seat through to the deferred `bnfaNew`, it never
//!   invokes a field.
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
use crate::search_engines::bnfa_search::BnfaSearch;
use crate::search_engines::search_common::{MpseAgent, MpseMatch};

/// cc:42 `#define MOD_NAME "ac_bnfa"`.
pub const MOD_NAME: &str = "ac_bnfa";
/// cc:43 `#define MOD_HELP "Aho-Corasick Binary NFA (low memory, low
/// performance) MPSE"`.
pub const MOD_HELP: &str =
    "Aho-Corasick Binary NFA (low memory, low performance) MPSE";

/// cc:181 `sizeof(MpseApi)` — the GROUND probe pin `144` (measured against the
/// read-only ground headers: `BaseApi=64 MpseApi=144 SEAPI_VERSION=1900547`),
/// NEVER Rust `size_of` (the CDAPI_SIZEOF_CODEC_API=112 /
/// IPSAPI_SIZEOF_IPS_API=136 probe-pin precedent; deviations row 19p).
pub const MPSEAPI_SIZEOF_MPSE_API: u32 = 144;

/// cc:188-:189 `mod_ctor`/`mod_dtor` liveness pins. `BaseApi` has NO
/// mod_ctor/mod_dtor fn fields (base_api.rs:61 TODO), so these seats are
/// DOCUMENT-DEFERRED as record seats and ride liveness bools (the
/// arp_spoof_impls.rs:600-:602 precedent). Ground bodies: `static Module*
/// mod_ctor() { return new AcBnfaModule; }` (cc:145-:148) / `static void
/// mod_dtor(Module* p) { delete p; }` (cc:150-:153).
pub const AC_BNFA_MOD_CTOR_LIVE: bool = true;
pub const AC_BNFA_MOD_DTOR_LIVE: bool = true;

// ---------------------------------------------------------------------------
// stats (cc:45-:62) — THREAD_LOCAL BnfaCounts + the PegInfo table
// ---------------------------------------------------------------------------

/// cc:45-:50 `struct BnfaCounts { PegCount searches; PegCount matches;
/// PegCount bytes; }`. `PegCount` is the landed `u64` (counts.rs:20).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BnfaCounts {
    /// cc:47 `PegCount searches;`
    pub searches: PegCount,
    /// cc:48 `PegCount matches;`
    pub matches: PegCount,
    /// cc:49 `PegCount bytes;`
    pub bytes: PegCount,
}

// cc:52 `static THREAD_LOCAL BnfaCounts bnfa_counts;` — the thread-local
// counter seat (the memory_module.rs:195 `thread_local Cell` precedent).
// DOCUMENT-DEFERRED: the companion cc:53 `THREAD_LOCAL ProfileStats bnfa_stats`
// has NO landed Rust owner (module.rs:215-:216 18a posture), so only the
// counting structure lands; the cc:129 `Profile profile(bnfa_stats);` leg is
// a cited no-op in `search` below.
std::thread_local! {
    static BNFA_COUNTS: Cell<BnfaCounts> =
        const { Cell::new(BnfaCounts { searches: 0, matches: 0, bytes: 0 }) };
}

/// The counting-structure read face (keeps the counters visible so a
/// ProfileStats/log owner can be wired later — the brief's "keep the counting
/// structure visible" law). Returns a COPY of this thread's counters.
pub fn bnfa_counts_snapshot() -> BnfaCounts {
    BNFA_COUNTS.with(|c| c.get())
}

/// cc:55-:62 `const PegInfo bnfa_pegs[]` — THREE `CountType::SUM` rows
/// (cc:57-:59) + the cc:61 `{ CountType::END, nullptr, nullptr }` terminator.
/// The names/help ride VERBATIM from the C source; the END sentinel rides the
/// slice length (the memory_module.rs:169-:186 MEM_PEGS posture).
pub static BNFA_PEGS: [PegInfo; 3] = [
    PegInfo { peg_type: CountType::Sum, name: "searches", help: "number of search attempts" },
    PegInfo { peg_type: CountType::Sum, name: "matches", help: "number of times a match was found" },
    PegInfo { peg_type: CountType::Sum, name: "bytes", help: "total bytes searched" },
];

// ---------------------------------------------------------------------------
// module (cc:68-:84) — class AcBnfaModule : public Module
// ---------------------------------------------------------------------------

/// cc:68-:84 `class AcBnfaModule : public Module`. The C base `snort::Module`
/// IS landed (module.rs:276), so this rides the `pub base: Module` composition
/// (the memory_module.rs:203-:207 precedent).
pub struct AcBnfaModule {
    /// the landed `Module` base (module.rs:276).
    pub base: Module,
}

impl AcBnfaModule {
    /// cc:71 `AcBnfaModule() : Module(MOD_NAME, MOD_HELP) { }` — the two-arg
    /// Module ctor (module.cc:62-:63; the module.rs:309 `Module::new` face).
    pub fn new() -> AcBnfaModule {
        AcBnfaModule {
            base: Module::new(MOD_NAME, MOD_HELP),
        }
    }
}

impl ModuleVirt for AcBnfaModule {
    /// cc:73-:74 `ProfileStats* get_profile() const override { return
    /// &bnfa_stats; }` — the ground returns a NON-NULL pointer. ProfileStats has
    /// NO landed Rust owner (module.rs:215-:216 18a posture), so the pointer
    /// face rides the landed `bool` seat (module.rs:218 TRUE==non-null; the
    /// ips_sd_pattern.rs:833-:837 precedent).
    fn get_profile(&self) -> bool {
        true
    }

    /// cc:76-:77 `const PegInfo* get_pegs() const override { return bnfa_pegs; }`
    /// — the ground returns a NON-NULL table; rides the landed
    /// `Option<&'static [PegInfo]>` seat (module.rs:187).
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&BNFA_PEGS)
    }

    /// cc:79-:80 `PegCount* get_counts() const override { return
    /// reinterpret_cast<PegCount*>(&bnfa_counts); }` — the ground returns a
    /// NON-NULL pointer to the cc:52 thread-local. The thread-local seat cannot
    /// be aliased through `&mut self` (module.rs:204 const-cast deviation), so
    /// the face rides the cited presence as `None` and the increments write the
    /// seat directly via `BNFA_COUNTS.with(...)` (the ips_sd_pattern.rs:850-:857
    /// precedent).
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        None
    }

    /// cc:82-:83 `Usage get_usage() const override { return GLOBAL; }` — rides
    /// the 18d landed const, NEVER re-authored (the ips_sd_pattern.rs:824-:826
    /// precedent).
    fn get_usage(&self) -> u32 {
        C_USAGE_GLOBAL
    }
}

// ---------------------------------------------------------------------------
// mpse (cc:90-:139) — class AcBnfaMpse : public Mpse
// ---------------------------------------------------------------------------

/// cc:90-:125 `class AcBnfaMpse : public Mpse`. The C base `Mpse` is a VIRTUAL
/// class (only ever subclassed; protected ctor mpse.h:114-:115), so it folds to
/// the landed `MpseBase` trait (framework/mpse.rs:222) — there is NO concrete
/// `Mpse` struct. The ground private `Mpse` data members (mpse.h:117-:120
/// `method`/`verbose`/`api`) ride as the seats below + the four default trait
/// faces. NOTE: `search_all` is NOT overridden (cc:124 `//  FIXIT-L Implement
/// search_all method for AC_BNFA.`) — the ground inherits the `Mpse` base
/// default (mpse.h:89-:90, body mpse.cc:48-:53 delegating to `search`), which
/// is exactly the landed `MpseBase::search_all` default
/// (framework/mpse.rs:251-:260); `AcBnfaMpse` inherits it too.
pub struct AcBnfaMpse {
    /// cc:93 `bnfa_struct_t* obj;` — the BNFA engine seat. DOCUMENT-DEFERRED:
    /// the BNFA engine is the LANDED STUB `BnfaSearch` (bnfa_search.rs:12 — a
    /// `pub struct BnfaSearch { // Stub }` with ZERO `bnfa_*` fns); this seat
    /// rides the stub type as the forward-integration point. It is null until a
    /// future `bnfa_search` unit lands `bnfaNew` (ground bnfa_search.cc:1189).
    /// The read legs (bnfaFree/dtor, bnfaAddPattern, bnfaCompile,
    /// _bnfa_search_csparse_nfa, bnfaPatternCount, bnfaPrintInfo) all land
    /// with a future bnfa_search unit, so this seat is the integration point.
    #[allow(dead_code)] // deferred engine seat — read once bnfaNew lands
    obj: *const BnfaSearch,
    /// mpse.h:118 `std::string method;` — the cc:96 `Mpse("ac_bnfa")`
    /// base-ctor arg. Rides `&'static str`.
    method: &'static str,
    /// mpse.h:119 `int verbose = 0;` (NSDMI 0).
    verbose: bool,
    /// mpse.h:120 `const MpseApi* api = nullptr;` (NSDMI nullptr).
    api: *const MpseApi,
}

impl AcBnfaMpse {
    /// cc:96-:100 `AcBnfaMpse(const MpseAgent* agent) : Mpse("ac_bnfa")
    /// { obj=bnfaNew(agent); if ( obj ) obj->bnfaMethod = 1; }` — the base ctor
    /// sets `method="ac_bnfa"` (mpse.h:118) and the NSDMI seats `verbose=0`/
    /// `api=nullptr` (mpse.h:119-:120); the body is `obj=bnfaNew(agent)` + the
    /// cc:99 `if (obj) obj->bnfaMethod = 1;` guard.
    ///
    /// DOCUMENT-DEFERRED: `bnfaNew(agent)` (ground bnfa_search.cc:1189, called
    /// at cc:98) is NOT LANDED — `bnfa_search.rs` is a 14 L stub with zero
    /// `bnfa_*` fns. The seat defers to NULL, which the ground itself can
    /// produce (`BNFA_MALLOC` OOM, bnfa_search.cc:1192-:1194), and the cc:99
    /// `if (obj)` guard is preserved verbatim so a null seat is sound. The
    /// `obj->bnfaMethod = 1` write (cc:99) also defers with the engine seat.
    ///
    /// SAFETY: `agent` is either null or a valid `MpseAgent`; it is only
    /// forwarded to the (deferred) `bnfaNew`, never dereferenced here.
    pub fn new(_agent: *const MpseAgent) -> AcBnfaMpse {
        AcBnfaMpse {
            // DOCUMENT-DEFERRED: bnfaNew(agent) un-landed (bnfa_search.cc:1189);
            // the seat is null (the ground OOM arm, bnfa_search.cc:1192-:1194).
            obj: std::ptr::null(),
            method: "ac_bnfa",
            verbose: false,
            api: std::ptr::null(),
        }
    }
}

impl Drop for AcBnfaMpse {
    /// cc:102-:106 `~AcBnfaMpse() override { if (obj) bnfaFree(obj); }`. The
    /// ground null guard (`if (obj)`) rides verbatim.
    ///
    /// DOCUMENT-DEFERRED: `bnfaFree(obj)` (ground bnfa_search.cc:1211, called
    /// at cc:105) is NOT LANDED (the `bnfa_search.rs` stub has zero `bnfa_*`
    /// fns). With the seat null (the ctor's defer arm), the cc:104 `if (obj)`
    /// guard is false and no free is attempted — faithful to the ground's
    /// null-seat path.
    fn drop(&mut self) {
        // DOCUMENT-DEFERRED: bnfaFree un-landed (bnfa_search.cc:1211); the
        // ground `if (obj)` guard (cc:104) is false for the null seat.
    }
}

impl MpseBase for AcBnfaMpse {
    /// cc:108-:109 `int add_pattern(const uint8_t* P, unsigned m, const
    /// PatternDescriptor& desc, void* user) override { return
    /// bnfaAddPattern(obj, P, m, desc.no_case, desc.negated, user); }`.
    ///
    /// DOCUMENT-DEFERRED: `bnfaAddPattern(...)` (ground bnfa_search.cc:1279-
    /// :1313, called at cc:109) is NOT LANDED (the `bnfa_search.rs` stub has
    /// zero `bnfa_*` fns). The ground returns 0 on success (cc:1313) / -1 on
    /// OOM (cc:1292/:1298); this defer arm returns 0 == the ground's success
    /// return, so a caller cannot mistake the un-landed leg for an error.
    fn add_pattern(
        &mut self,
        _pat: *const u8,
        _len: u32,
        _desc: &PatternDescriptor,
        _user: *mut c_void,
    ) -> c_int {
        // DOCUMENT-DEFERRED: bnfaAddPattern un-landed (bnfa_search.cc:1279-
        // :1313); the ground success return is 0 (cc:1313).
        0
    }

    /// cc:111-:112 `int prep_patterns(SnortConfig* sc) override { return
    /// bnfaCompile(sc, obj); }`.
    ///
    /// DOCUMENT-DEFERRED: `bnfaCompile(sc, obj)` (ground bnfa_search.cc:1448-
    /// :1458, called at cc:112) is NOT LANDED (the `bnfa_search.rs` stub has
    /// zero `bnfa_*` fns). The ground returns rval (nonzero on failure) / 0 on
    /// success (cc:1457); this defer arm returns 0 == the ground's success
    /// return.
    fn prep_patterns(&mut self, _sc: *mut SnortConfig) -> c_int {
        // DOCUMENT-DEFERRED: bnfaCompile un-landed (bnfa_search.cc:1448-:1458);
        // the ground success return is 0 (cc:1457).
        0
    }

    /// cc:114-:115 `int get_pattern_count() const override { return
    /// bnfaPatternCount(obj); }`.
    ///
    /// DOCUMENT-DEFERRED: `bnfaPatternCount(obj)` (ground bnfa_search.cc:1633-
    /// :1636, called at cc:115) is NOT LANDED (the `bnfa_search.rs` stub has
    /// zero `bnfa_*` fns). The ground returns `p->bnfaPatternCnt` (cc:1635);
    /// with the engine seat null (the ctor's defer arm) there are no patterns,
    /// so this defer arm returns 0.
    fn get_pattern_count(&self) -> c_int {
        // DOCUMENT-DEFERRED: bnfaPatternCount un-landed (bnfa_search.cc:1633-
        // :1636); the null engine seat has no patterns (cc:1635).
        0
    }

    /// cc:117-:121 `int print_info() override { bnfaPrintInfo(obj); return 0; }`.
    ///
    /// DOCUMENT-DEFERRED: `bnfaPrintInfo(obj)` (ground bnfa_search.cc:1676,
    /// called at cc:119) is NOT LANDED (the `bnfa_search.rs` stub has zero
    /// `bnfa_*` fns). It is `void`, and cc:120 `return 0` is preserved verbatim.
    fn print_info(&self) -> c_int {
        // DOCUMENT-DEFERRED: bnfaPrintInfo un-landed (bnfa_search.cc:1676);
        // the cc:120 `return 0` rides verbatim.
        0
    }

    /// cc:127-:139 `int AcBnfaMpse::search(const uint8_t* T, int n, MpseMatch
    /// match, void* context, int* current_state)`. The body:
    /// - cc:129 `Profile profile(bnfa_stats);` — DOCUMENT-DEFERRED (ProfileStats
    ///   has NO landed Rust owner; module.rs:215-:216 18a posture). Cited no-op.
    /// - cc:131-:132 `bnfa_counts.searches++; bnfa_counts.bytes += n;`
    /// - cc:134-:135 `int found = _bnfa_search_csparse_nfa(obj, T, n, match,
    ///   context, 0 /* start-state */, current_state);`
    /// - cc:137-:138 `bnfa_counts.matches += found; return found;`
    ///
    /// DOCUMENT-DEFERRED: `_bnfa_search_csparse_nfa(...)` (ground
    /// bnfa_search.cc:1571, called at cc:134-:135) is NOT LANDED (the
    /// `bnfa_search.rs` stub has zero `bnfa_*` fns). The ground returns
    /// `unsigned nfound` (cc:1576); this defer arm returns 0 == the ground's
    /// no-match return. The counting structure (searches/bytes/matches) lands
    /// faithfully so a future engine wire-up only replaces the engine leg.
    fn search(
        &mut self,
        _t: *const u8,
        n: c_int,
        _match_fn: MpseMatch,
        _context: *mut c_void,
        _current_state: *mut c_int,
    ) -> c_int {
        // cc:129 `Profile profile(bnfa_stats);` — DOCUMENT-DEFERRED (no
        // ProfileStats owner; the presence rides AcBnfaModule::get_profile).
        BNFA_COUNTS.with(|c| {
            let mut v = c.get();
            v.searches += 1; // cc:131 bnfa_counts.searches++;
            v.bytes += n as PegCount; // cc:132 bnfa_counts.bytes += n;
            c.set(v);
        });

        // DOCUMENT-DEFERRED: _bnfa_search_csparse_nfa un-landed
        // (bnfa_search.cc:1571); the ground no-match return is 0.
        let found: c_int = 0;

        BNFA_COUNTS.with(|c| {
            let mut v = c.get();
            v.matches += found as PegCount; // cc:137 bnfa_counts.matches += found;
            c.set(v);
        });

        found // cc:138 return found;
    }

    /// NOTE: `search_all` is NOT overridden (cc:124 `//  FIXIT-L Implement
    /// search_all method for AC_BNFA.`). The ground inherits the `Mpse` base
    /// default (mpse.h:89-:90, body mpse.cc:48-:53 delegating to `search`),
    /// which is exactly the landed `MpseBase::search_all` default
    /// (framework/mpse.rs:251-:260). `AcBnfaMpse` inherits it too — the
    /// default delegates to the overridden `search` above.

    /// mpse.h:107 `const char* get_method() { return method.c_str(); }` — the
    /// default face for the private `method` seat (mpse.h:118; cc:96
    /// `Mpse("ac_bnfa")`).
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
// api (cc:145-:201) — bnfa_ctor / bnfa_dtor / bnfa_init / bnfa_print + bnfa_api
// ---------------------------------------------------------------------------

/// cc:155-:159 `static Mpse* bnfa_ctor(const SnortConfig*, class Module*, const
/// MpseAgent* agent) { return new AcBnfaMpse(agent); }`. The C `Mpse*` return
/// folds to `*mut c_void` (framework/mpse.rs:145 `MpseNewFunc` cite); the Rust
/// ctor boxes the `AcBnfaMpse` and erases it to the C-void seat. `bnfa_dtor`
/// casts back and drops — the per-engine registration pairs ctor/dtor on the
/// SAME record (`bnfa_api`), so the cast-back is type-sound.
///
/// SAFETY: the returned seat is a live `Box<AcBnfaMpse>` erased to `*mut c_void`;
/// it MUST be released exactly once via `bnfa_dtor` (the record pairs them).
pub unsafe extern "C" fn bnfa_ctor(
    _sc: *const SnortConfig,
    _module: *const Module,
    agent: *const MpseAgent,
) -> *mut c_void {
    // No inner `unsafe {}` needed: `AcBnfaMpse::new` is safe (the engine leg
    // is deferred) and `Box::into_raw` is a safe fn — the house-law edition-
    // 2024 wrap would be an `unused_unsafe` warning.
    let mpse = AcBnfaMpse::new(agent);
    Box::into_raw(Box::new(mpse)) as *mut c_void
}

/// cc:161-:164 `static void bnfa_dtor(Mpse* p) { delete p; }`. The `Mpse*` seat
/// folds back to the boxed `AcBnfaMpse` and is dropped (the ctor/dtor pairing on
/// `bnfa_api` makes the cast type-sound).
///
/// SAFETY: `p` must be the seat returned by `bnfa_ctor` (a live `Box<AcBnfaMpse>`);
/// passing any other pointer is UB. Null is tolerated (no-op).
pub unsafe extern "C" fn bnfa_dtor(p: *mut c_void) {
    unsafe {
        if !p.is_null() {
            drop(Box::from_raw(p as *mut AcBnfaMpse));
        }
    }
}

/// cc:166-:170 `static void bnfa_init() { bnfa_init_xlatcase();
/// bnfaInitSummary(); }` — the BNFA engine init leg.
///
/// DOCUMENT-DEFERRED: BOTH callees are NOT LANDED — `bnfa_init_xlatcase()`
/// (ground bnfa_search.cc:172, called at cc:168) and `bnfaInitSummary()`
/// (ground bnfa_search.cc:1686, called at cc:169) are absent from the
/// `bnfa_search.rs` stub (zero `bnfa_*` fns). Both are `void`, so the defer arm
/// is a cited no-op (unlike the ac_full `acf_init`, whose callees ARE landed).
pub unsafe extern "C" fn bnfa_init() {
    // DOCUMENT-DEFERRED: bnfa_init_xlatcase un-landed (bnfa_search.cc:172);
    // bnfaInitSummary un-landed (bnfa_search.cc:1686). Both void no-ops. No
    // inner `unsafe {}` needed — the body has no unsafe op, so the wrap would
    // be an `unused_unsafe` warning.
}

/// cc:172-:175 `static void bnfa_print() { bnfaPrintSummary(); }` — the BNFA
/// engine summary-print leg.
///
/// DOCUMENT-DEFERRED: `bnfaPrintSummary()` (ground bnfa_search.cc:1681, called
/// at cc:174) is NOT LANDED (the `bnfa_search.rs` stub has zero `bnfa_*` fns).
/// It is `void`, so the defer arm is a cited no-op.
pub unsafe extern "C" fn bnfa_print() {
    // DOCUMENT-DEFERRED: bnfaPrintSummary un-landed (bnfa_search.cc:1681);
    // void no-op. No inner `unsafe {}` needed — the body has no unsafe op, so
    // the wrap would be an `unused_unsafe` warning.
}

/// cc:177-:201 `static const MpseApi bnfa_api`. The ground field order, exactly:
/// the `BaseApi base` head (cc:179-:190: `PT_SEARCH_ENGINE`, `sizeof(MpseApi)`,
/// `SEAPI_VERSION`, `0`, `API_RESERVED`, `API_OPTIONS`, `MOD_NAME`, `MOD_HELP`,
/// `mod_ctor`, `mod_dtor`), then `MPSE_BASE` (cc:191), the four `nullptr` seats
/// activate/setup/start/stop (cc:192-:195), `bnfa_ctor`/`bnfa_dtor`/`bnfa_init`/
/// `bnfa_print` (cc:196-:199), and `nullptr` poll (cc:200).
///
/// The cc:188-:189 `mod_ctor`/`mod_dtor` seats have NO `BaseApi` field
/// (base_api.rs:61 TODO) — they ride the `AC_BNFA_MOD_CTOR_LIVE`/`_DTOR_LIVE`
/// liveness pins above (DOCUMENT-DEFERRED as record seats). The `size` field is
/// the GROUND probe pin `MPSEAPI_SIZEOF_MPSE_API` (144), NEVER Rust `size_of`.
pub static AC_BNFA_API: MpseApi = MpseApi {
    base: BaseApi {
        plugin_type: PlugType::PtSearchEngine, // cc:180 PT_SEARCH_ENGINE
        size: MPSEAPI_SIZEOF_MPSE_API, // cc:181 sizeof(MpseApi) = 144 (probe pin)
        api_version: SEAPI_VERSION, // cc:182 SEAPI_VERSION
        version: 0, // cc:183
        features: 0, // cc:184 API_RESERVED = 0 (base_api.h:48) == PLUGIN_DEFAULT
        options: None, // cc:185 API_OPTIONS = 0 -> None (arp_spoof_impls.rs:676)
        name: Some(MOD_NAME), // cc:186 MOD_NAME "ac_bnfa"
        help: Some(MOD_HELP), // cc:187 MOD_HELP
    },
    flags: MPSE_BASE, // cc:191 MPSE_BASE (0x00)
    activate: None, // cc:192 nullptr
    setup: None, // cc:193 nullptr
    start: None, // cc:194 nullptr
    stop: None, // cc:195 nullptr
    ctor: Some(bnfa_ctor), // cc:196 bnfa_ctor
    dtor: Some(bnfa_dtor), // cc:197 bnfa_dtor
    init: Some(bnfa_init), // cc:198 bnfa_init
    print: Some(bnfa_print), // cc:199 bnfa_print
    poll: None, // cc:200 nullptr
};

/// cc:203-:207 `const BaseApi* se_ac_bnfa[] = { &bnfa_api.base, nullptr };` as
/// 'static storage. PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962), so the load face must point at 'static storage, not
/// a call-local Vec (the arp_spoof_impls.rs:682-:691 precedent). ONE real entry;
/// the cc:206 `nullptr` terminator rides the slice length (the 19p posture).
static SE_AC_BNFA_REFS: [&'static BaseApi; 1] = [&AC_BNFA_API.base];

/// cc:203-:207 `se_ac_bnfa[]` as the loader consumes it —
/// search_engines.cc:40 `PluginManager::load_plugins(se_ac_bnfa);`. ONE real
/// head; the cc:206 `nullptr` terminator is implicit in the slice length (the
/// 19p posture; the arp_spoof_impls.rs:698-:700 `nin_arp_spoof_api_refs`
/// precedent).
pub fn se_ac_bnfa() -> &'static [&'static BaseApi] {
    &SE_AC_BNFA_REFS
}