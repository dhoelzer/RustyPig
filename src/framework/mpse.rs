//! mpse.h — Multi-Pattern Search Engine (row 988).
//!
//! Ground: mpse.h :20-:152 (153 L, md5
//! `0e2fab64a9e8f59ca90d1f1e1755736e`),
//! mpse.cc :1-:113 (113 L, md5 `eef02119515f86787aaa3bac60065af3`).
//!
//! MPSE = Multi-Pattern Search Engine — fast pattern matching. The key
//! methods of an MPSE are the ability to add patterns, compile a state
//! machine from the patterns, and search either a single buffer or a set
//! of (related) buffers for patterns (ground :23-:26).
//!
//! HOUSE FOLD (the virtual-base-class precedent — connector.rs:136
//! `pub trait Connector`, module.rs:138 `ModuleVirt`, policy_selector.rs:47
//! `PolicySelector`, the DataHandler trait in the RSS survivor module):
//! the C `class SO_PUBLIC Mpse` (h:47-:121) is a VIRTUAL base with three
//! pure-virtual methods and a default-body ladder. The house has no
//! inheritance substrate, so the base folds to a TRAIT:
//! - pure-virtual `add_pattern` (h:79-:80), `prep_patterns` (h:82),
//!   `search(T,n,MpseMatch,context,current_state)` (h:86-:87) land as
//!   REQUIRED trait methods (no default body — the ground has none).
//! - default-body methods (`reuse_search` h:84, `search_all` h:89-:90 with
//!   the mpse.cc:48-:53 delegating body, `receive_responses` h:94-:95,
//!   `set_opt` h:99, `print_info` h:100, `get_pattern_count` h:101,
//!   `serialize` h:103, `deserialize` h:104, `get_hash` h:105) land as
//!   trait methods WITH the ground default bodies.
//! - the private data members (h:117-:120 `method`/`verbose`/`api`) ride as
//!   trait default faces `get_method`/`set_verbose`/`set_api`/`get_api`
//!   (h:107-:112) — the ground class is only ever subclassed (its ctor is
//!   protected, h:114-:115), so there is NO concrete Mpse struct; the
//!   implementor supplies its own method-name/verbose/api state.
//! - DEFERRED legs (separate units, cited): `search(MpseBatch&, MpseType)`
//!   (h:92; body mpse.cc:55-:79 needs the landed `MpseBatch` walk +
//!   `MpseGroup::get_normal_mpse/get_offload_mpse`), `poll_responses`
//!   (h:97; static, body mpse.cc:81-:110 needs FastPatternConfig +
//!   `search_api->poll`), and the `MpseBatch` arm of `receive_responses`
//!   (the default-return leg h:94-:95 lands; the batch leg does not).
//!
//! LAWS RIDDEN (house):
//! - The C fn-pointer typedefs (h:123-:129) are `unsafe extern "C" fn`
//!   aliases — the search_common.rs:53-:73 raw-C-face idiom (the C face is
//!   `void (*)(...)`, NOT a Rust closure; a bare fn pointer carries no
//!   receiver). `SnortConfig*` -> `*mut SnortConfig` (search_common.rs:45
//!   cite). The MpseApi fn seats ride as `Option<typedef>` — null until the
//!   U9b plugin-registration leg installs them (the ground slots are plain
//!   uninitialized members, h:141-:149; `None` is the faithful null arm,
//!   and the ground null-checks every call-through).
//! - `MpseAgent` (h:126 ctor arg) is the search_common.rs:81 landing (ONE
//!   HOME — the mpse_batch.rs:11 un-landed comment predates it); `MpseMatch`
//!   (h:87 search arg) is the search_common.rs:100 landing.
//! - No unsafe in the landed faces beyond the fn-pointer typedefs (house
//!   law: the typedefs are `unsafe extern "C" fn` by the search_common
//!   precedent; nothing in THIS file dereferences a pointer).

use std::os::raw::{c_int, c_void};

use crate::framework::base_api::{BaseApi, BASE_API_VERSION};
use crate::framework::module::Module;
use crate::main::snort_configp::SnortConfig;
use crate::search_engines::search_common::{MpseAgent, MpseMatch};

/// SEAPI_VERSION (mpse.h :41): `((BASE_API_VERSION << 16) | 3)`.
pub const SEAPI_VERSION: u32 = (BASE_API_VERSION << 16) | 3;

/// `Mpse::MpseType` (mpse.h :50-:54) — the two search-engine classes.
/// Ground enumerators `MPSE_TYPE_NORMAL = 0` / `MPSE_TYPE_OFFLOAD = 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum MpseType {
    Normal = 0,
    Offload = 1,
}

/// `Mpse::MpseRespType` (mpse.h :56-:61) — the batch-response ladder.
/// Ground enumerators `MPSE_RESP_COMPLETE_FAIL = -1` /
/// `MPSE_RESP_NOT_COMPLETE = 0` / `MPSE_RESP_COMPLETE_SUCCESS = 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum MpseRespType {
    CompleteFail = -1,
    NotComplete = 0,
    CompleteSuccess = 1,
}

/// `Mpse::PatternDescriptor` (mpse.h :65-:77): the per-pattern flag seat.
/// The ground ctor (h:74-:76) defaults every flag false/0 — the Rust
/// `Default` derive mirrors it exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PatternDescriptor {
    /// h:67 `bool no_case;`
    pub no_case: bool,
    /// h:68 `bool negated;`
    pub negated: bool,
    /// h:69 `bool literal;`
    pub literal: bool,
    /// h:70 `bool multi_match;`
    pub multi_match: bool,
    /// h:72 `unsigned flags;`
    pub flags: u32,
}

impl PatternDescriptor {
    /// The ground ctor (mpse.h :74-:76):
    /// `PatternDescriptor(bool noc, bool neg, bool lit, bool multi,
    /// unsigned f) { no_case = noc; negated = neg; literal = lit;
    /// multi_match = multi; flags = f; }`.
    pub fn new(no_case: bool, negated: bool, literal: bool, multi_match: bool, flags: u32) -> Self {
        Self {
            no_case,
            negated,
            literal,
            multi_match,
            flags,
        }
    }
}

/// MPSE flags (mpse.h :131-:134) — the `MpseApi::flags` bitmask seats.
pub const MPSE_BASE: u32 = 0x00; // :131 — no optional features
pub const MPSE_REGEX: u32 = 0x02; // :132 — supports regex patterns
pub const MPSE_ASYNC: u32 = 0x04; // :133 — does asynchronous (lookaside) searches
pub const MPSE_MTBLD: u32 = 0x08; // :134 — support multithreaded / parallel compilation

// ---------------------------------------------------------------------------
// The C fn-pointer typedefs (mpse.h :123-:129) — the raw-C-face idiom of
// search_common.rs:53-:73 (`unsafe extern "C" fn`, the C arity/order kept
// exactly). The ground slots are plain uninitialized members (h:141-:149);
// the MpseApi seats ride as `Option<typedef>` — `None` is the faithful
// null arm (the ground null-checks every call-through, e.g.
// mpse_manager.cc:81-86 `if (api->activate) api->activate(sc);`).
// ---------------------------------------------------------------------------

/// mpse.h :123 — `typedef void (*MpseOptFunc)(SnortConfig*);`.
pub type MpseOptFunc = unsafe extern "C" fn(*mut SnortConfig);

/// mpse.h :124 — `typedef void (*MpseExeFunc)();`.
pub type MpseExeFunc = unsafe extern "C" fn();

/// mpse.h :126 — `typedef Mpse* (*MpseNewFunc)(const SnortConfig*,
/// class Module*, const MpseAgent*);`.
///
/// P2p: the C `Mpse*` return now rides the FAT engine seat `Option<*mut dyn
/// MpseBase>` — the direct Rust mirror of the C++ vtable (mpse.h:47
/// `class SO_PUBLIC Mpse` is a concrete base whose `set_api`/`get_api` are
/// non-virtual inline accessors over the private `api` member, mpse.h:111-
/// :112/:120). The `Option` null arm is the house nullable-fat seat (the
/// ground `MpseNewFunc` may return null on OOM, and a raw null `*mut dyn`
/// is UB — its vtable must be non-null). `MpseBase` is OBJECT-SAFE (all 16
/// methods are `&self`/`&mut self`, no generics, no `Self` returns —
/// framework/mpse.rs:222), so the seat object-dispatches `set_api`/`get_api`
/// with NO concrete downcast. `Module*` rides `*const Module` (module.rs:276
/// landing); `MpseAgent*` rides `*const MpseAgent` (search_common.rs:81
/// landing).
pub type MpseNewFunc = unsafe extern "C" fn(
    *const SnortConfig,
    *const Module,
    *const MpseAgent,
) -> Option<*mut dyn MpseBase>;

/// mpse.h :127 — `typedef void (*MpseDelFunc)(Mpse*);` (the `Mpse*` arm
/// folds to the FAT engine seat `Option<*mut dyn MpseBase>`, the MpseNewFunc
/// cite — P2p).
pub type MpseDelFunc = unsafe extern "C" fn(Option<*mut dyn MpseBase>);

/// mpse.h :129 — `typedef Mpse::MpseRespType (*MpsePollFunc)(MpseBatch*&,
/// Mpse::MpseType);`. The `MpseBatch*&` ref-to-pointer arm folds to
/// `*mut *mut c_void` (the house C-void convention — the batch type is a
/// separate unit); the return rides the landed `MpseRespType`.
pub type MpsePollFunc = unsafe extern "C" fn(*mut *mut c_void, MpseType) -> MpseRespType;

/// `MpseApi` (mpse.h :136-:150): the search-engine plugin api record.
///
/// Ground field order, exactly: `BaseApi base;` (h:138 — the FIRST member,
/// base_api.h:73 "BaseApi must be the prefix (ie 1st member) of all plugin
/// api"), `uint32_t flags` (h:139), then the ten fn seats (h:141-:149).
/// The fn seats ride `Option<typedef>` (the null arm — cited above); the
/// ground leaves them uninitialized (a plugin registers the ones it has).
#[derive(Debug, Clone)]
#[repr(C)]
pub struct MpseApi {
    /// h:138 `BaseApi base;` — base_api.rs:35 landing; `base.name` is the
    /// seat `FastPatternConfig::get_search_method` (fp_config.cc:65-:70)
    /// reads.
    pub base: BaseApi,
    /// h:139 `uint32_t flags;` — the MPSE_* bitmask (the capability faces
    /// mpse_manager.cc:109-:131 read).
    pub flags: u32,
    /// h:141 `MpseOptFunc activate;` (mpse_manager.cc:81-:86 call-through).
    pub activate: Option<MpseOptFunc>,
    /// h:142 `MpseOptFunc setup;` (mpse_manager.cc:88-:93 call-through).
    pub setup: Option<MpseOptFunc>,
    /// h:143 `MpseExeFunc start;` (mpse_manager.cc:95-:100 call-through).
    pub start: Option<MpseExeFunc>,
    /// h:144 `MpseExeFunc stop;` (mpse_manager.cc:102-:107 call-through).
    pub stop: Option<MpseExeFunc>,
    /// h:145 `MpseNewFunc ctor;` (mpse_manager.cc:56-:63 call-through).
    /// P2p: the seat returns the FAT engine `Option<*mut dyn MpseBase>`
    /// (the MpseNewFunc cite, mpse.rs:138) — object-dispatchable, no
    /// concrete downcast.
    pub ctor: Option<MpseNewFunc>,
    /// h:146 `MpseDelFunc dtor;` (mpse_manager.cc:65-:69 call-through).
    /// P2p: the seat takes the FAT engine `Option<*mut dyn MpseBase>`
    /// (the MpseDelFunc cite, mpse.rs:160).
    pub dtor: Option<MpseDelFunc>,
    /// h:147 `MpseExeFunc init;` (mpse_manager.cc:46-:54 call-through).
    pub init: Option<MpseExeFunc>,
    /// h:148 `MpseExeFunc print;` (mpse_manager.cc:74-:79 call-through).
    pub print: Option<MpseExeFunc>,
    /// h:149 `MpsePollFunc poll;` (the poll_responses leg mpse.cc:81-:110
    /// reads — the static body itself is DEFERRED, needs FastPatternConfig).
    pub poll: Option<MpsePollFunc>,
}

impl MpseApi {
    /// A null-seat api record for `plugin_type` (the ground leaves every
    /// member uninitialized; `BaseApi::new` (base_api.rs:67) is the house
    /// scaffold ctor — the fn seats ride `None` == the faithful null arm).
    pub fn new(plugin_type: crate::framework::base_api::PlugType) -> Self {
        Self {
            base: BaseApi::new(plugin_type),
            flags: MPSE_BASE,
            activate: None,
            setup: None,
            start: None,
            stop: None,
            ctor: None,
            dtor: None,
            init: None,
            print: None,
            poll: None,
        }
    }
}

/// The `Mpse` virtual base (mpse.h :47-:121) — the house trait fold (the
/// header block cites the precedent). The ground private data members
/// (h:117-:120: `std::string method; int verbose = 0; const MpseApi* api =
/// nullptr;`) ride as the four default faces below — the implementor
/// supplies its own state (the ground class is only subclassed; the ctor is
/// protected, h:114-:115).
pub trait MpseBase {
    /// h:79-:80 PURE-VIRTUAL: `virtual int add_pattern(const uint8_t* pat,
    /// unsigned len, const PatternDescriptor&, void* user) = 0;`.
    fn add_pattern(
        &mut self,
        pat: *const u8,
        len: u32,
        desc: &PatternDescriptor,
        user: *mut c_void,
    ) -> c_int;

    /// h:82 PURE-VIRTUAL: `virtual int prep_patterns(SnortConfig*) = 0;`.
    fn prep_patterns(&mut self, sc: *mut SnortConfig) -> c_int;

    /// h:86-:87 PURE-VIRTUAL: `virtual int search(const uint8_t* T, int n,
    /// MpseMatch, void* context, int* current_state) = 0;`.
    fn search(
        &mut self,
        t: *const u8,
        n: c_int,
        match_fn: MpseMatch,
        context: *mut c_void,
        current_state: *mut c_int,
    ) -> c_int;

    /// h:89-:90 + mpse.cc:48-:53: `virtual int search_all(const uint8_t* T,
    /// int n, MpseMatch, void* context, int* current_state)` — the default
    /// body just delegates to `search(T, n, match, context,
    /// current_state)` (mpse.cc:52).
    fn search_all(
        &mut self,
        t: *const u8,
        n: c_int,
        match_fn: MpseMatch,
        context: *mut c_void,
        current_state: *mut c_int,
    ) -> c_int {
        self.search(t, n, match_fn, context, current_state)
    }

    /// h:84: `virtual void reuse_search() { }` — the default is a no-op.
    fn reuse_search(&mut self) {}

    /// h:94-:95: `virtual MpseRespType receive_responses(MpseBatch&,
    /// MpseType) { return MPSE_RESP_COMPLETE_SUCCESS; }` — the MpseBatch
    /// arm is DEFERRED (separate unit; the batch walk is mpse.cc:55-:79);
    /// the default-return leg lands: the base answer is
    /// `MPSE_RESP_COMPLETE_SUCCESS`.
    fn receive_responses(&self, _mpse_type: MpseType) -> MpseRespType {
        MpseRespType::CompleteSuccess
    }

    /// h:99: `virtual void set_opt(int) { }` — the default is a no-op.
    fn set_opt(&mut self, _opt: c_int) {}

    /// h:100: `virtual int print_info() { return 0; }`.
    fn print_info(&self) -> c_int {
        0
    }

    /// h:101: `virtual int get_pattern_count() const { return 0; }`.
    fn get_pattern_count(&self) -> c_int {
        0
    }

    /// h:103: `virtual int serialize(uint8_t*&, size_t&) const { return
    /// -1; }` — the default is `-1` (not-serializable).
    fn serialize(&self) -> c_int {
        -1
    }

    /// h:104: `virtual bool deserialize(const uint8_t*, size_t) { return
    /// false; }` — the default is `false` (not-deserializable).
    fn deserialize(&self, _data: *const u8, _len: usize) -> bool {
        false
    }

    /// h:105: `virtual void get_hash(std::string&) { }` — the default
    /// appends nothing.
    fn get_hash(&self, _hash: &mut String) {}

    /// h:107: `const char* get_method() { return method.c_str(); }` — the
    /// default face for the private `method` seat (h:118).
    fn get_method(&self) -> &str;

    /// h:109: `void set_verbose(bool b = true) { verbose = b; }` — the
    /// default face for the private `verbose` seat (h:119, NSDMI 0). The
    /// C default arg `= true` rides the `Option<bool>` `None` arm.
    fn set_verbose(&mut self, b: Option<bool>);

    /// h:111: `void set_api(const MpseApi* p) { api = p; }` — the default
    /// face for the private `api` seat (h:120, NSDMI nullptr).
    fn set_api(&mut self, p: *const MpseApi);

    /// h:112: `const MpseApi* get_api() { return api; }`.
    fn get_api(&self) -> *const MpseApi;
}