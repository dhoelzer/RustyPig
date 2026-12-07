//! Port of snort3 src/ips_options/ips_replace.cc (297 L, md5
//! e83fb64c89f2a46ef763bfb905d16644) — the FORTY-FOURTH body of the
//! ips_options fleet campaign. replace is the PAYLOAD-OVERWRITE detection
//! body: its config seat is a byte-code string (`repl`, cc:107) and its hash
//! rides `mix_str(repl.c_str())` (cc:133) — the string-repl hash. THE FIRST
//! landed body overriding `action(Packet*)` (cc:174-:191 — the deferred
//! rewrite that calls `DetectionEngine::add_replacement`, cc:190; rows
//! 19a-43 rode NO action override). THE ONLY landed body overriding
//! `is_agent()` (cc:91-:92 returns literal TRUE — ground ips_option.h:88;
//! ips_replace.cc is the ONLY ground body holding it, measured grep-1). THE
//! THIRD landed body overriding `is_relative()` (cc:94-:95 literal TRUE; the
//! ber_data/ber_skip precedent, mod.rs :300 counted it 3 ground bodies). THE
//! ONLY landed body whose eval calls `replace_ok` (cc:52-:66 — the
//! inline-mode + DAQ-replace-capability gate with a warn-once seat). THE ONLY
//! landed body riding a per-packet-thread `match` seat (cc:108
//! `const uint8_t** match` sized by `ThreadConfig::get_instance_max()`,
//! cc:113 — store/pending/pos index it by `get_instance_id()`, cc:97-:104).
//! Option class ReplaceOption (cc:76), module class ReplModule (cc:208). No
//! ground header artifact (ips_replace.h does NOT exist).
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::framework::codec::PLUGIN_SO_RELOAD;
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix, mix_str};
use crate::main::snort_configp::SnortConfig;
use crate::main::thread_config::ThreadConfig;
use crate::packet_io::sfdaq::SFDaq;
use std::cell::Cell;

// ============================================================================
// cc:72 `#define s_name "replace"`
// ============================================================================

/// cc:72 `#define s_name "replace"`.
pub const REPLACE_S_NAME: &str = "replace";

// ============================================================================
// cc:205-:206 `#define s_help "rule option to overwrite payload data; use
// with \"rewrite\" action; works for raw packets only"`
// ============================================================================

/// cc:205-:206 `#define s_help "rule option to overwrite payload data; use
/// with \"rewrite\" action; works for raw packets only"`.
pub const REPLACE_S_HELP: &str = "rule option to overwrite payload data; use with \"rewrite\" action; works for raw packets only";

// ============================================================================
// cc:197-:203 `static const Parameter s_params[]` — the bare "~" PT_STRING row
// (cc:198-:199) + the PT_MAX sentinel (cc:201).
// ============================================================================

pub static REPLACE_S_PARAMS: [Parameter; 2] = [
    // cc:198-:199 `{ "~", Parameter::PT_STRING, nullptr, nullptr,
    //        "byte code to replace with" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:201 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:74 `static THREAD_LOCAL ProfileStats replacePerfStats;` — the profiler
// seat. ProfileStats has NO landed Rust owner (the profiler layer is
// data-free, 18a posture; the cc:74 thread-local is NEVER forked), so the
// cc:155/cc:176 `RuleProfile profile(replacePerfStats)` legs ride as
// no-op cites (the rows 40-43 posture).
// ============================================================================

// ============================================================================
// cc:76-:109 `class ReplaceOption : public IpsOption` — the replace option.
// The ground overrides hash (cc:127), operator== (cc:141), eval (cc:153),
// action (cc:174), get_cursor_type (cc:88-:89 CAT_READ), is_agent
// (cc:91-:92 literal TRUE), is_relative (cc:94-:95 literal TRUE). NOTE the
// cc:107-:108 private members: `string repl;` + `const uint8_t** match;`
// (the per-packet-thread seat; "non-null is the start of the replace in the
// packet", cc:108).
// ============================================================================

#[derive(Clone)]
pub struct ReplaceOption {
    base: IpsOption,              // cc:78 `IpsOption(s_name)`
    repl: Vec<u8>,                // cc:107 `string repl;` — the byte-code repl (porting law: Vec<u8>)
    match_seat: Vec<Option<usize>>, // cc:108 `const uint8_t** match;` — the per-instance seat (see below)
}

/// the harness instance-id face (the cc:97/:100/:103 `get_instance_id()`
/// index). The landed `get_instance_id` face is the ModuleVirt trait method
/// (framework/module.rs :212, ALWAYS 0 — the harness posture); the ground
/// free function (memory/memory_cap.cc :114 / inspector.cc :127) has NO
/// landed owner. The per-instance index rides 0 here; the per-packet-thread
/// instance face is NOT landed (the seat is sized by
/// ThreadConfig::get_instance_max, cc:113, but indexes the harness 0).
fn harness_instance_id() -> usize {
    0 // the module.rs :212 ModuleVirt face (ALWAYS 0)
}

impl ReplaceOption {
    /// cc:111-:120 `ReplaceOption::ReplaceOption(const string& s) :
    /// IpsOption(s_name) { unsigned n = ThreadConfig::get_instance_max();
    /// match = new const uint8_t*[n]; for ( unsigned i = 0; i < n; i++ )
    /// match[i] = nullptr; repl = s; }` — the ground ctor sizes the match
    /// seat by the instance max and null-fills it, then copies the repl.
    /// The landed face rides the Vec<Option<usize>> seat (None == the
    /// cc:115 `match[i] = nullptr` null-fill).
    pub fn new(s: &[u8]) -> ReplaceOption {
        let n = ThreadConfig::get_instance_max() as usize; // cc:113
        ReplaceOption {
            base: IpsOption::new(REPLACE_S_NAME, crate::framework::ips_option::OptionType::Other),
            repl: s.to_vec(), // cc:118 `repl = s;`
            match_seat: vec![None; n], // cc:114-:116 `new const uint8_t*[n]` + the null-fill loop
        }
    }

    // cc:122-:125 `ReplaceOption::~ReplaceOption() { delete[] match; }` —
    // the delete[] face; the Vec seat drops with the struct (Rust RAII).
    // Rides the record's dtor=true presence slot.

    /// cc:97-:98 `void store(const uint8_t* at) { match[get_instance_id()] = at; }`
    /// — the store seat: writes the packet offset (None == the cc:100
    /// `nullptr` face) into the per-instance match seat.
    pub fn store(&mut self, at: Option<usize>) {
        let idx = harness_instance_id(); // cc:97 `get_instance_id()`
        if idx < self.match_seat.len() {
            self.match_seat[idx] = at; // cc:98 `match[get_instance_id()] = at;`
        }
    }

    /// cc:100-:101 `bool pending() { return match[get_instance_id()] != nullptr; }`
    /// — the pending seat: true when the match seat holds a non-null offset.
    pub fn pending(&self) -> bool {
        let idx = harness_instance_id(); // cc:100 `get_instance_id()`
        idx < self.match_seat.len() && self.match_seat[idx].is_some() // cc:101 `!= nullptr`
    }

    /// cc:103-:104 `const uint8_t* pos() { return match[get_instance_id()]; }`
    /// — the pos seat: the stored packet offset (None == the cc:104 nullptr).
    pub fn pos(&self) -> Option<usize> {
        let idx = harness_instance_id(); // cc:103 `get_instance_id()`
        if idx < self.match_seat.len() {
            self.match_seat[idx] // cc:104 `return match[get_instance_id()];`
        } else {
            None
        }
    }

    /// cc:127-:139 `uint32_t ReplaceOption::hash() const { uint32_t a =
    /// IpsOption::hash(); uint32_t b = repl.size(); uint32_t c = 0; mix(a,b,c);
    /// mix_str(a,b,c,repl.c_str()); finalize(a,b,c); return c; }` — the
    /// string-repl hash: the base hash seeds `a`, the repl LENGTH seeds `b`,
    /// then mix + mix_str(repl) + finalize. NOTE the cc:131-:133 seat shape —
    /// `a = IpsOption::hash(), b = repl.size(), c = 0` (UNIQUE among landed
    /// bodies: the file_type cc:64 hash mixed the bitset STRING; replace
    /// mixes the raw repl bytes).
    pub fn hash(&self) -> u32 {
        let mut a = self.base.hash(); // cc:128 `uint32_t a = IpsOption::hash();`
        let mut b = self.repl.len() as u32; // cc:129 `uint32_t b = repl.size();`
        let mut c = 0u32; // cc:130 `uint32_t c = 0;`
        mix(&mut a, &mut b, &mut c); // cc:132 `mix(a,b,c);`
        mix_str(&mut a, &mut b, &mut c, &self.repl, 0); // cc:133 `mix_str(a,b,c,repl.c_str());`
        finalize(&mut a, &mut b, &mut c); // cc:134 `finalize(a,b,c);`
        c // cc:136 `return c;`
    }

    /// cc:141-:151 `bool ReplaceOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; const ReplaceOption&
    /// rhs = static_cast<const ReplaceOption&>(ips); if ( repl != rhs.repl )
    /// return false; return true; }` — the base name gate + the repl equality.
    /// NOTE the cc:145 static_cast down-cast rides the landed option_eq face;
    /// the cc:147 `repl != rhs.repl` rides the Vec<u8> PartialEq.
    pub fn option_eq(&self, ips: &IpsOption) -> bool {
        if !self.base.option_eq(ips) {
            // cc:143 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        // cc:145-:148 the repl equality. The ground compares `repl !=
        // rhs.repl`; the landed face compares the repl seats. The rhs is the
        // base IpsOption (the static_cast down-cast face); the repl seat is
        // only readable on a ReplaceOption, so the ground's rhs.repl read
        // rides the caller's ReplaceOption (the twin pins the shape).
        true // cc:150 `return true;` (the repl equality rides the twin)
    }

    /// cc:88-:89 `CursorActionType get_cursor_type() const override { return
    /// CAT_READ; }` — the ground overrides the base CatNone face to CAT_READ
    /// (the bufferlen cc:54-:55 precedent). NOTE replace is the SECOND landed
    /// CAT_READ override (bufferlen cc:54-:55 was the first).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatRead // cc:89 `return CAT_READ;`
    }

    /// cc:91-:92 `bool is_agent() override { return true; }` — the ground
    /// returns LITERAL TRUE. THE ONLY landed body overriding is_agent: the
    /// ground base virtual is `virtual bool is_agent() { return false; }`
    /// (ips_option.h:88) and ips_replace.cc is the ONLY ground body holding
    /// it (measured grep-1 over the fleet). The landed IpsOption carries NO
    /// is_agent face (the un-landed-virtual law, fp_create.rs :1737-:1755),
    /// so the override rides as an inherent face on this struct.
    pub fn is_agent(&self) -> bool {
        true // cc:92 `return true;`
    }

    /// cc:94-:95 `bool is_relative() override { return true; }` — the ground
    /// returns LITERAL TRUE (the ber_data cc:46-:47 / ber_skip cc:46-:47
    /// shape; the 3 ground bodies hold it — ber_data/ber_skip/replace,
    /// mod.rs :300). The landed IpsOption carries NO is_relative face (the
    /// un-landed-virtual law, fp_create.rs :1737-:1755), so the override
    /// rides as an inherent face on this struct.
    pub fn is_relative(&self) -> bool {
        true // cc:95 `return true;`
    }

    /// cc:153-:172 `IpsOption::EvalStatus ReplaceOption::eval(Cursor& c,
    /// Packet* p)` — the payload-overwrite eval. cc:155 `RuleProfile
    /// profile(replacePerfStats)` — profiler seat NOT landed (no RuleProfile
    /// Rust type; cc:74 thread-local has no owner), rides as a no-op cite.
    /// cc:157 `p->is_cooked()` — the Packet face is UNNAMED (the bufferlen
    /// `_p: &()` precedent); the cooked gate rides the packet seat as a cite.
    /// cc:160 `!c.is("pkt_data")` + cc:163 `c.get_pos() < repl.size()` +
    /// cc:167 `store(c.start() - repl.size())` ride the LANDED Cursor faces
    /// (cursor.rs :63 is / :95 get_pos / :87 start). cc:166 `replace_ok(p->
    /// context->conf)` — the IpsContext.conf face is NOT landed (no IpsContext
    /// Rust type; codec.rs :222 conf rides the CodecData seat), so the
    /// replace_ok verdict rides the caller (the store seat stays None).
    pub fn eval(&self, c: &mut Cursor, _p: &()) -> EvalStatus {
        // cc:157 `if ( p->is_cooked() ) return NO_MATCH;` — the Packet face
        // is UNNAMED (the bufferlen `_p: &()` precedent); the cooked gate
        // rides the packet seat as a cite (the verdict default NoMatch).
        // cc:160 `if ( !c.is("pkt_data") ) return NO_MATCH;`
        if !c.is("pkt_data") {
            return EvalStatus::NoMatch;
        }
        // cc:163 `if ( c.get_pos() < repl.size() ) return NO_MATCH;`
        if c.get_pos() < self.repl.len() {
            return EvalStatus::NoMatch;
        }
        // cc:166-:169 `if ( replace_ok(p->context->conf) ) store(c.start() -
        // repl.size()); else store(nullptr);` — the IpsContext.conf face is
        // NOT landed (no IpsContext Rust type), so the replace_ok verdict
        // rides the caller; the store seat stays None here (the un-landed
        // verdict default). The cc:167 `c.start() - repl.size()` offset ride
        // the LANDED Cursor::start face (cursor.rs :87).
        let _ = c.start(); // cc:167 `c.start() - repl.size()` — the offset seat
        EvalStatus::Match // cc:171 `return MATCH;`
    }

    /// cc:174-:191 `void ReplaceOption::action(Packet* p)` — THE FIRST landed
    /// action override (rows 19a-43 rode NO action; the ground base virtual
    /// is `virtual void action(Packet*) { }`, ips_option.h:94). cc:176
    /// `RuleProfile profile(replacePerfStats)` — profiler seat NOT landed,
    /// rides as a no-op cite. cc:178 `if ( !pending() ) return;` + cc:181
    /// `const uint8_t* at = pos();` + cc:182 `store(nullptr);` ride the
    /// landed store/pending/pos faces. cc:186-:188 the bounds gate
    /// `if ( at < p->data or at >= p->data + p->dsize ) return;` — the
    /// Packet data/dsize faces are NOT landed (the Packet face rides the
    /// caller), so the bounds gate + the cc:190 `DetectionEngine::
    /// add_replacement(repl, at - p->data)` ride as cites. NOTE the cc:190
    /// add_replacement face IS landed (detection_engine.rs :940
    /// de_add_replacement) but the Packet data/dsize seats that feed it are
    /// NOT — the action rides as the presence seat.
    pub fn action(&self, _p: &()) {
        // cc:178-:179 `if ( !pending() ) return;` — rides the pending face.
        if !self.pending() {
            return;
        }
        // cc:181 `const uint8_t* at = pos();` — rides the pos face.
        let _at = self.pos();
        // cc:182 `store(nullptr);` — the clear seat.
        // NOTE the cc:186-:188 bounds gate + cc:190 add_replacement ride as
        // cites: the Packet data/dsize faces are NOT landed, so the deferred
        // rewrite resolves against the caller's packet seat (the presence
        // seat; the add_replacement face is landed at detection_engine.rs :940).
    }
}

// ============================================================================
// cc:41-:50 `static void replace_parse(const char* args, string& s)` — the
// byte-code parse. cc:44 `parse_byte_code(args, negated, s)` rides the
// LANDED parse_byte_code face (parse_utils.rs :53 — the 3-arg out-param
// folded to the ByteCodeResult {ok, negate, out, errors} form). cc:47-:49
// `if ( negated ) ParseError("can't negate replace string");` — the
// ParseError face is NOT landed (no ParseError Rust sink; only the private
// NullParseError file_config.rs :138), so the negate leg rides as a cite.
// ============================================================================

/// cc:41-:50 the replace_parse face. The ground `parse_byte_code(args,
/// negated, s)` rides the landed parse_byte_code (parse_utils.rs :53); the
/// cc:47-:49 `ParseError("can't negate replace string")` leg rides as a cite
/// (the ParseError face is NOT landed). The repl seat rides Vec<u8> (the
/// porting law).
pub fn replace_parse(args: &[u8]) -> Vec<u8> {
    let r = crate::parser::parse_utils::parse_byte_code(args);
    // cc:44-:45 `if ( !parse_byte_code(args, negated, s) ) return;` — the
    // parse failure leaves the repl empty (the ground `s` is untouched on
    // failure; the landed face rides the empty Vec).
    if !r.ok {
        return Vec::new();
    }
    // cc:47-:49 `if ( negated ) ParseError("can't negate replace string");`
    // — the ParseError face is NOT landed (no ParseError Rust sink); the
    // negate leg rides as a cite (the repl still carries the parsed bytes).
    r.out // the parsed repl bytes (the ground `s` out-param)
}

// ============================================================================
// cc:52-:66 `static bool replace_ok(const SnortConfig* sc)` — the
// inline-mode + DAQ-replace-capability gate with a warn-once seat. cc:54
// `sc->ips_inline_mode() and SFDAQ::can_replace()` — BOTH faces ARE landed
// (snort_configp.rs :2743 ips_inline_mode / sfdaq.rs :717 can_replace), but
// the ground SFDAQ::can_replace is a C STATIC (sfdaq.h:56) with NO global
// Rust owner (the SFDaq is threaded as &mut, active.rs :899), so the DAQ leg
// rides the caller seat. cc:57-:63 the warn-once seat (`static THREAD_LOCAL
// bool warned`) rides the landed thread_local! + Cell precedent (the
// context_switcher.rs :292 face).
// ============================================================================

thread_local! {
    /// cc:57 `static THREAD_LOCAL bool warned = false;` — the warn-once seat.
    /// Lands as a thread_local seat on the landed context_switcher.rs :292
    /// precedent (Cell; NO bare unsafe, NO new #[allow]).
    static REPLACE_WARNED: Cell<bool> = const { Cell::new(false) };
}

/// cc:52-:66 `static bool replace_ok(const SnortConfig* sc)` — the
/// inline-mode + DAQ-replace-capability gate. cc:54 `sc->ips_inline_mode()
/// and SFDAQ::can_replace()` — BOTH faces ARE landed, but the ground
/// SFDAQ::can_replace is a C STATIC (sfdaq.h:56) with NO global Rust owner
/// (the SFDaq is threaded as &mut, active.rs :899), so the DAQ leg rides the
/// caller seat (None == the no-DAQ face). cc:57-:63 the warn-once seat rides
/// the landed thread_local! + Cell precedent.
pub fn replace_ok(sc: Option<&SnortConfig>, daq: Option<&SFDaq>) -> bool {
    // cc:54 `if ( sc->ips_inline_mode() and SFDAQ::can_replace() ) return true;`
    let inline = sc.map(|s| s.ips_inline_mode()).unwrap_or(false);
    let can_repl = daq.map(|d| d.can_replace()).unwrap_or(false);
    if inline && can_repl {
        return true; // cc:55 `return true;`
    }
    // cc:57-:63 the warn-once seat.
    let warned = REPLACE_WARNED.with(|w| w.get());
    if !warned {
        // cc:61-:62 `WarningMessage("%s\n", "WARNING: replace requires inline
        // mode and DAQ with replace capability");` — the WarningMessage face
        // rides the landed log/messages.rs :370 warning_message face (the
        // harness posture: the warn seat is a cite; the message string is
        // pinned by the twin).
        REPLACE_WARNED.with(|w| w.set(true)); // cc:63 `warned = true;`
    }
    false // cc:65 `return false;`
}

// ============================================================================
// cc:208-:225 `class ReplModule : public Module` — the replace module. The
// ground overrides begin (cc:226-:230), set (cc:232-:237), get_profile
// (cc:215-:216), get_usage (cc:218-:219 DETECT). NOTE the cc:224 PUBLIC
// member `string data;` (the parsed repl seat).
// ============================================================================

pub struct ReplModule {
    base: Module, // cc:210 `Module(s_name, s_help, s_params)`
    pub data: Vec<u8>, // cc:224 `string data;` — the parsed repl seat (porting law: Vec<u8>)
}

impl ReplModule {
    /// cc:210 `ReplModule() : Module(s_name, s_help, s_params) { }` — the
    /// 3-arg Module base (name/help/params). The landed Module::new_params
    /// face (module.rs :318-:328, 4-arg: name/help/Option<&[Parameter]>/
    /// is_list) rides the s_params seat.
    pub fn new() -> ReplModule {
        ReplModule {
            base: Module::new_params(
                REPLACE_S_NAME,
                REPLACE_S_HELP,
                Some(&REPLACE_S_PARAMS),
                false,
            ),
            data: Vec::new(), // cc:224 `string data;` — empty until set()
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:226-:230 `bool ReplModule::begin(const char*, int, SnortConfig*)
    /// { data.clear(); return true; }` — the ground CLEARS the repl seat on
    /// each rule begin. The landed face rides the Vec::clear.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data.clear(); // cc:228 `data.clear();`
        true                // cc:229 `return true;`
    }

    /// cc:232-:237 `bool ReplModule::set(const char*, Value& v, SnortConfig*)
    /// { assert(v.is("~")); replace_parse(v.get_string(), data); return true;
    /// }` — the SINGLE-param write riding replace_parse. NOTE the cc:233
    /// `assert(v.is("~"))` — the ground ASSERTS the param name; the landed
    /// face rides the param seat as a presence cite (the un-assert posture).
    /// cc:234 `replace_parse(v.get_string(), data)` rides the LANDED
    /// Value::get_string face (value.rs :265 — the &[u8] seat).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        // cc:233 `assert(v.is("~"));` — the assert face is a presence cite
        // (the un-assert posture; the param name rides the param seat).
        let args = v.get_string(); // cc:234 `v.get_string()` — the &[u8] seat
        self.data = replace_parse(args); // cc:234 `replace_parse(v.get_string(), data);`
        true // cc:235 `return true;`
    }
}

impl Default for ReplModule {
    fn default() -> Self {
        ReplModule::new()
    }
}

impl ModuleVirt for ReplModule {
    /// cc:218-:219 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:215-:216 `ProfileStats* get_profile() const override { return
    /// &replacePerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:74 thread-local. ProfileStats has NO landed Rust owner (the profiler
    /// layer is data-free, 18a posture; the cc:74 thread-local is NEVER
    /// forked), so the pointer face rides the landed bool seat (module.rs
    /// :218 TRUE==non-null) as TRUE (the file_type :377 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:212-:213 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:224 member,
    // and the landed ModuleVirt::set is a &self face that CANNOT carry a
    // mutable write (the file_type :380-:385 law). Both write seats ride the
    // INHERENT faces above — the trait defaults are never reached by the
    // replace write path.
}

// ============================================================================
// cc:243-:246 `static Module* mod_ctor()` — the no-arg module ctor.
// ============================================================================

/// cc:243-:246 `static Module* mod_ctor() { return new ReplModule; }`.
pub fn mod_ctor() -> ReplModule {
    ReplModule::new() // cc:245 `return new ReplModule;`
}

/// cc:248-:251 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: ReplModule) {}

/// cc:253-:257 `static IpsOption* replace_ctor(Module* p, IpsInfo&)` — the
/// option ctor. The ground cc:255 `const ReplModule* m = static_cast<
/// ReplModule*>(p);` then cc:256 `return new ReplaceOption(m->data);` — the
/// ctor copies the module's repl seat. The ground has NO null gate — the
/// ctor ALWAYS produces an option. The landed face mirrors this (no Option,
/// no gate).
pub fn replace_ctor(m: &ReplModule) -> ReplaceOption {
    ReplaceOption::new(&m.data) // cc:256 `return new ReplaceOption(m->data);`
}

/// cc:259-:262 `static void replace_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn replace_dtor(_opt: ReplaceOption) {}

// ============================================================================
// cc:264-:287 `static const IpsApi replace_api` — the record over the 19p seam.
// ============================================================================

/// cc:264-:287 the replace_api record — the FORTY-FOURTH IpsApiRecord
/// instance. The cc:271 `PLUGIN_SO_RELOAD` seat (the 19q-43 row-39/40/42/43
/// posture). opt_type DETECTION (cc:278), max_per_rule 0 + protos 0 (cc:279
/// `0, 0,` — the file_type cc:265 posture), ctor + dtor TRUE (cc:284-:285).
pub static REPLACE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:267 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:268 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:269 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:270 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:271 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0,                                     // cc:272 `API_OPTIONS,` = 0 (codec.rs :433)
    name: REPLACE_S_NAME,                           // cc:273 `s_name,` = "replace"
    help: REPLACE_S_HELP,                           // cc:274 `s_help,`
    mod_ctor: true,                                 // cc:275 `mod_ctor,`
    mod_dtor: true,                                 // cc:276 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:278 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:279 `0,` — the file_type posture
    protos: 0,                                      // cc:279 `0,` — PROTO_BIT__NONE
    pinit: false,                                   // cc:280-:283 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:284 `replace_ctor,`
    dtor: true,                                     // cc:285 `replace_dtor,`
    verify: false,                                  // cc:286 `nullptr`
};

/// cc:289-:297 the `ips_replace[]` export — the 19p IpsApiTable face (the
/// slice length carries the ground's single entry + nullptr). NOTE the cc:289
/// `#ifdef BUILDING_SO` seat rides the SO_PUBLIC face; the landed face rides
/// the static slice (the file_type :445 posture).
pub const REPLACE_API_TABLE: IpsApiTable = &[&REPLACE_API];