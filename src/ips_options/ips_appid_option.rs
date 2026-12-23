//! Port of snort3 src/network_inspectors/appid/ips_appid_option.cc
//! (282 L / 8289 B / md5 88d6998529135e4b06e6d42e4b285af3) — the "appids"
//! detection rule option. Ground class AppIdIpsOption (cc:52-:67) holds a
//! `std::set<string> appid_table` (cc:66) copied in the ctor (cc:55-:59); it
//! overrides hash (cc:69-:82), operator== (cc:84-:90) and eval (cc:110-:161).
//! The module class AppIdOptionModule (cc:173-:191) folds the comma-separated
//! rule value into the set (cc:199-:221).
//!
//! Row-scoped eval posture (the ips_ip_proto.rs precedent): the full
//! snort::Packet / Flow / AppIdSession / OdpContext owners are NOT landed, so
//! the cc:110-:161 eval rides a small read face (AppIdEvalReadFace) carrying
//! only the fields the eval touches. The per-stream http-session face reuses
//! the already-landed AppIdSessionApi::hsessions (appid_session_api.rs :136,
//! the HttpSessionIds stand-in) — no new stand-in struct is needed here.
//!
//! Shape template: src/ips_options/ips_ip_proto.rs (the option struct + base
//! seat, hash mix/finalize fold, option_eq, row-scoped EvalReadFace, module
//! face, parameter-table data). No ground header artifact (this row is a .cc
//! only; there is no ips_appid_option.h).

use std::collections::BTreeSet;

use crate::detection::rtn_checks::{PROTO_BIT__TCP, PROTO_BIT__UDP};
use crate::framework::codec::API_RESERVED;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, OptionType, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix, mix_str};
use crate::network_inspectors::appid::app_info_table::{AppInfoManager, APP_ID_NONE};
use crate::network_inspectors::appid::appid_config::OdpContext;
use crate::network_inspectors::appid::appid_session_api::{
    AppIdSessionApi, APP_ID_HTTP2, APP_ID_HTTP3,
};
use crate::network_inspectors::appid::application_ids::{AppId, AppProtoIdIndex};

// ============================================================================
// cc:46 `#define s_name "appids"`
// ============================================================================

/// cc:46 `#define s_name "appids"`.
pub const APPID_S_NAME: &str = "appids";

// ============================================================================
// cc:47-:48 `#define s_help "detection option for application ids"`
// ============================================================================

/// cc:47-:48 `#define s_help "detection option for application ids"`.
pub const APPID_S_HELP: &str = "detection option for application ids";

// ============================================================================
// cc:167-:171 `static const Parameter s_params[]` — the "~" PT_STRING row
// (cc:169, help "comma separated list of application names") + the PT_MAX
// sentinel (cc:170). The ported Parameter carries { name, ptype, deflt }
// (parameter.rs :36-:41); the ground help string rides as a cite comment.
// ============================================================================

pub static APPID_S_PARAMS: [Parameter; 2] = [
    // cc:169 `{ "~", Parameter::PT_STRING, nullptr, nullptr, "comma separated
    //        list of application names" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:170 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// cc:86-:105 the eval packet-runtime READ face (row-scoped, the ips_ip_proto
// IpProtoEvalReadFace precedent). The full snort::Packet / Flow / AppIdSession
// owners are NOT landed, so the cc:110-:161 eval rides this face. The
// per-stream http-session ids are NOT a field here: Arm B reuses the
// already-landed AppIdSessionApi::hsessions slice (appid_session_api.rs :136,
// the HttpSessionIds stand-in carrying client/payload/misc, the
// appid_http_session.h:80-83 fold).
// ============================================================================

/// The row-scoped packet/session READ face the cc:110-:161 eval touches.
/// NOTE no Debug derive: the AppIdSessionApi / OdpContext faces carry no
/// Debug impl (the landed seats), and the read face only borrows them.
#[derive(Default)]
pub struct AppIdEvalReadFace<'a> {
    /// cc:114 `if ( !p->flow )` — the flow-presence guard. `has_flow` false
    /// models the null `p->flow` (the eval returns NO_MATCH, cc:115).
    pub has_flow: bool,
    /// cc:117 `const AppIdSession* session =
    /// appid_api.get_appid_session(*(p->flow));` — None models `!session`
    /// (cc:120), which returns NO_MATCH.
    pub session: Option<&'a AppIdSessionApi>,
    /// cc:121 `session->get_odp_ctxt_version()` — the session's current ODP
    /// context version. None models a session with no odp context version
    /// face; the eval treats a missing version as a mismatch (NO_MATCH).
    pub odp_ctxt_version: Option<u32>,
    /// cc:120-:121 `pkt_thread_odp_ctxt->get_version()` — the packet-thread
    /// ODP context version. None models `!pkt_thread_odp_ctxt` (cc:120),
    /// which returns NO_MATCH.
    pub pkt_thread_odp_ctxt_version: Option<u32>,
    /// cc:125 `OdpContext& odp_ctxt = session->get_odp_ctxt();` — the context
    /// the match_id_against_rule lookups ride. None models an absent context;
    /// the eval returns NO_MATCH (defensive: ground cc:125 always yields a
    /// valid reference).
    pub odp_ctxt: Option<&'a OdpContext>,
}

// ============================================================================
// cc:52-:67 `class AppIdIpsOption : public IpsOption` — the appids option.
// The ground overrides hash (cc:69) + operator== (cc:84) + eval (cc:110).
// NOTE there is NO get_cursor_type override — the base IpsOption default rides.
// ============================================================================

pub struct AppIdIpsOption {
    base: IpsOption, // cc:56 `IpsOption(s_name)`
    /// cc:66 `set<string> appid_table;` — the comma-list of application names.
    /// Ground uses std::set<string>; BTreeSet gives ordered iteration for a
    /// deterministic hash fold (cc:77-:78 iterates the set).
    appid_table: BTreeSet<String>,
}

impl AppIdIpsOption {
    /// cc:55-:59 `AppIdIpsOption(const set<string> &appid_table) :
    /// IpsOption(s_name) { this->appid_table = appid_table; }` — the 1-arg
    /// base uses the RULE_OPTION_TYPE_OTHER default (the ips_ip_proto cc:54
    /// posture). The table rides the cc:58 copy.
    pub fn new(appid_table: BTreeSet<String>) -> AppIdIpsOption {
        AppIdIpsOption {
            base: IpsOption::new(APPID_S_NAME, OptionType::Other), // cc:56 `IpsOption(s_name)`
            appid_table,                                           // cc:58 `this->appid_table = appid_table;`
        }
    }

    /// the base-option seat (the ips_ip_proto base() posture) — the twin pins
    /// the cc:56 name + the base hash for the hash-fold test.
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// the config read seat — the cc:66 table (the twin pins the cc:58 copy).
    pub fn appid_table(&self) -> &BTreeSet<String> {
        &self.appid_table
    }

    /// cc:69-:82 `uint32_t AppIdIpsOption::hash() const { uint32_t a =
    /// appid_table.size(); uint32_t b = IpsOption::hash(); uint32_t c = 0;
    /// mix(a, b, c); for (const auto& appid_name : appid_table)
    /// mix_str(a, b, c, appid_name.c_str(), appid_name.length());
    /// finalize(a, b, c); return c; }` — the ground mixes the TABLE SIZE +
    /// each name via the STRING mix_str face (the row-43 file_type STRING-seat
    /// twin, NOT the ipopts NUMERIC seat). SEAT SHAPE — `a = size,
    /// b = IpsOption::hash(), c = 0` (cc:71-:73). BTreeSet order makes the
    /// per-name mix_str fold deterministic.
    pub fn hash(&self) -> u32 {
        let mut a = self.appid_table.len() as u32; // cc:71 `a = appid_table.size()`
        let mut b = self.base.hash();              // cc:72 `b = IpsOption::hash()`
        let mut c = 0u32;                          // cc:73 `c = 0`
        mix(&mut a, &mut b, &mut c);               // cc:75 `mix(a, b, c);`
        for appid_name in &self.appid_table {
            // cc:77-:78 `for (const auto& appid_name : appid_table)
            // mix_str(a, b, c, appid_name.c_str(), appid_name.length());`
            mix_str(
                &mut a,
                &mut b,
                &mut c,
                appid_name.as_bytes(),
                appid_name.len() as u32,
            );
        }
        finalize(&mut a, &mut b, &mut c); // cc:80 `finalize(a, b, c);`
        c                                 // cc:81 `return c;`
    }

    /// cc:84-:90 `bool AppIdIpsOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; return
    /// appid_table == static_cast<const AppIdIpsOption&>(ips).appid_table; }`
    /// — the ground requires the IpsOption base name equality AND the table
    /// set equality. The static_cast table read rides the other_table arg.
    pub fn option_eq(&self, other: &IpsOption, other_table: &BTreeSet<String>) -> bool {
        if !self.base.option_eq(other) {
            // cc:86-:87 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        self.appid_table == *other_table // cc:89 `return appid_table == ...appid_table;`
    }

    /// cc:92-:105 `bool AppIdIpsOption::match_id_against_rule(OdpContext&
    /// odp_ctxt, int32_t id) { if (id <= APP_ID_NONE) return false; const
    /// char *app_name_key = odp_ctxt.get_app_info_mgr().get_app_name_key(id);
    /// if ( nullptr != app_name_key ) { string app_name(app_name_key); if
    /// ( appid_table.find(app_name) != appid_table.end() ) return true; }
    /// return false; }` — the id lookup seat. APP_ID_NONE is 0
    /// (application_ids.h:42), so the cc:94 guard also rejects APP_ID_UNKNOWN
    /// (-1) and any non-positive id.
    pub fn match_id_against_rule(&self, odp_ctxt: &OdpContext, id: AppId) -> bool {
        if id <= APP_ID_NONE {
            // cc:94-:95 `if (id <= APP_ID_NONE) return false;`
            return false;
        }
        if let Some(app_name_key) = odp_ctxt.get_app_info_mgr().get_app_name_key(id) {
            // cc:97-:98 `const char *app_name_key =
            // odp_ctxt.get_app_info_mgr().get_app_name_key(id); if (nullptr !=
            // app_name_key)`
            if self.appid_table.contains(app_name_key) {
                // cc:100-:102 `string app_name(app_name_key); if (
                // appid_table.find(app_name) != appid_table.end() ) return true;`
                return true;
            }
        }
        false // cc:104 `return false;`
    }

    /// cc:110-:161 `IpsOption::EvalStatus AppIdIpsOption::eval(Cursor&,
    /// Packet* p)` — the appids eval. The Cursor& arg is UNNAMED (never-read);
    /// the Packet*/session rides the row-scoped read face. cc:112
    /// `RuleProfile profile(ips_appid_perf_stats);` — profiler seat NOT landed
    /// (no RuleProfile Rust type; the cc:50 thread-local has no owner), rides
    /// as a no-op cite (the ips_ip_proto cc:105 posture). cc:114-:122 the
    /// flow/session/odp-version guards; cc:124-:125 the service_id + odp_ctxt
    /// reads; cc:127-:158 the TWO arms (stream-api first-stream ids vs the
    /// per-http-session ids); cc:160 NO_MATCH otherwise.
    pub fn eval(&self, _c: &mut Cursor, p: &AppIdEvalReadFace) -> EvalStatus {
        // cc:112 `RuleProfile profile(ips_appid_perf_stats);` — profiler seat
        // NOT landed; rides as a no-op cite.
        if !p.has_flow {
            // cc:114-:115 `if ( !p->flow ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }
        let session = match p.session {
            // cc:117 `const AppIdSession* session =
            // appid_api.get_appid_session(*(p->flow));`
            Some(s) => s,
            // cc:120 `!session` leg of the skip guard.
            None => return EvalStatus::NoMatch,
        };
        // cc:119-:122 `// Skip detection for sessions using old odp context
        // after odp reload` — the three-leg guard (!session handled above,
        // !pkt_thread_odp_ctxt + version mismatch here).
        let pkt_ver = match p.pkt_thread_odp_ctxt_version {
            // cc:120 `!pkt_thread_odp_ctxt` leg.
            Some(v) => v,
            None => return EvalStatus::NoMatch,
        };
        let sess_ver = match p.odp_ctxt_version {
            // cc:121 `session->get_odp_ctxt_version()`; a missing version is a
            // mismatch (NO_MATCH).
            Some(v) => v,
            None => return EvalStatus::NoMatch,
        };
        if sess_ver != pkt_ver {
            // cc:121 `(session->get_odp_ctxt_version() !=
            // pkt_thread_odp_ctxt->get_version())`
            return EvalStatus::NoMatch;
        }
        let odp_ctxt = match p.odp_ctxt {
            // cc:125 `OdpContext& odp_ctxt = session->get_odp_ctxt();`
            Some(c) => c,
            // Defensive: ground cc:125 always yields a valid reference; an
            // absent context here evaluates to NO_MATCH.
            None => return EvalStatus::NoMatch,
        };
        let service_id = session.get_service_app_id(); // cc:124 `AppId service_id = session->get_api().get_service_app_id();`
        // cc:127-:128 the arm selector: the stream-api path runs when the
        // service is NOT http2/http3, OR is http3 with no http sessions.
        let arm_a = (service_id != APP_ID_HTTP2 && service_id != APP_ID_HTTP3)
            || (service_id == APP_ID_HTTP3 && session.get_hsessions_size() == 0);
        if arm_a {
            // cc:130-:135 the stream-api first-stream ids. cc:130 `// the
            // stream api call doesn't set the referred id, so it stays
            // APP_ID_NONE`.
            let (service, client, payload, misc) = session.get_first_stream_app_ids(); // cc:134-:135 `get_first_stream_app_ids(app_ids[SERVICE], app_ids[CLIENT], app_ids[PAYLOAD], app_ids[MISC])`
            let mut app_ids = [APP_ID_NONE; AppProtoIdIndex::Max as usize]; // cc:131 `AppId app_ids[APP_PROTOID_MAX] = {};` (zero-init == APP_ID_NONE)
            app_ids[AppProtoIdIndex::Service as usize] = service; // cc:134 `app_ids[APP_PROTOID_SERVICE]`
            app_ids[AppProtoIdIndex::Client as usize] = client;   // cc:134 `app_ids[APP_PROTOID_CLIENT]`
            app_ids[AppProtoIdIndex::Payload as usize] = payload; // cc:135 `app_ids[APP_PROTOID_PAYLOAD]`
            app_ids[AppProtoIdIndex::Misc as usize] = misc;       // cc:135 `app_ids[APP_PROTOID_MISC]`
            for i in 0..AppProtoIdIndex::Max as usize {
                // cc:137 `for ( unsigned i = 0; i < APP_PROTOID_MAX; i++ )`
                if self.match_id_against_rule(odp_ctxt, app_ids[i]) {
                    // cc:138-:139 `if (match_id_against_rule(odp_ctxt,
                    // app_ids[i])) return MATCH;`
                    return EvalStatus::Match;
                }
            }
        } else {
            // cc:143-:144 `if (match_id_against_rule(odp_ctxt, service_id))
            // return MATCH;`
            if self.match_id_against_rule(odp_ctxt, service_id) {
                return EvalStatus::Match;
            }
            // cc:146-:157 the per-http-session scan.
            for i in 0..session.get_hsessions_size() {
                // cc:146 `for (uint32_t i = 0; i <
                // session->get_api().get_hsessions_size(); i++)`
                let hsession = match session.hsessions.get(i as usize) {
                    // cc:148 `const AppIdHttpSession* hsession =
                    // session->get_http_session(i);`
                    Some(h) => h,
                    // cc:149-:150 `if (!hsession) return NO_MATCH;`
                    None => return EvalStatus::NoMatch,
                };
                if self.match_id_against_rule(odp_ctxt, hsession.client.get_id()) {
                    // cc:151-:152 `if (match_id_against_rule(odp_ctxt,
                    // hsession->client.get_id())) return MATCH;`
                    return EvalStatus::Match;
                }
                if self.match_id_against_rule(odp_ctxt, hsession.payload.get_id()) {
                    // cc:153-:154 `if (match_id_against_rule(odp_ctxt,
                    // hsession->payload.get_id())) return MATCH;`
                    return EvalStatus::Match;
                }
                if self.match_id_against_rule(odp_ctxt, hsession.misc_app_id) {
                    // cc:155-:156 `if (match_id_against_rule(odp_ctxt,
                    // hsession->misc_app_id)) return MATCH;`
                    return EvalStatus::Match;
                }
            }
        }
        EvalStatus::NoMatch // cc:160 `return NO_MATCH;`
    }
}

// ============================================================================
// cc:173-:191 `class AppIdOptionModule : public Module` — the module face.
// The ground ctor (cc:176) rides Module(s_name, s_help, s_params); the cc:190
// `std::set<string> appid_table` member is the set() write seat / ctor read
// seat. The Module base + ModuleVirt trait do NOT ride here (the face is the
// bare set seat the task scopes); the C-api faces that wrap this module
// (mod_ctor/mod_dtor/ips_ctor/ips_dtor) land at the bottom of this file.
// ============================================================================

pub struct AppIdOptionModule {
    /// cc:190 `std::set<string> appid_table;` — the begin()/set() write seat
    /// the appid_ips_ctor (bottom of this file) reads.
    pub appid_table: BTreeSet<String>,
}

impl AppIdOptionModule {
    /// cc:176 `AppIdOptionModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground ctor over the three statics; the cc:190 appid_table
    /// default-constructs empty.
    pub fn new() -> AppIdOptionModule {
        AppIdOptionModule {
            appid_table: BTreeSet::new(),
        }
    }

    /// cc:193-:197 `bool AppIdOptionModule::begin(const char*, int,
    /// SnortConfig*) { appid_table.clear(); return true; }` — the ground CLEARS
    /// the set on each rule begin.
    pub fn begin(&mut self) -> bool {
        self.appid_table.clear(); // cc:195 `appid_table.clear();`
        true                      // cc:196 `return true;`
    }

    /// cc:199-:221 `bool AppIdOptionModule::set(const char*, Value& v,
    /// SnortConfig*)` — the comma-split + quote-strip + lowercase fold. The
    /// ground receives `Value& v` (cc:199) and rides the v token stream
    /// (cc:203 `v.set_first_token()` + cc:206 `v.get_next_csv_token(tok)`,
    /// value.cc :145-:148 the std::getline-on-',' face). The ported face takes
    /// the raw value string and rebuilds the same Value token stream, so the
    /// csv split is the EXACT ground path. cc:201 `assert(v.is("~"))` rides as
    /// a presence cite (the assert face has no Rust owner). The cc:214
    /// `AppInfoManager::strdup_to_lower` rides the landed face (app_info_table
    /// .rs :266). cc:217 `snort_free(lcase_tok)` is a no-op (Rust owns the
    /// String). NOTE: the ground csv split does NOT trim whitespace, so
    /// comma-adjacent tokens are what fold in.
    pub fn set(&mut self, value: &str) -> bool {
        // cc:201 `assert(v.is("~"));` — the assert face is a presence cite
        // (the un-assert posture; the param name rides the param seat).
        let mut v = Value::from_str(value); // cc:199 `Value& v` — the rule-option value
        v.set_first_token();                // cc:203 `v.set_first_token();`
        let mut tok = String::new();        // cc:204 `string tok;`
        while v.get_next_csv_token(&mut tok) {
            // cc:206 `while ( v.get_next_csv_token(tok) )`
            if tok.starts_with('"') {
                tok.remove(0); // cc:208-:209 `if ( tok[0] == '"' ) tok.erase(0, 1);`
            }
            if tok.ends_with('"') {
                tok.pop(); // cc:211-:212 `if ( tok[tok.length()-1] == '"' ) tok.erase(tok.length() - 1, 1);`
            }
            let app_name = AppInfoManager::strdup_to_lower(&tok); // cc:214-:215 `char *lcase_tok = AppInfoManager::strdup_to_lower(tok.c_str()); string app_name(lcase_tok);`
            self.appid_table.insert(app_name); // cc:216 `appid_table.emplace(app_name);`
            // cc:217 `snort_free(lcase_tok);` — no-op, Rust owns the String.
        }
        true // cc:220 `return true;`
    }

    /// cc:223-:226 `bool AppIdOptionModule::end(const char*, int, SnortConfig*)
    /// { return true; }`.
    pub fn end(&self) -> bool {
        true // cc:225 `return true;`
    }
}

impl Default for AppIdOptionModule {
    fn default() -> Self {
        AppIdOptionModule::new()
    }
}

// ============================================================================
// cc:228-:275 the appid option api methods + the IpsApi record. Base-head
// slots ride the landed constants: PT_IPS_OPTION=*** (ips_option.rs), the
// sizeof probe pin 136 (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of),
// IPSAPI_VERSION=*** ((29<<16)|4), version 0, features API_RESERVED=0
// (cc:259 — the ground spells the reserved-field name, NOT PLUGIN_SO_RELOAD;
// base_api.h :48), options API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// cc:231-:234 `static Module* appid_option_mod_ctor() { return new
/// AppIdOptionModule; }` — lands as a presence face per the 19p seam posture
/// (nothing calls through a fn pointer in the Rust tree; the ctor face is the
/// record's mod_ctor=true slot). The ground `new` rides the by-value Rust
/// face (the ips_msg.rs :152 mod_ctor posture).
pub fn appid_mod_ctor() -> AppIdOptionModule {
    AppIdOptionModule::new() // cc:233 `return new AppIdOptionModule;`
}

/// cc:236-:239 `static void appid_option_mod_dtor(Module* m) { delete m; }` —
/// the delete face; rides the record's mod_dtor=true presence slot (Rust
/// drops the module on scope exit; the ips_msg.rs :158 posture).
pub fn appid_mod_dtor(_m: AppIdOptionModule) {}

/// cc:241-:245 `static IpsOption* appid_option_ips_ctor(Module* p,
/// IpsInfo&)` — the option-constructing ctor. The ground casts p to
/// AppIdOptionModule* (cc:243) and returns `new AppIdIpsOption(m->appid_table)`
/// (cc:244) — the ctor COPIES the set into the new option (the cc:58 seat).
/// The ground IGNORES the IpsInfo& (unnamed). The landed face returns
/// Some(AppIdIpsOption) carrying a COPY of the module's table (the
/// ips_window.rs :334 window_ctor posture — the concrete option type rides,
/// there is no IpsOption upcast seam in the Rust tree).
pub fn appid_ips_ctor(p: &AppIdOptionModule, _info: &IpsInfo) -> Option<AppIdIpsOption> {
    Some(AppIdIpsOption::new(p.appid_table.clone())) // cc:244 `return new AppIdIpsOption(m->appid_table);`
}

/// cc:247-:250 `static void appid_option_ips_dtor(IpsOption* p) { delete p; }`
/// — the delete face; rides the record's dtor=true presence slot (Rust drops
/// the option on scope exit; the ips_window.rs :340 window_dtor posture).
pub fn appid_ips_dtor(_o: AppIdIpsOption) {}

/// cc:252-:275 the appid_option_api record. Diverges from the PLUGIN_SO_RELOAD
/// fleet records at the features seat (cc:259 `API_RESERVED,` = 0) and rides
/// the FIRST TCP|UDP combined protos seat with a REAL option ctor (max_per_rule
/// 0, cc:267 `0, PROTO_BIT__TCP | PROTO_BIT__UDP,`). opt_type DETECTION
/// (cc:266), ctor+dtor TRUE (cc:272-:273), verify nullptr (cc:274).
pub static APPID_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:255 `PT_IPS_OPTION,` = 3
    size: IPSAPI_SIZEOF_IPS_API,       // cc:256 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:257 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:258 `0,`
    features: API_RESERVED,            // cc:259 `API_RESERVED,` = 0 (base_api.h :48)
    options: 0,                        // cc:260 `API_OPTIONS,` = 0 (codec.rs :433)
    name: APPID_S_NAME,                // cc:261 `s_name,`
    help: APPID_S_HELP,                // cc:262 `s_help,`
    mod_ctor: true,                    // cc:263 `appid_option_mod_ctor,`
    mod_dtor: true,                    // cc:264 `appid_option_mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:266 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                   // cc:267 `0,`
    protos: PROTO_BIT__TCP | PROTO_BIT__UDP, // cc:267 `PROTO_BIT__TCP | PROTO_BIT__UDP,`
    pinit: false,                      // cc:268-:271 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                        // cc:272 `appid_option_ips_ctor,`
    dtor: true,                        // cc:273 `appid_option_ips_dtor,`
    verify: false,                     // cc:274 `nullptr`
};

/// cc:277-:282 the export table — cc:282 `const BaseApi* ips_appid =
/// &appid_option_api.base;` rides the 19p IpsApiTable deviation: the trailing
/// nullptr terminator rides the slice length (the 18c CodecTable posture,
/// codec.rs :470; the PluginManager walk is not in this row). The ground row
/// is `&appid_option_api.base` (the BaseApi head); the Rust face carries the
/// whole record (the seam flattened the head, 19p). Declared in the
/// codec-instance shape (cd_default.rs :96); the IPS_MSG_API_TABLE posture
/// (ips_msg.rs :227).
pub const IPS_APPID_API_TABLE: IpsApiTable = &[&APPID_API];