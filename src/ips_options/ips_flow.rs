//! Row 50 — the ground `ips_options/ips_flow.cc` (440 L, md5
//! `08c3ab23b2f2f761e6a4a0d90e072b3a`, NO ground header — ips_flow.h ABSENT)
//! transcribed LITERALLY per the porting law (NEXT.md / ORCHESTRATOR_PROMPT).
//! The session-property detection body: the flow option checks a rule's
//! session direction (to_client/to_server/from_client/from_server), stream
//! establishment (established/not_established/stateless), and reassembly
//! posture (no_stream/only_stream/no_frag/only_frag) against the packet's
//! runtime flags.
//!
//! Ground faces and their landed posture:
//!   * cc:35 `#define s_name "flow"` -> FLOW_S_NAME.
//!   * cc:37 `static THREAD_LOCAL ProfileStats flowCheckPerfStats;` -> no
//!     owner (profiler data-free, 18a posture); the RuleProfile seats at
//!     cc:116/... ride no-op cites; the module get_profile rides the bool
//!     seat (module.rs :218 TRUE==non-null, the dsize :207 posture).
//!   * cc:39-:42 the ONLY_STREAM/ONLY_FRAG/IGNORE_STREAM/IGNORE_FRAG macros
//!     (0x01/0x02/0x01/0x02 — IGNORE_* == ONLY_* values) -> pub consts.
//!   * cc:44-:53 `struct FlowCheckData` — SEVENTH STRUCT config seat of the
//!     fleet (rows 42 ipopts / 45 ip_proto / 46 isdataat / 47 rpc / 48
//!     base64 / 49 flags first..sixth) — 7 x u8 fields (from_server,
//!     from_client, ignore_reassembled, only_reassembled, stateless,
//!     established, unestablished).
//!   * cc:55-:68 `class FlowCheckOption : public IpsOption` — the ctor takes
//!     the config seat; hash cc:74-:89 rides TWO mixes + the cc:82-:83
//!     post-mix adds (the rpc :80 posture); operator== cc:91-:112 is the
//!     base-name gate + the SEVEN-field equality; eval cc:114-:195 reads the
//!     packet RUNTIME flags through the row-scoped FlowEvalReadFace.
//!   * eval cc:114-:195: cc:122/128 established/unestablished vs
//!     PKT_STREAM_EST; cc:137-:158 from_client/from_server vs
//!     is_from_application_client()/is_from_application_server() (packet.h
//!     :317-:319, bodies packet.cc :330-:344 — flow-direction swap legs;
//!     the Flow owner is NOT landed, so the two app-direction bools ride
//!     the read face, cited); cc:161-:192 ignore/only_reassembled vs
//!     PKT_REBUILT_STREAM/PKT_REBUILT_FRAG + has_paf_payload() (packet.h
//!     :327 — rides the read face's has_paf_payload seat).
//!   * cc:201-:248 `static bool flow_verify(const FlowCheckData*)` — the
//!     FIVE-branch ParseError verify cascade; the ParseError face is
//!     UN-LANDED (the messages.rs :214 &mut self method cannot be a free
//!     throwing function), so each bad leg rides a presence cite + early
//!     return false (the row-44/45/46/49 posture).
//!   * cc:254-:290 `static const Parameter s_params[]` — the ELEVEN
//!     PT_IMPLIED flag parameters + the cc:289 PT_MAX sentinel (the
//!     base64 :396 PtImplied precedent).
//!   * cc:295-:312 `class FlowModule : public Module` — the embedded-base
//!     face (19a posture); begin cc:314-:318 memsets the seat; end
//!     cc:320-:323 = flow_verify(data) — the FIRST module end() override of
//!     the fleet (vba_data :236 / file_meta :194 end faces are inherent
//!     helpers, NOT ModuleVirt overrides); set cc:325-:361 the eleven
//!     v.is() cascade.
//!   * cc:367-:405 mod_ctor/mod_dtor/flow_ctor/flow_dtor — flow_ctor
//!     cc:377-:400 carries the IpsOption::set_stateless/set_to_client/
//!     set_to_server info-write legs (the ground statics mutate the
//!     IpsInfo; no landed owner — the legs ride cited no-op faces, the
//!     row-20 posture) + the cc:390-:398 ICMP guard ParseError leg +
//!     nullptr (rides Option::None, the dsize :357 posture).
//!   * cc:407-:430 `static const IpsApi flow_api` — PT_IPS_OPTION record,
//!     OPT_TYPE_DETECTION, cc:422 `-1, 0,` — max_per_rule -1 (the THIRD
//!     -1 seat after rows 25 dsize / 47 rpc / 49 flags... actually the
//!     -1 seats: dsize cc:180, rpc, flags; flow is the fleet's next) and
//!     protos 0 (PROTO_BIT__NONE, the 20b zero-mask posture).
//!   * cc:432-:440 the export table — the 19p IpsApiTable deviation.
//!
//! Deviations (source-cited inline; KNOWN DEVIATIONS.md :642 Packet gap):
//!   * Packet/TcpHeader/Flow owners NOT landed -> FlowEvalReadFace
//!     (packet_flags + from_client/from_server + app-direction + paf seats).
//!   * ParseError un-landed -> presence cites + early returns.
//!   * ProfileStats/RuleProfile un-landed -> no-op cites + bool get_profile.
//!   * IpsInfo direction-write statics (set_stateless/set_to_client/
//!     set_to_server/get_protocol_id) NOT landed -> cited no-op faces;
//!     the ICMP guard rides the read face's protocol_id seat.

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION,
    PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use crate::target_based::snort_protocols::SNORT_PROTO_ICMP;

/// cc:35 `#define s_name "flow"` — the option/module name.
pub const FLOW_S_NAME: &str = "flow";

/// cc:292-:293 `#define s_help "rule option to check session properties"`
/// — the module help string.
pub const FLOW_S_HELP: &str = "rule option to check session properties";

/// cc:39 `#define ONLY_STREAM   0x01` — the cc:178 only-reassembled STREAM
/// gate bit (and cc:41 IGNORE_STREAM == 0x01, same value).
pub const ONLY_STREAM: u8 = 0x01;
/// cc:40 `#define ONLY_FRAG     0x02` — the cc:186 only-reassembled FRAG
/// gate bit (and cc:42 IGNORE_FRAG == 0x02, same value).
pub const ONLY_FRAG: u8 = 0x02;

/// packet.h :51 `#define PKT_STREAM_EST 0x00000008` — the cc:122/128
/// established-stream gate bit.
pub const PKT_STREAM_EST: u64 = 0x00000008;
/// packet.h :48 `#define PKT_REBUILT_STREAM 0x00000002` — the cc:163/180
/// reassembled-stream gate bit.
pub const PKT_REBUILT_STREAM: u64 = 0x00000002;
/// packet.h :47 `#define PKT_REBUILT_FRAG 0x00000001` — the cc:171/188
/// rebuilt-fragment gate bit.
pub const PKT_REBUILT_FRAG: u64 = 0x00000001;
/// packet.h :58 `#define PKT_PDU_HEAD 0x00000100` — the has_paf_payload()
/// PDU leg (packet.h :327 `(packet_flags & PKT_REBUILT_STREAM) or
/// is_full_pdu()`; :104 PKT_PDU_FULL = HEAD|TAIL).
pub const PKT_PDU_HEAD: u64 = 0x00000100;
/// packet.h :59 `#define PKT_PDU_TAIL 0x00000200` — the has_paf_payload()
/// PDU leg (cc:322 is_full_pdu `(packet_flags & PKT_PDU_FULL) ==
/// PKT_PDU_FULL`).
pub const PKT_PDU_TAIL: u64 = 0x00000200;

/// cc:44-:53 `struct FlowCheckData { uint8_t from_server; uint8_t
/// from_client; uint8_t ignore_reassembled; uint8_t only_reassembled;
/// uint8_t stateless; uint8_t established; uint8_t unestablished; }` —
/// SEVENTH STRUCT config seat of the fleet. The cc:311 `FlowCheckData data
/// = {};` module member default-zeroes through this Default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlowCheckData {
    /// cc:46 `uint8_t from_server;`
    pub from_server: u8,
    /// cc:47 `uint8_t from_client;`
    pub from_client: u8,
    /// cc:48 `uint8_t ignore_reassembled;`
    pub ignore_reassembled: u8,
    /// cc:49 `uint8_t only_reassembled;`
    pub only_reassembled: u8,
    /// cc:50 `uint8_t stateless;`
    pub stateless: u8,
    /// cc:51 `uint8_t established;`
    pub established: u8,
    /// cc:52 `uint8_t unestablished;`
    pub unestablished: u8,
}

// ============================================================================
// cc:114-:195 the eval packet-runtime READ face (row-scoped, the dsize/ack/
// flags EvalReadFace precedent). The full snort::Packet owner is NOT landed
// (row 20 law; KNOWN DEVIATIONS.md :642), so the eval rides a row-scoped
// read face: the cc:122/128 packet_flags leg, the cc:140/152
// is_from_application_client()/server() legs, the cc:163/171/180/188
// packet_flags legs, and the cc:180 has_paf_payload() leg.
// ============================================================================

/// The row-scoped packet READ face the cc:114-:195 eval touches:
///   * packet_flags carries the cc:122 `p->packet_flags & PKT_STREAM_EST`,
///     cc:163 `& PKT_REBUILT_STREAM`, cc:171 `& PKT_REBUILT_FRAG`, cc:188
///     `& PKT_REBUILT_FRAG` legs (packet.h :136 `uint64_t packet_flags`).
///   * from_client carries the cc:304 is_from_client() leg (packet.h :304
///     `(packet_flags & PKT_FROM_CLIENT) != 0`) resolved by the read-face
///     builder (the Flow owner is NOT landed).
///   * from_server carries the cc:308 is_from_server() leg.
///   * app_client / app_server carry the cc:140/152
///     is_from_application_client()/server() legs (packet.h :317-:319,
///     bodies packet.cc :330-:344 — the flow-direction swap).
///   * has_paf_payload carries the cc:180 has_paf_payload() leg (packet.h
///     :327 `(packet_flags & PKT_REBUILT_STREAM) or is_full_pdu()`).
#[derive(Debug, Default)]
pub struct FlowEvalReadFace {
    /// packet.h :136 `uint64_t packet_flags` — the cc:122/128/163/171/188
    /// gate bits.
    pub packet_flags: u64,
    /// packet.h :304 `is_from_client()` — the cc:140/152 app-direction
    /// leg builder input.
    pub from_client: bool,
    /// packet.h :308 `is_from_server()`.
    pub from_server: bool,
    /// packet.cc :330 `is_from_application_client()` resolved.
    pub app_client: bool,
    /// packet.cc :338 `is_from_application_server()` resolved.
    pub app_server: bool,
    /// packet.h :327 `has_paf_payload()` — the cc:180 only-reassembled
    /// STREAM leg.
    pub has_paf_payload: bool,
}

impl FlowEvalReadFace {
    /// The cc:180 has_paf_payload() leg computed from packet_flags when the
    /// caller only carries the flags seat (packet.h :327 `(packet_flags &
    /// PKT_REBUILT_STREAM) or is_full_pdu()`; :322 is_full_pdu
    /// `(packet_flags & PKT_PDU_FULL) == PKT_PDU_FULL`).
    pub fn has_paf_payload_from_flags(flags: u64) -> bool {
        let rebuilt = (flags & PKT_REBUILT_STREAM) != 0;
        let full_pdu = (flags & (PKT_PDU_HEAD | PKT_PDU_TAIL)) == (PKT_PDU_HEAD | PKT_PDU_TAIL);
        rebuilt || full_pdu
    }
}

// ============================================================================
// cc:55-:68 `class FlowCheckOption : public IpsOption` — the session-check
// option. The ground ctor cc:58-:59 `FlowCheckOption(const FlowCheckData& c)
// : IpsOption(s_name), config(c) { }` rides the 1-arg IpsOption identity;
// hash cc:74-:89 (TWO mixes + post-mix adds, the rpc posture); operator==
// cc:91-:112 (base gate + SEVEN fields); eval cc:114-:195.
// ============================================================================

/// cc:55-:68 the option body; cc:67 `FlowCheckData config;` is the ctor's
/// `config(c)` copy the eval + hash read.
pub struct FlowCheckOption {
    /// cc:58 `IpsOption(s_name)` — name=flow, type=OTHER default.
    base: IpsOption,
    /// cc:67 `FlowCheckData config;` — the ctor's `c` copy.
    config: FlowCheckData,
}

impl FlowCheckOption {
    /// cc:58-:59 `FlowCheckOption(const FlowCheckData& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor.
    pub fn new(config: FlowCheckData) -> FlowCheckOption {
        FlowCheckOption {
            base: IpsOption::new(FLOW_S_NAME, crate::framework::ips_option::OptionType::Other),
            config, // cc:59 `config(c)`
        }
    }

    /// the base-option seat (the 19q-31 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:67 the config read seat (the twin pins the ctor's `config(c)`
    /// copy through this face).
    pub fn config(&self) -> &FlowCheckData {
        &self.config
    }

    /// cc:74-:89 `uint32_t FlowCheckOption::hash() const` — the ground
    /// builds a=from_server|(from_client<<16), b=ignore|(only<<16),
    /// c=stateless|(established<<16); mix; a+=unestablished; b+=IpsOption::
    /// hash(); mix; finalize; return c. The landed faces: crate::hash::mix/
    /// finalize (hash_key_operations.rs :24/:53) + IpsOption::hash
    /// (ips_option.rs :83).
    pub fn hash(&self) -> u32 {
        let mut a =
            (self.config.from_server as u32) | ((self.config.from_client as u32) << 16); // cc:76
        let mut b = (self.config.ignore_reassembled as u32)
            | ((self.config.only_reassembled as u32) << 16); // cc:77
        let mut c = (self.config.stateless as u32) | ((self.config.established as u32) << 16); // cc:78

        mix(&mut a, &mut b, &mut c); // cc:80 `mix(a,b,c);`

        a = a.wrapping_add(self.config.unestablished as u32); // cc:82 `a += config.unestablished;` (C uint32 wrap)
        b = b.wrapping_add(self.base.hash()); // cc:83 `b += IpsOption::hash();` (C uint32 wrap)

        mix(&mut a, &mut b, &mut c); // cc:85 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:86 `finalize(a,b,c);`

        c // cc:88 `return c;`
    }

    /// cc:91-:112 `bool FlowCheckOption::operator==(const IpsOption& ips)
    /// const` — the ground requires BOTH the IpsOption base name equality
    /// AND the SEVEN-field FlowCheckData equality (cc:100-:106). The landed
    /// face rides IpsOption::option_eq (ips_option.rs :92) + FlowCheckData's
    /// derived PartialEq. The ground static_cast down-cast is NOT forked.
    pub fn option_eq(&self, other: &IpsOption, other_config: &FlowCheckData) -> bool {
        if !self.base.option_eq(other) {
            return false; // cc:93-:94 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        self.config == *other_config // cc:100-:106 the seven-field equality
    }

    /// cc:114-:195 `IpsOption::EvalStatus eval(Cursor&, Packet* p)` — the
    /// session-property eval. The Packet owner is NOT landed (row 20 law),
    /// so the runtime legs ride the FlowEvalReadFace; the cc:116 RuleProfile
    /// seat is a no-op cite.
    pub fn eval(&self, _c: &mut Cursor, p: &FlowEvalReadFace) -> EvalStatus {
        let fcd = &self.config; // cc:118 `const FlowCheckData* fcd = &config;`

        // cc:116 `RuleProfile profile(flowCheckPerfStats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:37 thread-local has no
        // owner), rides as a no-op cite.

        // cc:120-:134 "Check established/unestablished first".
        if fcd.established == 1 && (p.packet_flags & PKT_STREAM_EST) == 0 {
            // cc:122-:127 — requires established, isn't.
            return EvalStatus::NoMatch; // cc:126 `return NO_MATCH;`
        } else if fcd.unestablished == 1 && (p.packet_flags & PKT_STREAM_EST) != 0 {
            // cc:128-:133 — looking for unestablished, this is established.
            return EvalStatus::NoMatch; // cc:132 `return NO_MATCH;`
        }

        // cc:136-:146 "Now check from client".
        if fcd.from_client != 0 {
            // cc:137 `if (fcd->from_client)`
            if !p.app_client && p.app_server {
                // cc:140 `if (!p->is_from_application_client() &&
                //   p->is_from_application_server())`
                return EvalStatus::NoMatch; // cc:143 `return NO_MATCH;`
            }
        }

        // cc:148-:158 "And from server".
        if fcd.from_server != 0 {
            // cc:149 `if (fcd->from_server)`
            if !p.app_server && p.app_client {
                // cc:152 `if (!p->is_from_application_server() &&
                //   p->is_from_application_client())`
                return EvalStatus::NoMatch; // cc:155 `return NO_MATCH;`
            }
        }

        // cc:160-:167 "...ignore_reassembled" STREAM leg.
        if (fcd.ignore_reassembled & ONLY_STREAM) != 0 {
            // cc:161 `if (fcd->ignore_reassembled & IGNORE_STREAM)`
            if (p.packet_flags & PKT_REBUILT_STREAM) != 0 {
                // cc:163 `if (p->packet_flags & PKT_REBUILT_STREAM)`
                return EvalStatus::NoMatch; // cc:165 `return NO_MATCH;`
            }
        }

        // cc:169-:175 FRAG leg.
        if (fcd.ignore_reassembled & ONLY_FRAG) != 0 {
            // cc:169 `if (fcd->ignore_reassembled & IGNORE_FRAG)`
            if (p.packet_flags & PKT_REBUILT_FRAG) != 0 {
                // cc:171 `if (p->packet_flags & PKT_REBUILT_FRAG)`
                return EvalStatus::NoMatch; // cc:173 `return NO_MATCH;`
            }
        }

        // cc:177-:184 "...only_reassembled" STREAM leg.
        if (fcd.only_reassembled & ONLY_STREAM) != 0 {
            // cc:178 `if (fcd->only_reassembled & ONLY_STREAM)`
            if !p.has_paf_payload {
                // cc:180 `if ( !p->has_paf_payload() )`
                return EvalStatus::NoMatch; // cc:182 `return NO_MATCH;`
            }
        }

        // cc:186-:192 FRAG leg.
        if (fcd.only_reassembled & ONLY_FRAG) != 0 {
            // cc:186 `if (fcd->only_reassembled & ONLY_FRAG)`
            if (p.packet_flags & PKT_REBUILT_FRAG) == 0 {
                // cc:188 `if (!(p->packet_flags & PKT_REBUILT_FRAG))`
                return EvalStatus::NoMatch; // cc:190 `return NO_MATCH;`
            }
        }

        EvalStatus::Match // cc:194 `return MATCH;`
    }
}

// ============================================================================
// cc:201-:248 `static bool flow_verify(const FlowCheckData* fcd)` — the
// FIVE-branch ParseError verify cascade the module end() calls. The
// ParseError face is UN-LANDED (messages.rs :214 &mut self), so each bad
// leg rides a presence cite + early return false (the row-44/45/46/49
// posture). The ground returns bool; the landed face mirrors it.
// ============================================================================

/// cc:201-:248 the verify cascade — returns the ground bool. The ParseError
/// legs cite the ground message strings in comments and return false.
pub fn flow_verify(fcd: &FlowCheckData) -> bool {
    if fcd.from_client != 0 && fcd.from_server != 0 {
        // cc:203-:207 `ParseError("can't use both from_client and flow_from
        //   server"); return false;`
        return false;
    }

    if (fcd.ignore_reassembled & ONLY_STREAM) != 0 && (fcd.only_reassembled & ONLY_STREAM) != 0 {
        // cc:209-:213 `ParseError("can't use no_stream and only_stream");
        //   return false;`
        return false;
    }

    if (fcd.ignore_reassembled & ONLY_FRAG) != 0 && (fcd.only_reassembled & ONLY_FRAG) != 0 {
        // cc:215-:219 `ParseError("can't use no_frag and only_frag");
        //   return false;`
        return false;
    }

    if fcd.stateless != 0 && (fcd.from_client != 0 || fcd.from_server != 0) {
        // cc:221-:225 `ParseError("can't use flow: stateless option with
        //   other options"); return false;`
        return false;
    }

    if fcd.stateless != 0 && fcd.established != 0 {
        // cc:227-:232 `ParseError("can't specify established and stateless
        //   options in same rule"); return false;`
        return false;
    }

    if fcd.stateless != 0 && fcd.unestablished != 0 {
        // cc:234-:239 `ParseError("can't specify unestablished and stateless
        //   options in same rule"); return false;`
        return false;
    }

    if fcd.established != 0 && fcd.unestablished != 0 {
        // cc:241-:246 `ParseError("can't specify unestablished and
        //   established options in same rule"); return false;`
        return false;
    }

    true // cc:247 `return true;`
}

// ============================================================================
// cc:254-:290 `static const Parameter s_params[]` — the ELEVEN PT_IMPLIED
// flag parameters over the cc:289 PT_MAX sentinel (the base64 :396 PtImplied
// precedent). The ground rows are 5-field (name/type/range/default/help);
// the landed Parameter face (parameter.rs, 16c) carries name/ptype/deflt
// only — the range+help slots stay deferred (deviation row 32).
// ============================================================================

/// cc:254-:290 the eleven PT_IMPLIED flag params + sentinel.
pub static FLOW_S_PARAMS: [Parameter; 12] = [
    // cc:256-:257 `{ "to_client", Parameter::PT_IMPLIED, ... "match on server responses" }`
    Parameter { name: Some("to_client"), ptype: PtType::PtImplied, deflt: None },
    // cc:259-:260 `{ "to_server", Parameter::PT_IMPLIED, ... "match on client requests" }`
    Parameter { name: Some("to_server"), ptype: PtType::PtImplied, deflt: None },
    // cc:262-:263 `{ "from_client", Parameter::PT_IMPLIED, ... "same as to_server" }`
    Parameter { name: Some("from_client"), ptype: PtType::PtImplied, deflt: None },
    // cc:265-:266 `{ "from_server", Parameter::PT_IMPLIED, ... "same as to_client" }`
    Parameter { name: Some("from_server"), ptype: PtType::PtImplied, deflt: None },
    // cc:268-:269 `{ "established", Parameter::PT_IMPLIED, ... }`
    Parameter { name: Some("established"), ptype: PtType::PtImplied, deflt: None },
    // cc:271-:272 `{ "not_established", Parameter::PT_IMPLIED, ... }`
    Parameter { name: Some("not_established"), ptype: PtType::PtImplied, deflt: None },
    // cc:274-:275 `{ "stateless", Parameter::PT_IMPLIED, ... }`
    Parameter { name: Some("stateless"), ptype: PtType::PtImplied, deflt: None },
    // cc:277-:278 `{ "no_stream", Parameter::PT_IMPLIED, ... }`
    Parameter { name: Some("no_stream"), ptype: PtType::PtImplied, deflt: None },
    // cc:280-:281 `{ "only_stream", Parameter::PT_IMPLIED, ... }`
    Parameter { name: Some("only_stream"), ptype: PtType::PtImplied, deflt: None },
    // cc:283-:284 `{ "no_frag", Parameter::PT_IMPLIED, ... }`
    Parameter { name: Some("no_frag"), ptype: PtType::PtImplied, deflt: None },
    // cc:286-:287 `{ "only_frag", Parameter::PT_IMPLIED, ... }`
    Parameter { name: Some("only_frag"), ptype: PtType::PtImplied, deflt: None },
    // cc:289 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },
];

// ============================================================================
// cc:295-:312 `class FlowModule : public Module` — the embedded-base face
// (19a posture). The ground ctor cc:298 `FlowModule() : Module(s_name,
// s_help, s_params)` rides Module::new_params; the cc:311 `FlowCheckData
// data = {};` member is the begin()/set() write seat / end() + flow_ctor
// read seat.
// ============================================================================

/// cc:295-:312 the module body. (No derive(Debug): the ground Module base
/// does not carry a Debug face; the data seat is twin-pinned.)
pub struct FlowModule {
    base: Module,
    /// cc:311 `FlowCheckData data = {};` — the begin()/set() write seat;
    /// default-zeroes.
    pub data: FlowCheckData,
}

impl FlowModule {
    /// cc:298 `FlowModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:311 `data` default-zeroes.
    pub fn new() -> FlowModule {
        FlowModule {
            base: Module::new_params(FLOW_S_NAME, FLOW_S_HELP, Some(&FLOW_S_PARAMS), false),
            data: FlowCheckData::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:314-:318 `bool FlowModule::begin(const char*, int, SnortConfig*)
    /// { memset(&data, 0, sizeof(data)); return true; }` — the ground RESETS
    /// the data seat to all-zero on each rule begin. (The row-49 flags begin
    /// precedent — a begin() that writes a member.)
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.data = FlowCheckData::default(); // cc:316 `memset(&data, 0, sizeof(data));`
        true // cc:317 `return true;`
    }

    /// cc:320-:323 `bool FlowModule::end(const char*, int, SnortConfig*)
    /// { return flow_verify(&data); }` — the FIRST module end() override of
    /// the fleet (vba_data :236 / file_meta :194 end faces are inherent
    /// helpers, NOT ModuleVirt overrides). THE ModuleVirt trait face is
    /// &self-only, so this rides the INHERENT face (the ModuleVirt
    /// mutable-write law; the flags :150 posture).
    pub fn end(&mut self, _fqn: &str, _idx: i32) -> bool {
        flow_verify(&self.data) // cc:322 `return flow_verify(&data);`
    }

    /// cc:325-:361 `bool FlowModule::set(const char*, Value& v, SnortConfig*)`
    /// — the eleven-arm v.is() cascade. The ground const char* arg is UNREAD;
    /// the SnortConfig* param UNNAMED (never-read posture).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("to_server") {
            self.data.from_client = 1; // cc:327-:328
        } else if v.is("to_client") {
            self.data.from_server = 1; // cc:330-:331
        } else if v.is("from_server") {
            self.data.from_server = 1; // cc:333-:334
        } else if v.is("from_client") {
            self.data.from_client = 1; // cc:336-:337
        } else if v.is("stateless") {
            self.data.stateless = 1; // cc:339-:340
        } else if v.is("established") {
            self.data.established = 1; // cc:342-:343
        } else if v.is("not_established") {
            self.data.unestablished = 1; // cc:345-:346
        } else if v.is("no_stream") {
            self.data.ignore_reassembled |= ONLY_STREAM; // cc:348-:349
        } else if v.is("only_stream") {
            self.data.only_reassembled |= ONLY_STREAM; // cc:351-:352
        } else if v.is("no_frag") {
            self.data.ignore_reassembled |= ONLY_FRAG; // cc:354-:355
        } else if v.is("only_frag") {
            self.data.only_reassembled |= ONLY_FRAG; // cc:357-:358
        }
        true // cc:360 `return true;`
    }
}

/// clippy new_without_default: the cc:298 ctor has no arguments, so the
/// Default impl IS the ctor.
impl Default for FlowModule {
    fn default() -> FlowModule {
        FlowModule::new()
    }
}

impl ModuleVirt for FlowModule {
    /// cc:307-:308 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:304-:305 `ProfileStats* get_profile() const override { return
    /// &flowCheckPerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:37 thread-local. ProfileStats has NO landed Rust owner (the
    /// profiler layer is data-free, 18a posture; the cc:37 thread-local is
    /// NEVER forked), so the pointer face rides the landed bool seat
    /// (module.rs :218 TRUE==non-null) as TRUE (the dsize :207 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:300-:302 `bool begin(...)` / `bool end(...)` / `bool set(...)`
    // override do NOT ride the ModuleVirt trait face: the ground begin/set
    // MUTATE the cc:311 `data` member, and the landed ModuleVirt faces are
    // &self that CANNOT carry a mutable write (sfdaq_module.rs :204 law; the
    // flags :150 precedent). All three write/read seats ride the INHERENT
    // faces above — the trait defaults are never reached by the flow write
    // path.
}

// ============================================================================
// cc:367-:405 the ctor/dtor faces. flow_ctor cc:377-:400 carries the
// IpsOption::set_stateless/set_to_client/set_to_server info-write legs (the
// ground statics mutate the IpsInfo; NO landed owner — the legs ride cited
// no-op faces, the row-20 posture) + the cc:390-:398 ICMP guard ParseError
// leg.
// ============================================================================

/// cc:367-:370 `static Module* mod_ctor() { return new FlowModule; }` —
/// lands as a presence face per the 19p seam posture.
pub fn mod_ctor() -> FlowModule {
    FlowModule::new()
}

/// cc:372-:375 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: FlowModule) {}

/// cc:377-:400 `static IpsOption* flow_ctor(Module* p, IpsInfo& info)` — the
/// ground reads the module data, applies the direction-write legs, checks
/// the ICMP guard, then `return new FlowCheckOption(m->data);` (cc:399).
/// The ground's IpsOption::set_stateless/set_to_client/set_to_server mutate
/// the IpsInfo — NO landed owner, so the legs ride cited no-op faces (the
/// row-20 posture). The cc:390 get_protocol_id(info) seat rides the
/// protocol_id parameter (the twin pins the ICMP guard through it). The
/// cc:395 ParseError + nullptr leg rides Option::None (the dsize :357
/// posture).
pub fn flow_ctor(
    p: &FlowModule,
    _info: &mut IpsInfo,
    protocol_id: u16,
) -> Option<FlowCheckOption> {
    // cc:381-:382 `if ( m->data.stateless ) IpsOption::set_stateless(info);`
    // — info-write leg, NO landed owner, cited no-op.
    // cc:384-:388 `if ( m->data.from_server ) set_to_client(info); else if
    //   ( m->data.from_client ) set_to_server(info);` — info-write legs,
    //   NO landed owner, cited no-ops.

    // cc:390-:398 the ICMP guard.
    if protocol_id == SNORT_PROTO_ICMP {
        // cc:390 `if (IpsOption::get_protocol_id(info) == SNORT_PROTO_ICMP)`
        if (p.data.only_reassembled != ONLY_FRAG) && (p.data.ignore_reassembled != IGNORE_FRAG_EQ)
        {
            // cc:392-:393 `(m->data.only_reassembled != ONLY_FRAG) &&
            //   (m->data.ignore_reassembled != IGNORE_FRAG)`
            // cc:395 `ParseError("Cannot check flow connection for ICMP
            //   traffic");` — un-landed, presence cite.
            return None; // cc:396 `return nullptr;`
        }
    }

    Some(FlowCheckOption::new(p.data)) // cc:399 `return new FlowCheckOption(m->data);`
}

/// cc:41-:42 IGNORE_FRAG == ONLY_FRAG == 0x02 (the cc:393 ground compares
/// against IGNORE_FRAG; the macro equals ONLY_FRAG).
const IGNORE_FRAG_EQ: u8 = ONLY_FRAG;

/// cc:402-:405 `static void flow_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn flow_dtor(_opt: FlowCheckOption) {}

// ============================================================================
// cc:407-:430 `static const IpsApi flow_api` — the record over the 19p seam.
// cc:422 `-1, 0,` — max_per_rule -1 (the fleet's -1 seat after rows 25 dsize
// cc:180 / 47 rpc / 49 flags) and protos 0 (PROTO_BIT__NONE, the 20b
// zero-mask posture).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:414 the only feature bit the
/// flow record sets (0x1 per the 18c codec posture).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:407-:430 the flow_api record — mirrors the dsize/rpc/flags record in
/// the -1 max_per_rule seat (cc:422 `-1, 0,`) and the PROTO_BIT__NONE protos
/// seat (cc:422 `0,`). opt_type DETECTION (cc:421), dtor TRUE (cc:428
/// `flow_dtor,`) match the 20a-49 DETECTION records.
pub static FLOW_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:410 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:411 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:412 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:413 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:414 `PLUGIN_SO_RELOAD,`
    options: 0,                                     // cc:415 `API_OPTIONS,` = 0 (codec.rs :433)
    name: FLOW_S_NAME,                              // cc:416 `s_name,`
    help: FLOW_S_HELP,                              // cc:417 `s_help,`
    mod_ctor: true,                                 // cc:418 `mod_ctor,`
    mod_dtor: true,                                 // cc:419 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:421 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: -1,                               // cc:422 `-1,` — UNLIMITED per-rule flow checks
    protos: PROTO_BIT__NONE,                        // cc:422 `0,` — NONE=0x000000 (20b zero-mask)
    pinit: false,                                   // cc:423-:426 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:427 `flow_ctor,`
    dtor: true,                                     // cc:428 `flow_dtor,`
    verify: false,                                  // cc:429 `nullptr`
};

/// cc:432-:440 the export table — the BUILDING_SO arm (cc:433-:434
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm (cc:435-:436
/// `const BaseApi* ips_flow[]`) BOTH fold to the 19p IpsApiTable deviation.
/// The ground row is `&flow_api.base` (cc:438); the Rust face carries the
/// whole record (the seam flattened the head, 19p).
pub const IPS_FLOW_API_TABLE: IpsApiTable = &[&FLOW_API];