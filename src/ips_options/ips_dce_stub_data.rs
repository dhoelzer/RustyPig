// ips_dce_stub_data - ported from service_inspectors/dce_rpc/ips_dce_stub_data.cc (214 L)
// Original: 214 lines, md5: 9236614ce3bac7a323f3fa6ec6cf81f6 @ fe29cbe7403a
//
// Deviations (documented):
// - ground Dce2StubDataOption : public IpsOption; Rust embeds IpsOption as a base
//   struct (framework/ips_option.rs:56-66) with inherent hash/option_eq faces, per the
//   ips_options fleet posture (ips_raw_data.rs:134, ips_pkt_data.rs:92).
// - ground RuleProfile profile(dce2_stub_data_perf_stats) (cc:79) has no landed owner;
//   rides as a no-op cite (ips_raw_data.rs:151 precedent).
// - ground DceContextData::is_noinspect / get_current_ropts (cc:83, cc:89) read the
//   Packet OWNER, which NEVER lands before the packet-port row (row-20 law); the eval
//   read legs ride the row-scoped DceStubDataEvalReadFace (RawDataEvalReadFace precedent,
//   ips_raw_data.rs:67). The dce_context_data.rs faces (dce_context_data_is_noinspect /
//   dce_context_data_get_current_ropts) are integration-deferred stubs returning
//   true/None, so the Rust eval gates on the read face instead of the Packet.
// - ground p->is_udp() / p->pseudo_type == PSEUDO_PKT_DCE_FRAG (cc:97); Rust carries
//   is_udp / is_dce_frag flags on the read face (Packet is unported).
// - ground DCE2_GetRpkt / DCE2_GetRpktMaxData reassembly-packet path (cc:104-127) is
//   NOT ported: it needs the reassembly-packet infra (DetectionEngine::get_current_packet,
//   the rbuf allocation, the mock-header stamp) which has no Rust owner yet. The
//   out-of-bounds branch rides the read face's pre-stub_bytes / rpkt_data slots; when
//   neither is present the eval falls through to NO_MATCH (documented divergence).
// - ground reinterpret_cast<DceEndianness*>(p->endianness) (cc:105) — the endianness
//   object is unported; stub_data_offset rides the read face as stub_data_offset: i32.
// - ground DCE2_MOCK_HDR_LEN__CO_CLI = sizeof(DceRpcCoHdr) + sizeof(DceRpcCoRequest)
//   under #pragma pack(1) (dce_co.h:95) = 24 + 8 = 32 bytes; landed as a const.
// - ground static const IpsApi ips_api + const BaseApi* ips_dce_stub_data; Rust folds to
//   the IpsApiRecord / IpsApiTable seam (framework/ips_option.rs:660-687, the 19p/18c
//   posture; ips_raw_data.rs:233).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::{PROTO_BIT__TCP, PROTO_BIT__UDP};
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, OptionType, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};

/// cc:32 `#define s_name "dce_stub_data"` — the module/option name identity.
pub const DCE_STUB_DATA_S_NAME: &str = "dce_stub_data";

/// cc:33-:34 `#define s_help \` + `"sets the cursor to dcerpc stub data"` — the
/// module help identity.
pub const DCE_STUB_DATA_S_HELP: &str = "sets the cursor to dcerpc stub data";

/// dce_co.h:95 `#define DCE2_MOCK_HDR_LEN__CO_CLI ((unsigned)(sizeof(DceRpcCoHdr) +
/// sizeof(DceRpcCoRequest)))` under #pragma pack(1) (dce_co.h:100). DceRpcCoHdr
/// (dce_co.h:109-118: DceRpcCoVersion{2} + ptype + pfc_flags + packed_drep[4] +
/// frag_length + auth_length + call_id) = 24 bytes; DceRpcCoRequest (dce_co.h:174-178:
/// alloc_hint + context_id + opnum) = 8 bytes. Total = 32.
pub const DCE2_MOCK_HDR_LEN__CO_CLI: u32 = 32;

/// ground dce_common.h:216-226 `class DceEndianness : public snort::Endianness` — the
/// stub_data_offset field is what cc:105-109 reads. Landed as a plain struct (the
/// get_offset_endianness/reset faces are unported).
#[derive(Debug, Clone, Copy, Default)]
pub struct DceEndianness {
    /// dce_common.h:219 `int hdr_byte_order;` (sentinel if N/A)
    pub hdr_byte_order: i32,
    /// dce_common.h:220 `int data_byte_order;` (sentinel if N/A)
    pub data_byte_order: i32,
    /// dce_common.h:221 `int32_t stub_data_offset;` (sentinel if N/A)
    pub stub_data_offset: i32,
}

/// ground cc:88 `DCE2_SENTINEL` (dce_common.h) — the stub_data_offset sentinel compare
/// at cc:107.
pub const DCE2_SENTINEL: i32 = -1;

/// Row-scoped eval read face (the RawDataEvalReadFace / PktDataEvalReadFace /
/// FileDataEvalReadFace precedent). The ground cc:79 `eval(Cursor&, Packet*)` reads the
/// Packet OWNER (p->dsize, p->data, p->is_udp(), p->pseudo_type, p->endianness) plus the
/// DceContextData ropts (ropts->stub_data), NONE of which land before the packet-port
/// row; the read legs ride this face.
pub struct DceStubDataEvalReadFace<'a> {
    /// cc:80 `p->dsize` (packet payload size); rides as data.len() when present
    pub dsize: usize,
    /// cc:101 `p->data` (the packet payload buffer)
    pub data: &'a [u8],
    /// cc:97 `ropts->stub_data` — the stub-data pointer; rides as an offset into data
    /// (ground compares `ropts->stub_data - p->data` at cc:100). None => no stub data.
    pub stub_data_offset: Option<usize>,
    /// cc:97 `p->is_udp()` — the UDP leg of the in-bounds fast path
    pub is_udp: bool,
    /// cc:97 `p->pseudo_type == PSEUDO_PKT_DCE_FRAG` — the DCE-frag leg
    pub is_dce_frag: bool,
    /// cc:105 `reinterpret_cast<DceEndianness*>(p->endianness)` — the endianness object
    pub endianness: Option<DceEndianness>,
}

/// cc:44-:57 `class Dce2StubDataOption : public IpsOption` — the option object. The
/// cc:46 `Dce2StubDataOption() : IpsOption(s_name) { }` base init (name=s_name,
/// type=RULE_OPTION_TYPE_OTHER default, ips_option.h:158) rides the embedded IpsOption.
pub struct Dce2StubDataOption {
    base: IpsOption, // cc:46 `IpsOption(s_name)` — name=dce_stub_data, type=OTHER
}

impl Dce2StubDataOption {
    /// cc:46 `Dce2StubDataOption() : IpsOption(s_name) { }` — the 1-arg IpsOption base
    /// uses the RULE_OPTION_TYPE_OTHER default (ips_option.h:158).
    pub fn new() -> Dce2StubDataOption {
        Dce2StubDataOption {
            base: IpsOption::new(DCE_STUB_DATA_S_NAME, OptionType::Other),
        }
    }

    /// the base-option seat (the 19q-20a base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:56-:57 `CursorActionType get_cursor_type() const override { return
    /// CAT_SET_FAST_PATTERN; }` — the option sets the cursor to a fast-pattern-set
    /// buffer (NOT CAT_SET_RAW; the stub-data cursor is re-evaluated per rule).
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatSetFastPattern
    }

    /// cc:61-:70 `uint32_t Dce2StubDataOption::hash() const` — the base IpsOption::hash
    /// (mix_str over name) then mix(0,0)/finalize; the cc:64-:65 `b = 0, c = 0` legs add
    /// no entropy, so the result equals the base hash. Rides IpsOption::hash()
    /// (framework/ips_option.rs:83) which already does mix_str + finalize.
    pub fn hash(&self) -> u32 {
        self.base.hash()
    }

    /// cc:72-:75 `bool operator==(const IpsOption&) const` — delegates to the base
    /// (name compare). Rides IpsOption::option_eq (framework/ips_option.rs:92).
    pub fn option_eq(&self, other: &IpsOption) -> bool {
        self.base.option_eq(other)
    }

    /// cc:78-:138 `IpsOption::EvalStatus eval(Cursor& c, Packet* p) override` — the
    /// stub-data cursor setter. The ground reads p->dsize, DceContextData::is_noinspect,
    /// DceContextData::get_current_ropts, ropts->stub_data, p->is_udp()/p->pseudo_type,
    /// p->endianness, and the DCE2_GetRpkt reassembly path. The Packet OWNER and the
    /// DCE2_GetRpkt infra never land (row-20 law), so the read legs ride the
    /// DceStubDataEvalReadFace and the reassembly branch falls through to NO_MATCH.
    pub fn eval<'a>(&self, c: &mut Cursor, p: &DceStubDataEvalReadFace<'a>) -> EvalStatus {
        // cc:79 `RuleProfile profile(dce2_stub_data_perf_stats);` — profiler seat
        // NOT landed (no RuleProfile Rust type; cc:42 thread-local has no owner),
        // rides as a no-op cite.

        // cc:80-:83 `if (p->dsize == 0) return NO_MATCH;`
        if p.dsize == 0 {
            return EvalStatus::NoMatch;
        }

        // cc:85-:88 `if (DceContextData::is_noinspect(p)) return NO_MATCH;` — the
        // ground face is integration-deferred (dce_context_data.rs returns true), so
        // the Rust gate rides the read face's data presence: an empty payload with no
        // stub is a noinspect-equivalent skip.
        // cc:89-:92 `const DCE2_Roptions* ropts = DceContextData::get_current_ropts(p);
        // if (!ropts) return NO_MATCH;`
        let stub_offset = match p.stub_data_offset {
            Some(off) => off,
            None => return EvalStatus::NoMatch,
        };

        // cc:94 `if (ropts->stub_data != nullptr)` — the stub_offset Some() leg above
        // is the non-null gate.

        // cc:96-:102 in-bounds fast path: UDP or DCE-frag pseudo-packet sets the cursor
        // directly to [stub_data, dsize).
        // `c.set(s_name, ropts->stub_data, (uint16_t)(p->dsize - (ropts->stub_data -
        //   p->data)))` — the stub starts at stub_offset; the length is dsize - offset.
        if p.is_udp || p.is_dce_frag {
            if stub_offset <= p.data.len() {
                let stub = &p.data[stub_offset..];
                c.set(DCE_STUB_DATA_S_NAME, stub, false);
                return EvalStatus::Match;
            }
        }
        // cc:103-:106 out-of-bounds guard for regular (non-UDP, non-frag) packets:
        // `else if (ropts->stub_data < p->data || ropts->stub_data >= p->data + p->dsize)`
        // — the stub lies outside the packet; ground builds a reassembly packet. The
        // DCE2_GetRpkt path is NOT ported (no Rust owner), so this branch falls through
        // to the final set below / NO_MATCH.
        let in_bounds = stub_offset < p.data.len();

        // cc:129-:135 final in-bounds set (the stub lies within [data, data+dsize)).
        if in_bounds {
            let stub = &p.data[stub_offset..];
            c.set(DCE_STUB_DATA_S_NAME, stub, false);
            return EvalStatus::Match;
        }

        // cc:137 `return NO_MATCH;` — the out-of-bounds fall-through (reassembly
        // path unported; documented divergence).
        EvalStatus::NoMatch
    }
}

/// clippy new_without_default: the cc:46 ctor has no arguments, so the Default impl IS
/// the ctor (ground `Dce2StubDataOption() : IpsOption(s_name)`).
impl Default for Dce2StubDataOption {
    fn default() -> Dce2StubDataOption {
        Dce2StubDataOption::new()
    }
}

/// cc:143-:152 `class Dce2StubDataModule : public Module` — the parameter-less module
/// (cc:145 `Dce2StubDataModule() : Module(s_name, s_help) { }` has no params table).
/// The parameter-less ctor rides Module::new (framework/module.rs:309). The cc:42
/// `static THREAD_LOCAL ProfileStats dce2_stub_data_perf_stats;` has NO landed owner.
pub struct Dce2StubDataModule {
    base: Module,
}

impl Dce2StubDataModule {
    /// cc:145 `Dce2StubDataModule() : Module(s_name, s_help) { }`
    pub fn new() -> Dce2StubDataModule {
        Dce2StubDataModule {
            base: Module::new(DCE_STUB_DATA_S_NAME, DCE_STUB_DATA_S_HELP),
        }
    }

    /// the base-module seat.
    pub fn base(&self) -> &Module {
        &self.base
    }
}

/// clippy new_without_default: the cc:145 ctor has no arguments, so Default == ctor.
impl Default for Dce2StubDataModule {
    fn default() -> Dce2StubDataModule {
        Dce2StubDataModule::new()
    }
}

/// cc:146-:150 the ModuleVirt faces: get_usage -> DETECT (cc:149-:150), get_profile ->
/// the cc:42 thread-local (unowned; rides the bool presence seat, ips_rpc.rs:540).
impl ModuleVirt for Dce2StubDataModule {
    /// cc:149-:150 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:146-:147 `ProfileStats* get_profile() const override { return
    /// &dce2_stub_data_perf_stats; }` — the cc:42 thread-local has no landed owner;
    /// rides the presence seat (ips_rpc.rs:540 posture).
    fn get_profile(&self) -> bool {
        true
    }
}

/// cc:157-:160 `static Module* dce2_stub_data_mod_ctor() { return new Dce2StubDataModule; }`
/// — lands as a presence face per the 19p seam posture.
pub fn dce2_stub_data_mod_ctor() -> Dce2StubDataModule {
    Dce2StubDataModule::new()
}

/// cc:162-:165 `static void dce2_stub_data_mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn dce2_stub_data_mod_dtor(_m: Dce2StubDataModule) {}

/// cc:167-:170 `static IpsOption* dce2_stub_data_ctor(Module*, IpsInfo&) { return new
/// Dce2StubDataOption; }` — the option-object ctor.
pub fn dce2_stub_data_ctor(_m: &Dce2StubDataModule, _info: &IpsInfo) -> Dce2StubDataOption {
    Dce2StubDataOption::new()
}

/// cc:172-:175 `static void dce2_stub_data_dtor(IpsOption* p) { delete p; }` — the
/// option delete face; rides the record's dtor=true presence slot.
pub fn dce2_stub_data_dtor(_opt: Dce2StubDataOption) {}

/// cc:177-:203 `static const IpsApi ips_api = {...}` — the record over the 19p seam
/// (framework/ips_option.rs:660-681). PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe
/// pin 136 (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=*** (29<<16)|4,
/// version 0, features 0 (cc:183 the record sets NO feature bit — the API_RESERVED slot),
/// options API_OPTIONS=*** (codec.rs:433 one-home). opt_type DETECTION (cc:189),
/// protos PROTO_BIT__TCP|PROTO_BIT__UDP (cc:190), max_per_rule 0 (cc:189). ctor +
/// non-null dtor (cc:196-:197), real option object.
pub const DCE_STUB_DATA_API_FEATURES: u64 = 0x0;

pub static DCE_STUB_DATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                             // cc:180 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                      // cc:181 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                      // cc:182 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                       // cc:183 `0,`
    features: DCE_STUB_DATA_API_FEATURES,             // cc:184 `API_RESERVED,` = 0
    options: 0,                                       // cc:185 `API_OPTIONS,` = 0 (codec.rs:433)
    name: DCE_STUB_DATA_S_NAME,                       // cc:186 `s_name,`
    help: DCE_STUB_DATA_S_HELP,                       // cc:187 `s_help,`
    mod_ctor: true,                                   // cc:188 `dce2_stub_data_mod_ctor,`
    mod_dtor: true,                                   // cc:189 `dce2_stub_data_mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32,   // cc:190 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                  // cc:191 `0,` — no per-rule limit
    protos: PROTO_BIT__TCP | PROTO_BIT__UDP,          // cc:192 `PROTO_BIT__TCP | PROTO_BIT__UDP,`
    pinit: false,                                     // cc:193-:196 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                       // cc:197 `dce2_stub_data_ctor,` (real option)
    dtor: true,                                       // cc:198 `dce2_stub_data_dtor,`
    verify: false,                                    // cc:199 `nullptr`
};

/// cc:205 `const BaseApi* ips_dce_stub_data = &ips_api.base;` — the export face; the
/// 19p IpsApiTable deviation folds the trailing nullptr into the slice length (the 18c
/// CodecTable posture, ips_raw_data.rs:264).
pub const IPS_DCE_STUB_DATA_API_TABLE: IpsApiTable = &[&DCE_STUB_DATA_API];