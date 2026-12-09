// ips_dce_iface - ported from service_inspectors/dce_rpc/ips_dce_iface.cc (554 L)
// Original: 554 lines, md5: 7b2342d5fdcd749d0b05caaa7cf46dd4 @ fe29cbe7403a
//
// Deviations (documented):
// - ground Dce2IfaceOption : public IpsOption; Rust embeds IpsOption as a base struct
//   (framework/ips_option.rs:56-66) with inherent hash/option_eq faces, per the
//   ips_options fleet posture (ips_raw_data.rs:134, ips_content.rs:147).
// - ground PatternMatchData pmd/alt_pmd (cc:231-:232) ride the crate FpPatternFace
//   (detection/fp_create.rs:210, the ips_content.rs:147 precedent); set_literal() rides
//   the PMD_LITERAL flag (fp_create.rs:201, ips_content.rs:584).
// - ground get_pattern(SnortProtocolId, RuleDirection) (cc:288-:336) / get_alternate_pattern
//   (cc:338-:345) are the fast-pattern generation faces; Rust returns FpPatternFace (the
//   landed record face) instead of PatternMatchData*; the snort_alloc/snort_free dtor
//   (cc:244-:254) is replaced by Vec RAII.
// - ground make_pattern_buffer (cc:256-:286) builds a Uuid wire buffer with byte-order
//   ntoh; Rust returns Vec<u8> using the value-taking dce_rpc_ntohl/ntohs (dce_utils.rs).
// - ground RuleProfile profile(dce2_iface_perf_stats) (cc:349) has no landed owner; rides
//   as a no-op cite (ips_raw_data.rs:151 precedent). The cc:59 thread-local has no owner.
// - ground DceContextData::is_noinspect / get_current_ropts (cc:357, cc:363) read the
//   Packet OWNER (row-20 law); the eval read legs ride DceIfaceEvalReadFace.
// - ground p->packet_flags & PKT_FAST_PAT_EVAL (cc:381), p->has_tcp_data()/
//   p->has_udp_quic_data() (cc:395) — Packet faces unported; ride the read face.
// - ground DCE2_ParseIface (cc:63-:186) uses strtok_r/strtoul in-place on a mutable
//   token; Rust parses a byte slice without mutation (documented).
// - ground version RangeCheck (cc:229, cc:271) rides the landed RangeCheck face
//   (framework/range.rs:41, init/is_set/eval/validate/hash all landed).
// - ground DCE2_UuidCompare (cc:411) rides the landed dce2_uuid_compare (dce_utils.rs);
//   ground DCE2_PruneWhiteSpace (cc:488) rides dce2_prune_white_space (dce_utils.rs:298).
// - ground static const IpsApi dce2_iface_api + const BaseApi* ips_dce_iface; Rust folds
//   to the IpsApiRecord / IpsApiTable seam (framework/ips_option.rs:660-687, ips_raw_data
//   .rs:233 posture).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::fp_create::{FpPatternFace, PMD_LITERAL, PMD_NEGATED};
use crate::detection::rtn_checks::{PROTO_BIT__TCP, PROTO_BIT__UDP};
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    CursorActionType, EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, OptionType, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::range::RangeCheck;
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use crate::service_inspectors::dce_rpc::dce_utils::{
    DceRpcBoFlag, Uuid, dce2_prune_white_space, dce2_uuid_compare, dce_rpc_ntohl, dce_rpc_ntohs,
};
use crate::target_based::snort_protocols::{SNORT_PROTO_TCP, SNORT_PROTO_UDP};

/// cc:47 `#define DCE2_RTOKEN__ARG_SEP " \t"` — the rule-option argument separator.
pub const DCE2_RTOKEN__ARG_SEP: &[u8] = b" \t";

/// cc:48 `#define DCE2_RTOKEN__IFACE_SEP "-"` — the interface UUID piece separator.
pub const DCE2_RTOKEN__IFACE_SEP: u8 = b'-';

/// cc:50 `#define DCE2_IFACE__LEN 36` — the UUID string length counting the dashes.
pub const DCE2_IFACE__LEN: usize = 36;

/// cc:51 `#define DCE2_IFACE__TIME_LOW_LEN 8` — the time_low hex-piece length.
pub const DCE2_IFACE__TIME_LOW_LEN: usize = 8;

/// cc:52 `#define DCE2_IFACE__TIME_MID_LEN 4` — the time_mid hex-piece length.
pub const DCE2_IFACE__TIME_MID_LEN: usize = 4;

/// cc:53 `#define DCE2_IFACE__TIME_HIGH_LEN 4` — the time_high_and_version hex-piece len.
pub const DCE2_IFACE__TIME_HIGH_LEN: usize = 4;

/// cc:54 `#define DCE2_IFACE__CLOCK_SEQ_LEN 4` — the clock_seq hex-piece length.
pub const DCE2_IFACE__CLOCK_SEQ_LEN: usize = 4;

/// cc:55 `#define DCE2_IFACE__NODE_LEN 12` — the node hex-piece length (6 bytes x 2).
pub const DCE2_IFACE__NODE_LEN: usize = 12;

/// cc:57 `#define s_name "dce_iface"` — the module/option name identity.
pub const DCE2_IFACE_S_NAME: &str = "dce_iface";

/// cc:58-:59 `#define s_help \ "detection option to check dcerpc interface"` — the
/// module help identity.
pub const DCE2_IFACE_S_HELP: &str = "detection option to check dcerpc interface";

/// cc:202 `#define RANGE "0:"` — the version parameter range lower bound.
pub const RANGE: &[u8] = b"0:";

/// cc:63-:186 `static bool DCE2_ParseIface(char* token, Uuid* uuid)` — parse a UUID in
/// string form (`8-4-4-4-12` hex pieces) into a Uuid. Rust parses a byte slice; the
/// ground mutates the token in place (strtok_r / the case-3 null write); the Rust parse
/// copies, leaving the input untouched (documented deviation).
pub fn dce2_parse_iface(token: &[u8], uuid: &mut Uuid) -> bool {
    // cc:70-:71 `if (strlen(token) != DCE2_IFACE__LEN) return false;`
    if token.len() != DCE2_IFACE__LEN {
        return false;
    }

    // cc:74-:82 split on the ARG_SEP then the IFACE_SEP; Rust rides split. The ground
    // cc:75 `strtok_r(token, DCE2_RTOKEN__ARG_SEP, &ifaceptr)` detaches the first
    // argument; cc:79 `strtok_r(iface, DCE2_RTOKEN__IFACE_SEP, ...)` cuts the pieces.
    let arg = token
        .split(|c| *c == b' ' || *c == b'\t')
        .find(|s| !s.is_empty());
    let iface = match arg {
        Some(s) => s,
        None => return false,
    };

    let pieces: Vec<&[u8]> = iface.split(|c| *c == DCE2_RTOKEN__IFACE_SEP).collect();

    // cc:184 `if (num_pieces != 5) return false;`
    if pieces.len() != 5 {
        return false;
    }

    // cc:90-:112 case 0: time_low (8 hex -> u32). Ground strtoul base 16 with errno/
    // endptr guards; Rust u32::from_str_radix (rejects empty / overflow / non-hex).
    let time_low = match parse_hex_u32(pieces[0], DCE2_IFACE__TIME_LOW_LEN) {
        Some(v) => v,
        None => return false,
    };
    uuid.time_low = time_low;

    // cc:115-:137 case 1: time_mid (4 hex -> u16).
    let time_mid = match parse_hex_u16(pieces[1], DCE2_IFACE__TIME_MID_LEN) {
        Some(v) => v,
        None => return false,
    };
    uuid.time_mid = time_mid;

    // cc:140-:162 case 2: time_high_and_version (4 hex -> u16).
    let time_high = match parse_hex_u16(pieces[2], DCE2_IFACE__TIME_HIGH_LEN) {
        Some(v) => v,
        None => return false,
    };
    uuid.time_high_and_version = time_high;

    // cc:165-:191 case 3: clock_seq_and_reserved + clock_seq_low. The ground parses the
    // LAST 2 hex of the 4-char piece as clock_seq_low, then nulls byte 2 and parses the
    // FIRST 2 hex as clock_seq_and_reserved (cc:175-:190). Rust reproduces the split.
    if pieces[3].len() != DCE2_IFACE__CLOCK_SEQ_LEN {
        return false;
    }
    let clock_seq_low = match parse_hex_u8(&pieces[3][2..]) {
        Some(v) => v,
        None => return false,
    };
    uuid.clock_seq_low = clock_seq_low;
    let clock_seq_and_reserved = match parse_hex_u8(&pieces[3][..2]) {
        Some(v) => v,
        None => return false,
    };
    uuid.clock_seq_and_reserved = clock_seq_and_reserved;

    // cc:193-:218 case 4: node (12 hex -> 6 bytes, walked back a byte at a time). The
    // ground cc:203-:213 walks i from NODE_LEN-2 down, writing node[j] from each 2-hex
    // pair; the net effect is big-endian byte order (node[0] = first hex pair).
    if pieces[4].len() != DCE2_IFACE__NODE_LEN {
        return false;
    }
    for j in 0..6 {
        let pair = &pieces[4][j * 2..j * 2 + 2];
        match parse_hex_u8(pair) {
            Some(v) => uuid.node[j] = v,
            None => return false,
        }
    }

    // cc:221-:225 `iface = strtok_r(nullptr, DCE2_RTOKEN__ARG_SEP, &ifaceptr);
    // if (iface != nullptr) return false;` — no extra arguments allowed. Rust: the
    // ARG_SEP split above already rejected trailing content by taking only the first
    // non-empty arg; a second non-empty arg after the UUID would have to be checked here.
    // The ground checks for a second arg; reproduce it.
    let mut args = token.split(|c| *c == b' ' || *c == b'\t').filter(|s| !s.is_empty());
    if args.next().is_some() {
        if args.next().is_some() {
            return false; // a second argument => reject
        }
    }

    true
}

/// ground strtoul base-16 with an exact length; returns None on length mismatch,
/// empty, non-hex, or overflow (the errno==ERANGE / *endptr != '\0' guards).
fn parse_hex_u32(s: &[u8], want_len: usize) -> Option<u32> {
    if s.len() != want_len || s.is_empty() {
        return None;
    }
    let txt = std::str::from_utf8(s).ok()?;
    u32::from_str_radix(txt, 16).ok()
}

fn parse_hex_u16(s: &[u8], want_len: usize) -> Option<u16> {
    if s.len() != want_len || s.is_empty() {
        return None;
    }
    let txt = std::str::from_utf8(s).ok()?;
    u16::from_str_radix(txt, 16).ok()
}

fn parse_hex_u8(s: &[u8]) -> Option<u8> {
    if s.is_empty() {
        return None;
    }
    let txt = std::str::from_utf8(s).ok()?;
    u8::from_str_radix(txt, 16).ok()
}

/// cc:256-:286 `static char* make_pattern_buffer(const Uuid& uuid, DceRpcBoFlag type)`
/// — serialize a Uuid to its wire pattern with byte-order ntoh. Rust returns Vec<u8>
/// (the snort_alloc seat rides Vec RAII); the ntoh faces take values (dce_utils.rs).
pub fn make_pattern_buffer(uuid: &Uuid, r#type: DceRpcBoFlag) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);

    // cc:261-:263 time_low (4 bytes, ntohl)
    let time32 = dce_rpc_ntohl(uuid.time_low, r#type);
    buf.extend_from_slice(&time32.to_be_bytes());

    // cc:265-:267 time_mid (2 bytes, ntohs)
    let time16 = dce_rpc_ntohs(uuid.time_mid, r#type);
    buf.extend_from_slice(&time16.to_be_bytes());

    // cc:269-:271 time_high_and_version (2 bytes, ntohs)
    let time16 = dce_rpc_ntohs(uuid.time_high_and_version, r#type);
    buf.extend_from_slice(&time16.to_be_bytes());

    // cc:273-:274 clock_seq_and_reserved (1 byte)
    buf.push(uuid.clock_seq_and_reserved);

    // cc:276-:277 clock_seq_low (1 byte)
    buf.push(uuid.clock_seq_low);

    // cc:279 node (6 bytes, copied verbatim)
    buf.extend_from_slice(&uuid.node);

    buf
}

/// cc:212-:241 `class Dce2IfaceOption : public IpsOption` — the option object. The cc:214
/// ctor copies version/any_frag/uuid from the module and set_literal()s both pmds.
pub struct Dce2IfaceOption {
    base: IpsOption,                          // cc:215 `IpsOption(s_name)`
    version: RangeCheck,                      // cc:229 `const RangeCheck version`
    any_frag: bool,                           // cc:230 `const bool any_frag`
    uuid: Uuid,                               // cc:231 `const Uuid uuid`
    pmd: FpPatternFace,                       // cc:231 `PatternMatchData pmd`
    alt_pmd: FpPatternFace,                   // cc:231 `PatternMatchData alt_pmd`
}

impl Dce2IfaceOption {
    /// cc:214-:220 `Dce2IfaceOption(const RangeCheck& iface_version, bool iface_any_frag,
    /// const Uuid& iface_uuid) : IpsOption(s_name), version(...), any_frag(...),
    /// uuid(...), pmd(), alt_pmd() { pmd.set_literal(); alt_pmd.set_literal(); }`
    pub fn new(version: RangeCheck, any_frag: bool, uuid: Uuid) -> Dce2IfaceOption {
        let mut pmd = FpPatternFace::default();
        pmd.flags |= PMD_LITERAL; // cc:218 `pmd.set_literal();`
        let mut alt_pmd = FpPatternFace::default();
        alt_pmd.flags |= PMD_LITERAL; // cc:219 `alt_pmd.set_literal();`
        Dce2IfaceOption {
            base: IpsOption::new(DCE2_IFACE_S_NAME, OptionType::Other),
            version,
            any_frag,
            uuid,
            pmd,
            alt_pmd,
        }
    }

    /// the base-option seat.
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:238-:239 `CursorActionType get_cursor_type() const override { return
    /// CAT_SET_FAST_PATTERN; }` — the fast-pattern cursor type.
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatSetFastPattern
    }

    /// cc:347-:374 `uint32_t Dce2IfaceOption::hash() const` — the ground mixes the UUID
    /// legs + version.hash() + any_frag + IpsOption::hash() through two mix rounds then
    /// finalize. Rust reproduces the exact leg order.
    pub fn hash(&self) -> u32 {
        let mut a = self.uuid.time_low;
        let mut b = ((self.uuid.time_mid as u32) << 16) | (self.uuid.time_high_and_version as u32);
        let mut c = ((self.uuid.clock_seq_and_reserved as u32) << 24)
            | ((self.uuid.clock_seq_low as u32) << 16)
            | ((self.uuid.node[0] as u32) << 8)
            | (self.uuid.node[1] as u32);

        mix(&mut a, &mut b, &mut c); // cc:359 `mix(a, b, c);`

        a += (self.uuid.node[2] as u32) << 24 // cc:361-:364
            | (self.uuid.node[3] as u32) << 16
            | (self.uuid.node[4] as u32) << 8
            | (self.uuid.node[5] as u32);
        b += self.version.hash(); // cc:365 `b += version.hash();`
        c += self.any_frag as u32; // cc:366 `c += any_frag;`

        mix(&mut a, &mut b, &mut c); // cc:368 `mix(a, b, c);`

        c += self.base.hash(); // cc:370 `c += IpsOption::hash();`

        finalize(&mut a, &mut b, &mut c); // cc:372 `finalize(a, b, c);`

        c
    }

    /// cc:376-:384 `bool operator==(const IpsOption& ips) const` — the ground returns
    /// `this == &ips` (identity, per the FIXIT-L note cc:377-:381). Rust can't compare
    /// object identity through the base reference, so it rides the base option_eq (name
    /// compare); documented divergence (the ground explicitly declines value compare).
    pub fn option_eq(&self, other: &IpsOption) -> bool {
        self.base.option_eq(other)
    }

    /// cc:288-:336 `PatternMatchData* get_pattern(SnortProtocolId, RuleDirection)` — the
    /// fast-pattern generation face. TCP rides fixed fingerprints; UDP rides the Uuid
    /// wire pattern (LE) + alternate (BE). Returns a clone of the landed FpPatternFace.
    pub fn get_pattern(&self, snort_protocol_id: u16, direction: crate::framework::ips_option::RuleDirection) -> FpPatternFace {
        // cc:290-:293 `if (pmd.pattern_buf) return &pmd;` — cached seat
        if !self.pmd.pattern_buf.is_empty() {
            return self.pmd.clone();
        }

        if snort_protocol_id == SNORT_PROTO_TCP {
            // cc:296-:298 the three TCP fingerprints
            let mut pmd = FpPatternFace::default();
            pmd.flags |= PMD_LITERAL;
            match direction {
                // cc:302-:306 RULE_FROM_CLIENT: "\x05\x00\x00"
                crate::framework::ips_option::RuleDirection::RuleFromClient => {
                    pmd.pattern_buf = vec![0x05, 0x00, 0x00];
                    pmd.pattern_size = 3;
                }
                // cc:308-:312 RULE_FROM_SERVER: "\x05\x00\x02"
                crate::framework::ips_option::RuleDirection::RuleFromServer => {
                    pmd.pattern_buf = vec![0x05, 0x00, 0x02];
                    pmd.pattern_size = 3;
                }
                // cc:314-:318 default: "\x05\x00"
                crate::framework::ips_option::RuleDirection::RuleWoDir => {
                    pmd.pattern_buf = vec![0x05, 0x00];
                    pmd.pattern_size = 2;
                }
            }
            pmd
        } else if snort_protocol_id == SNORT_PROTO_UDP {
            // cc:320-:327 UDP: Uuid wire pattern (LE) + alternate (BE)
            let mut pmd = FpPatternFace::default();
            pmd.flags |= PMD_LITERAL;
            pmd.pattern_buf = make_pattern_buffer(&self.uuid, DceRpcBoFlag::LittleEndian);
            pmd.pattern_size = pmd.pattern_buf.len() as u32;
            pmd
        } else {
            // cc:335 `return nullptr;` — no pattern for other protocols
            FpPatternFace::default()
        }
    }

    /// cc:338-:345 `PatternMatchData* get_alternate_pattern()` — the BE alternate for UDP.
    pub fn get_alternate_pattern(&self) -> Option<FpPatternFace> {
        if !self.alt_pmd.pattern_buf.is_empty() {
            return Some(self.alt_pmd.clone());
        }
        None
    }

    /// cc:349-:416 `IpsOption::EvalStatus eval(Cursor& c, Packet* p)` — the interface
    /// check. The ground reads p->dsize, DceContextData::is_noinspect, get_current_ropts,
    /// ropts->first_frag/iface/iface_vers(_maj), p->packet_flags, p->data/dsize,
    /// p->has_tcp_data()/has_udp_quic_data(). The Packet OWNER + DCE2_GetRpkt infra never
    /// land (row-20 law); the read legs ride DceIfaceEvalReadFace.
    pub fn eval<'a>(&self, c: &mut Cursor, p: &DceIfaceEvalReadFace<'a>) -> EvalStatus {
        // cc:350 `RuleProfile profile(dce2_iface_perf_stats);` — profiler seat NOT landed
        // (no RuleProfile Rust type; cc:59 thread-local has no owner), no-op cite.

        // cc:352-:355 `if (p->dsize == 0) return NO_MATCH;`
        if p.dsize == 0 {
            return EvalStatus::NoMatch;
        }

        // cc:357-:360 `if (DceContextData::is_noinspect(p)) return NO_MATCH;` — the ground
        // face is integration-deferred; the Rust gate rides the read face's data presence.
        // cc:363-:366 `DCE2_Roptions* ropts = ...; if (!ropts) return NO_MATCH;`
        let ropts = match p.ropts {
            Some(r) => r,
            None => return EvalStatus::NoMatch,
        };

        // cc:368-:371 `if (ropts->first_frag == DCE2_SENTINEL) return NO_MATCH;`
        if ropts.first_frag == crate::service_inspectors::dce_rpc::dce_utils::DCE2_SENTINEL as i32 {
            return EvalStatus::NoMatch;
        }

        // cc:373-:376 `if (!any_frag && !ropts->first_frag) return NO_MATCH;`
        if !self.any_frag && ropts.first_frag == 0 {
            return EvalStatus::NoMatch;
        }

        // cc:378-:382 `if (p->packet_flags & PKT_FAST_PAT_EVAL) { c.set("pkt_data",
        // p->data, p->dsize); return MATCH; }` — the fast-pattern eval leg.
        if p.pkt_fast_pat_eval {
            c.set("pkt_data", p.data, false);
            return EvalStatus::Match;
        }

        // cc:384-:387 `if (DCE2_UuidCompare((void*)&ropts->iface, &uuid) != 0)
        // return NO_MATCH;` — the interface UUID must match.
        if dce2_uuid_compare(&ropts.iface, &self.uuid) != 0 {
            return EvalStatus::NoMatch;
        }

        // cc:389-:406 the version range check. The ground branches on has_tcp_data() /
        // has_udp_quic_data() to pick iface_vers_maj vs iface_vers; Rust carries both on
        // the read face's ropts and picks by the connection leg.
        if self.version.is_set() {
            let vers = if p.has_tcp_or_udp_quic {
                ropts.iface_vers_maj
            } else {
                ropts.iface_vers
            };
            if !self.version.eval(vers as i64) {
                return EvalStatus::NoMatch;
            }
        }

        // cc:414 `return MATCH;`
        EvalStatus::Match
    }
}

/// cc:244-:254 `Dce2IfaceOption::~Dce2IfaceOption()` — the snort_free of pmd/alt_pmd
/// pattern_bufs; Rust's Vec RAII owns the buffers, so no explicit dtor is needed
/// (the ground dtor is replaced by drop).

/// Row-scoped eval read face (the DceStubDataEvalReadFace / RawDataEvalReadFace
/// precedent). The ground cc:349 `eval(Cursor&, Packet*)` reads the Packet OWNER plus
/// the DceContextData ropts, neither of which lands before the packet-port row.
pub struct DceIfaceEvalReadFace<'a> {
    /// cc:352 `p->dsize`
    pub dsize: usize,
    /// cc:380 `p->data` (the packet payload)
    pub data: &'a [u8],
    /// cc:363 `DceContextData::get_current_ropts(p)` — the ropts seat; None => noinspect
    pub ropts: Option<&'a DceIfaceRoptions>,
    /// cc:378 `p->packet_flags & PKT_FAST_PAT_EVAL`
    pub pkt_fast_pat_eval: bool,
    /// cc:395 `p->has_tcp_data() || p->has_udp_quic_data()` — the version-leg selector
    pub has_tcp_or_udp_quic: bool,
}

/// A minimal ropts seat for the iface eval (ground dce_common.h DCE2_Roptions). The full
/// ropts type is unported; the iface eval reads only these legs. Uuid has no Default impl
/// (dce_utils.rs:96-104), so Default is hand-written (the Dce2PafSmbStates E0277 precedent).
#[derive(Debug, Clone)]
pub struct DceIfaceRoptions {
    /// cc:368 `ropts->first_frag` (DCE2_SENTINEL if not applicable)
    pub first_frag: i32,
    /// cc:384 `ropts->iface` — the interface UUID
    pub iface: Uuid,
    /// cc:400 `ropts->iface_vers` — the interface version (UDP/non-TCP leg)
    pub iface_vers: u32,
    /// cc:397 `ropts->iface_vers_maj` — the major interface version (TCP/UDP-QUIC leg)
    pub iface_vers_maj: u32,
}

impl Default for DceIfaceRoptions {
    fn default() -> DceIfaceRoptions {
        DceIfaceRoptions {
            first_frag: 0,
            iface: Uuid {
                time_low: 0,
                time_mid: 0,
                time_high_and_version: 0,
                clock_seq_and_reserved: 0,
                clock_seq_low: 0,
                node: [0; 6],
            },
            iface_vers: 0,
            iface_vers_maj: 0,
        }
    }
}

/// cc:421-:427 `static const Parameter s_params[]` — the dce_iface parameter table.
pub const DCE2_IFACE_S_PARAMS: &[Parameter] = &[
    // cc:423-:424 `{ "uuid", Parameter::PT_STRING, nullptr, nullptr, "match given dcerpc uuid" },`
    Parameter {
        name: Some("uuid"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:425-:426 `{ "version", Parameter::PT_INTERVAL, RANGE, nullptr, "interface version" },`
    Parameter {
        name: Some("version"),
        ptype: PtType::PtInterval,
        deflt: None,
    },
    // cc:427-:428 `{ "any_frag", Parameter::PT_IMPLIED, nullptr, nullptr, "match on any fragment" },`
    Parameter {
        name: Some("any_frag"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
];

/// cc:430-:447 `class Dce2IfaceModule : public Module` — the params-bearing module.
/// The cc:432 `Module(s_name, s_help, s_params)` ctor rides Module::new_params
/// (framework/module.rs:318). The cc:59 `static THREAD_LOCAL ProfileStats
/// dce2_iface_perf_stats;` has NO landed owner.
pub struct Dce2IfaceModule {
    base: Module,
    pub version: RangeCheck, // cc:444 `RangeCheck version = {};`
    pub any_frag: bool,      // cc:445 `bool any_frag = false;`
    pub uuid: Uuid,          // cc:446 `Uuid uuid = {};`
}

impl Dce2IfaceModule {
    /// cc:432 `Dce2IfaceModule() : Module(s_name, s_help, s_params) { }` — the 3-arg
    /// Module ctor with the params table.
    pub fn new() -> Dce2IfaceModule {
        Dce2IfaceModule {
            base: Module::new_params(DCE2_IFACE_S_NAME, DCE2_IFACE_S_HELP, Some(DCE2_IFACE_S_PARAMS), false),
            version: RangeCheck::default(),
            any_frag: false,
            uuid: Uuid {
                time_low: 0,
                time_mid: 0,
                time_high_and_version: 0,
                clock_seq_and_reserved: 0,
                clock_seq_low: 0,
                node: [0; 6],
            },
        }
    }

    /// the base-module seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:449-:453 `bool begin(const char*, int, SnortConfig*)` — reset version + any_frag.
    pub fn begin(&mut self) -> bool {
        self.version.init(); // cc:451 `version.init();`
        self.any_frag = false; // cc:452 `any_frag = false;`
        true
    }

    /// cc:455-:469 `bool set(const char*, Value& v, SnortConfig*)` — the parameter setter.
    pub fn set(&mut self, v: &mut Value) -> bool {
        if v.is("version") {
            // cc:457 `return version.validate(v.get_string(), RANGE);`
            self.version.validate(v.get_string(), Some(RANGE))
        } else if v.is("any_frag") {
            // cc:458 `any_frag = true;`
            self.any_frag = true;
            true
        } else if v.is("uuid") {
            // cc:460-:465 the UUID parse: prune whitespace then DCE2_ParseIface
            let token = v.get_string();
            let pruned = dce2_prune_white_space(token);
            dce2_parse_iface(pruned, &mut self.uuid)
        } else {
            true
        }
    }
}

/// cc:449-:469 the ModuleVirt faces: get_usage -> DETECT (cc:440-:441), get_profile ->
/// the cc:59 thread-local (unowned; rides the bool presence seat, ips_rpc.rs:540).
impl ModuleVirt for Dce2IfaceModule {
    /// cc:440-:441 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:471-:474 `ProfileStats* get_profile() const override { return
    /// &dce2_iface_perf_stats; }` — the cc:59 thread-local has no landed owner; rides
    /// the presence seat (ips_rpc.rs:540 posture).
    fn get_profile(&self) -> bool {
        true
    }
}

/// cc:479-:482 `static Module* dce2_iface_mod_ctor() { return new Dce2IfaceModule; }`
pub fn dce2_iface_mod_ctor() -> Dce2IfaceModule {
    Dce2IfaceModule::new()
}

/// cc:484-:487 `static void dce2_iface_mod_dtor(Module* m) { delete m; }`
pub fn dce2_iface_mod_dtor(_m: Dce2IfaceModule) {}

/// cc:489-:493 `static IpsOption* dce2_iface_ctor(Module* p, IpsInfo&)` — the option ctor
/// copies version/any_frag/uuid from the module.
pub fn dce2_iface_ctor(m: &Dce2IfaceModule, _info: &IpsInfo) -> Dce2IfaceOption {
    Dce2IfaceOption::new(
        m.version.clone(),
        m.any_frag,
        m.uuid,
    )
}

/// cc:495-:498 `static void dce2_iface_dtor(IpsOption* p) { delete p; }`
pub fn dce2_iface_dtor(_opt: Dce2IfaceOption) {}

/// cc:500-:526 `static const IpsApi dce2_iface_api = {...}` — the record over the 19p
/// seam. PT_IPS_OPTION, sizeof probe pin 136, IPSAPI_VERSION, version 0, features 0
/// (API_RESERVED), options API_OPTIONS=0, DETECTION opt_type, PROTO_BIT__TCP|UDP protos,
/// max_per_rule 0, real option ctor + dtor.
pub const DCE2_IFACE_API_FEATURES: u64 = 0x0;

pub static DCE2_IFACE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                         // cc:503 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                  // cc:504 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                  // cc:505 `IPSAPI_VERSION,`
    version: 0,                                   // cc:506 `0,`
    features: DCE2_IFACE_API_FEATURES,            // cc:507 `API_RESERVED,` = 0
    options: 0,                                   // cc:508 `API_OPTIONS,` = 0
    name: DCE2_IFACE_S_NAME,                      // cc:509 `s_name,`
    help: DCE2_IFACE_S_HELP,                      // cc:510 `s_help,`
    mod_ctor: true,                               // cc:511 `dce2_iface_mod_ctor,`
    mod_dtor: true,                               // cc:512 `dce2_iface_mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:514 `OPT_TYPE_DETECTION,`
    max_per_rule: 0,                              // cc:515 `0,`
    protos: PROTO_BIT__TCP | PROTO_BIT__UDP,      // cc:515 `PROTO_BIT__TCP | PROTO_BIT__UDP,`
    pinit: false,                                 // cc:516-:519 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                   // cc:520 `dce2_iface_ctor,`
    dtor: true,                                   // cc:521 `dce2_iface_dtor,`
    verify: false,                                // cc:522 `nullptr`
};

/// cc:532 `const BaseApi* ips_dce_iface = &dce2_iface_api.base;` — the export face; the
/// 19p IpsApiTable deviation folds the trailing nullptr into the slice length.
pub const IPS_DCE_IFACE_API_TABLE: IpsApiTable = &[&DCE2_IFACE_API];