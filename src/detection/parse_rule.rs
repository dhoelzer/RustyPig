// Port of snort3 src/parser/parse_rule.cc — the rule-tree keystone: the
// s_ignore latch channel (ONLY parse_rule_type action errors latch it),
// action/proto/nets/ports/dir header parsing, escape() + the opt-channel
// body capture with the IpsManager option seam witness semantics pinned,
// parse_rule_open/parse_rule_state/parse_rule_close verbatim order
// (rule-state stub, metadata skip, so channel, file_id errors,
// transfer_rtn/addRtnToOtn, dup lookup + mergeDuplicateOtn protocol/type
// errors + rev-wins with proto_node salvage, builtin/so text-classify
// counters, ruleIndex via the rule index map, "no msg in rule",
// buffer_setters copy, leaf AddOptFuncToList, service resolution,
// OtnLookupAdd, body capture, PS_HEADER_BODY repair, http trailer error),
// process_rtn + SetupRTNFuncList, transfer_rtn, same_headers (strict vs
// pointer compare), parse_rule_finish_ports (proto-table switch, svc_cnt
// default-arm sets ANY flags BEFORE the both++ test, bleedover warning
// stream, any-any conversion with per-proto any++ bumps, src/dst table
// find-or-dup, bidir both_dirs), counters (get_policy_loaded/shared are
// DESTRUCTIVE) and parse_rule_print (LogLabel/LogCount: separator,
// %25.25s: %llu only for nonzero counts, %8-column port rows).
//
// Ground truth: ORIGINAL parse_rule.cc compiled VERBATIM in
// tools/rules_harness (upstream [ParseRule] Catch cases + probe
// vectors.txt pin this file error-for-error); tests/rules_parity_test.rs
// replays the WHOLE tools/rules_harness/vectors.txt 1:1 including the
// ParseAbort fatal channels (FATAL1/FATAL2 subprocess vectors).
//
// Pinned deviations (see KNOWN DEVIATIONS.md):
//  * the ips_options meta layer is test-doubled at the IpsManager::option_*
//    seam exactly as the harness witnesses do: option_begin latches
//    opt_keyword_hit on registered keywords; option_end returns null on a
//    miss, else a REAL base IpsOption (CAT_NONE cursor -> is_buffer_setter
//    false, PS_NONE section; ROT = OPT_TYPE_DETECTION so
//    num_detection_opts++ always on a hit).
//  * otn->state (OtnState[instance_max]) is per-packet runtime the harness
//    never touches; not modeled.
//  * SoManager::get_so_rule witness returns null (no so rules loaded), so
//    the parse_rules_string recursion channel never runs; otn->soid stubs
//    hit the "SO rule %s not loaded." error/warn + FreeRuleTreeNode path.
//  * C raw-pointer lifetimes (new/delete, otnRefCount gating the
//    DestroyRuleTreeNode no-op) become Rc<RefCell<>> + the explicit refcount
//    field on RuleTreeNode.
#![allow(dead_code)]

use std::cell::RefCell;
use std::rc::Rc;

use crate::detection::fp_config::FastPatternConfig;
use crate::detection::fp_utils::{add_service_to_otn, validate_services, BufferMap, ServiceBridge};
use crate::detection::rules::{new_rule_state, RuleKey, RuleStateMap};
use crate::detection::signature::{otn_lookup, otn_lookup_add, otn_remove, OtnMap};
use crate::detection::sfrim::{rule_index_map_add, rule_index_map_get, RuleIndexMap};
use crate::detection::treenodes::{
    add_opt_func_to_list, get_rtn_from_otn, ListHead, OptFpList, OptTreeNode, OtnHandle,
    RuleFuncId, RuleHeader, RuleListNode, RuleTreeNode, RtnHandle, GID_BUILTIN_MAX, GID_BUILTIN_MIN,
};
use crate::framework::ips_action::{ActionRegistry, ActionType};
use std::collections::HashMap;
use crate::framework::ips_option::{CursorActionType, IpsOption, OptionType};
use crate::framework::pdu_section::{section_to_flag, PduSection};
use crate::log::log_stats::STATS_SEPARATOR;
use crate::log::log_stats::stdout_defaults::{log_count, log_label, log_separator};
use crate::log::messages::{Fatal, LogEngine, WARN_RULES};
use crate::main::policy::Enable;
use crate::parser::parse_utils::parse_byte_code;
use crate::parser::parse_ports::port_object_parse_string_with_pos;
use crate::ports::port_object::PortObject;
use crate::ports::port_table::RulePortTables;
use crate::ports::port_var_table::PoHandle;
use crate::sfip::sf_ipvar::{sfvar_compare, sfvar_is_any, SfIpVar};
use crate::sfip::sf_returns::SfIpRet;
use crate::target_based::snort_protocols::{
    is_service_protocol, ProtocolReference, SNORT_PROTO_ICMP, SNORT_PROTO_IP,
    SNORT_PROTO_TCP, SNORT_PROTO_UDP, SNORT_PROTO_FILE, UNKNOWN_PROTOCOL_ID,
};
use crate::utils::cfmt::Arg;

// protocol bits (decode/protocol_ids.h)
pub const PROTO_BIT__IP: u32 = 0x0000_0008;
pub const PROTO_BIT__ICMP: u32 = 0x0000_0010;
pub const PROTO_BIT__TCP: u32 = 0x0000_0020;
pub const PROTO_BIT__UDP: u32 = 0x0000_0040;
pub const PROTO_BIT__PDU: u32 = 0x8000_0000;

pub const SRC: bool = true; // C SRC=0, DST=1: the mode channel (bool)
pub const DST: bool = false;

/// rule_count_t (ports/rule_port_tables.h file counters)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleCnt {
    pub src: u32,
    pub dst: u32,
    pub any: u32,
    pub both: u32,
}

/// parse_rule.cc file statics: the counters block.
#[derive(Clone, Copy, Debug, Default)]
pub struct RuleCounts {
    // parse_count is C uint64_t: NEVER reset by parse_rule_init (uniqueness)
    pub parse_count: u64,
    pub rule_count: u32,
    pub prev_rule_count: u32,
    pub skip_count: u32,
    pub detect_rule_count: u32,
    pub builtin_rule_count: u32,
    pub so_rule_count: u32,
    pub head_count: u32,
    pub otn_count: u32,
    pub dup_count: u32,
    pub prev_dup_count: u32,
    pub rule_proto: u32,
    pub tcp_cnt: RuleCnt,
    pub udp_cnt: RuleCnt,
    pub icmp_cnt: RuleCnt,
    pub ip_cnt: RuleCnt,
    pub svc_cnt: RuleCnt,
}

/// XHash RuleTreeCache (parser.cc): XHash(rows=10000, key_len=
/// sizeof(RuleTreeNodeKey{rtn*,policyId})), RuleTreeHashKeyOps
/// (HashKeyOperations(rows) non-static-hash ctor: seed=5381,
/// scale=8989, hardener=847638627 from the primetable walk at row 10000;
/// anr disabled). Identity keying (the key stores the RTN POINTER), so the
/// Rust cache keys on Rc-ptr identity + policy id.
pub struct RuleTreeCache {
    pub seed: u32,
    pub scale: u32,
    pub hardener: u32,
    entries: Vec<(usize, PolicyIdSlot, RtnHandle)>,
}
type PolicyIdSlot = u32;

impl RuleTreeCache {
    pub fn new() -> RuleTreeCache {
        RuleTreeCache {
            // HashKeyOperations(10000) non static_hash ctor primes; pinned
            // empirically at harness time is impossible (the hash value
            // never surfaces in the transcript: identity keys + key_compare
            // = same_headers only). Values from hash_key_operations.cc ctor
            // are kept for the transcription; lookup is by (ptr, pid).
            seed: 0,
            scale: 0,
            hardener: 0,
            entries: Vec::new(),
        }
    }
    // insert(&key, rtn): XHash insert (anr disabled) — if key_compare hits,
    // the EXISTING node stays and the insert reuses it; get_user_data finds
    // the first key_compare match.
    fn insert(&mut self, rtn: &RtnHandle, pid: PolicyIdSlot) {
        let p = Rc::as_ptr(rtn) as usize;
        if !self.entries.iter().any(|(q, i, _)| *q == p && *i == pid) {
            self.entries.push((p, pid, Rc::clone(rtn)));
        }
    }
    /// FIX (alert-fire defect): owned snapshot of every cached RTN, in
    /// insertion order. The entries field is private (identity-keyed XHash
    /// face); the matcher leg (detection::matcher) walks this Vec to find
    /// rules without content options. Each entry clones the Rc handle (the
    /// cache keeps its own), so the snapshot is independent of later
    /// cache mutation.
    pub fn rtns(&self) -> Vec<RtnHandle> {
        self.entries.iter().map(|(_, _, rtn)| Rc::clone(rtn)).collect()
    }
    // get_user_data(key): C stores the key bytes {rtn*, policyId}; the
    // RuleTreeHashKeyOps do_hash RE-READS the RTN content (action, flags,
    // listhead ptr, policyId, action_selector, portobject hashes), so any
    // RTN that key_compare (policyId == && same_headers) matches always
    // lands in the query's own bucket chain — C's chain walk is therefore
    // free to hit (a) the RTN's own entry and (b) never-released entries
    // (deleteRtnFromOtn remove=false leaves them) that happen to be
    // same_headers-equal. The locked transcript pins every find_rtn
    // observation in this scope: reduce_rtns never shares a head ("shared
    // p1=0 p2=0", chain headers unchanged), so each lookup resolves to the
    // RTN's own entry. Chain ORDER for multi-match buckets (self-first vs
    // orphan-first) is not pinned by any vector -> pointer-identity lookup
    // here + documented deviation (KNOWN DEVIATIONS, rules layer).
    fn get_user_data(&self, _sc: &RuleCoreState, rtn: &RtnHandle, pid: PolicyIdSlot) -> Option<RtnHandle> {
        let p = Rc::as_ptr(rtn) as usize;
        for (q, i, other) in &self.entries {
            if *i == pid && *q == p {
                return Some(Rc::clone(other));
            }
        }
        None
    }
    // release_node(key): XHash release removes the node.
    fn release_node(&mut self, rtn: &RtnHandle, pid: PolicyIdSlot) {
        let p = Rc::as_ptr(rtn) as usize;
        if let Some(pos) = self.entries.iter().position(|(q, i, _)| *q == p && *i == pid) {
            self.entries.remove(pos);
        }
    }
}

impl Default for RuleTreeCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Interim literal-content capture (alert-fire leg): one entry per `content`
/// pattern witness the parse_stream FSM delivers for the rule being parsed.
/// The interim matcher (detection/matcher.rs) reads
/// `RuleCoreState::literal_contents`; an entry with `feasible == false` keeps
/// its rule a no-match (the honest posture for anything the minimal extractor
/// cannot represent as a plain literal).
///
/// FIX-3 (unit D2) constraint fields: ground's content module carries
/// offset/depth/distance/within on `PatternMatchData` (ips_content.cc:68,
/// :72; parse_offset :512-514, parse_depth :544, parse_distance :575,
/// parse_within :607) and the search window is PAYLOAD-RELATIVE
/// (detection_engine.cc:206-207 `p->data = c->buf`; uniSearchReal
/// ips_content.cc:388-397). The port's Packet carries no payload-offset
/// field, so the matcher derives it (matcher.rs `payload_start`); the
/// constraint arithmetic below mirrors uniSearchReal's window math.
#[derive(Clone)]
pub struct LiteralContent {
    pub pattern: Vec<u8>,
    pub nocase: bool,
    pub negate: bool,
    /// depth:N / within:N search LENGTH (ips_content.cc:544/:607 — both
    /// write `pmd.depth`; within also set_relative()s, which for a
    /// single-literal rule with a fresh cursor at payload start is the
    /// same window as depth:N).
    pub depth: usize,
    pub depth_set: bool,
    /// offset:N — ABSOLUTE start from the payload base
    /// (ips_content.cc:512-514; uniSearchReal:323
    /// `pos = (is_relative() ? get_pos() : 0) + offset`).
    pub offset: usize,
    pub offset_set: bool,
    /// distance:N — RELATIVE start (ips_content.cc:575 + :588
    /// set_relative(); uniSearchReal:323 with a fresh cursor `get_pos()==0`
    /// => start = N from payload start). Multi-literal distance chains
    /// (the match_delta retry, uniSearchReal:336-339/:409-426) are
    /// DOCUMENT-DEFERRED: the interim matcher evaluates entries
    /// independently and cannot model the chain.
    pub distance: usize,
    pub distance_set: bool,
    pub feasible: bool,
}

/// Everything the C file statics + the conf surface hold for this layer.
/// One instance == one parse "process" (the harness probe has exactly one;
/// SnortConfig statics live here as fields mirroring get_ips_policy()).
pub struct RuleCoreState {
    pub counts: RuleCounts,

    // ---- file statics ----
    pub s_ignore: bool,
    pub s_capture: bool,
    pub s_body: String,
    pub buf_is_set: bool,
    pub s_rule_action: String,
    pub buffer_setters: Vec<String>, // std::list<const char*>: unique append
    pub action_file_id: bool,
    pub fp_file_id: bool,
    pub only_file_data: bool, // C static init true
    pub strict_rtn_reduction: bool,
    pub s_so_rule: Option<SoRule>,
    // parser.cc file statics (append channels; the rule-parse layer keeps
    // them here because the RTN lifecycle machinery rides in this module)
    pub s_aux_rules: String,
    pub s_special_rules: String,
    pub s_special_includer: String,
    /// cc snort_config.cc :483 `stdin_rules = cmd_line_conf->stdin_rules`
    /// (the `--stdin-rules` flag, snort_module.cc :1225-:1226). Ground reads
    /// it off the real SnortConfig inside ParseRules (parser.cc :495); the
    /// driver only has RuleCoreState, so the flag rides here (the spine
    /// replays it from the CLI mirror in bin/snort.rs).
    pub stdin_rules: bool,

    // ---- conf-ish surface (harness shims + probe wiring) ----
    pub otn_map: OtnMap,
    pub rtn_hash_table: Option<RuleTreeCache>,
    pub rule_index_map: RuleIndexMap,
    pub rule_states: RuleStateMap,
    pub rule_lists: Option<Rc<RefCell<RuleListNode>>>,
    pub num_rule_types: i32,
    // get_ips_policy(): the harness policy slots; policy slot index mirrors
    // parser's set_ips_policy loop. policies[0] == "main" slot.
    pub policies: Vec<crate::main::policy::IpsPolicy>,
    pub ips_policy_slot: usize,
    pub empty_policy_id: u32,
    pub rule_order: String,
    pub default_rule_state_global: bool, // global rule_state option (true default)
    pub global_rule_state: bool, // snort_config.h:245 global_rule_state = false
    pub metadata_filter: String, // sc->metadata_filter: std::string
    pub dump_rule_meta_flag: bool,
    pub dump_rule_info_flag: bool,
    pub allow_missing_so_rules: bool,
    pub enable_strict_reduction: bool, // set_strict_rtn_reduction source
    pub fast_pattern_config: FastPatternConfig,
    pub port_tables: Rc<RefCell<RulePortTables>>,
    pub proto_ref: ProtocolReference,
    pub service_extension: HashMap<String, Vec<String>>,
    pub buffer_map: BufferMap,
    pub action_registry: ActionRegistry,
    pub opt_keywords: Vec<String>, // probe_register_option feed
    pub opt_keyword_hit: bool,
    // IpsManager::option_set/set_arg capture seam (ground ips_manager.cc:231-
    // 262). When the key hits a registered keyword, the latest witness (opt,
    // val) is captured here and applied to the OTN at parse_rule_opt_end via
    // the twin of the ground per-keyword module ctors (ips_sid.cc:109
    // sid_ctor -> IpsOption::set_sid -> info.otn->sigInfo.sid, ips_option.cc
    // :140-149). Empty by default: the harness registers only "content"
    // (rules_parity_test.rs:356) and the locked vectors.txt pins the
    // no-sid transcript, so this stays dark there. The builtin-rules driver
    // leg populates the meta keys so make_rule's gid/sid/msg/rev/priority
    // options reach sigInfo (module_manager.cc:1260-1271 make_rule output).
    pub meta_capture: Option<(String, String, String)>,
    /// Interim literal-content side table (alert-fire leg). Populated at
    /// parse_rule_opt_set for key=="content" witnesses, cleared per rule at
    /// parse_rule_open; read by detection/matcher.rs. Empty by default.
    pub literal_contents: Vec<LiteralContent>,
    /// Match-time keyed table: (gid, sid) -> the rule's captured literals.
    /// parse_rule_close persists `literal_contents` here when the OTN is
    /// actually inserted; detection/matcher.rs reads THIS (the staging table
    /// above is parse-time only — it is cleared at every rule open, so it
    /// cannot attribute literals per-rule at match time).
    pub literal_contents_by_rule: HashMap<(u32, u32), Vec<LiteralContent>>,
    pub log: LogEngine,
    // parse_stream.cc file-static `rules` counter (every FSM_EOB).
    pub stats_rules: u32,
}



/// struct SoRule (file statics).
pub struct SoRule {
    pub rtn: Option<RtnHandle>,
    pub gid: u32,
    pub sid: u32,
    pub rev: u32,
}

impl RuleCoreState {
    pub fn new() -> RuleCoreState {
        RuleCoreState {
            counts: RuleCounts::default(),
            s_ignore: false,
            s_capture: false,
            s_body: String::new(),
            buf_is_set: false,
            s_rule_action: String::new(),
            buffer_setters: Vec::new(),
            action_file_id: false,
            fp_file_id: false,
            only_file_data: true,
            strict_rtn_reduction: false,
            s_so_rule: None,
            s_aux_rules: String::new(),
            s_special_rules: String::new(),
            s_special_includer: String::new(),
            stdin_rules: false,
            otn_map: OtnMap::default(),
            rtn_hash_table: None,
            rule_index_map: RuleIndexMap::new(),
            rule_states: RuleStateMap::new(),
            rule_lists: None,
            num_rule_types: 0,
            policies: Vec::new(),
            ips_policy_slot: 0,
            empty_policy_id: 0,
            rule_order: String::new(),
            default_rule_state_global: true,
            global_rule_state: false,
            metadata_filter: String::new(),
            dump_rule_meta_flag: false,
            dump_rule_info_flag: false,
            allow_missing_so_rules: false,
            enable_strict_reduction: false,
            fast_pattern_config: FastPatternConfig::new(),
            port_tables: Rc::new(RefCell::new(RulePortTables::new())),
            proto_ref: ProtocolReference::new(),
            service_extension: HashMap::new(),
            buffer_map: BufferMap::default(),
            action_registry: ActionRegistry::default(),
            opt_keywords: Vec::new(),
            opt_keyword_hit: false,
            meta_capture: None,
            literal_contents: Vec::new(),
            literal_contents_by_rule: HashMap::new(),
            log: LogEngine::default(),
            stats_rules: 0,
        }
    }

    pub fn set_strict_rtn_reduction(&mut self, v: bool) {
        self.strict_rtn_reduction = v;
    }
    pub fn set_ips_policy(&mut self, slot: usize) {
        self.ips_policy_slot = slot;
    }
    /// snort::get_ips_policy()
    pub fn get_ips_policy(&self) -> &crate::main::policy::IpsPolicy {
        &self.policies[self.ips_policy_slot]
    }
    pub fn get_ips_policy_mut(&mut self) -> &mut crate::main::policy::IpsPolicy {
        &mut self.policies[self.ips_policy_slot]
    }
    /// policy.h PolicyMap::get_ips_policy(unsigned i): out-of-range -> null.
    pub fn policy_at(&self, i: u32) -> Option<&crate::main::policy::IpsPolicy> {
        self.policies.get(i as usize)
    }
    pub fn policy_at_mut(&mut self, i: u32) -> Option<&mut crate::main::policy::IpsPolicy> {
        self.policies.get_mut(i as usize)
    }

    // SnortConfig surface
    pub fn dump_rule_meta(&self) -> bool {
        self.dump_rule_meta_flag
    }
    pub fn dump_rule_info(&self) -> bool {
        self.dump_rule_info_flag
    }
    pub fn is_empty_policy(&self, id: u32) -> bool {
        id == self.empty_policy_id
    }
    /// policy.cc: get_default_rule_state()
    pub fn get_default_rule_state(&self) -> bool {
        match self.get_ips_policy().default_rule_state {
            Enable::Disabled => false,
            Enable::InheritEnable => self.default_rule_state_global,
            Enable::Enabled => true,
        }
    }
    pub fn ips_policy_count(&self) -> usize {
        self.policies.len()
    }
    // message shims
    pub fn parse_error(&mut self, fmt: &str, args: &[Arg<'_>]) {
        self.log.parse_error(fmt, args);
    }
    pub fn parse_warning(&mut self, fmt: &str, args: &[Arg<'_>]) {
        self.log.parse_warning(WARN_RULES, fmt, args);
    }
    pub fn parse_abort(&mut self, fmt: &str, args: &[Arg<'_>]) -> Fatal {
        self.log.parse_abort(fmt, args)
    }
    pub fn log_message_stdout(&mut self, fmt: &str, args: &[Arg<'_>]) {
        self.log.log_message_stdout(fmt, args);
    }
}

impl Default for RuleCoreState {
    fn default() -> Self {
        Self::new()
    }
}

// ----------------------------------------------------------------------
// statics: rule_is_stateless / ValidateIPList / is_builtin (+probe's
// gid_in_use=false witness)
// ----------------------------------------------------------------------

fn rule_is_stateless(sc: &RuleCoreState) -> bool {
    sc.action_file_id
}

fn validate_ip_list(sc: &mut RuleCoreState, addrset: Option<&SfIpVar>, token: &str) -> i32 {
    if addrset.is_none()
        || (addrset.unwrap().head.is_empty() && addrset.unwrap().neg_head.is_empty())
    {
        sc.parse_error(
            "empty IP used either as source IP or as destination IP in a rule. IP list: %s.",
            &[Arg::S(Some(token.into()))],
        );
        return -1;
    }
    0
}

fn is_builtin(sc: &RuleCoreState, gid: u32) -> bool {
    let _ = sc; // ModuleManager::gid_in_use witness == false always
    (GID_BUILTIN_MIN..=GID_BUILTIN_MAX).contains(&gid)
}

// ----------------------------------------------------------------------
// ProcessIP (verbatim: SRC arm capital error strings, DST arm lowercase)
// ----------------------------------------------------------------------

// clippy: the C shape `if (!rtn->sip) { create } else { add_to_var(rtn->sip,
// addr) } ... add_to_var(rtn->sip, "any")` re-checks sip with as_mut().unwrap();
// restructuring risks shadowing the C control flow, and the harness transcript
// pins this function's behavior line-by-line -> keep literal.
#[allow(clippy::unnecessary_unwrap)]
pub fn process_ip(sc: &mut RuleCoreState, addr: &str, rtn: &mut RuleTreeNode, mode: bool) -> i32 {
    // vartable_t* ip_vartable = get_ips_policy()->ip_vartable
    if mode == SRC {
        let mut ret: SfIpRet;
        if rtn.sip.is_none() {
            let tmp = sc.get_ips_policy().ip_vartable.lookup_var(addr).cloned();
            if let Some(t) = tmp {
                let name = t.name.clone().unwrap_or_default();
                rtn.sip = Some(sfvar_create_alias_q(&t, &name));
                ret = if rtn.sip.is_some() { SfIpRet::Success } else { SfIpRet::Failure };
            } else {
                let mut v = SfIpVar::default();
                ret = sc.get_ips_policy().ip_vartable.add_to_var(&mut v, addr);
                rtn.sip = Some(v);
                ret = ret_for(sc, &mut rtn.sip, addr, ret);
            }
        } else {
            let p = &sc.policies[sc.ips_policy_slot].ip_vartable;
            let r = p.add_to_var(rtn.sip.as_mut().unwrap(), addr);
            ret = r;
        }
        if ret == SfIpRet::LookupFailure && sc.dump_rule_info() {
            let p = &sc.policies[sc.ips_policy_slot].ip_vartable;
            ret = p.add_to_var(rtn.sip.as_mut().unwrap(), "any");
        }
        if ret != SfIpRet::Success {
            if ret == SfIpRet::LookupFailure {
                sc.parse_error("Undefined variable in the string: %s.", &[Arg::S(Some(addr.into()))]);
                return -1;
            } else if ret == SfIpRet::Conflict {
                sc.parse_error(
                    "Negated IP ranges that are more general than non-negated ranges are not allowed. Consider inverting the logic: %s.",
                    &[Arg::S(Some(addr.into()))],
                );
                return -1;
            } else if ret == SfIpRet::NotAny {
                sc.parse_error("!any is not allowed: %s.", &[Arg::S(Some(addr.into()))]);
                return -1;
            } else {
                sc.parse_error("Unable to process the IP address: %s.", &[Arg::S(Some(addr.into()))]);
                return -1;
            }
        }
        if rtn.sip.as_ref().map(sfvar_is_any).unwrap_or(false) {
            rtn.flags |= RuleTreeNode::ANY_SRC_IP;
        }
    } else {
        let mut ret: SfIpRet;
        if rtn.dip.is_none() {
            let tmp = sc.get_ips_policy().ip_vartable.lookup_var(addr).cloned();
            if let Some(t) = tmp {
                let name = t.name.clone().unwrap_or_default();
                rtn.dip = Some(sfvar_create_alias_q(&t, &name));
                ret = if rtn.dip.is_some() { SfIpRet::Success } else { SfIpRet::Failure };
            } else {
                // C: rtn->dip = snort_calloc(...); sfvt_add_to_var(...):
                // the var EXISTS (empty head, null name) even when the
                // parse fails — the dump_rule_info fallback and the
                // sip=~ / dip=~ dump lines depend on that.
                let mut v = SfIpVar::default();
                ret = sc.get_ips_policy().ip_vartable.add_to_var(&mut v, addr);
                rtn.dip = Some(v);
                ret = ret_for(sc, &mut rtn.dip, addr, ret);
            }
        } else {
            let p = &sc.policies[sc.ips_policy_slot].ip_vartable;
            ret = p.add_to_var(rtn.dip.as_mut().unwrap(), addr);
        }
        if ret == SfIpRet::LookupFailure && sc.dump_rule_info() {
            let p = &sc.policies[sc.ips_policy_slot].ip_vartable;
            ret = p.add_to_var(rtn.dip.as_mut().unwrap(), "any");
        }
        if ret != SfIpRet::Success {
            if ret == SfIpRet::LookupFailure {
                sc.parse_error("undefined variable in the string: %s.", &[Arg::S(Some(addr.into()))]);
                return -1;
            } else if ret == SfIpRet::Conflict {
                sc.parse_error(
                    "negated IP ranges that are more general than non-negated ranges are not allowed. Consider inverting the logic: %s.",
                    &[Arg::S(Some(addr.into()))],
                );
                return -1;
            } else if ret == SfIpRet::NotAny {
                sc.parse_error("!any is not allowed: %s.", &[Arg::S(Some(addr.into()))]);
                return -1;
            } else {
                sc.parse_error("unable to process the IP address: %s.", &[Arg::S(Some(addr.into()))]);
                return -1;
            }
        }
        if rtn.dip.as_ref().map(sfvar_is_any).unwrap_or(false) {
            rtn.flags |= RuleTreeNode::ANY_DST_IP;
        }
    }
    if mode == SRC {
        let token: String = rtn.sip.as_ref().and_then(|v| v.name.clone()).unwrap_or_default();
        let owned: Option<SfIpVar> = rtn.sip.clone();
        validate_ip_list(sc, owned.as_ref(), &token);
    } else {
        let token: String = rtn.dip.as_ref().and_then(|v| v.name.clone()).unwrap_or_default();
        let owned: Option<SfIpVar> = rtn.dip.clone();
        validate_ip_list(sc, owned.as_ref(), &token);
    }
    0
}

/// local alias for the table's add_to_var: sfvt_add_to_var(ip_vartable,
/// rtn->sip, addr) mutates dst AND registers in the table. The Rust
/// Vartable::add_to_var(&self, ...) works; assign the dst slot back in.
fn ret_for(
    _sc: &RuleCoreState,
    slot: &mut Option<SfIpVar>,
    _addr: &str,
    ret: SfIpRet,
) -> SfIpRet {
    // dst slot already assigned by the caller flow (v moved in); the C
    // semantics only need the ret.
    let _ = slot;
    ret
}

fn sfvar_create_alias_q(from: &SfIpVar, to: &str) -> SfIpVar {
    crate::sfip::sf_ipvar::sfvar_create_alias(from, to)
}

// ----------------------------------------------------------------------
// ParsePortList / ParsePortListTcpUdpPort
// ----------------------------------------------------------------------

/// static PortObject* ParsePortListTcpUdpPort(pvt, noname, port_str).
/// ParseAbort channels are FatalError (process exit): modeled Result<_, Fatal>.
pub fn parse_port_list_tcp_udp_port(
    sc: &mut RuleCoreState,
    slot: usize,
    port_str: &str,
) -> Result<PoHandle, Fatal> {
    /* 1st - check if we have an any port */
    if port_str.eq_ignore_ascii_case("any") {
        match sc.policies[slot].port_var_table.find_handle("any") {
            None => Err(sc.parse_abort("PortVarTable missing an 'any' variable.", &[])),
            Some(h) => Ok(h),
        }
    }
    /* 2nd - check if we have a PortVar */
    else if let Some(char_name) = port_str.strip_prefix('$') {
        // PortVarTableFind(pvt, name, true): add-if-not-found gated by
        // SnortConfig::get_conf()->dump_rule_info() (port_var_table.cc).
        let d = sc.dump_rule_info_flag;
        let h = sc.policies[slot].port_var_table.find_or_add(char_name, true, d);
        match h {
            Some(h) => Ok(h),
            None => Err(sc.parse_abort(
                "***PortVar Lookup failed on '%s'.",
                &[Arg::S(Some(port_str.into()))],
            )),
        }
    }
    /* 3rd - and finally process a raw port list */
    else {
        let portobject: PortObject;
        {
            let d = sc.dump_rule_info_flag;
            let pvt = &mut sc.policies[slot].port_var_table;
            match port_object_parse_string_with_pos(Some(pvt), None, port_str, false, d) {
                Ok(po) => portobject = po,
                Err((_err, errstr, pos)) => {
                    return Err(sc.parse_abort(
                        "***Rule--PortVar Parse error: (pos=%d,error=%s)\n>>%s\n>>%*s",
                        &[
                            Arg::I(pos as i64),
                            Arg::S(Some(errstr.into())),
                            Arg::S(Some(port_str.into())),
                            Arg::I(pos as i64),
                            Arg::S(Some("^".repeat(pos).into())),
                        ],
                    ));
                }
            }
        }
        let noname = Rc::clone(&sc.policies[slot].noname_port_var_table);
        // PortTableFindInputPortObjectPorts compares by CONTENT
        // (PortObjectEqual); hit reuses the table entry identity.
        // (borrow hoisted: a borrow() temporary inside a match scrutinee
        // lives through the arms and would poison the None-arm's
        // borrow_mut — C reads-then-writes the same table sequentially.)
        let hit = noname.borrow().find_input(&portobject);
        match hit {
            Some(h) => Ok(h), // C: PortObjectFree(portobject); = pox
            None => {
                // the parsed object is THE object added; rtn aliases it
                let h = Rc::new(RefCell::new(portobject));
                noname.borrow_mut().add_object(Rc::clone(&h));
                Ok(h)
            }
        }
    }
}

/// static int ParsePortList(...): 0 ok / !=0 error. ParseAbort (ParseAbort
/// == FatalError exit path) short-circuits: -1 return is C-infeasible (it
/// exits the process first); modeled via Result<_, Fatal> here. Ok(bool)
/// carries the "bad ports" ParseError condition (non-fatal arms).
pub fn parse_port_list(
    sc: &mut RuleCoreState,
    rtn: &mut RuleTreeNode,
    slot: usize,
    port_str: &str,
    src_side: bool,
) -> Result<bool, Fatal> {
    let portobject: PoHandle;
    if sc.counts.rule_proto & (PROTO_BIT__TCP | PROTO_BIT__UDP | PROTO_BIT__PDU) != 0 {
        portobject = parse_port_list_tcp_udp_port(sc, slot, port_str)?;
    } else {
        match sc.policies[slot].port_var_table.find_handle("any") {
            None => {
                sc.parse_error("PortVarTable missing an 'any' variable.", &[]);
                return Ok(true); // error
            }
            Some(h) => portobject = h,
        }
    }

    /* set up any any flags */
    if portobject.borrow().has_any() != 0 {
        if !src_side {
            rtn.flags |= RuleTreeNode::ANY_DST_PORT;
        } else {
            rtn.flags |= RuleTreeNode::ANY_SRC_PORT;
        }
    }

    /* check for a pure not rule - error if we find one */
    if portobject.borrow().is_pure_not() != 0 {
        sc.parse_error("Pure NOT ports are not allowed.", &[]);
        return Ok(true);
    }

    if !src_side {
        rtn.dst_portobject = Some(portobject);
    } else {
        rtn.src_portobject = Some(portobject);
    }
    Ok(false)
}

// ----------------------------------------------------------------------
// header option channel
// ----------------------------------------------------------------------

pub fn parse_rule_type(sc: &mut RuleCoreState, s_opt: Option<&str>, rtn: &mut RuleTreeNode) {
    let mut action_selector: u8 = 0;
    let mut action_type: ActionType = 0;
    let mut action_variable = false;
    let mut action_token: Option<String> = None;
    let mut s: Option<String> = s_opt.map(|x| x.to_string());

    if sc.policies.is_empty() {
        sc.s_ignore = true;
        sc.parse_error("no active IPS policy for rule action '%s'", &[Arg::S(Some(s.unwrap_or_default().into()))]);
        return;
    }

    if !sc.get_ips_policy().action_override.is_empty() {
        let o = sc.get_ips_policy().action_override.clone();
        s = Some(o);
    }

    if let Some(sv) = &s
        && sv.as_bytes().first() == Some(&b'$') {
            action_token = Some(sv.clone());
            match sc.get_ips_policy().get_action_variable(&sv[1..]) {
                None => {
                    sc.s_ignore = true;
                    sc.parse_error("unknown IPS action variable '%s'", &[Arg::S(Some(sv.clone().into()))]);
                    return;
                }
                Some((action_name, at, sel)) => {
                    s = Some(action_name.clone());
                    action_type = at;
                    action_selector = sel;
                    action_variable = true;
                }
            }
        }

    if s.is_none() {
        sc.s_ignore = true;
        sc.parse_error("missing rule action", &[]);
        return;
    }

    let mut s = s.unwrap();
    // C: `auto it = p->action_map.find(s); if ( !action_variable and (it !=
    // p->action_map.end()) ) s = it->second.c_str();` -- the harness
    // probe never populates action_map, so this arm never fires, but the
    // shape is kept; C has NO s_so_rule guard here (my draft's if/else was
    // a fabrication and the two arms were identical by construction).
    if !action_variable
        && let Some(v) = sc.get_ips_policy().action_map.get(&s).cloned() {
            s = v;
        }

    sc.s_rule_action = action_token.clone().unwrap_or_else(|| s.clone());
    *rtn = RuleTreeNode::new();

    if sc.s_so_rule.is_some() {
        return;
    }

    rtn.action = if action_variable {
        action_type
    } else {
        sc.action_registry.get_action_type(&s)
    };
    rtn.action_selector = action_selector;

    if rtn.action >= sc.action_registry.get_max_action_types() {
        sc.s_ignore = true;
        sc.parse_error("unknown rule action '%s'", &[Arg::S(Some(s.clone().into()))]);
        return;
    }
    sc.action_file_id = s == "file_id";

    // FIX (alert-fire defect): the header MUST exist for EVERY rule — the
    // matcher leg (detection::matcher) reads rtn.header.proto/ports to
    // decide proto/port matches, and the proto/nets/ports parse legs only
    // write into the header when one exists. Ground gates creation on
    // dump_rule_meta because C only dumps headers for the meta dump; the
    // Rust port retains the header unconditionally (strictly more data).
    rtn.header = Some(Box::new(RuleHeader::with_action(&s)));

    rtn.listhead = get_rule_list(sc, &s);
    if rtn.listhead.is_none() {
        create_rule_type(sc, &s, rtn.action);
        rtn.listhead = get_rule_list(sc, &s);
    }

    if sc.get_default_rule_state() || rule_is_stateless(sc) {
        rtn.set_enabled();
    }
}

pub fn parse_rule_proto(sc: &mut RuleCoreState, s: &str, rtn: &mut RuleTreeNode, elided: bool) {
    if sc.s_ignore {
        return;
    }
    if sc.s_so_rule.is_none() && !elided
        && let Some(h) = &mut rtn.header {
            h.proto = s.to_string();
        }
    if s == "tcp" {
        sc.counts.rule_proto = PROTO_BIT__TCP;
    } else if s == "udp" {
        sc.counts.rule_proto = PROTO_BIT__UDP;
    } else if s == "icmp" {
        sc.counts.rule_proto = PROTO_BIT__ICMP;
    } else if s == "ip" {
        sc.counts.rule_proto = PROTO_BIT__IP;
    } else {
        sc.counts.rule_proto = PROTO_BIT__PDU;
    }
    rtn.snort_protocol_id = sc.proto_ref.add(s);
    if rtn.snort_protocol_id == UNKNOWN_PROTOCOL_ID {
        sc.parse_error("bad protocol: %s", &[Arg::S(Some(s.into()))]);
        sc.counts.rule_proto = 0;
    } else if sc.s_so_rule.as_ref().map(|so| so.rtn.as_ref().map(|r| r.borrow().snort_protocol_id != rtn.snort_protocol_id).unwrap_or(false)).unwrap_or(false) {
        sc.parse_warning("so rule proto can not be changed", &[]);
    }
}

pub fn parse_rule_nets(sc: &mut RuleCoreState, s: &str, src: bool, rtn: &mut RuleTreeNode, elided: bool) {
    if sc.s_so_rule.is_some() {
        return;
    }
    if sc.s_ignore {
        return;
    }
    if !elided
        && let Some(h) = &mut rtn.header {
            if src {
                h.src_nets = s.to_string();
            } else {
                h.dst_nets = s.to_string();
            }
        }
    process_ip(sc, s, rtn, if src { SRC } else { DST });
}

pub fn parse_rule_ports(sc: &mut RuleCoreState, s: &str, src: bool, rtn: &mut RuleTreeNode, elided: bool) -> Result<(), Fatal> {
    if sc.s_so_rule.is_some() {
        return Ok(());
    }
    if sc.s_ignore {
        return Ok(());
    }
    if !elided
        && let Some(h) = &mut rtn.header {
            if src {
                h.src_ports = s.to_string();
            } else {
                h.dst_ports = s.to_string();
            }
        }
    let slot = sc.ips_policy_slot;
    if parse_port_list(sc, rtn, slot, s, src)? {
        sc.parse_error("bad ports: '%s'", &[Arg::S(Some(s.into()))]);
    }
    Ok(())
}

pub fn parse_rule_dir(sc: &mut RuleCoreState, s: &str, rtn: &mut RuleTreeNode, elided: bool) {
    if sc.s_ignore {
        return;
    }
    if sc.s_so_rule.is_none() && !elided
        && let Some(h) = &mut rtn.header {
            h.dir = s.to_string();
        }
    if s == "<>" {
        rtn.flags |= RuleTreeNode::BIDIRECTIONAL;
    } else if s != "->" {
        sc.parse_error("illegal direction specifier: %s", &[Arg::S(Some(s.into()))]);
    }
}

// ----------------------------------------------------------------------
// escape / opt channel (harness option-seam witness semantics pinned)
// ----------------------------------------------------------------------

fn is_already_escaped(opt_key: &str) -> bool {
    opt_key == "pcre" || opt_key == "regex" || opt_key == "sd_pattern"
}

pub fn escape(s: &str) -> String {
    let quotes_first = 0isize;
    let quotes_last = (s.chars().filter(|c| *c == '"').count() as isize) - 1;
    let mut quotes_count = quotes_first;
    let mut res = String::new();
    for ch in s.chars() {
        match ch {
            '"' => {
                if quotes_count > quotes_first && quotes_count < quotes_last {
                    res.push('\\');
                    res.push('"');
                } else {
                    res.push('"');
                }
                quotes_count += 1;
                continue;
            }
            '\\' => {
                res.push('\\');
                res.push('\\');
                continue;
            }
            '\x07' => {
                res.push('\\');
                res.push('a');
                continue;
            }
            '\x08' => {
                res.push('\\');
                res.push('b');
                continue;
            }
            '\x0c' => {
                res.push('\\');
                res.push('f');
                continue;
            }
            '\n' => {
                res.push('\\');
                res.push('n');
                continue;
            }
            '\r' => {
                res.push('\\');
                res.push('r');
                continue;
            }
            '\t' => {
                res.push('\\');
                res.push('t');
                continue;
            }
            '\x0b' => {
                res.push('\\');
                res.push('v');
                continue;
            }
            _ => {
                res.push(ch);
            }
        }
    }
    res
}

pub fn parse_rule_opt_begin(sc: &mut RuleCoreState, key: &str) {
    if sc.s_ignore {
        return;
    }
    if sc.s_capture {
        sc.s_body.push(' ');
        sc.s_body.push_str(key);
        sc.s_body.push(':');
    }
    sc.opt_keyword_hit = sc.opt_keywords.iter().any(|k| k == key);
    let _ = sc.counts.rule_proto;
    let _ = sc.counts.parse_count; // uint64_t arg unused by parse_rule
}

pub fn parse_rule_opt_set(sc: &mut RuleCoreState, key: &str, opt: &str, val: &str) {
    if sc.s_ignore {
        return;
    }
    if sc.s_capture {
        if is_already_escaped(key) {
            sc.s_body.push_str(opt);
        } else {
            sc.s_body.push_str(&escape(opt));
        }
        if !val.is_empty() {
            sc.s_body.push(' ');
            sc.s_body.push_str(val);
        }
        sc.s_body.push(',');
    }
    // IpsManager::option_set witness returns opt_keyword_hit; parse_rule
    // discards it. The ground option_set (ips_manager.cc:231-262) routes
    // the witness through set_arg into the registered keyword module's
    // set(); the capture twin below stores the latest witness for the
    // registered meta keys so parse_rule_opt_end can apply it to sigInfo
    // (ground applies in option_end -> ctor, ips_manager.cc:301-303).
    if sc.opt_keyword_hit {
        sc.meta_capture = Some((key.to_string(), opt.to_string(), val.to_string()));
    }
    // Interim literal-content capture (alert-fire leg): the content option's
    // witnesses arrive through this same seam (the parse_stream FSM_OPT/
    // FSM_SET/FSM_END legs call parse_rule_opt_set per option segment). NOT
    // gated on opt_keyword_hit: the production path registers no keywords
    // (opt_keywords stays empty), so a registration gate would make the
    // whole leg dead on arrival; the meta_capture gate above exists for the
    // closed registration list / locked-transcript reason only.
    //
    // FIX-3 (unit D2) gate widening: valued content modifiers arrive as
    // SIBLING keys, not as witnesses of key=="content". The FSM's `:` row
    // at state 9 (parse_stream.rs:149) is FSM_NOP, so `depth:30` routes
    // key="depth" through states 10/11 and FSM_END delivers
    // opt_set(key="depth", opt="30", val="") — measured live
    // ([DBG6] opt_set key="depth" opt="30" val=""). The old
    // `key == "content"`-only gate silently dropped every modifier.
    // Value-less modifiers (nocase) never reach opt_set at all (the state
    // 9 `;` row skips the FSM_END opt_set flush because rps.opt is empty);
    // they fold in parse_rule_opt_end instead.
    if matches!(key, "content" | "depth" | "offset" | "within" | "distance") {
        capture_content_witness(sc, key, opt, val);
    }
}

/// One content witness folded into the per-rule side table
/// (`RuleCoreState::literal_contents`).
///
/// Witness shapes the parse_stream FSM delivers (fsm rows 10/11/12 + exec
/// FSM_OPT/FSM_SET/FSM_END):
/// - pattern: key=="content", opt = quoted TT_STRING (`"..."`, quotes
///   INCLUDED — get_token state 0 pushes the opening quote, state 3 the
///   closing one; escapes are already resolved by the tokenizer);
/// - valued modifiers arrive as SIBLING keys (FIX-3 measurement): the `:`
///   row at FSM state 9 is FSM_NOP, so `depth:30` routes key="depth"
///   through states 10/11 and FSM_END delivers
///   opt_set(key="depth", opt="30", val="") — live-verified
///   ([DBG6] opt_set key="depth" opt="30" val=""). The legacy space form
///   `depth 3` delivers the number the same way (opt="3"). The old
///   comment here claimed `depth:N` was a syntax error and the wire form
///   was comma-separated; BOTH claims were wrong (refuted by the FSM table
///   parse_stream.rs:149/:154-159 + get_token state-6 has_punct split
///   :297-304/:422-432, and by the DBG6 trace).
/// - value-less modifiers (nocase): never reach opt_set (the state 9 `;`
///   row skips the FSM_END flush because rps.opt is empty); they are folded
///   in parse_rule_opt_end instead (see below).
///
/// Feasibility (P2z-updated): the option token goes through the ground-faithful
/// byte-code decoder parse_byte_code (pipe-hex `|..|`, `!` negate, quote
/// strip — ground parse_utils.cc:47-121 via ips_content.cc:470-494) and
/// feasible=true iff the DECODED pattern is non-empty. Ground set_literal()s
/// the decoded buffer unconditionally and the decoded bytes are arbitrary, so
/// there is NO printable/metachar gate (the old conservative
/// literal_bytes_feasible gate was removed — ground wins: decoded content of
/// any byte value is a valid literal). FIX-3 (unit D2): offset/depth/distance/within
/// are now CAPTURED (not feasibility-killing) and applied by the interim
/// matcher (detection/matcher.rs content_matches) with ground's
/// payload-relative window math (uniSearchReal ips_content.cc:323/:388-397).
/// Genuinely ambiguous ground interactions stay DOCUMENT-DEFERRED:
/// - the CMF mutual-exclusion guards (BAD_OFFSET/BAD_DEPTH/... ips_content.cc
///   :461-464) — the port folds later modifiers over earlier ones instead of
///   raising the ground ParseError (no parse-error channel on this leg);
/// - the multi-literal match_delta retry chain (uniSearchReal:336-339,
///   :409-426) — the interim matcher evaluates entries independently, so
///   distance:N on a single-literal rule is read relative to payload start
///   (fresh cursor: get_pos()==0, uniSearchReal:323), which is exactly the
///   brief's stated semantics.
fn capture_content_witness(sc: &mut RuleCoreState, key: &str, opt: &str, val: &str) {
    if key == "content" && (opt.starts_with('"') || opt.starts_with('!')) {
        // P2z: run the option text (`opt`: optional `!` negate prefix + quoted
        // byte-code string) through the ground-faithful byte-code decoder
        // parse_byte_code (twin of ground parse_utils.cc:47-121). The decoder
        // owns the `!` prefix (state 0/1), quote stripping (state 0/1) and the
        // `|..|` pipe-hex decode (state 2/4). Ground's parse_content feeds the
        // RAW token to it (ips_content.cc:470-476 `parse_byte_code(rule,
        // negated, buf)`), and the canonical negate form is `content:!"|0a|"`
        // — bang OUTSIDE the quotes (ground's own example, ips_isdataat.cc:33;
        // the tokenizer state-7 pushes `!` into the token, parse_stream.rs:342-
        // 344). The quoted form `opt` — not any pre-stripped `inner` — is the
        // correct decoder input.
        let r = parse_byte_code(opt.as_bytes());
        if !r.ok {
            // Malformed byte-code: the honest no-match posture (ground's
            // parse_content returns early on failure, ips_content.cc:475-476).
            sc.literal_contents.push(LiteralContent {
                pattern: Vec::new(),
                nocase: false,
                negate: false,
                depth: 0,
                depth_set: false,
                offset: 0,
                offset_set: false,
                distance: 0,
                distance_set: false,
                feasible: false,
            });
            return;
        }
        // Feasibility is judged on the DECODED bytes. Ground's parse_content
        // sets_literal()/set_negated() unconditionally (ips_content.cc:488-491)
        // and accepts arbitrary decoded bytes, so printable-ASCII / metachar
        // restrictions do NOT apply to a decoded pattern; only emptiness kills
        // feasibility (ground's empty pattern_size still set_literal()s, but an
        // empty pattern cannot match, so the port keeps feasible=false as the
        // honest no-match posture). Plain-ASCII `content:"abc"` decodes to
        // `abc` via state 2 (parse_utils.cc:80-88) — unchanged behavior.
        let pattern = r.out;
        let feasible = !pattern.is_empty();
        sc.literal_contents.push(LiteralContent {
            pattern,
            nocase: false,
            negate: r.negate,
            depth: 0,
            depth_set: false,
            offset: 0,
            offset_set: false,
            distance: 0,
            distance_set: false,
            feasible,
        });
        return;
    }
    // Modifier witness: fold into the most recent entry. No pending entry
    // (pattern witness missing or unparseable) -> ignore; the rule stays
    // content-skipped.
    let Some(last) = sc.literal_contents.last_mut() else {
        return;
    };
    // The number lives in `opt` for the sibling-key wire form (`depth:30`
    // -> opt="30"); `val` is kept as the defensive fallback for any leg
    // that delivers it there.
    let num_src = if opt.is_empty() { val } else { opt };
    match key {
        "content" => match opt {
            "nocase" => last.nocase = true,
            // Defensive: this port has no `negate` content param witness
            // (the ground negates via the `!` prefix, which changes the KEY
            // token); the flag exists so a future witness leg can fold in.
            "negate" => last.negate = true,
            // Legacy in-content modifier form (`content:"x"; depth 3`
            // delivered as key="content", opt="depth", val="3") — fold the
            // same fields the sibling keys below set.
            "depth" => fold_content_depth(last, num_src),
            "offset" => fold_content_offset(last, num_src),
            "within" => fold_content_within(last, num_src),
            "distance" => fold_content_distance(last, num_src),
            // fast_pattern and friends do not change the literal's meaning.
            _ => {}
        },
        // FIX-3 sibling-key forms (the real wire path, DBG6-measured).
        // depth:N / within:N both write ground's pmd.depth (parse_depth
        // ips_content.cc:544; parse_within :607 + set_relative :620 — for a
        // single-literal rule the relative cursor sits at payload start, so
        // the window equals depth:N's).
        "depth" | "within" => fold_content_depth(last, num_src),
        // offset:N — absolute start from the payload base (parse_offset
        // :512-514; uniSearchReal:323 `pos = (is_relative ? get_pos() : 0)
        // + offset`).
        "offset" => fold_content_offset(last, num_src),
        // distance:N — relative start (parse_distance :575 + set_relative
        // :588); single-literal => payload start (see doc above).
        "distance" => fold_content_distance(last, num_src),
        _ => {}
    }
}

/// depth:N / within:N fold: search LENGTH over the payload window
/// (uniSearchReal ips_content.cc:388-397 clamps depth to bytes_left and
/// rejects pattern_size > depth). Malformed number -> feasible=false
/// (the honest no-match posture).
fn fold_content_depth(last: &mut LiteralContent, num_src: &str) {
    match num_src.parse::<usize>() {
        Ok(n) => {
            last.depth = n;
            last.depth_set = true;
        }
        Err(_) => last.feasible = false,
    }
}

/// offset:N fold (parse_offset ips_content.cc:512-514).
fn fold_content_offset(last: &mut LiteralContent, num_src: &str) {
    match num_src.parse::<usize>() {
        Ok(n) => {
            last.offset = n;
            last.offset_set = true;
        }
        Err(_) => last.feasible = false,
    }
}

/// within:N fold (parse_within ips_content.cc:607 — writes pmd.depth).
fn fold_content_within(last: &mut LiteralContent, num_src: &str) {
    fold_content_depth(last, num_src)
}

/// distance:N fold (parse_distance ips_content.cc:575 + set_relative :588).
fn fold_content_distance(last: &mut LiteralContent, num_src: &str) {
    match num_src.parse::<usize>() {
        Ok(n) => {
            last.distance = n;
            last.distance_set = true;
        }
        Err(_) => last.feasible = false,
    }
}

/// P2z: the old conservative literal-feasibility gate (printable ASCII +
/// regex-metachar exclusion) was REMOVED: ground's parse_content sets_literal()
/// on the DECODED byte-code buffer unconditionally (ips_content.cc:470-494) and
/// the decoded bytes are arbitrary (pipe-hex may produce any byte). Feasibility
/// is now `!pattern.is_empty()` at the capture site.

/// select_section (file static; also re-read by parse_rule_close repair).
fn select_section(otn_sects: &mut u16, sections: u16) {
    let f_body = section_to_flag(PduSection::PsBody);
    let f_trailer = section_to_flag(PduSection::PsTrailer);
    let f_error = section_to_flag(PduSection::PsError);
    if (*otn_sects == f_trailer && sections == f_body) || (sections == f_trailer && *otn_sects == f_body) {
        *otn_sects = f_error;
        return;
    }
    if *otn_sects < sections {
        *otn_sects = sections;
    }
}

/// Twin of ground Parameter::get_uint (parameter.cc valid_int VT_STR path,
/// :172-206): a strict non-empty unsigned decimal, no leading/trailing
/// whitespace. The meta-option PT_INT params (sid/gid "1:max32", rev
/// "1:max32", priority "1:max31", gid "1:8129") all land here; the range
/// ceilings are NOT enforced (the port's registration list is closed — only
/// the five meta keys — so a value outside range cannot arrive from a
/// registered module; deviation recorded in Deviations-from-Snort-3.md).
fn parse_meta_u32(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

/// parse_rule_opt_end: the option_end witness returns null on a keyword
/// miss, else a real base IpsOption (the harness ProbeOption == base
/// IpsOption: CAT_NONE cursor via base get_cursor_type; is_buffer_setter()
/// = CAT_NONE > CAT_ADJUST = false; base get_pdu_section -> PS_NONE).
pub fn parse_rule_opt_end(sc: &mut RuleCoreState, key: &str, otn: &mut OptTreeNode) {
    if sc.s_ignore {
        return;
    }
    // FIX-3 (unit D2) value-less content modifier fold: `nocase` carries no
    // value, so the state-9 `;` row (parse_stream.rs:148) skips the FSM_END
    // opt_set flush (rps.opt is empty) and the witness never reaches
    // parse_rule_opt_set. This is the only leg that sees it. Ground applies
    // nocase through the registered content param (ips_content.cc:632,
    // ContentModule::set dispatch :801-802 -> pmd.set_no_case()). Only the
    // most recent pending entry is folded (the FSM delivers options
    // sequentially within one rule, so last_mut is that entry); a rule with
    // multiple content options needs the full port — DOCUMENT-DEFERRED with
    // the same cite set as capture_content_witness.
    if key == "nocase" {
        if let Some(last) = sc.literal_contents.last_mut() {
            last.nocase = true;
        }
    }
    if sc.s_capture {
        sc.s_body.pop(); // erase(last)
        sc.s_body.push(';');
    }
    let ips = sc.opt_keyword_hit;
    let cat = CursorActionType::CatNone; // probe option == base IpsOption
    let name = key;
    if IpsOption::is_buffer_setter(cat) {
        sc.buf_is_set = true;
        if sc.action_file_id && name != "file_data" {
            sc.only_file_data = false;
        }
    }
    if ips && sc.action_file_id
        && (name == "content" || name == "regex") {
            sc.fp_file_id = true;
        }
    if !sc.action_file_id && ips && false {
        // base IpsOption::is_buffer_setter() == false (CAT_NONE)
        let _ = &mut sc.buffer_setters;
    }
    // Meta-option application: ground IpsManager::option_end (ips_manager.cc
    // :301-303) runs `opt->api->ctor(mod, info)` — each registered keyword
    // module's ctor writes the captured value straight onto the OTN's
    // sigInfo (ips_sid.cc:109 sid_ctor -> IpsOption::set_sid; twin faces
    // ips_gid.cc/ips_msg.cc/ips_rev.cc/ips_priority.cc -> ips_option.cc
    // :140-149). The capture only exists for keywords on the registration
    // list (opt_keywords), so the harness (content-only, rules_parity_test
    // .rs:356) is untouched and the locked vectors.txt no-sid transcript
    // holds; the builtin-rules driver leg registers the meta keys.
    //
    // num_detection_opts: ground guards the increment on `type !=
    // OPT_TYPE_META` (parse_rule.cc:1077-1078) — a registered meta keyword
    // must NOT bump it. The C `type` seat defaults to OPT_TYPE_MAX, and
    // MAX != META, so a keyword miss still bumps (locked vectors: ndo=2
    // per content+sid rule — the sid witness misses, bumping the counter).
    let mut is_meta = false;
    if let Some((ck, copt, cval)) = sc.meta_capture.take() {
        if ck == key {
            // Ground positional-swap twin (ips_manager.cc:231-240): a
            // single-token positional param like `sid:100` delivers the
            // value in the opt slot with val empty ("gid:116 -> opt="",
            // val=\"116\""); the two-token form (`msg:"a b"`) keeps it in
            // val. Pick whichever slot holds the payload.
            let v = if cval.is_empty() { copt.as_str() } else { cval.as_str() };
            match key {
                "sid" => match parse_meta_u32(v) {
                    Some(n) => otn.sigInfo.sid = n,
                    None => sc.parse_error(
                        "invalid argument %s:%s = %s",
                        &[Arg::S(Some(key.into())), Arg::S(Some(copt.into())), Arg::S(Some(cval.into()))],
                    ),
                },
                "gid" => match parse_meta_u32(v) {
                    Some(n) => otn.sigInfo.gid = n,
                    None => sc.parse_error(
                        "invalid argument %s:%s = %s",
                        &[Arg::S(Some(key.into())), Arg::S(Some(copt.into())), Arg::S(Some(cval.into()))],
                    ),
                },
                "rev" => match parse_meta_u32(v) {
                    Some(n) => otn.sigInfo.rev = n,
                    None => sc.parse_error(
                        "invalid argument %s:%s = %s",
                        &[Arg::S(Some(key.into())), Arg::S(Some(copt.into())), Arg::S(Some(cval.into()))],
                    ),
                },
                "priority" => match parse_meta_u32(v) {
                    Some(n) => otn.sigInfo.priority = n,
                    None => sc.parse_error(
                        "invalid argument %s:%s = %s",
                        &[Arg::S(Some(key.into())), Arg::S(Some(copt.into())), Arg::S(Some(cval.into()))],
                    ),
                },
                "msg" => otn.sigInfo.message = v.to_string(),
                // A registered NON-meta keyword (e.g. the harness's
                // "content"): the capture fires but the key is not a meta
                // module — ground's content module ctor builds the detection
                // option, its api type is OPT_TYPE_DETECTION, so the ndo
                // bump below MUST still happen (locked vectors: ndo=2).
                _ => {}
            }
            // is_meta mirrors the ground `type != OPT_TYPE_META` guard
            // (parse_rule.cc:1077-1078): ONLY the five meta keys suppress
            // the bump, never a registered detection keyword.
            is_meta = matches!(key, "sid" | "gid" | "rev" | "priority" | "msg");
        }
    }
    // C: RuleOptType type = OPT_TYPE_MAX; the witness option_end sets
    // ROT = OPT_TYPE_DETECTION when it hands back an option. The
    // increment guard is `type != OPT_TYPE_META` — MAX (keyword miss) is
    // ALSO != META, so BOTH the content hit and the sid miss bump the
    // counter (locked vectors: ndo=2 per two-option rule).
    if !is_meta {
        otn.num_detection_opts += 1;
    }
    for sec in otn.sections.iter_mut() {
        let mut sections = section_to_flag(PduSection::PsNone); // base get_pdu_section
        if !sc.buf_is_set && (cat == CursorActionType::CatAdjust || cat == CursorActionType::CatRead) {
            sections = section_to_flag(PduSection::PsBody);
        }
        select_section(sec, sections);
    }
}

// ----------------------------------------------------------------------
// same_headers (file static strict flag read at call time)
// ----------------------------------------------------------------------

pub fn same_headers(sc: &RuleCoreState, rule: &RuleTreeNode, rtn: &RuleTreeNode) -> bool {
    if rule.action != rtn.action {
        return false;
    }
    if rule.action_selector != rtn.action_selector {
        return false;
    }
    if rule.snort_protocol_id != rtn.snort_protocol_id {
        return false;
    }
    /* For custom rule type declarations */
    if !listhead_eq(&rule.listhead, &rtn.listhead) {
        return false;
    }
    if rule.flags != rtn.flags {
        return false;
    }
    if rule.sip.is_some()
        && rtn.sip.is_some()
        && sfvar_compare(rule.sip.as_ref(), rtn.sip.as_ref()) != SfIpRet::Equal
    {
        return false;
    }
    if rule.dip.is_some()
        && rtn.dip.is_some()
        && sfvar_compare(rule.dip.as_ref(), rtn.dip.as_ref()) != SfIpRet::Equal
    {
        return false;
    }
    if sc.strict_rtn_reduction {
        if rule.src_portobject.is_some()
            && rtn.src_portobject.is_some()
            && !PortObject::equal(
                &rule.src_portobject.as_ref().unwrap().borrow(),
                &rtn.src_portobject.as_ref().unwrap().borrow(),
            )
        {
            return false;
        }
        if rule.dst_portobject.is_some()
            && rtn.dst_portobject.is_some()
            && !PortObject::equal(
                &rule.dst_portobject.as_ref().unwrap().borrow(),
                &rtn.dst_portobject.as_ref().unwrap().borrow(),
            )
        {
            return false;
        }
    } else {
        if !po_eq(&rule.src_portobject, &rtn.src_portobject) {
            return false;
        }
        if !po_eq(&rule.dst_portobject, &rtn.dst_portobject) {
            return false;
        }
    }
    true
}

fn listhead_eq(a: &Option<Rc<RefCell<ListHead>>>, b: &Option<Rc<RefCell<ListHead>>>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => Rc::ptr_eq(x, y),
        (None, None) => true,
        _ => false,
    }
}

fn po_eq(a: &Option<PoHandle>, b: &Option<PoHandle>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => Rc::ptr_eq(x, y),
        (None, None) => true,
        _ => false,
    }
}

// ----------------------------------------------------------------------
// RTN helpers: transfer_rtn / func list / XferHeader
// ----------------------------------------------------------------------

fn xfer_header(from: &mut Option<Box<RuleHeader>>) -> Option<Box<RuleHeader>> {
    // C: new RuleHeader(*h); h = nullptr (pointer transfer). Rust keeps the
    // transfer via ownership move.
    from.take()
}

pub fn transfer_rtn(sc: &mut RuleCoreState, from: &RuleTreeNode) -> RtnHandle {
    sc.counts.head_count += 1;
    let mut to = RuleTreeNode::new();
    to.flags = from.flags;
    to.action = from.action;
    to.action_selector = from.action_selector;
    to.sip = from.sip.clone();
    to.dip = from.dip.clone();
    to.listhead = from.listhead.clone();
    to.snort_protocol_id = from.snort_protocol_id;
    to.src_portobject = from.src_portobject.clone();
    to.dst_portobject = from.dst_portobject.clone();
    // C passes a mutable copy for the header move; Rust: clone the source
    // header for the to (C XferHeader MOVES: rtn->header becomes null on a
    // second transfer; only one transfer per rtn lifetime in replay).
    to.header = from.header.as_ref().map(|h| Box::new((**h).clone()));
    setup_rtn_func_list(&mut to);
    Rc::new(RefCell::new(to))
}

fn add_rule_func_to_list(rtn: &mut RuleTreeNode, f: RuleFuncId) {
    rtn.rule_func
        .push(crate::detection::treenodes::RuleFpList { rule_head_func: f });
}

fn addr_to_func(rtn: &mut RuleTreeNode, mode: bool) {
    match mode {
        SRC => {
            if rtn.flags & RuleTreeNode::ANY_SRC_IP == 0 {
                add_rule_func_to_list(rtn, RuleFuncId::SrcIp);
            }
        }
        DST => {
            if rtn.flags & RuleTreeNode::ANY_DST_IP == 0 {
                add_rule_func_to_list(rtn, RuleFuncId::DstIp);
            }
        }
    }
}

fn port_to_func(rtn: &mut RuleTreeNode, any_flag: bool, except_flag: bool, mode: bool) {
    if any_flag {
        return;
    }
    if except_flag {
        match mode {
            SRC => add_rule_func_to_list(rtn, RuleFuncId::SrcPortNotEq),
            DST => add_rule_func_to_list(rtn, RuleFuncId::DstPortNotEq),
        }
        return;
    }
    match mode {
        SRC => add_rule_func_to_list(rtn, RuleFuncId::SrcPortEqual),
        DST => add_rule_func_to_list(rtn, RuleFuncId::DstPortEqual),
    }
}

fn setup_rtn_func_list(rtn: &mut RuleTreeNode) {
    if rtn.flags & RuleTreeNode::BIDIRECTIONAL != 0 {
        add_rule_func_to_list(rtn, RuleFuncId::Bidirectional);
    } else {
        port_to_func(rtn, rtn.any_dst_port(), false, DST);
        port_to_func(rtn, rtn.any_src_port(), false, SRC);
        addr_to_func(rtn, SRC);
        addr_to_func(rtn, DST);
    }
    if rtn.snort_protocol_id < SNORT_PROTO_FILE {
        add_rule_func_to_list(rtn, RuleFuncId::Proto);
    } else {
        rtn.set_user_mode();
    }
    add_rule_func_to_list(rtn, RuleFuncId::ListEnd);
}

// ----------------------------------------------------------------------
// get_rule_list (parse_conf.cc) and CreateRuleType (parser.cc)
// ----------------------------------------------------------------------

pub fn get_rule_list(sc: &RuleCoreState, s: &str) -> Option<Rc<RefCell<ListHead>>> {
    let mut node = sc.rule_lists.clone();
    while let Some(n) = node {
        if n.borrow().name == s {
            return n.borrow().rule_list.clone();
        }
        node = n.borrow().next.clone();
    }
    None
}

pub fn create_rule_type(sc: &mut RuleCoreState, name: &str, mode: ActionType) {
    // C: calloc RuleList; if ( !rule_lists ) rule_lists = node; else walk
    // with strcasecmp dedup; append to last->next; calloc rule_list with
    // ruleListNode back-pointer; mode = type; strdup name; num_rule_types++.
    let node = Rc::new(RefCell::new(RuleListNode {
        rule_list: None,
        mode,
        eval_index: 0,
        name: name.to_string(),
        next: None,
    }));
    if sc.rule_lists.is_none() {
        sc.rule_lists = Some(Rc::clone(&node));
    } else {
        let mut tmp: Option<Rc<RefCell<RuleListNode>>> = sc.rule_lists.clone();
        let mut last: Option<Rc<RefCell<RuleListNode>>> = None;
        while let Some(t) = tmp {
            if t.borrow().name.eq_ignore_ascii_case(name) {
                return; // snort_free(node); return tmp (node drops)
            }
            last = Some(Rc::clone(&t));
            tmp = t.borrow().next.clone();
        }
        if let Some(l) = last {
            l.borrow_mut().next = Some(Rc::clone(&node));
        }
    }
    let lh = Rc::new(RefCell::new(ListHead {
        rule_list_node: RefCell::new(Some(node.clone())),
    }));
    node.borrow_mut().rule_list = Some(Rc::clone(&lh));
    sc.num_rule_types += 1;
}

pub fn parse_rule_init(sc: &mut RuleCoreState) {
    sc.counts.rule_count = 0;
    sc.counts.prev_rule_count = 0;
    sc.counts.skip_count = 0;
    sc.counts.detect_rule_count = 0;
    sc.counts.builtin_rule_count = 0;
    sc.counts.so_rule_count = 0;
    sc.counts.head_count = 0;
    sc.counts.otn_count = 0;
    sc.counts.dup_count = 0;
    sc.counts.prev_dup_count = 0;
    sc.counts.rule_proto = 0;
    sc.counts.ip_cnt = RuleCnt::default();
    sc.counts.icmp_cnt = RuleCnt::default();
    sc.counts.tcp_cnt = RuleCnt::default();
    sc.counts.udp_cnt = RuleCnt::default();
    sc.counts.svc_cnt = RuleCnt::default();
}

pub fn parse_rule_term(_sc: &mut RuleCoreState) {}

/// parser.cc:600-603 parser_append_rules
pub fn parser_append_rules(sc: &mut RuleCoreState, s: &str) {
    sc.s_aux_rules.push_str(s);
    sc.s_aux_rules.push('\n');
}
/// parser.cc:605-610 parser_append_rules_special
pub fn parser_append_rules_special(sc: &mut RuleCoreState, s: &str, inc: &str) {
    sc.s_special_rules.push_str(s);
    sc.s_special_rules.push('\n');
    sc.s_special_includer = inc.to_string();
}
/// parser.cc:612-613 parser_get_special_includer
pub fn parser_get_special_includer(sc: &RuleCoreState) -> &str {
    sc.s_special_includer.as_str()
}
pub fn parse_rule_dec_head_count(sc: &mut RuleCoreState) {
    sc.counts.head_count -= 1;
}

pub fn get_rule_count(sc: &RuleCoreState) -> u32 {
    sc.counts.rule_count
}
/// DESTRUCTIVE: C returns diff and stashes prev_rule_count.
pub fn get_policy_loaded_rule_count(sc: &mut RuleCoreState) -> u32 {
    let c = sc.counts.rule_count - sc.counts.prev_rule_count;
    sc.counts.prev_rule_count = sc.counts.rule_count;
    c
}
pub fn get_policy_shared_rule_count(sc: &mut RuleCoreState) -> u32 {
    let c = sc.counts.dup_count - sc.counts.prev_dup_count;
    sc.counts.prev_dup_count = sc.counts.dup_count;
    c
}

pub fn set_parser_rule_order(_sc: &mut RuleCoreState, _order: &str) {}

/// LogLabel/LogCount through the real log_stats.cc formatting (LogfRespond
/// s_ctrlcon == null witness -> plain LogMessage(stderr? no: FILE* fh =
/// stdout default)).
pub fn parse_rule_print(sc: &mut RuleCoreState, fb_total: u64, fb_unchk: u64, fb_unset: u64) {
    let c = &sc.counts;
    if c.rule_count == 0 && c.skip_count == 0 {
        return;
    }
    log_label(&mut sc.log, "rule counts");
    log_count(&mut sc.log, "total rules loaded", u64::from(c.rule_count));
    log_count(&mut sc.log, "total rules not loaded", u64::from(c.skip_count));
    log_count(&mut sc.log, "duplicate rules", u64::from(c.dup_count));
    log_count(&mut sc.log, "text rules", u64::from(c.detect_rule_count));
    log_count(&mut sc.log, "builtin rules", u64::from(c.builtin_rule_count));
    log_count(&mut sc.log, "so rules", u64::from(c.so_rule_count));
    log_count(&mut sc.log, "option chains", u64::from(c.otn_count));
    log_count(&mut sc.log, "chain headers", u64::from(c.head_count));
    log_count(&mut sc.log, "flowbits", fb_total);
    log_count(&mut sc.log, "flowbits not checked", fb_unchk);
    log_count(&mut sc.log, "flowbits not set", fb_unset);

    let _sep = STATS_SEPARATOR;
    let _ = log_separator;

    let ip = c.ip_cnt.src + c.ip_cnt.dst + c.ip_cnt.any + c.ip_cnt.both;
    let icmp = c.icmp_cnt.src + c.icmp_cnt.dst + c.icmp_cnt.any + c.icmp_cnt.both;
    let tcp = c.tcp_cnt.src + c.tcp_cnt.dst + c.tcp_cnt.any + c.tcp_cnt.both;
    let udp = c.udp_cnt.src + c.udp_cnt.dst + c.udp_cnt.any + c.udp_cnt.both;

    if ip == 0 && icmp == 0 && tcp == 0 && udp == 0 {
        return;
    }

    log_label(&mut sc.log, "port rule counts");
    sc.log
        .log_message_stdout("%8s%8s%8s%8s%8s\n", &[
            Arg::S(Some(" ".into())),
            Arg::S(Some("tcp".into())),
            Arg::S(Some("udp".into())),
            Arg::S(Some("icmp".into())),
            Arg::S(Some("ip".into())),
        ]);

    if c.tcp_cnt.any != 0 || c.udp_cnt.any != 0 || c.icmp_cnt.any != 0 || c.ip_cnt.any != 0 {
        sc.log.log_message_stdout("%8s%8u%8u%8u%8u\n", &[
            Arg::S(Some("any".into())),
            Arg::U(u64::from(c.tcp_cnt.any)),
            Arg::U(u64::from(c.udp_cnt.any)),
            Arg::U(u64::from(c.icmp_cnt.any)),
            Arg::U(u64::from(c.ip_cnt.any)),
        ]);
    }
    if c.tcp_cnt.src != 0 || c.udp_cnt.src != 0 || c.icmp_cnt.src != 0 || c.ip_cnt.src != 0 {
        sc.log.log_message_stdout("%8s%8u%8u%8u%8u\n", &[
            Arg::S(Some("src".into())),
            Arg::U(u64::from(c.tcp_cnt.src)),
            Arg::U(u64::from(c.udp_cnt.src)),
            Arg::U(u64::from(c.icmp_cnt.src)),
            Arg::U(u64::from(c.ip_cnt.src)),
        ]);
    }
    if c.tcp_cnt.dst != 0 || c.udp_cnt.dst != 0 || c.icmp_cnt.dst != 0 || c.ip_cnt.dst != 0 {
        sc.log.log_message_stdout("%8s%8u%8u%8u%8u\n", &[
            Arg::S(Some("dst".into())),
            Arg::U(u64::from(c.tcp_cnt.dst)),
            Arg::U(u64::from(c.udp_cnt.dst)),
            Arg::U(u64::from(c.icmp_cnt.dst)),
            Arg::U(u64::from(c.ip_cnt.dst)),
        ]);
    }
    if c.tcp_cnt.both != 0 || c.udp_cnt.both != 0 || c.icmp_cnt.both != 0 || c.ip_cnt.both != 0 {
        sc.log.log_message_stdout("%8s%8u%8u%8u%8u\n", &[
            Arg::S(Some("both".into())),
            Arg::U(u64::from(c.tcp_cnt.both)),
            Arg::U(u64::from(c.udp_cnt.both)),
            Arg::U(u64::from(c.icmp_cnt.both)),
            Arg::U(u64::from(c.ip_cnt.both)),
        ]);
    }
    sc.log.log_message_stdout("%8s%8u%8u%8u%8u\n", &[
        Arg::S(Some("total".into())),
        Arg::U(u64::from(tcp)),
        Arg::U(u64::from(udp)),
        Arg::U(u64::from(icmp)),
        Arg::U(u64::from(ip)),
    ]);
}

// ----------------------------------------------------------------------
// rule_index_map channels (parser.cc)
// ----------------------------------------------------------------------

pub fn parser_get_rule_index(sc: &mut RuleCoreState, gid: u32, sid: u32) -> i32 {
    rule_index_map_add(&mut sc.rule_index_map, gid, sid)
}
pub fn parser_get_rule_ids(sc: &RuleCoreState, idx: i32, gid: &mut u32, sid: &mut u32) {
    let (ok, g, s) = rule_index_map_get(&sc.rule_index_map, idx);
    if !ok {
        // RuleIndexMapGet zeroes gid/sid out of range; outputs pre-zeroed by
        // the C callers (unsigned gid, sid; = 0); transcribed zeroing:
        *gid = 0;
        *sid = 0;
    } else {
        *gid = g;
        *sid = s;
    }
}

// ----------------------------------------------------------------------
// parse_rule_open / parse_rule_state / mergeDuplicateOtn / parse_rule_close
// ----------------------------------------------------------------------

pub fn parse_rule_open(sc: &mut RuleCoreState, rtn: &mut RuleTreeNode, stub: bool) -> Option<OtnHandle> {
    sc.counts.parse_count += 1;
    if sc.s_ignore {
        return None;
    }
    if stub {
        // cc :1099-1107 stub=true (the FSM_STB short-form leg) fills the
        // rtn with the elided-header defaults — proto tcp, any/any ->
        // any/any — and STILL returns the new OptTreeNode. The earlier
        // Rust `return None` here was a twin bug: it silently dropped
        // every short-form rule (`alert ( gid:N; ...)`), which is exactly
        // the ModuleManager::load_rules builtin-rule shape (module_manager
        // .cc:1262-1270). Fix: fill defaults, fall through to the same
        // node-creation path as stub=false.
        parse_rule_proto(sc, "tcp", rtn, true);
        parse_rule_nets(sc, "any", SRC, rtn, true);
        parse_rule_ports(sc, "any", SRC, rtn, true).ok();
        parse_rule_dir(sc, "->", rtn, true);
        parse_rule_nets(sc, "any", DST, rtn, true);
        parse_rule_ports(sc, "any", DST, rtn, true).ok();
    }
    let mut otn = OptTreeNode::new();
    otn.snort_protocol_id = rtn.snort_protocol_id;
    if sc.get_default_rule_state() || rule_is_stateless(sc) {
        rtn.set_enabled();
    }
    sc.s_capture = sc.dump_rule_meta();
    sc.s_body = "(".to_string();
    sc.buf_is_set = false;
    sc.buffer_setters.clear();
    // Interim literal-content side table: per-rule reset at the rule-open
    // boundary (the same seat that resets s_body/buf_is_set/buffer_setters),
    // so the table only ever holds the rule being parsed.
    sc.literal_contents.clear();
    Some(Rc::new(RefCell::new(otn)))
}

/// parse_rule_state (static): RuleStateMap add + sip/dip free + delete otn
pub fn parse_rule_state(sc: &mut RuleCoreState, rtn: &RuleTreeNode, otn: &OptTreeNode) {
    if otn.num_detection_opts != 0 {
        sc.parse_error(
            "%u:%u rule state stubs do not support detection options",
            &[Arg::U(u64::from(otn.sigInfo.gid)), Arg::U(u64::from(otn.sigInfo.sid))],
        );
    }
    let key = RuleKey {
        policy_id: sc.get_ips_policy().policy_id,
        gid: otn.sigInfo.gid,
        sid: otn.sigInfo.sid,
    };
    let state = new_rule_state(&sc.s_rule_action.clone(), rtn.action, rtn.action_selector, otn.enable);
    sc.rule_states.add(key, state);
    // sfvar_free(rtn.sip/dip) + delete otn: Rust drop (no observable diff)
}

fn merge_duplicate_otn(
    sc: &mut RuleCoreState,
    otn_dup: &OtnHandle,
    otn: &OtnHandle,
    new_rtn: &RtnHandle,
) -> bool {
    let dup_spid = otn_dup.borrow().snort_protocol_id;
    let new_spid = otn.borrow().snort_protocol_id;
    if dup_spid != new_spid {
        sc.parse_error(
            "GID %u SID %u in rule duplicates previous rule, with different protocol.",
            &[
                Arg::U(u64::from(otn.borrow().sigInfo.gid)),
                Arg::U(u64::from(otn.borrow().sigInfo.sid)),
            ],
        );
        return true; // keep old
    }

    let pid = sc.get_ips_policy().policy_id;
    let cur_rtn = get_rtn_from_otn(otn_dup, pid);
    if let Some(c) = &cur_rtn
        && c.borrow().action != new_rtn.borrow().action {
            sc.parse_error(
                "GID %u SID %u in rule duplicates previous rule, with different type.",
                &[
                    Arg::U(u64::from(otn.borrow().sigInfo.gid)),
                    Arg::U(u64::from(otn.borrow().sigInfo.sid)),
                ],
            );
            return true;
        }

    if otn.borrow().sigInfo.rev < otn_dup.borrow().sigInfo.rev {
        // keep orig, free new
        sc.parse_warning(
            "%u:%u duplicates previous rule. Using revision %u.",
            &[
                Arg::U(u64::from(otn_dup.borrow().sigInfo.gid)),
                Arg::U(u64::from(otn_dup.borrow().sigInfo.sid)),
                Arg::U(u64::from(otn_dup.borrow().sigInfo.rev)),
            ],
        );
        // OTN is for new policy group, salvage rtn
        let r = delete_rtn_from_otn(sc, otn, pid, false);
        if let Some(r) = r {
            if cur_rtn.is_none() {
                add_rtn_to_otn(sc, otn_dup, &r, pid);
            } else {
                destroy_rule_tree_node(sc, &r);
            }
        }
        return true;
    }

    // keep new, free orig
    sc.parse_warning(
        "%u:%u duplicates previous rule. Using revision %u.",
        &[
            Arg::U(u64::from(otn.borrow().sigInfo.gid)),
            Arg::U(u64::from(otn.borrow().sigInfo.sid)),
            Arg::U(u64::from(otn.borrow().sigInfo.rev)),
        ],
    );
    let dup_node_num = otn_dup.borrow().proto_node_num;
    for i in 0..dup_node_num {
        let rm = match &cur_rtn {
            Some(c) => !Rc::ptr_eq(c, new_rtn),
            None => true,
        };
        let rtn_tmp = delete_rtn_from_otn(sc, otn_dup, i, rm);
        if let Some(r) = rtn_tmp
            && i != pid {
                add_rtn_to_otn(sc, otn, &r, i);
            }
    }
    if let Some(c) = &cur_rtn {
        destroy_rule_tree_node(sc, c);
    }
    otn_remove(&mut sc.otn_map, otn_dup);
    false
}

pub fn parse_rule_close(sc: &mut RuleCoreState, rtn: &mut RuleTreeNode, otn_opt: &Option<OtnHandle>) -> Result<(), Fatal> {
    let otn = match otn_opt {
        Some(o) => Rc::clone(o),
        None => {
            // C guard only: if ( s_ignore ) { clear; skip++; return; }
            if sc.s_ignore {
                sc.s_ignore = false;
                sc.counts.skip_count += 1;
            }
            return Ok(()); // upstream SEGVs here; parse_streams never reach
        }
    };

    if sc.s_ignore {
        sc.s_ignore = false;
        sc.counts.skip_count += 1;
        return Ok(());
    }

    if otn.borrow().is_rule_state_stub() {
        let b = otn.borrow();
        parse_rule_state(sc, rtn, &b);
        rtn.header = None; // delete rtn->header; rtn.header = nullptr
        return Ok(());
    }

    // C: !s_so_rule and !sc->metadata_filter.empty() and
    // !otn->metadata_matched() -> skip (otn deleted, skip_count++)
    if sc.s_so_rule.is_none() && !sc.metadata_filter.is_empty() && !otn.borrow().metadata_matched() {
        sc.free_rule_tree_node(rtn);
        sc.counts.skip_count += 1;
        return Ok(());
    }

    if let Some(so) = &sc.s_so_rule {
        // copy the gid/sid/rev channel (so rules)
        let (g, s, r) = (so.gid, so.sid, so.rev);
        otn.borrow_mut().sigInfo.gid = g;
        otn.borrow_mut().sigInfo.sid = s;
        otn.borrow_mut().sigInfo.rev = r;
    } else if otn.borrow().soid.is_some() {
        let soid = otn.borrow().soid.clone().unwrap();
        // SoManager::get_so_rule witness == nullptr (so rules out of scope)
        if sc.allow_missing_so_rules {
            sc.parse_warning("SO rule %s not loaded.", &[Arg::S(Some(soid.into()))]);
        } else {
            sc.parse_error("SO rule %s not loaded.", &[Arg::S(Some(soid.into()))]);
        }
        sc.free_rule_tree_node(rtn);
        return Ok(()); // otn drops (delete otn)
    }

    if sc.action_file_id {
        let (g, s, r) = {
            let b = otn.borrow();
            (b.sigInfo.gid, b.sigInfo.sid, b.sigInfo.rev)
        };
        if otn.borrow().sigInfo.file_id == 0 {
            sc.parse_error(
                "file_id rule %u:%u:%u requires file_meta option",
                &[Arg::U(u64::from(g)), Arg::U(u64::from(s)), Arg::U(u64::from(r))],
            );
        }
        if !sc.fp_file_id {
            sc.parse_error(
                "file_id rule %u:%u:%u requires a fast-pattern option",
                &[Arg::U(u64::from(g)), Arg::U(u64::from(s)), Arg::U(u64::from(r))],
            );
        }
        if sc.buf_is_set && !sc.only_file_data {
            sc.parse_error(
                "file_id rule %u:%u:%u disallows IPS buffers that are not file_data",
                &[Arg::U(u64::from(g)), Arg::U(u64::from(s)), Arg::U(u64::from(r))],
            );
        }
        if !sc.buf_is_set {
            sc.parse_error(
                "file_id rule %u:%u:%u requires file_data option",
                &[Arg::U(u64::from(g)), Arg::U(u64::from(s)), Arg::U(u64::from(r))],
            );
        }
        sc.only_file_data = true;
        sc.fp_file_id = false;
    }

    // C: RuleTreeNode* tmp = s_so_rule ? s_so_rule->rtn : &rtn;
    // (Rust: snapshot the so RTN handle so the sc borrow ends first)
    let so_rtn: Option<RtnHandle> = sc.s_so_rule.as_ref().and_then(|so| so.rtn.clone());
    let new_rtn = match &so_rtn {
        Some(r) => transfer_rtn_of(sc, &r.borrow()),
        None => transfer_rtn(sc, rtn),
    };
    match &so_rtn {
        Some(r) => {
            add_rtn_to_otn_so(sc, &otn, &new_rtn, sc.get_ips_policy().policy_id, r);
        }
        None => {
            add_rtn_to_otn(sc, &otn, &new_rtn, sc.get_ips_policy().policy_id);
        }
    }

    let otn_dup = otn_lookup(&sc.otn_map, otn.borrow().sigInfo.gid, otn.borrow().sigInfo.sid);

    let mut merged_dup: Option<(Rc<RefCell<OptTreeNode>>, bool)> = None;
    if let Some(dup) = &otn_dup {
        sc.counts.dup_count += 1;
        let ri = dup.borrow().ruleIndex;
        otn.borrow_mut().ruleIndex = ri;
        if merge_duplicate_otn(sc, dup, &otn, &new_rtn) {
            return Ok(()); // keep old, trash new (otn freed inside)
        }
        merged_dup = Some((Rc::clone(dup), true));
    } else {
        sc.counts.otn_count += 1;
        sc.counts.rule_count += 1;
    }

    if otn.borrow().soid.is_some() {
        otn.borrow_mut().sigInfo.builtin = false;
        if otn_dup.is_none() {
            sc.counts.so_rule_count += 1;
        }
    } else if is_builtin(sc, otn.borrow().sigInfo.gid) {
        if otn.borrow().num_detection_opts != 0 {
            let (g, s) = {
                let b = otn.borrow();
                (b.sigInfo.gid, b.sigInfo.sid)
            };
            sc.parse_error(
                "%u:%u builtin rules do not support detection options",
                &[Arg::U(u64::from(g)), Arg::U(u64::from(s))],
            );
        }
        otn.borrow_mut().sigInfo.builtin = true;
        if otn_dup.is_none() {
            sc.counts.builtin_rule_count += 1;
        }
    } else {
        if otn.borrow().num_detection_opts == 0 {
            let (g, s) = {
                let b = otn.borrow();
                (b.sigInfo.gid, b.sigInfo.sid)
            };
            sc.parse_warning(
                "%u:%u does not have any detection options",
                &[Arg::U(u64::from(g)), Arg::U(u64::from(s))],
            );
        }
        otn.borrow_mut().sigInfo.builtin = false;
        if otn_dup.is_none() {
            sc.counts.detect_rule_count += 1;
        }
    }

    if otn_dup.is_none() {
        let (g, s) = {
            let b = otn.borrow();
            (b.sigInfo.gid, b.sigInfo.sid)
        };
        otn.borrow_mut().ruleIndex = parser_get_rule_index(sc, g, s) as u32;
    }

    if otn.borrow().sigInfo.message.is_empty() {
        otn.borrow_mut().sigInfo.message = "\"no msg in rule\"".to_string();
    }

    if otn.borrow().sigInfo.file_id == 0 && !sc.buffer_setters.is_empty() {
        let v = sc.buffer_setters.clone();
        otn.borrow_mut().buffer_setters = v;
    }

    {
        let mut ob = otn.borrow_mut();
        let fpl = add_opt_func_to_list(None, &mut ob);
        fpl.borrow_mut().opt_type = OptionType::LeafNode;
    }

    if is_service_protocol(otn.borrow().snort_protocol_id) {
        let service = sc.proto_ref.get_name(otn.borrow().snort_protocol_id).to_string();
        let mut br = ServiceBridge {
            service_extension: &sc.service_extension,
            buffer_map: &mut sc.buffer_map,
            proto_ref: &mut sc.proto_ref,
        };
        let mut ob = otn.borrow_mut();
        add_service_to_otn(&mut sc.log, &mut br, &mut ob, &service);
    }

    if otn.borrow().sigInfo.services.is_empty() && sc.action_file_id {
        let mut br = ServiceBridge {
            service_extension: &sc.service_extension,
            buffer_map: &mut sc.buffer_map,
            proto_ref: &mut sc.proto_ref,
        };
        let mut ob = otn.borrow_mut();
        add_service_to_otn(&mut sc.log, &mut br, &mut ob, "file_id");
    }

    {
        let opts = collect_ips_opts(&otn);
        let mut br = ServiceBridge {
            service_extension: &sc.service_extension,
            buffer_map: &mut sc.buffer_map,
            proto_ref: &mut sc.proto_ref,
        };
        let mut ob = otn.borrow_mut();
        validate_services(&mut sc.log, &mut br, &mut ob, &opts);
    }
    // C: OtnLookupAdd emits the duplicate ParseError itself on HASH_INTABLE
    // and (HASH_INTABLE branch in close) continues the parse; no early out.
    let otn_inserted = otn_lookup_add(&mut sc.log, &mut sc.otn_map, &otn);
    // Interim literal-content leg: persist the per-rule staging table under
    // the rule's (gid, sid) identity for the matcher (the staging table is
    // cleared at the next rule open, so it cannot serve match time). Only on
    // an actual insert: a kept-old duplicate already carries its own entry,
    // and a failed insert never reaches the matcher.
    if otn_inserted && !sc.literal_contents.is_empty() {
        let key = {
            let b = otn.borrow();
            (b.sigInfo.gid, b.sigInfo.sid)
        };
        sc.literal_contents_by_rule.insert(key, sc.literal_contents.clone());
    }

    if sc.s_capture {
        sc.s_body.push_str(" )");
        otn.borrow_mut().sigInfo.body = Some(sc.s_body.clone());
    }

    for i in 0..OptTreeNode::SECT_DIR__MAX {
        if otn.borrow().sections[i] == section_to_flag(PduSection::PsHeaderBody) {
            otn.borrow_mut().sections[i] =
                section_to_flag(PduSection::PsHeader) | section_to_flag(PduSection::PsBody);
        }
    }

    if (otn.borrow().to_server_err() && otn.borrow().to_server())
        || (otn.borrow().to_client_err() && otn.borrow().to_client())
        || (otn.borrow().to_server_err() && otn.borrow().to_client_err())
    {
        sc.parse_error(
            "Rule cannot examine both HTTP message body and HTTP trailers, unless it is request trailer with response body",
            &[],
        );
    }
    let _ = merged_dup;
    Ok(())
}

fn collect_ips_opts(otn: &OtnHandle) -> Vec<(String, CursorActionType)> {
    let mut out = Vec::new();
    let mut cur: Option<Rc<RefCell<OptFpList>>> = otn.borrow().opt_func.clone();
    while let Some(f) = cur {
        let fb = f.borrow();
        if let Some(io) = &fb.ips_opt {
            out.push((io.borrow().get_name().to_string(), io.borrow().get_cursor_type()));
        }
        cur = fb.next.clone();
    }
    out
}

/// FreeRuleTreeNode (parser.cc): assert(rtn && otnRefCount == 0); frees
/// sip/dip, rule_func chain, header.
pub fn free_rule_tree_node_impl(sc: &mut RuleCoreState, rtn: &mut RuleTreeNode) {
    debug_assert!(rtn.otnRefCount == 0);
    let _ = sc;
    rtn.rule_func.clear();
    rtn.header = None;
    rtn.sip = None;
    rtn.dip = None;
}

impl RuleCoreState {
    fn free_rule_tree_node(&mut self, rtn: &mut RuleTreeNode) {
        free_rule_tree_node_impl(self, rtn);
    }
}

// ----------------------------------------------------------------------
// parser.cc RTN lifecycle (Otn proto nodes + XHash rtn cache)
// ----------------------------------------------------------------------

pub fn add_rtn_to_otn(sc: &mut RuleCoreState, otn: &OtnHandle, rtn: &RtnHandle, policy_id: PolicyIdSlot) -> i32 {
    if otn.borrow().proto_node_num <= policy_id {
        let num = (policy_id + 1) as usize;
        otn.borrow_mut().proto_nodes.resize(num, None);
        otn.borrow_mut().proto_node_num = policy_id + 1;
    }
    let curr = otn.borrow().proto_nodes[policy_id as usize].clone();
    if let Some(c) = curr {
        let remove = c.borrow().otnRefCount == 1;
        let r = delete_rtn_from_otn(sc, otn, policy_id, remove);
        if let Some(r) = r {
            destroy_rule_tree_node(sc, &r);
        }
    }
    otn.borrow_mut().proto_nodes[policy_id as usize] = Some(Rc::clone(rtn));
    rtn.borrow_mut().otnRefCount += 1;

    if sc.rtn_hash_table.is_none() {
        sc.rtn_hash_table = Some(RuleTreeCache::new());
    }
    sc.rtn_hash_table.as_mut().unwrap().insert(rtn, policy_id);
    0
}

fn add_rtn_to_otn_so(sc: &mut RuleCoreState, otn: &OtnHandle, rtn: &RtnHandle, policy_id: PolicyIdSlot, so_rtn: &RtnHandle) -> i32 {
    let _ = so_rtn;
    add_rtn_to_otn(sc, otn, rtn, policy_id)
}

fn transfer_rtn_of(sc: &mut RuleCoreState, from: &RuleTreeNode) -> RtnHandle {
    transfer_rtn(sc, from)
}

pub fn delete_rtn_from_otn(
    sc: &mut RuleCoreState,
    otn: &OtnHandle,
    policy_id: PolicyIdSlot,
    remove: bool,
) -> Option<RtnHandle> {
    if !otn.borrow().proto_nodes.is_empty() && otn.borrow().proto_node_num > policy_id {
        let rtn = get_rtn_from_otn(otn, policy_id);
        otn.borrow_mut().proto_nodes[policy_id as usize] = None;
        if let Some(r) = &rtn {
            r.borrow_mut().otnRefCount -= 1;
            if remove {
                let key_r: &RtnHandle = r;
                sc.rtn_hash_table.as_mut().unwrap().release_node(key_r, policy_id);
            }
        }
        return rtn;
    }
    None
}

pub fn find_rtn(sc: &RuleCoreState, rtn: &RtnHandle, id: PolicyIdSlot) -> Option<RtnHandle> {
    match &sc.rtn_hash_table {
        Some(t) => t.get_user_data(sc, rtn, id),
        None => None,
    }
}

pub fn destroy_rule_tree_node(sc: &mut RuleCoreState, rtn: &RtnHandle) {
    let b = rtn.borrow();
    debug_assert!(!b.rule_func.is_empty() || true); // C: assert(rtn)
    if b.otnRefCount != 0 {
        return;
    }
    drop(b);
    let mut m = rtn.borrow_mut();
    free_rule_tree_node_impl(sc, &mut m);
}

pub fn free_rule_tree_nodes(sc: &mut RuleCoreState) {
    for otn in sc.otn_map.entries_snapshot() {
        let n = otn.borrow().proto_node_num;
        for pid in 0..n {
            let rtn = get_rtn_from_otn(&otn, pid);
            let rtn = match rtn {
                None => continue,
                Some(r) => r,
            };
            rtn.borrow_mut().otnRefCount -= 1;
            destroy_rule_tree_node(sc, &rtn);
            otn.borrow_mut().proto_nodes[pid as usize] = None;
        }
    }
}

pub fn reduce_rtns(sc: &mut RuleCoreState) {
    for otn in sc.otn_map.entries_snapshot() {
        let n = otn.borrow().proto_node_num;
        for pid in 0..n {
            let act_rtn = get_rtn_from_otn(&otn, pid);
            let act_rtn = match act_rtn {
                None => continue,
                Some(r) => r,
            };
            let ext_rtn = find_rtn(sc, &act_rtn, pid);
            if let Some(ext) = ext_rtn
                && !Rc::ptr_eq(&ext, &act_rtn) {
                    add_rtn_to_otn(sc, &otn, &ext, pid);
                    sc.counts.head_count -= 1;
                }
        }
    }
    for otn in sc.otn_map.entries_snapshot() {
        if otn.borrow().service_only() {
            continue;
        }
        let n = otn.borrow().proto_node_num;
        let ob = otn.borrow();
        for pid in 0..n {
            let rtn = get_rtn_from_otn(&otn, pid);
            let rtn = match rtn {
                None => continue,
                Some(r) => r,
            };
            if parse_rule_finish_ports(sc, &rtn, &ob) != 0 {
                sc.parse_error(
                    "%u:%u rule failed to finish a port list.",
                    &[Arg::U(u64::from(ob.sigInfo.gid)), Arg::U(u64::from(ob.sigInfo.sid))],
                );
            }
        }
    }
}

// ----------------------------------------------------------------------
// parse_rule_process_rtn
// ----------------------------------------------------------------------

pub fn parse_rule_process_rtn(sc: &mut RuleCoreState, rtn: &mut RuleTreeNode) {
    if rtn.sip.as_ref().map(sfvar_is_any).unwrap_or(false) {
        rtn.flags |= RuleTreeNode::ANY_SRC_IP;
    } else {
        rtn.flags &= !RuleTreeNode::ANY_SRC_IP;
    }
    if rtn.dip.as_ref().map(sfvar_is_any).unwrap_or(false) {
        rtn.flags |= RuleTreeNode::ANY_DST_IP;
    } else {
        rtn.flags &= !RuleTreeNode::ANY_DST_IP;
    }
    let token_s: String = rtn.sip.as_ref().and_then(|v| v.name.clone()).unwrap_or_default();
    let token_d: String = rtn.dip.as_ref().and_then(|v| v.name.clone()).unwrap_or_default();
    let sipc = rtn.sip.clone();
    let dipc = rtn.dip.clone();
    validate_ip_list(sc, sipc.as_ref(), &token_s);
    validate_ip_list(sc, dipc.as_ref(), &token_d);

    if rtn.src_portobject.as_ref().map(|p| p.borrow().has_any() != 0).unwrap_or(false) {
        rtn.flags |= RuleTreeNode::ANY_SRC_PORT;
    } else {
        rtn.flags &= !RuleTreeNode::ANY_SRC_PORT;
    }
    if rtn.dst_portobject.as_ref().map(|p| p.borrow().has_any() != 0).unwrap_or(false) {
        rtn.flags |= RuleTreeNode::ANY_DST_PORT;
    } else {
        rtn.flags &= !RuleTreeNode::ANY_DST_PORT;
    }

    sc.counts.head_count += 1;
    setup_rtn_func_list(rtn);
}

// ----------------------------------------------------------------------
// parse_rule_finish_ports (verbatim statement order; svc default arm sets
// ANY flags BEFORE the both++ test; the per-proto any++ bumps are GLOBAL
// counters while the both++ uses the prc POINTER arm)
// ----------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrcSel {
    Ip,
    Icmp,
    Tcp,
    Udp,
    Svc,
}

pub fn parse_rule_finish_ports(sc: &mut RuleCoreState, rtn: &RtnHandle, otn: &OptTreeNode) -> i32 {
    let port_tables = Rc::clone(&sc.port_tables);
    let fp_limit = sc.fast_pattern_config.get_bleed_over_port_limit() as i32;
    let fp_single = sc.fast_pattern_config.get_single_rule_group();
    let fp_warn = sc.fast_pattern_config.get_bleed_over_warnings();

    let mut large_port_group = 0i32;
    let orig_flags = rtn.borrow().flags;

    let prc = match otn.snort_protocol_id {
        SNORT_PROTO_IP => PrcSel::Ip,
        SNORT_PROTO_ICMP => PrcSel::Icmp,
        SNORT_PROTO_TCP => PrcSel::Tcp,
        SNORT_PROTO_UDP => PrcSel::Udp,
        _ => PrcSel::Svc,
    };
    match otn.snort_protocol_id {
        SNORT_PROTO_IP => {}
        SNORT_PROTO_ICMP => {}
        SNORT_PROTO_TCP => {}
        SNORT_PROTO_UDP => {}
        _ => {
            rtn.borrow_mut().flags |= RuleTreeNode::ANY_SRC_PORT | RuleTreeNode::ANY_DST_PORT;
        }
    }

    let non_any = !rtn.borrow().any_src_port() && !rtn.borrow().any_dst_port();
    match prc {
        PrcSel::Ip => sc.counts.ip_cnt.both += non_any as u32,
        PrcSel::Icmp => sc.counts.icmp_cnt.both += non_any as u32,
        PrcSel::Tcp => sc.counts.tcp_cnt.both += non_any as u32,
        PrcSel::Udp => sc.counts.udp_cnt.both += non_any as u32,
        PrcSel::Svc => sc.counts.svc_cnt.both += non_any as u32,
    }

    let src_cnt = if rtn.borrow().any_src_port() {
        65535
    } else {
        rtn.borrow().src_portobject.as_ref().map(|p| p.borrow().port_count()).unwrap_or(-1)
    };
    let dst_cnt = if rtn.borrow().any_dst_port() {
        65535
    } else {
        rtn.borrow().dst_portobject.as_ref().map(|p| p.borrow().port_count()).unwrap_or(-1)
    };

    if !fp_single && !rtn.borrow().any_any_port() {
        if src_cnt >= fp_limit {
            large_port_group += 1;
        }
        if dst_cnt >= fp_limit {
            large_port_group += 1;
        }
        if large_port_group == 2 && fp_warn {
            let maxn = if src_cnt > dst_cnt { src_cnt } else { dst_cnt };
            sc.log_message_stdout(
                "***Bleedover Port Limit(%d) Exceeded for rule %u:%u (%d)ports: ",
                &[
                    Arg::I(i64::from(fp_limit)),
                    Arg::U(u64::from(otn.sigInfo.gid)),
                    Arg::U(u64::from(otn.sigInfo.sid)),
                    Arg::I(maxn as i64),
                ],
            );
            // fflush(stdout); fflush(stderr); PortObjectPrintPortsRaw...
            let (sp, dp) = {
                let rb = rtn.borrow();
                (rb.src_portobject.clone(), rb.dst_portobject.clone())
            };
            if let Some(sp) = sp {
                let s = sp.borrow().print_ports_raw();
                sc.log_message_stdout("%s", &[Arg::S(Some(s.into()))]);
            }
            sc.log_message_stdout(" -> ", &[]);
            if let Some(dp) = dp {
                let s = dp.borrow().print_ports_raw();
                sc.log_message_stdout("%s", &[Arg::S(Some(s.into()))]);
            }
            sc.log_message_stdout(" adding to any-any group\n", &[]);
        }
    }

    if rtn.borrow().any_any_port() || large_port_group == 2 || fp_single {
        if otn.snort_protocol_id == SNORT_PROTO_IP {
            port_tables.borrow().icmp.any.borrow_mut().add_rule(otn.ruleIndex as i32);
            sc.counts.icmp_cnt.any += 1;
            port_tables.borrow().tcp.any.borrow_mut().add_rule(otn.ruleIndex as i32);
            sc.counts.tcp_cnt.any += 1;
            port_tables.borrow().udp.any.borrow_mut().add_rule(otn.ruleIndex as i32);
            sc.counts.udp_cnt.any += 1;
        }
        let aa = match prc {
            PrcSel::Ip => Rc::clone(&port_tables.borrow().ip.any),
            PrcSel::Icmp => Rc::clone(&port_tables.borrow().icmp.any),
            PrcSel::Tcp => Rc::clone(&port_tables.borrow().tcp.any),
            PrcSel::Udp => Rc::clone(&port_tables.borrow().udp.any),
            PrcSel::Svc => Rc::clone(&port_tables.borrow().svc_any),
        };
        aa.borrow_mut().add_rule(otn.ruleIndex as i32);

        match prc {
            PrcSel::Ip => sc.counts.ip_cnt.any += 1,
            PrcSel::Icmp => sc.counts.icmp_cnt.any += 1,
            PrcSel::Tcp => sc.counts.tcp_cnt.any += 1,
            PrcSel::Udp => sc.counts.udp_cnt.any += 1,
            PrcSel::Svc => sc.counts.svc_cnt.any += 1,
        }
        rtn.borrow_mut().flags = orig_flags;
        return 0;
    }

    let mut both_dirs = false;

    if dst_cnt < fp_limit && dst_cnt <= src_cnt {
        match prc {
            PrcSel::Ip => sc.counts.ip_cnt.dst += 1,
            PrcSel::Icmp => sc.counts.icmp_cnt.dst += 1,
            PrcSel::Tcp => sc.counts.tcp_cnt.dst += 1,
            PrcSel::Udp => sc.counts.udp_cnt.dst += 1,
            PrcSel::Svc => sc.counts.svc_cnt.dst += 1,
        }
        let dstpo = rtn.borrow().dst_portobject.clone().unwrap();
        let pox = find_or_add_input(&port_tables, prc, Tbl::Dst, &dstpo);
        pox.borrow_mut().add_rule(otn.ruleIndex as i32);
        if rtn.borrow().flags & RuleTreeNode::BIDIRECTIONAL != 0 {
            let pox2 = find_or_add_input(&port_tables, prc, Tbl::Src, &dstpo);
            pox2.borrow_mut().add_rule(otn.ruleIndex as i32);
            both_dirs = true;
        }
    }

    if src_cnt < fp_limit && src_cnt < dst_cnt {
        match prc {
            PrcSel::Ip => sc.counts.ip_cnt.src += 1,
            PrcSel::Icmp => sc.counts.icmp_cnt.src += 1,
            PrcSel::Tcp => sc.counts.tcp_cnt.src += 1,
            PrcSel::Udp => sc.counts.udp_cnt.src += 1,
            PrcSel::Svc => sc.counts.svc_cnt.src += 1,
        }
        let srcpo = rtn.borrow().src_portobject.clone().unwrap();
        let pox = find_or_add_input(&port_tables, prc, Tbl::Src, &srcpo);
        pox.borrow_mut().add_rule(otn.ruleIndex as i32);
        if !both_dirs && rtn.borrow().flags & RuleTreeNode::BIDIRECTIONAL != 0 {
            let pox2 = find_or_add_input(&port_tables, prc, Tbl::Dst, &srcpo);
            pox2.borrow_mut().add_rule(otn.ruleIndex as i32);
        }
    }
    0
}

/// Which spine table (PortTableFindInputPortObjectPorts target).
#[derive(Clone, Copy)]
enum Tbl {
    Src,
    Dst,
}

/// C pair PortTableFindInputPortObjectPorts/PortTableAddObject: CONTENT hit
/// returns the table entry (identity), miss dup-ports (name null -> "dup")
/// and adds to the same spine table.
fn find_or_add_input(
    port_tables: &Rc<RefCell<RulePortTables>>,
    prc: PrcSel,
    tbl: Tbl,
    po: &PoHandle,
) -> PoHandle {
    let found = {
        let ptb = port_tables.borrow();
        match (prc, tbl) {
            (PrcSel::Ip, Tbl::Src) => ptb.ip.src.find_input(&po.borrow()),
            (PrcSel::Ip, Tbl::Dst) => ptb.ip.dst.find_input(&po.borrow()),
            (PrcSel::Icmp, Tbl::Src) => ptb.icmp.src.find_input(&po.borrow()),
            (PrcSel::Icmp, Tbl::Dst) => ptb.icmp.dst.find_input(&po.borrow()),
            (PrcSel::Tcp, Tbl::Src) => ptb.tcp.src.find_input(&po.borrow()),
            (PrcSel::Tcp, Tbl::Dst) => ptb.tcp.dst.find_input(&po.borrow()),
            (PrcSel::Udp, Tbl::Src) => ptb.udp.src.find_input(&po.borrow()),
            (PrcSel::Udp, Tbl::Dst) => ptb.udp.dst.find_input(&po.borrow()),
            (PrcSel::Svc, _) => unreachable!(), // C svc arm: null tables; any-any early return hits first
        }
    };
    if let Some(h) = found {
        return h;
    }
    // PortObjectDupPorts (name null -> "dup"), then PortTableAddObject.
    let dup = Rc::new(RefCell::new(po.borrow().dup_ports()));
    {
        let mut ptbm = port_tables.borrow_mut();
        match (prc, tbl) {
            (PrcSel::Ip, Tbl::Src) => ptbm.ip.src.add_object(Rc::clone(&dup)),
            (PrcSel::Ip, Tbl::Dst) => ptbm.ip.dst.add_object(Rc::clone(&dup)),
            (PrcSel::Icmp, Tbl::Src) => ptbm.icmp.src.add_object(Rc::clone(&dup)),
            (PrcSel::Icmp, Tbl::Dst) => ptbm.icmp.dst.add_object(Rc::clone(&dup)),
            (PrcSel::Tcp, Tbl::Src) => ptbm.tcp.src.add_object(Rc::clone(&dup)),
            (PrcSel::Tcp, Tbl::Dst) => ptbm.tcp.dst.add_object(Rc::clone(&dup)),
            (PrcSel::Udp, Tbl::Src) => ptbm.udp.src.add_object(Rc::clone(&dup)),
            (PrcSel::Udp, Tbl::Dst) => ptbm.udp.dst.add_object(Rc::clone(&dup)),
            (PrcSel::Svc, _) => unreachable!(),
        };
    }
    dup
}

/// Phase 2 unit 4 — the ParseRules driver loop. Ground twin: parser.cc
/// :443-511 `void ParseRules(SnortConfig* sc)`, invoked from
/// snort_config.cc :347 (`ParseRules(this)` inside `SnortConfig::setup`).
///
/// WHAT LANDS (the driver + the enable_builtin_rules + `-R` legs):
/// the per-policy loop over RuleCoreState.policies, the strict-reduction
/// seat (set_strict_rtn_reduction, cc :445), the enable_builtin_rules /
/// ModuleManager::load_rules gate (cc :447-453 — FIRST leg, no
/// push_parse_location wrapper; gather+serialize in module_manager.rs,
/// parse via parse_stream with ips_policy default true), the `-R` string
/// leg — push_parse_location("W", "./", "rule args") -> parse_rules_string
/// (the REAL parse_stream, NOT the parse_conf seam) -> pop -> clear — and
/// the per-policy rules_loaded / rules_shared / update_user_policy_id
/// tail (cc :503-510).
///
/// WHAT IS DEFERRED (cited, each a separate surface):
///  - cc :455-461 s_special_rules (file_inspect.rules_file) LANDED
///    (2026-12-19, unit 8): idx-0 leg, parse_rules_string semantics with
///    ips_policy = FALSE (a nested include's seed picks s_special_includer,
///    parse_stream.rs :752-754), no depth bump, clear after. Producer:
///    FileIdModule::end -> parser_append_rules_special (file_module.cc:256-261).
///  - cc :464-471 p->include file leg LANDED (2026-12-19, unit 7):
///    get_config_file resolves the includer seed (absolute -> "A"), push,
///    fs::read, depth-bumped parse_stream, fail -> "unable to open rules
///    file" error.
///  - cc :473-485 p->rules / p->states string legs LANDED (2026-12-19,
///    unit 7): parse_rules_string semantics, no depth bump, locations
///    "ips.rules" / "ips.states" under code "C".
///  - cc :494-501 stdin_rules LANDED (idx 0; reads all of stdin up-front,
///    the parse_stream FSM honours the END word).
///
/// NOTE on enable_builtin_rules (2026-12-19 correction): the earlier
/// claim that ground's enable_builtin_rules is "lua-gated and false on
/// this build" was FALSIFIED by the ground oracle — `snort -c` with
/// `ips = { enable_builtin_rules = true }` loads 672 builtin rules
/// (module_manager.cc:1278-1305 walks registered modules' RuleMap
/// tables; the Lua VM is only in config_conf, NOT in load_rules). The
/// gate now lands; the Rust-side count is 5 (output gid 2 + arp_spoof
/// gid 112) because only those two modules' RuleMap tables are
/// registered in builtin_rule_tables() — ground's 672 come from ~30
/// registered modules whose tables are not yet ported (deviation,
/// recorded in module_manager.rs).
///
/// CONTEXT OWNERSHIP (the plumbing split the port documents): C reaches
/// RuleCoreState / ParseConf / VarContext / LogEngine through file-scope
/// statics inside ParseRules; the Rust port threads them. The driver owns
/// ParseConf + VarContext + LogEngine + StreamCtx for the call (the C
/// statics are process-wide, but the parse is single-threaded and the
/// caller drains the log). VarContext borrows the CURRENT policy's vartables
/// and is rebuilt per policy slot, matching parse_stream.rs :732 (the
/// include-channel construction).
pub fn parse_rules_driver(
    sc: &mut RuleCoreState,
    conf: &crate::parser::parse_conf::SnortConfig,
    conf_files: &crate::parser::config_file::ConfFiles,
) -> Result<(), Fatal> {
    use crate::parser::parse_conf::ParseConf;
    use crate::parser::parse_stream::{parse_stream, StreamCtx};
    use crate::parser::vars::VarContext;

    // cc :445 set_strict_rtn_reduction(sc->enable_strict_reduction). The
    // enable flag lives on the real SnortConfig (snort_configp.rs :413),
    // NOT on the parse_conf SnortConfig face; the caller threads it. Until
    // the real config is threaded, default false (h :248 `bool = false`).
    sc.set_strict_rtn_reduction(false);

    // policy.cc :200-205 the PolicyMap ctor ALWAYS seeds empty_ips_policy
    // (`empty_ips_policy = new IpsPolicy(ips_policy.size()); push_back`),
    // so ParseRules' loop always runs over >= 1 slot. The Rust RuleCoreState
    // starts with empty `policies` (parse_rule.rs :214 `policies: Vec::new()`),
    // so seed the slot here to mirror the ground invariant — otherwise the
    // `-R` aux leg (idx 0) would never run.
    if sc.policies.is_empty() {
        sc.policies.push(crate::main::policy::IpsPolicy::new(0));
        sc.ips_policy_slot = 0;
    }

    let n = sc.ips_policy_count();
    for idx in 0..n {
        sc.set_ips_policy(idx);

        // cc :447-453 the enable_builtin_rules / ModuleManager::load_rules
        // gate — the FIRST leg in the per-policy loop, with NO
        // push_parse_location wrapper. Ground: `if ( p->enable_builtin_rules )
        // ModuleManager::load_rules(sc);`.
        //
        // The gather+serialize frame lives in module_manager::load_rules()
        // (ground module_manager.cc:1278-1305): it walks the registered
        // modules' RuleMap tables in comp_gids order (gid asc, name tiebreak)
        // and returns one serialized alert-rule string per row (the walk gate
        // is `while (r->msg)`, cc:1293 — NOT sid). The parse leg — ground's
        // `parse_rules_string(sc, rule.c_str())` with ips_policy defaulting
        // true (parse_conf.h:42) — runs here via parse_stream, the same sink
        // as the -R aux leg below. ParseConf.ips_policy is left at its true
        // default (parse_conf.rs:125), matching ground; the builtin rules are
        // literal so no var expansion happens (vctx built, then dropped).
        if sc.policies[idx].enable_builtin_rules {
            let mut pc = ParseConf::new(); // ips_policy defaults true (parse_conf.h:42)
            let mut sctx = StreamCtx::default();
            let data = crate::managers::module_manager::ModuleManager::load_rules()
                .join("")
                .into_bytes();
            // Builtin rules are literal (no $VARS), so no VarContext is
            // needed; parse_stream reads the policy vartables through sc.
            //
            // Register the five meta-option keywords so make_rule's
            // `gid:N; sid:N; msg:"..."; rev:1; priority:3;` options reach
            // sigInfo. Ground reaches them through the registered per-keyword
            // plugin modules (ips_options.cc:149+ loads ips_sid/ips_gid/
            // ips_msg/ips_rev/ips_priority; option_end -> ctor ->
            // IpsOption::set_* writes otn->sigInfo.*, ips_manager.cc:301-303).
            // The Rust port has no plugin-module face for these, so the
            // registration list is the seam: opt_keywords gates the capture
            // in parse_rule_opt_set, and parse_rule_opt_end applies it. The
            // list starts empty (harness registers only "content", so the
            // locked vectors.txt transcript is untouched); this leg appends
            // the meta keys for the duration of the builtin parse and
            // restores the prior list after (parse_rule.rs meta_capture doc).
            let saved_keywords = std::mem::take(&mut sc.opt_keywords);
            for k in ["sid", "gid", "msg", "rev", "priority"] {
                sc.opt_keywords.push(k.to_string());
            }
            let res = parse_stream(sc, &mut pc, conf, conf_files, &data, &mut sctx);
            sc.opt_keywords = saved_keywords;
            res?;
        }

        // cc :455-461 the s_special_rules leg (idx 0 only):
        //     if (!idx and !s_special_rules.empty())
        //     {
        //         push_parse_location("W", "./", "file_inspect.rules_file");
        //         parse_rules_string(sc, s_special_rules.c_str(), false);
        //         pop_parse_location();
        //         s_special_rules.clear();
        //     }
        // The producer is FileIdModule::end -> parser_append_rules_special
        // (file_module.cc:256-261; the Rust twin is
        // parse_rule.rs parser_append_rules_special, fed through
        // file_module.rs FileIdModule::end). The special string is an
        // `include <path>` magic-file line (file_module.cc:247-251), so
        // parse_rules_string runs with ips_policy = FALSE: a nested
        // include's seed selection inside parse_stream then picks
        // s_special_includer (parse_stream.rs :752-754) instead of the
        // policy includer — which is exactly why
        // parser_append_rules_special stores the includer alongside the
        // string. NOT lua-gated: pure rule parsing (the LuaJIT law gates
        // the VM / config layer, never the rules parse; same class as the
        // -R aux and stdin legs). No rules_file_depth bump (ground
        // parse_rules_string does not touch depth, parse_conf.cc:332-339).
        if idx == 0 && !sc.s_special_rules.is_empty() {
            let mut pc = ParseConf::new();
            pc.set_ips_policy(false); // cc :458 parse_rules_string(..., false)
            let mut sctx = StreamCtx::default();
            let data = sc.s_special_rules.clone().into_bytes();
            pc.push_parse_location(
                Some("W"),
                Some("./"),
                Some("file_inspect.rules_file"),
                1,
                conf,
                &mut sc.log,
            );
            parse_stream(sc, &mut pc, conf, conf_files, &data, &mut sctx)?;
            pc.pop_parse_location(conf, &mut sc.log);
            sc.s_special_rules.clear(); // cc :460
        }

        // cc :463-471 the p->include leg: parse the local.rules file the
        // config points at (the sample snort.lua's
        // `include = '/usr/local/etc/rules/local.rules'`).
        //     std::string path = p->includer;
        //     const char* file = p->include.c_str();
        //     const char* code = get_config_file(file, path);
        //     push_parse_location(code, path.c_str(), file);
        //     parse_rules_file(sc, path.c_str());
        //     pop_parse_location();
        // get_config_file MUTATES `path` (the includer seed) to the
        // resolved location (parse_conf.cc:170-198 — absolute -> file =
        // arg, code "A"; else the I/F/C/W cascade), and parse_rules_file
        // parses the MUTATED path. Ground does NOT early-return on a
        // nullptr code: push_parse_location only guards `path`
        // (parse_conf.cc:97-109, null code renders "?" under
        // show_file_codes), and parse_rules_file then emits
        // "can't open <file>" from the failed stream. The driver keeps
        // that contract: push always, resolve, and on a failed read
        // emit the ground parse_rules_file error (parse_conf.cc:323
        // "unable to open rules file '%s': %s") and skip the stream.
        // rules_file_depth bumps around parse_stream exactly like ground
        // parse_rules_file (parse_conf.cc:326-328).
        if !sc.policies[idx].include.is_empty() {
            let mut pc = ParseConf::new(); // ips_policy defaults true (parse_conf.h:42)
            let mut sctx = StreamCtx::default();
            let include = sc.policies[idx].include.clone();
            let mut path: Vec<u8> = sc.policies[idx].includer.clone().into_bytes();
            let code = pc.get_config_file(&include, &mut path, conf, conf_files);
            let path_str = String::from_utf8_lossy(&path).into_owned();
            pc.push_parse_location(code, Some(&path_str), Some(&include), 1, conf, &mut sc.log);
            match std::fs::read(path_str.as_str()) {
                Err(_e) => {
                    // Ground parse_rules_file (parse_conf.cc:321-324):
                    // ParseError("unable to open rules file '%s': %s",
                    // fname, get_error(errno)). errno for a missing
                    // file is ENOENT(2); get_error(2) is the glibc
                    // strerror text the text_log/streams milestones
                    // carry (the race path after get_config_file's
                    // stat passed is modelled by the same text).
                    sc.parse_error(
                        "unable to open rules file '%s': %s",
                        &[
                            Arg::S(Some(path_str.clone().into())),
                            Arg::S(Some(crate::utils::util::get_error(2).into())),
                        ],
                    );
                }
                Ok(data) => {
                    pc.bump_rules_file_depth(1); // parse_conf.cc:326
                    pc.stream_reads += 1;
                    parse_stream(sc, &mut pc, conf, conf_files, &data, &mut sctx)?;
                    pc.bump_rules_file_depth(-1); // parse_conf.cc:328
                }
            }
            pc.pop_parse_location(conf, &mut sc.log); // parse_conf.cc:470
        }

        // cc :473-478 the p->rules leg: inline rules supplied as a config
        // string. parse_rules_string does NOT bump rules_file_depth
        // (parse_conf.cc:332-339; parse_conf.h:42 s_ips_policy defaults
        // true, so the seed selection inside parse_stream picks the
        // policy includer at depth 0).
        if !sc.policies[idx].rules.is_empty() {
            let mut pc = ParseConf::new();
            let mut sctx = StreamCtx::default();
            let rules = sc.policies[idx].rules.clone();
            let includer = sc.policies[idx].includer.clone();
            pc.push_parse_location(
                Some("C"),
                Some(&includer),
                Some("ips.rules"),
                1,
                conf,
                &mut sc.log,
            );
            parse_stream(
                sc,
                &mut pc,
                conf,
                conf_files,
                rules.as_bytes(),
                &mut sctx,
            )?;
            pc.pop_parse_location(conf, &mut sc.log);
        }

        // cc :480-485 the p->states leg: inline rule states. Same shape
        // as p->rules; the location file is "ips.states".
        if !sc.policies[idx].states.is_empty() {
            let mut pc = ParseConf::new();
            let mut sctx = StreamCtx::default();
            let states = sc.policies[idx].states.clone();
            let includer = sc.policies[idx].includer.clone();
            pc.push_parse_location(
                Some("C"),
                Some(&includer),
                Some("ips.states"),
                1,
                conf,
                &mut sc.log,
            );
            parse_stream(
                sc,
                &mut pc,
                conf,
                conf_files,
                states.as_bytes(),
                &mut sctx,
            )?;
            pc.pop_parse_location(conf, &mut sc.log);
        }

        // cc :487-492 the `-R` aux-rules leg (idx 0 only).
        if idx == 0 && !sc.s_aux_rules.is_empty() {
            let mut pc = ParseConf::new();
            pc.set_ips_policy(false); // cc :489 parse_rules_string(..., false)
            let mut sctx = StreamCtx::default();
            let data = sc.s_aux_rules.clone().into_bytes();
            {
                let pol = &mut sc.policies[idx];
                let mut vctx = VarContext::new(&mut pol.ip_vartable, &mut pol.port_var_table);
                let _ = vctx; // the aux string is already literal; no expand here
                pc.push_parse_location(
                    Some("W"),
                    Some("./"),
                    Some("rule args"),
                    1,
                    conf,
                    &mut sc.log,
                );
                // FIX (unit D2, alert-fire rev defect): register the meta
                // keywords the -R leg's rules carry — sid/gid/msg AND
                // rev/priority — so `rev:N` reaches otn.sigInfo.rev through
                // the same seam the builtin leg uses above (the
                // `for k in ["sid","gid","msg","rev","priority"]` list here
                // and `parse_rule.rs` opt_end's "rev" arm). Ground registers
                // every meta keyword unconditionally: ips_rev.cc:103-104
                // (`OPT_TYPE_META, 1, PROTO_BIT__NONE`) + ips_manager.cc:196
                // option_begin, so the rule's real rev is what the fast log
                // prints (alert_fast.cc:353-354 `TextLog_Print("[%u:%u:%u] ",
                // gid, sid, rev)` fed by event.cc:106-108 get_sig_ids). The
                // previous list omitted rev/priority, so `rev` missed
                // opt_keywords, opt_keyword_hit stayed false, meta_capture was
                // never set (opt_set :995-997) and sigInfo.rev stayed 0 — the
                // alert line printed [gid:sid:0] regardless of the rule. The
                // list is restored after the parse so the unit4 invariants
                // (opt_keywords empty / meta_capture drained) hold.
                let saved_keywords = std::mem::take(&mut sc.opt_keywords);
                for k in ["sid", "gid", "msg", "rev", "priority"] {
                    sc.opt_keywords.push(k.to_string());
                }
                // cc :491 parse_rules_string(sc, s_aux_rules) -> the REAL
                // parse_stream over the aux string.
                let res = parse_stream(sc, &mut pc, conf, conf_files, &data, &mut sctx);
                sc.opt_keywords = saved_keywords;
                res?;
                pc.pop_parse_location(conf, &mut sc.log);
            }
            sc.s_aux_rules.clear(); // cc :492
        }

        // cc :494-501 the --stdin-rules leg (idx 0 only):
        //     if ( !idx and sc->stdin_rules )
        //         LogMessage("Reading rules until EOF or a line starting with END\n");
        //         push_parse_location("W", "./", "stdin");
        //         parse_stream(std::cin, sc);
        //         pop_parse_location();
        // The Rust parse_stream takes &[u8], so the whole of stdin is read
        // up-front (equivalent to reading "until EOF or a line starting with
        // END" for the common case; the parse_stream FSM still honours the
        // END word at parse_stream.rs :613). The banner rides the rules-seat
        // log so it lands in the same stdout face as the aux-leg banners.
        if idx == 0 && sc.stdin_rules {
            sc.log_message_stdout(
                "Reading rules until EOF or a line starting with END\n",
                &[],
            );
            let mut data = Vec::new();
            if let Err(e) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut data) {
                sc.parse_warning("unable to read stdin: %s\n", &[Arg::S(Some(e.to_string().into()))]);
            }
            let mut pc = ParseConf::new();
            pc.set_ips_policy(false); // cc :499 parse_stream(std::cin) == non-ips
            let mut sctx = StreamCtx::default();
            {
                let pol = &mut sc.policies[idx];
                let _vctx = VarContext::new(&mut pol.ip_vartable, &mut pol.port_var_table);
                pc.push_parse_location(
                    Some("W"),
                    Some("./"),
                    Some("stdin"),
                    1,
                    conf,
                    &mut sc.log,
                );
                parse_stream(sc, &mut pc, conf, conf_files, &data, &mut sctx)?;
                pc.pop_parse_location(conf, &mut sc.log);
            }
        }

        // cc :503-510 the per-policy count tail.
        let loaded = get_policy_loaded_rule_count(sc);
        let shared = get_policy_shared_rule_count(sc);
        let pol = sc.get_ips_policy_mut();
        pol.rules_loaded = loaded as i32;
        pol.rules_shared = shared as i32;
        if loaded > 0 {
            pol.update_user_policy_id(); // cc :509-510
        }
    }
    Ok(())
}

/// ShowPolicyStats — parser.cc:567-628.
///
/// Walks the otn_map to count enabled rtns per policy id, then walks the
/// policy_map to emit a per-policy rule-stats table (loaded/shared/enabled
/// per ips policy, keyed by user_policy_id, filtered to those with a
/// non-empty shell file). Called from ParseRulesFinish (parser.cc:633)
/// BEFORE reduce_rtns (:636).
///
/// Ground: `static void ShowPolicyStats(const SnortConfig* sc)` — the Rust
/// twin takes `&RuleCoreState` (otn_map) + `&PolicyMap` (policy_map) +
/// `&mut LogEngine` (the log face). The otn_map walk mirrors parser.cc:575-588
/// (find_first/find_next → getRtnFromOtn → rtn->enabled() → stats[id]++).
/// The policy_map walk mirrors parser.cc:590-617 (ips_policy_count →
/// get_shell_by_policy → get_file → rules_loaded/rules_shared/rules_enabled
/// → sorted_stats). The output mirrors parser.cc:622-627 (LogLabel +
/// LogMessage header + rows).
pub fn show_policy_stats(
    sc: &RuleCoreState,
    policy_map: &crate::main::policy::PolicyMap,
    log: &mut LogEngine,
) {
    use crate::detection::treenodes::get_rtn_from_otn;
    use crate::log::log_stats::stdout_defaults::log_label;
    use std::collections::HashMap;

    // parser.cc:572-573: if ( !sc->otn_map ) return;
    // Rust: otn_map is always present (RuleCoreState field), so the null
    // check is implicit. But if there are no entries, the stats walk is a
    // no-op and sorted_stats stays empty → early return at :619.

    // parser.cc:575-588: the otn_map walk — count enabled rtns per policy id.
    let mut stats: HashMap<u32, i32> = HashMap::new();
    for otn in sc.otn_map.entries_snapshot() {
        let otn_borrow = otn.borrow();
        if otn_borrow.proto_node_num == 0 {
            continue;
        }
        for id in 0..otn_borrow.proto_node_num {
            let rtn = get_rtn_from_otn(&otn, id);
            if let Some(rtn) = rtn {
                if rtn.borrow().enabled() {
                    *stats.entry(id).or_insert(0) += 1;
                }
            }
        }
    }

    // parser.cc:590-617: the policy_map walk — collect per-policy stats.
    // sorted_stats: Vec<(user_policy_id, PolicyRuleStats)> — ground uses
    // std::multimap<PolicyId, PolicyRuleStats> which sorts by key. The Rust
    // twin collects into a Vec and sorts by user_policy_id (the multimap key).
    struct PolicyRuleStats {
        file: String,
        loaded: i32,
        shared: i32,
        enabled: i32,
    }
    let mut sorted_stats: Vec<(u64, PolicyRuleStats)> = Vec::new();

    for i in 0..policy_map.ips_policy_count() {
        let policy = match policy_map.get_ips_policy(i) {
            Some(p) => p,
            None => continue, // parser.cc:593-594
        };

        // parser.cc:596-603: get_shell_by_policy → get_file → !file or
        // !file[0] → continue. The Rust twin uses get_shell_file_by_policy
        // (policy.rs) which returns None when no shell owns the policy or
        // the file is empty.
        let file = match policy_map.get_shell_file_by_policy(policy.policy_id) {
            Some(f) => f,
            None => continue,
        };

        let rules_loaded = policy.rules_loaded;
        let rules_shared = policy.rules_shared;
        let rules_enabled = stats.get(&policy.policy_id).copied().unwrap_or(0);

        // parser.cc:611: if ( rules_loaded or rules_shared or rules_enabled )
        if rules_loaded != 0 || rules_shared != 0 || rules_enabled != 0 {
            let id = policy.user_policy_id;
            sorted_stats.push((
                id,
                PolicyRuleStats {
                    file: file.to_string(),
                    loaded: rules_loaded,
                    shared: rules_shared,
                    enabled: rules_enabled,
                },
            ));
        }
    }

    // parser.cc:619-620: if ( !sorted_stats.size() ) return;
    if sorted_stats.is_empty() {
        return;
    }

    // parser.cc:622-623: LogLabel + LogMessage header.
    log_label(log, "ips policies rule stats");
    log.log_message_stdout(
        "%16s%8s%8s%8s%8s\n",
        &[
            crate::utils::cfmt::Arg::S(Some("id".into())),
            crate::utils::cfmt::Arg::S(Some("loaded".into())),
            crate::utils::cfmt::Arg::S(Some("shared".into())),
            crate::utils::cfmt::Arg::S(Some("enabled".into())),
            crate::utils::cfmt::Arg::S(Some("file".into())),
        ],
    );

    // parser.cc:625-627: sorted by key (multimap iteration order).
    sorted_stats.sort_by_key(|(id, _)| *id);
    for (id, s) in &sorted_stats {
        log.log_message_stdout(
            "%16u%8d%8d%8d%4s%s\n",
            &[
                crate::utils::cfmt::Arg::U(*id),
                crate::utils::cfmt::Arg::I(s.loaded.into()),
                crate::utils::cfmt::Arg::I(s.shared.into()),
                crate::utils::cfmt::Arg::I(s.enabled.into()),
                crate::utils::cfmt::Arg::S(Some(" ".into())),
                crate::utils::cfmt::Arg::S(Some(s.file.as_str().into())),
            ],
        );
    }
}

#[cfg(test)]
mod parse_rules_driver_tests {
    use super::*;
    use crate::framework::ips_action::{ActionRegistry, IpsActionPriority};
    use crate::main::policy::IpsPolicy;
    use crate::parser::config_file::ConfFiles;
    use crate::parser::parse_conf::SnortConfig;

    /// Phase 2 unit 4 — drive parse_rules_driver over an `-R` aux string
    /// and prove the rule lands: OTN present, policy rules_loaded == 1,
    /// aux string drained. Mirrors tests/rules_parity_test.rs:50-83
    /// construction (the proven cluster template).
    #[test]
    fn aux_rules_string_lands_via_driver() {
        let mut reg = ActionRegistry::default();
        // register via get_interface (the parity-test pattern,
        // rules_parity_test.rs :333-335) — it inserts the action.
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc); // reset counts (probe.cc :813 mirror)
        let mut pol = IpsPolicy::new(0);
        pol.rules_shared = 0;
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        sc.s_aux_rules = "alert tcp any any -> any 80 (msg:\"unit4\"; sid:9000001; rev:1;)".to_string();

        parse_rules_driver(&mut sc, &conf, &cf).expect("driver must not Fatal");

        // WHAT THE DRIVER GUARANTEES (all verified): the aux string was
        // parsed (rule_count bumped), an OTN landed in the map, the
        // per-policy count tail ran, and s_aux_rules drained (cc :492).
        assert_eq!(sc.counts.rule_count, 1, "rule_count must be 1 after parse");
        assert_eq!(sc.otn_map.entries.len(), 1, "one OTN must land in otn_map");
        assert_eq!(sc.policies[0].rules_loaded, 1, "rules_loaded must be 1");
        assert!(sc.s_aux_rules.is_empty(), "s_aux_rules must be cleared");
        // NOTE: sigInfo.sid is NOT asserted. sid/rev/msg application is the
        // ips_options meta layer that this port test-doubles at the
        // IpsManager::option_* seam (parse_rule.rs :29; the real
        // IpsManager::option_set is not ported), so a full-parse rule cannot
        // carry a sid here — the locked parity transcript (rules_parity_test)
        // builds OTNs manually for the same reason and pins stream_reads only.
    }

    /// No aux rules -> driver is a no-op that still runs the count tail
    /// (rules_loaded stays 0, update_user_policy_id NOT called since
    /// loaded == 0). Guards the empty-input path.
    #[test]
    fn empty_aux_rules_is_noop() {
        let mut sc = RuleCoreState::new();
        let mut pol = IpsPolicy::new(0);
        pol.rules_shared = 0;
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("empty driver must not Fatal");
        assert_eq!(sc.policies[0].rules_loaded, 0);
        assert!(sc.s_aux_rules.is_empty());
    }

    /// Phase 2 unit 5 — stdin_rules == false (the default) must NOT read
    /// stdin: the driver is a no-op even though a rule string is sitting on
    /// the aux channel is NOT set here; the point is the gate at parse_rule.rs
    /// `if idx == 0 && sc.stdin_rules` keeps the stdin leg dark. (The
    /// stdin-TRUE path reads process-wide std::io::stdin, which is
    /// racy under `cargo test`, so it is proven by the live oracle diff
    /// instead: ground vs rust --stdin-rules PARITY INTACT.)
    #[test]
    fn stdin_rules_flag_dark_by_default() {
        let mut reg = ActionRegistry::default();
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc);
        let mut pol = IpsPolicy::new(0);
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;
        assert!(!sc.stdin_rules, "stdin_rules must default false");

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        // No stdin read happens (gate is false) -> no rule lands, counts stay 0.
        parse_rules_driver(&mut sc, &conf, &cf).expect("dark-stdin driver must not Fatal");
        assert_eq!(sc.counts.rule_count, 0, "no rule may land when the stdin gate is dark");
        assert!(sc.otn_map.entries.is_empty(), "otn_map must stay empty");
    }

    /// Phase 2 unit 6 — enable_builtin_rules == true drives the
    /// ModuleManager::load_rules leg (ground parser.cc:447-453): the
    /// registry's 5 RuleMap rows (output gid 2 + arp_spoof gid 112) are
    /// serialized and parsed. This ALSO proves parse_stream accepts the
    /// proto-less make_rule output (`alert ( gid:N; sid:N; msg:...; )`)
    /// without a "bad protocol" abort — ground's 672-rule run confirms the
    /// same on the C side.
    #[test]
    fn enable_builtin_rules_loads_via_driver() {
        let mut reg = ActionRegistry::default();
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc);
        let mut pol = IpsPolicy::new(0);
        pol.enable_builtin_rules = true; // the config knob (modules.cc:1411 twin)
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("builtin-rules driver must not Fatal");

        // 5 builtin rules land (1 output + 4 arp_spoof); rules_loaded tracks
        // them through the per-policy count tail (cc:503-507).
        assert_eq!(sc.counts.rule_count, 5, "5 builtin rules must parse");
        assert_eq!(sc.policies[0].rules_loaded, 5, "rules_loaded must be 5");
        assert_eq!(sc.otn_map.entries.len(), 5, "5 OTNs must land in otn_map");
        // Counter split mirrors ground is_builtin (parse_rule.cc:1154-1158):
        // gid_in_use(gid) OR GID_BUILTIN_MIN..=GID_BUILTIN_MAX (40..=999,
        // treenodes.rs:28-29). Gid 112 (arp_spoof) is in range -> 4 builtin;
        // gid 2 (output/tag) is NOT -> it lands as a detect rule instead
        // (builtin_rule_count 4 + detect_rule_count 1 = 5). The Rust
        // gid_in_use witness is always false (parse_rule.rs :399), matching
        // the harness probe's stub (stubs.cc:292); ground's real gid_in_use
        // only returns true for gids a registered ModuleManager module
        // carries (module_manager.cc:1158-1161), which the spine never
        // feeds (deviation recorded).
        assert_eq!(sc.counts.builtin_rule_count, 4, "gid 112 rules are builtin (40..=999)");
        assert_eq!(sc.counts.detect_rule_count, 1, "gid 2 output rule is a detect rule");
        // The five make_rule rows must carry their meta onto sigInfo (the
        // registration-gated capture seam, parse_rule.rs meta_capture doc).
        let snaps = sc.otn_map.entries_snapshot();
        assert_eq!(snaps[0].borrow().sigInfo.gid, 2, "output rule gid");
        assert_eq!(snaps[0].borrow().sigInfo.sid, 1, "output rule sid");
        assert_eq!(snaps[0].borrow().sigInfo.rev, 1, "output rule rev");
        assert_eq!(snaps[0].borrow().sigInfo.priority, 3, "output rule priority");
        assert!(snaps[0].borrow().sigInfo.message.contains("(output) tagged packet"), "output rule msg");
        assert_eq!(snaps[4].borrow().sigInfo.gid, 112, "arp_spoof rule gid");
        assert_eq!(snaps[4].borrow().sigInfo.sid, 4, "arp_spoof rule sid");
        // The meta registration is scoped to the builtin leg: the list is
        // restored to its prior (empty) state afterwards.
        assert!(sc.opt_keywords.is_empty(), "opt_keywords must be restored after the builtin leg");
        assert!(sc.meta_capture.is_none(), "meta_capture must drain at each option end");
    }

    /// enable_builtin_rules == false (the IpsPolicy::new default) keeps the
    /// load_rules leg dark — the gate at parse_rule.rs
    /// `if sc.policies[idx].enable_builtin_rules` never fires.
    #[test]
    fn builtin_rules_dark_by_default() {
        let mut reg = ActionRegistry::default();
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc);
        let mut pol = IpsPolicy::new(0);
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;
        assert!(!sc.policies[0].enable_builtin_rules, "must default false");

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("dark-builtin driver must not Fatal");
        assert_eq!(sc.counts.rule_count, 0, "no rule may land when the gate is dark");
        assert!(sc.otn_map.entries.is_empty(), "otn_map must stay empty");
        assert_eq!(sc.policies[0].rules_loaded, 0);
    }

    /// Phase 2 unit 7 — the p->include leg (parser.cc:463-471): the
    /// config's `include` points at a real rules file (the sample
    /// snort.lua's `include = '/usr/local/etc/rules/local.rules'`).
    /// get_config_file resolves the absolute path (code "A",
    /// parse_conf.cc:176-180), the Loading/Finished banner pair rides
    /// the stdout face, and the file's rule parses through the
    /// rules_file_depth-bumped stream (parse_conf.cc:326-328).
    #[test]
    fn include_rules_file_lands_via_driver() {
        let mut reg = ActionRegistry::default();
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let dir = std::env::temp_dir().join(format!("inc_lands_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let fpath = dir.join("local.rules");
        std::fs::write(
            &fpath,
            "alert tcp any any -> any 80 (msg:\"include-leg\"; sid:9100001; rev:1;)\n",
        )
        .expect("write temp rules file");

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc);
        let mut pol = IpsPolicy::new(0);
        pol.include = fpath.to_string_lossy().into_owned(); // absolute -> code "A"
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("include-leg driver must not Fatal");

        assert_eq!(sc.counts.rule_count, 1, "the included file's rule must parse");
        assert_eq!(sc.policies[0].rules_loaded, 1, "rules_loaded must be 1");
        assert_eq!(sc.log.get_parse_errors(), 0, "a readable include must not error");
        let banner: Vec<String> = sc
            .log
            .out
            .iter()
            .filter(|ev| matches!(ev.phase, crate::log::messages::Phase::Stdout))
            .map(|ev| ev.text.clone())
            .collect();
        assert!(
            banner.iter().any(|t| t.contains("Loading")),
            "Loading banner must emit for the include file"
        );
        assert!(
            banner.iter().any(|t| t.contains("Finished")),
            "Finished banner must emit for the include file"
        );

        let _ = std::fs::remove_file(&fpath);
        let _ = std::fs::remove_dir(&dir);
    }

    /// The p->include leg with a missing file: get_config_file still
    /// resolves the absolute path (no stat for "A"), std::fs::read
    /// fails, and the driver emits ground's parse_rules_file error
    /// ("unable to open rules file '%s': %s", parse_conf.cc:323) and
    /// parses no stream. Ground's ifstream-fail branch twin.
    #[test]
    fn include_missing_file_parses_error() {
        let mut reg = ActionRegistry::default();
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc);
        let mut pol = IpsPolicy::new(0);
        pol.include = format!(
            "/nonexistent_dir_for_unit7_{}/no_such_local.rules",
            std::process::id()
        );
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("missing-include driver must not Fatal");

        assert_eq!(sc.counts.rule_count, 0, "no rule may parse from a missing include");
        assert_eq!(sc.log.get_parse_errors(), 1, "exactly one parse error must be raised");
        let texts: Vec<String> = sc.log.out.iter().map(|ev| ev.text.clone()).collect();
        assert!(
            texts.iter().any(|t| t.contains("unable to open rules file")),
            "the ground parse_rules_file error text must appear: {texts:?}"
        );
    }

    /// Phase 2 unit 7 — the p->rules leg (parser.cc:473-478): an inline
    /// rules string parsed with parse_rules_string semantics — no
    /// rules_file_depth bump (parse_conf.cc:332-339), location file
    /// "ips.rules" under code "C".
    #[test]
    fn inline_rules_string_lands_via_driver() {
        let mut reg = ActionRegistry::default();
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc);
        let mut pol = IpsPolicy::new(0);
        pol.rules = "alert tcp any any -> any 80 (msg:\"rules-leg\"; sid:9100002; rev:1;)".to_string();
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("rules-leg driver must not Fatal");

        assert_eq!(sc.counts.rule_count, 1, "the inline rules string must parse");
        assert_eq!(sc.policies[0].rules_loaded, 1, "rules_loaded must be 1");
        assert_eq!(sc.log.get_parse_errors(), 0, "the inline rules leg must not error");
        let texts: Vec<String> = sc.log.out.iter().map(|ev| ev.text.clone()).collect();
        assert!(
            texts.iter().any(|t| t.contains("ips.rules")),
            "the ips.rules location must ride the banner: {texts:?}"
        );
    }

    /// Phase 2 unit 7 — the p->states leg (parser.cc:480-485): same
    /// shape as p->rules (parse_rules_string, no depth bump), location
    /// file "ips.states". Ground's states content is rule-state syntax;
    /// the port parses whatever string the config carries through the
    /// same stream, proven here with a plain rule.
    #[test]
    fn inline_states_string_lands_via_driver() {
        let mut reg = ActionRegistry::default();
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc);
        let mut pol = IpsPolicy::new(0);
        pol.states = "alert tcp any any -> any 80 (msg:\"states-leg\"; sid:9100003; rev:1;)".to_string();
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("states-leg driver must not Fatal");

        assert_eq!(sc.counts.rule_count, 1, "the inline states string must parse");
        assert_eq!(sc.policies[0].rules_loaded, 1, "rules_loaded must be 1");
        assert_eq!(sc.log.get_parse_errors(), 0, "the inline states leg must not error");
        let texts: Vec<String> = sc.log.out.iter().map(|ev| ev.text.clone()).collect();
        assert!(
            texts.iter().any(|t| t.contains("ips.states")),
            "the ips.states location must ride the banner: {texts:?}"
        );
    }

    /// Phase 2 unit 8 — the s_special_rules leg (parser.cc:455-461):
    /// the FileIdModule magic-file string (an `include <path>` line,
    /// file_module.cc:247-251) parses with parse_rules_string semantics
    /// and ips_policy = FALSE. A plain rule string is fed through the
    /// REAL producer (parser_append_rules_special, which appends "\n"
    /// and stores the includer), proving the leg parses, banners the
    /// "file_inspect.rules_file" location, and clears the string
    /// (parser.cc:460).
    #[test]
    fn special_rules_string_lands_via_driver() {
        let mut reg = ActionRegistry::default();
        reg.get_interface("alert", IpsActionPriority::Alert);
        reg.get_interface("log", IpsActionPriority::Log);

        let mut sc = RuleCoreState::new();
        sc.action_registry = reg;
        parse_rule_init(&mut sc);
        let mut pol = IpsPolicy::new(0);
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        // The producer path: parser_append_rules_special(s, inc) appends
        // the string + "\n" and stores s_special_includer (the nested-
        // include seed for the ips_policy=false parse).
        parser_append_rules_special(
            &mut sc,
            "alert tcp any any -> any 80 (msg:\"special-leg\"; sid:9100004; rev:1;)",
            "./",
        );
        assert!(!sc.s_special_rules.is_empty(), "producer must fill the string");
        assert_eq!(sc.s_special_includer, "./", "producer must store the includer");

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("special-leg driver must not Fatal");

        assert_eq!(sc.counts.rule_count, 1, "the special rules string must parse");
        assert_eq!(sc.policies[0].rules_loaded, 1, "rules_loaded must be 1");
        assert_eq!(sc.log.get_parse_errors(), 0, "the special-leg parse must not error");
        assert!(sc.s_special_rules.is_empty(), "s_special_rules must be cleared (cc:460)");
        let texts: Vec<String> = sc.log.out.iter().map(|ev| ev.text.clone()).collect();
        assert!(
            texts.iter().any(|t| t.contains("file_inspect.rules_file")),
            "the file_inspect.rules_file location must ride the banner: {texts:?}"
        );
    }

    /// The s_special_rules leg stays dark when the string is empty (the
    /// FileIdModule never ran): no rule lands, no banner.
    #[test]
    fn special_rules_dark_by_default() {
        let mut sc = RuleCoreState::new();
        let mut pol = IpsPolicy::new(0);
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;
        assert!(sc.s_special_rules.is_empty(), "must default empty");

        let conf = SnortConfig::default();
        let cf = ConfFiles::default();

        parse_rules_driver(&mut sc, &conf, &cf).expect("dark-special driver must not Fatal");
        assert_eq!(sc.counts.rule_count, 0, "no rule may land when the gate is dark");
        assert!(sc.otn_map.entries.is_empty(), "otn_map must stay empty");
    }

    /// Build an Otn carrying one enabled rtn at policy slot 0. Mirrors the
    /// real driver path (parse_rule.rs :1890-1903 fills proto_nodes +
    /// proto_node_num; :1895 clones the rtn slot).
    fn make_otn_with_enabled_rtn(policy_id: u32, enabled: bool) -> crate::detection::treenodes::OtnHandle {
        use crate::detection::treenodes::{RuleTreeNode, OtnHandle};
        use std::rc::Rc;
        use std::cell::RefCell;
        let otn = Rc::new(RefCell::new(OptTreeNode::new()));
        let rtn = Rc::new(RefCell::new(RuleTreeNode::new()));
        if enabled {
            rtn.borrow_mut().set_enabled();
        }
        otn.borrow_mut().proto_nodes = vec![Some(Rc::clone(&rtn))];
        otn.borrow_mut().proto_node_num = policy_id + 1;
        otn
    }

    /// Phase 2 unit 10 — ShowPolicyStats emits the `ips policies rule
    /// stats` table when a policy has a shell file AND a nonzero rule
    /// count. Mirrors parser.cc:567-628: the otn_map walk counts enabled
    /// rtns, the policy_map walk collects per-policy stats, the output is
    /// LogLabel + header + rows.
    #[test]
    fn show_policy_stats_emits_table() {
        use crate::main::policy::PolicyMap;

        let mut sc = RuleCoreState::new();
        let mut pol = IpsPolicy::new(0);
        pol.rules_loaded = 3;
        pol.rules_shared = 1;
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        // Build a policy_map with one shell file wired to ips policy slot 0.
        let mut pm = PolicyMap::new();
        // wire_shell_file_to_ips_slot attaches "test.rules" to the tuple
        // whose ips slot == 0 (the boot empty_ips_policy). get_shell_by_policy(0)
        // then finds it, and get_shell_file_by_policy(0) returns Some("test.rules").
        pm.wire_shell_file_to_ips_slot(0, "test.rules");

        // Add an otn with one enabled rtn at policy slot 0.
        let otn = make_otn_with_enabled_rtn(0, true);
        sc.otn_map.entries.push(otn);

        let mut log = LogEngine::default();
        show_policy_stats(&sc, &pm, &mut log);

        let texts: Vec<String> = log.out.iter().map(|ev| ev.text.clone()).collect();
        assert!(
            texts.iter().any(|t| t.contains("ips policies rule stats")),
            "the LogLabel must ride the output: {texts:?}"
        );
        assert!(
            texts.iter().any(|t| t.contains("id") && t.contains("loaded") && t.contains("file")),
            "the header row must carry the column names: {texts:?}"
        );
        // The row: id=user_policy_id (1 by default), loaded=3, shared=1,
        // enabled=1 (the rtn), file=test.rules.
        assert!(
            texts.iter().any(|t| t.contains("test.rules")),
            "the file name must ride the row: {texts:?}"
        );
    }

    /// Phase 2 unit 10 — ShowPolicyStats stays dark when no policy has a
    /// shell file (the get_shell_file_by_policy returns None). Mirrors
    /// parser.cc:596-603: !shell or !file or !file[0] -> continue.
    #[test]
    fn show_policy_stats_dark_without_shell_file() {
        use crate::main::policy::PolicyMap;

        let mut sc = RuleCoreState::new();
        let mut pol = IpsPolicy::new(0);
        pol.rules_loaded = 5;
        sc.policies = vec![pol];
        sc.ips_policy_slot = 0;

        // Build a policy_map with no shell file wired to any ips policy.
        // The boot PolicyMap::new() creates an empty_ips_policy at slot 0
        // with file="" (the add_shl("", None) at policy.rs:721). The empty
        // file means get_shell_file_by_policy returns None.
        let pm = PolicyMap::new();

        let mut log = LogEngine::default();
        show_policy_stats(&sc, &pm, &mut log);

        let texts: Vec<String> = log.out.iter().map(|ev| ev.text.clone()).collect();
        assert!(
            texts.is_empty(),
            "no output when no policy has a non-empty shell file: {texts:?}"
        );
    }
}
