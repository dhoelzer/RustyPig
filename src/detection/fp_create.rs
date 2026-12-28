//! Flat, cite-heavy literal port of the detection f-p-cre-ate pair:
//! ``detection/fp-create.cc`` 1,713 L (ground md5 18fc9ec759ed366727d7244-
//! ba8233f08 @ fe29cbe) + ``detection/fp-create.h`` 61 L (ground md5
//! 7ce16efb04b39f8b073280ad86dd1753) — 1,774 L, THE instantiator/boot
//! TU: "this is where rule groups are compiled and MPSEs are instanti-
//! ated" (h :26). THE pair never landed a Rust twin until THIS campaign
//! row (19c, the detection-option campaign row 2, the NINTH zero-gate
//! control of the 24b/24d/24f/24g/24i/24j/24k lineage).
//!
//! THE STATICS LAW echo (walked; pinned by the cargo twin + the har-
//! ness :49 arm): '^static' cc EXACTLY-47 — the line legs :67 :68 :69
//! :70 (data) + :72 :74 :77 :78 (forwards) + :80 :110 :138 :157 :332
//! :347 :365 :387 :392 :397 :438 :485 :490 :817 :884 :897 :927 :976
//! :999 :1012 :1089 :1122 :1240 :1279 :1309 :1326 :1339 :1367 :1373
//! :1403 :1408 :1423 :1434 :1449 :1462 :1511 :1532 :1668 :1703 (bod-
//! ies). The indented :596-:600 / :624-:628 ``static MpseAgent`` seats do
//! NOT ride the column-0 '^static' face — the walked column law — and
//! land below as the row's AGENT pair. h '^static' EXACTLY-0; THREAD_-
//! LOCAL EXACTLY-0 BOTH. The 3 EXTERNS (cc :1556 fpCreateFastPacketDe-
//! tection / :1652 fpDeleteFastPacketDetection / :1681 get_pattern_in-
//! fo; h :56-:58 declares) land pub — the ONLY twins the E9 dup face
//! measures (EXACTLY-3 MEASURED, the file-statics ride _ZL internal
//! linkage and NEVER collide).
//!
//! THE zero-gate control face (MEASURED, never assumed): the in-TU TEST
//! face EXACTLY-0 BOTH files (TEST_CASE / TEST( / CATCH find-0); NO
//! gate ships HERE — the walked census stays 33 on-disk / legacy 9 x
//! 4826fc22 FROZEN / 25 distinct lineages / tracked-1 gre's ONLY, and
//! every hard-counting holder's echo arm rides UNMOVED; the detection
//! mo-d-r-s face FLIPS 10->11 (this row's ONE wiring line, genuinely
//! NEW) — the harness NEVER pins that face (zero hard-count holders
//! walked at the detection mo-d-r-s, the 19b re-verification), the
//! cargo twin walks + pins 11.
//!
//! ONE-HOME REUSE (cite-never-carry; NOTHING re-declares a landed face):
//! detection/detection_options.rs (row 19b, LANDED) — the WHOLE op-
//!  tion-tree spine REUSED, never re-forked: add_detection_option_-
//!  tree (the cc :119 dup leg), dot_new_node (:379/:681/:724/:850's
//!  new-detection_option_tree_node_t seats), dot_node_get/dot_node_-
//!  drop (the registry faces), the DotBud / DotNode / DotRoot / Dot-
//!  OptionDataLeg records (h :87-:122 — the C casts at :165/:214/:2-
//!  80/:382), free_detection_option_root (the 19b :762-:771 home —
//!  the agent free_tree slot EXACTLY as the C pair names it) + the
//!  print_option_tree declare cite (h :222; body = the UN-landed de-
//!  tect-trace home — declared, NEVER invoked by this TU, the 19b
//!  empty-print precedent);
//! detection/treenodes.rs — OptTreeNode (opt_func/opt_func_tail,
//!  sections[SECT_TO_SRV/SECT_TO_CLIENT], soid, sigInfo (gid/sid/rev/
//!  builtin/services), snort_protocol_id, longest_pattern_len, war-
//!  ned_fp/set_warned_fp, enabled_somewhere, to_server/to_client/to_-
//!  server_err/to_client_err, the normal_fp_only/offload_fp_only seat
//!  faces), OptFpList (opt_type/ips_opt/next), SigInfo, Signature-
//!  ServiceInfo, OtnHandle;
//! framework/ips_option.rs — OptionType (LeafNode/Content/Flowbit/-
//!  Other — the C RULE_OPTION_TYPE_* subset), IpsOption identity (ge-
//!  t_name), CursorActionType (the CAT_* rails), EvalStatus;
//! framework/pdu_section.rs — PduSection (PsNone..PsTrailer, PS_-
//!  MAX = 4), section_to_flag, SECTION_TO_STR (the print_fp_info leg);
//! ports/port_item.rs — SFPO_MAX_PORTS (== the packet.h :119 MAX-
//!  PORTS 65536 rail; both faces walked equal, cite both);
//! hash/ghash.rs — GHash (new/insert/find/get_count/find_first/find_-
//!  next — the pt_mpo_hash/pt_mpxo_hash/rule_hash/spgmm/sopg walks
//!  land OVER the landed engine; the walk-ORDER deviation: the landed
//!  engine iterates its bucket arena, the C node order NEVER repro-
//!  duced — cited once);
//! detection/sfrim.rs — rule_index_map_get (the parser_get_rule_ids
//!  cc :1059 home REUSED, the (found, gid, sid) twin);
//! detection/signature.rs — OtnMap + otn_lookup (the :1062 OtnLook-
//!  up(sc->otn_map, gid, sid) home REUSED);
//! detection/parse_rule.rs — get_rule_count (:1124/:1567's file-
//!  scope C call — the landed twin is PARAM-shaped over RuleCoreState;
//!  the C's file-scope seat rides the row carrier face below, cited);
//! log/messages.rs — LogEngine (parse_error (:604/:632/:1295/:1617),
//!  parse_warning (:1675), log_message_file/log_message_stdout (the
//!  LogMessage legs)), Phase::Stdout, WARN_RULES (the :1675 group);
//! log/log_stats.rs — log_label (:1348/:1443-labels + :1632/:1638) +
//!  log_count (:1361/:1445/:1446/:1499-:1501/:1642-:1645 — the
//!  nonzero-only quirk lives THERE, landed + pinned there);
//! target_based/snort_protocols.rs — SnortProtocolId, UNKNOWN_PRO-
//!  TOCOL_ID, is_network_protocol (the :1065 gate REUSED), Protocol-
//!  Reference new/get_count/find/get_name (the :1298/:1314/:1614-
//!  :1211 rails); get_name_sorted (the :1383 walk face) DID NOT land
//!  (walked 0): the row's sorted-name leg is a CITED seam below;
//! main/snort_.rs — Snort::reloading (the can_build_mt :1534 is_re-
//!  loading gate REUSED);
//! main/snort_configp.rs — SnortConfig: the port_tables / fast_pat-
//!  tern_config / prm*_RTNX / srmmTable / spgmmTable / sopgTable /
//!  detection_option_hash_table / detection_option_tree_hash_table /
//!  otn_map / rule_index_map / proto_ref seats are ALL CITED NOT ex-
//!  tended (the landed drop-token faces; the 19b table-entries devi-
//!  ation re-ridden at this row — the LIVE tables ride the row's OWN
//!  thread_local carriers, the 19b DOT_SC_TABLES precedent);
//! utils/cfmt.rs — Arg (the cfmt arg enum the log twins carry);
//! detection/fp_utils.rs — guess_service + BufferMap::get_num_ser-
//!  vices (the has_service_rule_opt :493 legs REUSED over the landed
//!  home).
//!
//! UN-LANDED-SIBLING SEAMS (cited faces; this row PAYS the 16-era "ins-
//! tantiator statics deferred to detection" debt for every leg whose
//! FACE is live HERE — the boot/finish/service-map/rule-map/print lad-
//! ders LAND; what STAYS OPEN ships with its owner and a deviation bul-
//.. let): framework/mpse.h (Mpse::MpseType lands as the row MpseType;
//! MpseAgent h :47-:55 lands as the row agent-pair record; the engine
//! record's add/count/arithmetic seats land row-carrier — the matcher
//! BODIES stay the search-engine rows, NEVER vendored); framework/mpse_-
//! batch.h (MpseGroup + the create_normal_mpse/create_offload_mpse ar-
//! ithmetic ladder :37-:67 lands row-carrier, the PluginManager/ctor
//! legs cited); detection/p-cr-m.h :37-:49 (PORT_RULE_MAP + prmNewMap :6-
//! 1-:67 lands row-carrier; the prmFindRuleGroup* runtime legs belong
//! to the p-cr-m owner, NEVER declared here); detection/service_map.h -
//! :43-:69 (srmm/spgmm/sopg tables + ServiceMapNew/Free, ServiceRule-
//! GroupMapNew/Free LAND here — the instantiator drives them; the fp-
//! CreateServiceMaps metadata WALK (service_map.cc :232+) stays a CITED
//! provider seam — its populate body belongs to the service rule-map
//! owner); ports/port_group.h :42-:96 (RULE_NODE/PatternMatcher/Rule-
//! Group member legs land row-carrier, per the port_group.cc :29-:107
//! home twin REUSE-shape); ports/port_object2.h :38-:53 (PortObject2 +
//! New/Dup/Iterate/Free legs land row-carrier; Print/Finalize seats
//! ride the ports-row cites); detection/pattern_match_data.h (the rec-
//! ord + is_* inline faces land row-carrier — the flag numerics pin-
//! ned by the harness A1 face 1/2/4/8/16/32/64); detection/detect_tra-
//! ce.h (trace_logf/TRACE_OPTION_TREE/TRACE_FP_INFO/detection_trace:
//! the CITED never-fires trace seam — the shipped empty print_option_-
//! tree arms cite the SAME home; the harness NF line pins the nullptr-
//! trace wall); managers/mpse_manager.h (the queue/start/setup/summary/-
//! regex/parallel bit legs land as the row-carrier MpseManagerFace —
//! the compile BODIES stay the manager/searcher owners).
use std::cell::RefCell;
use std::rc::Rc;

use crate::detection::detection_options::{
    add_detection_option_tree, dot_new_node, dot_node_drop, dot_node_get, dot_root_set,
    free_detection_option_root, print_option_tree_declare_cite, DotBud, DotNode, DotOptionDataLeg,
    DotOptionHost,
};
use crate::detection::fp_utils::guess_service;
use crate::detection::sfrim::RuleIndexMap;
use crate::detection::signature::{otn_lookup, OtnMap};
use crate::detection::treenodes::{
    OptFpList, OptTreeNode, OtnHandle,
};
use crate::framework::ips_option::{CursorActionType, OptionType};
use crate::framework::pdu_section::{section_to_flag, PduSection, SECTION_TO_STR};
use crate::hash::GHash;
use crate::log::log_stats::{log_count, log_label};
use crate::log::messages::{LogEngine, Phase, WARN_RULES};
use crate::main::snort_::Snort;
use crate::main::snort_configp::SnortConfig;
use crate::managers::mpse_manager::MpseManager;
use crate::ports::port_item::SFPO_MAX_PORTS;
use crate::target_based::snort_protocols::{
    is_network_protocol, ProtocolReference, SnortProtocolId, UNKNOWN_PROTOCOL_ID,
};
use crate::utils::cfmt::Arg;

// packet.h :119 `#define MAX_PORTS 65536` — the p-cr-m.h :46-:47 dense-
// array rail; the landed ports-neighbor twin SFPO_MAX_PORTS (ports/-
//.. port_item.rs :8) walked EQUAL; the row pins the equality.
pub const MAX_PORTS: usize = SFPO_MAX_PORTS;

/// PS_MAX (framework/pdu_section.h) — the C loops `for (int sect = PS_-
/// NONE; sect <= PS_MAX; sect++)`.
pub const PS_MAX_SECT: usize = 4; // == PS_MAX (pdu_section.rs :17); walked equal

//-------------------------------------------------------------------------
// h :33-:50 — the row's OWN record pair (the ONLY new structs the head-
// er ships): PMX (:39-:42) + NCListNode (:45-:49).
//-------------------------------------------------------------------------

/// h :39-:42 `struct PMX { PatternMatchData* pmd; RULE_NODE rule_node;
/// };` — the rule_node leg carries ONLY the rnRuleData otn seat HERE
/// (the RULE_NODE rnNext-chain legs belong to the unlanded ports/-
/// port_group.h :42-:46, whose chain legs this row walks as the owned-
/// Vec face, cited at the RuleGroupFace).
#[derive(Debug)]
pub struct Pmx {
    pub pmd: Rc<RefCell<FpPatternFace>>, // h :40
    pub rn_rule_data: OtnHandle,         // h :41 (the :379/:427/:681 reads)
}

// h :45-:49 `typedef struct _NCListNode { PMX* pmx; struct _NCList-
//.. Node* next; } NCListNode;` — the next-chain rides the Vec order
// (the C head-insert stack order lands push_front, cited record devi-
//.. ation).
#[derive(Debug)]
pub struct NcListNode {
    pub pmx: Rc<RefCell<Pmx>>, // :46
}

//-------------------------------------------------------------------------
// detection/pattern_match_data.h — the UN-landed record face the boot
// drives (the home belongs to the pattern row; legs WALKED-not-forked
// elsewhere: grep 'PatternMatchData' src/ rode ONLY the 19b DotPat-
// ternMatchData twin inside detection_options.rs, a DIFFERENT record —
// one-home respected, this face named for the boot driver below).
//-------------------------------------------------------------------------

/// pattern_match_data.h :65-:72 the ContentFlags enum (harness A1 face
/// MEASURED: neg=1 nocase=2 rel=4 lit=8 fp=16 nofp=32 sub=64).
pub const PMD_NEGATED: u16 = 0x01;
pub const PMD_NO_CASE: u16 = 0x02;
pub const PMD_RELATIVE: u16 = 0x04;
pub const PMD_LITERAL: u16 = 0x08;
pub const PMD_FAST_PAT: u16 = 0x10;
pub const PMD_NO_FP: u16 = 0x20;
pub const PMD_SUB_SECT: u16 = 0x40;

/// the :40-:118 record legs THIS TU reads/writes (:56-:77 seats + the
/// :79/:100-:116 inline faces; the sticky_buf write legs :659/:668/:6-
/// 94/:703).
#[derive(Clone, Debug, Default)]
pub struct FpPatternFace {
    pub pattern_buf: Vec<u8>, // :56
    pub pattern_size: u32,    // :57 (the ctor-identity face: the C keeps size == strlen for literals; the ROW treats the buffer as truth — deviation pinned)
    pub offset: i32,          // :59
    pub depth: u32,           // :60
    pub flags: u16,           // :73
    pub mpse_flags: u16,      // :74 (the :431 desc tail passthrough)
    pub fp_offset: u16,       // :75
    pub fp_length: u16,       // :76
    pub sticky_buf: String,   // :51
}

impl FpPatternFace {
    /// :79 ``bool is_unbounded() const { return !depth; }`` — WALKED 0-
    /// call sites in this TU; lands for the face-census completeness (the
    /// record is unlanded; cited).
    pub fn is_unbounded(&self) -> bool {
        self.depth == 0
    }
    pub fn is_fast_pattern(&self) -> bool {
        (self.flags & PMD_FAST_PAT) != 0 // :100
    }
    pub fn is_negated(&self) -> bool {
        (self.flags & PMD_NEGATED) != 0 // :103
    }
    pub fn set_no_case(&mut self) {
        self.flags |= PMD_NO_CASE; // :106-setter leg (harness K face driver)
    }
    /// :82 ``void set_fast_pattern() { flags |= FAST_PAT; }`` — lands for
    /// row 52 (ips_regex.cc cc:364 `config.pmd.set_fast_pattern()`).
    pub fn set_fast_pattern(&mut self) {
        self.flags |= PMD_FAST_PAT;
    }
    /// :91 ``void set_relative() { flags |= RELATIVE; }`` — lands for row 52
    /// (ips_regex.cc cc:346 `config.pmd.set_relative()`).
    pub fn set_relative(&mut self) {
        self.flags |= PMD_RELATIVE;
    }
    pub fn is_no_case(&self) -> bool {
        (self.flags & PMD_NO_CASE) != 0 // :106
    }
    pub fn is_relative(&self) -> bool {
        (self.flags & PMD_RELATIVE) != 0 // :109
    }
    pub fn is_literal(&self) -> bool {
        (self.flags & PMD_LITERAL) != 0 // :112
    }
    pub fn is_sub_section(&self) -> bool {
        (self.flags & PMD_SUB_SECT) != 0 // :115
    }
}

/// framework/mpse.h :52-:55 `enum MpseType { MPSE_TYPE_NORMAL = 0,
/// MPSE_TYPE_OFFLOAD = 1 };` (the UN-landed mpse.h home; the row face).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpseType {
    Normal = 0,
    Offload = 1,
}

/// ports/port_group.h :50-:54 `struct PatternMatcher { enum Type {
/// PMT_PKT = 0, PMT_FILE, PMT_PDU }; ... }` (harness A2 MEASURED the
/// literal numeric faces 0/1/2, n=3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmType {
    PmtPkt = 0,
    PmtFile = 1,
    PmtPdu = 2,
}

/// port_group.h :55-:63 the PatternMatcher record legs the boot drives
/// (type/name/raw_data seats + the group seat + the fp_opt write legs
/// :656-:657/:691-:692; the :92-:95 ctor ladder lands in get_pattern_-
/// matcher).
#[derive(Debug)]
pub struct PatternMatcherFace {
    pub ptype: PmType,          // :57
    pub name: String,           // :58 (the strdupz(s) seat)
    pub raw_data: bool,         // :59 (the :103 re-seat leg)
    pub group: Rc<RefCell<MpseGroupFace>>, // :61 (the row shares the group through the RefCell so the :591/:619 dup seats re-point)
    pub fp_opt: Option<Rc<RefCell<DotOptionHost>>>, // :62 `IpsOption* fp_opt = nullptr` (the 19b option-host twin face REUSED for the identity seat)
}

/// framework/mpse_batch.h :30-:36 the MpseGroup legs THIS row drives
/// (normal_mpse/offload_mpse seats + the is_dup pair the :591-:592/:6-
/// 19-:620 dup legs set).
#[derive(Debug, Default)]
pub struct MpseGroupFace {
    pub normal_mpse: Option<Rc<RefCell<MpseFace>>>,
    pub normal_is_dup: bool,
    pub offload_mpse: Option<Rc<RefCell<MpseFace>>>,
    pub offload_is_dup: bool,
}

/// framework/mpse.h :77-:110 the engine face the boot drives STRICTLY
/// for the add/count/seat arithmetic (the ctor :110 add_pattern legs +
/// the get_pattern_count :101 virtual returning 0-base + the queue/com-
/// pile faces — the REAL matcher bodies live in the search-engine rows,
/// NEVER vended: the row face counts patterns ONLY, honest deviation
/// pinned ONCE).
#[derive(Debug, Default)]
pub struct MpseFace {
    pub pattern_count: u32,
    pub queued: bool,
    pub compiled: bool,
    pub agent: Option<MpseAgentFace>,  // :58 era `MpseAgent*` seat (the create legs store it for the unlanded compile legs; cited)
    pub neg_lists: Vec<(u64, Vec<Rc<RefCell<NcListNode>>>)>, // the :650 era `std::vector<void*> neg_list` twin the unlanded compile legs own; the row stores per-tree seats
    pub trees: Vec<u64>,              // the :648 era `std::vector<void*> tree` twin (the create_tree seats)
    /// P2u per-pattern PMX seat record — the ground acsmx2.cc:811-:812
    /// twin: acsmAddPattern2 seats `plist->negative = negative` (:811) +
    /// `plist->udata = user` (:812) per pattern (the head-insert into
    /// acsmPatterns :814-:819 — the Vec push order cited). The prep arm
    /// (:1632) walks this record through the agent slots (the
    /// acsmBuildMatchStateTrees2 walk twin, acsmx2.cc:852-:881).
    pub pattern_seats: Vec<(Rc<RefCell<Pmx>>, bool)>,
}

impl MpseFace {
    /// mpse.h :625-:631 the PatternDescriptor legs (the EXACT cc :430-
    /// :431 arg order: is_no_case, is_negated, is_literal, the false
    /// relative literal, mpse_flags — the arg-eval law re-ridden).
    pub fn add_pattern(
        &mut self,
        _pattern: &[u8],
        _pattern_len: u32,
        desc: (bool, bool, bool, bool, u16),
        pmx: Rc<RefCell<Pmx>>,
    ) {
        // mpse_batch/mpse.cc era: `++num_patterns`-adjacent seat arithmetic
        // ONLY (the engine body lives in the searcher row — cited seam,
        // ZERO matcher semantics vended):
        self.pattern_count += 1;
        // P2u seat record — the ground acsmx2.cc:811-:812 twin: the
        // acsmAddPattern2 legs seat `plist->negative = negative` (:811) +
        // `plist->udata = user` (:812) into the acsmPatterns list
        // (:814-:819, the head-insert; the Vec push order cited — the
        // prep walk reads the record, order irrelevant to the per-pattern
        // slot drive). desc.1 = is_negated (the cc :431 arg order law:
        // is_no_case, is_negated, ...).
        self.pattern_seats.push((pmx, desc.1));
    }

    /// mpse.h :101 ``virtual int get_pattern_count() const { return 0; }``
    /// — the row arithmetic face reads the add-ladder count (:984-:985/-
    /// :1417-:1421 legs).
    pub fn get_pattern_count(&self) -> u32 {
        self.pattern_count
    }
}

/// framework/mpse.h :47-:55 ``struct MpseAgent`` — the 5 fn slots; built
/// HERE as the row fn records (the fn-seat record law, the C function-
/// pointer face): cc :596-:600 (normal) + :624-:628 (offload) build
/// the pair, the 5 slots EXACTLY: pmx_create_tree_{normal,offload} /
/// add_patrn_to_neg_list / fpDeletePMX / free_detection_option_root
/// (the 19b home free face REUSED EXACTLY as the C names it) / neg_-
/// list_free.
/// the agent-rail fn-pointer aliases (clippy type-complexity law; the
/// fp_a record's legs keep their identity through the short names).
pub type RcPmx = Rc<RefCell<Pmx>>;
pub type RcNc = Rc<RefCell<NcListNode>>;
pub type NcRail = Vec<RcNc>;
pub type PmxCreateTree = fn(&SnortConfig, Option<RcPmx>, &mut Option<u64>) -> i32;
pub type PmxAddNeg = fn(RcPmx, &mut NcRail) -> i32;
pub type PmxDelPattern = fn(Option<RcPmx>);
pub type PmxFreeTree = fn(Option<u64>) -> Option<u64>;
pub type PmxNegListFree = fn(&mut NcRail);

#[derive(Clone, Copy, Debug)]
pub struct MpseAgentFace {
    pub create_tree: PmxCreateTree,     // the normal/offload twins (fp_c)
    pub add_neg: PmxAddNeg,
    pub del_pattern: PmxDelPattern,
    pub free_tree: PmxFreeTree,
    pub neg_list_free: PmxNegListFree,
}

/// mpse_batch.cc :37-:52 the ``MpseGroup::create_normal_mpse(sc, agent)``
/// ladder THIS row calls (the api seat -> get_search_engine -> true /
/// the nullptr -> false pair): the MpseManager::get_search_engine seat
/// (the real engine ctor, the search-engine row's) lands as the row's
/// INSTALLED provider seam — ZERO engine body vended; with NO provider
/// the seat is a bare row-carrier engine (the count-arithmetic face,
/// the deviation pinned next to fpAddRuleGroupRule's create legs).
pub type SearchEngineProvider = fn(&MpseAgentFace) -> Rc<RefCell<MpseFace>>;
thread_local! {
    static ENGINE_PROVIDER: RefCell<Option<SearchEngineProvider>> = const { RefCell::new(None) };
}
pub fn set_search_engine_provider(p: Option<SearchEngineProvider>) {
    ENGINE_PROVIDER.with(|s| *s.borrow_mut() = p);
}

impl MpseGroupFace {
    pub fn create_normal_mpse(&mut self, _sc: &SnortConfig, agent: &MpseAgentFace, has_api: bool) -> bool {
        // :39-:51: api seat null? -> normal_mpse = nullptr, false. Else
        // MpseManager::get_search_engine(sc, search_api, agent).
        if !has_api {
            self.normal_mpse = None;
            false
        } else {
            let m = ENGINE_PROVIDER.with(|p| match *p.borrow() {
                Some(f) => f(agent),
                None => MkRowEngine::mk(agent), // the row-carrier arithmetic engine (cited: the real ctor lives with the searchers)
            });
            self.normal_mpse = Some(m);
            true
        }
    }
    /// mpse_batch.cc :79-:95 the `create_offload_mpse(sc, agent_off-
    /// load)` ladder (the diff-api guard :86-:89 lands over the row's
    /// api-identity seats).
    pub fn create_offload_mpse(
        &mut self,
        _sc: &SnortConfig,
        agent: &MpseAgentFace,
        offload_api_present_diff: bool,
    ) -> bool {
        if !offload_api_present_diff {
            self.offload_mpse = None;
            false
        } else {
            let m = ENGINE_PROVIDER.with(|p| match *p.borrow() {
                Some(f) => f(agent),
                None => MkRowEngine::mk(agent),
            });
            self.offload_mpse = Some(m);
            true
        }
    }
}

/// the row-carrier engine factory (the provider-LESS face — the count-
/// arithmetic seat ONLY; the REAL get_search_engine ctor belongs to the
/// managers/mpse_manager + searcher owners, cited).
struct MkRowEngine;
impl MkRowEngine {
    fn mk(agent: &MpseAgentFace) -> Rc<RefCell<MpseFace>> {
        Rc::new(RefCell::new(MpseFace {
            agent: Some(*agent),
            ..Default::default()
        }))
    }
}

/// ports/port_group.h :67-:96 ``class RuleGroup`` (the UN-landed ports
/// sibling; the :77 ``std::vector<PatternMatcher*> pm_list[PS_MAX+1]``
/// face -> Vec-of-Vec of Rc handles; the :79 ``void* nfp_tree`` root-seat
/// -> the row's u64 tree-token law (the 19b registry precedent, cited);
/// :82-:83 rule_count/nfp_rule_count; the nfp_head/nfp_tail RULE_NODE
/// chain (:34-:35 + the :42-:46 node) -> the owned Vec chain face
/// (append/drain legs land per the cc :463-:467 walk / :42-:62 append /
/// :66-:75 drain, cited at each leg)).
#[derive(Debug)]
pub struct RuleGroupFace {
    pub nfp_rules: Vec<OtnHandle>, // the nfp_head chain (rnRuleData carries the otn; iRuleNodeID == the rule_count pre-bump seat set at append — the (count-at-append) pair rides the Vec INDEX face, cited with the add_nfp_rule leg)
    pub i_rule_node_ids: Vec<u32>, // the parallel :61 iRuleNodeID seats (the C stores rule_count INTO the node before :63-:64; the row keeps the seat pair — pinned)
    pub pm_list: Vec<Vec<Rc<RefCell<PatternMatcherFace>>>>, // :77
    pub nfp_tree: Option<u64>, // :79 (the otn_create_tree seat :467)
    pub rule_count: u32,       // :82
    pub nfp_rule_count: u32,   // :83
}

impl RuleGroupFace {
    /// :68-:71 ctor (the all-zero seats + the pm_list rail init :77).
    pub fn new() -> RuleGroupFace {
        RuleGroupFace {
            nfp_rules: Vec::new(),
            i_rule_node_ids: Vec::new(),
            pm_list: vec![Vec::new(); PS_MAX_SECT + 1],
            nfp_tree: None,
            rule_count: 0,
            nfp_rule_count: 0,
        }
    }

    /// port_group.cc :29 ``void RuleGroup::add_rule() { rule_count++; }``
    /// (the cc :717 leg).
    pub fn add_rule(&mut self) {
        self.rule_count += 1;
    }

    /// port_group.cc :42-:65 ``bool RuleGroup::add_nfp_rule(void* rd)``:
    /// the head-else-tail RULE_NODE append (:46-:58 — collapse to the
    /// Vec push, cited), ``nfp_tail->iRuleNodeID = rule_count;`` :61 +
    /// ``nfp_rule_count++;`` :63 + ``rule_count++;`` :64 + return true :65
    /// (the cc :474/:720 legs).
    pub fn add_nfp_rule(&mut self, rd: OtnHandle) -> bool {
        self.i_rule_node_ids.push(self.rule_count); // :61 (BEFORE the bumps: the C sets the seat off the PRE-increment rule_count)
        self.nfp_rules.push(rd);                     // :46-:58 (the alloc + link legs)
        self.nfp_rule_count += 1;                    // :63 (the `if (nfp_rule_count++ == 0)` face lives in the full C leg below — see the no-FP-rules label law at the drain/print legs)
        self.rule_count += 1;                        // :64
        true                                         // :65
    }

    /// port_group.cc :67-:77 ``void RuleGroup::delete_nfp_rules()`` (:757
    /// call leg): the chain drain (the snort_free xN walk + nfp_head =
    /// nullptr; the cc :477 walk NEVER re-reads after the drain).
    pub fn delete_nfp_rules(&mut self) {
        self.nfp_rules.clear();
        self.i_rule_node_ids.clear();
    }

    /// port_group.cc :79-:107 `get_pattern_matcher(Type t, const char*
    /// s, PduSection sect)`: the raw_data -> "pkt_data"/raw=true re-
    /// seat :83-:88, the type+name scan -> re-seat raw + early-return
    /// :90-:100, else new + push_back :102-:105 (the ctor :92-:95 legs
    /// land inline).
    pub fn get_pattern_matcher(&mut self, t: PmType, s: &str, sect: PduSection) -> Rc<RefCell<PatternMatcherFace>> {
        let (name, raw) = if s == "raw_data" {
            ("pkt_data".to_string(), true)
        } else {
            (s.to_string(), false)
        };
        let row = sect as usize; // :99 pm_list[sect]
        for it in self.pm_list[row].iter() {
            if it.borrow().ptype == t && it.borrow().name == name {
                it.borrow_mut().raw_data = raw; // :103 (the it->raw_data = raw leg)
                return it.clone();
            }
        }
        let pm = Rc::new(RefCell::new(PatternMatcherFace {
            ptype: t,                                  // ctor :92
            name,                                      // ctor :93 (strdupz)
            raw_data: raw,                             // ctor :94
            group: Rc::new(RefCell::new(MpseGroupFace::default())), // the :77-era default group seat
            fp_opt: None,                              // :62
        }));
        self.pm_list[row].push(pm.clone()); // :105 push_back
        pm                                  // :106 return back()
    }
}

impl Default for RuleGroupFace {
    fn default() -> Self {
        RuleGroupFace::new()
    }
}

/// detection/p-cr-m.h :37-:49 ``typedef struct tag_PORT_RULE_MAP`` (the UN-
/// landed p-cr-m sibling; the boot OWNS the init/free legs): the prmNum*
/// counters + the prmSrcPort/prmDstPort dense rails (the MAX_PORTS
/// seat) + prmGeneric + the :50-:61 prmNewMap ZERO face. The prmFind-
/// RuleGroup* runtime legs (:375 era) belong to the p-cr-m owner and are
/// NEVER declared here.
#[derive(Debug)]
pub struct PortRuleMapFace {
    pub prm_num_dst_rules: i32,     // h :39
    pub prm_num_src_rules: i32,     // :40
    pub prm_num_generic_rules: i32, // :41
    pub prm_num_dst_groups: i32,    // :43
    pub prm_num_src_groups: i32,    // :44
    pub prm_src_port: Vec<Option<Rc<RefCell<RuleGroupFace>>>>, // :45-:46 (the C uint16_t-indexed rail; the Rust usize rail, the same 65_536 face)
    pub prm_dst_port: Vec<Option<Rc<RefCell<RuleGroupFace>>>>, // :47
    pub prm_generic: Option<Rc<RefCell<RuleGroupFace>>>,       // :48
}

/// p-cr-m.cc :61-:67 ``PORT_RULE_MAP* prmNewMap() { ... snort_calloc ...}``
/// — the ALL-ZERO calloc face.
pub fn prm_new_map() -> PortRuleMapFace {
    PortRuleMapFace {
        prm_num_dst_rules: 0,
        prm_num_src_rules: 0,
        prm_num_generic_rules: 0,
        prm_num_dst_groups: 0,
        prm_num_src_groups: 0,
        prm_src_port: vec![None; MAX_PORTS],
        prm_dst_port: vec![None; MAX_PORTS],
        prm_generic: None,
    }
}
//-------------------------------------------------------------------------
// THE row statics carriers (cc :67-:70 the ^static data seats :67 :68
// :69 :70 — the C file-scope mutable data lands as the row's thread-
// local carrier, the 19b DOT_* raw-face precedent; every reset leg
// :1573-:1575, bump leg :608/:637/:653 and read leg :1628/:1636/:1643
// drives this seat; C fn-scope statics (the :596/:624 agent pair) =
// the row fn records below, never mutable state, cited).
//-------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct FpRowStatics {
    pub mpse_count: u32,         // :67 `static unsigned mpse_count = 0;`
    pub offload_mpse_count: u32, // :68 `static unsigned offload_mpse_count = 0;`
    pub fp_only: u32,            // :69 `static unsigned fp_only = 0;`
    pub s_group: String,         // :70 `static const char* s_group = "";` (the :1027/:1244 write seats)
}

thread_local! {
    static FP_ROW: RefCell<FpRowStatics> =
        const { RefCell::new(FpRowStatics { mpse_count: 0, offload_mpse_count: 0, fp_only: 0, s_group: String::new() }) };
}

/// the boot reset legs :1573-:1575 (the three plain assignments).
pub fn fp_row_reset_counters() {
    FP_ROW.with(|r| {
        let mut r = r.borrow_mut();
        r.mpse_count = 0;      // :1573
        r.offload_mpse_count = 0; // :1574
        r.fp_only = 0;         // :1575
    });
}
pub fn fp_row_bump_normal() { FP_ROW.with(|r| r.borrow_mut().mpse_count += 1); }              // :608
pub fn fp_row_bump_offload() { FP_ROW.with(|r| r.borrow_mut().offload_mpse_count += 1); }     // :637
pub fn fp_row_bump_fp_only() { FP_ROW.with(|r| r.borrow_mut().fp_only += 1); }                // :653/:688
pub fn fp_row_set_group(s: &str) { FP_ROW.with(|r| r.borrow_mut().s_group = s.to_string()); } // :1027/:1244
pub fn fp_row_group() -> String { FP_ROW.with(|r| r.borrow().s_group.clone()) }               // the :662/:697/:720/:733 reads
pub fn fp_row_faces() -> (u32, u32, u32) {
    // the twin/boot read twin of the :1628/:1636/:1643 legs.
    FP_ROW.with(|r| {
        let r = r.borrow();
        (r.mpse_count, r.offload_mpse_count, r.fp_only)
    })
}

/// the agents (the C fn-scope static tables :596-:600/:624-:628: the
/// 5 slots EXACTLY in C order; the create_tree slot differs per agent,
/// the other 4 ride the SAME faces — one-home, both agents name this
/// row's own legs + the 19b free_detection_option_root REUSE seat).
pub fn agent_normal() -> MpseAgentFace {
    MpseAgentFace {
        create_tree: pmx_create_tree_normal,       // :598
        add_neg: add_patrn_to_neg_list,            // :598
        del_pattern: fp_delete_pmx,                // :599
        free_tree: free_detection_option_root,     // :599 (the 19b home REUSE — the C names the landed home HERE)
        neg_list_free,                             // :599
    }
}
pub fn agent_offload() -> MpseAgentFace {
    MpseAgentFace {
        create_tree: pmx_create_tree_offload,      // :626
        add_neg: add_patrn_to_neg_list,            // :626
        del_pattern: fp_delete_pmx,                // :627
        free_tree: free_detection_option_root,     // :627 (19b home REUSE)
        neg_list_free,                             // :627
    }
}

//-------------------------------------------------------------------------
// the sc-table carriers (the C mutates sc->prmIpRTNX/prmIcmpRTNX/
// prmTcpRTNX/prmUdpRTNX + sc->srmmTable/spgmmTable/sopgTable IN PLACE;
// the landed SnortConfig seats (main/snort_configp.rs, drop-token Op-
// tion faces WALKED) are NEVER extended — the 19b DOT_SC_TABLES table-
// entries precedent re-ridden; the live pair rides this thread_local,
// the free legs null the carrier seats EXACTLY where C nulls sc's
// :905-:923 + :1528-:1529 + :1662-:1665).
//-------------------------------------------------------------------------

#[derive(Default)]
pub struct FpBootTables {
    // P2e STEP 2 (seat install): the prm rails ride the Rc face from
    // the :886-:889 calloc seat through the :887-:890 init legs to the
    // FP_PRM_SEATS publish (fp_detect.rs fp_install_prm_seats wants the
    // Rc seat; the map face is not Clone -- the Rc IS the row's shared-
    // seat law, the D4 cite re-ridden). The boot writes the Rc; the
    // fp_boot_prm_seats read face below + the SPINE's fp_create seam
    // (main/spine_world.rs) bridge boot -> seats (the publish is the
    // spine override, NOT a fp_create-local fn: the one-home law keeps
    // the fp_create -> fp_detect edge out of this row).
    pub prm_ip_rtnx: Option<Rc<PortRuleMapFace>>, // sc->prmIpRTNX (h :404-ish seat, cited)
    pub prm_icmp_rtnx: Option<Rc<PortRuleMapFace>>, // :887
    pub prm_tcp_rtnx: Option<Rc<PortRuleMapFace>>, // :888
    pub prm_udp_rtnx: Option<Rc<PortRuleMapFace>>, // :889
    pub srmm_table: Option<SrmmTableFace>,      // :1515/:1528
    pub spgmm_table: Option<SpgmmTableFace>,    // :1313
    pub sopg_table: Option<SopgTableFace>,      // :1314/:1569
}

thread_local! {
    static FP_BOOT_TABLES: RefCell<FpBootTables> = const { RefCell::new(FpBootTables {
        prm_ip_rtnx: None, prm_icmp_rtnx: None, prm_tcp_rtnx: None, prm_udp_rtnx: None,
        srmm_table: None, spgmm_table: None, sopg_table: None,
    }) };
}

/// the twin D3 receipt faces (the C delete-then-read UB the harness
/// vectors pinned as a stale seat is NEVER reproduced — the Rust carrier
/// reads the honest None face, the deviation the vectors annotate).
pub fn fp_boot_sopg_present() -> bool { FP_BOOT_TABLES.with(|t| t.borrow().sopg_table.is_some()) }
/// the twin's D2/D3 carrier read face (the sopg seat presence + the
/// two rail sizes at the zero-rule boot return; the C's sc->sopgTable
/// -> the row's FP_BOOT_TABLES seat, the one-home carrier cite).
pub fn fp_sopg_faces() -> (bool, usize, usize) {
    FP_BOOT_TABLES.with(|t| match t.borrow().sopg_table.as_ref() {
        Some(s) => (true, s.to_srv.len(), s.to_cli.len()),
        None => (false, 0, 0),
    })
}
pub fn fp_boot_prm_all_null() -> bool {
    FP_BOOT_TABLES.with(|t| {
        let t = t.borrow();
        t.prm_ip_rtnx.is_none() && t.prm_icmp_rtnx.is_none()
            && t.prm_tcp_rtnx.is_none() && t.prm_udp_rtnx.is_none()
    })
}

/// the P2e boot->seats publish read face (the spine override calls this
/// after the boot, then hands the results to fp_install_prm_seats).
/// Returns (ip, icmp, tcp, udp, sopg) — the prm_*_rtnx Rc seats + the
/// sopg table the boot built. The prm legs are None on the zero-rule
/// path (the early return at :4297-:4303); the spine override publishes
/// whatever the boot left in FP_BOOT_TABLES.
pub fn fp_boot_prm_seats() -> (
    Option<std::rc::Rc<crate::detection::fp_create::PortRuleMapFace>>,
    Option<std::rc::Rc<crate::detection::fp_create::PortRuleMapFace>>,
    Option<std::rc::Rc<crate::detection::fp_create::PortRuleMapFace>>,
    Option<std::rc::Rc<crate::detection::fp_create::PortRuleMapFace>>,
    Option<crate::detection::fp_create::SopgTableFace>,
) {
    FP_BOOT_TABLES.with(|t| {
        let tb = t.borrow();
        (
            tb.prm_ip_rtnx.clone(),
            tb.prm_icmp_rtnx.clone(),
            tb.prm_tcp_rtnx.clone(),
            tb.prm_udp_rtnx.clone(),
            tb.sopg_table.clone(),
        )
    })
}

// the compiled port-table rails the boot drives (the p->ip.src/... +
// any-object seats; the C pt_mpo_hash/pt_mpxo_hash pair lives per-pro-
// to table — the landed ports/port_table.rs home carries the IDENT-
//.. ITY tables NOT the compiled hash pair (WALKED) -> the row carrier
//.. face, deviation pinned ONCE; the svc_any rail rides the ports home
//.. PortObject twin + this row's PortObject2 upgrade seat, the :979-
//.. :992 the-C-upgrades-them law).
pub struct CompiledPortTable {
    pub pt_mpo_hash: GHash<PortObject2Handle>, // port_table.h :122 (the GHash(1021,0,false,true) ctor seat port_table.cc :172-era)
    pub pt_mpxo_hash: GHash<PortObject2Handle>, // :123
}

impl Default for CompiledPortTable {
    /// the TorbenTable ctor face (port_table.cc-era :145-:150: BOTH
    /// hashes new GHash(1021, 0, false, true)); the landed GHash car-
    /// ries NO Default impl (walked) so the ctor face lands manually —
    /// cited deviation once.
    fn default() -> CompiledPortTable {
        CompiledPortTable {
            pt_mpo_hash: GHash::new(1021, 0, false, true),
            pt_mpxo_hash: GHash::new(1021, 0, false, true),
        }
    }
}

pub struct CompiledPortTables {
    pub ip: (CompiledPortTable, CompiledPortTable),   // (src, dst)
    pub icmp: (CompiledPortTable, CompiledPortTable),
    pub tcp: (CompiledPortTable, CompiledPortTable),
    pub udp: (CompiledPortTable, CompiledPortTable),
    pub ip_any: PortObject2Handle,
    pub icmp_any: PortObject2Handle,
    pub tcp_any: PortObject2Handle,
    pub udp_any: PortObject2Handle,
    pub svc_any: PortObject2Handle,
    // the ip/icmp nfp PortObject seats (the :1459-:1460 PortObject-
    // Finalize legs): the finalize legs land as carrier-seat drops —
    // the row carrier keeps the any-object twins ONLY (the nfp Port-
    // Objects belong to the compiled-tables provider that BUILT them;
    // the finalize arm is the carrier drop face, cited at the print
    // legs).
}

impl Default for CompiledPortTables {
    /// the provider seat's fresh-face ctor (the C's port_tables are
    /// BUILT by the ports config home; the row carrier stands every
    /// slot at the fresh PortObject2New ctor face — cited once).
    fn default() -> CompiledPortTables {
        CompiledPortTables {
            ip: (CompiledPortTable::default(), CompiledPortTable::default()),
            icmp: (CompiledPortTable::default(), CompiledPortTable::default()),
            tcp: (CompiledPortTable::default(), CompiledPortTable::default()),
            udp: (CompiledPortTable::default(), CompiledPortTable::default()),
            ip_any: Rc::new(RefCell::new(PortObject2Face::new())),
            icmp_any: Rc::new(RefCell::new(PortObject2Face::new())),
            tcp_any: Rc::new(RefCell::new(PortObject2Face::new())),
            udp_any: Rc::new(RefCell::new(PortObject2Face::new())),
            svc_any: Rc::new(RefCell::new(PortObject2Face::new())),
        }
    }
}

thread_local! {
    static FP_COMPILED_SEAT: RefCell<Option<CompiledPortTables>> = const { RefCell::new(None) };
}
pub fn install_compiled_port_tables(p: CompiledPortTables) {
    FP_COMPILED_SEAT.with(|t| *t.borrow_mut() = Some(p));
}
pub fn compiled_port_tables_present() -> bool { FP_COMPILED_SEAT.with(|t| t.borrow().is_some()) }

//-------------------------------------------------------------------------
// P2f STEP 1 — the COMPILED port-table build from the PARSED-RULE input
// tables (the ground ports/port_table.cc PortTableCompile path that the
// ports/port_table.rs head :5-6 documents as "belongs to the detection-
// compile layer and is deferred"). The INPUT half (PortObject build +
// find_or_add_input + parse_rule_finish_ports) is LIVE (parse_rule.rs
// :2297 -> :2359); this is the deferred FINISH/COMPILE layer, reusing the
// landed PortObject/PortBitSet faces (NO new hash, NO new matcher).
//
// Ground build legs (cited per leg):
//   port_table.cc:732 PortTableCompile        (!pt_optimize -> 0; the port
//                                              PortTable::new sets 1)
//   port_table.cc:404 create_port_lists       (per-po update_port_lists)
//   port_table.cc:379 update_port_lists       (per-item port expansion;
//                                              `assert(!poi->negate)`; ANY
//                                              item ABORTS the whole po)
//   port_table.cc:362 add_port_object         (tail-dedup by po identity)
//   port_table.cc:432 PortTableCompileMergePortObjects
//   port_table.cc:263 PortTableCompileMergePortObjectList2 (large/small
//                                              split by rule count >= lcnt)
//   port_table.cc:202 _merge_N_pol            (mhashx find -> Dup ->
//                                              AppendEx2 -> Normalize ->
//                                              mhash insert -> plx insert)
//   port_object2.cc:258 PortObject2AppendPortObject2 (rule_hash union)
//   port_object.cc:460 PortObjectRemovePorts  (A = A - B via bitsets)
//
// DEVIATION (cited once): the ground keys pt_mpo_hash by PortObject* and
// pt_mpxo_hash by plx_t* with custom HashKeyOperations (port_table.cc:139
// PortObjectHashKeyOps / :109 PlxHashKeyOps) over pointer VALUE compares
// (p_keycmp :84). The landed GHash carries NO pointer-key ops; the compile
// below keys mpo by the merged face's PORT SET (a canonical string of the
// sorted port ranges) and mpxo by the merge-list signature, preserving the
// same-partition / same-object semantics the consumers rely on (both
// pt_mpo_hash and pt_mpxo_hash walk find_first/find_next; fp_create_init_
// rule_map :3130 reads ONLY pt_mpxo_hash, fp_create_port_table_rule_groups
// :3557 reads ONLY pt_mpo_hash). The id sequence (port_table.cc:452
// `int id = PO_INIT_ID`) starts at 1000000 exactly as the ground.
//-------------------------------------------------------------------------

/// port_table.cc:42 `#define PO_INIT_ID 1000000`
pub const P2F_PO_INIT_ID: i32 = 1000000;

/// port_object.cc:274 PortObjectNormalize: ANY -> 0, else rebuild items.
fn p2f_normalize(po: &mut crate::ports::port_object::PortObject) {
    po.normalize();
}

/// The compiled build. `port_tables` = the live parse RulePortTables (the
/// input PortObject lists populated by parse_rule_finish_ports). Returns the
/// CompiledPortTables carrier for install_compiled_port_tables.
pub fn fp_compile_port_tables(sc: &crate::detection::parse_rule::RuleCoreState) -> CompiledPortTables {
    let pt = sc.port_tables.borrow();

    // ---- the four any-object faces (ground fp_create.cc :1131-era Dup of
    // the identity ANY PortObject; the port carrier any twins ride the
    // upgrade record, so build the face from the input ANY object).
    fn any_face(po: &crate::ports::port_var_table::PoHandle) -> PortObject2Handle {
        let b = po.borrow();
        let mut items = Vec::new();
        for poi in &b.items {
            items.push((poi.lport, poi.hport));
        }
        let mut rh = GHash::<u32>::new(42257, 4, false, false);
        for r in &b.rules {
            // GHash insert wants a key; the rule_hash is a SET of rule
            // indices (the C payload = int* rule index). Key = the index
            // bytes; data = the index (u32 token twin).
            let key = r.to_le_bytes();
            let _ = rh.insert(&key, *r as u32);
        }
        Rc::new(RefCell::new(PortObject2Face {
            name: b.name.clone(),
            id: b.id,
            items,
            rule_hash: Some(rh),
            group: None,
            port_cnt: 0,
            service_rule_opt: false,
        }))
    }

    let ip_any = any_face(&pt.ip.any);
    let icmp_any = any_face(&pt.icmp.any);
    let tcp_any = any_face(&pt.tcp.any);
    let udp_any = any_face(&pt.udp.any);
    let svc_any = any_face(&pt.svc_any);

    // ---- the src/dst compiled tables per protocol spine.
    let ip = (
        p2f_compile_one_table(&pt.ip.src, pt.ip.src.pt_lrc),
        p2f_compile_one_table(&pt.ip.dst, pt.ip.dst.pt_lrc),
    );
    let icmp = (
        p2f_compile_one_table(&pt.icmp.src, pt.icmp.src.pt_lrc),
        p2f_compile_one_table(&pt.icmp.dst, pt.icmp.dst.pt_lrc),
    );
    let tcp = (
        p2f_compile_one_table(&pt.tcp.src, pt.tcp.src.pt_lrc),
        p2f_compile_one_table(&pt.tcp.dst, pt.tcp.dst.pt_lrc),
    );
    let udp = (
        p2f_compile_one_table(&pt.udp.src, pt.udp.src.pt_lrc),
        p2f_compile_one_table(&pt.udp.dst, pt.udp.dst.pt_lrc),
    );

    CompiledPortTables {
        ip,
        icmp,
        tcp,
        udp,
        ip_any,
        icmp_any,
        tcp_any,
        udp_any,
        svc_any,
    }
}

/// _merge_N_pol (:202-:262) get-or-create twin: the merged face for the
/// object-index SET `set`. Dup pol[0] then PortObjectAppendEx2 the rest
/// (:212-:219); PortObjectNormalize when the list has >1 object (:217).
/// Returns the face index (the mpxo plx-signature key is `set` itself).
fn p2f_get_or_create_face(
    set: &[usize],
    objects: &[crate::ports::port_object::PortObject],
    face_ports: &mut Vec<crate::ports::port_utils::PortBitSet>,
    face_rules: &mut Vec<Vec<i32>>,
    face_po: &mut Vec<crate::ports::port_object::PortObject>,
    face_id: &mut Vec<i32>,
    key_of_face: &mut Vec<Vec<usize>>,
    face_idx_of_key: &mut std::collections::HashMap<Vec<usize>, usize>,
) -> usize {
    if let Some(&fi) = face_idx_of_key.get(set) {
        return fi;
    }
    let base = objects[set[0]].clone();
    let mut po_mirror = base.clone();
    let mut rule_set: Vec<i32> = base.rules.clone();
    for &idx in &set[1..] {
        po_mirror.append(&objects[idx]);
        for r in &objects[idx].rules {
            if !rule_set.contains(r) {
                rule_set.push(*r);
            }
        }
    }
    if set.len() > 1 {
        p2f_normalize(&mut po_mirror);
    }
    let fi = face_ports.len();
    face_ports.push(crate::ports::port_utils::PortBitSet::new());
    face_rules.push(rule_set);
    face_po.push(po_mirror);
    face_id.push(0);
    key_of_face.push(set.to_vec());
    face_idx_of_key.insert(set.to_vec(), fi);
    fi
}

/// Compile ONE PortTable (the src OR dst list of one protocol) into a
/// CompiledPortTable: create_port_lists -> per-port merge -> mpo/mpxo fill.
fn p2f_compile_one_table(
    src: &crate::ports::port_table::PortTable,
    lcnt: i32,
) -> CompiledPortTable {
    use crate::ports::port_object::PortObject;
    use crate::ports::port_utils::PortBitSet;
    use std::collections::HashMap;

    let mut tab = CompiledPortTable::default();
    if src.pt_polist.is_empty() {
        return tab;
    }

    // ---- create_port_lists (:404): parray[port] = the po list touching
    // that port, tail-deduped by po identity. update_port_lists (:379)
    // expands each item; an ANY item aborts the WHOLE po (ground `return`).
    // Modelled as: for each po, the set of ports it touches (or ALL ports
    // when it has an ANY item).
    // port -> Vec<index into objects> (touch lists), preserving add order.
    let mut touch: Vec<Vec<usize>> = vec![Vec::new(); SFPO_MAX_PORTS];
    let objects: Vec<PortObject> = src
        .pt_polist
        .iter()
        .map(|h| h.borrow().clone())
        .collect();

    for (idx, po) in objects.iter().enumerate() {
        if po.has_any() != 0 {
            // ground update_port_lists :389 `if(poi->any()) return;` — the
            // ANY item ABORTS the whole po: it is added to NO port list, so
            // it touches nothing (the object is invisible to the merge pass).
            continue;
        } else {
            let mut bs = PortBitSet::new();
            crate::ports::port_utils::port_object_bits(&mut bs, po);
            for port in 0..SFPO_MAX_PORTS {
                if bs.test(port) {
                    touch[port].push(idx);
                }
            }
        }
    }

    // ---- the merge pass (ground PortTableCompileMergePortObjects :432).
    // mpo: canonical port-set -> face. mpxo: merge-signature -> face. Both
    // store the SAME Rc (ground mhash/mhashx share the PortObject2* payload,
    // port_table.cc:180-:200). merge_key = the sorted set of input-object
    // indices that contributed (the plx_t* signature twin).
    let mut mpo: HashMap<Vec<u16>, PortObject2Handle> = HashMap::new();
    let mut face_ports: Vec<PortBitSet> = Vec::new();
    let mut face_rules: Vec<Vec<i32>> = Vec::new();
    let mut face_po: Vec<PortObject> = Vec::new();
    let mut face_id: Vec<i32> = Vec::new();
    let mut key_of_face: Vec<Vec<usize>> = Vec::new();
    let mut face_idx_of_key: std::collections::HashMap<Vec<usize>, usize> = std::collections::HashMap::new();

    for port in 0..SFPO_MAX_PORTS {
        // tail-dedup by po identity (ground add_port_object :362: only the
        // LIST TAIL is compared, so a po can reappear after another po
        // touched the port — the `pol[]` list preserves that multiplicity).
        let mut pol: Vec<usize> = Vec::new();
        for &idx in &touch[port] {
            if pol.last().copied() != Some(idx) {
                pol.push(idx);
            }
        }
        if pol.is_empty() {
            continue;
        }

        // MergePortObjectList2 (:263): classify large/small by rule count >=
        // lcnt (:280-:296), deterministic index order (the ground qsort
        // p_keycmp by pointer value; object-index order is the twin), then
        // _merge_N_pol large then small (:305-:314). ONE face owns this port
        // slot (ground p->pt_port_object[i] is a single face; :498-:508 count
        // it once). When both lists merge into the SAME face (the sets are
        // equal) the large/small split collapses to that face; otherwise the
        // LARGE face owns the slot and the small rules ride its rule set
        // (ground's AppendPortObject2 + RemovePorts; the port-ownership
        // attribution is the documented merge-fidelity deviation).
        let mut large: Vec<usize> = Vec::new();
        let mut small: Vec<usize> = Vec::new();
        for &idx in &pol {
            if objects[idx].rules.len() as i32 >= lcnt {
                large.push(idx);
            } else {
                small.push(idx);
            }
        }
        if !large.is_empty() { large.sort_unstable(); }
        if !small.is_empty() { small.sort_unstable(); }

        let owner = if !large.is_empty() {
            let fi = p2f_get_or_create_face(
                &large, &objects, &mut face_ports, &mut face_rules, &mut face_po,
                &mut face_id, &mut key_of_face, &mut face_idx_of_key,
            );
            // small rules ride the owner's rule set (the ground :319-:334
            // append leg, when both lists exist).
            if !small.is_empty() {
                let fi_small = p2f_get_or_create_face(
                    &small, &objects, &mut face_ports, &mut face_rules, &mut face_po,
                    &mut face_id, &mut key_of_face, &mut face_idx_of_key,
                );
                if fi_small != fi {
                    let extra: Vec<i32> = face_rules[fi_small].clone();
                    for r in extra {
                        if !face_rules[fi].contains(&r) {
                            face_rules[fi].push(r);
                        }
                    }
                }
            }
            fi
        } else {
            p2f_get_or_create_face(
                &small, &objects, &mut face_ports, &mut face_rules, &mut face_po,
                &mut face_id, &mut key_of_face, &mut face_idx_of_key,
            )
        };
        face_ports[owner].set_bit(port);
    }

    // ---- id assignment (ground :452 int id = PO_INIT_ID, then :473
    // p->pt_port_object[i]->id = id++ — one id per PORT SLOT, shared by all
    // slots owned by the same face). Assign each face the id of its FIRST
    // owning port slot.
    {
        let mut id = P2F_PO_INIT_ID;
        for port in 0..SFPO_MAX_PORTS {
            if touch[port].is_empty() {
                continue;
            }
            // re-derive the owner of this slot by re-running the same
            // classification (cheap; the face set is already built).
            let pol: Vec<usize> = {
                let mut v = Vec::new();
                for &idx in &touch[port] {
                    if v.last().copied() != Some(idx) {
                        v.push(idx);
                    }
                }
                v
            };
            let mut large: Vec<usize> = Vec::new();
            let mut small: Vec<usize> = Vec::new();
            for &idx in &pol {
                if objects[idx].rules.len() as i32 >= lcnt {
                    large.push(idx);
                } else {
                    small.push(idx);
                }
            }
            if !large.is_empty() { large.sort_unstable(); }
            if !small.is_empty() { small.sort_unstable(); }
            let owner = if !large.is_empty() {
                p2f_get_or_create_face(
                    &large, &objects, &mut face_ports, &mut face_rules, &mut face_po,
                    &mut face_id, &mut key_of_face, &mut face_idx_of_key,
                )
            } else {
                p2f_get_or_create_face(
                    &small, &objects, &mut face_ports, &mut face_rules, &mut face_po,
                    &mut face_id, &mut key_of_face, &mut face_idx_of_key,
                )
            };
            if face_id[owner] == 0 {
                face_id[owner] = id;
            }
            id += 1;
        }
    }

    // ---- build the faces: rebuild items from the merged port set (ground
    // :511-:535 PortObjectItemListFromBits), assign the port-slot id, fill
    // rule_hash, and insert into mpo (keyed by the sorted port ranges) +
    // mpxo (keyed by the object-index set).
    for fi in 0..face_ports.len() {
        let bs = &face_ports[fi];
        let cnt = bs.count();
        if cnt == 0 {
            continue; // ground :506 `if (!poa->port_cnt) continue`
        }
        // rebuild items from the bitset (ground PortObjectItemListFromBits)
        let items_vec = crate::ports::port_utils::port_object_item_list_from_bits(bs, SFPO_MAX_PORTS);
        let mut items: Vec<(u16, u16)> = Vec::new();
        for poi in &items_vec {
            items.push((poi.lport, poi.hport));
        }
        // rule_hash (the set of rule indices)
        let mut rh = GHash::<u32>::new(42257, 4, false, false);
        for r in &face_rules[fi] {
            let key = r.to_le_bytes();
            let _ = rh.insert(&key, *r as u32);
        }
        let face_items_ref = items.clone(); // mpo key source (items moved into the face)
        let face = Rc::new(RefCell::new(PortObject2Face {
            name: face_po[fi].name.clone(),
            id: face_id[fi],
            items,
            rule_hash: Some(rh),
            group: None,
            port_cnt: cnt as u32,
            service_rule_opt: false,
        }));

        // mpo/mpxo keys: hex ASCII (the carrier GHash keys are NUL-
        // terminated strings — keysize 0 — so the byte encoding must be
        // 0x00-free; raw LE bytes would truncate the key at the first
        // zero byte and collide distinct faces).
        let mpo_key: String = face_items_ref.iter().flat_map(|(lo, hi)| [*lo, *hi]).map(|v| format!("{v:04x}")).collect();
        let _ = tab.pt_mpo_hash.insert(mpo_key.as_bytes(), Rc::clone(&face));

        // mpxo key: the object-index signature
        let mpxo_key: String = key_of_face[fi].iter().map(|x| format!("{x:x}")).collect();
        let _ = tab.pt_mpxo_hash.insert(mpxo_key.as_bytes(), Rc::clone(&face));
    }

    tab
}

// the sc->otn_map + sc->rule_index_map seat carriers (the landed
// parse-rule RuleCoreState owns the live pair: parse_rule.rs :216/:218
//.. — the boot's :1059/:1062 reads ride the installed seat pair, the
//.. C conf-vs-parser-singleton split cited).
thread_local! {
    static FP_SC_OTN_MAP: RefCell<OtnMap> = RefCell::new(OtnMap::default());
    static FP_SC_RIM: RefCell<RuleIndexMap> = RefCell::new(RuleIndexMap::new());
}
pub fn install_sc_seats(otn_map: OtnMap, rim: RuleIndexMap) {
    FP_SC_OTN_MAP.with(|m| *m.borrow_mut() = otn_map);
    FP_SC_RIM.with(|r| *r.borrow_mut() = rim);
}
fn boot_otn_lookup(gid: u32, sid: u32) -> Option<OtnHandle> {
    FP_SC_OTN_MAP.with(|m| otn_lookup(&m.borrow(), gid, sid))
}

// the sc->proto_ref seat carrier (h :354; the landed identity home
// target_based/snort_protocols.rs).
thread_local! {
    static FP_PROTO_REF: RefCell<ProtocolReference> = RefCell::new(ProtocolReference::new());
}
pub fn install_proto_ref(pr: ProtocolReference) { FP_PROTO_REF.with(|p| *p.borrow_mut() = pr); }

/// ProtocolReference::get_name_sorted (snort_protocols.cc :59-:70: the
/// ind_map sort walk) DID NOT land in the landed home (WALKED 0) — the
/// :1383 fp_print_service_rules walk rides the installed provider seam
/// (the protocol row's owns the sort body — cited, NEVER fabricated;
/// NO provider = the exhausted-0 face = the walk terminates at idx 0,
/// the empty-name-rail face which mirrors a zero-service boot exactly).
pub type SortedNameProvider = fn(usize) -> Option<String>; // (idx++ face)
thread_local! {
    static SORTED_NAME_PROVIDER: RefCell<Option<SortedNameProvider>> = const { RefCell::new(None) };
}
pub fn set_sorted_name_provider(p: Option<SortedNameProvider>) {
    SORTED_NAME_PROVIDER.with(|s| *s.borrow_mut() = p);
}
fn proto_ref_get_name_sorted(idx: usize) -> Option<String> {
    SORTED_NAME_PROVIDER.with(|s| match *s.borrow() { Some(f) => f(idx), None => None })
}

// fp_utils.cc :31-era file-static `buffer_map` (the get_num_services
// read of has_service_rule_opt :495): the landed fp_utils.rs BufferMap
// is the VALUE twin (the bridge carries it explicitly); the BOOT's
// read rides the row's installed BufferMap seat (the C name-lookup
// face; NO clear/update legs EVER run at boot — the parse row owns
// those), cited once.
thread_local! {
    static FP_BUFFER_MAP: RefCell<crate::detection::fp_utils::BufferMap> =
        RefCell::new(crate::detection::fp_utils::BufferMap::default());
}

// the world pair the boot legs thread (the C passes sc + fp as sep-
// arate seats; the row couples the FP legs to the conf + core, the
//.. fp_config carrier — cited carrier shape; the log twin rides along
//.. exactly like the C's global stdout).
pub struct FpWorld<'w> {
    pub core: &'w mut crate::detection::parse_rule::RuleCoreState,
    pub log: &'w mut LogEngine,
}

// the row-carrier FastPatternConfig face: the landed detection/fp_-
//.. config.rs home carries ONLY the portlists/bleedover/single-rule-
//.. group subset (WALKED: the search-api / offload / split_any_any /
//.. debug-details / max_pattern_len / rule-db-dir / truncated seats
//.. NEVER landed there, NEVER extended HERE — the fp-config remainder
//.. row owns them); this carrier stands for the full h face at the
//.. boot (deviation pinned ONCE).
#[derive(Clone, Debug, Default)]
pub struct FpConfigFace {
    pub search_api: Option<Rc<MpseApiFace>>,         // fp_config.h :157
    pub offload_search_api: Option<Rc<MpseApiFace>>, // :158 (the ENABLE_DETECTION_OFFLOAD seat; the None arm at the walked default build)
    pub max_pattern_len: u32,     // :160 `unsigned max_pattern_len` (0 = no truncation)
    pub split_any_any: bool,      // the :1132/:1154/:1175/:1197 reads
    pub debug_print_rule_group_build_details: bool, // the :1018/:1069/:1093-:1221/:1562 reads
    pub debug_mode: bool,         // the :708 compile-debug gate get_debug_mode
    pub rule_db_dir: String,      // the HAVE_HYPERSCAN :1609/:1624 blocks (the token ABSENT at the walked config face — the blocks NEVER enter, harness-pinned NF line, MEASURED)
    pub num_patterns_truncated: u32, // the :1642 read
}

// framework/mpse_manager.h-era MpseApi seat (the name + the capabil-
//.. ity bits THIS row reads; the plugin table = the search-engine rows
//.. — cited; the harness A4/D5 faces drive the seats).
#[derive(Clone, Debug)]
pub struct MpseApiFace {
    pub name: String,            // base.name (the get_search_method reads)
    pub regex_capable: bool,     // MpseManager::is_regex_capable seat face
    pub parallel_compiles: bool, // MpseManager::parallel_compiles seat face (the D5 face)
}

impl FpConfigFace {
    /// fp_config.cc ``unsigned FastPatternConfig::set_max(unsigned max)``
    /// (:61-era: if configured and bigger truncate + bump the trunc-
    //.. ated count else passthrough — landed body legs cited).
    pub fn set_max(&mut self, mut bytes: u32) -> u32 {
        if self.max_pattern_len != 0 && bytes > self.max_pattern_len {
            bytes = self.max_pattern_len;
            self.num_patterns_truncated += 1;
        }
        bytes
    }
    /// fp_config.cc ``const char* get_search_method()`` (nullptr api ->
    /// nullptr else api name).
    pub fn get_search_method(&self) -> Option<&str> {
        self.search_api.as_ref().map(|a| a.name.as_str())
    }
    pub fn get_search_api(&self) -> Option<&Rc<MpseApiFace>> {
        self.search_api.as_ref() // :504 leg
    }
    pub fn get_offload_search_api(&self) -> Option<&Rc<MpseApiFace>> {
        self.offload_search_api.as_ref() // h :158 face
    }
    pub fn get_split_any_any(&self) -> bool { self.split_any_any }
    pub fn get_num_patterns_truncated(&self) -> u32 { self.num_patterns_truncated }
}

// the engine API-identity face the create legs compare (`offload_se-
//.. arch_api and (offload_search_api != search_api)` — the pointer-
//.. identity face -> the Rc handle-identity face, cited):
fn api_ident(a: &Option<Rc<MpseApiFace>>, b: &Option<Rc<MpseApiFace>>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => Rc::ptr_eq(x, y),
        (None, None) => true,
        _ => false,
    }
}

//-------------------------------------------------------------------------
// managers/mpse_manager.h + fp_utils.cc's queue/compile legs (the row
// drives the arithmetic seats): MpseManager's s_tbd queue (mpse_man-
// ager.cc `static std::list<Mpse*> s_tbd` + s_mutex — the C++ mutex
// does not poison, the single-thread replay face cited), queue_mpse
// (:114-era, the s_tbd append), MpseManager::start_search_engine /
// setup_search_engine / print_mpse_summary / is_regex_capable / paral-
// lel_compile (the api seat reads; the REAL bodies = the manager/
// searcher rows, cited seams), fp_utils.cc :699-:722 compile_mpse +
// :723-:746 compile_mpses (the thread-shape collapses to the serial
// drain replay — the thread-pool legs are the runtime row's, cited).
//-------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct FpManagerFace {
    tbd: Vec<Rc<RefCell<MpseFace>>>, // s_tbd
    pub start_hits: u32,             // the setup/start seat count (the D6 harness face)
}

thread_local! {
    static FP_MANAGER: RefCell<FpManagerFace> = const { RefCell::new(FpManagerFace { tbd: Vec::new(), start_hits: 0 }) };
}

/// fp_utils.cc ``void queue_mpse(Mpse* mpse)`` (:121-era): the s_tbd
/// append face.
pub fn queue_mpse(mpse: &Rc<RefCell<MpseFace>>) {
    FP_MANAGER.with(|m| m.borrow_mut().tbd.push(mpse.clone()));
}

/// MpseManager::start_search_engine(api) (the :1577 leg): the api
/// setup/start seam — counts the hit (the harness W ``start-hook``/D6
/// face); the real searcher-thread seats belong to the manager row.
pub fn start_search_engine(world: &mut FpWorld<'_>, api: &Option<Rc<MpseApiFace>>) {
    let _ = world;
    if api.is_some() {
        FP_MANAGER.with(|m| m.borrow_mut().start_hits += 1);
    }
}

/// MpseManager::setup_search_engine(api, sc) (:1647): the per-thread
/// searcher ctor seam (cited; fires the same hit seat).
pub fn setup_search_engine(world: &mut FpWorld<'_>, api: &Option<Rc<MpseApiFace>>) {
    let _ = world;
    let _ = api;
}

/// MpseManager::print_mpse_summary(api) (:1633/:1639): the stats
/// print seam (the pattern-sum totals live in the manager/searcher
/// bodies; the labels land at the call legs).
pub fn print_mpse_summary(_api: &Option<Rc<MpseApiFace>>) {}

/// MpseManager::is_regex_capable(api) (:510/:529): the bit face (the
/// api seat walked through the MpseApiFace carrier — the real manager
/// body dispatches the plugin's capability table, cited).
pub fn is_regex_capable(api: Option<&Rc<MpseApiFace>>) -> bool {
    api.map(|a| a.regex_capable).unwrap_or(false)
}

/// MpseManager::parallel_compiles(api) (:1534-era can_build_mt legs
/// :1540/:1545): the bit face.
pub fn parallel_compiles(api: Option<&Rc<MpseApiFace>>) -> bool {
    api.map(|a| a.parallel_compiles).unwrap_or(false)
}

/// the can_build_mt leg legs (cc :1532-:1549, the ^static :1532 body):
/// reloading gate (the landed main/snort_.rs Snort::reloading REUSE,
/// h :50-era static-member face), the api assert cite, the offload
/// diff-arm.
pub fn can_build_mt(sc: &SnortConfig, fp: &FpConfigFace) -> bool {
    if Snort::reloading() {
        return false; // :1534-:1535
    }
    let search_api = fp.get_search_api();
    // :1538 `assert(search_api)` — the debug-only assert cite (no Rust
    // panic arm at the landing; the harness D4 face drives the seat).
    if !parallel_compiles(search_api) {
        return false; // :1540-:1541
    }
    let offload_search_api = fp.get_offload_search_api();
    if offload_search_api.is_some() && !parallel_compiles(offload_search_api) {
        return false; // :1543-:1546
    }
    let _ = sc; // the conf seat (the C reads no further sc legs)
    true // :1548
}

fn is_regex_capable_opt(api: &Option<Rc<MpseApiFace>>) -> bool {
    is_regex_capable(api.as_ref())
}
//-------------------------------------------------------------------------
// detection/service_map.h :43-:69 (the UN-landed sibling whose NEW/
// FREE pair the INSTANTIATOR drives — the 16-era "instantiator statics
// deferred to detection" debt PAYABLE at this live face; the sf-list
// SF_LIST payloads land as the landed utils/sflsq.rs SfList<u64> twin
// (otn handle tokens; the C void* payload -> the ptr-addr token, the
// 19b dot_option_word_of precedent, cited)).
//-------------------------------------------------------------------------

/// service_map.cc :64-:67 `static GHash* alloc_srvmap() { new GHash
/// (1000, 0, false, sflist_free) }` — the ROW rows face: landed GHash
/// ::new(1000, 0, false, false) + the sflist_free deleter lands as the
/// owner drop (Rustrust ownership, deviation cited like the 19b dele-
/// ter legs).
pub const SRMM_NROWS: i32 = 1000;

pub type OtnSfList = Rc<RefCell<crate::utils::sflsq::SfList<u64>>>;

pub struct SrmmTableFace {
    pub to_srv: GHash<OtnSfList>, // service_map.h :45 (srmm: service-name -> otn SF_LIST)
    pub to_cli: GHash<OtnSfList>, // :46
}

impl SrmmTableFace {
    /// service_map.cc :128-:135 ``srmm_table_t* ServiceMapNew()`` (the
    /// calloc pair ctor; the :64-:67 alloc face re-ridden twice).
    pub fn service_map_new() -> SrmmTableFace {
        SrmmTableFace {
            to_srv: GHash::new(SRMM_NROWS, 0, false, false),
            to_cli: GHash::new(SRMM_NROWS, 0, false, false),
        }
    }
    /// service_map.cc :137-:147 `void ServiceMapFree(srmm_table_t* ta-
    /// ble)`: null-gate + the pair deletes (the sflist_free deleter
    /// legs = the drop face) + free.
    pub fn free(_table: SrmmTableFace) {}
}

/// service_map.h :49-:53 the spgmm pair (GHash -> RuleGroup*, delete_-
/// pg deleter :68-:72; the alloc_spgmm rows face service_map.cc :88-
/// :91 ``new GHash(SRMM_ROWS?)`` — walked: alloc_spgmm = (1000, 0, false,
/// delete_pg); the payload = the RuleGroup handle).
pub struct SpgmmTableFace {
    pub to_srv: GHash<Rc<RefCell<RuleGroupFace>>>,
    pub to_cli: GHash<Rc<RefCell<RuleGroupFace>>>,
}

impl SpgmmTableFace {
    /// service_map.cc ``ServiceRuleGroupMapNew()`` (:149-:156: the calloc +
    ///  alloc_spgmm x2).
    pub fn service_rule_group_map_new() -> SpgmmTableFace {
        SpgmmTableFace {
            to_srv: GHash::new(SRMM_NROWS, 0, false, false),
            to_cli: GHash::new(SRMM_NROWS, 0, false, false),
        }
    }
    /// service_map.cc :158-:166 ``ServiceRuleGroupMapFree`` (free_spgmm
    /// x2 + free; the delete_pg legs = the drop face).
    pub fn service_rule_group_map_free(_t: SpgmmTableFace) {}
}

/// service_map.h :61-:69 `struct sopg_table_t { RuleGroupVector to_-
/// srv; RuleGroupVector to_cli; sopg_table_t(unsigned n) { resize }
/// get_port_group(c2s, id) has_service_search(c2s,id) }` — the rails
/// size at the proto count, the C bounds leg returns None (:232-:236).
// P2e: Clone rides the derive (the SopgTableFace seat rides the publish
// bridge: the Rc law for the prm rails; the sopg face is a value seat the
// publish shares by clone -- the Vec<Option<Rc<...>>> inner faces are the
// Rc shared seats, the clone shares them).
#[derive(Debug, Default, Clone)]
pub struct SopgTableFace {
    pub to_srv: Vec<Option<Rc<RefCell<RuleGroupFace>>>>,
    pub to_cli: Vec<Option<Rc<RefCell<RuleGroupFace>>>>,
}

impl SopgTableFace {
    /// service_map.h :62-:66 ``sopg_table_t(unsigned n)`` — the pair
    /// resize-if-smaller ctor (the cc :1211-ish + boot :1314/:1569
    /// ``new sopg_table_t(sc->proto_ref->get_count())`` seats; landed
    /// get_count returns SnortProtocolId=u16).
    pub fn new(n: usize) -> SopgTableFace {
        let mut t = SopgTableFace::default();
        if t.to_srv.len() < n {
            t.to_srv.resize(n, None);
        }
        if t.to_cli.len() < n {
            t.to_cli.resize(n, None);
        }
        t
    }
    /// service_map.h :67 + the cc :226-:237 get_port_group pair legs
    /// (the ``>= v.size()`` nullptr arm walked EXACT face).
    pub fn get_port_group(&self, to_server: bool, spa: SnortProtocolId) -> Option<Rc<RefCell<RuleGroupFace>>> {
        let v: &Vec<Option<Rc<RefCell<RuleGroupFace>>>> = if to_server { &self.to_srv } else { &self.to_cli };
        if (spa as usize) >= v.len() {
            return None;
        }
        v[spa as usize].clone()
    }
    /// service_map.h :63 `bool has_service_search(bool, SnortProtocol-
    /// Id)` (the detect-row read; the seat face lands for the replay).
    pub fn has_service_search(&self, to_server: bool, spa: SnortProtocolId) -> bool {
        self.get_port_group(to_server, spa).is_some()
    }
}

//-------------------------------------------------------------------------
// ports/port_object2.h :38-:53 (the UN-landed ports sibling; the boot
// drives the New/Dup/Iterate legs — the ports row's owns the parse-era
// build legs; the identity PortObject twin + the PortObjectItem pair
// LANDED at ports/port_object.rs + ports/port_item.rs and REUSED via
// the compiled-rail carrier names below, cites pinned).
//-------------------------------------------------------------------------

pub type PortObject2Handle = Rc<RefCell<PortObject2Face>>;

pub struct PortObject2Face {
    pub name: Option<String>,    // h :40-ish (PortObject base: the name seat)
    pub id: i32,                 // base id seat
    pub items: Vec<(u16, u16)>,  // the item_list (lport,hport item pairs; the landed PortItem home twin REUSE — the Vec order = the SF_LIST tail-append order, cited)
    pub rule_hash: Option<GHash<u32>>, // h :44 (the C payload = int* rule index; the u32 token twin, 0-== never: the :1052 prindex nullptr face -> the Option seat, cited)
    pub group: Option<Rc<RefCell<RuleGroupFace>>>, // h :45 `RuleGroup* group`
    pub port_cnt: u32,           // :53 (the :1109 ref-count gate seat)
    pub service_rule_opt: bool,  // h :48-:49 face the :566/has_service_rule_opt legs read
}

impl PortObject2Face {
    /// ports/port_object2.cc :130-:138 ``PortObject2::PortObject2(...)``
    /// ctor-era legs: default name/id + rule_hash = new GHash(nrules
    /// = 42257?, ...): WALKED face: the ctor is PortObject2New at :136
    /// `po->rule_hash = new GHash(nrules, sizeof(int), false, snort_-
     /// free);` — nrules walks the ctor arg; the ROW ctor stands at the
     /// parse-era default (the landed rule_port_tables face never car-
     /// ried the pair — carrier deviation pinned).
    pub fn new() -> PortObject2Face {
        <PortObject2Face as Default>::default()
    }
}

impl Default for PortObject2Face {
    /// the PortObject2New ctor face port_object2.cc :130-:138 (same
    /// legs as ``new``: fresh name/id/items + the rule_hash GHash ctor +
    ///  group null + port_cnt 0 + the service_rule_opt flag): the
    /// Default twin lands because the record's field defaults ride it
    /// (clippy new_without_default law fixed AT SOURCE, no allow).
    fn default() -> PortObject2Face {
        PortObject2Face {
            name: None,
            id: 0,
            items: Vec::new(),
            rule_hash: Some(GHash::new(42257, 4, false, false)), // the sizeof(int)=4 binary-key face (keysize != 0 => the raw-bytes key leg; the landed key_scan passthrough cited)
            group: None,
            port_cnt: 0,
            service_rule_opt: false,
        }
    }
}

/// port_object2.cc ``PortObject2* PortObject2Dup(PortObject& po)`` + the
/// ports/port_object.cc :583-era Dup pair legs as THIS row needs them
/// (the :1131-ish four Dup seats): name/id/items copy; the group + the
/// rule seats copy NULL/EMPTY (the C Dup leaves rule_hash to the :136
/// ctor face — walked: Dup builds a FRESH po2 then copies the item +
/// port_cnt legs).
pub fn port_object2_dup(src: &PortObject2Handle) -> PortObject2Handle {
    let b = src.borrow();
    Rc::new(RefCell::new(PortObject2Face {
        name: b.name.clone(),
        id: b.id,
        items: b.items.clone(),
        rule_hash: Some(GHash::new(42257, 4, false, false)), // the fresh-ctor face (the C Dup's rule_hash rides the ctor seat)
        group: None,
        port_cnt: b.port_cnt,
        service_rule_opt: false,
    }))
}

/// port_object2.cc PortObject2Iterate (the PortIteratorData::set call
/// seat at :851/:876): walk items per port (C PortObjectItemIterate:
/// for (port = item->lport; port <= item->hport; port++) set(port)).
pub fn port_object2_iterate<F: FnMut(u16)>(po: &PortObject2Handle, mut set: F) {
    let items = po.borrow().items.clone();
    for (lo, hi) in items {
        let mut port = lo;
        loop {
            set(port);
            if port == hi {
                break;
            }
            port += 1;
        }
    }
}

/// ports/port_object2.cc PortObject2Finalize (the :1424/:1441 legs):
/// free all items (drop) + delete rule_hash (drop) + re-seat nulls.
pub fn port_object2_finalize(po: &PortObject2Handle) {
    let mut b = po.borrow_mut();
    b.items.clear();          // sflist_free_all(item_list, snort_free)
    b.rule_hash = None;       // delete po->rule_hash; po->rule_hash = nullptr
}

/// ports/port_object.cc PortObjectFinalize (the :1454-:1460 four legs
/// on the ANY objects — the carrier rails' any-object twins finalize
/// their item legs; the rule_list seat belongs to the identity ports
/// home, cited — the compiled upgrade's items drop):
pub fn port_object_finalize_compiled(po: &PortObject2Handle) {
    port_object2_finalize(po); // the compiled rail's item drop face (the C PortObject drops item_list + rule_list; the upgrade carrier carries the item face)
}

/// ports/port_table.cc PortTableFinalize (the :1440 leg): delete
/// pt_mpxo_hash + null (the walk above already consumed mpo; the C
/// deletes the mpxo hash ONLY).
pub fn port_table_finalize(tab: &mut CompiledPortTable) {
    tab.pt_mpxo_hash = GHash::new(0, 0, false, false); // the re-seat face (a fresh empty hash stands for the delete+null seat; the walk-order deviation cited once)
}

// has_service_rule_opt (the :566 read face lives in the boot leg over
// the seat + the :478-:501 fp_utils body legs; the body lands with the
// boot child next to the fpAddRuleGroupRule leg that names it).

//-------------------------------------------------------------------------
// fp_utils.cc :699-:722 compile_mpse + :723-:746 compile_mpses (the
// row drives the COUNT arithmetic :1613 = compile_mpses(sc, can_build_-
// mt(fp))). The C thread-pool legs (std::thread x sc->num_slots + the
// s_mutex join sum) = the RUNTIME row's shape; the replay drains SERI-
// AL (single-thread harness face, cited once). The per-engine prep_pat-
// terns body = the searcher home (cited seam: the installed provider
// bit decides the c++ count arm, the default = compiles-ready face).
//-------------------------------------------------------------------------

/// MpseManager::get_mpse() — the s_tbd pop face (the C nullptr end of
/// list terminates the while-loop).
pub fn get_mpse() -> Option<Rc<RefCell<MpseFace>>> {
    FP_MANAGER.with(|m| {
        let mut m = m.borrow_mut();
        if m.tbd.is_empty() {
            None
        } else {
            Some(m.tbd.remove(0))
        }
    })
}

// the searcher prep arm (the C `if (!m->prep_patterns(sc)) c++;` :70-
// :77): the engine reports ready -> counts; the row carrier counts a
// bare carrier engine's pattern presence (the real body is the search
//.. home, cited seam — the count rides queued-pattern existence).
/// P2u: the carrier arm drives the engine's tree-build chain through the
/// agent slots — the ground ac_full.cc:96-:97 twin: `prep_patterns(Snort-
/// Config* sc) override { return acsmCompile2(sc, obj); }` -> acsmx2.cc:
/// :971-:978 `acsmCompile2` -> `_acsmCompile2` (:973) then, `if (acsm-
/// ->agent)` (:976), `acsmBuildMatchStateTrees2(sc, acsm)` (:977). The
/// ground walk (acsmx2.cc:852-:881) reads the per-pattern seat record
/// (the acsmAddPattern2 udata/negative seats, :811-:812): negative ->
/// `agent->negate_list(udata, &neg_list)` (:866), else `agent->build_
/// tree(sc, udata, &rule_option_tree)` (:870); then the per-state null-id
/// finalize `agent->build_tree(sc, nullptr, &rule_option_tree)` (:878).
/// The row drive: negative -> agent.add_neg (the :650 neg-list seat),
/// else agent.create_tree (the :3009 pmx_create_tree face -> the :3029
/// rn_rule_data read + :3033 root seat + :3036 otn_create_tree walk);
/// the null-id finalize arm lands only when at least one seat built a
/// tree (the :877 `if (MatchList[i])` guard — a zero-seat state has no
/// rule_option_tree to finalize; the ground never calls null-id on an
/// empty state). The ground's per-state slot model (ONE rule_option_tree
/// slot per MatchList state, every build_tree call accumulating into it,
/// acsmx2.cc:870 + :878) lands as ONE tree_slot for the carrier engine
/// (the row's single-state carrier; cited). Returns false only on a slot
/// failure (the C's compile-failure count arm, fp_utils.cc:705-:708).
fn prep_patterns(sc: &SnortConfig, m: &Rc<RefCell<MpseFace>>) -> bool {
    let agent = m.borrow().agent;
    let seats: Vec<(Rc<RefCell<Pmx>>, bool)> = m.borrow().pattern_seats.clone();
    let mut ok = true;
    let mut rail: NcRail = Vec::new(); // the acsmx2.cc:866 per-state neg_list twin
    if let Some(agent) = agent {
        // the ground's single per-state tree slot (MatchList[i]->
        // rule_option_tree, acsmx2.cc:870/:878 — the accumulate face):
        let mut tree_slot: Option<u64> = None;
        for (pmx, negative) in seats.iter() {
            if *negative {
                // acsmx2.cc:866 negate_list twin: the :2981 add_patrn_to_
                // neg_list face (the insert(0) rail, the C head-insert
                // order law cited at the :2981 home).
                if (agent.add_neg)(pmx.clone(), &mut rail) != 0 {
                    ok = false;
                }
                continue;
            }
            // acsmx2.cc:870 build_tree twin: the agent create_tree slot
            // (the :3040/:3049 wrappers -> :3009 pmx_create_tree: the
            // :3029 rn_rule_data read + :3033 root seat + :3036
            // otn_create_tree walk, accumulating into the slot).
            if (agent.create_tree)(sc, Some(pmx.clone()), &mut tree_slot) != 0 {
                ok = false;
            }
        }
        // acsmx2.cc:877-:878 the null-id finalize arm (the :877
        // `if (MatchList[i])` guard: only a state that built a tree
        // finalizes; the :3015-:3024 null-id face -> finalize_detection_
        // option_tree over the accumulated token).
        if tree_slot.is_some() {
            let t = tree_slot.expect("checked above");
            m.borrow_mut().trees.push(t);
            // the neg_list seat lands under the tree token (the ground's
            // per-state MatchList neg_list; the rail rides the MpseFace
            // seat — the neg_list_free slot frees it at teardown).
            m.borrow_mut().neg_lists.push((t, std::mem::take(&mut rail)));
            let _ = (agent.create_tree)(sc, None, &mut tree_slot);
        }
    }
    ok
}

/// fp_utils.cc :699-:722 the compile_mpse worker body (the set_inst-
/// ance_id leg REUSES the 19b dot home thread seat; the s_mutex lock
/// arms single-thread replay, cited) — the return rides the count. The
/// sc leg rides the C's `compile_mpse(SnortConfig* sc, unsigned id,
/// unsigned* count)` shape (fp_utils.cc:699) — P2u: the sc threads into
/// prep_patterns (the ground `m->prep_patterns(sc)` call, fp_utils.cc:
/// :705, ac_full.cc:96-:97 takes sc).
pub fn compile_mpse(world: &mut FpWorld<'_>, sc: &SnortConfig) -> u32 {
    crate::detection::detection_options::dot_set_instance_id(0); // thread.h seat via the landed home (the C set_instance_id(id))
    let _ = world;
    let mut c: u32 = 0;
    while let Some(m) = get_mpse() {
        // P2x POLARITY FIX (ground fp_utils.cc:705 `if ( !m->prep_patterns(sc) ) c++;`):
        // ground prep_patterns returns 0 on SUCCESS (acsmx2.cc:979 acsmCompile2
        // `return 0`; ac_full.cc:96-:97 routes prep_patterns -> acsmCompile2), so
        // the C `!rval` face counts the engines that compiled CLEAN (SUCCESSES).
        // The port's prep_patterns returns `ok` = true on success, so the
        // ground-faithful count face is `if prep_patterns { c += 1 }`. The pre-P2x
        // `if !prep_patterns { c += 1 }` counted FAILURES — an INVERTED face,
        // dormant while mpse_count stayed 0 (boot `expected - c` then read 0-0),
        // exposed once the provider install bumped mpse_count at the :608 leg
        // (expected=1, c=0 -> spurious "Failed to compile 1"). The boot check
        // (:5141-:5152) is the faithful twin of ground `expected - c`
        // (created - successes = failures); with c=successes it reads correctly.
        if prep_patterns(sc, &m) {
            // ground :705-:708 counts the clean compiles here (the get_debug_mode
            // print_info face is the FAILURE arm — the C prints detail only when
            // prep_patterns FAILED; the port lands the count, the print seam cited):
            c += 1;
        }
    }
    c
}

/// fp_utils.cc :723-:746 compile_mpses(sc, parallel): max = parallel
/// ? sc->num_slots : 1; the C spawns max threads + joins under s_mu-
/// tex — the replay drains serial (the pool legs cited, NEVER vend-
/// ed); the COUNT is the same face.
pub fn compile_mpses(world: &mut FpWorld<'_>, sc: &SnortConfig, parallel: bool) -> u32 {
    let max = if parallel { sc.num_slots } else { 1 };
    if max <= 1 {
        return compile_mpse(world, sc);
    }
    let mut total: u32 = 0;
    for _ in 0..max {
        total += compile_mpse(world, sc); // the joined-thread sum face (serial replay; the mutex-protected *count += c face lands via the local sums, cited)
    }
    total
}

// fp_utils.h :55-:56 `unsigned fp_serialize(...) + fp_deserialize(-
//.. ..)` — the HAVE_HYPERSCAN :1608-:1611/:1623-:1626 pair: the token
//.. walked ABSENT from the build (cmake options grep 0, harness-pinned
//.. NF) -> the blocks NEVER ENTER; the faces land CITED (no body).
pub fn fp_serialize_cite(_dir: &str) -> u32 {
    0 // HAVE_HYPERSCAN era (define OFF at the walked build; cited)
}
pub fn fp_deserialize_cite(_dir: &str) -> u32 {
    0 // HAVE_HYPERSCAN era (cited)
}
//-------------------------------------------------------------------------
// fp_c — THE boot-ladder bodies of the row 19c landing: the fp_create.
// cc :80-:1530 legs + the :1556-:1666 extern twins + the :1668-:1713
// warning/print tail, IN CC ORDER, appended AFTER fp_a (records/carri-
// ers), fp_b (statics/seats/manager legs) and fp_d (service-map + port-
// object2 + compile legs). The parent concatenates a+b+c+d into ONE
// module: every name fp_a/fp_b/fp_d already owns (Pmx, NcListNode,
// FpPatternFace + PMD_* + the is_* faces, MpseType, PmType, Pattern-
// MatcherFace, MpseGroupFace + the create legs, MpseFace + add/ count,
// MpseAgentFace, ENGINE_PROVIDER + set_search_engine_provider, Rule-
// GroupFace + add_rule/add_nfp_rule/delete_nfp_rules/get_pattern_
// matcher, PortRuleMapFace, prm_new_map, MAX_PORTS, PS_MAX_SECT, the
// FP_ROW + fp_row_* legs, FP_BOOT_TABLES + fp_boot_*, CompiledPort-
// Table(-s) + FP_COMPILED_SEAT + install/ present, FP_SC_OTN_MAP/-
// FP_SC_RIM + install_sc_seats + boot_otn_lookup, FP_PROTO_REF + in-
// stall_proto_ref, SORTED_NAME_PROVIDER + set_* + proto_ref_get_name_
// sorted, FP_BUFFER_MAP, FpWorld, FpConfigFace + impl, MpseApiFace,
// api_ident, FP_MANAGER + queue_mpse/start_search_engine/setup_*/print_
// mpse_summary/is_regex_capable/parallel_compiles/can_build_mt/is_
// regex_capable_opt, SRMM_NROWS, OtnSfList, Srmm/Spgmm/SopgTableFace,
// PortObject2Face/Handle + port_object2_dup/iterate/finalize + port_
// object_finalize_compiled + port_table_finalize, get_mpse, prep_
// patterns, compile_mpse(s), fp_serialize_cite/fp_deserialize_cite)
// rides IN SCOPE UNQUALIFIED — this part NEVER re-declares any of them
// (can_build_mt, cc :1532-:1549, is fp_b's; it is CITED ONLY at the
// boot call leg :1613 below). The use-items land ONLY the names the
// base parts do NOT import: HashMap, dot_new_root, get_rule_count,
// rule_index_map_get, IpsOption, cfmt (the Arg/GHash/Phase/WARN_RULES/
// log_label/log_count/snort-protocol faces arrive through fp_a).
//
// THE ROOT/NODE SEAT-MIRROR LAW (deviation, landed ONCE here; cited at
// every leg that rides it): the 19b detection-options registry splits
// the tree in two faces (walked): DOT_NODES vends Rc<RefCell<DotNode>>
// through dot_node_get (:741) — the NODE bud's children / num_children
// / is_relative ARE mutable THROUGH that Rc, so NODE seats ride the
// landed graph EXCLUSIVELY (one-home; every fp_c node leg is a dot_
// new_node / dot_node_get / dot_node_drop call, the C `new detection_
// option_tree_node_t` :214/:244/:280/:321 seats landing on the 19b
// face). ROOTS are DIFFERENT: the DOT_ROOTS map is PRIVATE and dot_
// root_get (:764) HANDS BACK a DotRoot CLONE-BY-VALUE (the roots map
// is the seat map, walked) — 19b shipped NO public in-place root-bud
// mutation and NO root-push face, and the API sheet pins the work-
// around shape ("the row keeps its OWN parallel root-children registry
// ... declare FP_ROOT_CHILDREN or an equivalent and CITE it honestly").
// So root seats MIRROR OVER BOTH registries: every root-new leg calls
// dot_new_root (:754 — the 19b DOT_ROOTS seat stays honestly attached
// for the 19b readers, and the h :130-:134 latency-array ctor face
// rides the landed DotRoot ctor) AND seeds FP_ROOT_SEATS, the row's
// per-token seat mirror UNDER THE SAME u64 token; every root bud
// append/grow/re-seat mutates ONLY the row mirror (root_seat_with —
// the ONLY in-place root write surface in the row). The mirror is the
// honest cost of DotRoot's clone-by-value face, NEVER hidden. The C
// `void** existing_tree` read-modify slot (:162/:276/:371-:384) lands
// as the Option<u64> TOKEN slot threaded by the carriers (RuleGroup-
// Face.nfp_tree, the fp_a :79 h :79 seat, + the &mut arg faces).
// THE CALLOC-SLOT LAW rides DotBud.children (Vec<u64>): the landed
// record cannot carry a calloc'd NULL hole; the 19b dot_new_node/-
// new_root sequence counters PRE-increment (walked), so token 0 = the
// C calloc'd null slot — every `if (!child)` read (:211), the C's
// null-slot reads (new_sig :144 face, finalize :117) and the grow
// faces land as the honest FP_SLOT_NONE legs, cited at each site (the
// C reads the calloc'd 0 legitimately; the row NEVER reproduces a
// deref-through-null, the D3-receipt carrier law re-ridden).
//
// THE PROVIDER/SEAM LAWS (one bullet per face, each landed at ITS leg):
// (1) get_fp_content — the landed detection-fp-utils twin carries NONE
// of the faces this TU calls (WALKED, grep in src/detection/fp_utils.
// rs: get_fp_content 0, make_fast_pattern_only 0, is_fast_pattern_only
// 0, get_pm_type 0, has_service_rule_opt 0 — ONLY guess_service/Buf-
// ferMap/add_service_*/validate_services landed): get_fp_content LANDS
// as an INSTALLED fn-provider seat (its body belongs to the fp_utils /
// searcher row, fp_utils.cc :582-:642 cited, NEVER fabricated); make_
// fast_pattern_only / is_fast_pattern_only / get_pm_type / has_service
// _rule_opt / is_flowbit_setter land as CITED row-local literal bodies
// (the fp_utils.cc :644-:660 / :662-:672 / :88-:96 / :478-:501 / :674
// -:678 bodies ported over the landed records — no landed twin, no
// collision, no re-fork). (2) get_search_engine — the fp_a ENGINE_-
// PROVIDER seam STANDS AT the create legs (:602/:630 cite it; the real
// searcher ctor stays the manager/searcher rows, fp_a :351-:416).
// (3) prep_patterns + the serial Drain — the fp_d seats (:233-:272);
// the boot leg cites the thread-pool-drain-serial law at that home.
// (4) fpCreateServiceMaps — the populate body belongs to the service
// rule-map owner (MEASURED at the service_map sibling home :192-:227;
// the sheet's :232+ pointer lands at the SAME owner home — the cor-
// rection is reported); it lands as a CITED provider seam with an EMP-
// TY default this TU NEVER fabricates. (5) sorted names — the fp_b
// SORTED_NAME_PROVIDER seam + the snort-protocols home :59-:70 ind_map
// sort cite land at fp_print_service_rules (get_name_sorted WALKED 0).
// (6) the BufferMap seat — the fp_b FP_BUFFER_MAP thread_local drives
// the has_service_rule_opt :495 fp_utils leg. (7) the hyperscan blocks
// — the HAVE_HYPERSCAN token is ABSENT at the walked build (MEASURED,
// harness-pinned NF line): the :1608-:1611/:1623-:1626 blocks NEVER
// enter and ship as cited no-call seats over the fp_d serialize face.
// (8) the TRACE SINK — the C detection_trace seat is nullptr at the
// walked face (the detect-trace home cited; the harness NF line pins
// the nullptr-trace wall): EVERY trace_logf leg lands over ONE row
// thread_local sink, NO-OP by default; print_fp_info COMPUTES the hex/
// txt/opts strings (the harness K face pins get_pattern_info EXACTLY)
// and hands the finished message to the cited sink, which DROPS — the
// strings are real, the sink is cited, NOTHING fabricated prints.
// (9) the OPTION-HOST IDENTITY LAW — the C shares ONE void* between
// the dot-node option_data (:214 = opt_fp->ips_opt) and the fpAdd
// RuleGroupRule opt seat (:511 out-leg): the landed dot leg is Dot-
// OptionDataLeg::Option(Rc<RefCell<DotOptionHost>>) while OptFpList
// carries IpsOption (treenodes :152, the landed record) — DIFFERENT
// records, and the C compared ONE SHARED POINTER at :231/:236. The
// row keeps FP_OPT_HOST_SEATS: ONE canonical DotOptionHost Rc per dis-
// tinct IpsOption NAME (the C option_eq is strcmp(get_name()) — the
// landed ips-option home :86 comment walked — so per-name canonicali-
// zation makes the row's Rc::ptr_eq face mirror the C pointer identity
// as closely as the split records allow), cited at the dot-match legs
// (:231/:236) AND at the pm.fp_opt seat legs (:656/:691). With the
// zero-rule boot vectors the option arms NEVER FIRE (harness-pinned);
// the law is stated, not papered over.
// (10) OptFpList.isRelative MISSING (treenodes :148-:153 walked: the
// fields are option_func/opt_flags/opt_type/ips_opt/next): every
// `child->is_relative = opt_fp->isRelative` leg (:222/:249/:323) lands
// as the h :113 ctor-0 face on the dot node (the C value read has NO
// landed twin face), cited at each site; the relative_children bumps
// (:224-:225/:261-:262) therefore NEVER fire at this landing, and the
// :326 `assert(child->is_relative == false)` is trivially satisfied.
// Same law for `child->evaluate = opt_fp->OptTestFunc` (:215/:245/-
// :322): OptFpList.option_func landed as the () placeholder (treenodes
// :149) — the evaluate seat keeps the h :114 ctor-None face, cited.
//-------------------------------------------------------------------------

use std::collections::HashMap;

use crate::detection::detection_options::dot_new_root;
use crate::detection::parse_rule::get_rule_count;
use crate::detection::sfrim::rule_index_map_get;
use crate::framework::ips_option::IpsOption;
use crate::utils::cfmt::cfmt;

/// the calloc'd-null-slot twin (the calloc-slot law, header): the 19b
/// dot registries NEVER vend token 0 (the sequence counters pre-incre-
/// ment, walked), so 0 == the C ``bud->children[i] == nullptr`` face at
/// :211 (the no-child gate), the :236 loop read, the new_sig :142 read
/// and the finalize :117 read — every skip leg cites it.
const FP_SLOT_NONE: u64 = 0;

//-------------------------------------------------------------------------
// THE root-seat mirror (THE seat-mirror-law registry — the FP_ROOT_
// CHILDREN-equivalent the sheet names; per-token seat carrying the h
// :89-:92 bud legs ONLY, since only the bud pair is mutated).
//-------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct FpRootSeat {
    bud: DotBud, // h :89-:92 (the 19b DotBud record REUSED, never re-forked)
}

thread_local! {
    /// THE row root-children registry (the seat-mirror law): keyed by
    /// the dot_new_root token; the ONLY in-place root write surface in
    /// the whole row (the DotRoot clone-by-value wall, header law).
    static FP_ROOT_SEATS: RefCell<HashMap<u64, FpRootSeat>> =
        RefCell::new(HashMap::new());
}

/// THE paired root attach (:163/:382 `new detection_option_tree_root_
/// t(otn)`, h :130-:134 bud(0, otn) + the latency-array ctor face):
/// dot_new_root :754 (the 19b DOT_ROOTS seat, honestly attached — the
/// h :133 instance_max latency array rides the landed DotRoot ctor) +
/// the FP_ROOT_SEATS mirror under the SAME token (the seat-mirror law).
/// The C stores the root pointer into *existing_tree — the token slot
/// lands at the caller (Option<u64>, the header's tree-token law).
fn fp_root_new_seat(otn: &OtnHandle) -> u64 {
    let tok = dot_new_root(0, Some(otn.clone()));
    let seat = FpRootSeat { bud: DotBud::new_num(0, Some(otn.clone())) }; // h :96-:97 (num, otn) bud ctor twin
    FP_ROOT_SEATS.with(|m| {
        m.borrow_mut().insert(tok, seat);
    });
    tok
}

/// the row in-place root mutation face (the root-mirror truth; the
/// 19b DOT_ROOTS seat is NEVER mutated in place, the clone wall cited).
fn root_seat_with<T, F: FnOnce(&mut FpRootSeat) -> T>(tok: u64, f: F) -> T {
    FP_ROOT_SEATS.with(|m| f(m.borrow_mut().get_mut(&tok).expect("root seat present")))
}

/// the root-mirror drop face (the 19b DOT_ROOTS seat leaves through
/// the landed free face — the fp_a agent free_tree slot fp_b :54/:63
/// names it; the row mirror leaves under the SAME token).
pub fn fp_root_seat_drop(tok: u64) {
    FP_ROOT_SEATS.with(|m| {
        m.borrow_mut().remove(&tok);
    });
}

//-------------------------------------------------------------------------
// THE bud two-face walk record: the C `detection_option_tree_bud_t*
// bud` LOCAL POINTER (:166 `bud = root`, :267 `bud = child`, :301 `bud
// = child`) aliases EITHER the root (the row mirror) OR a dot node
// (the 19b DOT_NODES Rc) — the seat-mirror law's walk face lands as
// this two-variant carrier; EVERY method below matches the two regi-
// stries explicitly (that match IS the mirror, cited).
//-------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub enum FpBud {
    Root(u64), // the FP_ROOT_SEATS mirror token (root seat)
    Node(u64), // the 19b DOT_NODES handle (node seat, the Rc law)
}

/// the 19b node-seat read face (the Rc graph — dot seats need NO
/// mirror, the node half of the seat-mirror law; kept as one named
/// face so the cite lands once for EVERY dot-node read below).
fn node_get(h: u64) -> Option<Rc<RefCell<DotNode>>> {
    dot_node_get(h) // :741
}

impl FpBud {
    /// ``bud->num_children`` read (h :90). The mirror match below is the
    /// seat-mirror law in its plainest form (root = row seat, node =
    /// landed Rc).
    fn num_children(self) -> usize {
        match self {
            FpBud::Root(tok) => FP_ROOT_SEATS.with(|m| {
                m.borrow()
                    .get(&tok)
                    .map(|s| s.bud.num_children.max(0) as usize)
                    .unwrap_or(0)
            }),
            FpBud::Node(h) => node_get(h)
                .map(|n| n.borrow().bud.num_children.max(0) as usize)
                .unwrap_or(0),
        }
    }
    /// :304 ``bud->num_children = fbss_num`` (the after-leaf re-seat).
    fn set_num_children(self, n: usize) {
        let n = n as i32;
        match self {
            FpBud::Root(tok) => root_seat_with(tok, |s| s.bud.num_children = n),
            FpBud::Node(h) => {
                if let Some(nd) = node_get(h) {
                    nd.borrow_mut().bud.num_children = n;
                }
            }
        }
    }
    /// :316 ``bud->num_children--`` (the after-leaf guard arm's keep-
    /// ping leg — the C assert(false) face cites at the call; the
    /// NDEBUG build's decrement rides HERE).
    fn dec_num_children(self) {
        match self {
            FpBud::Root(tok) => root_seat_with(tok, |s| s.bud.num_children -= 1),
            FpBud::Node(h) => {
                if let Some(nd) = node_get(h) {
                    nd.borrow_mut().bud.num_children -= 1;
                }
            }
        }
    }
    /// ``bud->children[i]`` read — FP_SLOT_NONE == the calloc'd null
    /// slot (the calloc-slot law).
    fn child_at(self, i: usize) -> u64 {
        match self {
            FpBud::Root(tok) => FP_ROOT_SEATS.with(|m| {
                m.borrow()
                    .get(&tok)
                    .and_then(|s| s.bud.children.get(i).copied())
                    .unwrap_or(FP_SLOT_NONE)
            }),
            FpBud::Node(h) => node_get(h)
                .and_then(|n| n.borrow().bud.children.get(i).copied())
                .unwrap_or(FP_SLOT_NONE),
        }
    }
    /// :215-:217 ``bud->children[i] = child`` (the no-child seat leg)
    /// and :324 ``bud->children[i++] = child`` (the after-leaf legs).
    fn set_child(self, i: usize, child: u64) {
        match self {
            FpBud::Root(tok) => root_seat_with(tok, |s| {
                if let Some(slot) = s.bud.children.get_mut(i) {
                    *slot = child;
                }
            }),
            FpBud::Node(h) => {
                if let Some(nd) = node_get(h)
                    && let Some(slot) = nd.borrow_mut().bud.children.get_mut(i) {
                        *slot = child;
                    }
            }
        }
    }
    /// :293 ``bud->children[bud->num_children - 1] = child`` (set-last).
    fn set_last(self, child: u64) {
        match self {
            FpBud::Root(tok) => {
                let n = self.num_children();
                if n > 0 {
                    root_seat_with(tok, |s| {
                        if let Some(slot) = s.bud.children.get_mut(n - 1) {
                            *slot = child;
                        }
                    });
                }
            }
            FpBud::Node(h) => {
                let n = self.num_children();
                if n > 0
                    && let Some(nd) = node_get(h)
                        && let Some(slot) = nd.borrow_mut().bud.children.get_mut(n - 1) {
                            *slot = child;
                        }
            }
        }
    }
    /// :171-:173 the entry alloc: `bud->num_children++; bud->children =
    /// snort_calloc(num_children, ...)` — from the empty ROOT face this
    /// pushes ONE null slot (the calloc-slot law); the C nullptr-vs-
    /// alloc gate ``if (!bud->children)`` (:169/:282 face) lands on the
    /// num==0 face (root ctor num 0 + array nullptr, h :95; the children
    /// array size == num_children invariant walked EXACT through the
    /// realloc-copy legs :252-:258/:286-:291).
    fn alloc_one(self) {
        match self {
            FpBud::Root(tok) => root_seat_with(tok, |s| {
                s.bud.num_children += 1; // :171
                while (s.bud.children.len() as i32) < s.bud.num_children {
                    s.bud.children.push(FP_SLOT_NONE); // :172-:173 the calloc face
                }
            }),
            FpBud::Node(h) => {
                if let Some(nd) = node_get(h) {
                    let mut b = nd.borrow_mut();
                    b.bud.num_children += 1; // :219
                    while (b.bud.children.len() as i32) < b.bud.num_children {
                        b.bud.children.push(FP_SLOT_NONE); // :220-:221 the calloc face
                    }
                }
            }
        }
    }
    /// :305-:306 ``bud->children = snort_calloc(bud->num_children, ...)``
    /// OVER the fresh leaf's nullptr array (the leaf ctor faces num 0,
    /// h :105): full re-calloc face (the calloc-slot law).
    fn recalloc_children(self) {
        match self {
            FpBud::Root(tok) => root_seat_with(tok, |s| {
                s.bud.children.clear();
                s.bud.children.resize(s.bud.num_children.max(0) as usize, FP_SLOT_NONE);
            }),
            FpBud::Node(h) => {
                if let Some(nd) = node_get(h) {
                    let mut b = nd.borrow_mut();
                    let n = b.bud.num_children.max(0) as usize;
                    b.bud.children.clear();
                    b.bud.children.resize(n, FP_SLOT_NONE);
                }
            }
        }
    }
    /// :251-:259 (and the :286-:292 leaf twin) GROW: `bud->num_children
    /// ++; calloc copy (the memcpy :254-:255 keeps array order == Vec
    /// order, the child-array order law); snort_free old;` — the push
    /// face (the set-last rides set_child/set_last at the calls).
    fn grow(self) {
        match self {
            FpBud::Root(tok) => root_seat_with(tok, |s| {
                s.bud.num_children += 1; // :251
                s.bud.children.push(FP_SLOT_NONE); // :252-:258
            }),
            FpBud::Node(h) => {
                if let Some(nd) = node_get(h) {
                    let mut b = nd.borrow_mut();
                    b.bud.num_children += 1; // :285
                    b.bud.children.push(FP_SLOT_NONE); // :286-:291
                }
            }
        }
    }

    /// :224-:225 / :261-:262 `if (child->is_relative) bud->relative_
    /// children++;` (h :89 seat).
    fn rel_bump(self) {
        match self {
            FpBud::Root(tok) => root_seat_with(tok, |s| s.bud.relative_children += 1),
            FpBud::Node(h) => {
                if let Some(nd) = node_get(h) {
                    nd.borrow_mut().bud.relative_children += 1;
                }
            }
        }
    }
}
//-------------------------------------------------------------------------
// THE row-side fp_utils twins the ladder calls (provider-seam law (1),
// header): the landed fp_utils twin names NONE of these faces — the
// provider seat + the cited row-local bodies land HERE, next to the
// fpAddRuleGroupRule leg (:490-:736) that names them.
//-------------------------------------------------------------------------

/// the get_fp_content provider face (fp_utils.cc :582-:642 — the out-
/// refs OptFpList*& node / IpsOption*& fp_opt / bool& exclude land as
/// the tuple legs; ``srvc`` rides the C ``srvc != nullptr`` bool leg :
/// :511). NO provider installed = the EMPTY + exclude=false face (:513
/// !empty gate + :728 exclude gate then both take their FALSE arms —
/// the boot falls straight to the :732 no-content leg, the zero-rule /
/// zero-content harness face; provider body = the fp_utils/searcher
/// row, NEVER fabricated).
/// the get_fp_content payload face (clippy type-complexity alias law;
/// the (pmv, main-ofp, fp_opt, exclude) tuple of fp_utils.h :48-:52 /
/// :588/:629/:638/:641 legs).
pub type FpContentFace = (
    Vec<Rc<RefCell<FpPatternFace>>>,      // the PatternMatchVector pmv (:588)
    Option<Rc<RefCell<OptFpList>>>,       // OptFpList*& node (:629)
    Option<Rc<RefCell<DotOptionHost>>>,   // IpsOption*& fp_opt on the landed OPTION-HOST face (:638)
    bool,                                 // exclude (:641)
);
pub type FpContentProvider = fn(
    &Rc<RefCell<OptTreeNode>>,
    bool, // srvc != nullptr (the :511 leg)
    bool, // only_literals (the :510 leg)
) -> FpContentFace;

thread_local! {
    static FP_CONTENT_PROVIDER: RefCell<Option<FpContentProvider>> =
        const { RefCell::new(None) };
}
pub fn set_fp_content_provider(p: Option<FpContentProvider>) {
    FP_CONTENT_PROVIDER.with(|s| *s.borrow_mut() = p);
}

/// the :511/:530 call face over the seat (the NO-provider empty face
/// cited at the type above; :530 passes srvc — the same bool face).
fn get_fp_content(
    otn: &OtnHandle,
    srvc_present: bool,
    only_literals: bool,
) -> FpContentFace {
    FP_CONTENT_PROVIDER.with(|s| match *s.borrow() {
        Some(f) => f(otn, srvc_present, only_literals),
        // the empty face: pmv empty (:513 false leg), exclude false
        // (:728 false leg -> the :732 add_nfp_rule leg stands):
        None => (Vec::new(), None, None, false),
    })
}

/// P2t: the CONTENT-PROVIDER body (the ground `get_fp_content` fp_utils.cc
/// :582-:645 twin). The ground walks `otn->opt_func` to pick the single
/// best `FpSelector`; the port's option-walk is owned by the dot tree, so
/// the row reads the rule's LITERALS off the content-literals seat
/// (`FP_CONTENT_LITERAL_SEAT`, the `RuleCoreState.literal_contents_by_rule`
/// clone installed at fp_create.rs:4848) keyed by `(gid, sid)` — the SAME
/// key face `fp_seat_content_gate` reads at :4193. One `FpPatternFace` per
/// literal: the primary pattern is pushed LAST (the ground :641
/// `pmds.emplace_back(best.pmd)` order), each carrying `PMD_LITERAL`
/// (+ `PMD_NO_CASE` when the literal is nocase) so `make_fast_pattern_only`
/// and the add-ladder read a literal fast-pattern face. The `ofp` / `fp_opt`
/// out-legs land `None` (the ground `OptFpList*` / `IpsOption*` seats are
/// owned by the dot tree; the ladder's `opt`-is-None face at :3253 already
/// rides the `"pkt_data"` name), and `exclude` is `false` (the ground's
/// service-exclusion leg needs the service-map seat the row never lands).
/// `only_literals` is accepted for signature parity with the ground's
/// selector leg — the literals seat is already literal-only, so both arms
/// read the same rail.
/// P2t content provider (the ground get_fp_content twin, fp_utils.cc:
/// :582-:645) over the literals seat. PRODUCTION POSTURE: NOT installed
/// by the boot (MEASURED: installing it starves `nfp_rules` of the
/// content rules and the port's route-(b) dot-tree walk loses its fire
/// authority — repro 2/1 -> 0/0; the cite block at fp_install_content_
/// seat). Twin-proven only (tests/p2t_engine_drive_parity_test.rs test
/// (b)): installed there it proves the engine drive is reachable —
/// pm_list populates, create_normal_mpse runs, the engine records.
pub fn fp_literals_content_provider(
    otn: &Rc<RefCell<OptTreeNode>>,
    _srvc: bool,
    _only_literals: bool,
) -> FpContentFace {
    let (gid, sid) = {
        let o = otn.borrow();
        (o.sigInfo.gid, o.sigInfo.sid)
    };
    let lcs = match FP_CONTENT_LITERAL_SEAT.with(|s| s.borrow().get(&(gid, sid)).cloned()) {
        Some(l) if !l.is_empty() => l,
        _ => return (Vec::new(), None, None, false),
    };
    // P2x AC-GATE (the repro-safety law): feed ONLY AC-expressible rules to
    // the engine route. A window/negate rule (depth/offset/distance/negate)
    // returns the EMPTY face here, so it takes the :732 add_nfp_rule leg and
    // KEEPS `nfp_rules` — route-(b) stays its fire authority. This is exactly
    // the drain's guard 1 (ac_expressible_keys, matcher.rs:450): a rule the
    // drain cannot decide must never leave `nfp_rules`. The pre-P2x wall was a
    // NAIVE install that fed window rules too -> they starved out of
    // `nfp_rules` -> route-(b) silent AND the drain refused them -> repro
    // 2/1 -> 0/0. Gating to AC-expressible moves ONLY the rules the drain CAN
    // decide (the P2b engine already compiles them from the same literals
    // seat, mpse_from_rules.rs:530) onto the drain fire authority.
    if !crate::detection::matcher::ac_expressible(&lcs) {
        return (Vec::new(), None, None, false);
    }
    let mut pmv: Vec<Rc<RefCell<FpPatternFace>>> = Vec::new();
    for lc in lcs.iter() {
        if !lc.feasible || lc.pattern.is_empty() {
            continue; // the infeasible/empty literal arm (parse_rule.rs:1101)
        }
        let size = lc.pattern.len() as u32;
        let mut face = FpPatternFace {
            pattern_buf: lc.pattern.clone(),
            pattern_size: size,
            offset: lc.offset as i32,
            depth: lc.depth as u32,
            flags: PMD_LITERAL,
            mpse_flags: 0,
            fp_offset: 0,
            fp_length: 0,
            sticky_buf: String::new(),
        };
        if lc.nocase {
            face.set_no_case(); // :106-setter leg (the PMD_NO_CASE bit)
        }
        if lc.negate {
            face.flags |= PMD_NEGATED; // :103 arm (the negated-literal leg)
        }
        pmv.push(Rc::new(RefCell::new(face)));
    }
    if pmv.is_empty() {
        return (Vec::new(), None, None, false);
    }
    // the ground :641 order: primary LAST. The literals seat order is the
    // rule's content order; the row keeps it (the selector's "best" pick
    // is the dot tree's, cited) — the primary is the last literal, so the
    // add-ladder's `pmv.pop()` (:3225 main_pmd) reads it first.
    (pmv, None, None, false)
}

/// P2t STEP 1+2 install face (the boot calls it at fp_create.rs:4848,
/// next to install_content_literal_seat; the twin tests call it too).
/// Ground: fp_create.cc:504-511 — the ladder reads
/// `fp->get_search_api()` off the sc FastPatternConfig seat (built at
/// spine_world.rs:1137, whose ctor resolves `ac_bnfa`, fp_config.cc:43)
/// and hands it to the provider leg (:511 `get_fp_content`) + the create
/// legs (:602). The COUPLING LAW: the provider seat and the carrier api
/// land TOGETHER or not at all — a live provider over a null api seat
/// would walk the :3177 gate into the :604 "Failed to create normal
/// pattern matcher" ParseError arm (stderr), while the inert empty-pmv
/// face is the no-regression posture (the pre-P2t behavior). Returns
/// whether the seat pair landed (the twin-test assertion face).
pub fn fp_install_content_seat(sc: &SnortConfig) -> bool {
    let bridge: Option<Rc<MpseApiFace>> = sc
        .fast_pattern_config
        .as_ref()
        .and_then(|f| MpseManager::api_face_from_raw(f.get_search_api()).map(Rc::new));
    let Some(api) = bridge else {
        return false; // the null-api arm: NOTHING installs (the inert face)
    };
    // the carrier install (the fp_b :208-:214 carrier stand): the seat is
    // the const default at this point (install_fp_config has zero other
    // callers — MEASURED), so the rebuild carries default + the api only.
    let mut cfg = FpConfigFace::default();
    cfg.search_api = Some(api);
    install_fp_config(cfg);
    // P2t PRODUCTION POSTURE (MEASURED): the boot lands the BRIDGE ONLY —
    // the provider seat is NOT installed here. Installing
    // fp_literals_content_provider in production STARVES `nfp_rules` of
    // the content rules (they take the :724 add_rule early-return instead
    // of the :732 add_nfp_rule leg), and the port's dot-tree build — the
    // route-(b) FIRE AUTHORITY — walks ONLY `nfp_rules` (the tree-build
    // block below; the ground twin fp_create.cc:460-:474). Ground reaches
    // the content rules' trees through the search-engine `setup`/pmx
    // callback (fp_create.cc:375-:390 pmx_create_tree leg) — a leg the
    // port's MkRowEngine never ported. MEASURED: provider+bridge -> repro
    // 2/1 -> 0/0; bridge-only -> 2/1 intact (inert: no provider = empty
    // pmv = no engine). The provider install stays twin-proven only
    // (tests/p2t_engine_drive_parity_test.rs); the fire-authority switch +
    // the pmx tree leg are the LATER unit.
    true
}

// THE option-host identity seat (the identity law, header (9)): the C
// shares ONE void* between the dot-node option_data (:214), the
// PatternMatcher fp_opt seat (:656/:691) and the get_fp_content out-
// leg (:638), and compared ONE SHARED POINTER at :231/:236. The row
// canonicalizes ONE DotOptionHost Rc per distinct IpsOption NAME (the
// landed option_eq face IS strcmp(get_name()) — the ips-option home
// comment walked — so name-keyed canonicalization PRESERVES the C's
// pointer-identity semantics for every option set the C treats equal;
// the split records DotOptionHost-vs-IpsOption are the deviation, cited
// here ONCE; zero-rule boot vectors NEVER reach the arms — harness-
// pinned).
thread_local! {
    static FP_OPT_HOST_SEATS: RefCell<HashMap<String, Rc<RefCell<DotOptionHost>>>> =
        RefCell::new(HashMap::new());
}

fn canonical_option_host(ips: &Rc<RefCell<IpsOption>>) -> Rc<RefCell<DotOptionHost>> {
    let key = ips.borrow().get_name().to_string();
    FP_OPT_HOST_SEATS.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(h) = m.get(&key) {
            return h.clone(); // the ptr-identity mirror face
        }
        let host = Rc::new(RefCell::new(DotOptionHost {
            base: ips.borrow().clone(), // the landed identity record (the name/type ctor legs)
            cursor_type: ips.borrow().get_cursor_type(), // the get_cursor_type face ride
            retry_face: None,     // the ips-option home base-false face
            pattern: None,        // the base nullptr get_pattern face
            flowbits_setter: false, // the 19b SEAM seat default face
        }));
        m.insert(key, host.clone());
        host
    })
}

/// fp_utils.cc :674-:678 ``is_flowbit_setter`` — the C face is `ofp->
/// type == RULE_OPTION_TYPE_FLOWBIT and flowbits_setter(ofp->ips_opt)`.
/// The flowbits_setter(void*) seam sits on the landed DotOptionHost (:
/// 458/:478), NOT on the OptFpList/IpsOption face the C reads — NO seam
/// face landed there, so this lands as the TYPE-ONLY proxy arm (the
/// sheet's face law, cited honest: a no-rule boot NEVER exercises the
/// seam — the vectors pin the EMPTY arms).
fn is_flowbit_setter(ofl: &OptFpList) -> bool {
    ofl.opt_type == OptionType::Flowbit // the type leg; the flowbits_setter seam leg = the cited proxy
    // seam law: ofl.type == RULE_OPTION_TYPE_FLOWBIT
}

/// fp_utils.cc :644-:660 ``make_fast_pattern_only(ofp, pmd)`` — LITERAL
/// row-local body (no landed twin, provider law (1)). :657-:659 the C
/// reads ``ofp->next->ips_opt->is_relative()`` — the landed IpsOption car-
/// ries NO is_relative face (walked) = the C++ VIRTUAL BASE face (false);
/// cited at the arm (the OptFpList.isRelative law, header (10)).
fn make_fast_pattern_only(ofp: &Option<Rc<RefCell<OptFpList>>>, pmd: &Rc<RefCell<FpPatternFace>>) -> bool {
    let p = pmd.borrow();
    if p.fp_offset != 0 || (p.fp_length != 0 && p.pattern_size != p.fp_length as u32) {
        return false; // :645-:646
    }
    // :648-:651 FIXIT-L cite: the no_case consideration is mpse-specific
    if p.is_relative() || p.is_negated() || p.offset != 0 || p.depth != 0 || !p.is_no_case() || p.is_sub_section() {
        return false;
    }
    // :656 `ofp = ofp->next` (the C reads next WITHOUT a null gate —
    // the calloc/null UB face the row never reproduces; Option face)
    let next = ofp.as_ref().and_then(|f| f.borrow().next.clone());
    if let Some(nx) = next
        && nx.borrow().ips_opt.is_some() {
            // :657 the C && ofp->ips_opt->is_relative() — the landed
            // IpsOption face has NO is_relative: the C++ base virtual
            // returns false; the FALSE arm stands (cited, header (10)).
            // The C's TRUE arm (bail) is UNREACHABLE at this landing.
        }
    true // :659-:660
}

/// fp_utils.cc :662-:672 ``is_fast_pattern_only(otn, ofp, mpse_type)`` —
/// the C compares ``otn->normal_fp_only == ofp`` / `otn->offload_fp_only
/// == ofp` POINTER seats. The landed treenodes seats normal_fp_only/
/// offload_fp_only = Vec(()) placeholders (treenodes :284-:285 WALKED —
/// the OptFpList* seat face NEVER landed; the fpAddRuleGroupRule write
/// legs :652/:687 land as CITED placeholder no-writes — the seat-
/// placeholder law) → both compares read the placeholder face = NOT-
/// EQUAL, false. Cited honest face; the zero-rule harness vectors pin
/// the arms EMPTY.
fn is_fast_pattern_only(otn: &OptTreeNode, ofp: &Option<Rc<RefCell<OptFpList>>>, mpse_type: MpseType) -> bool {
    let _ = (otn, ofp, mpse_type); // the :664/:669 pointer seats have no
        // landed twin face (the placeholder seats; law above)
    false // the placeholder read face
}

/// fp_utils.cc :88-:96 ``get_pm_type(buf)`` — LITERAL row-local body (no
/// landed twin, provider law (1)).
fn get_pm_type(buf: &str) -> PmType {
    if buf == "pkt_data" || buf == "raw_data" {
        return PmType::PmtPkt; // :90-:91
    }
    if buf == "file_data" {
        return PmType::PmtFile; // :93-:94
    }
    PmType::PmtPdu // :96
}

/// fp_utils.cc :478-:501 ``has_service_rule_opt(otn)`` — LITERAL row-
/// local body over the LANDED guess_service (fp_utils twin :51, fp_a
/// import) + the fp_b FP_BUFFER_MAP seat (provider law (6); the
/// :495 get_num_services leg rides the row BufferMap seat — the C file-
/// static buffer_map read face, cited at that seat's home fp_b :188-:-
/// :197). The C walks the opt_func chain reading `ips_opt->get_cursor_
/// type()/get_name()` DIRECTLY — the row's Dot chain (the C walks OptFp-
/// List*, the identity law (9): the cursor face on the landed twins rides
/// the canonical DotOptionHost seat built off the IpsOption base: the
/// landed IpsOption::get_cursor_type is the BASE face CatNone (ips-op-
/// tion home :96-:98 walked) — every option the chain carries reads the
/// base CAT_NONE face unless a host seat carries the override: the row
/// reads the CANONICAL HOST seat's cursor_type leg (the same Rc the C's
/// shared void* names), cite once.
fn has_service_rule_opt(otn: &OptTreeNode) -> bool {
    let mut ofl = otn.opt_func.clone();
    while let Some(f) = ofl {
        let ips = f.borrow().ips_opt.clone();
        let Some(ips) = ips else { ofl = f.borrow().next.clone(); continue }; // :481-:483
        let cat = canonical_option_host(&ips).borrow().cursor_type; // the shared-seat cursor face
        let s = ips.borrow().get_name(); // :485
        if cat <= CursorActionType::CatAdjust {
            // :487-:489 guess_service != nullptr (the landed twin leg)
            if guess_service(s).is_some() {
                return true;
            }
            ofl = f.borrow().next.clone(); // :491 continue
            continue;
        }
        // :494-:495 get_num_services(s) != 0 (the BufferMap seat leg)
        if FP_BUFFER_MAP.with(|b| b.borrow().get_num_services(s) != 0) {
            return true;
        }
        ofl = f.borrow().next.clone();
    }
    false // :500
}

// the SfList<u64> token-payload LAW + identity registry: the C's SF_(-
// LIST payloads are OptTreeNode* raw pointers (:1252-:1254 walk faces)
// — the landed sf-list twin is SfList<u64> (fp_d :17 OtnSfList), so the
// row keeps a token -> OtnHandle registry; the service-map populate
// provider (below, law (4)) is what inserts seats; with NO provider the
// tables are EMPTY and every walk arm is harness-pinned dead (cited).
thread_local! {
    static FP_OTN_SEATS: RefCell<HashMap<u64, OtnHandle>> = RefCell::new(HashMap::new());
}
pub fn install_otn_token_seat(tok: u64, otn: &OtnHandle) {
    FP_OTN_SEATS.with(|m| {
        m.borrow_mut().insert(tok, otn.clone());
    });
}
fn otn_from_token(tok: u64) -> Option<OtnHandle> {
    FP_OTN_SEATS.with(|m| m.borrow().get(&tok).cloned())
}

/// fpCreateServiceMaps (the service rule-map owner's populate body —
/// provider law (4): MEASURED at the service-map sibling home :192-:227
/// (the sheet's :232+ pointer lands at the SAME owner home; the service-
/// map walk legs :196-:268 pin the add-Otn direction gates). NOT re-
/// forked here — CITED provider seam; NO provider = populate NOTHING
/// (the empty srmm face every :1350/:1375/:1518 walk then reads EMPTY,
/// the harness-pinned zero-service boot).
pub type ServiceMapProvider = fn(&mut FpWorld<'_>, &SnortConfig);
thread_local! {
    static FP_SERVICE_POPULATE: RefCell<Option<ServiceMapProvider>> =
        const { RefCell::new(None) };
}
pub fn set_service_map_provider(p: Option<ServiceMapProvider>) {
    FP_SERVICE_POPULATE.with(|s| *s.borrow_mut() = p);
}

// [19l rider] the service-map owner's provider legs read the sc seats
// through PUBLIC snapshot faces (the FP_SC_OTN_MAP / FP_BOOT_TABLES
// thread-locals are private; the 19c seam fn(&mut FpWorld, &SnortConfig)
// carries neither). The snapshot order = the entries_snapshot law (the
// C GHash find_first/find_next walk order, the fp_create :1281 walk-
// order deviation re-cited); the srmm leg hands the owner TU a borrow
// of the FP_BOOT_TABLES srmm carrier for the duration of the populate
// call (the boot installs the New seat at :1515 BEFORE the :4120
// provider call and frees at :1528 AFTER — the seat is ALWAYS present
// while the provider runs; the None face = the harness-pinned zero-
// service boot, the arm lands NOTHING).
/// the sc->otn_map snapshot (the cc :194-:196 find_first/find_next walk
/// face over the landed OtnMap entries; EMPTY when no seats installed).
pub fn fp_sc_otn_map_snapshot() -> Vec<crate::detection::treenodes::OtnHandle> {
    FP_SC_OTN_MAP.with(|m| m.borrow().entries_snapshot())
}
/// the FP_BOOT_TABLES srmm carrier read leg: Some(&SrmmTableFace) while
/// the boot holds the seat (the :1515 New .. :1528 free bracket), None
/// on the un-booted face (the provider arm then lands NOTHING).
pub fn with_boot_srmm<R>(f: impl FnOnce(Option<&SrmmTableFace>) -> R) -> R {
    FP_BOOT_TABLES.with(|t| f(t.borrow().srmm_table.as_ref()))
}
/// the FP_BOOT_TABLES srmm carrier write leg (the populate walk mutates
/// the to_srv/to_cli GHash pairs in place; the seat must be Some — the
/// boot's :1515 New face; the None face = the arm lands NOTHING).
pub fn with_boot_srmm_mut<F: FnOnce(&mut SrmmTableFace)>(f: F) {
    FP_BOOT_TABLES.with(|t| {
        if let Some(tb) = t.borrow_mut().srmm_table.as_mut() {
            f(tb);
        }
    });
}

// the sc->fast_pattern_config CARRIER seat (fp_b :208-:214 declares
// the carrier stand and its deviation; the C reads sc's POINTER seat
// at :1017/:1092/:1127/:1311/:1513/:1561 — the row threads the value
// through FP_FP_CONFIG + the explicit &-args on every leg, cited).
thread_local! {
    static FP_FP_CONFIG: RefCell<FpConfigFace> = const { RefCell::new(FpConfigFace {
        search_api: None, offload_search_api: None, max_pattern_len: 0, split_any_any: false,
        debug_print_rule_group_build_details: false, debug_mode: false, rule_db_dir: String::new(),
        num_patterns_truncated: 0,
    }) };
}
pub fn install_fp_config(fp: FpConfigFace) {
    FP_FP_CONFIG.with(|s| *s.borrow_mut() = fp);
}

/// THE trace-sink seat (law (8)): the C trace_logf(detection_trace,
/// TRACE_OPTION_TREE/TRACE_FP_INFO, ...) legs (:128/:1710) ride the
/// detect-trace home — at the walked face detection_trace is nullptr
/// (the harness NF line pins the wall) so NOTHING prints. The row sink
/// is a thread_local fn slot, NO-OP default; the message STRINGS land
/// computed and are HANDED to the sink, which DROPS. Cite ONCE here.
pub type TraceSink = fn(&str);
thread_local! {
    static FP_TRACE_SINK: RefCell<Option<TraceSink>> = const { RefCell::new(None) };
}
pub fn set_trace_sink(s: Option<TraceSink>) {
    FP_TRACE_SINK.with(|t| *t.borrow_mut() = s);
}
fn trace_logf(msg: String) {
    FP_TRACE_SINK.with(|t| {
        if let Some(f) = *t.borrow() {
            f(&msg); // the installed seam (the 19b empty-print precedent
        }      // shape: NOTHING prints at the walked nullptr-trace face)
    });
}

// the PortIteratorData face (the C struct :799-:815: `set(int port,
// void* pv) { pid->array[port] = pid->group; }` + the array/group pair)
// — the struct lands as the ROW CLOSURE at the :851-:852/:875-:876
// legs: the captured (array, group) pair is the pid seat, the static
// set(port,pv) dispatch is the FnMut face the fp_d port_object2_iterate
// driver calls. The cite lives at the closure legs; no dead record.
//
//-------------------------------------------------------------------------
// fixup_tree — cc :80-:108.
//-------------------------------------------------------------------------

/// :80-:108 the otn-stamp walk. ``dot->num_children`` = the bud h :90
/// leg; dot->option_type = h :111; the ``dot->otn`` writes (:88/:101)
/// land on the bud otn seat h :92 (the DotNode has NO standalone otn —
/// the base-class leg); the child handles ride the node Rc face (the
/// seat-mirror law's NODE half). FP_SLOT_NONE skips cite the calloc-
/// slot law (the C :96/:105 reads the calloc'd slot faces legitimately;
/// the row NEVER derefs null — D3-receipt carrier law re-ridden).
pub fn fixup_tree(dot: u64, branched: bool, contents: usize) -> Option<OtnHandle> {
    let node = node_get(dot)?;
    let num_children = { node.borrow().bud.num_children.max(0) as usize }; // h :90
    let option_type = node.borrow().option_type; // h :111
    // :83 `dot->num_children == 0 or option_type == LEAF_NODE`
    if num_children == 0 || option_type == OptionType::LeafNode {
        if !branched && contents != 0 {
            // :85-:86 return (OptTreeNode*)dot->option_data (the Leaf
            // leg only — the non-leaf leg's cast faces the C's UB that
            // way only when a leaf option_type lies; the Leaf leg stands):
            if let DotOptionDataLeg::Leaf(otn) = &node.borrow().option_data {
                return Some(otn.clone());
            }
            return None;
        }
        // :88 dot->otn = (OptTreeNode*)dot->option_data (the bud otn
        // seat h :92 write; the Leaf leg face):
        // P2h fix: the option_data clone ends the borrow BEFORE the
        // bud.otn borrow_mut (same latent double-borrow face as the
        // print_nfp_info leg; only reachable once rule groups exist).
        let leaf_otn = match node.borrow().option_data.clone() {
            DotOptionDataLeg::Leaf(otn) => Some(otn),
            _ => None,
        };
        if let Some(otn) = leaf_otn {
            node.borrow_mut().bud.otn = Some(otn);
        }
        return None; // :89
    }
    if num_children == 1 {
        // :93-:94 `if option_type == CONTENT ++contents`
        let contents = if option_type == OptionType::Content { contents + 1 } else { contents };
        // :96 fixup_tree(dot->children[0], false, contents)
        let child = node.borrow().bud.children.first().copied().unwrap_or(FP_SLOT_NONE);
        let otn = if child != FP_SLOT_NONE { fixup_tree(child, false, contents) } else { None };
        if !branched && contents > 1 {
            return otn; // :98-:99
        }
        // :101 dot->otn = otn
        node.borrow_mut().bud.otn = otn;
        return None; // :102
    }
    // :104-:105 the branched fan-out (contents reset 0 per child)
    for i in 0..num_children {
        let child = node.borrow().bud.children.get(i).copied().unwrap_or(FP_SLOT_NONE);
        if child != FP_SLOT_NONE {
            // (the calloc'd null slot reads as the skip face, cited)
            fixup_tree(child, true, 0);
        }
    }
    None // :107
}

//-------------------------------------------------------------------------
// finalize_detection_option_tree — cc :110-:136.
//-------------------------------------------------------------------------

/// :110-:136 the dup-fold + stamp + trace pass over ONE root. The root
/// seat rides the ROW mirror (the seat-mirror law's ROOT half — the
/// children re-seat :122 needs in-place mutation the 19b DotRoot clone
/// cannot give, cited); the 19b DOT_ROOTS seat stays attached (the fp_
/// root_new_seat pair). :112 ``!root`` lands as the missing-token face
/// (the Option token is NOT here — the caller hands the u64; the C's
/// nullptr arg face cites the Option<u64> carrier at nfp_tree :470).
pub fn finalize_detection_option_tree(sc: &SnortConfig, root: u64) -> i32 {
    if root == 0 {
        // :112-:113 the C `if (!root) return -1` face (the token 0 =
        // the C null tree-pointer seat at pg->nfp_tree before creation —
        // the calloc-slot law's tree face):
        return -1;
    }
    if root_seat_with(root, |s| s.bud.num_children).max(0) == 0 {
        // :115 the C for-loop head (the num_children == 0 face: the
        // loop body below never runs; the C's guard reads the seat,
        // walked exactly):
        let _ = root_seat_with(root, |s| s.bud.num_children);
    }
    let num = root_seat_with(root, |s| s.bud.num_children.max(0) as usize);
    for i in 0..num {
        let node = root_seat_with(root, |s| s.bud.children.get(i).copied().unwrap_or(FP_SLOT_NONE)); // :117
        if node == FP_SLOT_NONE {
            continue; // the calloc'd null slot face (:117 read leg, cited
        }                                            // at the calloc-slot law)
        // :119 `if (void* dup_node = add_detection_option_tree(sc, node))`
        // — the landed 19b face (:1695): 0 = newly added, nonzero = the
        // dup token (the C's stored-tree-pointer face):
        let dup = add_detection_option_tree(sc, node);
        if dup != 0 {
            // :121 `delete node` — the 19b DOT_NODES seat drop face:
            dot_node_drop(node);
            // :122 root->children[i] = dup (the mirror re-seat, the
            // clone-wall cost cited at the law):
            root_seat_with(root, |s| {
                if let Some(slot) = s.bud.children.get_mut(i) {
                    *slot = dup;
                }
            });
        } else {
            // :126 fixup_tree(root->children[i], true, 0)
            fixup_tree(node, true, 0);
            // :128-:129 trace_logf(TRACE_OPTION_TREE, "%3d %3d  %p
            // %4s
            // ", 0, root->num_children, root, "root") — the trace-
            // sink law; the %p leg rides the u64 tree token (the token-
            // payload law; the C's addr print face = the token face):
            trace_logf(cfmt(
                "%3d %3d  %u %4s\n",
                &[Arg::I(0), Arg::I(num as i64), Arg::U(root), Arg::S(Some("root".into()))],
            ));
            // :131 print_option_tree(root->children[i], 0) — the LANDED
            // declare-cite face (fp_a header: the body = the unlanded
            // detect-trace home; the 19b empty-print precedent; the
            // dup-fold may have re-seated the child at :122 — the C
            // re-reads, row reads the mirror face; the dup fold leg):
            let cur = root_seat_with(root, |s| s.bud.children.get(i).copied().unwrap_or(node));
            print_option_tree_declare_cite(cur, 0);
        }
    }
    0 // :135
}

//-------------------------------------------------------------------------
// new_sig — cc :138-:155.
//-------------------------------------------------------------------------

/// :138-:155 the same-sig detector over the bud's leaf children. The C
/// casts leaf option_data to OptTreeNode* (:147); the landed leg is the
/// DotOptionDataLeg::Leaf face. The C reads EVERY child (:144 reads
/// option_type at a possibly calloc'd null child — the UB-that-crashes
/// face; the row reads the Leaf leg and SKIPS the token-0 slots, the
/// calloc-slot law cited at the otn_create_tree call site :276).
pub fn new_sig(bud: FpBud, otn: &OptTreeNode) -> bool {
    let n = bud.num_children();
    for i in 0..n {
        let child = bud.child_at(i); // :142 nodes[i]
        if child == FP_SLOT_NONE {
            continue; // (the calloc-slot law; the C's :144 null-deref
        }              // face is NEVER reproduced — D3-receipt law)
        let Some(cn) = node_get(child) else { continue };
        // :144 `child->option_type != LEAF -> continue`:
        if cn.borrow().option_type != OptionType::LeafNode {
            continue;
        }
        // :147 cotn = (OptTreeNode*)child->option_data (the Leaf leg):
        let cotn = match cn.borrow().option_data.clone() {
            DotOptionDataLeg::Leaf(h) => h,
            _ => continue, // the C's cast-off face NEVER reached (the
        };                  // option_type gate above, cited)
        let csi = &cotn.borrow().sigInfo; // :148
        // :151 gid/sid/rev triple (the landed SigInfo :49-:51 fields):
        if csi.gid == otn.sigInfo.gid && csi.sid == otn.sigInfo.sid && csi.rev == otn.sigInfo.rev {
            return false;
        }
    }
    true // :154
}
//-------------------------------------------------------------------------
// otn_create_tree — cc :157-:330 (THE tree-builder; the fbss after-leaf
// block :295-:327 lands complete).
//-------------------------------------------------------------------------

/// :157-:330. The root seat pair: the 19b DOT_ROOTS attach + the row
/// FP_ROOT_SEATS mirror (the seat-mirror law — the root bud grows IN
/// PLACE at :251-:259/:286-:293, the clone-by-value wall the mirror
/// exists for, cited). The opt_fp chain rides the landed OptFpList Rc
/// (treenodes :148-:153). The option_data identity faces (:231/:236)
/// ride the FP_OPT_HOST_SEATS canonical Rc pair (the identity law,
/// header (9)). The fbss after-leaf seats keep the OptFpList Rc hand-
/// les (the sheet's ``fbss Vec<Rc<RefCell<OptFpList>>> ok`` face).
pub fn otn_create_tree(otn: &OtnHandle, existing_tree: &mut Option<u64>, mpse_type: MpseType) -> i32 {
    // :159-:160 `if (!existing_tree) return -1` — the C nullptr arg slot
    // face; the Option ref ALWAYS exists in Rust (the caller face cited
    // at pmx_create_tree :384 + fpFinishRuleGroup :467): the ref can
    // never be null, the arm is UNREACHABLE (cited, the seat-mirror-
    // law sibling note: the C's nullptr existing_tree face cannot reach
    // the landed call graph — the pmx seat slots and nfp_tree are Op-
    // tions at the carrier).
    if existing_tree.is_none() {
        // :162-:163 the fresh ROOT seat (the C's slot-null arm):
        let tok = fp_root_new_seat(otn);
        *existing_tree = Some(tok);
    }
    let root_tok = existing_tree.expect("root token seated above");
    let mut bud = FpBud::Root(root_tok);
    let mut need_leaf = false;

    // :169-:175 `if (!bud->children)` -> the root ctor num-0 face (the
    // calloc-slot law): the alloc_one bump + the calloc-slot push:
    if bud.num_children() == 0 {
        bud.alloc_one(); // :171-:173 (num++, calloc face)
        need_leaf = true; // :174
    }

    // :177-:180 the walker seats: `i`, `child = bud->children[i]` (:178
    // reads the calloc'd null — FP_SLOT_NONE, the calloc-slot law) +
    // `OptFpList* opt_fp = otn->opt_func` + `std::list<OptFpList*> fbss`:
    let mut i: usize = 0;
    let mut child = bud.child_at(i); // :178 (null slot face, cited)
    let mut opt_fp = otn.borrow().opt_func.clone(); // :179
    let mut fbss: Vec<Rc<RefCell<OptFpList>>> = Vec::new(); // :180

    // :182-:271 the option-chain walk (“Build out sub-nodes for
    // each option in the OTN fp list”):
    while let Some(f) = opt_fp {
        // :187 `void* option_data = opt_fp->ips_opt` — the identity law
        // (header (9)): the C's void* IS the ips_opt pointer shared
        // with the dot nodes; the row's TWO-FACED face: the dot leg
        // keeps the canonical DotOptionHost Rc (FP_OPT_HOST_SEATS) and
        // the chain leg keeps the IpsOption Rc — identity holds through
        // the per-NAME canonical seat (the C option_eq face IS name-
        // equality, cited at the seat's face above):
        let option_data: Rc<RefCell<DotOptionHost>> = match f.borrow().ips_opt.clone() {
            Some(ips) => canonical_option_host(&ips),
            None => {
                // The C passes the nullptr void* (:214 ctor with null
                // option_data; the :231 compare reads ptr-equal nulls,
                // a QUIRK the row pins: an unbounded set of null-ips
                // options compare EQUAL through the null-dot seat — NO
                // null-host landed face; the C's null option_data lands
                // as DotOptionDataLeg::Null (:441) and BOTH sides of the
                // C's null==null compare land as the Null-vs-Null TRUE
                // face — cited honest; the :185-:186 comment's contract):
                null_option_host_seat() // the row-local null face (be-
                                          // low); the :231 null==null com-
                                          // pare face rides it EXACTLY
            }
        };

        // :189-:193 `if (opt_fp->type == RULE_OPTION_TYPE_LEAF_NODE)
        // { opt_fp = next; continue; }` (the leaf placeholder skip):
        if f.borrow().opt_type == OptionType::LeafNode {
            opt_fp = f.borrow().next.clone();
            continue;
        }

        // :195-:201 `if (is_fast_pattern_only(otn, opt_fp, mpse_type))`
        // — the fp_utils twin row-LOCAL body above (the :662-:672 body;
        // the placeholder-seat face returns false, cited at its home):
        {
            let o = otn.borrow();
            if is_fast_pattern_only(&o, &Some(f.clone()), mpse_type) {
                opt_fp = f.borrow().next.clone();
                continue;
            }
        }

        // :203-:209 `// A flowbit setter will be evaluated last.` — the
        // fbss parking leg (the is_flowbit_setter type-proxy twin above,
        // law cited at its home):
        if is_flowbit_setter(&f.borrow()) {
            fbss.push(f.clone()); // :206
            opt_fp = f.borrow().next.clone();
            continue;
        }

        if child == FP_SLOT_NONE {
            // :211-:228 the no-children-at-this-node leg: `child = new
            // detection_option_tree_node_t(opt_fp->type, option_data)`
            // (:214 = the LANDSED 19b dot_new_node face, the h :112-:116
            // ctor twin); :215 child->evaluate = opt_fp->OptTestFunc —
            // the OptFpList.isRelative / evaluate MISSING law (header
            // (10)): OptFpList.option_func landed as the () placeholder
            // (treenodes :149), so the evaluate seat keeps the h :114
            // ctor-None face (CITED, no twin face to carry);
            let h = dot_new_node(f.borrow().opt_type, DotOptionDataLeg::Option(option_data.clone()));
            // :217 bud->children[i] = child
            bud.set_child(i, h);
            // :219-:221 child->num_children++; calloc(1) — the child's
            // OWN alloc_one (the bud walker steps DOWN to it):
            FpBud::Node(h).alloc_one();
            // :222 child->is_relative = opt_fp->isRelative — the ISRELA-
            // TIVE MISSING law (header (10)): the OptFpList field NEVER
            // landed; the node keeps the h :113 ctor-0 face. :224-:225
            // `if (child->is_relative) bud->relative_children++` there-
            // fore NEVER fires at this landing (CITED once at the law,
            // the arm stands honest, the ctor-0 face pins it false):
            if let Some(nd) = node_get(h) {
                // node is_relative stays 0 (ctor face) -> the bud->rel_-
                // children bump arm reads FALSE (the isRelative MISSING
                // law; the arm NEVER fires, header (10)):
                if nd.borrow().is_relative != 0 {
                    bud.rel_bump(); // :224-:225
                }
            }
            need_leaf = true; // :227
        } else {
            // :229-:266 the has-child scan leg. :231 `bool found =
            // child->option_data == option_data` — the POINTER-identity
            // face over the canonical hosts (the identity law, header
            // (9)): Rc::ptr_eq mirrors the C's one-shared-void* com-
            // pare; the split DotOptionHost-vs-IpsOption records are the
            // deviation cited at the seat. The C reads child->option_-
            // data off a possibly calloc'd slot — the calloc-slot law:
            // :231 already gated child != nullptr by the :211 leg.
            let mut found_child_match = option_data_same(&node_get(child).expect("child seat"), &option_data); // :231
            let num = bud.num_children();
            let mut j: usize = 1; // :233 `for (i = 1; !found and i < bud->
                                   // num_children; i++)` — i KEEPS the
                                   // C's exit position (the i=... leg below)
            while !found_child_match && j < num {
                child = bud.child_at(j); // :235
                if child != FP_SLOT_NONE {
                    found_child_match = option_data_same(&node_get(child).expect("child seat"), &option_data); // :236
                }
                if !found_child_match {
                    j += 1;
                }
            }
            // the C's `i` lands on the loop-exit scan position (the
            // :268 `i=0` resets it REGARDLESS, so the exact exit value
            // never matters; the Rust arm DROPS the dead assignment —
            // cited deviation (unused_assignments fixed AT SOURCE)):
            // i = j;  (dead at the :268 reset face, cited)
            if !found_child_match {
                // :240-:264 the no-match create leg (the same dot_new_-
                // node face + the same isRelative/evaluate MISSING law
                // arms, cited at the twin above): the bud GROW face :251-
                // :259 (calloc-copy + set-last):
                let h = dot_new_node(f.borrow().opt_type, DotOptionDataLeg::Option(option_data.clone())); // :244
                                                                    // :245 evaluate (ctor-None face, law above); :246-
                                                                    // :248 the child's own num++ + calloc(1) face:
                FpBud::Node(h).alloc_one();
                // :249 is_relative (the ctor-0 face stays, law); :251-:259
                // the bud grow-and-append (the new child lands LAST):
                bud.grow(); // :251-:258 (the realloc-copy face)
                let last = bud.num_children() - 1;
                bud.set_child(last, h); // :259
                if let Some(nd) = node_get(h)
                    && nd.borrow().is_relative != 0 {
                        bud.rel_bump(); // :261-:262 (the ctor-0 face pins
                    }                   // this arm false, law cited)
                need_leaf = true; // :264
            }
        }

        // :267-:270 `bud = child; i = 0; child = bud->children[0];
        // opt_fp = opt_fp->next;` — the walk steps DOWN into the child
        // node seat (the DOT_NODES half of the seat-mirror law, cited):
        bud = FpBud::Node(child);
        i = 0;
        child = bud.child_at(i); // :269 (the calloc'd null face, cited)
        opt_fp = f.borrow().next.clone(); // :270
    }

    let o = otn.borrow();
    // :273-:277 the don't-add-a-leaf gate: `if (!need_leaf and !new_sig(
    // bud->num_children, bud->children, otn)) return 0;` — the bud two-
    // face carrier makes new_sig read the SAME registry the walk wrote
    // (the seat-mirror law's read half); the C's new_sig null-slot reads
    // (the calloc'd array) ride the skip legs (the calloc-slot law):
    if !need_leaf && !new_sig(bud, &o) {
        return 0; // :277
    }
    drop(o);

    // :279-:280 `child = new detection_option_tree_node_t(LEAF_NODE,
    // otn)` — the LANDED dot_new_node face, the DotOptionDataLeg::Leaf
    // leg (:440, the cc :280/:147 casts made explicit):
    let leaf = dot_new_node(OptionType::LeafNode, DotOptionDataLeg::Leaf(otn.clone()));

    // :282-:292 the grow-twin gate `if (bud->children[0])` (the nullptr-
    // first-slot face: the calloc-slot law — slot[0] is a REAL token
    // only when the bud's array was seeded by the walk's :217 face —
    // the slot-0 read over the FRESH-LEAF bud sees the calloc'd null
    // until the walk's :217/:259 legs seeded it:
    if bud.child_at(0) != FP_SLOT_NONE {
        bud.grow(); // :285-:291 (num++ + realloc-copy)
    }
    bud.set_last(leaf); // :293

    // :295-:327 THE after leaf flowbit setter block (the fbss face):
    let fbss_num = fbss.len(); // :296 `auto fbss_num = fbss.size()`
    if fbss_num == 0 {
        return 0; // :298-:299
    }
    bud = FpBud::Node(leaf); // :301 `bud = child` (the leaf's NODE seat)
    i = 0; // :302
    bud.set_num_children(fbss_num); // :304
    bud.recalloc_children(); // :305-:306 (the calloc over the fresh-
                             // leaf nullptr-array face, the calloc-slot
                             // law: the slots land null until :324 fills)
    for fbs in fbss {
        // :310-:318 the only-setters-should-get-here guard: the C
        // `assert(false)` debug-abort face lands CITED (no panic arm at
        // the landing, the can_build_mt :1538 assert precedent fp_b :-
        // :347-:348); the NDEBUG decrement arm (the :316 `bud->num_
        // children--` + :317 continue) rides honestly:
        let is_bad = {
            let b = fbs.borrow();
            b.opt_type == OptionType::LeafNode
                || is_fast_pattern_only(&otn.borrow(), &Some(fbs.clone()), mpse_type)
                || !is_flowbit_setter(&b)
        };
        if is_bad {
            // :315 C assert(false) (debug-abort face cited above):
            bud.dec_num_children(); // :316 (the NDEBUG build's keep-
                                     // ping leg, cited at the guard law)
            continue; // :317
        }
        // :320-:324 the after leaf child: option_data = fbs->ips_opt
        // (the identity law face again), the dot_new_node face (:321 =
        // h :112-:116), :322 evaluate (the ctor-None face, the MISSING
        // law), :323 is_relative = fbs->isRelative (the ctor-0 face, the
        // MISSING law), :324 bud->children[i++] = child:
        let option_data = match fbs.borrow().ips_opt.clone() {
            Some(ips) => {
                let ips = ips.clone();
                canonical_option_host(&ips)
            }
            None => null_option_host_seat(),
        };
        let h = dot_new_node(fbs.borrow().opt_type, DotOptionDataLeg::Option(option_data.clone()));
        bud.set_child(i, h); // :324
        i += 1;
        // :326 `assert(child->is_relative == false)` — CITED: the landed
        // node carries the h :113 ctor-0 face and every write of is-
        // relative (the :222/:249/:323 legs) lands over the MISSING
        // OptFpList face as the ctor-0 no-op, so the assert is TRIVIALLY
        // satisfied at this landing (the MISSING law, header (10)):
        if let Some(nd) = node_get(h) {
            debug_assert_eq!(nd.borrow().is_relative, 0);
        }
    }

    0 // :329
}

/// the :231/:236 option_data == option_data POINTER compare over the
/// canonical host seats (the identity law, header (9)). The Dot-
/// OptionDataLeg::Option arm compares the canonical Rc (Rc::ptr_eq =
/// the C's one-shared-pointer face); the Null-vs-Null arms mirror the
/// C's null==null TRUE face (the :187 nullptr option_data quirk, cited
/// at the walk's None arm); anything else compares FALSE.
fn option_data_same(node: &Rc<RefCell<DotNode>>, host: &Rc<RefCell<DotOptionHost>>) -> bool {
    match &node.borrow().option_data {
        DotOptionDataLeg::Option(h) => Rc::ptr_eq(h, host), // the C's
            // pointer-identity compare over the canonical seats (the
            // identity law)
        DotOptionDataLeg::Null => false, // the Null-vs-nonNull face
        DotOptionDataLeg::Leaf(_) => false, // the leaf-slot-vs-option
            // compare the C reads as a cast POINTER compare — the
            // row's two-faced leg reads FALSE honestly (the C could
            // only compare a leaf's otn POINTER against an option op-
            // tion — never equal by construction, cited)
    }
}

//-------------------------------------------------------------------------
// THE canonical null host (the :187 nullptr option_data face): ONE
// seat stands for every C nullptr option_data so the null==null com-
// pare keeps the C's TRUE face (cited at the walk's None arm).
//-------------------------------------------------------------------------

fn null_option_host_seat() -> Rc<RefCell<DotOptionHost>> {
    FP_OPT_HOST_SEATS.with(|m| {
        let mut m = m.borrow_mut();
        if let Some(h) = m.get("") {
            return h.clone(); // the shared-NULL identity face
        }
        let host = Rc::new(RefCell::new(DotOptionHost {
            base: IpsOption::new("", OptionType::Other), // the C nullptr
                // face's stand-in (no landed record extension; cited)
                // at the identity law
            cursor_type: CursorActionType::CatNone, // the ips-option
                // home base face (:96-:98 walked)
            retry_face: None, pattern: None, flowbits_setter: false,
        }));
        m.insert(String::new(), host.clone());
        host
    })
}
//-------------------------------------------------------------------------
// add_patrn_to_neg_list / neg_list_free — cc :332-:345 / :347-:363 (the
// agent pair's neg-list slots, fp_a MpseAgentFace :345/:348 + fp_b :
// :52-:55/:61-:64 store these very faces). Signature law: the C's
// `void* id` / `void** list` nullptr legs land as the Option/Rc ref
// faces the fp_a slot types PIN (id: Rc == never-null; list: &mut Vec ==
// never-null) — the C's -1 early-outs become UNREACHABLE cited faces.
// The head-insert (:340-:342 node->next = *ncl; *ncl = node) lands as-
// Vec insert(0) (the fp_a :179-:186 record-law cite; the neg_list stack-
// order = the C's, the compile-era consumption belongs to the unlanded
// engine rows, cited at the fp_a MpseFace.neg_lists seat :306).
//-------------------------------------------------------------------------

pub fn add_patrn_to_neg_list(
    id: Rc<RefCell<Pmx>>,
    list: &mut Vec<Rc<RefCell<NcListNode>>>,
) -> i32 {
    // :334 `if (!id or !list) return -1` — UNREACHABLE at the landed
    // slot types (both legs non-null by construction, cited):
    list.insert(0, Rc::new(RefCell::new(NcListNode { pmx: id }))); // :338-:342
    0 // :344
}

pub fn neg_list_free(list: &mut Vec<Rc<RefCell<NcListNode>>>) {
    // :351-:352 `if (list == nullptr) return` — UNREACHABLE (ref face);
    // :354-:360 the snort_free walk + :362 `*list = nullptr` = the-
    // ownership drain (the Rc nodes drop as the Vec drains):
    list.clear();
}

//-------------------------------------------------------------------------
// pmx_create_tree pair — cc :365-:385 + the normal/offload wrappers
// :387-:395 (the agent create_tree slots, fp_b :51/:60).
//-------------------------------------------------------------------------

/// :365-:385. :367 ``assert(existing_tree)`` — the C's ref-law face: the
/// &mut Option is NEVER null at the landed signature (cited). :369-:376
/// the null-id finalize arm; :378-:382 the pmx -> otn read + fresh root-
/// seat leg (the SEAT-MIRROR-LAW pair face at fp_root_new_seat); :384 the
/// tree walk (mpse_type threaded from the wrapper — the C++ Mpse::Mpse-
/// Type arg face, the row MpseType).
pub fn pmx_create_tree(
    sc: &SnortConfig,
    id: Option<Rc<RefCell<Pmx>>>,
    existing_tree: &mut Option<u64>,
    mpse_type: MpseType,
) -> i32 {
    if id.is_none() {
        // :371-:372 the null-id + no-tree face (the token slot still
        // empty = the C's *existing_tree == nullptr):
        if existing_tree.is_none() {
            return -1;
        }
        // :374-:375 `“null idle (PMX*), final call for this pattern
        // state”` -> finalize over the token (the C CAST face :375:
        // the stored token IS a root — the row's tree-token law):
        return finalize_detection_option_tree(sc, existing_tree.expect("seated above"));
    }
    let pmx = id.expect("checked");
    // :379 `otn = (OptTreeNode*)pmx->rule_node.rnRuleData` (the fp_a :
    // :176 OtnHandle seat):
    let otn = pmx.borrow().rn_rule_data.clone();
    if existing_tree.is_none() {
        // :381-:382 fresh root seat (the paired 19b-attach + row-mirror
        // face; the h :130-:134 ctor cite at fp_root_new_seat):
        *existing_tree = Some(fp_root_new_seat(&otn));
    }
    // :384 the walk:
    otn_create_tree(&otn, existing_tree, mpse_type)
}

/// :387-:390 the normal wrapper (the agent slot fp_b :51).
pub fn pmx_create_tree_normal(
    sc: &SnortConfig,
    id: Option<Rc<RefCell<Pmx>>>,
    existing_tree: &mut Option<u64>,
) -> i32 {
    pmx_create_tree(sc, id, existing_tree, MpseType::Normal) // :389
}

/// :392-:395 the offload wrapper (the agent slot fp_b :60).
pub fn pmx_create_tree_offload(
    sc: &SnortConfig,
    id: Option<Rc<RefCell<Pmx>>>,
    existing_tree: &mut Option<u64>,
) -> i32 {
    pmx_create_tree(sc, id, existing_tree, MpseType::Offload) // :394
}

//-------------------------------------------------------------------------
// fpCreateInitRuleMap / fpCreateRuleMaps / fpFreeRuleMaps — cc :817-:879
// / :884-:895 / :897-:925 (+ the PortIteratorData record :799-:815).
//-------------------------------------------------------------------------
// fpFinishRuleGroupRule — cc :397-:436 (+ fpGetFinalPattern :927-:974,
// which the :406 leg calls; declared ahead in cc ORDER the C keeps the
// forward :74-:75 — the Rust fn order is free but the sheet pins fp_-
// get_final_pattern's slot AFTER fp_free_rule_maps, so the C :406 CALL
// cite rides here and the BODY lands at its cc :927 sheet slot).
//-------------------------------------------------------------------------

/// :397-:436. ``const char* pattern; unsigned pattern_length;`` land as
/// the (Vec<u8>, u32) pair (the C's borrowed buffer + size face); the
/// :433 add_pattern rides the fp_a count-arithmetic seat (the REAL
/// matcher body = the searcher rows, cited there). The :426 PMX calloc
/// seat lands as the Rc seat (the fp_a Pmx record; the :427 rnRuleData
/// = the otn handle, NOT the RULE_NODE chain legs — the chain belongs
/// to the unlanded port-group sibling, cited at the fp_a record).
pub fn fp_finish_rule_group_rule(
    mpse: &Rc<RefCell<MpseFace>>,
    otn: &OtnHandle,
    pmd: &Rc<RefCell<FpPatternFace>>,
    get_final_pat: bool,
) -> i32 {
    let (pattern, pattern_length) = if get_final_pat {
        // :405-:407 (the cppcheck knownConditionTrueFalse comment rides
        // at the C; the final-pattern selection depends on rule contents):
        let (rc, pat, bytes) = fp_get_final_pattern(pmd);
        if rc == -1 {
            return -1;
        }
        (pat, bytes)
    } else {
        // :411-:412 pattern = pmd->pattern_buf; pattern_length = pmd->
        // pattern_size (the ctor-identity law fp_a :212: the ROW reads
        // the buffer as truth); :414-:420 the alt-buffer fp_length first-
        // pass seat: if fp_length == 0 { fp_length = pattern_size; fp_-
        // offset = 0 } (the C's fp_length is unsigned; the row seat u16 —
        // the narrowing cast cited, the pattern_size values the parse
        // rails keep under 65536):
        let pb = pmd.borrow().pattern_buf.clone();
        let len = pmd.borrow().pattern_size;
        if pmd.borrow().fp_length == 0 {
            pmd.borrow_mut().fp_length = pmd.borrow().pattern_size as u16; // :418 (u16 cast)
            pmd.borrow_mut().fp_offset = 0; // :419
        }
        (pb, len)
    };

    // :423-:424 `if (pmd->pattern_size > otn->longestPatternLen) otn->
    // longestPatternLen = pmd->pattern_size` — the landed seat is the
    // u16 longest_pattern_len (treenodes :299): the C's unsigned-to-
    // unsigned seat lands over the narrowing u16 rail (the parse rails
    // keep patterns under the rail; cited cast):
    let size = pmd.borrow().pattern_size;
    if size > otn.borrow().longest_pattern_len as u32 {
        otn.borrow_mut().longest_pattern_len = size as u16;
    }

    // :426-:428 snort_calloc(PMX) + rnRuleData + pmd seats:
    let pmx = Rc::new(RefCell::new(Pmx {
        pmd: pmd.clone(),     // h :40 (the shared option-owned pmd face)
        rn_rule_data: otn.clone(), // h :41 (the :379/:427 reads)
    }));

    // :430-:431 `Mpse::PatternDescriptor desc(pmd->is_no_case(), pmd->
    // is_negated(), pmd->is_literal(), false, pmd->mpse_flags)` — the
    // literal arg-EVAL order (the fp_a :311-:313 twin's law):
    let pd = pmd.borrow();
    let desc = (pd.is_no_case(), pd.is_negated(), pd.is_literal(), false, pd.mpse_flags);

    // :433 `mpse->add_pattern((const uint8_t*)pattern, pattern_length,
    // desc, pmx)` — the fp_a count seat (the searcher bodies cited there):
    mpse.borrow_mut().add_pattern(&pattern, pattern_length, desc, pmx);
    0 // :435
}

//-------------------------------------------------------------------------
// fpFinishRuleGroup — cc :438-:483.
//-------------------------------------------------------------------------

// :438-:483. The :443 `for (int sect = PS_NONE; sect <= PS_MAX; sect++)`
// rail rides the fp_a PS_MAX_SECT (the PS_MAX == 4 equality pinned at
//  the fp_a :159-:161 record); the pm_list pair is the fp_a :77 face.
/// The :478 ``delete pg`` face = the OWNERSHIP drop (the caller's Rc
/// leaves scope; the fp_a add_nfp/drain faces ride the Rc — the service
/// map deleter delete_pg (service_map home :68-:72) is the SAME drop
/// face, cited at the fp_d carrier).
pub fn fp_finish_rule_group(sc: &SnortConfig, pg: &Rc<RefCell<RuleGroupFace>>) -> i32 {
    // :440 assert(pg) — the debug-only assert cite (the can_build_mt /
    // :1538 precedent shape, fp_b :347-:348): the Rc type face proves it.
    let mut has_rules = false;

    // :443-:458: the pm_list queue pass (the :447/:452 dup-EXCLUSION
    // legs — it->group.normal_is_dup/offload_is_dup keep the shared-
    // engine seats (the :591/:619 dup legs) queued ONCE):
    {
        let g = pg.borrow();
        for row in g.pm_list.iter() {
            for it in row.iter() {
                let grp = it.borrow().group.clone();
                let gb = grp.borrow();
                if let Some(m) = gb.normal_mpse.clone()
                    && !gb.normal_is_dup {
                        queue_mpse(&m); // :449 (the fp_b s_tbd append)
                        has_rules = true; // :450
                    }
                if let Some(m) = gb.offload_mpse.clone()
                    && !gb.offload_is_dup {
                        queue_mpse(&m); // :454
                        has_rules = true; // :455
                    }
            }
        }
    }

    // :460-:474 the nfp chain walk -> trees. The C's RULE_NODE chain
    // (rnNext :464) = the fp_a owned-Vec face (the :424-:425 record-law
    // cite): take the chain (the :473 delete_nfp_rules drain happens EAR-
    // LIER in the row than in C — the walk NEVER re-reads the chain after
    // :473, the fp_a :468-:474 drain twin; the reordering is the owned-
    // Vec face, cited):
    let rules = {
        let mut g = pg.borrow_mut();
        std::mem::take(&mut g.nfp_rules)
    };
    if !rules.is_empty() {
        // pg->nfp_tree (h :79, the fp_a :431 Option<u64> seat) — the car-
        // rier-move face: the tree token lives in the row seat between the
        // :467 legs, re-seated after the walk (the C mutates the member in
        // place through &pg->nfp_tree):
        let mut tree_slot = pg.borrow_mut().nfp_tree;
        for otn in rules.iter() {
            // :466-:467 `otn_create_tree(otn, &pg->nfp_tree, MPSE_TYPE_
            // NORMAL)`:
            let _ = otn_create_tree(otn, &mut tree_slot, MpseType::Normal);
        }
        // :470 finalize_detection_option_tree(sc, (root_t*)pg->nfp_tree)
        // — the token 0 face covers the C nullptr root (the :112 :112
        // guard -> the -1 face; the C DISCARDS the return value — literal,
        // the row binds it to _):
        let _ = finalize_detection_option_tree(sc, tree_slot.unwrap_or(FP_SLOT_NONE));
        // P2m: seat the Content-node gate (root -> content -> leaf) for each
        // content rule, AFTER finalize and BEFORE the P2j root-sync publishes
        // the built tree (the published bud must carry the content node).
        if let Some(t) = tree_slot {
            fp_seat_content_gate(t, &rules);
        }
        // P2j root-sync (the SEAT-MIRROR LAW closure, fp_create.rs :1707-
        // :1739 cited at its home): the build/finalize walk above mutated
        // ONLY the FP_ROOT_SEATS mirror (the DotRoot clone-by-value wall —
        // 19b shipped no in-place root-bud mutation), leaving the 19b
        // DOT_ROOTS seat at its ctor-empty face (dot_new_root :754 inserts
        // num_children(0)). The EVAL side reads DOT_ROOTS through
        // dot_root_get (detection_options.rs :764), so the built root bud
        // (children + num_children) is SYNCED back under the SAME token —
        // the one in-place write face the clone wall forces (detection_
        // options.rs :767 dot_root_set, the seam cited at its home).
        if let Some(t) = tree_slot {
            let built = root_seat_with(t, |s| s.bud.clone());
            dot_root_set(t, built);
        }
        pg.borrow_mut().nfp_tree = tree_slot;
        has_rules = true; // :471
        pg.borrow_mut().delete_nfp_rules(); // :473 (the nfp_head = nullptr
                                            // face + the id seats drop)
    }

    // :476-:480 `if (!has_rules) { delete pg; return -1; }` — the drop
    // face = ownership (the caller's Rc leaves scope un-stored — the :-
    // :1079-:1080 / :1259-:1260 caller arms; the service-map delete_pg
    // deleter face cited at the fp_d spgmm record):
    if !has_rules {
        return -1;
    }
    0 // :482
}

//-------------------------------------------------------------------------
// srvc_supports_section — cc :485-:488.
//-------------------------------------------------------------------------

/// :485-:488 `return (srvc and (!strcmp("http", srvc) or !strcmp("http2",
/// srvc) or !strcmp("http3", srvc)))` — the C takes a const char* that
/// the :553 caller feeds from the ``srvc`` param (nullable! the :491 default
/// nullptr); the Option<&str> face is the literal null-safe twin (the ""-
/// safe law: the None face = the C's srvc-null FALSE; "" reads FALSE on
/// all three strcmp legs — the same face):
pub fn srvc_supports_section(srvc: Option<&str>) -> bool {
    matches!(srvc, Some(s) if s == "http" || s == "http2" || s == "http3")
}

//-------------------------------------------------------------------------
// fpAddRuleGroupRule — cc :490-:736 (THE big ladder).
//-------------------------------------------------------------------------

// :490-:736. The :491-:492 defaults (`srvc = nullptr`, `to_server =
// false`) land on the CALLER arms (:1066 passes neither; :1256 passes
// both) — the Rust signature keeps them explicit at every call (the C
// default-arg face cited at each caller). The C threads `FastPattern-
// Config* fp` FROM sc->fast_pattern_config (:1017/:1241 carrier reads);
// the row's SINGLE seat FP_FP_CONFIG (the fp_b carrier law) stands for
// the C's threaded pointer: read legs open the seat at each cite (the
// carrier-thring deviation, cited once here). The provider-seam law (1)
//.. lands at the :511/:530 legs (the get_fp_content seat) and the :510/-
/// :529 legs (the is_regex_capable_opt fp_b seat). The fn-scope STATIC
/// agent pair (:596-:600 / :624-:628) = the fp_b agent_normal/agent_
/// offload records (the sheet pins the 5-slot pair there; the C++
/// magic-statics thread-safety face = the row fn-records, cited).
pub fn fp_add_rule_group_rule(
    sc: &SnortConfig,
    pg: &Rc<RefCell<RuleGroupFace>>,
    otn: &OtnHandle,
    srvc: Option<&str>,
    to_server: bool,
    world: &mut FpWorld<'_>,
) -> i32 {
    // :497-:499 the builtin skip (`skip builtin rules, continue for text
    // and so rules`), :501-:502 the enabled gate:
    if otn.borrow().sigInfo.builtin {
        return -1;
    }
    if !otn.borrow().enabled_somewhere() {
        return -1;
    }

    // :504 `search_api = fp->get_search_api()` — the CARRIER seat face:
    let search_api = FP_FP_CONFIG.with(|f| f.borrow().get_search_api().cloned());
    // :505 assert(search_api) — the debug-only assert cite; the None seat
    // rides the create arms below (the :602 ParseError arm):

    // :507-:508 `OptFpList* ofp = nullptr; IpsOption* opt = nullptr;` +
    // :510 `bool only_literal = !MpseManager::is_regex_capable(search_
    // api)` (the fp_b seat face) + :511 the provider leg (law (1)): the
    // C passes `srvc != nullptr` as the srvc bool leg:
    let only_literal = !is_regex_capable_opt(&search_api);
    let (mut pmv, ofp, opt, exclude) = get_fp_content(otn, srvc.is_some(), only_literal);

    if !pmv.is_empty() {
        // :515-:520 the offload-side seats (pmv_ofp/ofp-opt_ol/add_to_
        // offload/cont/ol_pmd):
        let mut pmv_ol: Vec<Rc<RefCell<FpPatternFace>>> = Vec::new();
        let mut ofp_ol: Option<Rc<RefCell<OptFpList>>> = None;
        let mut opt_ol: Option<Rc<RefCell<DotOptionHost>>> = None;
        let mut add_to_offload = false;
        let mut cont = true;
        let mut ol_pmd: Option<Rc<RefCell<FpPatternFace>>> = None;

        // :522 `offload_search_api = fp->get_offload_search_api()` (the
        // ENABLE_DETECTION_OFFLOAD seat, the fp_b :218 face):
        let offload_search_api = FP_FP_CONFIG.with(|f| f.borrow().get_offload_search_api().cloned());

        // :524-:538 `“Only add rule to the offload search engine if
        // the offload search engine is different to the normal search
        // engine”` — the C's POINTER diff `offload_search_api and
        // (offload_search_api != search_api)` lands over the fp_b api_
        // ident Rc-identity twin (the pointer-identity face, cited at
        // fp_b :263-:272):
        if offload_search_api.is_some() && !api_ident(&offload_search_api, &search_api) {
            // :528-:530 exclude_ol + only_literal_ol + THE SECOND pro-
            // vider leg: the C at :530 passes the srvc POINTER into the
            // bool param (the implicit non-null conversion — the SAME
            // bool face as :511's explicit != nullptr, cited):
            let only_literal_ol = !is_regex_capable_opt(&offload_search_api);
            let (p2, o2, ho2, _exclude_ol) = get_fp_content(otn, srvc.is_some(), only_literal_ol);
            pmv_ol = p2;
            ofp_ol = o2;
            opt_ol = ho2;
            // :532-:537 `“If we can get a fast_pattern for the nor-
            // mal search engine but not for the offload search engine
            // then add rule to the non fast pattern list”` (the com-
            // ment's intent vs the code: the code sets add_to_offload on
            // non-empty, literal port):
            if !pmv_ol.is_empty() {
                add_to_offload = true;
            } else {
                cont = false;
            }
        }

        // :540-:725 `“From here on we will create the mpses that are
        // needed and add the patterns”`:
        if cont {
            // :543-:550 the main/ol pops (`main_pmd = pmv.back(); pop_
            // back()` — the primary pattern sits LAST per the provider's
            // :636 emplace note, the alternatives ride the remainder):
            let main_pmd = pmv.pop().expect("pmv non-empty (:513 gate)");
            if add_to_offload {
                ol_pmd = pmv_ol.pop();
            }

            // :552-:556 the section-flag seed: `sects = section_to_flag
            // (PS_NONE)`; the supports-bool leg (:553) + the to_server/-
            // to_client sections pair (the landed treenodes :305/:318-:
            // :319 seats):
            let mut sects: u16 = section_to_flag(PduSection::PsNone);
            let supports_sect = srvc_supports_section(srvc);
            if supports_sect {
                sects = if to_server {
                    otn.borrow().sections[OptTreeNode::SECT_TO_SRV]
                } else {
                    otn.borrow().sections[OptTreeNode::SECT_TO_CLIENT]
                };
            }

            // :558-:570 the pkt_data section law. :559 `const char* s =
            // opt ? opt->get_name() : "pkt_data"` — THE IDENTITY-LAW face
            // (header (9)): the C's `opt` is the IpsOption* out-leg
            // shared with the dot nodes; the landed face carries the
            // canonical DotOptionHost Rc, whose NAME leg (base.get_name)
            // preserves the C's :560 strcmp + the :559 name seat (the
            // split records cited at the seat):
            let s: String = match &opt {
                Some(ho) => ho.borrow().base.get_name().to_string(),
                None => "pkt_data".to_string(), // the C nullptr-opt face
            };
            if s == "pkt_data" {
                // :558 `“pkt_data can work on both PS_NONE and PS_
                // BODY”` — the four-arm ladder (:562 !srvc -> NONE|-
                // BODY; :564 !supports -> NONE; :566 has_service_rule_opt
                // -> BODY; else NONE|BODY): the :566 leg rides the row-
                // LOCAL fp_utils twin above (:478-:501, law (1)):
                sects = if srvc.is_none() {
                    section_to_flag(PduSection::PsNone) | section_to_flag(PduSection::PsBody)
                } else if !supports_sect {
                    section_to_flag(PduSection::PsNone)
                } else if has_service_rule_opt(&otn.borrow()) {
                    section_to_flag(PduSection::PsBody)
                } else {
                    section_to_flag(PduSection::PsNone) | section_to_flag(PduSection::PsBody)
                };
            }

            // :572-:575 the add-ladder seats + :575 the pm-type leg (the
            // row-local get_pm_type twin, law (1)):
            let mut add_rule = false;
            let mut add_nfp_rule = false;
            let mut is_first_sect = true;
            let pmt = get_pm_type(&s);

            // :576-:712 the section rail `for (int sect = PS_NONE; sect
            // <= PS_MAX; sect++)`:
            for sect_idx in 0..=PS_MAX_SECT {
                let sect = sect_from_index(sect_idx); // the PduSection cast
                                                      // face (the C (PduSection)cast)
                if sects & section_to_flag(sect) == 0 {
                    continue; // :578
                }

                // :580-:582 the pattern matcher + group + update seats
                // (the fp_a :476-:503 get_pattern_matcher home twin; :-
                // 582 `srvc or is_first_sect` — the C's srvc POINTER
                // truthiness = the is_some face):
                let pm = pg.borrow_mut().get_pattern_matcher(pmt, &s, sect);
                let mpg = pm.borrow().group.clone();
                let update_mpse = srvc.is_some() || is_first_sect;

                // :584-:610 the NORMAL create legs:
                if mpg.borrow().normal_mpse.is_none() {
                    if !update_mpse {
                        // :586-:593 the DUP-mpse seat leg (the pm_none
                        // share): :588 `assert(!strcmp("pkt_data", s))`
                        // — the debug-only assert cite (the update=false
                        // leg is ONLY reachable over the pkt_data arm);
                        // :589-:590 pm_none + mpg_none; :591-:592 the
                        // shared-seat copy + normal_is_dup = true (the
                        // fpFinishRuleGroup :447 dup-exclusion reads it):
                        let pm_none = pg.borrow_mut().get_pattern_matcher(pmt, &s, PduSection::PsNone);
                        let mpg_none = pm_none.borrow().group.clone();
                        let mut gb = mpg.borrow_mut();
                        gb.normal_mpse = mpg_none.borrow().normal_mpse.clone();
                        gb.normal_is_dup = true;
                    } else {
                        // :594-:609 the CREATE leg: the C fn-scope static
                        // agent (:596-:600) = the fp_b agent_normal re-
                        // cord (the 5-slot law, cited there); :602 the
                        // create_normal_mpse call (the MpseGroup twin
                        // fp_a :366-:381: the has_api arg stands for the
                        // sc->fpc fg->get_search_api seat, mpse_batch
                        // :39-:41 — the carrier read); :604-:605 Parse-
                        // Error + return on the false arm; :608 bump:
                        let agent = agent_normal();
                        let has_api = search_api.is_some(); // the mpse_-
                            // batch :39-:41 api-seat read over the carrier
                        let created = mpg.borrow_mut().create_normal_mpse(sc, &agent, has_api); // :602
                        if !created {
                            // :604 `ParseError("Failed to create normal
                            // pattern matcher for %s", pm->name)`:
                            world.log.parse_error(
                                "Failed to create normal pattern matcher for %s",
                                &[Arg::S(Some(pm.borrow().name.clone().into()))],
                            );
                            return -1; // :605
                        }
                        fp_row_bump_normal(); // :608
                    }
                }

                // :612-:639 the OFFLOAD create legs (the diff-api arm rode
                // :526 above; the dup-share legs mirror :617-:620):
                if add_to_offload && mpg.borrow().offload_mpse.is_none() {
                    if !update_mpse {
                        // :615-:620 the offload dup-mpse seat leg:
                        let pm_none = pg.borrow_mut().get_pattern_matcher(pmt, &s, PduSection::PsNone);
                        let mpg_none = pm_none.borrow().group.clone();
                        let mut gb = mpg.borrow_mut();
                        gb.offload_mpse = mpg_none.borrow().offload_mpse.clone();
                        gb.offload_is_dup = true;
                    } else {
                        // :623-:638: the C static agent_offload (:624-:628)
                        // = fp_b agent_offload; the create_offload_mpse
                        // twin (fp_a :382-:402) takes the diff guard seat
                        // — the C ladder at THIS leg guarantees the off-
                        // load api present-and-differs (the :526 gate), so
                        // the mpse_batch :86-:89 guard face reads TRUE
                        // here (cited):
                        let agent_ol = agent_offload();
                        let created = mpg.borrow_mut().create_offload_mpse(sc, &agent_ol, true);
                        if !created {
                            world.log.parse_error(
                                "Failed to create offload pattern matcher for %s",
                                &[Arg::S(Some(pm.borrow().name.clone().into()))],
                            ); // :632-:633
                            return -1; // :634
                        }
                        fp_row_bump_offload(); // :637
                    }
                }

                // :641-:674 the NORMAL add block (the seat RE-read after
                // the create legs — the mpg Rc shares one object):
                let normal_mpse = mpg.borrow().normal_mpse.clone();
                if normal_mpse.is_some() && update_mpse {
                    add_rule = true; // :643
                    if main_pmd.borrow().is_negated() {
                        add_nfp_rule = true; // :644-:645
                    }
                    // :648 if (fpFinishRuleGroupRule(mpg->normal_mpse,
                    // otn, main_pmd, fp, true) == 0):
                    let normal_m = normal_mpse.clone()
                        .unwrap_or_else(|| unreachable!("the :643 is_some gate above (cited)"));
                    if fp_finish_rule_group_rule(&normal_m, otn, &main_pmd, true) == 0 {
                        // :650-:654 the fast-pattern-only seat leg: the
                        // row-local make_fast_pattern_only twin (law (1));
                        // :652 `otn->normal_fp_only = ofp` lands as the-
                        // PLACEHOLDER SEAT LAW — the landed treenodes :-
                        // :284 seat is the Vec(()) face (the OptFpList*-
                        // seat twin NEVER landed, walked): push(()) stands
                        // for “the seat was set” (the ONLY face the
                        // record can carry; the p-cr-m/detect runtime reads
                        // belong to their owners, cited):
                        if make_fast_pattern_only(&ofp, &main_pmd) {
                            otn.borrow_mut().normal_fp_only.push(()); // :652 (placeholder)
                            fp_row_bump_fp_only(); // :653
                        }
                        // :656-:657 `if (!pm->fp_opt) pm->fp_opt = opt` —
                        // the fp_a :280 host seat write (the IDENTITY-LAW
                        // face again: the canonical host Rc, the C's one
                        // shared option pointer):
                        if pm.borrow().fp_opt.is_none() {
                            pm.borrow_mut().fp_opt = opt.clone();
                        }
                        // :659 `main_pmd->sticky_buf = pm->name` (the
                        // sticky_buf seat, the fp_a :219 face):
                        main_pmd.borrow_mut().sticky_buf = pm.borrow().name.clone();
                        // :661-:662 `if (!otn->soid) print_fp_info(s_group,
                        // otn, main_pmd, sect)` — the soid gate + the trace-
                        // sink law (the strings land computed, the cited
                        // sink drops; s_group = the fp_b :s_group carrier):
                        if otn.borrow().soid.is_none() {
                            print_fp_info(&fp_row_group(), otn, &main_pmd, sect_idx, world);
                        }
                        // :664-:672 the alternative-pattern loop (the :-
                        // :667 get_final_pat=FALSE arm — the fp_length first-
                        // pass seat inside fp_finish_rule_group_rule :416-:
                        // :420):
                        for alt_pmd in pmv.iter() {
                            let _ = fp_finish_rule_group_rule(&normal_m, otn, alt_pmd, false); // :667 (the C dis-
                                                                                              // cards the failure face)
                            alt_pmd.borrow_mut().sticky_buf = pm.borrow().name.clone(); // :668
                            if otn.borrow().soid.is_none() {
                                print_fp_info(&fp_row_group(), otn, alt_pmd, sect_idx, world); // :670-:671
                            }
                        }
                    }
                }

                // :676-:709 the OFFLOAD add block (the literal twin; the
                // C's :694/:697 legs write/print MAIN_pmd — NOT ol_pmd —
                // the real C oddity, ported LITERALLY, cite: :694 `main_
                // pmd->sticky_buf = pm->name` + :697 `print_fp_info(s_-
                // group, otn, main_pmd, sect)`):
                let offload_now = mpg.borrow().offload_mpse.clone();
                if let Some(ol) = ol_pmd.as_ref()
                    && let Some(om) = offload_now
                        && update_mpse {
                            add_rule = true; // :678
                            if ol.borrow().is_negated() {
                                add_nfp_rule = true; // :679-:680
                            }
                            if fp_finish_rule_group_rule(&om.clone(), otn, ol, true) == 0 {
                                if make_fast_pattern_only(&ofp_ol, ol) {
                                    otn.borrow_mut().offload_fp_only.push(()); // :687 (placeholder law)
                                    fp_row_bump_fp_only(); // :688
                                }
                                if pm.borrow().fp_opt.is_none() {
                                    pm.borrow_mut().fp_opt = opt_ol.clone(); // :691-:692
                                }
                                main_pmd.borrow_mut().sticky_buf = pm.borrow().name.clone(); // :694 (the literal MAIN write, cited)
                                if otn.borrow().soid.is_none() {
                                    print_fp_info(&fp_row_group(), otn, &main_pmd, sect_idx, world); // :696-:697 (MAIN, cited oddity)
                                }
                                for alt_pmd in pmv_ol.iter() {
                                    let _ = fp_finish_rule_group_rule(&om.clone(), otn, alt_pmd, false); // :702
                                    alt_pmd.borrow_mut().sticky_buf = pm.borrow().name.clone(); // :703
                                    if otn.borrow().soid.is_none() {
                                        print_fp_info(&fp_row_group(), otn, alt_pmd, sect_idx, world); // :705-:706
                                    }
                                }
                            }
                        }

                is_first_sect = false; // :710
            }

            // :714-:723 the add tails (`if (add_rule) { if (!add_nfp_-
            // rule) pg->add_rule(); else { pg->add_nfp_rule(otn); print_
            // nfp_info(s_group, otn); } }`) — the fp_a add_rule/add_nfp_-
            // rule twins (the port_group.cc :29 / :42-:65 homes cited
            // there):
            if add_rule {
                if !add_nfp_rule {
                    pg.borrow_mut().add_rule(); // :717
                } else {
                    pg.borrow_mut().add_nfp_rule(otn.clone()); // :720
                    print_nfp_info(&fp_row_group(), otn, world); // :721
                }
            }
            return 0; // :724 (the add-rule path's early return)
        }
    }

    // :728-:729 `if (exclude) return 0;` — the provider's exclude out-leg
    // (the :631 face over the seat):
    if exclude {
        return 0;
    }

    // :731-:733 `“no fast pattern added”` — the nfp tail:
    pg.borrow_mut().add_nfp_rule(otn.clone()); // :732
    print_nfp_info(&fp_row_group(), otn, world); // :733
    0 // :735
}

/// the (PduSection)sect cast face (:576-:578 / :580 / :589): the rail
/// covers PS_NONE..PS_MAX = 0..=4 (the fp_a PS_MAX_SECT equality).
fn sect_from_index(idx: usize) -> PduSection {
    match idx {
        0 => PduSection::PsNone,
        1 => PduSection::PsHeader,
        2 => PduSection::PsHeaderBody,
        3 => PduSection::PsBody,
        _ => PduSection::PsTrailer, // :4 == PS_MAX (the rail's end)
    }
}
// (the rule-map legs continue the cc :817+ sweep — the fpCreateInitRuleMap /
// fpCreateRuleMaps / fpFreeRuleMaps trio, cc-order slot AFTER the :490-:736
// ladder; the D-part split keeps the file's cc ORDER of the fn BODIES).
//-------------------------------------------------------------------------

/// :817-:879. THE prm + compiled-rail wiring: the C mutates sc->prmIpR-
/// TNX etc. IN PLACE — the landed SnortConfig rail NEVER landed as a
/// live seat (fp_b :68-:76 carrier law), so the row drives the FP_BOOT_-
/// TABLES Option rails (the :1528-nulling law at fpFreeRuleMaps). The
/// PortIteratorData :799-:815 record (``array`` + ``group``, static `set(port,
/// pv) -> pid->array[port] = pid->group`) lands as THE CLOSURE at the :-
/// 851-:852 / :875-:876 legs: the captured (&mut rail, group) pair IS the
/// pit_data seat and the set-dispatch IS the fp_d port_object2_iterate
/// FnMut arm (the driver's item-range expansion = the C's PortObject2I-
/// terate/PortObjectItemIterate legs, cited at the fp_d :166-:181 home).
/// :841/:865 ``!po or !po->group`` — the Rc payload is never null but the
/// group seat CAN be: the Option group face gates honestly. :845/:869-
/// the rule_hash get_count seat (the finalized-null face = the None seat-
/// 0 face); :848/:872 the group-count bumps. The u32 rule tokens (fp_d-
/// :139) never carry C null ints — C's :1055-style null-payload skip has-
/// no landed twin face here, cited where the rule walk leg uses it.
pub fn fp_create_init_rule_map(
    prm: &mut PortRuleMapFace,
    src: Option<&mut CompiledPortTable>,
    dst: Option<&mut CompiledPortTable>,
    any: &PortObject2Handle,
) {
    prm.prm_generic = any.borrow().group.clone(); // :821
    // :824 any->rule_list->count — the identity-object rule_list seat
    // NEVER landed on the upgrade carrier (the deviation cited in this
    // header): the rule_hash get_count twin (the rule-append law keeps
    // them equal for parsed tables):
    prm.prm_num_generic_rules = match any.borrow().rule_hash.as_ref() {
        Some(h) => h.get_count() as i32,
        None => 0,
    };
    prm.prm_num_src_rules = 0; // :826
    prm.prm_num_dst_rules = 0; // :827
    prm.prm_num_src_groups = 0; // :829
    prm.prm_num_dst_groups = 0; // :830

    // :833-:854 the SRC mpxo walk (the GHash find_first/find_next pair —
    // the bucket-arena walk-ORDER deviation cited ONCE at the fp_a head-);
    // :851-:852 the PortIteratorData closure face:
    if let Some(tab) = src {
        let mut node = tab.pt_mpxo_hash.find_first();
        while let Some((_h, _key, po)) = node {
            let group = match po.borrow().group.clone() {
                Some(g) => g,
                None => {
                    node = tab.pt_mpxo_hash.find_next(); // :842 continue
                    continue; // (!po or !po->group)
                }
            };
            prm.prm_num_src_rules += po
                .borrow()
                .rule_hash
                .as_ref()
                .map(|h| h.get_count() as i32)
                .unwrap_or(0); // :845
            prm.prm_num_src_groups += 1; // :848
            let rail = &mut prm.prm_src_port; // the pit_data `array` seat
            port_object2_iterate(&po, |port| {
                rail[port as usize] = Some(group.clone()); // :811 set()
            }); // :852
            node = tab.pt_mpxo_hash.find_next();
        }
    }

    // :856-:878 the DST walk (the literal twin):
    if let Some(tab) = dst {
        let mut node = tab.pt_mpxo_hash.find_first();
        while let Some((_h, _key, po)) = node {
            let group = match po.borrow().group.clone() {
                Some(g) => g,
                None => {
                    node = tab.pt_mpxo_hash.find_next(); // :866
                    continue; // :865
                }
            };
            prm.prm_num_dst_rules += po
                .borrow()
                .rule_hash
                .as_ref()
                .map(|h| h.get_count() as i32)
                .unwrap_or(0); // :869
            prm.prm_num_dst_groups += 1; // :872
            let rail = &mut prm.prm_dst_port;
            port_object2_iterate(&po, |port| {
                rail[port as usize] = Some(group.clone()); // :876
            });
            node = tab.pt_mpxo_hash.find_next();
        }
    }
}

/// :884-:895 the four prm seats + the four init legs. The rail pair rides
/// the FP_COMPILED_SEAT carrier (the C sc->port_tables RulePortTables
/// legs: p->ip.src/dst/any ... — the row's CompiledPortTables carrier =
/// the compiled-rail deviation cited at the fp_b :108-:138 record; the
/// identity PortObject twins ride the upgrade PortObject2 faces, the :-
/// :979-:992 the-C-upgrades-them law at that record).
pub fn fp_create_rule_maps(sc: &SnortConfig, p: &mut CompiledPortTables) {
    // P2e STEP 2 (seat install): the ground builds each prm map IN PLACE
    // (prmNewMap() :886-:889 then fpCreateInitRuleMap() :891-:893) and only
    // SHARES the finished sc->prmIpRTNX seat AFTER building. The row mirrors
    // that order: build a local value (free &mut access), fill the rails,
    // THEN wrap the finished map in the Rc seat. Rc<T> carries NO DerefMut
    // (shared ownership forbids in-place mutation), and the detect path only
    // READS the rails (p-cr-m.cc :77-:113), so the immutable Rc is exact.
    let mut ip_map = prm_new_map();
    fp_create_init_rule_map(&mut ip_map, Some(&mut p.ip.0), Some(&mut p.ip.1), &p.ip_any);
    let mut icmp_map = prm_new_map();
    fp_create_init_rule_map(&mut icmp_map, Some(&mut p.icmp.0), Some(&mut p.icmp.1), &p.icmp_any);
    let mut tcp_map = prm_new_map();
    fp_create_init_rule_map(&mut tcp_map, Some(&mut p.tcp.0), Some(&mut p.tcp.1), &p.tcp_any);
    let mut udp_map = prm_new_map();
    fp_create_init_rule_map(&mut udp_map, Some(&mut p.udp.0), Some(&mut p.udp.1), &p.udp_any);
    FP_BOOT_TABLES.with(|t| {
        let tb = &mut *t.borrow_mut();
        tb.prm_ip_rtnx = Some(Rc::new(ip_map)); // :886 (the p-cr-m calloc face; the Rc handle is the shared seat the publish bridges to FP_PRM_SEATS)
        tb.prm_icmp_rtnx = Some(Rc::new(icmp_map)); // :887
        tb.prm_tcp_rtnx = Some(Rc::new(tcp_map)); // :888
        tb.prm_udp_rtnx = Some(Rc::new(udp_map)); // :889
    });
    let _ = sc; // the C threads sc for the prm seats ONLY (they live on
                // the row carrier — the fp_b carrier-deviation cite)
}

/// :897-:925 the four free legs. The C arg-null gate (:899-:900) lands-
/// as the Option arg face (the fpDeleteFastPacketDetection call site-
/// passes the C's possibly-null sc); each leg = present-check + the-
/// snort_free seat drop (ownership: the Option takes the value and drops-
/// it) + re-null :905/:911/:917/:923 (the None re-seat IS the C's-
/// nullptr write):
pub fn fp_free_rule_maps(sc: Option<&SnortConfig>) {
    if sc.is_none() {
        return; // :899-:900
    }
    FP_BOOT_TABLES.with(|t| {
        let tb = &mut *t.borrow_mut();
        if tb.prm_ip_rtnx.is_some() {
            tb.prm_ip_rtnx = None; // :904-:905
        }
        if tb.prm_icmp_rtnx.is_some() {
            tb.prm_icmp_rtnx = None; // :910-:911
        }
        if tb.prm_tcp_rtnx.is_some() {
            tb.prm_tcp_rtnx = None; // :916-:917
        }
        if tb.prm_udp_rtnx.is_some() {
            tb.prm_udp_rtnx = None; // :922-:923
        }
    });
}
//-------------------------------------------------------------------------
// fpGetFinalPattern — cc :927-:974 (the cc-forward decl :74-:75 cites
// here; the fp_finish_rule_group_rule :406 CALL cite rides at that leg
// in part C1). The C's (ret_pattern, ret_bytes) out-refs land as the
// tuple legs; the fp seat rides the row carrier (the threading deviation
// pinned once at the fpAddRuleGroupRule header). The :930 `assert(fp and
// pmd)` face = the carrier seat + the Rc ref (cited); :932-:933 the
// (pattern, bytes) seeds; :935-:946 the three don't-mess reasons ride as
// cites at the arms (:937 fast-pattern-only, :939-:942 negated-trunca-
// tion, :943-:945 regex-invalidation).
//-------------------------------------------------------------------------

pub fn fp_get_final_pattern(pmd: &Rc<RefCell<FpPatternFace>>) -> (i32, Vec<u8>, u32) {
    let pattern = pmd.borrow().pattern_buf.clone(); // :932 (`pattern =
    let bytes = pmd.borrow().pattern_size;          // :933 (`bytes = pmd

    // :949 `if (pmd->is_negated() or !pmd->is_literal())` (negated/non-
    // literal patterns ride UNMODIFIED — the reasons above): :951-:955
    // the early triple, with :953 `pmd->fp_length = pmd->pattern_size`
    // landing over the u16 seat (the parse rails keep patterns under
    // 65536 — the narrowing cast cite, pinned at the seat twin below):
    if pmd.borrow().is_negated() || !pmd.borrow().is_literal() {
        pmd.borrow_mut().fp_length = pmd.borrow().pattern_size as u16; // :953
        return (0, pattern, bytes); // :954-:955 (`return 0` leg)
    }

    // :958-:965 the fast_pattern offset/length window: `if (pmd->is_fast
    // _pattern() and (pmd->fp_offset or pmd->fp_length)) { (const char*)
    // pattern_buf + fp_offset ; bytes = fp_length ? fp_length : pattern_
    // size - fp_offset }` (:962 `assert(fp_offset + fp_length <= pattern
    // _size)` = the debug-only assert cite — the parse rails keep the
    // window in bounds; the beyond-end face the C would UB into NEVER
    // reproduces — the get-split-otn D3 law re-ridden):
    let (pattern, bytes) = if pmd.borrow().is_fast_pattern()
        && (pmd.borrow().fp_offset != 0 || pmd.borrow().fp_length != 0)
    {
        let b = pmd.borrow();
        debug_assert!((b.fp_offset as u32 + b.fp_length as u32) <= b.pattern_size); // :962
        let off = b.fp_offset as usize;
        let pat: Vec<u8> = b
            .pattern_buf
            .get(off..)
            .map(|s| s.to_vec())
            .unwrap_or_default(); // :963 (the pointer-slice face, cited
                                  // in-bounds above)
        let n = if b.fp_length != 0 {
            b.fp_length as u32 // :964 (the explicit-length leg)
        } else {
            b.pattern_size - b.fp_offset as u32 // :964 (the tail leg)
        };
        (pat, n)
    } else {
        (pattern, bytes)
    };

    // :967-:968 `ret_pattern = pattern; ret_bytes = fp->set_max(bytes)`
    // — the truncation leg over the FP_FP_CONFIG carrier (the fp_b :-
    // :238-:247 set_max home twin bumps the truncated-pattern count IN
    // PLACE there; the seat-mirror deviation cites ride at that record):
    let ret_bytes = FP_FP_CONFIG.with(|f| f.borrow_mut().set_max(bytes));

    // :970-:971 `if (ret_bytes < pmd->pattern_size or !pmd->fp_length)
    // pmd->fp_length = ret_bytes` (the u16 narrowing cite again):
    if ret_bytes < pmd.borrow().pattern_size || pmd.borrow().fp_length == 0 {
        pmd.borrow_mut().fp_length = ret_bytes as u16;
    }
    (0, pattern, ret_bytes) // :973 (`return 0` — the success face)
}

//-------------------------------------------------------------------------
// fpRuleGroupPrintRuleCount — cc :976-:997 (the :977 ifdef DEBUG variant
// is the C's build gate; the row ALWAYS ports the body, walked build =
// the debug face OFF reads at the caller :1069-:1070 cited E):
//-------------------------------------------------------------------------

pub fn fp_rule_group_print_rule_count(pg: &RuleGroupFace, what: &str, log: &mut LogEngine) {
    // :978 `LogMessage("RuleGroup rule summary (%s):\n", what)`:
    log.log_message_stdout(
        "RuleGroup rule summary (%s):\n",
        &[Arg::S(Some(what.into()))],
    );
    // :980-:993 the pm_list rail `for (sect = PS_NONE; sect <= PS_MAX;
    // sect++)` (the fp_a PS_MAX_SECT equality):
    for row in pg.pm_list.iter() {
        for it in row.iter() {
            let grp = it.borrow().group.clone();
            let gb = grp.borrow();
            // :984-:985 the ternary get_pattern_count pair (the Option
            // mpse seat -> the C's ternary 0 face):
            let count = gb
                .normal_mpse
                .as_ref()
                .map(|m| m.borrow().get_pattern_count())
                .unwrap_or(0);
            let count_ol = gb
                .offload_mpse
                .as_ref()
                .map(|m| m.borrow().get_pattern_count())
                .unwrap_or(0);
            if count != 0 {
                log.log_message_stdout(
                    "\tNormal Pattern Matcher %s: %d\n",
                    &[
                        Arg::S(Some(it.borrow().name.clone().into())),
                        Arg::I(count as i64),
                    ],
                ); // :988
            }
            if count_ol != 0 {
                log.log_message_stdout(
                    "\tOffload Pattern Matcher %s: %d\n",
                    &[
                        Arg::S(Some(it.borrow().name.clone().into())),
                        Arg::I(count_ol as i64),
                    ],
                ); // :991
            }
        }
    }
    if pg.nfp_rule_count != 0 {
        // :995-:996 (`\tNormal Pattern Matcher No content: %u\n`):
        log.log_message_stdout(
            "\tNormal Pattern Matcher No content: %u\n",
            &[Arg::U(pg.nfp_rule_count as u64)],
        );
    }
}

//-------------------------------------------------------------------------
// fpDeletePMX — cc :999-:1003 (the agent del_pattern slot seat, fp_b :-
// :52/:62 store this very face over the fp_a MpseAgentFace :346 slot
// type).
//-------------------------------------------------------------------------

/// :999-:1003 ``if (pv) snort_free(pv)`` — the Option<Rc> OWNERSHIP drop
/// (the C's ``pv == nullptr`` gate = the None arm; the PMX free drops pmd
/// ONLY with the last Rc — the C's non-owning pmd seat (h :40) is the
/// shared-pointer deviation cited at the fp_a Pmx record).
pub fn fp_delete_pmx(pv: Option<Rc<RefCell<Pmx>>>) {
    // :1001-:1002 free_pmx(pmx) + free(pv): the landed fp_a Pmx record
    // (:236-:241) carries ONLY the pmd + rn_rule_data seats — the C's
    // pmx_next chain legs ride the NcListNode Vec order (the fp_a NcList-
    // Node record; the neg_list free belongs to the AGENT seat, the fp_a
    // MpseFace.neg_lists home, freed at the agent's drop face cited at-
    // the fp_b seat law) — so at these landed shapes the C's free legs
    // equal the Rc/RefCell DROP: last-owner drop frees pmd + the otn
    // handle legs exactly (the record-deviation cite rides fp_a):
    drop(pv);
}

//-------------------------------------------------------------------------
// fpCreatePortObject2RuleGroup — cc :1012-:1084 (the po/poaa do-while;
// the h :51 no-default-arg face).
//-------------------------------------------------------------------------

/// :1012-:1084. :1014 ``assert(po)`` = the Rc ref face (the debug assert
/// cite; never-null type law); :1016 the group re-null seat (the C's
/// ``po->group = nullptr`` before any build — a rebuild-safe face); :-
/// :1017 ``FastPatternConfig* fp = sc->fast_pattern_config`` + :1018 the
/// debug gate (the carrier deviation cites at the ladder header); :-
/// :1019 `if (fp->debug_print_rule_group_build_details) PortObject2-
/// PrintPorts(po)` — the print body belongs to the ports sibling (MEASURED-
/// at its print-ports home :294-:325): the row CITES the seam and logs the
/// identity header legs ONLY (the name/id/ports/rules line; the item-
/// expansion + any-leg sub-body = the sibling's, cited — the debug arm
/// is NEVER harness-driven on the walked faces, the false side pinned);
/// :1022-:1023 the ``!po->rule_hash`` early return (the post-finalize Op-
/// tion None face, fp_d :140); :1026 ``new RuleGroup`` + :1027 `s_group =
/// "port"` (the fp_b fp_row_set_group seat :35-cite pair); :1044-:1076-
/// the `PortObject2* pox = po; while (pox) { ... if (pox == poaa) break;
/// pox = poaa; }` TWO-pass face (poaa None = the C's poaa-nullptr exit-
/// arm); the GHash rule_hash walk (:1047/:1049 find_first/find_next, the-
/// walk-ORDER deviation cited at the fp_a header; :1052 the u32 rule-
/// index payload — the C's :1055-:1056 ``prindex == nullptr`` skip NEVER
/// fires on the landed u32 payload twin, the payload law cited at the-
/// fp_d record; :1059 the parser_get_rule_ids twin = the landed rule_-
/// index_map_get over the FP_SC_RIM seat (the conf-vs-parser singleton-
/// seat cite, fp_b :148-:159 — the C's parser table IS the conf's, the-
/// one seat walks equal); :1062 ``OtnLookup(sc->otn_map, gid, sid)`` ->-
/// the fp_b boot_otn_lookup twin (the C's :1063 ``assert(otn)`` debug face-
/// lands as the honest not-found skip cite — the NDEBUG cast-of-null UB
/// the row NEVER reproduces); :1065 the is_network_protocol gate (the-
/// snort-protocols REUSE through fp_a; the h :347 comment's network-ru-
/// les-go-to-port-groups law); :1066 the fpAddRuleGroupRule call with-
/// the C's :491-:492 DEFAULT srvc=nullptr/to_server=false legs (the de-
/// fault-arg cite rides at the ladder signature; the bare call discards-
/// the ladder's code exactly like the C); :1069-:1070 the debug rule-
/// count print, label ``pox == po ? "ports" : "any"``; :1078-:1080 the-
/// ``fpFinishRuleGroup(sc, pg) != 0 -> return`` ip-proto-only arm (the C-
/// comment "This might happen if there was ip proto only rules…Don't-
/// return failure"; the pg ownership drop faces the C's leaked ``new``-
/// face honestly, cited at the finish twin); :1082 the po->group seat-
/// write. The hash walk re-borrows pox per leg (the &mut GHash cursor-
/// law); the otn Option faces skip honest (the found-gate the C never
/// checks the row reads, cited above).
pub fn fp_create_port_object2_rule_group(
    sc: &SnortConfig,
    po: &PortObject2Handle,
    poaa: Option<&PortObject2Handle>,
    world: &mut FpWorld<'_>,
) {
    po.borrow_mut().group = None; // :1016
    let debug_details =
        FP_FP_CONFIG.with(|f| f.borrow().debug_print_rule_group_build_details); // :1017-:1018
    if debug_details {
        // :1019 the PrintPorts seam cite (the sibling; the row logs the
        // identity header legs — the :307-:324 shape over the carrier):
        let b = po.borrow();
        world.log.log_message_stdout(
            " PortObject %s Id:%d  Ports:%u Rules:%u",
            &[
                // :307 `%s` — the C name nullptr -> the cfmt (null) face:
                Arg::S(b.name.clone().map(|n| n.into())),
                Arg::I(b.id as i64), // :307 `Id:%d`
                Arg::U(b.items.len() as u64), // :307 the item_list count
                Arg::U(
                    b.rule_hash
                        .as_ref()
                        .map(|h| h.get_count() as u64)
                        .unwrap_or(0), // :306-:308 the rules leg (the
                ),                      // finalized-null None face
            ],
        ); // :324 (`LogMessage("%s", po_print_buf)`, the header-only
           // subset cited at the fn header)
    }
    if po.borrow().rule_hash.is_none() {
        return; // :1022-:1023
    }

    let pg = Rc::new(RefCell::new(RuleGroupFace::new())); // :1026
    fp_row_set_group("port"); // :1027

    // :1044-:1076 the po -> poaa two-pass walk (the do-while's exact
    // shape; poaa None exits after the po pass — the C's loop exit):
    let passes: [Option<&PortObject2Handle>; 2] = [Some(po), poaa];
    for (pass_idx, pox) in passes.into_iter().enumerate() {
        let pox = match pox {
            Some(p) => p,
            None => break, // :1044-:1045 the poaa-nullptr exit arm
        };
        let mut node = pox.borrow_mut().rule_hash.as_mut().and_then(|h| h.find_first()); // :1047
        while let Some((_h, _key, prindex)) = node {
            // :1059 `parser_get_rule_ids(*prindex, gid, sid)` (the over-
            // the-RIM-seat twin, cited at the fn header):
            let (found, gid, sid) =
                FP_SC_RIM.with(|r| rule_index_map_get(&r.borrow(), prindex as i32));
            // :1062-:1063 OtnLookup + the assert skip cite (the not-
            // found face lands honest, the C's gate-less read cited):
            let otn = match (found, boot_otn_lookup(gid, sid)) {
                (true, Some(o)) => o,
                _ => {
                    node = pox.borrow_mut().rule_hash.as_mut().and_then(|h| h.find_next()); // :1049
                    continue; // :1056 (the nullptr-payload skip shape)
                }
            };
            // :1065-:1066 the network gate + the ladder (the default
            // legs cited at the ladder signature):
            if is_network_protocol(otn.borrow().snort_protocol_id) {
                let _ = fp_add_rule_group_rule(sc, &pg, &otn, None, false, world); // :1066
            }
            node = pox.borrow_mut().rule_hash.as_mut().and_then(|h| h.find_next()); // :1049
        }
        if debug_details {
            // :1069-:1070 (the pass label face):
            fp_rule_group_print_rule_count(
                &pg.borrow(),
                if pass_idx == 0 { "ports" } else { "any" },
                world.log,
            );
        }
    }

    // :1078-:1080 the finish + the ip-proto-only early return:
    if fp_finish_rule_group(sc, &pg) != 0 {
        return; // the pg Rc drops here (the ownership law cited above)
    }
    po.borrow_mut().group = Some(pg); // :1082
}

//-------------------------------------------------------------------------
// fpCreatePortTableRuleGroups — cc :1089-:1114 (the poaa threads the
// add-any-any object: the :1132 split gate).
//-------------------------------------------------------------------------

/// :1089-:1114. :1091 ``unsigned cnt = 1``; :1092 the fp carrier read +
/// :1093-:1094 the ``%d Port Groups in Port Table`` + the mpxo get_count-
/// seat; :1096-:1113 the mpo GHash walk (the walk-ORDER deviation cite at
/// the fp_a header; :1101 ``!po`` NEVER on the landed Rc payload, cited);-
/// :1104-:1105 the ``Creating Port Group Object %d of %d`` pair — the C's-
/// ``count++`` AND the get_count re-read live INSIDE the LogMessage ARG-
/// EVAL leg, so with debug OFF the C NEVER evaluates either: the row's
/// cnt bump + the seat re-read sit INSIDE the arm to keep that face
/// EXACT (cited); :1107-:1110 the ``!po->port_cnt`` unreferenced skip (the
/// comment's overwrite-more-inclusive law); :1112 the per-object create.
pub fn fp_create_port_table_rule_groups(
    sc: &SnortConfig,
    tab: &mut CompiledPortTable,
    poaa: Option<&PortObject2Handle>,
    world: &mut FpWorld<'_>,
) {
    let mut cnt: u32 = 1; // :1091
    let debug_details =
        FP_FP_CONFIG.with(|f| f.borrow().debug_print_rule_group_build_details); // :1092-:1093
    if debug_details {
        world.log.log_message_stdout(
            "%d Port Groups in Port Table\n",
            &[Arg::I(tab.pt_mpo_hash.get_count() as i64)],
        ); // :1094
    }
    let mut node = tab.pt_mpo_hash.find_first(); // :1096
    while let Some((_h, _key, po)) = node {
        if debug_details {
            // :1104-:1105 (the arg-eval-only cnt/get_count legs):
            world.log.log_message_stdout(
                "Creating Port Group Object %d of %d\n",
                &[
                    Arg::I(cnt as i64),
                    Arg::I(tab.pt_mpo_hash.get_count() as i64),
                ],
            );
            cnt += 1; // the C's post-increment inside the args above
        }
        if po.borrow().port_cnt == 0 {
            // :1107-:1110 (the unreferenced-object skip face):
            node = tab.pt_mpo_hash.find_next();
            continue;
        }
        fp_create_port_object2_rule_group(sc, &po, poaa, world); // :1112
        node = tab.pt_mpo_hash.find_next();
    }
}

//-------------------------------------------------------------------------
// fpCreateRuleGroups — cc :1122-:1229 (the four protocol blocks + the
// svc_any block; the h :51 declare; the extern caller :1582).
//-------------------------------------------------------------------------

/// :1122-:1229. :1124 ``if (!get_rule_count()) return 0`` — the C's file-
/// scope parse counter vs the landed PARAM-shaped parse twin (the fp_a-
/// :70-:72 import law): the counter rides the FP_RULE_COUNT_SEAT below
/// (the boot's single source, the harness-driven install cites the parse-
/// home :1243 twin); :1127-:1128 the fp carrier + the debug gate; the-
/// four Dup threads :1131/:1153/:1174/:1196 (the C upgrades the identity-
/// PortObject any-objects via PortObject2Dup — the h :439-era upgrade law;
/// the row's carrier any twins ALREADY sit on the upgrade record, cited-
/// at the fp_b :111-:114 record law); the :1132/:1154/:1175/:1197 add-
/// any-any gate ``split_any_any ? nullptr : po2`` (the :1217-:1226 SVC-
/// block has NO such thread — the C passes none); the twelve debug-
/// labels (the NO-trailing-newline ``\nIP-SRC `` strings byte-exact); the
/// four ANY create legs + the group-reseat trio `any->group = po2->-\ngroup; po2->group = nullptr; PortObject2Finalize(po2)` (:1148-:1150 —-
/// the finalize + ownership-drop legs: the po2 Rc leaving scope IS the-
/// finalize's free face, cited); the :1228 ``return 0`` (the C NEVER fails
/// the group build; :1582's caller ignores it anyway — the h :51 int face).
pub fn fp_create_rule_groups(sc: &SnortConfig, p: &mut CompiledPortTables, world: &mut FpWorld<'_>) -> i32 {
    if fp_rule_count() == 0 {
        return 0; // :1124-:1125
    }
    let debug_details =
        FP_FP_CONFIG.with(|f| f.borrow().debug_print_rule_group_build_details); // :1128
    let split_any_any = FP_FP_CONFIG.with(|f| f.borrow().get_split_any_any()); // :1132 etc

    // ==== IP (:1130-:1150) ====
    let po2 = port_object2_dup(&p.ip_any); // :1131
    let add_any_any: Option<PortObject2Handle> =
        if split_any_any { None } else { Some(po2.clone()) }; // :1132
    if debug_details {
        world.log.log_message_stdout("\nIP-SRC ", &[]); // :1135
    }
    fp_create_port_table_rule_groups(sc, &mut p.ip.0, add_any_any.as_ref(), world); // :1137 (`src_table`)
    if debug_details {
        world.log.log_message_stdout("\nIP-DST ", &[]); // :1140
    }
    fp_create_port_table_rule_groups(sc, &mut p.ip.1, add_any_any.as_ref(), world); // :1142 (`dst_table`)
    if debug_details {
        world.log.log_message_stdout("\nIP-ANY ", &[]); // :1145
    }
    fp_create_port_object2_rule_group(sc, &po2, None, world); // :1147 (the C feeds po2 as `po` and nullptr as `poaa` at EVERY any leg, cited)
    p.ip_any.borrow_mut().group = po2.borrow().group.clone(); // :1148
    po2.borrow_mut().group = None; // :1149
    drop(po2); // :1150 (the finalize's free face)

    // ==== ICMP (:1152-:1171) ====
    let po2 = port_object2_dup(&p.icmp_any); // :1153
    let add_any_any: Option<PortObject2Handle> =
        if split_any_any { None } else { Some(po2.clone()) }; // :1154
    if debug_details {
        world.log.log_message_stdout("\nICMP-SRC ", &[]); // :1157
    }
    fp_create_port_table_rule_groups(sc, &mut p.icmp.0, add_any_any.as_ref(), world); // :1159
    if debug_details {
        world.log.log_message_stdout("\nICMP-DST ", &[]); // :1162
    }
    fp_create_port_table_rule_groups(sc, &mut p.icmp.1, add_any_any.as_ref(), world); // :1164
    if debug_details {
        world.log.log_message_stdout("\nICMP-ANY ", &[]); // :1167
    }
    fp_create_port_object2_rule_group(sc, &po2, None, world); // :1169
    p.icmp_any.borrow_mut().group = po2.borrow().group.clone(); // :1170
    po2.borrow_mut().group = None; // :1171
    drop(po2); // :1172

    // ==== TCP (:1174-:1193) ====
    let po2 = port_object2_dup(&p.tcp_any); // :1174
    let add_any_any: Option<PortObject2Handle> =
        if split_any_any { None } else { Some(po2.clone()) }; // :1175
    if debug_details {
        world.log.log_message_stdout("\nTCP-SRC ", &[]); // :1178
    }
    fp_create_port_table_rule_groups(sc, &mut p.tcp.0, add_any_any.as_ref(), world); // :1180
    if debug_details {
        world.log.log_message_stdout("\nTCP-DST ", &[]); // :1183
    }
    fp_create_port_table_rule_groups(sc, &mut p.tcp.1, add_any_any.as_ref(), world); // :1185
    if debug_details {
        world.log.log_message_stdout("\nTCP-ANY ", &[]); // :1188
    }
    fp_create_port_object2_rule_group(sc, &po2, None, world); // :1190
    p.tcp_any.borrow_mut().group = po2.borrow().group.clone(); // :1191
    po2.borrow_mut().group = None; // :1192
    drop(po2); // :1193

    // ==== UDP (:1195-:1214) ====
    let po2 = port_object2_dup(&p.udp_any); // :1196
    let add_any_any: Option<PortObject2Handle> =
        if split_any_any { None } else { Some(po2.clone()) }; // :1197
    if debug_details {
        world.log.log_message_stdout("\nUDP-SRC ", &[]); // :1200
    }
    fp_create_port_table_rule_groups(sc, &mut p.udp.0, add_any_any.as_ref(), world); // :1202
    if debug_details {
        world.log.log_message_stdout("\nUDP-DST ", &[]); // :1205
    }
    fp_create_port_table_rule_groups(sc, &mut p.udp.1, add_any_any.as_ref(), world); // :1207
    if debug_details {
        world.log.log_message_stdout("\nUDP-ANY ", &[]); // :1210
    }
    fp_create_port_object2_rule_group(sc, &po2, None, world); // :1212
    p.udp_any.borrow_mut().group = po2.borrow().group.clone(); // :1213
    po2.borrow_mut().group = None; // :1214
    drop(po2); // :1215

    // ==== SVC (:1217-:1226) — NO add_any_any thread ====
    let po2 = port_object2_dup(&p.svc_any); // :1218
    if debug_details {
        world.log.log_message_stdout("\nSVC-ANY ", &[]); // :1221
    }
    fp_create_port_object2_rule_group(sc, &po2, None, world); // :1223
    p.svc_any.borrow_mut().group = po2.borrow().group.clone(); // :1224
    po2.borrow_mut().group = None; // :1225
    drop(po2); // :1226

    0 // :1228
}

thread_local! {
    /// the :1124 get_rule_count() face's seat: the C's FILE-SCOPE parse
    /// counter (the static at the parse home; the landed twin is PARAM-
    /// shaped, the deviation the fp_a header pins) — the parse row in-\n    /// stalls the count when rules parse (the harness drives it), the
    /// boot reads it at :1124/:1567.
    static FP_RULE_COUNT_SEAT: RefCell<u32> = const { RefCell::new(0) };
}

/// the install face (the parse home :1243 get_rule_count twin REUSED —
/// the one-home law; the C's arg-less call face cites the seat).
pub fn install_rule_count_seat(sc: &crate::detection::parse_rule::RuleCoreState) {
    FP_RULE_COUNT_SEAT.with(|r| *r.borrow_mut() = get_rule_count(sc));
}

/// the :1124/:1567 read face (the file-scope counter twin):
fn fp_rule_count() -> u32 {
    FP_RULE_COUNT_SEAT.with(|r| *r.borrow())
}

//-------------------------------------------------------------------------
// P2m: the Content-node gate rail.
//
// GROUND shape: a content rule's tree is root -> Content -> leaf; the
// Content option node's evaluate decides whether the leaf below it is
// reached (detection_options.cc :532-:543 — a NO_MATCH rval short-circuits
// BEFORE the children walk, so the leaf is NEVER evaluated). These rules
// carry an EMPTY opt_func, so otn_create_tree (:2548) built root -> leaf
// with NO Content node (the fbss-empty early return at the leaf tail) —
// the ladder would match on RTN alone and OVER-FIRE. P2m MANUFACTURES the
// Content node from the RuleCoreState.literal_contents_by_rule rail
// (parse_rule.rs :320, installed by install_content_literal_seat off
// FpWorld.core) — NOT from OptFpList — and seats it as the root's child,
// re-hanging each rule's leaf UNDER it (the task's decided design).
//
// The evaluate provider is detection_options.rs dot_content_provider: it
// reads the packet bytes via the defaulted DotPacketEvalView::payload_bytes
// accessor and runs the port's content matcher
// (matcher.rs content_matches_payload — the offset/distance/depth/negate/
// nocase face) over the literals seated for THIS rule's option host. The
// literals seat is keyed by the OPTION-HOST POINTER (Rc::as_ptr), so the
// host instance seated here and the host instance carried on the node's
// DotOptionDataLeg::Option MUST be the SAME Rc (the pointer identity is
// the entire rule-binding; a mismatch fails the provider OPEN).
//-------------------------------------------------------------------------

thread_local! {
    /// the (gid, sid) -> literals rail for the Content gate (the
    /// literal_contents_by_rule clone; installed once per boot off
    /// FpWorld.core — the install_rule_count_seat :4117 precedent shape).
    static FP_CONTENT_LITERAL_SEAT: RefCell<
        HashMap<(u32, u32), Vec<crate::detection::parse_rule::LiteralContent>>,
    > = RefCell::new(HashMap::new());
}

/// the install face (the boot publishes the literals off FpWorld.core —
/// fp_create_fast_packet_detection calls it BEFORE the rule-group build;
/// the install_rule_count_seat precedent).
pub fn install_content_literal_seat(core: &crate::detection::parse_rule::RuleCoreState) {
    FP_CONTENT_LITERAL_SEAT.with(|s| {
        *s.borrow_mut() = core.literal_contents_by_rule.clone();
    });
}

/// P2m: seat ONE Content node per content rule as the root's child and
/// re-hang that rule's leaf UNDER it (root -> content -> leaf). A rule
/// with NO literals in the seat is header-only (left root -> leaf, fires
/// on RTN alone — correct ground behavior); a rule whose leaf was not
/// found (deduped / not built) is skipped. The Content node's evaluate
/// provider gates the leaf on the rule's literals (content absent ->
/// NO_MATCH -> the leaf is never evaluated, detection_options.cc
/// :532-:543 short-circuit).
fn fp_seat_content_gate(root_tok: u64, rules: &[OtnHandle]) {
    let root = FpBud::Root(root_tok);
    let n = root.num_children();
    for otn in rules.iter() {
        let (gid, sid, rev) = {
            let o = otn.borrow();
            (o.sigInfo.gid, o.sigInfo.sid, o.sigInfo.rev)
        };
        // the literals for THIS rule (gid, sid) — none = header-only, skip.
        let lcs = match FP_CONTENT_LITERAL_SEAT.with(|s| s.borrow().get(&(gid, sid)).cloned()) {
            Some(l) if !l.is_empty() => l,
            _ => continue,
        };
        // find THIS rule's leaf among the root's DIRECT children (by sig).
        let mut leaf_h = FP_SLOT_NONE;
        let mut leaf_idx = FP_SLOT_NONE as usize;
        for ci in 0..n {
            let ch = root.child_at(ci);
            if ch == FP_SLOT_NONE {
                continue;
            }
            if let Some(cn) = node_get(ch) {
                let cb = cn.borrow();
                if cb.option_type == OptionType::LeafNode {
                    if let DotOptionDataLeg::Leaf(lo) = &cb.option_data {
                        let lo = lo.borrow();
                        if lo.sigInfo.gid == gid
                            && lo.sigInfo.sid == sid
                            && lo.sigInfo.rev == rev
                        {
                            leaf_h = ch;
                            leaf_idx = ci;
                            break;
                        }
                    }
                }
            }
        }
        if leaf_h == FP_SLOT_NONE {
            continue; // no leaf for this rule (deduped / not built) — skip
        }
        // the content option host (the pointer-identity seat key) — the
        // null_option_host_seat ctor face, OptionType::Content + CatNone
        // (is_buffer_setter() = cursor > CAT_ADJUST is FALSE, so the
        // content node is NOT a buffer setter — cited).
        let host = Rc::new(RefCell::new(crate::detection::detection_options::DotOptionHost {
            base: IpsOption::new("content", OptionType::Content),
            cursor_type: CursorActionType::CatNone,
            retry_face: None,
            pattern: None,
            flowbits_setter: false,
        }));
        let content_h = dot_new_node(OptionType::Content, DotOptionDataLeg::Option(Rc::clone(&host)));
        // bind the literals to THIS host pointer + attach the provider.
        crate::detection::detection_options::dot_content_seat_install(
            Rc::as_ptr(&host).addr() as usize,
            lcs,
        );
        crate::detection::detection_options::dot_node_set_evaluate(
            content_h,
            crate::detection::detection_options::dot_content_provider,
        );
        // re-hang: the content node's child = the rule's leaf; the root's
        // slot = the content node (the leaf leaves the root's direct face).
        let cb = FpBud::Node(content_h);
        cb.grow();
        cb.set_child(0, leaf_h);
        root.set_child(leaf_idx, content_h);
    }
}
//-------------------------------------------------------------------------
// fpBuildServiceRuleGroupByServiceOtnList — cc :1240-:1264.
//-------------------------------------------------------------------------

/// :1240-:1264. The C's GHash* p / const char* srvc / const SF_LIST*
/// list ride the fp_d spgmm payload pair (GHash<Rc<RefCell<RuleGroup-
/// Face>>> :46-:47), the &str key + the OtnSfList seat (the SfList<u64>-
/// token payload law — the C's OptTreeNode* payloads land as row tokens-
/// through the FP_OTN_SEATS registry; a token WITHOUT a seat = the popu--
/// late provider never installed one, cited at that seam; the harness--
/// pinned zero-service boot keeps every arm empty). The :1244 s_group-
/// seat write (the fp_b :35 setter); the :1250-:1257 SF_LNODE cursor walk-
/// = the landed ListCursor/first/next pair (the sf-list twin, the cursor-
/// independence face); :1256 the ladder (SRVC + to_server legs — the C's-
/// non-default call arms, the :494-:492 defaults cite at the ladder);-
/// :1259-:1260 the finish drop arm (the pg OWNERSHIP drops on -1);-
/// :1263 ``p->insert(srvc, pg)`` — the landed GHash insert over the key-
/// bytes leg (the C's string-key face; the GHash key bytes ARE the C's-
/// strcpy'd service key, the fp_d :21-:30 ctor cite; the deleter face-
/// service_map :68-:72 delete_pg = the Rc drop, cited at the fp_d record).
pub fn fp_build_service_rule_group_by_service_otn_list(
    sc: &SnortConfig,
    spg: &mut GHash<Rc<RefCell<RuleGroupFace>>>,
    srvc: &str,
    list: &OtnSfList,
    to_server: bool,
    world: &mut FpWorld<'_>,
) {
    let pg = Rc::new(RefCell::new(RuleGroupFace::new())); // :1243
    fp_row_set_group(srvc); // :1244

    // :1250-:1257 the otn-list walk (the cursor legs land as the-
    // landed first/next pair; the u64 tokens copy out (the token-
    // payload law)):
    let mut cursor = crate::utils::sflsq::ListCursor::default(); // :1250 SF_LNODE
    let mut tok = list.borrow().first(&mut cursor).copied(); // :1252
    while let Some(t) = tok {
        if let Some(otn) = otn_from_token(t) {
            // :1256 (srvc != nullptr TRUE + the to_server leg):
            let _ = fp_add_rule_group_rule(sc, &pg, &otn, Some(srvc), to_server, world);
        }
        tok = list.borrow().next(&mut cursor).copied(); // :1254
    }

    if fp_finish_rule_group(sc, &pg) != 0 {
        return; // :1259-:1260 (the delete_pg drop face)
    }
    // :1262-:1263 "Add the port_group using its service name":
    spg.insert(srvc.as_bytes(), pg);
}

//-------------------------------------------------------------------------
// fpBuildServiceRuleGroups — cc :1279-:1304.
//-------------------------------------------------------------------------

/// :1279-:1304. The srm walk (the C `for (n = srm->find_first(); n; n =
/// srm->find_next())` — the GHash cursor pair, the walk-ORDER deviation-
/// cited once at the fp_a header); the key bytes decode to the service-
/// name (the C reads the strcpy'd key leg — the utf8 face). :1287 assert-
/// (list and srvc) = the payload-present cites (the Rc payload is never-
/// null; the empty-key face = the C nullptr-key cite). :1289 the builder.-
/// :1292-:1297 the spg re-find + the ParseError-continue face (`*** failed
/// to create and find a port group for '%s'` — the C's literal asterisks-
/// ported). :1298 sc->proto_ref->find over the FP_PROTO_REF carrier (the-
/// fp_b :164-:169 seat cite); :1299-:1300 the debug asserts (the UNKNOWN_-
/// PROTOCOL_ID gate + the sopg.size() bound) land CITED (no panic arm; the-
/// bound gate rides the honest skip); :1302 the sopg rail seat write (the-
/// service_map sopg_table_t face, the fp_d :64-:103 twin). The C's fp-
/// arg rides the carrier (deviation cited at the ladder header).
///
pub fn fp_build_service_rule_groups(
    sc: &SnortConfig,
    spgmm: &mut SpgmmTableFace,
    sopg: &mut SopgTableFace,
    srm: &mut SrmmTableFace,
    to_server: bool,
    world: &mut FpWorld<'_>,
) {
    let (spg_g, srm_g) = if to_server {
        (&mut spgmm.to_srv, &mut srm.to_srv) // the :1316-:1317 legs
    } else {
        (&mut spgmm.to_cli, &mut srm.to_cli) // the :1319-:1320 legs
    };
    let mut node = srm_g.find_first(); // :1282 (the walk-ORDER cite)
    while let Some((_h, key, list)) = node {
        let srvc = String::from_utf8_lossy(&key).into_owned(); // :1285
        // :1287 `assert(list and srvc)` — the payload-never-null + the
        // key-present face (the GHash D/Rc law, cited at the fn head-
        // er): the row's assert face is CITED, the arm stands honest:
        if srvc.is_empty() {
            node = srm_g.find_next(); // :1296's continue shape re-used
            continue;                  // for the C-never-takes-it arm
        }
        fp_build_service_rule_group_by_service_otn_list(sc, spg_g, &srvc, &list, to_server, world); // :1289
        // :1292 `RuleGroup* pg = (RuleGroup*)spg->find(srvc)`:
        let pg = spg_g.find(srvc.as_bytes());
        let pg = match pg {
            Some(pg) => pg,
            None => {
                // :1295 the ParseError (the literal string):
                world.log.parse_error(
                    "*** failed to create and find a port group for '%s'",
                    &[Arg::S(Some(srvc.clone().into()))],
                );
                node = srm_g.find_next(); // :1296 continue
                continue;
            }
        };
        // :1298 `sc->proto_ref->find(srvc)` (the FP_PROTO_REF carrier
        // seat, the fp_b :171-ish law re-ridden — the C's sc member):
        let snort_protocol_id = FP_PROTO_REF.with(|p| p.borrow().find(&srvc));
        // :1299-:1300 the TWO debug asserts land as the row's honest
        // skip arm (CITED: the unknown-id gate + the rail-bound gate —
        // the C debug-aborts, the NDEBUG build indexes through; the row
        // skips, the D3 carrier law re-ridden; sopg reads the fp_d :-
        // :91-:103 seat face):
        if snort_protocol_id == UNKNOWN_PROTOCOL_ID
            || (snort_protocol_id as usize)
                >= if to_server { sopg.to_srv.len() } else { sopg.to_cli.len() }
        {
            node = srm_g.find_next();
            continue;
        }
        // :1302 `sopg[snort_protocol_id] = pg` (the rail seat, the fp_d
        // :69-:72 face):
        if to_server {
            sopg.to_srv[snort_protocol_id as usize] = Some(pg);
        } else {
            sopg.to_cli[snort_protocol_id as usize] = Some(pg);
        }
        node = srm_g.find_next();
    }
}

//-------------------------------------------------------------------------
// fpCreateServiceMapRuleGroups — cc :1309-:1321.
//-------------------------------------------------------------------------

/// :1309-:1321. :1311 the fp read (carrier); :1313 `sc->spgmmTable =
/// ServiceRuleGroupMapNew()` — the fp_d :51-:57 twin over the FP_BOOT_-
/// TABLES seat (the conf-vs-carrier seat-mirror cite at the fp_b :68-:76
/// law); :1314 ``new sopg_table_t(sc->proto_ref->get_count())`` — the fp_d
/// :75-:88 ctor over the FP_PROTO_REF get_count seat; :1316-:1320 the-
/// two directional build legs. All four carrier-field borrows are DIS-
/// JOINCT fields of the one FP_BOOT_TABLES borrow (the Rust disjoint-
/// field law mirrors the C's separate sc-member mutations).
pub fn fp_create_service_map_rule_groups(sc: &SnortConfig, world: &mut FpWorld<'_>) {
    FP_BOOT_TABLES.with(|t| {
        let tb = &mut *t.borrow_mut();
        tb.spgmm_table = Some(SpgmmTableFace::service_rule_group_map_new()); // :1313
        let n = FP_PROTO_REF.with(|p| p.borrow().get_count()) as usize; // :1314
        tb.sopg_table = Some(SopgTableFace::new(n)); // :1314
        if let (Some(spgmm), Some(sopg), Some(srmm)) =
            (&mut tb.spgmm_table, &mut tb.sopg_table, &mut tb.srmm_table)
        {
            fp_build_service_rule_groups(sc, spgmm, sopg, srmm, true, world); // :1316-:1317
            fp_build_service_rule_groups(sc, spgmm, sopg, srmm, false, world); // :1319-:1320
        }
    });
}

//-------------------------------------------------------------------------
// fpPrintRuleList — cc :1326-:1337.
//-------------------------------------------------------------------------

/// :1326-:1337 the sflist gid:sid walk (``|   %u:%u``): the token-payload
/// law again — a token WITHOUT a seat prints NOTHING (the C's otn read
/// needs the pointer; the row's registry stands in — the populate seam
/// cite). The C's LogMessage seat -> the landed stdout face.
pub fn fp_print_rule_list(list: &OtnSfList, log: &mut LogEngine) {
    let mut cursor = crate::utils::sflsq::ListCursor::default(); // :1329
    let mut tok = list.borrow().first(&mut cursor).copied(); // :1331
    while let Some(t) = tok {
        if let Some(otn) = otn_from_token(t) {
            let o = otn.borrow();
            log.log_message_stdout("|   %u:%u\n", &[Arg::U(o.sigInfo.gid as u64), Arg::U(o.sigInfo.sid as u64)]); // :1335
        }
        tok = list.borrow().next(&mut cursor).copied(); // :1333
    }
}

//-------------------------------------------------------------------------
// fpPrintServiceRuleMapTable / fpPrintServiceRuleMaps — cc :1339-:1365
// / :1367-:1371.
//-------------------------------------------------------------------------

/// :1339-:1365. :1343 ``if (!p or !p->get_count()) return`` = the Option-
/// seat + count legs; :1346-:1348 `std::string label = "service rule
/// counts - "; label += dir; LogLabel(label)`; the landed log_label face
/// (Phase::Stdout default); :1350-:1364 the walk (:1355 !list = the pay-
/// load-never-null face cited; :1358 !key = the empty-bytes leg); :1361
/// LogCount(key, list->count) — the landed log_count twin (the nonzero-
/// only quirk pinned THERE); :1363 the list print.
pub fn fp_print_service_rule_map_table(p: Option<&mut GHash<OtnSfList>>, dir: &str, log: &mut LogEngine) {
    let p = match p {
        Some(p) if p.get_count() != 0 => p, // :1343
        _ => return,
    };
    let label = format!("service rule counts - {dir}"); // :1346-:1347
    log_label(log, &label, Phase::Stdout); // :1348
    let mut n = p.find_first(); // :1350
    while let Some((_h, key, list)) = n {
        if key.is_empty() {
            n = p.find_next(); // :1358-:1359
            continue;
        }
        let srvc = String::from_utf8_lossy(&key).into_owned();
        log_count(log, &srvc, list.borrow().count() as u64, Phase::Stdout); // :1361
        fp_print_rule_list(&list, log); // :1363
        n = p.find_next();
    }
}

/// :1367-:1371 the two directional legs over the FP_BOOT_TABLES srmm
/// seat (the C deref's sc->srmmTable pair — the carrier face cited at
/// the :1515 seat's creation).
pub fn fp_print_service_rule_maps(log: &mut LogEngine) {
    FP_BOOT_TABLES.with(|t| {
        let tb = &mut *t.borrow_mut();
        if let Some(srmm) = tb.srmm_table.as_mut() {
            fp_print_service_rule_map_table(Some(&mut srmm.to_srv), "to server", log); // :1369
            fp_print_service_rule_map_table(Some(&mut srmm.to_cli), "to client", log); // :1370
        }
    });
}

//-------------------------------------------------------------------------
// fp_print_service_rules / _by_proto — cc :1373-:1401 / :1403-:1406.
//-------------------------------------------------------------------------

/// :1373-:1401. :1375 the both-empty early return (the get_count pair);
/// :1378 the LogLabel header line; :1380 ``uint16_t idx = 0`` + :1383
/// `while (const char* svc = sc->proto_ref->get_name_sorted(idx++))` —
/// the SORTED-NAME PROVIDER seam (the fp_b :171-:186 law; the proto-
/// protocols sort body cited THERE — get_name_sorted WALKED 0 at the
/// home; NO provider = exhausted-0 = the walk never runs, the zero-
/// service harness face); :1385-:1386 the two srmm finds (the GHash find
/// twin over the key bytes); :1388-:1389 the both-miss skip; :1391-:1392
/// the count legs (the C ``clist ? clist->count : 0``); :1394 the row line
/// ``%25.25s: %8u%8u`` (the cfmt legs); :1399-:1400 the total line.
pub fn fp_print_service_rules(
    to_srv: &mut GHash<OtnSfList>,
    to_cli: &mut GHash<OtnSfList>,
    log: &mut LogEngine,
) {
    if to_srv.get_count() == 0 && to_cli.get_count() == 0 {
        return; // :1375-:1376
    }
    log_label(log, "service rule counts          to-srv  to-cli", Phase::Stdout); // :1378
    let mut idx: u16 = 0; // :1380
    let mut ctot: u32 = 0; // :1381
    let mut stot: u32 = 0;
    while let Some(svc) = proto_ref_get_name_sorted(idx as usize) {
        // :1383 (the idx++ face; the None exhausted-rail ends the walk)
        idx += 1;
        let clist = to_srv.find(svc.as_bytes()); // :1385
        let slist = to_cli.find(svc.as_bytes()); // :1386
        if clist.is_none() && slist.is_none() {
            continue; // :1388-:1389
        }
        let nc = clist.map(|l| l.borrow().count() as u32).unwrap_or(0); // :1391
        let ns = slist.map(|l| l.borrow().count() as u32).unwrap_or(0); // :1392
        log.log_message_stdout(
            "%25.25s: %8u%8u\n",
            &[Arg::S(Some(svc.into())), Arg::U(nc as u64), Arg::U(ns as u64)],
        ); // :1394
        ctot += nc; // :1396-:1397
        stot += ns;
    }
    if ctot != 0 || stot != 0 {
        log.log_message_stdout(
            "%25.25s: %8u%8u\n",
            &[Arg::S(Some("total".into())), Arg::U(ctot as u64), Arg::U(stot as u64)],
        ); // :1399-:1400
    }
}

/// :1403-:1406 the srmm pair legs (the carrier face; the fp_b seat-mir-
/// ror law cited at :1515/:1528's pair).
pub fn fp_print_service_rules_by_proto(log: &mut LogEngine) {
    FP_BOOT_TABLES.with(|t| {
        let tb = &mut *t.borrow_mut();
        if let Some(srmm) = tb.srmm_table.as_mut() {
            fp_print_service_rules(&mut srmm.to_srv, &mut srmm.to_cli, log);
        }
    });
}
//-------------------------------------------------------------------------
// fp_sum_port_groups (the RuleGroup twin) / fp_sum_service_groups /
// fp_print_service_groups — cc :1408-:1421 / :1423-:1432 / :1434-:1447.
// THE overload face: the C ships TWO fp_sum_port_groups (the :1408 Rule-
// Group twin + the :1449 PortTable twin — the print-grouping overloads);
// the row lands the pair as DISTINCT names (the Rust no-overload law;
// the sheet's item-9 names — fp_sum_port_groups_otn + fp_sum_port_groups_-
// tab — pin the split; cited once, here).
//-------------------------------------------------------------------------

/// :1408-:1421 ``fp_sum_port_groups(const RuleGroup* pg, unsigned& c)``:
/// the :1410 ``!pg`` gate = the Option face; the :1412-:1419 ps rail x
/// pm_list walk — the C counts ONE per (sect, matcher) pair where the
/// NORMAL mpse is present AND holds a pattern (`it->group.normal_mpse
/// and it->group.normal_mpse->get_pattern_count()`); NO offload leg on
/// this twin, literal port (the get_pattern_count face = the fp_a Mpse-
/// Face twin; the Option seat == the C's null-mpse FALSE legs):
pub fn fp_sum_port_groups_otn(pg: Option<&Rc<RefCell<RuleGroupFace>>>, c: &mut u32) {
    let pg = match pg {
        Some(pg) => pg, // :1410-:1411
        None => return,
    };
    for sect in 0..=PS_MAX_SECT {
        // :1413 the pm_list[sect] rail (the fp_a PS_MAX_SECT equality):
        for it in pg.borrow().pm_list[sect].iter() {
            let grp = it.borrow().group.clone();
            let gb = grp.borrow();
            if let Some(m) = gb.normal_mpse.as_ref()
                && m.borrow().get_pattern_count() != 0 {
                    *c += 1; // :1416-:1417 (`c++`)
                }
        }
    }
}

/// :1423-:1432 the h-side sum walk over the GHash payloads (the C casts
/// node->data to RuleGroup* — the fp_d spgmm payload pair, the Rc face;
/// the walk-ORDER deviation cites ONCE at the fp_a header):
pub fn fp_sum_service_groups(h: &mut GHash<Rc<RefCell<RuleGroupFace>>>, c: &mut u32) {
    let mut node = h.find_first(); // :1425
    while let Some((_hk, _key, pg)) = node {
        fp_sum_port_groups_otn(Some(&pg), c); // :1429 (the C's cast-of-
        node = h.find_next();                 //  data leg; the :1426
    }                                         //  node-advance face)
}

/// :1434-:1447. The C's param is ``srmm_table_t* srmm`` but the :1621
/// caller feeds sc->spgmmTable — the C's OWN naming oddity, ported as
/// the seat read the sheet pins (the fp_b spgmm_table carrier); :1439-
/// :1440 the pair sums over the spgmm payload pair (the fp_d :46-:47
/// faces); :1442-:1443 `if (label and (to_srv or to_cli)) LogLabel("fast
/// pattern groups")`; :1445-:1446 the LogCount pair (the landed nonzero-
/// only quirk rides at the log-stats home, cited):
pub fn fp_print_service_groups(label: bool, log: &mut LogEngine) {
    let mut to_srv: u32 = 0; // :1436
    let mut to_cli: u32 = 0; // :1437
    FP_BOOT_TABLES.with(|t| {
        let tb = &mut *t.borrow_mut();
        if let Some(spgmm) = tb.spgmm_table.as_mut() {
            fp_sum_service_groups(&mut spgmm.to_srv, &mut to_srv); // :1439
            fp_sum_service_groups(&mut spgmm.to_cli, &mut to_cli); // :1440
        }
    }); // (the missing-seat leg = the C's dangling-deref face the row
        // NEVER reproduces — cited honest, the D3 carrier law re-ridden)
    if label && (to_srv != 0 || to_cli != 0) {
        log_label(log, "fast pattern groups", Phase::Stdout); // :1442-:1443
    }
    log_count(log, "to_server", to_srv as u64, Phase::Stdout); // :1445
    log_count(log, "to_client", to_cli as u64, Phase::Stdout); // :1446
}

//-------------------------------------------------------------------------
// fp_sum_port_groups (the PortTable twin) / fp_print_port_groups — cc
// :1449-:1460 / :1462-:1505 (the finalize legs INSIDE).
//-------------------------------------------------------------------------

/// :1449-:1460 ``fp_sum_port_groups(PortTable* tab, unsigned& c)``: the
/// mpo walk + the group-sum leg (:1456 the po->group seat read — the
/// :1082/:1148 build legs already wrote it; the C NEVER gates it, and
/// the possibly-null group legs feed the :1410 Option gate, cited) +
/// the PER-OBJECT PortObject2Finalize (:1457 -> the fp_d :185-:193 fi-
/// nalize twin: the rule_hash drop + re-null seat) + the TableFinalize
/// (:1459 -> the fp_d :202-:207 face: the mpxo hash drop only). The
/// finalize-WHILE-walking face: the C walks mpo WHILE finalizing each
/// po (the mpxo hash stays intact for the :835-:877 reads — THOSE RAN
/// EARLIER at :1590, before :1620's print pass ever touches anything;
/// the ordering law cited at the boot leg):
pub fn fp_sum_port_groups_tab(tab: &mut CompiledPortTable, c: &mut u32) {
    let mut node = tab.pt_mpo_hash.find_first(); // :1451
    while let Some((_h, _key, po)) = node {
        let group = po.borrow().group.clone(); // :1456 (the group seat)
        fp_sum_port_groups_otn(group.as_ref(), c); // :1456 (the C hands
        // po->group, possibly null -> the :1410 Option arm, cited above)
        port_object2_finalize(&po); // :1457 (the finalize drop seat)
        node = tab.pt_mpo_hash.find_next(); // :1452
    }
    port_table_finalize(tab); // :1459 (the mpxo drop face)
}

/// :1462-:1505 THE twelve sum legs + the eight finalize legs + the la-
/// bel/count block: the src/dst/any triple per protocol (the C's :1470/-
/// :1477/:1484/:1491 casts ``(RuleGroup*)port_tables->X.any->group`` = the
/// group-seat read on the any-object carrier (the upgrade face; the com-
/// piled-rail deviation cites at the fp_b record)); the finalize pairs
/// per protocol: :1472/:1479/:1486/:1493 ``PortObjectFinalize( X.any )`` +
///  the :1473/:1480/:1487/:1494 ``PortObjectFinalize( X.nfp )`` twins —
///  the C's identity PortObjects + nfp objects belong to the compiled-
///  tables PROVIDER that BUILT them (the row carrier carries the any-
///  object UPGRADE twins ONLY, the fp_b :131-:137 record note): the iden-
///  tity-ANY finalizes land as the cited CARRIER-DROP arms (no compiled
///  provider = no identity/nfp seats — the harness-pinned empty face,
///  cited once here), and the upgrade twins' rule_hash legs ride the
///  port_object_finalize_compiled twin (the fp_d :195-:200 face: the
///  rule_hash re-null ONLY — the upgraded any objects KEEP their group
///  seats for the :1148-:1226 reseats the print pass reads; the C's Fi-
///  nalize-on-identity frees the identity's rule_hash/list, the row face
///  applies it to the carrier's upgrade record, the deviation cited here
///  once, per-protocol cites ride):
pub fn fp_print_port_groups(p: &mut CompiledPortTables, log: &mut LogEngine) -> bool {
    let mut src: u32 = 0; // :1464
    let mut dst: u32 = 0; // :1465
    let mut any: u32 = 0; // :1466

    // ---- IP (:1468-:1473) ----
    fp_sum_port_groups_tab(&mut p.ip.0, &mut src); // :1468
    fp_sum_port_groups_tab(&mut p.ip.1, &mut dst); // :1469
    fp_sum_port_groups_otn(p.ip_any.borrow().group.as_ref(), &mut any); // :1470
    port_object_finalize_compiled(&p.ip_any); // :1472 (the any-object
    // rule_hash drop leg; :1473's nfp finalize = the CARRIER-DROP arm
    // cited at the fn header — the provider-default empty face)

    // ---- ICMP (:1475-:1480) ----
    fp_sum_port_groups_tab(&mut p.icmp.0, &mut src); // :1475
    fp_sum_port_groups_tab(&mut p.icmp.1, &mut dst); // :1476
    fp_sum_port_groups_otn(p.icmp_any.borrow().group.as_ref(), &mut any); // :1477
    port_object_finalize_compiled(&p.icmp_any); // :1479 (+ :1480 nfp arm)

    // ---- TCP (:1482-:1487) ----
    fp_sum_port_groups_tab(&mut p.tcp.0, &mut src); // :1482
    fp_sum_port_groups_tab(&mut p.tcp.1, &mut dst); // :1483
    fp_sum_port_groups_otn(p.tcp_any.borrow().group.as_ref(), &mut any); // :1484
    port_object_finalize_compiled(&p.tcp_any); // :1486 (+ :1487 nfp arm)

    // ---- UDP (:1489-:1494) ----
    fp_sum_port_groups_tab(&mut p.udp.0, &mut src); // :1489
    fp_sum_port_groups_tab(&mut p.udp.1, &mut dst); // :1490
    fp_sum_port_groups_otn(p.udp_any.borrow().group.as_ref(), &mut any); // :1491
    port_object_finalize_compiled(&p.udp_any); // :1493 (+ :1494 nfp arm)

    // ---- the block (:1496-:1504) ----
    if src != 0 || dst != 0 || any != 0 {
        log_label(log, "fast pattern groups", Phase::Stdout); // :1498
        log_count(log, "src", src as u64, Phase::Stdout); // :1499
        log_count(log, "dst", dst as u64, Phase::Stdout); // :1500
        log_count(log, "any", any as u64, Phase::Stdout); // :1501
        return true; // :1502
    }
    false // :1504
}

//-------------------------------------------------------------------------
// fpCreateServiceRuleGroups — cc :1511-:1530 (the file-static; the
// :1598 caller leg in the boot).
//-------------------------------------------------------------------------

/// :1511-:1530. :1515 ``sc->srmmTable = ServiceMapNew()`` — the fp_d :-
/// :25-:33 service_map_new twin over the FP_BOOT_TABLES seat (the conf-
/// vs-carrier seat-mirror cite at the fp_b :68-:76 law); :1517 fpCreate-
/// ServiceMaps(sc) — THE POPULATE PROVIDER SEAM (law (4): the walk-the-
/// otn_map-and-add body belongs to the service rule-map owner (MEASURED
/// at the service-map sibling's populate home; the sheet's pointer lands
/// at that SAME home) — NEVER re-forked here; NO provider = the EMPTY-
/// srmm face, every later arm walks empty (the harness-pinned zero-
/// service boot)); :1518 the sorted print leg; :1520-:1521 the debug
/// rule-map print legs (the C's TWO legs call fpPrintServiceRuleMapTable
/// for to_srv / to_cli — the pair lands inside the fp_print_service_rule-
/// _maps twin at its :1367-:1371 home, the cite rides THERE); :1523 the
/// map-rule-group build (the spgmm/sopg seats land at :1313/:1314 IN-
/// SIDE it — the C's seat ORDER kept: srmm NEW at :1515 BEFORE the :1313
/// spgmm so the :1316-:1320 srmm directions see a seated table); :-
/// :1525-:1526 the debug summary face (the service-map sibling's print
/// face — the sheet pins the sibling home; the FIVE literal LogMessage
/// lines + the TWO get_count gates the boot DRIVES over the spgmm seats
/// IT owns land literal at the cite, the sibling-face ownership cite
/// rides, the boot INVOKES per :1526); :1528-:1529 `ServiceMapFree(sc->
/// srmmTable)` = the fp_d :34-:37 free-twin drop (the sflist_free de-
/// leter legs = the Rc-drop face cited there) + the sc-member re-null =
/// the take() None seat.
pub fn fp_create_service_rule_groups(sc: &SnortConfig, world: &mut FpWorld<'_>) {
    FP_BOOT_TABLES.with(|t| {
        t.borrow_mut().srmm_table = Some(SrmmTableFace::service_map_new()); // :1515
    });

    // :1517 the populate seam (law (4); NO provider populates NOTHING):
    FP_SERVICE_POPULATE.with(|s| {
        if let Some(f) = *s.borrow() {
            f(world, sc);
        } // else the EMPTY-srmm face (cited at the fn header)
    });

    fp_print_service_rules_by_proto(world.log); // :1518

    if FP_FP_CONFIG.with(|f| f.borrow().debug_print_rule_group_build_details) {
        fp_print_service_rule_maps(world.log); // :1520-:1521 (the pair
    }                                         //  inside the twin, cited)

    fp_create_service_map_rule_groups(sc, world); // :1523

    if FP_FP_CONFIG.with(|f| f.borrow().debug_print_rule_group_build_details) {
        fp_print_service_rule_group_summary(world.log); // :1525-:1526
    }

    FP_BOOT_TABLES.with(|t| {
        let tb = &mut *t.borrow_mut();
        if let Some(srm) = tb.srmm_table.take() {
            SrmmTableFace::free(srm); // :1528 (the ServiceMapFree drop
        } // face; :1529 the sc-member re-nullptr = the take() None seat)
    });
}

/// the fpPrintServiceRuleGroupSummary legs (the service-map sibling FACE
/// owns the fn — the sheet pins its print home; the FIVE literal LogMes-
/// sage lines + the TWO get_count gates the boot drives over the spgmm
/// carrier seats IT owns: the honest shape once — the lines land literal
/// at the cite, the sibling's GHash WALKS never re-forked, the get_count
/// legs are plain seat reads):
pub fn fp_print_service_rule_group_summary(log: &mut LogEngine) {
    log.log_message_stdout("+--------------------------------\\n", &[]); // sib :174
    log.log_message_stdout("| Service-RuleGroup Table Summary \\n", &[]); // sib :175
    log.log_message_stdout("---------------------------------\\n", &[]); // sib :176
    FP_BOOT_TABLES.with(|t| {
        let tb = t.borrow();
        if let Some(spgmm) = tb.spgmm_table.as_ref() {
            let n = spgmm.to_srv.get_count(); // sib :178 (`unsigned n =
            if n != 0 {                       //  spgmm->server_map->get_
                log.log_message_stdout(       //  count()`)
                    "| server   : %u services\\n",
                    &[Arg::U(n as u64)],
                ); // sib :179
            }
            let n = spgmm.to_cli.get_count(); // sib :181
            if n != 0 {
                log.log_message_stdout(
                    "| client   : %u services\\n",
                    &[Arg::U(n as u64)],
                ); // sib :182
            }
        }
    });
    log.log_message_stdout("---------------------------------\\n", &[]); // sib :184
}
//-------------------------------------------------------------------------
// THE EXTERNS — cc :1556-:1650 / :1652-:1666 (h :56-:57 declares; the-
// E9 dup face's measured 3 with get_pattern_info).
//-------------------------------------------------------------------------

/// :1556-:1650 THE boot. :1558 ``assert(sc)`` — the &SnortConfig ref-law-
/// cite (never-null at the landed signature). :1560 `port_tables = sc->-
/// port_tables` — THE compiled-rail carrier (FP_COMPILED_SEAT, the fp_b-
/// :108-:146 law; the seat take/re-install mirrors the C's in-place sc-
/// member reads: the FINALIZED tables stay seated — the C frees them at-
/// conf destruction, the ports row owns that, cited); :1561/:1565 the fp-
/// seat (= the FP_FP_CONFIG carrier, the deviation cited at the ladder's-
/// header); :1564/:1565/:1566 the assert cites (the C's port_tables fp-
/// nullptr faces = the missing-seat skip legs the row reads HONESTLY,-
/// never reproduced as a crash — the D3 law re-ridden); :1567-:1571 the-
/// ZERO-RULE early return (the get_rule_count seat face (the deviation-
/// cited at the part-E seat); the sopg-only seat leg :1569 (`new sopg_-
/// table_t(sc->proto_ref->get_count())`) OVER the carrier); :1573-:1575-
/// the three counter resets (the fp_b fp_row_reset_counters face); :-
/// :1577 start_search_engine (the fp_b seam; the real searcher-thread-
/// seats = the manager row); :1579-:1601 the five debug label legs + the-
/// three worker legs (fp_create_rule_groups / fp_create_rule_maps / fp_-
/// create_service_rule_groups — the exact C order); :1603-:1604 the mpse-
/// loaded/dumped seats; :1606 the ``!sc->test_mode() or sc->mem_check()``-
/// gate (the landed run-flag faces :2725/:2728); THE COMPILE ARM :1607-:
/// :1618: the HAVE_HYPERSCAN deserialization block :1608-:1611 NEVER-
/// ENTERS (the token walked ABSENT; the fp_d :274-:283 serialize-cite-
/// law; the harness NF line pins the arms OFF — the seats stay 0, cited-
/// inline, NEVER called); :1613 the compile leg `compile_mpses(sc, can_-
/// build_mt(fp))` — the fp_b can_build_mt (:1532-:1549, fp_b's landing,-
/// cited HERE only) + the fp_d thread-pool-drain-SERIAL law (:211-:272);-
/// :1614 the expected = mpse_count + offload_mpse_count read (the fp_b-
/// carrier faces); :1616-:1617 the ParseError arithmetic ``expected - c``-
/// — the C's UNSIGNED WRAP face the row reads with saturating_sub (the-
/// negative-count wrap the C would print as U_MAX the row never repro--
/// duces, cited at the leg); :1620-:1621 the print pair (the port-groups-
/// return feeds the service-groups LABEL arg inverted (!label) — the-
/// one-label law: exactly ONE "fast pattern groups" header prints);:-
/// :1623-:1626 the hyperscan SERIALIZE block (NEVER enters, cited the-
/// same face); :1628-:1634 the search-engine label block (`auto method =
/// get_search_method()`; the label builds "search engine (method|un-
/// specified)"; the get_search_method twin fp_b :250-:252, the nullptr-
/// api -> None -> "unspecified" face); :1636-:1640 the offload block (:-
/// :1636's SECOND get_offload_search_api read — the ``and`` chain's truth-
/// face ported literal); :1642-:1645 the four LogCount legs (the landed-
/// nonzero-only quirk: truncated patterns / fast pattern only / mpse_-
/// loaded / mpse_dumped — the last two STAY 0 at the walked build (the-
/// hyperscan law) so they print NOTHING, harness-pinned); :1647 setup_-
/// search_engine (the fp_b seam); :1649 ``return 0`` — the boot NEVER fails
/// at this landing (the C's only failure face is the :1617 ParseError-
/// that does NOT abort, same face).
pub fn fp_create_fast_packet_detection(world: &mut FpWorld<'_>, sc: &SnortConfig) -> i32 {
    // P2m: publish the content-literals rail (the RuleCoreState
    // literal_contents_by_rule clone) BEFORE the rule-group build, so
    // fp_seat_content_gate can bind each content rule's literals to its
    // Content-node option host (the install_rule_count_seat :4117 precedent).
    install_content_literal_seat(&*world.core);
    // P2t STEP 2 + P2x PRODUCTION POSTURE (MEASURED): bridge the sc
    // FastPatternConfig search_api into the FP_FP_CONFIG carrier (the
    // has_api face the create leg reads) — the null-api arm installs
    // NOTHING (the inert face). P2x: on a landed bridge ALSO install the
    // content provider (the api/provider COUPLING LAW, cited at
    // fp_install_content_seat). The provider is AC-GATED (fp_create.rs
    // :2240): it feeds ONLY AC-expressible rules to the engine route, so a
    // window/negate rule KEEPS `nfp_rules` and route-(b) stays its fire
    // authority. The pre-P2x wall was a NAIVE install that fed window rules
    // too -> they starved out of `nfp_rules` -> route-(b) silent AND the
    // drain refused them -> repro 2/1 -> 0/0. Gated, the provider moves ONLY
    // the drain-decidable rules (already compiled into the P2b engine from
    // the same literals seat, mpse_from_rules.rs:530) onto the drain fire
    // authority — repro-safe. The boot call site cites fp_create.cc:504-:511.
    if fp_install_content_seat(sc) {
        set_fp_content_provider(Some(fp_literals_content_provider));
    }
    // :1560 the compiled-rail carrier seat (the take/re-install law):
    let mut port_tables = FP_COMPILED_SEAT.with(|t| t.borrow_mut().take());
    // :1561/:1565 fp = sc->fast_pattern_config — the FP_FP_CONFIG seat;-
    // :1562 the debug gate read:
    let log_rule_group_details =
        FP_FP_CONFIG.with(|f| f.borrow().debug_print_rule_group_build_details); // :1562

    // :1564/:1565 `assert(port_tables); assert(fp);` — CITED: the miss-
    // ing-seat legs below read the honest skip face (NEVER a crash):
    //
    // :1567-:1571 the ZERO-RULE sopg-only return:
    if fp_rule_count() == 0 {
        FP_BOOT_TABLES.with(|t| {
            let n = FP_PROTO_REF.with(|p| p.borrow().get_count()) as usize; // the :1569 proto_ref->get_count face
            t.borrow_mut().sopg_table = Some(SopgTableFace::new(n)); // :1569
        });
        return 0; // :1570
    }

    fp_row_reset_counters(); // :1573-:1575

    // :1577 MpseManager::start_search_engine(fp->get_search_api()):
    let search_api = FP_FP_CONFIG.with(|f| f.borrow().get_search_api().cloned());
    start_search_engine(world, &search_api);

    if log_rule_group_details {
        world.log.log_message_stdout("Creating Port Groups....\n", &[]); // :1580
    }
    if let Some(pt) = port_tables.as_mut() {
        fp_create_rule_groups(sc, pt, world); // :1582
    } // (the :1564 missing-seat skip cite lands here — portless conf)

    if log_rule_group_details {
        world.log.log_message_stdout("Port Groups Done....\n", &[]); // :1586
        world.log.log_message_stdout("Creating Rule Maps....\n", &[]); // :1587
    }
    if let Some(pt) = port_tables.as_mut() {
        fp_create_rule_maps(sc, pt); // :1590
    }

    if log_rule_group_details {
        world.log.log_message_stdout("Rule Maps Done....\n", &[]); // :1594
        world.log.log_message_stdout("Creating Service Based Rule Maps....\n", &[]); // :1595
    }
    fp_create_service_rule_groups(sc, world); // :1598
    // (the srmm/spgmm/sopg seats land INSIDE: :1515 then :1313/:1314, the-
    // C's own creation order the row re-forks EXACTLY — the seat-order law)

    if log_rule_group_details {
        world.log.log_message_stdout("Service Based Rule Maps Done....\n", &[]); // :1601
    }

    let mpse_loaded: u32 = 0; // :1603 (the :1610 fp_deserialize leg lives
    let mpse_dumped: u32 = 0; // :1604 UNDER HAVE_HYPERSCAN — below)

    // :1606 `if ( !sc->test_mode() or sc->mem_check() )` (the landed run-
    // flag gates; the C's short-circuit OR face):
    if !sc.test_mode() || sc.mem_check() {
        // :1608-:1611 `#ifdef HAVE_HYPERSCAN if (!fp->get_rule_db_dir().
        // empty()) mpse_loaded = fp_deserialize(sc, dir); #endif` — the-
        // token walked ABSENT at the build (MEASURED; harness-pinned NF-
        // line): the block NEVER ENTERS; mpse_loaded STAYS 0 (the fp_d :-
        // :278-:283 serialize-cite seats land UNCALLED, cited here):
        let c = compile_mpses(world, sc, FP_FP_CONFIG.with(|f| can_build_mt(sc, &f.borrow()))); // :1613 (the can_build_mt call cite — the BODY lands in fp_b :342-:358)
        let (mpse_count, offload_mpse_count, _fp_only) = fp_row_faces(); // :1614 reads
        let expected: u32 = mpse_count + offload_mpse_count; // :1614
        if c != expected {
            // :1616-:1617 `ParseError("Failed to compile %u search en-
            // gines", expected - c)` — the C's UNSIGNED WRAP face lands as
            // saturating_sub (the U_MAX face the row NEVER prints; cited):
            world.log.parse_error(
                "Failed to compile %u search engines",
                &[Arg::U(expected.saturating_sub(c) as u64)],
            );
        }
    }

    // :1620-:1621 the pair (the missing-seat face = the false-label leg,
    // the D3 carrier law cited above):
    let label = match port_tables.as_mut() {
        Some(pt) => fp_print_port_groups(pt, world.log), // :1620
        None => false,
    };
    fp_print_service_groups(!label, world.log); // :1621 (the !label face:
                                                // the one-label law)

    // :1623-:1626 the HAVE_HYPERSCAN SERIALIZE block — NEVER enters (the
    // same walked-absent token face cited above): mpse_dumped STAYS 0.

    // :1628-:1634 the search-engine block:
    let (mpse_count, offload_mpse_count, fp_only) = fp_row_faces();
    let _ = fp_only; // (the :1643 LogCount leg reads it below via the
                     // seat face — the re-read mirrors the C's statics)
    if mpse_count != 0 {
        let method = FP_FP_CONFIG.with(|f| f.borrow().get_search_method().map(|m| m.to_string())); // :1630
        let search_label = format!("search engine ({})", method.unwrap_or_else(|| "unspecified".to_string())); // :1631 (the nullptr-api -> "unspecified" face, the fp_b :250-:252 cite)
        log_label(world.log, &search_label, Phase::Stdout); // :1632
        FP_FP_CONFIG.with(|f| print_mpse_summary(&f.borrow().get_search_api().cloned())); // :1633 (the fp_b print seam)
    }

    // :1636-:1640 the offload block (the count gate AND the api-present
    // read — the C's `and` chain literal):
    if offload_mpse_count != 0
        && FP_FP_CONFIG.with(|f| f.borrow().get_offload_search_api().is_some())
    {
        log_label(world.log, "offload search engine", Phase::Stdout); // :1638
        FP_FP_CONFIG.with(|f| print_mpse_summary(&f.borrow().get_offload_search_api().cloned())); // :1639
    }

    // :1642-:1645 the four LogCount legs (the landed nonzero-only quirk
    // pinned at the log-stats home):
    log_count(world.log, "truncated patterns", FP_FP_CONFIG.with(|f| f.borrow().get_num_patterns_truncated()) as u64, Phase::Stdout); // :1642
    log_count(world.log, "fast pattern only", fp_only as u64, Phase::Stdout); // :1643 (the :69 static seat)
    log_count(world.log, "mpse_loaded", mpse_loaded as u64, Phase::Stdout); // :1644 (the hyperscan law: the seat STAYS 0, never prints)
    log_count(world.log, "mpse_dumped", mpse_dumped as u64, Phase::Stdout); // :1645 (ditto)

    // :1647 MpseManager::setup_search_engine(fp->get_search_api(), sc):
    let search_api = FP_FP_CONFIG.with(|f| f.borrow().get_search_api().cloned());
    setup_search_engine(world, &search_api);

    // the carrier RE-INSTALL (the C keeps sc->port_tables pointing at the
    // FINALIZED tables until conf destruction — the ports row's drop face
    // cited at the fp_b :132-:137 law):
    FP_COMPILED_SEAT.with(|t| {
        *t.borrow_mut() = port_tables;
    });

    0 // :1649
}

/// :1652-:1666 the delete extern. :1654-:1655 the conf-null gate (the C-
/// arg nullptr leg = the Option::None face); :1658-:1659 `delete sc->
/// detection_option_hash_table; delete sc->detection_option_tree_hash_-
/// table` — the 19b OWNS those registries (the private DOT_SC_TABLES/-
/// DOT_* seat faces, fp_a's header cite — the row NEVER frees a foreign
/// registry: the legs land CITED-NO-OP, the honest deviation; the 19b
/// carrier lives per-thread to its own owner's drop face); :1661 the
/// rule-map free (the fp_free_rule_maps twin over the carrier); :1662 the
/// spgmm free (the fp_d :59-:61 twin, the carrier seat take = the C's
/// delete + sc-member drop); :1664-:1665 the sopg delete (the carrier
/// None; the ``if (sc->sopgTable)`` gate leg).
pub fn fp_delete_fast_packet_detection(sc: Option<&SnortConfig>) {
    if sc.is_none() {
        return; // :1654-:1655
    }
    // :1658-:1659 CITED-NO-OP legs (the 19b-owned option-table registries;
    // the sheet's one-home law: NEVER free another row's seat):
    fp_free_rule_maps(sc); // :1661
    FP_BOOT_TABLES.with(|t| {
        let tb = &mut *t.borrow_mut();
        if let Some(spgmm) = tb.spgmm_table.take() {
            SpgmmTableFace::service_rule_group_map_free(spgmm); // :1662
        }
        if tb.sopg_table.is_some() {
            tb.sopg_table = None; // :1664-:1665 (the delete + the sc-
        }                          // member re-seat pair)
    });
}

/// :1668-:1679 the no-content warning leg. :1670-:1671 the warned gate
/// (the treenodes :349/:352 twin); :1673 `const char* type = otn->
/// longestPatternLen ? "negated" : "no"` — the LITERAL oddity ported: a
/// rule WITH a longest pattern (negated-content path) says "negated",-
/// the no-pattern path says "no"; :1675-:1676 the ParseWarning over the-
/// landed WARN_RULES group + the cfmt legs; :1678 the set_warned_fp seat.
pub fn print_nfp_info(group: &str, otn: &OtnHandle, world: &mut FpWorld<'_>) {
    if otn.borrow().warned_fp() {
        return; // :1670-:1671
    }
    let r#type = if otn.borrow().longest_pattern_len != 0 {
        "negated" // :1673 (the longestPatternLen truth face)
    } else {
        "no"
    };
    // P2h fix: the cfmt legs read the sig fields into locals so the
    // RefCell borrow ends BEFORE :1678 set_warned_fp's borrow_mut (the
    // ground :1675-:1678 holds no borrow across the write; the C raw
    // pointer face has no aliasing law). LATENT until P2h: the call
    // needs a built rule group, which needs the installed SC seats.
    let (gid, sid, rev) = {
        let o = otn.borrow();
        (o.sigInfo.gid, o.sigInfo.sid, o.sigInfo.rev)
    };
    world.log.parse_warning(
        WARN_RULES,
        "%s rule %u:%u:%u has %s fast pattern",
        &[
            Arg::S(Some(group.into())),
            Arg::U(gid as u64),
            Arg::U(sid as u64),
            Arg::U(rev as u64),
            Arg::S(Some(r#type.into())),
        ],
    ); // :1675-:1676
    otn.borrow_mut().set_warned_fp(); // :1678
}

/// :1681-:1701 (h :58 declare — THE EXTERN face the K vectors pin EXACT-
/// ly): ``hex`` = "| " then per byte the ``%2.02X `` leg then "|"; ``txt`` =
/// "'" then each byte's isprint? byte : '.' leg then "'"; ``opts`` = "(-" +
///  (" user" when fast-pattern) + (" negated" when negated) + " )".
///  The isprint rail = 0x20..=0x7E (the sheet K law; the C::isprint locale-
///  default face over bytes). The loop :1686 runs `fp_offset .. fp_-
///  offset + fp_length` over pattern_buf: the C indexes UNGUARDED (:
///  :1688) — the row reads the honest beyond-end SKIP face (the parse
///  rails keep offset+length inside the buffer — the fpGetFinalPattern-:
///  :962 assert face re-ridden; the pinned K inputs NEVER leave range).
///  The out-legs land in the C's by-reference shape (&mut String re-
///  assignment — the C ``hex = "| "`` OVERWRITES, so the legs CLEAR first).
///  The C's ``snprintf(buf, sizeof(buf), "%2.02X ", (uint8_t)b)`` face =-
///  the exact format! width/precision twin (min-width 2, zero-pad 2 ==-
///  ``{:02X}`` + the trailing space — byte-exact for every 0..=255).
pub fn get_pattern_info(pmd: &FpPatternFace, hex: &mut String, txt: &mut String, opts: &mut String) {
    hex.clear(); // :1684 (`hex = "| "` — the assignment face)
    hex.push_str("| ");
    txt.clear(); // :1685 (`txt = "'"`)
    txt.push('\'');
    let start = pmd.fp_offset as usize; // :1686
    let end = start + pmd.fp_length as usize;
    for i in start..end {
        if let Some(&b) = pmd.pattern_buf.get(i) {
            hex.push_str(&format!("{b:02X} ")); // :1688 (%2.02X )
            txt.push(if (0x20u8..=0x7Eu8).contains(&b) { b as char } else { '.' }); // :1690
        } // (the C's unguarded index face cited above)
    }
    hex.push('|'); // :1692
    txt.push('\''); // :1693

    opts.clear(); // :1695 (`opts = "("`)
    opts.push('(');
    if pmd.is_fast_pattern() {
        opts.push_str(" user"); // :1696-:1697
    }
    if pmd.is_negated() {
        opts.push_str(" negated"); // :1698-:1699
    }
    opts.push_str(" )"); // :1700
}

/// :1703-:1713 (the second ^static print body; h has NO declare — the-
/// file-static :78 forward). The STRINGS land computed EXACTLY (the :-
/// :1708 get_pattern_info leg) and the finished message lands at the-
/// CITED TRACE SINK (law (8): the C's `trace_logf(detection_trace, -
/// TRACE_FP_INFO, nullptr, ...)` face at the walked detect-trace home-
/// has detection_trace == nullptr — NOTHING prints; the harness NF line-
/// pins the wall; the sink seat + its NO-OP default cite at the B1 face-
/// NOTHING fabricated prints, NOTHING dropped silently: the strings are-
/// REAL and handed over, the cite is the wall). :1710-:1712 the format-
/// string + the arg EXACTLY (the sticky_buf seat, the fp_length seat,-
/// the txt/hex/opts trio, the section label leg = the landed pdu-sec-
/// tion SECTION_TO_STR rail (fp_utils home cite: the section_to_str-
/// table), sect rail 0..=4).
pub fn print_fp_info(
    group: &str,
    otn: &OtnHandle,
    pmd: &Rc<RefCell<FpPatternFace>>,
    sect: usize,
    _world: &mut FpWorld<'_>,
) {
    let mut hex = String::new(); // :1706 (the C's three empty strings)
    let mut txt = String::new();
    let mut opts = String::new();
    {
        let p = pmd.borrow();
        get_pattern_info(&p, &mut hex, &mut txt, &mut opts); // :1708
    }
    let o = otn.borrow();
    let p = pmd.borrow();
    // :1710-:1712 (`"%s group, %u:%u:%u %s[%u] = %s %s %s, section %s
    // ",
    // group, gid, sid, rev, sticky_buf, fp_length, txt, hex, opts,
    // section_to_str[sect]`):
    let msg = cfmt(
        "%s group, %u:%u:%u %s[%u] = %s %s %s, section %s\n",
        &[
            Arg::S(Some(group.into())),
            Arg::U(o.sigInfo.gid as u64),
            Arg::U(o.sigInfo.sid as u64),
            Arg::U(o.sigInfo.rev as u64),
            Arg::S(Some(p.sticky_buf.clone().into())),
            Arg::U(p.fp_length as u64),
            Arg::S(Some(txt.into())),
            Arg::S(Some(hex.into())),
            Arg::S(Some(opts.into())),
            Arg::S(Some(SECTION_TO_STR[sect.min(SECTION_TO_STR.len() - 1)].into())),
        ],
    );
    trace_logf(msg); // the cited sink (law (8); the DROPS at the walked-
                     // nullptr-trace face — the honest face pinned by-
                     // the NF line)
}
