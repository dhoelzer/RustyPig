//! detection/matcher.rs — proto/port-only rule matcher (alert-fire fix leg).
//!
//! WHY THIS EXISTS (the defect): a rule with detection options stripped of
//! content (e.g. `alert tcp any any -> any any (msg:"..."; sid:...; rev:1;)`)
//! never fired an alert — the fast log stayed empty. The ported search engine
//! is unported, so content rules can never match; but PROTO/PORT-only rules
//! must still fire.
//!
//! Ground basis:
//! - `Snort3Src/src/detection/inspect.cc` :77-117 — rule selection walks the
//!   rule tree and dispatches per-rule inspection.
//! - `Snort3Src/src/detection/inspect.cc` :288-322 — proto/port matching on the
//!   rule header before the content search.
//!
//! WHAT IT MATCHES: rules whose ONLY detection content is the rule header
//! (proto + ports). Concretely, per OTN in `RuleCoreState::otn_map`:
//! - SKIP when the rule carries content options — an `OptFpList` chain node
//!   that is not the mandatory trailing `LeafNode` (ground
//!   `parse_rule.cc` appends a LeafNode per rule; every real content option
//!   appends a Content node), or any `IpsOption` landed on the chain, or a
//!   non-empty `buffer_setters` list.
//! - SKIP when no RTN is attached for the OTN's policy (header lives on the
//!   RTN) or the RTN has no header.
//! - MATCH on the RTN header: `proto` ("any"/empty matches all; tcp/udp/icmp
//!   compare against the packet's decoded `ip_proto_next`), and `src_ports` /
//!   `dst_ports` ("any"/empty matches all; else a single port or a
//!   `lo:hi` range, compared against the TCP/UDP ports decoded from the
//!   packet's IPv4 header at the fixed 20/22-byte offsets — bounds-checked,
//!   never panicking; on any difficulty the rule is treated as no-match).
//!
//! IP-ADDRESS matching is intentionally NOT implemented (the SFIpVar layer is
//! unported here); address-bearing rules therefore match on proto/ports only,
//! which is the minimal leg the alert-fire fix requires.
//!
//! Ground: `/opt/data/snort3-src/src/detection/`.

use std::collections::HashSet;

use crate::detection::fp_create::{PMD_LITERAL, PMD_NEGATED, PMD_NO_CASE, PMD_RELATIVE};
use crate::detection::mpse_from_rules::{self as mpse, P2bMatch};
use crate::detection::parse_rule::{LiteralContent, RuleCoreState};
use crate::detection::signature::{OtnMap, otn_lookup};
use crate::detection::treenodes::{OptTreeNode, RtnHandle, get_rtn_from_otn};
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{EvalStatus, OptionType};
use crate::helpers::boyer_moore_search::{self, LiteralSearch};
use crate::ips_options::ips_content::{check_and_pattern_match, ContentData};
use crate::protocols::packet::Packet;

/// Protocol numbers the matcher compares against `Packet::ip_proto_next`
/// (ground `Snort3Src/src/protocols/ipv4.h` — IANA protocol numbers).
mod proto {
    pub const ICMP: u8 = 1;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
}

/// A matched rule: (message, gid, sid, rev) — the fields the alert fire
/// path needs. `rev` is the rule's revision (FIX unit D2: ground prints it
/// in the fast-log header triple, alert_fast.cc:353-354 via
/// event.cc:106-108 get_sig_ids, so it must ride the match rather than
/// being hardcoded to 0 at the format site).
pub type Match = (String, u32, u32, u32);

/// Does this OTN carry content options (or any landed IpsOption)?
///
/// The ported parse path appends a mandatory trailing `LeafNode` to every
/// rule's `opt_func` chain (`parse_rule.rs` rule-close: "every parsed rule
/// gets a LeafNode appended"), so `opt_func.is_some()` alone proves nothing.
/// A rule is content-bearing when any chain node is NOT that LeafNode, or any
/// node landed an `IpsOption`, or `buffer_setters` is non-empty.
fn has_content_options(otn: &OptTreeNode) -> bool {
    if !otn.buffer_setters.is_empty() {
        return true;
    }
    let mut cur = otn.opt_func.clone();
    while let Some(node) = cur {
        let nb = node.borrow();
        if nb.opt_type != OptionType::LeafNode {
            return true;
        }
        if nb.ips_opt.is_some() {
            return true;
        }
        cur = nb.next.clone();
    }
    false
}

/// Parse a ground port spec: "80" → 80..=80, "1:1024" → 1..=1024.
/// "any"/empty are handled by the caller (match-all). Malformed → None
/// (caller treats the rule as no-match — never panics).
fn parse_port_spec(spec: &str) -> Option<(u16, u16)> {
    let s = spec.trim();
    if s.is_empty() {
        return None;
    }
    match s.split_once(':') {
        None => {
            let p: u16 = s.parse().ok()?;
            Some((p, p))
        }
        Some((lo, hi)) => {
            let lo: u16 = if lo.trim().is_empty() {
                0
            } else {
                lo.trim().parse().ok()?
            };
            let hi: u16 = if hi.trim().is_empty() {
                u16::MAX
            } else {
                hi.trim().parse().ok()?
            };
            if lo <= hi {
                Some((lo, hi))
            } else {
                None
            }
        }
    }
}

/// Does the rule's port spec match all / the given port?
fn port_matches(spec: &str, port: Option<u16>) -> bool {
    let s = spec.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("any") {
        return true;
    }
    let Some(p) = port else {
        return false;
    };
    match parse_port_spec(s) {
        Some((lo, hi)) => p >= lo && p <= hi,
        None => false, // malformed spec → no-match (ground treats it the same)
    }
}

/// Does the rule's proto spec match the packet's IP protocol number?
fn proto_matches(spec: &str, pkt_proto: Option<u8>) -> bool {
    let s = spec.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("any") || s.eq_ignore_ascii_case("ip") {
        return true;
    }
    let Some(pp) = pkt_proto else {
        return false;
    };
    let want = if s.eq_ignore_ascii_case("tcp") {
        proto::TCP
    } else if s.eq_ignore_ascii_case("udp") {
        proto::UDP
    } else if s.eq_ignore_ascii_case("icmp") {
        proto::ICMP
    } else {
        return false; // proto the matcher does not decode → no-match
    };
    pp == want
}

/// Read the big-endian 16-bit port at `off` in the packet bytes.
fn rd_port(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// Decode (src, dst) ports from a Packet's raw bytes, minimal way:
/// locate the IPv4 header via the linktype offset, read IHL, then ports at
/// the fixed offsets the task pins (TCP: ip_hdr[20..22]/[22..24], UDP: same).
/// Bounds-checked throughout; None on any difficulty (never panics).
fn decode_ports(pkt: &Packet, ip_proto: u8) -> (Option<u16>, Option<u16>) {
    if ip_proto != proto::TCP && ip_proto != proto::UDP {
        return (None, None);
    }
    let ip_off = match pkt.linktype {
        1 => 14,  // DLT_EN10MB: Ethernet header
        0 => 4,   // DLT_NULL: loopback header
        _ => 0,   // DLT_RAW / unknown: IP starts at beginning
    };
    decode_ports_at(pkt.data(), ip_off, ip_proto)
}

/// Inner port reader at a known IP-header offset (unit-testable).
fn decode_ports_at(data: &[u8], ip_off: usize, ip_proto: u8) -> (Option<u16>, Option<u16>) {
    if ip_proto != proto::TCP && ip_proto != proto::UDP {
        return (None, None);
    }
    let Some(v4) = data.get(ip_off) else {
        return (None, None);
    };
    let ihl = (*v4 & 0x0f) as usize;
    if ihl < 5 {
        return (None, None);
    }
    let transport_off = ip_off + ihl * 4;
    let sp = rd_port(data, transport_off);
    let dp = rd_port(data, transport_off + 2);
    (sp, dp)
}

/// The packet's IP protocol number as decoded by the packet manager
/// (`packet_manager.rs` decode sets `ip_proto_next` from the IPv4 header).
fn pkt_proto(pkt: &Packet) -> Option<u8> {
    let p = pkt.ip_proto_next;
    // 255 = PROTO_NOT_SET — nothing decoded, treat as unknown.
    if p == 255 {
        None
    } else {
        Some(p)
    }
}

/// How a content-bearing rule reaches its verdict (P2c).
///
/// Ground fires content rules through the AC/recheck path ONLY —
/// `fp_search`'s `batch_search` is the pre-filter (`fp_detect.cc:863-:897`)
/// and `PatternMatchData::uniSearchReal` (`ips_content.cc:285-:428`) is the
/// recheck that applies offset/distance/depth/within/negate. There is no
/// separate literal matcher in ground. This enum names which of those two
/// legs decides a content rule here:
///
/// - [`ContentPolicy::Interim`]: the BM literal scan decides (the pre-P2c
///   behavior; kept because the interim scan is the only thing that can model
///   `negate` and the window options without a ported recheck).
/// - [`ContentPolicy::Ac(&set)`]: the compiled AC engine's recorded matches
///   decide — ground's shape, with the pre-filter as the authority for the
///   rules it can fully express (see the gate below).
#[derive(Debug, Clone, Copy)]
pub enum ContentPolicy<'a> {
    Interim,
    /// The set of `(gid, sid)` the AC engine recorded for THIS packet.
    Ac(&'a HashSet<(u32, u32)>),
}

/// Match every rule against the packet: proto/port gates for every rule, and
/// the content leg per [`ContentPolicy`].
///
/// Returns (message, gid, sid, rev) for each matching rule, in OTN insertion
/// order. Rules with content options but no captured literal contents,
/// missing headers, or missing RTNs are skipped.
pub fn match_rules(rules: &RuleCoreState, pkt: &Packet) -> Vec<Match> {
    match_rules_inner(rules, pkt, ContentPolicy::Interim)
}

/// P2c fire-leg entry: match with the AC engine's recorded `(gid,sid)` set as
/// the content authority (ground's AC-pre-filter shape; see
/// [`ContentPolicy`]).
///
/// Proto/port gates are IDENTICAL to [`match_rules`] — the AC path carries no
/// header logic of its own (ground's header gate is `fp_eval_header_ip`,
/// `fp_detect.cc:1059-:1074`, upstream of `fp_search`).
///
/// A content rule is delegated to the AC set ONLY when the AC engine can
/// fully express it: every captured literal is feasible, non-negated, and
/// carries no `offset`/`distance`/`depth`/`within` window. Those options are
/// RECHECK concerns in ground (`uniSearchReal`, ips_content.cc:323/:388-:397)
/// and the AC engine ignores them by construction (`acsm_search_dfa_full`,
/// acsmx2.cc:1015-:1077, reads neither `negative` nor any window), so a rule
/// that uses them keeps the BM recheck instead of firing on a raw pre-filter
/// hit. Everything else (header-only rules, rules with no literals) is
/// unchanged from [`match_rules`].
pub fn match_rules_with_ac(
    rules: &RuleCoreState,
    pkt: &Packet,
    ac_matches: &HashSet<(u32, u32)>,
) -> Vec<Match> {
    match_rules_inner(rules, pkt, ContentPolicy::Ac(ac_matches))
}

fn match_rules_inner(rules: &RuleCoreState, pkt: &Packet, policy: ContentPolicy<'_>) -> Vec<Match> {
    let mut out = Vec::new();
    let pp = pkt_proto(pkt);

    for otn in rules.otn_map.entries.iter() {
        let ob = otn.borrow();

        // Interim literal-content leg: the per-rule captured contents the
        // parse path stashed keyed by (gid, sid) (parse_rule.rs close). The
        // parse-time staging table (RuleCoreState::literal_contents) is
        // cleared at every rule open, so it cannot attribute literals per-rule
        // at match time; the keyed table can.
        let lcs: Option<&Vec<LiteralContent>> =
            rules.literal_contents_by_rule.get(&(ob.sigInfo.gid, ob.sigInfo.sid));
        // A rule is content-bearing when the opt_func chain says so (hand-built
        // fixtures) OR literals were captured for it (parsed rules).
        let content_bearing = has_content_options(&ob) || lcs.is_some();
        let key = (ob.sigInfo.gid, ob.sigInfo.sid);

        // Header lives on the RTN; pair through proto_nodes[policy]. Both the
        // proto/port-only and the content paths gate on it.
        let rtn: RtnHandle = match get_rtn_from_otn(&otn, ob.proto_node_num.saturating_sub(1))
            .or_else(|| first_rtn(&ob))
        {
            Some(r) => r,
            None => continue,
        };
        let header = {
            let rb = rtn.borrow();
            match &rb.header {
                Some(h) => h.clone(),
                None => continue,
            }
        };

        // Proto gate.
        if !proto_matches(&header.proto, pp) {
            continue;
        }

        // Port gates. Port decode needs the proto; for TCP/UDP read the
        // fixed-offset ports off the datagram.
        let (sp, dp) = match pp {
            Some(p) => decode_ports(pkt, p),
            None => (None, None),
        };
        if !port_matches(&header.src_ports, sp) {
            continue;
        }
        if !port_matches(&header.dst_ports, dp) {
            continue;
        }

        // Content leg: a content-bearing rule must ALSO satisfy its captured
        // literals. A rule with content options but nothing captured (regex-only
        // or unparsed) stays skipped — unchanged behavior.
        if content_bearing {
            let Some(lcs) = lcs else {
                continue; // content options, nothing captured -> no-match
            };
            if lcs.is_empty() {
                continue;
            }
            // ANY infeasible entry -> the rule stays no-match (honest posture).
            if lcs.iter().any(|lc| !lc.feasible) {
                continue;
            }
            // P2c: when the AC engine can fully express this rule (plain
            // feasible literals, no negate, no window options) its recorded
            // match IS the verdict — ground's pre-filter-as-authority shape.
            // Otherwise fall through to the BM scan, which is the only landed
            // leg that can model negate/window (ground: uniSearchReal recheck,
            // ips_content.cc:285-:428).
            if let ContentPolicy::Ac(ac) = policy {
                if ac_expressible(lcs) {
                    if !ac.contains(&key) {
                        continue;
                    }
                    out.push((ob.sigInfo.message.clone(), ob.sigInfo.gid, ob.sigInfo.sid, ob.sigInfo.rev));
                    continue;
                }
            }
            // P2d: under the AC policy a window/negate rule (not
            // ac_expressible) is decided by the ported recheck —
            // uni_search_real + check_and_pattern_match (ground's two-stage
            // shape: the AC pre-filter, fp_detect.cc:863-:897, picks the
            // candidates, then the recheck applies
            // offset/depth/distance/within/negate, ips_content.cc:285-:428 +
            // :430-:440) — instead of the BM stopgap. Under Interim (the
            // AC-compile-fail fallback) the BM leg still decides, so the
            // compile-failure posture and the pinned BM parity tests are
            // untouched. A window rule therefore fires from exactly ONE leg.
            let decided = match policy {
                ContentPolicy::Ac(_) => recheck_matches(lcs, pkt),
                ContentPolicy::Interim => content_matches(lcs, pkt),
            };
            if !decided {
                continue;
            }
        }

        out.push((ob.sigInfo.message.clone(), ob.sigInfo.gid, ob.sigInfo.sid, ob.sigInfo.rev));
    }
    out
}

/// Can the compiled AC engine fully decide this rule? (See
/// [`match_rules_with_ac`].) True only for plain feasible literals: no
/// `negate` (the AC DFA still fires on a negated pattern's PRESENCE —
/// acsmx2.cc:1015-:1077 never reads `negative`; the negation is a recheck
/// concern, ips_content.cc:353-:359) and no `offset`/`distance`/`depth`/
/// `within` (the engine has no window concept at all).
pub fn ac_expressible(lcs: &[LiteralContent]) -> bool {
    lcs.iter().all(|lc| {
        lc.feasible
            && !lc.negate
            && !lc.offset_set
            && !lc.distance_set
            && !lc.depth_set
    })
}

/// P2c: recover a recorded AC match's START offset in the searched window.
///
/// The engine's match callback index is the ONE-PAST-END offset of the match:
/// ground computes it as `T - Tx` after `T` steps past the pattern
/// (`acsmx2.cc:1100`), with the case check reading back `T - mlist->n`
/// (`acsmx2.cc:1101`). So the start of a `k`-byte literal is `offset - k`,
/// where `k` is the matched literal's length (the `literal_index` names WHICH
/// literal, `mpse_from_rules.rs:326-:334`).
///
/// Returns `None` when the rule/literal is unknown or the recorded offset is
/// shorter than the pattern (a malformed record — the caller skips rather
/// than wrapping).
pub fn p2c_match_start(
    rules: &RuleCoreState,
    gid: u32,
    sid: u32,
    literal_index: u32,
    recorded_offset: usize,
) -> Option<usize> {
    let lcs = rules.literal_contents_by_rule.get(&(gid, sid))?;
    let lc = lcs.get(literal_index as usize)?;
    let plen = lc.pattern.len();
    recorded_offset.checked_sub(plen)
}

/// P2c: the byte slice the AC engine searches for this packet.
///
/// Ground searches the COOKED payload (`detection_engine.cc:206-:207
/// `p->data = c->buf; p->pkt = c->buf;``), so the AC window is the L4 payload,
/// not the datagram start — the same base [`content_matches`] uses, which keeps
/// the AC and BM legs looking at identical bytes. Falls back to the whole
/// datagram when the headers cannot be decoded (hand-built fixtures), matching
/// the BM leg's fallback rather than guessing a window.
pub fn content_search_slice(pkt: &Packet) -> &[u8] {
    let data = pkt.data();
    let base = payload_start(pkt).unwrap_or(0).min(data.len());
    &data[base..]
}

/// P2s: the AC-membership authority for the double-fire suppression gate.
///
/// The compiled AC engine (mpse_from_rules::compile_engine_from_rules) compiles
/// EVERY non-empty literal — window/negate options included (the engine has no
/// window concept, acsmx2.cc:1015-:1077 reads neither `negative` nor any
/// offset/distance/depth/within) — so a recorded `(gid, sid)` proves only that
/// the literal is PRESENT, never that a window rule is satisfied. The
/// membership set therefore decides ONLY the [`ac_expressible`] rules; the
/// window/negate rules keep their BM recheck authority
/// (`match_rules_inner`'s `recheck_matches` leg, ground uniSearchReal
/// ips_content.cc:285-:428).
///
/// This is the set half of ground's batch_search → rule_tree_queue →
/// MpseStash::process shape (fp_detect.cc:815-:825): the engine's recorded
/// matches are the pre-filter verdict for the rules it can fully express.
///
/// Returns the `(gid, sid)` of every rule in `rules` whose literals are all
/// ac_expressible AND feasible — i.e. the rules the AC set may decide. Rules
/// with window/negate options are EXCLUDED so a membership hit can never
/// stand in for their recheck (the no-double-fire law: a window rule fires
/// from exactly ONE leg).
pub fn ac_expressible_keys(rules: &RuleCoreState) -> HashSet<(u32, u32)> {
    let mut out = HashSet::new();
    for (key, lcs) in rules.literal_contents_by_rule.iter() {
        if !lcs.is_empty() && ac_expressible(lcs) {
            out.insert(*key);
        }
    }
    out
}

/// P2s: the AC-authority emit face — turn the engine's recorded matches into
/// fire-leg [`Match`]es without double-firing and without misfiring window
/// rules.
///
/// Ground shape (fp_detect.cc:815-:825 `rule_tree_queue` → `MpseStash::push`,
/// drained by `MpseStash::process` into the match tree / alerts): the engine's
/// callback records `(gid, sid, offset, literal_index)`; the stash drains them
/// into the tree exactly once. This face is the port's drain: it reads the
/// thread-local `P2B_MATCH_COLLECTOR` and resolves each recorded match to the
/// rule's real `(message, gid, sid, rev)`.
///
/// Two guards keep it safe as a fire authority:
///   1. AC-expressibility membership ([`ac_expressible_keys`]): the engine
///      compiles window/negate literals too, so a recorded hit for a rule that
///      is NOT ac_expressible is PRESENCE-only and must NOT be emitted here —
///      those rules stay on the BM recheck (ground uniSearchReal,
///      ips_content.cc:285-:428). Emitting a raw presence hit for a `depth:30`
///      rule would fire it on a `depth:70` packet — the exact regression the
///      depth repro pins.
///   2. Dedup: the collector can hold several offsets for one `(gid, sid)` (one
///      per matching literal occurrence); ground's stash push is per-match but
///      the tree dedups by rule. Each `(gid, sid)` is emitted at most ONCE
///      (the no-double-fire law).
///
/// Output order follows OTN INSERTION order (`rules.otn_map.entries`), NOT the
/// AC record order — the same order [`match_rules_with_ac`] produces, so the
/// emit leg and the ladder gate agree byte-for-byte.
///
/// This face has NO production caller in P2s: the engine is inert on the
/// production packet path (`RuleGroupFace.pm_list` is empty, so
/// `fp_batch_search`/`p2b_stash_batch` never run and the collector never
/// fills). It is landed + twin-proven so the moment the `pm_list` wiring lands
/// (the flagged remaining gap), the emit leg is ready and cannot double-fire.
pub fn p2s_emit_recorded(rules: &RuleCoreState, recorded: &[P2bMatch]) -> Vec<Match> {
    let ac_ok = ac_expressible_keys(rules);
    // Dedup: at most one emission per (gid, sid).
    let mut emitted: HashSet<(u32, u32)> = HashSet::new();
    // OTN-insertion-order output (mirrors match_rules_inner's walk).
    let mut out: Vec<Match> = Vec::new();
    for otn in rules.otn_map.entries.iter() {
        let ob = otn.borrow();
        let key = (ob.sigInfo.gid, ob.sigInfo.sid);
        // Only ac-expressible rules may be decided by the AC set; window/negate
        // rules stay on the BM recheck (guard 1).
        if !ac_ok.contains(&key) {
            continue;
        }
        // The rule must have a recorded AC match for THIS packet.
        if !recorded.iter().any(|m| m.gid == key.0 && m.sid == key.1) {
            continue;
        }
        // Dedup (guard 2): emit each rule at most once.
        if !emitted.insert(key) {
            continue;
        }
        out.push((ob.sigInfo.message.clone(), ob.sigInfo.gid, ob.sigInfo.sid, ob.sigInfo.rev));
    }
    out
}

/// P2s: convenience wrapper — drain the live thread-local collector and emit.
/// Equivalent to `p2s_emit_recorded(rules, &mpse::p2b_recorded_matches())`.
/// The production fire path would call this after the engine drive; the
/// emitted `Match`es feed `event_manager::fire_alerts` (the same sink the
/// route-(b) content gate uses, spine_world.rs). No production caller in P2s.
pub fn p2s_emit_collected(rules: &RuleCoreState) -> Vec<Match> {
    p2s_emit_recorded(rules, &mpse::p2b_recorded_matches())
}

/// P2w: the DRAIN CONSUMER at the P2b fire boundary — the production caller
/// the P2s emit legs were landed for.
///
/// Shape (ground fp_detect.cc:815-:825 `rule_tree_queue` -> `MpseStash::push`
/// -> `MpseStash::process`): after the detect ladder ran, take the engine's
/// recorded matches, resolve each to its rule, and fire through the SAME
/// queue-event sink route-(b) uses (`fp_detect::p2w_fire_recorded` ->
/// `event_manager::fire_alerts`) — never a parallel logger.
///
/// HARD DEDUP vs route-(b) (the no-double-fire law): route-(b) (the P2m dot
/// ladder) already fires content rules through `rt.queue_event` =
/// `fp_queue_event_alert`, and `fire_alerts` has NO dedup
/// (spine_world.rs:629). Every route-(b) emit passes through
/// `fp_queue_event_alert`, which now records the (gid, sid) in the
/// `P2W_FIRED_KEYS` seat (fp_detect.rs). The drain takes that seat (swapping
/// it out empty — a stale key can never suppress a later packet) and fires
/// ONLY recorded matches whose (gid, sid) is NOT in it. Two authorities, one
/// emit per (gid, sid): the ladder wins its own keys; the drain is the
/// ENGINE-RULE consumer for whatever the ladder did not cover.
///
/// GUARDS (inherited from `p2s_emit_recorded`, matcher.rs:471-:482):
///   1. AC-expressibility membership: window/negate rules stay on the BM
///      recheck — the engine records their literals too (presence-only).
///   2. Per-(gid, sid) dedup INSIDE the drain (several recorded offsets ->
///      one fire), mirroring ground's match-tree dedup.
///
/// STALE-COLLECTOR HAZARD (measured): `p2b_clear_matches` has NO production
/// caller, so `P2B_MATCH_COLLECTOR` accumulates across packets. The drain
/// clears the collector at its boundary (after taking the recorded set), so
/// a match recorded on packet N can never re-fire on packet N+1 — the
/// per-packet dedup and the cross-packet clear are both required.
///
/// Output order follows OTN INSERTION order (same contract as
/// `p2s_emit_recorded`). Returns the fired (gid, sid) keys for the twin.
pub fn p2w_drain_to_fire(rules: &RuleCoreState) -> Vec<(u32, u32)> {
    let recorded = mpse::p2b_recorded_matches();
    let ac_ok = ac_expressible_keys(rules);
    let fired_by_ladder = crate::detection::fp_detect::p2w_take_fired_keys();
    let mut emitted_keys: HashSet<(u32, u32)> = HashSet::new();
    let mut fired: Vec<(u32, u32)> = Vec::new();
    for otn in rules.otn_map.entries.iter() {
        let ob = otn.borrow();
        let key = (ob.sigInfo.gid, ob.sigInfo.sid);
        // Guard 1: only AC-expressible rules are decided by the AC set.
        if !ac_ok.contains(&key) {
            continue;
        }
        // The rule must have a recorded AC match for THIS packet.
        if !recorded.iter().any(|m| m.gid == key.0 && m.sid == key.1) {
            continue;
        }
        // Guard 2: at most one fire per (gid, sid) inside the drain.
        if !emitted_keys.insert(key) {
            continue;
        }
        // HARD DEDUP vs route-(b): the ladder already fired this key.
        if fired_by_ladder.contains(&key) {
            continue;
        }
        crate::detection::fp_detect::p2w_fire_recorded(
            &ob.sigInfo.message,
            ob.sigInfo.gid,
            ob.sigInfo.sid,
            ob.sigInfo.rev,
        );
        fired.push(key);
    }
    // STALE-COLLECTOR CLEAR: the collector has no other production clear
    // (p2b_clear_matches has zero src/ callers — measured), so the drain
    // owns the clear at its boundary. Without this the collector would
    // accumulate across packets and re-fire stale matches.
    mpse::p2b_clear_matches();
    fired
}

/// FIX-3 (unit D2) payload start offset: ground searches the COOKED
/// payload (detection_engine.cc:206-207 `p->data = c->buf; p->pkt =
/// c->buf;`), so every content constraint (offset/distance/depth/within)
/// is measured from the L4 payload base, not from the datagram start.
/// The port's Packet carries no payload-offset field, so derive it the
/// same minimal way `decode_ports` locates the IP header: linktype
/// offset -> IPv4 IHL -> transport header -> L4 payload.
///
/// Returns None when the datagram cannot be decoded (short buffer, bad
/// IHL, invalid TCP doff, non-TCP/UDP); the caller then falls back to
/// the whole-datagram scan (the pre-D2 behavior) rather than guessing a
/// window. Hand-built test fixtures without a real TCP doff field land
/// here too — their constraints are exercised through proper-header
/// fixtures instead.
fn payload_start(pkt: &Packet) -> Option<usize> {
    let ip_off = match pkt.linktype {
        1 => 14, // DLT_EN10MB: Ethernet header
        0 => 4,  // DLT_NULL: loopback header
        _ => 0,  // DLT_RAW / unknown: IP starts at beginning
    };
    let data = pkt.data();
    let v4 = data.get(ip_off)?;
    let ihl = (*v4 & 0x0f) as usize;
    if ihl < 5 {
        return None;
    }
    let transport_off = ip_off + ihl * 4;
    let pp = pkt_proto(pkt)?;
    match pp {
        proto::TCP => {
            // TCP doff: high nibble of the byte at transport_off + 12
            // (the 13th TCP header byte). doff < 5 is invalid per the
            // 20-byte minimum header. The doff byte only exists once a
            // FULL 20-byte TCP header is present (transport_off+13 <= len);
            // otherwise the read lands in payload/zero-fill and the nibble
            // is garbage (D2 twin: the 24-byte make_pkt fixture put the
            // nibble read past the header, yielding a bogus base that ate
            // the whole payload). Require the full header, else fall back.
            if transport_off + 13 > data.len() {
                return None;
            }
            let doff_byte = data[transport_off + 12];
            let doff = (doff_byte >> 4) as usize;
            if doff < 5 {
                return None;
            }
            // The declared TCP header must fit entirely in the buffer. If
            // transport_off + doff*4 exceeds the datagram, the doff nibble
            // was read from payload/zero-fill (malformed or truncated
            // header) and the computed base is garbage — fall back to the
            // whole-datagram base instead of returning a base past the end.
            if transport_off + doff * 4 > data.len() {
                return None;
            }
            Some(transport_off + doff * 4)
        }
        proto::UDP => Some(transport_off + 8),
        _ => None,
    }
}

/// Does the packet payload satisfy every captured literal-content entry?
///
/// Per entry: search the payload for the pattern via the BM engine
/// (`boyer_moore_search::instantiate`), honoring nocase (case-insensitive —
/// the pattern is pre-uppercased because the NoCase backend expects the
/// caller to do so) and negate (entry matches iff the pattern is NOT found);
/// the rule fires iff ALL entries match. Empty patterns never reach here
/// (capture marks them infeasible); guarded defensively anyway. Never panics.
///
/// FIX-3 (unit D2) constraints: ground searches the cooked payload
/// (detection_engine.cc:206-207) with the window math of
/// `PatternMatchData::uniSearchReal` (ips_content.cc:323/:388-397):
///   - start  = offset:N (ABSOLUTE from the payload base, parse_offset
///     ips_content.cc:512-514) OR distance:N (RELATIVE; single-literal
///     fresh cursor get_pos()==0 => payload base, parse_distance :575 +
///     set_relative :588), else 0;
///   - length = min(depth:N / within:N, bytes_left) (parse_depth :544 /
///     parse_within :607 both write pmd.depth; :390-391 clamps);
///   - ground's `pattern_size > depth` guard (:393) rejects the entry when
///     the pattern does not fit the window.
/// When the payload base cannot be derived (payload_start == None), the
/// scan falls back to the whole datagram (pre-D2 behavior) so undecodable
/// buffers never change match outcomes.
fn content_matches(lcs: &[LiteralContent], pkt: &Packet) -> bool {
    let data = pkt.data();
    // FIX-3: payload-relative base; whole-datagram fallback when the
    // datagram cannot be decoded (hand-built fixtures, short buffers).
    let base = payload_start(pkt).unwrap_or(0).min(data.len());
    let payload = &data[base..];
    content_matches_payload(lcs, payload)
}

/// P2m: the payload-windowed content core — the per-literal search loop
/// extracted verbatim from `content_matches` so the dot-tree Content-node
/// evaluate provider (which holds payload bytes via
/// `DotPacketEvalView::payload_bytes`, NOT a `&Packet`) runs the SAME
/// matching against the SAME payload base. `content_matches` delegates
/// here with `content_search_slice`'s window, so route-(b) and the ladder
/// gate are byte-identical by construction.
pub fn content_matches_payload(lcs: &[LiteralContent], payload: &[u8]) -> bool {
    for lc in lcs {
        if lc.pattern.is_empty() {
            return false; // defensive: feasible entries are non-empty
        }
        // Window start (uniSearchReal:323 `pos = (is_relative ? get_pos()
        // : 0) + offset`): offset is absolute from the payload base;
        // distance is relative (fresh cursor == base for a single literal).
        let start = if lc.offset_set {
            lc.offset
        } else if lc.distance_set {
            lc.distance
        } else {
            0
        };
        let bytes_left = payload.len().saturating_sub(start);
        let mut window: &[u8] = if start >= payload.len() {
            &payload[payload.len()..] // empty: start past the payload
        } else {
            &payload[start..]
        };
        // Depth/within bound the search LENGTH (uniSearchReal:388-397).
        if lc.depth_set {
            let len = lc.depth.min(bytes_left);
            if lc.pattern.len() > len {
                return false; // ground :393 pattern_size > depth -> no match
            }
            window = &window[..len];
        }
        // NoCase backend requires the pattern ALREADY uppercased by the caller
        // (boyer_moore_search.rs); Case uses the bytes as-is.
        let pat: Vec<u8> = if lc.nocase {
            lc.pattern.iter().map(|b| b.to_ascii_uppercase()).collect()
        } else {
            lc.pattern.clone()
        };
        let found = boyer_moore_search::instantiate(&pat, lc.nocase).search(window) >= 0;
        let entry_matches = if lc.negate { !found } else { found };
        if !entry_matches {
            return false;
        }
    }
    true
}

/// P2d: assemble a `ContentData` for one literal, mirroring ground's parse +
/// end path leg-for-leg (parse_content ips_content.cc:469-493, parse_offset
/// cc:512-514, parse_depth cc:544-545, parse_distance cc:575-588, parse_within
/// cc:607-620, ContentData::end cc:723-781). The order below follows ground's:
/// pattern + flags + set_max_jump_size at parse time (cc:486-493), the nocase
/// toupper leg before setup_bm (cc:750-757), the has_alpha no_case fallback
/// after (cc:759-760), and the depth_configured leg last (cc:778-779).
///
/// The byte_extract variable seats stay IPS_OPTIONS_NO_VAR (the literal window
/// values are numeric — ground cc:513/cc:546/cc:577/cc:608 all take the
/// `isdigit` leg and set NO_VAR). `within` folds into `depth_set` at parse
/// time (parse_rule.rs fold_content_within), and its `set_relative()` leg
/// (cc:620) is moot here: uniSearchReal's `is_relative` branch reads
/// `c.get_pos()` (cc:307-311), which is 0 on the fresh per-literal cursor.
fn build_content_data(lc: &LiteralContent) -> ContentData {
    let mut cd = ContentData::default();

    // cc:486-490 parse_content: pattern buffer + size + literal flag; the
    // optional negated flag (cc:490-491 `if (negated) set_negated()`).
    cd.pmd.pattern_buf = lc.pattern.clone();
    cd.pmd.pattern_size = lc.pattern.len() as u32;
    cd.pmd.flags |= PMD_LITERAL;
    if lc.negate {
        cd.pmd.flags |= PMD_NEGATED;
    }
    // The nocase keyword leg (ContentModule::set "nocase", ips_content.rs
    // :856-857, ground cc:775 `pmd.flags |= PMD_NO_CASE`).
    if lc.nocase {
        cd.pmd.flags |= PMD_NO_CASE;
    }
    // cc:493 parse_content: set_max_jump_size() runs at PATTERN time (before
    // the window options and before the end-leg toupper), so compute it on
    // the raw buffer — uniSearchReal reads match_delta on the retry/continuation
    // legs (ips_content.cc:322/:363/:405).
    cd.set_max_jump_size();

    // Window start: offset is ABSOLUTE (cc:512-514, offset_set=true only on
    // this leg); distance is RELATIVE (cc:575-576 + set_relative cc:588).
    if lc.offset_set {
        cd.pmd.offset = lc.offset as i32;
        cd.offset_set = true; // cc:514
    } else if lc.distance_set {
        cd.pmd.offset = lc.distance as i32; // cc:576
        cd.pmd.flags |= PMD_RELATIVE; // cc:588 set_relative()
    }

    // Search length: depth and within both write pmd.depth (cc:544 / cc:607).
    if lc.depth_set {
        cd.pmd.depth = lc.depth as u32;
    }

    // cc:750-756 end(): the nocase toupper leg (the ported NoCase searcher
    // requires the pattern ALREADY uppercased, boyer_moore_search.rs:85-87).
    if cd.pmd.is_no_case() {
        for b in cd.pmd.pattern_buf.iter_mut() {
            *b = b.to_ascii_uppercase();
        }
    }
    cd.setup_bm(); // cc:757

    // cc:759-760 end(): `if (!has_alpha()) set_no_case()`. has_alpha is not
    // landed on FpPatternFace; ride the same literal alpha-check the module
    // end-leg rides (ips_content.rs:796-798).
    if !cd.pmd.pattern_buf.iter().any(|b| b.is_ascii_alphabetic()) {
        cd.pmd.flags |= PMD_NO_CASE;
    }

    // cc:778-779 end(): depth == 0 with no depth variable -> unbounded. The
    // builder never sets depth_var, so this reduces to `depth == 0`.
    if cd.pmd.depth == 0 {
        cd.depth_configured = false;
    }

    cd
}

/// P2d: decide a rule's literals with the ported recheck — the ground
/// two-stage shape's SECOND stage. The AC pre-filter (fp_detect.cc:863-:897
/// batch_search) picks the candidate rules; the recheck
/// (check_and_pattern_match, ips_content.cc:430-:440, over uniSearchReal
/// cc:285-:428) then applies offset/depth/distance/within/negate on the
/// candidate's cursor.
///
/// WHY NO AC-MEMBERSHIP GATE HERE: the AC engine has no window concept
/// (acsmx2.cc:1015-:1077 reads neither `negative` nor any window option), so
/// the recorded (gid,sid) set reflects only literal PRESENCE and cannot decide
/// a window rule — gating on it would drop the p2c window contract
/// (tests/p2c_fire_leg_parity_test.rs:551-:610 feeds an EMPTY set and still
/// requires the window/negated rules to fire). The recheck searches the
/// payload directly, which is the mission's "stand in the BM search as the
/// pre-filter" posture, implemented via the ported recheck rather than the
/// stopgap; the AC engine remains the authority for the ac_expressible branch
/// above. Negation rides the recheck's XOR leg (ips_content.rs:448, ground
/// cc:436 `found ^= pmd.is_negated()`), so a negated rule matches exactly
/// when its literal is ABSENT from the window.
///
/// Each literal gets a FRESH cursor: uniSearchReal mutates the cursor for
/// continuation (set_pos/set_delta/set_re_eval, ips_content.cc:344/:365-:367/
/// :405-:406/:427-:429), and the port evaluates entries independently (the
/// multi-literal distance chain is DOCUMENT-DEFERRED, parse_rule.rs:234-237).
fn recheck_matches(lcs: &[LiteralContent], pkt: &Packet) -> bool {
    let data = pkt.data();
    // FIX-3 posture (same base as content_matches): the recheck runs over the
    // COOKED payload (ground detection_engine.cc:206-207), whole-datagram
    // fallback when the headers cannot be decoded.
    let base = payload_start(pkt).unwrap_or(0).min(data.len());
    let payload = &data[base..];
    for lc in lcs {
        if lc.pattern.is_empty() {
            return false; // defensive: feasible entries are non-empty
        }
        let mut cd = build_content_data(lc);
        let mut c = Cursor::default();
        c.set("", payload, false);
        if check_and_pattern_match(&mut cd, &mut c) != EvalStatus::Match {
            return false;
        }
    }
    true
}

/// Fallback RTN pick when the policy-indexed slot is empty (defensive; the
/// parse path always populates proto_nodes for the policy that parsed).
fn first_rtn(ob: &OptTreeNode) -> Option<RtnHandle> {
    ob.proto_nodes.iter().find_map(|slot| slot.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_spec_parses() {
        assert_eq!(parse_port_spec("80"), Some((80, 80)));
        assert_eq!(parse_port_spec("1:1024"), Some((1, 1024)));
        assert_eq!(parse_port_spec("bogus"), None);
        assert_eq!(parse_port_spec("1024:1"), None);
    }

    #[test]
    fn port_and_proto_gates() {
        assert!(port_matches("any", None));
        assert!(port_matches("", Some(80)));
        assert!(port_matches("80", Some(80)));
        assert!(!port_matches("80", Some(81)));
        assert!(!port_matches("80", None));
        assert!(port_matches("1:1024", Some(500)));

        assert!(proto_matches("any", None));
        assert!(proto_matches("tcp", Some(proto::TCP)));
        assert!(!proto_matches("tcp", Some(proto::UDP)));
        assert!(proto_matches("icmp", Some(proto::ICMP)));
    }

    #[test]
    fn decode_ports_reads_fixed_offsets() {
        // Minimal IPv4 header, IHL=5: 20 bytes then ports.
        let mut d = vec![0x45u8; 20];
        d.extend_from_slice(&[0x00, 0x50, 0x01, 0xbb]); // sport 80, dport 443
        let (sp, dp) = decode_ports_at(&d, 0, proto::TCP);
        assert_eq!(sp, Some(80));
        assert_eq!(dp, Some(443));
        // Short buffer → no ports, no panic.
        assert_eq!(decode_ports_at(&[0x45, 0x00], 0, proto::TCP), (None, None));
        // Non-TCP/UDP → no ports.
        assert_eq!(decode_ports_at(&d, 0, proto::ICMP), (None, None));
        // Ethernet offset: 14 bytes Eth + IP + ports.
        let mut e = vec![0x00u8; 14];
        e.push(0x45);
        e.extend_from_slice(&[0x00; 19]);
        e.extend_from_slice(&[0x1f, 0x90, 0x00, 0x50]); // sport 8080, dport 80
        let (sp, dp) = decode_ports_at(&e, 14, proto::TCP);
        assert_eq!(sp, Some(8080));
        assert_eq!(dp, Some(80));
    }
}
