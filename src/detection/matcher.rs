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

use crate::detection::parse_rule::{LiteralContent, RuleCoreState};
use crate::detection::treenodes::{OptTreeNode, RtnHandle, get_rtn_from_otn};
use crate::framework::ips_option::OptionType;
use crate::helpers::boyer_moore_search::{self, LiteralSearch};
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

/// Match every rule against the packet: proto/port-only rules on the header
/// gates alone, content-bearing rules additionally on their captured literal
/// contents (interim alert-fire leg — see the side table below).
///
/// Returns (message, gid, sid) for each matching rule, in OTN insertion
/// order. Rules with content options but no captured literal contents,
/// missing headers, or missing RTNs are skipped.
pub fn match_rules(rules: &RuleCoreState, pkt: &Packet) -> Vec<Match> {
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
            // The rule fires iff EVERY feasible entry matches the payload.
            if !content_matches(lcs, pkt) {
                continue;
            }
        }

        out.push((ob.sigInfo.message.clone(), ob.sigInfo.gid, ob.sigInfo.sid, ob.sigInfo.rev));
    }
    out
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
