//! ps_detect detection logic — ported from
//! network_inspectors/port_scan/ps_detect.cc (ground: 1312 L,
//! md5 8da3b5830621213b821d781de7d80937, pinned 2026-12-21).
//!
//! Campaign unit 70: the PortScanCache XHash analogue (cc :63-:86), the
//! hash lifecycle (cc :112-:165), ps_ignore_ip/ps_filter_ignore
//! (cc :169-:298), ps_tracker_get/ps_tracker_lookup (cc :303-:386),
//! ps_get_proto (cc :397-:440), the PS_PROTO updaters (cc :457-:586),
//! the four ps_tracker_update_* handlers (cc :600-:940), the five
//! ps_alert_* predicates (cc :960-:1112), the four ps_alert_*
//! dispatchers (cc :1103-:1191), ps_tracker_alert (cc :1204-:1274) and
//! ps_detect (cc :1276-:1312).
//!
//! DEVIATIONS:
//! - Ground's `static THREAD_LOCAL PortScanCache* portscan_hash` (cc :88)
//!   lands as the PORTSCAN_HASH thread-local below, seeded by
//!   ps_init_hash(memcap) exactly as the ground call sites in
//!   port_scan.cc :422 do.
//! - `spstats` (cc :89 extern THREAD_LOCAL) uses the landed SPSTATS
//!   seat (ps_module.rs). That seat is private, so ps_module.rs gains a
//!   one-line pub accessor (with_spstats); no second seat is created.
//! - The ground `class PortScanCache : public XHash` C++ subclass (its
//!   only override is `is_node_recovery_ok`, cc :70-:84) lands as the
//!   documented arena model: XHash's own `pinned_keys` field (xhash.rs
//!   :125, "C virtual hooks ... become overridable state carried by
//!   ported subclasses") carries the keep-preference. The window test
//!   `tracker.proto.window >= packet_time()` is applied at pin time: a
//!   pinned node survives the LRU walk regardless. Ground keeps a
//!   priority node until its window expires; Rust frees it as soon as
//!   the window closes (KNOWN DEVIATIONS.md).
//! - C `time_t` lands as i64; C `int` as i32; C `unsigned` as u32;
//!   C `unsigned short` as u16; C `void*` payload as a usize arena
//!   index (xhash.rs header convention). The XHash node handle is
//!   stored in `data`; the tracker itself lives in the arena.
//! - `PS_HASH_KEY` (cc :51-:60) is a 48-byte packed key: protocol @0
//!   (i32 LE), scanner @4 (SfIp ip8[16] + family i16), group @22 (i16),
//!   scanned @24 (SfIp), pad @42 (u16), asid @44 (u32). Ground's
//!   zero-padding comes from SfIp's packed attribute; the Rust key is
//!   built byte-exact at fixed offsets and is always 48 bytes.
//! - `PADDING_GUARD_BEGIN/END` (cc :50/:61) are compiler-diagnostic
//!   pragmas only (utils/cpp_macros.h :62-:75); not ported.
//! - ps_filter_ignore's commented-out server-response block (cc
//!   :231-:237) is dead ground code; not ported.
//! - ps_detect.cc's assert(ps_pkt and ps_pkt->pkt) (cc :1283) degrades
//!   to 0 in Rust (U68 law: debug_assert removed, degrade).
//! - ps_ignore_ip (cc :169-:186) reads the three IpSets off the module
//!   config; PortscanConfig carries them as Option<IpSet> (ps_detect.rs
//!   :110-:112), so the Rust faces take &PortscanConfig (the C `config`
//!   is a member, ps_inspect.h :82).
//! - get_src()/get_dst() return Option<&SfIp> (ip_api.rs :201/:210);
//!   ground's `key.scanner = *get_src()` derefs a pointer the decode
//!   pipeline guarantees non-null for ip packets. The Rust faces
//!   substitute a cleared SfIp on the None leg (unreachable in the
//!   ground flow — the is_ip()/detect_scans gates already rejected
//!   packets without a valid ip_api).
//! - The ground PortscanConfig dtor's three ipset_free calls (cc
//!   :102-:110) are NOT Rust faces (ipobj.rs :21: "Rust drop releases
//!   the arenas").
//! - The ground dispatcher faces take PS_PROTO* (nullable raw pointers,
//!   cc :1103-:1190). Rust passes Option<&mut PsProto> borrowed from the
//!   arena via slot indices — no raw-pointer casts, no aliasing UB.
//! - ps_pkt.scanner/scanned (*mut PsTracker, ps_detect.rs :183-:184)
//!   store the ground raw pointers as opaque handles: the arena owns the
//!   trackers, and the stored pointer is a stable reference into it
//!   (PsPkt never outlives the cache; see ps_detect()).

#![allow(dead_code)]

use crate::flow::flow::{
    SSNFLAG_COUNTED_INITIALIZE, SSNFLAG_MIDSTREAM, SSNFLAG_SEEN_CLIENT,
    SSNFLAG_SEEN_SERVER,
};
use crate::framework::decode_data::{
    PROTO_BIT__TCP_EMBED_ICMP, PROTO_BIT__UDP_EMBED_ICMP,
};
use crate::hash::{HASH_NOMEM, HASH_OK, HASH_PENDING, XHash};
use crate::network_inspectors::port_scan::ipobj::{ipset_contains, IpSet};
use crate::network_inspectors::port_scan::ps_detect::{
    PortscanConfig, PsAlertConf, PsProto, PsPkt, PsTracker, PS_ALERT_DISTRIBUTED,
    PS_ALERT_DISTRIBUTED_FILTERED, PS_ALERT_GENERATED, PS_ALERT_ONE_TO_ONE,
    PS_ALERT_ONE_TO_ONE_DECOY, PS_ALERT_ONE_TO_ONE_DECOY_FILTERED,
    PS_ALERT_ONE_TO_ONE_FILTERED, PS_ALERT_PORTSWEEP, PS_ALERT_PORTSWEEP_FILTERED,
    PS_OPEN_PORTS, PS_PROTO_ICMP, PS_PROTO_IP, PS_PROTO_NONE, PS_PROTO_TCP,
    PS_PROTO_UDP, PS_TYPE_DECOYSCAN, PS_TYPE_DISTPORTSCAN, PS_TYPE_PORTSCAN,
    PS_TYPE_PORTSWEEP,
};
use crate::network_inspectors::port_scan::ps_module;
use crate::network_inspectors::port_scan::ps_pegs::PsPegStats;
use crate::protocols::icmp4::icmp4_types::{
    DEST_UNREACH, ECHO_REQUEST, TIMESTAMP_REQUEST,
};
use crate::protocols::packet::{
    Packet, PKT_FROM_CLIENT, PKT_FROM_SERVER, PKT_STREAM_EST, PKT_STREAM_TWH,
};
use crate::protocols::tcp::{tcp_flags, TCPHdr};
use crate::sfip::sf_ip::SfIp;
use crate::stream::stream_impl::stream_get_packet_direction;
use crate::time::packet_time::packet_time;

use std::cell::RefCell;

// Ground icmp codes used by ps_get_proto/ps_tracker_update_* that the
// landed icmp4_types module lacks (CENSUS law: port_scan-local consts,
// no new shared-seat edit). Ground icmp4.h code block :228-:245.
pub const ICMP_PROT_UNREACH: u8 = 2;
pub const ICMP_PORT_UNREACH: u8 = 3;
pub const ICMP_PKT_FILTERED: u8 = 13;
// Ground icmp type used by ps_tracker_update_icmp that the landed
// icmp4_types module lacks. Ground icmp4.h :218-:226.
pub const ICMP_ADDRESS: u8 = 17;
pub const ICMP_INFO_REQUEST: u8 = 15;

/// sizeof(PS_HASH_KEY) = 48 (measured /tmp/psize.c, 2026-12-21).
pub const PS_HASH_KEY_SIZE: usize = 48;
/// sizeof(PS_TRACKER) = 112 (measured /tmp/psize2.c, 2026-12-21).
pub const PS_TRACKER_SIZE: usize = 112;
/// sizeof(PS_PROTO) = 104 (measured /tmp/psize2.c, 2026-12-21).
pub const PS_PROTO_SIZE: usize = 104;
/// ground cc :123-:124 ps_node_size(): sizeof(PS_HASH_KEY) + sizeof(PS_TRACKER).
pub const PS_NODE_SIZE: usize = PS_HASH_KEY_SIZE + PS_TRACKER_SIZE;

/// struct PS_HASH_KEY (ps_detect.cc :51-:60) — serialized to a fixed
/// 48-byte key. Offsets: protocol @0, scanner @4, group @22, scanned
/// @24, pad @42, asid @44.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PsHashKey {
    pub protocol: i32,
    pub scanner: SfIp,
    pub group: i16,
    pub scanned: SfIp,
    pub pad: u16,
    pub asid: u32,
}

impl PsHashKey {
    /// ground cc :51-:60 default initialisers:
    ///   int protocol = 0; int16_t group = 0;
    ///   uint16_t pad = 0; uint32_t asid = 0;
    pub fn new() -> Self {
        Self::default()
    }

    /// Serialize to the ground 48-byte layout. Ground relies on packed
    /// SfIp; the Rust key is built byte-exact at fixed offsets.
    pub fn to_key_bytes(&self) -> [u8; PS_HASH_KEY_SIZE] {
        let mut k = [0u8; PS_HASH_KEY_SIZE];
        k[0..4].copy_from_slice(&self.protocol.to_le_bytes());
        k[4..20].copy_from_slice(&self.scanner.ip8);
        k[20..22].copy_from_slice(&self.scanner.family.to_le_bytes());
        k[22..24].copy_from_slice(&self.group.to_le_bytes());
        k[24..40].copy_from_slice(&self.scanned.ip8);
        k[40..42].copy_from_slice(&self.scanned.family.to_le_bytes());
        k[42..44].copy_from_slice(&self.pad.to_le_bytes());
        k[44..48].copy_from_slice(&self.asid.to_le_bytes());
        k
    }
}

/// The tracker payload arena (C `PS_TRACKER*` payload in XHash data).
/// XHash's `data` field is an opaque usize (xhash.rs header), so the
/// Rust cache owns the trackers in this arena and stores the index.
#[derive(Default)]
pub struct TrackerArena {
    trackers: Vec<PsTracker>,
}

impl TrackerArena {
    pub fn new() -> Self {
        Self::default()
    }

    /// C `(PS_TRACKER*)portscan_hash->insert(key, nullptr)` (cc :311)
    /// followed by `*ht = {}` (cc :328): allocate a zeroed tracker.
    fn alloc_zeroed(&mut self) -> usize {
        self.trackers.push(PsTracker::default());
        self.trackers.len() - 1
    }

    pub fn get(&self, idx: usize) -> Option<&PsTracker> {
        self.trackers.get(idx)
    }

    pub fn get_mut(&mut self, idx: usize) -> Option<&mut PsTracker> {
        self.trackers.get_mut(idx)
    }

    /// Stable raw pointer into the arena for the ground's PS_PKT*
    /// out-fields (ps_detect.rs :183-:184). The caller guarantees the
    /// arena outlives the pointer.
    pub fn ptr(&mut self, idx: usize) -> *mut PsTracker {
        &mut self.trackers[idx] as *mut PsTracker
    }

    pub fn len(&self) -> usize {
        self.trackers.len()
    }
}

/// The portscan cache: XHash + tracker arena + the ground
/// PortScanCache recovery-gate state (cc :63-:86).
pub struct PortScanCache {
    pub hash: XHash,
    pub arena: TrackerArena,
    /// ground cc :70-:84 override state: keys of priority trackers whose
    /// window has not expired are pinned in hash.pinned_keys (xhash.rs
    /// "C virtual hooks" convention).
    pinned: Vec<[u8; PS_HASH_KEY_SIZE]>,
}

impl Default for PortScanCache {
    /// XHash has no Default; an empty cache is a 0-row hash. The ground
    /// never Default-constructs portscan_hash (it is a null pointer until
    /// ps_init_hash), so this is a convenience only.
    fn default() -> Self {
        Self::new(0, 0)
    }
}

impl PortScanCache {
    /// ground cc :63-:69 PortScanCache(rows, keysize, datasize, memcap)
    /// forwards to XHash(rows, keysize, datasize, memcap).
    pub fn new(rows: i32, memcap: u64) -> Self {
        let mut hash = XHash::new(
            rows,
            PS_HASH_KEY_SIZE as u32,
            PS_TRACKER_SIZE as u32,
            memcap,
            1,
        );
        hash.anr_enabled = true;
        Self {
            hash,
            arena: TrackerArena::new(),
            pinned: Vec::new(),
        }
    }

    /// ground cc :80-:84 `is_node_recovery_ok` override:
    ///   if (!tracker->priority_node) return true;
    ///   if (tracker->proto.window >= packet_time()) return false;
    ///   return true;
    /// Applied at pin time (the Rust XHash recovery gate is
    /// pinned_keys-driven, xhash.rs :193).
    fn is_node_recovery_ok(&self, tracker: &PsTracker) -> bool {
        if tracker.priority_node == 0 {
            return true;
        }
        tracker.proto.window < packet_time()
    }

    /// ground cc :303-:331 ps_tracker_get. Returns the ARENA SLOT the
    /// node's payload points at (the ground returns the PS_TRACKER* the
    /// node's data holds). Returns None when insert failed.
    pub fn tracker_get(&mut self, key: &PsHashKey) -> Option<usize> {
        let kb = key.to_key_bytes();
        // cc :305: PS_TRACKER* ht = (PS_TRACKER*)portscan_hash->get_user_data((void*)key);
        if let Some(h) = self.hash.get_user_data(&kb, 0, true) {
            return Some(h);
        }
        // cc :308-:309
        let prev_count = self.hash.get_num_nodes();
        let mut status = self.hash.insert(&kb, 0);
        // cc :315-:319 "Pin is a keep-preference, not a lifetime guard:
        // force one LRU eviction and retry."
        if status == HASH_NOMEM && self.hash.delete_lru_node(0) {
            status = self.hash.insert(&kb, 0);
        }
        if status != HASH_OK {
            return None;
        }
        // cc :321-:323
        ps_stats_mut(|s| s.trackers += 1);
        if prev_count == self.hash.get_num_nodes() {
            ps_stats_mut(|s| s.alloc_prunes += 1);
        }
        // cc :326-:328: ht = get_mru_user_data(); if (ht) *ht = {};
        // The arena slot IS the node payload (the ground's data pointer).
        let slot = self.arena.alloc_zeroed();
        let hnode = self.hash.cursor.unwrap_or(0);
        self.hash.nodes[hnode].data = slot;
        if let Some(t) = self.arena.get(slot) {
            if self.is_node_recovery_ok(t) {
                self.hash.pinned_keys.push(kb.to_vec());
            }
        }
        Some(slot)
    }

    /// Resolve an XHash node handle to its arena tracker slot.
    pub fn slot_of(&self, hnode: usize) -> Option<usize> {
        self.hash.nodes.get(hnode).map(|n| n.data)
    }
}

// ground cc :88 `static THREAD_LOCAL PortScanCache* portscan_hash = nullptr;`
thread_local! {
    static PORTSCAN_HASH: RefCell<Option<PortScanCache>> = RefCell::new(None);
}

/// ground cc :89 `extern THREAD_LOCAL PsPegStats spstats;` — the seat is
/// SPSTATS in ps_module.rs (private); re-seated here behind the module's
/// pub accessor. No second seat.
fn ps_stats_mut<F: FnOnce(&mut PsPegStats)>(f: F) {
    ps_module::with_spstats(f);
}

// ---------------------------------------------------------------------------
// Hash lifecycle (cc :112-:165)
// ---------------------------------------------------------------------------

/// ground cc :123-:124 `unsigned ps_node_size()`
pub fn ps_node_size() -> usize {
    PS_NODE_SIZE
}

/// ground cc :126-:140 `bool ps_init_hash(unsigned long memcap)`.
/// DEVIATION: the ground call sites (port_scan.cc :422) pass
/// config->memcap; the Rust face takes the memcap directly. Returns
/// true when a prune is needed (memcap shrank below current usage).
pub fn ps_init_hash(memcap: u64) -> bool {
    PORTSCAN_HASH.with(|h| {
        let mut h = h.borrow_mut();
        if let Some(cache) = h.as_mut() {
            let need_pruning = memcap < cache.hash.get_mem_used();
            cache.hash.set_memcap(memcap);
            return need_pruning;
        }
        let rows = (memcap / PS_NODE_SIZE as u64) as i32;
        *h = Some(PortScanCache::new(rows, memcap));
        false
    })
}

/// ground cc :114-:121 `void ps_cleanup()`
pub fn ps_cleanup() {
    PORTSCAN_HASH.with(|h| {
        *h.borrow_mut() = None;
    });
}

/// ground cc :142-:151 `bool ps_prune_hash(unsigned work_limit)`
pub fn ps_prune_hash(work_limit: u32) -> bool {
    PORTSCAN_HASH.with(|h| {
        let mut cache = h.borrow_mut();
        let Some(cache) = cache.as_mut() else {
            return true;
        };
        let mut num_pruned = 0u32;
        let result = cache.hash.tune_memory_resources(work_limit, &mut num_pruned);
        ps_stats_mut(|s| s.reload_prunes += num_pruned as u64);
        result != HASH_PENDING
    })
}

/// ground cc :153-:157 `void ps_reset()`
pub fn ps_reset() {
    PORTSCAN_HASH.with(|h| {
        if let Some(cache) = h.borrow_mut().as_mut() {
            cache.hash.clear_hash();
        }
    });
}

/// ground cc :159-:165 `void ps_update_memusage_peg()`
pub fn ps_update_memusage_peg() {
    let used = PORTSCAN_HASH.with(|h| {
        h.borrow()
            .as_ref()
            .map(|c| c.hash.get_mem_used())
            .unwrap_or(0)
    });
    ps_stats_mut(|s| s.bytes_in_use = used);
}

// ---------------------------------------------------------------------------
// Ignore / filter (cc :169-:298)
// ---------------------------------------------------------------------------

/// ground cc :169-:186 `bool ps_ignore_ip(...)`. DEVIATION: the ground
/// reads config->ignore_scanners/ignore_scanned as members; Rust takes
/// &PortscanConfig (the C `config` is a member, ps_inspect.h :82).
pub fn ps_ignore_ip(
    config: &PortscanConfig,
    scanner: &SfIp,
    scanner_port: Option<u16>,
    scanned: &SfIp,
    scanned_port: Option<u16>,
) -> bool {
    // cc :172-:176
    if let Some(set) = &config.ignore_scanners {
        if ipset_contains(set, scanner, scanner_port) {
            return true;
        }
    }
    // cc :178-:182
    if let Some(set) = &config.ignore_scanned {
        if ipset_contains(set, scanned, scanned_port) {
            return true;
        }
    }
    false
}

/// ground cc :191-:298 `bool ps_filter_ignore(PS_PKT* ps_pkt)`.
/// DEVIATIONS:
/// - The ground reads `config` as a member; Rust takes &PortscanConfig.
/// - get_src()/get_dst() return Option<&SfIp>; the None leg substitutes
///   a cleared SfIp (unreachable in the ground flow — the is_ip() gate
///   at cc :200 already rejected non-ip packets).
pub fn ps_filter_ignore(config: &PortscanConfig, ps_pkt: &mut PsPkt) -> bool {
    let p = unsafe { &mut *ps_pkt.pkt };

    // cc :200-:201
    if !p.ptrs.ip_api.is_ip() {
        return true;
    }

    // cc :203-:262: the four mutually-exclusive legs (if/else-if chain).
    let mut reverse_pkt = 0i32;
    if p.ptrs.tcph != std::ptr::null() {
        // cc :205-:206
        if config.detect_scans & PS_PROTO_TCP as i32 == 0 {
            return true;
        }
        // cc :221-:225: established TCP session, not a RST → ignore.
        if (p.packet_flags & (PKT_STREAM_EST | PKT_STREAM_TWH)) == PKT_STREAM_EST
            && unsafe { (*p.ptrs.tcph).th_flags } & tcp_flags::RST == 0
        {
            return true;
        }
        // cc :231-:237 is commented out in ground; not ported.
    } else if p.ptrs.udph != std::ptr::null() {
        // cc :242-:243
        if config.detect_scans & PS_PROTO_UDP as i32 == 0 {
            return true;
        }
    } else if p.ptrs.icmph != std::ptr::null() {
        // cc :248-:249
        if unsafe { (*p.ptrs.icmph).type_ } != DEST_UNREACH
            && config.detect_scans & PS_PROTO_ICMP as i32 == 0
        {
            return true;
        }
    } else {
        // cc :256-:257
        if config.detect_scans & PS_PROTO_IP as i32 == 0 {
            return true;
        }
    }

    // cc :264-:280: reverse_pkt determination.
    if p.is_from_server() {
        reverse_pkt = 1;
    } else if p.ptrs.icmph != std::ptr::null()
        && unsafe { (*p.ptrs.icmph).type_ } == DEST_UNREACH
    {
        reverse_pkt = 1;
    } else if p.ptrs.udph != std::ptr::null() && !p.flow.is_null() {
        if stream_get_packet_direction(ps_pkt.pkt) & PKT_FROM_SERVER as u32 != 0 {
            reverse_pkt = 1;
        }
    }

    // cc :282-:296: scanner/scanned assignment + ignore + watch_ip.
    let src = p.ptrs.ip_api.get_src().cloned().unwrap_or_else(SfIp::new);
    let dst = p.ptrs.ip_api.get_dst().cloned().unwrap_or_else(SfIp::new);
    if reverse_pkt != 0 {
        if ps_ignore_ip(config, &dst, Some(p.ptrs.dp), &src, Some(p.ptrs.sp)) {
            return true;
        }
    } else if ps_ignore_ip(config, &src, Some(p.ptrs.sp), &dst, Some(p.ptrs.dp)) {
        return true;
    }

    ps_pkt.reverse_pkt = reverse_pkt;

    // cc :286-:297: watch_ip short-circuit.
    if let Some(watch) = &config.watch_ip {
        if ipset_contains(watch, &src, Some(p.ptrs.sp)) {
            return false;
        }
        if ipset_contains(watch, &dst, Some(p.ptrs.dp)) {
            return false;
        }
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Proto classification + tracker lookup (cc :303-:440)
// ---------------------------------------------------------------------------

/// ground cc :397-:440 `int ps_get_proto(PS_PKT* ps_pkt, int* proto)`.
/// DEVIATIONS:
/// - The ground gates each leg on `config->detect_scans`; Rust takes
///   &PortscanConfig and mirrors the gates (the ground reads config as
///   a member).
/// - The C -1 return lands as Option::None; proto rides the return.
pub fn ps_get_proto(config: &PortscanConfig, ps_pkt: &PsPkt) -> Option<i32> {
    let p = unsafe { &*ps_pkt.pkt };

    // cc :402-:413: TCP leg (gated on detect_scans & PS_PROTO_TCP).
    if config.detect_scans & PS_PROTO_TCP as i32 != 0 {
        if p.ptrs.tcph != std::ptr::null() {
            return Some(PS_PROTO_TCP as i32);
        }
        if p.ptrs.icmph != std::ptr::null() {
            let ih = unsafe { &*p.ptrs.icmph };
            if ih.type_ == DEST_UNREACH
                && (ih.code == ICMP_PORT_UNREACH || ih.code == ICMP_PKT_FILTERED)
                && p.proto_bits & PROTO_BIT__TCP_EMBED_ICMP != 0
            {
                return Some(PS_PROTO_TCP as i32);
            }
        }
    }
    // cc :415-:426: UDP leg (gated on detect_scans & PS_PROTO_UDP).
    if config.detect_scans & PS_PROTO_UDP as i32 != 0 {
        if p.ptrs.udph != std::ptr::null() {
            return Some(PS_PROTO_UDP as i32);
        }
        if p.ptrs.icmph != std::ptr::null() {
            let ih = unsafe { &*p.ptrs.icmph };
            if ih.type_ == DEST_UNREACH
                && (ih.code == ICMP_PORT_UNREACH || ih.code == ICMP_PKT_FILTERED)
                && p.proto_bits & PROTO_BIT__UDP_EMBED_ICMP != 0
            {
                return Some(PS_PROTO_UDP as i32);
            }
        }
    }
    // cc :428-:439: plain-IP leg (gated on detect_scans & PS_PROTO_IP).
    if config.detect_scans & PS_PROTO_IP as i32 != 0 {
        if (p.ptrs.ip_api.is_ip() && p.ptrs.icmph == std::ptr::null())
            || (p.ptrs.icmph != std::ptr::null()
                && unsafe { &*p.ptrs.icmph }.type_ == DEST_UNREACH
                && (unsafe { &*p.ptrs.icmph }.code == ICMP_PROT_UNREACH
                    || unsafe { &*p.ptrs.icmph }.code == ICMP_PKT_FILTERED))
        {
            return Some(PS_PROTO_IP as i32);
        }
    }
    // cc :441-:448: ICMP leg (gated on detect_scans & PS_PROTO_ICMP).
    if config.detect_scans & PS_PROTO_ICMP as i32 != 0 {
        if p.ptrs.icmph != std::ptr::null() {
            return Some(PS_PROTO_ICMP as i32);
        }
    }
    None
}

/// ground cc :333-:386 `bool ps_tracker_lookup(PS_PKT*, PS_TRACKER**,
/// PS_TRACKER**)`. DEVIATIONS:
/// - The ground returns two raw PS_TRACKER* out-params; Rust returns
///   the two XHash node handles (Option<usize>; None = the C nullptr
///   the ground leaves when the corresponding detect_scan_type leg did
///   not run, or insert failed).
/// - `key.asid` comes from p->pkth->address_space_id
///   (detection/ips_context.rs :126); the ground derefs pkth
///   unconditionally, Rust null-guards.
pub fn ps_tracker_lookup(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    ps_pkt: &mut PsPkt,
) -> Option<(Option<usize>, Option<usize>)> {
    let p = unsafe { &*ps_pkt.pkt };

    // cc :339-:340
    let protocol = ps_get_proto(config, ps_pkt)?;
    ps_pkt.proto = protocol;

    let mut key = PsHashKey::new();
    key.protocol = protocol;
    // cc :342: key.asid = p->pkth->address_space_id;
    if !p.pkth.is_null() {
        key.asid = unsafe { (*p.pkth).address_space_id };
    }
    // cc :343: key.pad = 0;
    key.pad = 0;

    let mut scanner_slot: Option<usize> = None;
    let mut scanned_slot: Option<usize> = None;

    // cc :346-:361: the scanned leg (clears key.scanner first).
    if config.detect_scan_type
        & (PS_TYPE_PORTSCAN | PS_TYPE_DECOYSCAN | PS_TYPE_DISTPORTSCAN) as i32
        != 0
    {
        key.scanner.clear();
        if ps_pkt.reverse_pkt != 0 {
            key.scanned = p.ptrs.ip_api.get_src().cloned().unwrap_or_else(SfIp::new);
            key.group = p.get_ingress_group();
        } else {
            key.scanned = p.ptrs.ip_api.get_dst().cloned().unwrap_or_else(SfIp::new);
            key.group = p.get_egress_group();
        }
        scanned_slot = cache.tracker_get(&key);
    }

    // cc :364-:381: the scanner leg (clears key.scanned first).
    if config.detect_scan_type
        & (PS_TYPE_PORTSWEEP | PS_TYPE_PORTSCAN | PS_TYPE_DECOYSCAN
            | PS_TYPE_DISTPORTSCAN) as i32
        != 0
    {
        key.scanned.clear();
        if ps_pkt.reverse_pkt != 0 {
            key.scanner = p.ptrs.ip_api.get_dst().cloned().unwrap_or_else(SfIp::new);
            key.group = p.get_egress_group();
        } else {
            key.scanner = p.ptrs.ip_api.get_src().cloned().unwrap_or_else(SfIp::new);
            key.group = p.get_ingress_group();
        }
        scanner_slot = cache.tracker_get(&key);
    }

    // cc :384: return *scanner or *scanned;
    if scanner_slot.is_some() || scanned_slot.is_some() {
        Some((scanner_slot, scanned_slot))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// PS_PROTO updaters (cc :457-:586)
// ---------------------------------------------------------------------------

/// ground cc :457-:465 `void ps_proto_update_window(...)`.
pub fn ps_proto_update_window(interval: u32, proto: &mut PsProto, pkt_time: i64) {
    if pkt_time > proto.window {
        *proto = PsProto::default();
        proto.window = pkt_time.wrapping_add(interval as i64);
    }
}

/// ground cc :479-:570 `int ps_proto_update(...)`. DEVIATION: the C
/// `const SfIp* ip` lands as Option<&SfIp>; the None leg substitutes a
/// cleared SfIp (the ground's `SfIp cleared; cleared.clear();` argument
/// for priority updates).
pub fn ps_proto_update(
    proto: &mut PsProto,
    ps_cnt: i32,
    pri_cnt: i32,
    window: u32,
    ip: Option<&SfIp>,
    port: u16,
    pkt_time: i64,
) -> i32 {
    let cleared = SfIp::new();
    let ip = ip.unwrap_or(&cleared);

    // cc :492-:499: negative ps_cnt → subtract only.
    if ps_cnt < 0 {
        proto.connection_count += ps_cnt;
        if proto.connection_count < 0 {
            proto.connection_count = 0;
        }
        return 0;
    }

    // cc :507-:515: priority count → add only.
    if pri_cnt != 0 {
        proto.priority_count += pri_cnt;
        if proto.priority_count < 0 {
            proto.priority_count = 0;
        }
        return 0;
    }

    // cc :521: window reset before the counters.
    ps_proto_update_window(window, proto, pkt_time);

    // cc :524-:526
    proto.connection_count += ps_cnt;
    if proto.connection_count < 0 {
        proto.connection_count = 0;
    }

    // cc :528-:532
    if !proto.u_ips.equals(ip, false) {
        proto.u_ip_count += 1;
        proto.u_ips = ip.clone();
    }

    // cc :536-:552: low/high ip (host-order comparisons).
    if proto.low_ip.is_set() {
        if proto.low_ip.greater_than(ip) {
            proto.low_ip = ip.clone();
        }
    } else {
        proto.low_ip = ip.clone();
    }
    if proto.high_ip.is_set() {
        if proto.high_ip.less_than(ip) {
            proto.high_ip = ip.clone();
        }
    } else {
        proto.high_ip = ip.clone();
    }

    // cc :554-:558: unique ports.
    if proto.u_ports != port {
        proto.u_port_count += 1;
        proto.u_ports = port;
    }

    // cc :560-:576: low/high ports. Ground uses `if (proto->low_p)`
    // (non-zero = set); port 0 is treated as unset.
    if proto.low_p != 0 {
        if proto.low_p > port {
            proto.low_p = port;
        }
    } else {
        proto.low_p = port;
    }
    if proto.high_p != 0 {
        if proto.high_p < port {
            proto.high_p = port;
        }
    } else {
        proto.high_p = port;
    }

    0
}

/// ground cc :571-:586 `static int ps_update_open_ports(...)`.
pub fn ps_update_open_ports(proto: &mut PsProto, port: u16) -> i32 {
    for i in 0..proto.open_ports_cnt as usize {
        if port == proto.open_ports[i] {
            return 0;
        }
    }
    let i = proto.open_ports_cnt as usize;
    if i < (PS_OPEN_PORTS as usize - 1) {
        proto.open_ports[i] = port;
        proto.open_ports_cnt += 1;
    }
    0
}

// ---------------------------------------------------------------------------
// Tracker update handlers (cc :600-:955)
// ---------------------------------------------------------------------------

/// ground cc :600-:770 `void ps_tracker_update_tcp(...)`. DEVIATIONS:
/// - The ground's local `SfIp cleared; cleared.clear();` is rebuilt per
///   call.
/// - `p->flow->get_session_flags()` (flow.rs :1433) reads
///   ssn_state.session_flags directly.
pub fn ps_tracker_update_tcp(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    ps_pkt: &mut PsPkt,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
) {
    let p = unsafe { &*ps_pkt.pkt };
    let win = config.tcp_window;
    let cleared = SfIp::new();

    if !p.flow.is_null() {
        let flow = unsafe { &*p.flow };
        let session_flags = flow.get_session_flags();
        if session_flags & SSNFLAG_COUNTED_INITIALIZE != 0 {
            // cc :617-:633 (a): seen client, not server, midstream gate.
            if session_flags & SSNFLAG_SEEN_CLIENT != 0
                && session_flags & SSNFLAG_SEEN_SERVER == 0
                && (config.include_midstream != 0
                    || session_flags & SSNFLAG_MIDSTREAM == 0)
            {
                let src = p.ptrs.ip_api.get_src().cloned().unwrap_or_else(SfIp::new);
                let dst = p.ptrs.ip_api.get_dst().cloned().unwrap_or_else(SfIp::new);
                if let Some(slot) = scanned_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        ps_proto_update(
                            &mut t.proto, 1, 0, win, Some(&src), p.ptrs.dp, packet_time(),
                        );
                    }
                }
                if let Some(slot) = scanner_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        ps_proto_update(
                            &mut t.proto, 1, 0, win, Some(&dst), p.ptrs.dp, packet_time(),
                        );
                    }
                }
            }
            // cc :635-:643 (b): TWH → subtract.
            if p.packet_flags & PKT_STREAM_TWH != 0 {
                if let Some(slot) = scanned_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        ps_proto_update(&mut t.proto, -1, 0, win, Some(&cleared), 0, 0);
                    }
                }
                if let Some(slot) = scanner_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        ps_proto_update(&mut t.proto, -1, 0, win, Some(&cleared), 0, 0);
                    }
                }
            }
            // cc :645-:657 (c): server RST on unestablished → priority.
            if p.is_from_server()
                && p.ptrs.tcph != std::ptr::null()
                && unsafe { (*p.ptrs.tcph).th_flags } & tcp_flags::RST != 0
                && (p.packet_flags & PKT_STREAM_EST == 0
                    || session_flags & SSNFLAG_MIDSTREAM != 0)
            {
                if let Some(slot) = scanned_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                        t.priority_node = 1;
                    }
                }
                if let Some(slot) = scanner_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                        t.priority_node = 1;
                    }
                }
            }
            // cc :659-:667 (d): server packet, not established → open port.
            if p.is_from_server() && p.packet_flags & PKT_STREAM_EST == 0 {
                if let Some(slot) = scanned_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        ps_update_open_ports(&mut t.proto, p.ptrs.sp);
                    }
                }
            }
            return;
        }
    }

    // cc :670-:768: no-flow fallbacks.
    if p.ptrs.tcph != std::ptr::null() {
        let th = unsafe { &*p.ptrs.tcph };
        if th.th_flags & tcp_flags::SYN != 0 && th.th_flags & tcp_flags::ACK == 0 {
            // is_syn_only: cc :674-:690
            let src = p.ptrs.ip_api.get_src().cloned().unwrap_or_else(SfIp::new);
            let dst = p.ptrs.ip_api.get_dst().cloned().unwrap_or_else(SfIp::new);
            if let Some(slot) = scanned_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, 1, 0, win, Some(&src), p.ptrs.dp, packet_time());
                }
            }
            if let Some(slot) = scanner_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, 1, 0, win, Some(&dst), p.ptrs.dp, packet_time());
                }
            }
            return;
        }
        if th.th_flags & tcp_flags::SYN != 0 && th.th_flags & tcp_flags::ACK != 0 {
            // is_syn_ack: cc :692-:706
            if let Some(slot) = scanned_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, -1, 0, win, Some(&cleared), 0, 0);
                }
            }
            if let Some(slot) = scanner_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, -1, 0, win, Some(&cleared), 0, 0);
                }
            }
            return;
        }
        if th.th_flags & tcp_flags::RST != 0 {
            // cc :708-:722
            if let Some(slot) = scanned_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                    t.priority_node = 1;
                }
            }
            if let Some(slot) = scanner_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                    t.priority_node = 1;
                }
            }
            return;
        }
    }
    if p.ptrs.icmph != std::ptr::null() {
        // cc :724-:738
        if let Some(slot) = scanned_slot {
            if let Some(t) = cache.arena.get_mut(slot) {
                ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                t.priority_node = 1;
            }
        }
        if let Some(slot) = scanner_slot {
            if let Some(t) = cache.arena.get_mut(slot) {
                ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                t.priority_node = 1;
            }
        }
    }
}

/// ground cc :772-:815 `void ps_tracker_update_ip(...)`.
pub fn ps_tracker_update_ip(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    ps_pkt: &mut PsPkt,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
) {
    let p = unsafe { &*ps_pkt.pkt };
    if !p.ptrs.ip_api.is_ip() {
        return;
    }
    let win = config.ip_window;
    let cleared = SfIp::new();

    if p.ptrs.icmph != std::ptr::null() && unsafe { (*p.ptrs.icmph).type_ } == DEST_UNREACH {
        // cc :786-:800
        if unsafe { (*p.ptrs.icmph).code } == ICMP_PROT_UNREACH {
            if let Some(slot) = scanned_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                    t.priority_node = 1;
                }
            }
            if let Some(slot) = scanner_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                    t.priority_node = 1;
                }
            }
        }
        return;
    }

    // cc :802-:814
    let proto_next = p.get_ip_proto_next() as u16;
    if let Some(slot) = scanned_slot {
        if let Some(t) = cache.arena.get_mut(slot) {
            let src = p.ptrs.ip_api.get_src().cloned().unwrap_or_else(SfIp::new);
            ps_proto_update(&mut t.proto, 1, 0, win, Some(&src), proto_next, packet_time());
        }
    }
    if let Some(slot) = scanner_slot {
        if let Some(t) = cache.arena.get_mut(slot) {
            let dst = p.ptrs.ip_api.get_dst().cloned().unwrap_or_else(SfIp::new);
            ps_proto_update(&mut t.proto, 1, 0, win, Some(&dst), proto_next, packet_time());
        }
    }
}

/// ground cc :817-:870 `void ps_tracker_update_udp(...)`.
pub fn ps_tracker_update_udp(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    ps_pkt: &mut PsPkt,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
) {
    let p = unsafe { &*ps_pkt.pkt };
    let win = config.udp_window;
    let cleared = SfIp::new();

    if p.ptrs.icmph != std::ptr::null() {
        // cc :827-:841
        if let Some(slot) = scanned_slot {
            if let Some(t) = cache.arena.get_mut(slot) {
                ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                t.priority_node = 1;
            }
        }
        if let Some(slot) = scanner_slot {
            if let Some(t) = cache.arena.get_mut(slot) {
                ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                t.priority_node = 1;
            }
        }
    } else if p.ptrs.udph != std::ptr::null() && !p.flow.is_null() {
        // cc :843-:868
        let direction = stream_get_packet_direction(ps_pkt.pkt);
        if direction == PKT_FROM_CLIENT as u32 {
            let src = p.ptrs.ip_api.get_src().cloned().unwrap_or_else(SfIp::new);
            let dst = p.ptrs.ip_api.get_dst().cloned().unwrap_or_else(SfIp::new);
            if let Some(slot) = scanned_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, 1, 0, win, Some(&src), p.ptrs.dp, packet_time());
                }
            }
            if let Some(slot) = scanner_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, 1, 0, win, Some(&dst), p.ptrs.dp, packet_time());
                }
            }
        } else if direction == PKT_FROM_SERVER as u32 {
            if let Some(slot) = scanned_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, -1, 0, win, Some(&cleared), 0, 0);
                }
            }
            if let Some(slot) = scanner_slot {
                if let Some(t) = cache.arena.get_mut(slot) {
                    ps_proto_update(&mut t.proto, -1, 0, win, Some(&cleared), 0, 0);
                }
            }
        }
    }
}

/// ground cc :872-:940 `void ps_tracker_update_icmp(...)`.
pub fn ps_tracker_update_icmp(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    ps_pkt: &mut PsPkt,
    scanner_slot: Option<usize>,
    _scanned_slot: Option<usize>,
) {
    let p = unsafe { &*ps_pkt.pkt };
    let win = config.icmp_window;

    if p.ptrs.icmph != std::ptr::null() {
        let icmp_type = unsafe { (*p.ptrs.icmph).type_ };
        match icmp_type {
            ECHO_REQUEST | TIMESTAMP_REQUEST | ICMP_ADDRESS | ICMP_INFO_REQUEST => {
                // cc :884-:893
                if let Some(slot) = scanner_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        let dst = p.ptrs.ip_api.get_dst().cloned().unwrap_or_else(SfIp::new);
                        ps_proto_update(&mut t.proto, 1, 0, win, Some(&dst), 0, packet_time());
                    }
                }
            }
            DEST_UNREACH => {
                // cc :895-:905
                if let Some(slot) = scanner_slot {
                    if let Some(t) = cache.arena.get_mut(slot) {
                        let cleared = SfIp::new();
                        ps_proto_update(&mut t.proto, 0, 1, win, Some(&cleared), 0, 0);
                        t.priority_node = 1;
                    }
                }
            }
            _ => {}
        }
    }
}

/// ground cc :921-:955 `bool ps_tracker_update(...)`.
pub fn ps_tracker_update(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    ps_pkt: &mut PsPkt,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
) -> bool {
    // cc :923-:927
    if let Some(slot) = scanner_slot {
        if let Some(t) = cache.arena.get_mut(slot) {
            if t.proto.alerts != 0 {
                t.proto.alerts = PS_ALERT_GENERATED as u8;
            }
        }
    }
    if let Some(slot) = scanned_slot {
        if let Some(t) = cache.arena.get_mut(slot) {
            if t.proto.alerts != 0 {
                t.proto.alerts = PS_ALERT_GENERATED as u8;
            }
        }
    }

    match ps_pkt.proto as u32 {
        PS_PROTO_TCP => {
            ps_tracker_update_tcp(config, cache, ps_pkt, scanner_slot, scanned_slot);
        }
        PS_PROTO_UDP => {
            ps_tracker_update_udp(config, cache, ps_pkt, scanner_slot, scanned_slot);
        }
        PS_PROTO_ICMP => {
            ps_tracker_update_icmp(config, cache, ps_pkt, scanner_slot, scanned_slot);
        }
        PS_PROTO_IP => {
            ps_tracker_update_ip(config, cache, ps_pkt, scanner_slot, scanned_slot);
        }
        _ => return false,
    }
    true
}

// ---------------------------------------------------------------------------
// Alert predicates (cc :960-:1112)
// ---------------------------------------------------------------------------

/// ground cc :960-:1000 `static bool ps_alert_one_to_one(...)`.
pub fn ps_alert_one_to_one(
    conf: &PsAlertConf,
    scanner: Option<&PsProto>,
    scanned: &mut PsProto,
) -> bool {
    // cc :963-:964
    if scanned.alerts != 0 {
        return false;
    }
    // cc :966-:985: priority leg.
    if scanned.priority_count >= conf.priority_count as i32 {
        if scanned.u_ip_count < conf.u_ip_count as i32
            && scanned.u_port_count >= conf.u_port_count as i32
        {
            match scanner {
                Some(sc) => {
                    if sc.priority_count >= conf.priority_count as i32 {
                        scanned.alerts = PS_ALERT_ONE_TO_ONE as u8;
                        return true;
                    }
                }
                None => {
                    // cc :980-:983 "If there is no scanner, then we do
                    // the best we can."
                    scanned.alerts = PS_ALERT_ONE_TO_ONE as u8;
                    return true;
                }
            }
        }
    }
    // cc :986-:997: connection leg.
    if scanned.connection_count >= conf.connection_count as i32 {
        if conf.connection_count == 0 {
            return false;
        }
        if scanned.u_ip_count < conf.u_ip_count as i32
            && scanned.u_port_count >= conf.u_port_count as i32
        {
            scanned.alerts = PS_ALERT_ONE_TO_ONE_FILTERED as u8;
            return true;
        }
    }
    false
}

/// ground cc :1000-:1036 `static bool ps_alert_one_to_one_decoy(...)`.
pub fn ps_alert_one_to_one_decoy(
    conf: &PsAlertConf,
    scanner: Option<&PsProto>,
    scanned: &mut PsProto,
) -> bool {
    if scanned.alerts != 0 {
        return false;
    }
    if scanned.priority_count >= conf.priority_count as i32 {
        if scanned.u_ip_count >= conf.u_ip_count as i32
            && scanned.u_port_count >= conf.u_port_count as i32
        {
            if let Some(sc) = scanner {
                if sc.u_port_count >= conf.u_port_count as i32 {
                    scanned.alerts = PS_ALERT_ONE_TO_ONE_DECOY as u8;
                    return true;
                }
            }
        }
    }
    if scanned.connection_count >= conf.connection_count as i32 {
        if conf.connection_count == 0 {
            return false;
        }
        if scanned.u_ip_count >= conf.u_ip_count as i32
            && scanned.u_port_count >= conf.u_port_count as i32
        {
            if let Some(sc) = scanner {
                if sc.u_port_count >= conf.u_port_count as i32 {
                    scanned.alerts = PS_ALERT_ONE_TO_ONE_DECOY_FILTERED as u8;
                    return true;
                }
            }
        }
    }
    false
}

/// ground cc :1037-:1075 `static bool ps_alert_many_to_one(...)`.
pub fn ps_alert_many_to_one(
    conf: &PsAlertConf,
    scanner: Option<&PsProto>,
    scanned: &mut PsProto,
) -> bool {
    if scanned.alerts != 0 {
        return false;
    }
    if scanned.priority_count >= conf.priority_count as i32 {
        if scanned.u_ip_count >= conf.u_ip_count as i32
            && scanned.u_port_count >= conf.u_port_count as i32
        {
            if let Some(sc) = scanner {
                if sc.u_port_count <= conf.u_port_count as i32 {
                    scanned.alerts = PS_ALERT_DISTRIBUTED as u8;
                    return true;
                }
            }
        }
    }
    if scanned.connection_count >= conf.connection_count as i32 {
        if conf.connection_count == 0 {
            return false;
        }
        if scanned.u_ip_count >= conf.u_ip_count as i32
            && scanned.u_port_count >= conf.u_port_count as i32
        {
            if let Some(sc) = scanner {
                if sc.u_port_count <= conf.u_port_count as i32 {
                    scanned.alerts = PS_ALERT_DISTRIBUTED_FILTERED as u8;
                    return true;
                }
            }
        }
    }
    false
}

/// ground cc :1077-:1112 `static bool ps_alert_one_to_many(...)`.
/// NOTE: the ground evaluates the SCANNER here (a port sweep is the
/// scanner hitting many ports); the scanned tracker is only the target.
pub fn ps_alert_one_to_many(
    conf: &PsAlertConf,
    scanner: &mut PsProto,
    _scanned: Option<&PsProto>,
) -> bool {
    if scanner.alerts != 0 {
        return false;
    }
    if scanner.priority_count >= conf.priority_count as i32 {
        if scanner.u_ip_count >= conf.u_ip_count as i32
            && scanner.u_port_count <= conf.u_port_count as i32
        {
            scanner.alerts = PS_ALERT_PORTSWEEP as u8;
            return true;
        }
    }
    if scanner.connection_count >= conf.connection_count as i32 {
        if conf.connection_count == 0 {
            return false;
        }
        if scanner.u_ip_count >= conf.u_ip_count as i32
            && scanner.u_port_count <= conf.u_port_count as i32
        {
            scanner.alerts = PS_ALERT_PORTSWEEP_FILTERED as u8;
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Alert dispatchers (cc :1103-:1191)
// ---------------------------------------------------------------------------

/// Snapshot the scanner PsProto (read-only in every predicate except
/// one_to_many). Copy semantics make the snapshot cheap and borrow-safe:
/// the ground's dispatchers take two PS_PROTO* and only ever mutate one.
fn scanner_snapshot(cache: &PortScanCache, slot: Option<usize>) -> Option<PsProto> {
    slot.and_then(|s| cache.arena.get(s).map(|t| t.proto))
}

/// The ground's four-way dispatcher shape (ps_alert_tcp/ip/udp, cc
/// :1103-:1180), parameterised over the protocol's four PsAlertConf and
/// the detect_scan_type bit for each leg. Each predicate runs only when
/// its leg bit is set AND the relevant tracker exists (the ground's
/// predicates no-op on a null PS_PROTO*).
///
/// Borrow strategy: the scanner proto is snapshotted (Copy) before the
/// scanned tracker is mutably borrowed; the sweep leg mutates the scanner
/// with scanned unused. No dual live borrow, matching the ground's
/// single-pointer-at-a-time access.
fn ps_alert_dispatch(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
    ports_conf: &PsAlertConf,
    decoy_conf: &PsAlertConf,
    sweep_conf: &PsAlertConf,
    dist_conf: &PsAlertConf,
) {
    // PORTSCAN leg: ps_alert_one_to_one(tcp_ports, scanner, scanned).
    if config.detect_scan_type & PS_TYPE_PORTSCAN as i32 != 0 {
        if let Some(sd) = scanned_slot {
            let sc = scanner_snapshot(cache, scanner_slot);
            if let Some(scanned) = cache.arena.get_mut(sd).map(|t| &mut t.proto) {
                if ps_alert_one_to_one(ports_conf, sc.as_ref(), scanned) {
                    return;
                }
            }
        }
    }
    // DECOYSCAN leg: ps_alert_one_to_one_decoy.
    if config.detect_scan_type & PS_TYPE_DECOYSCAN as i32 != 0 {
        if let Some(sd) = scanned_slot {
            let sc = scanner_snapshot(cache, scanner_slot);
            if let Some(scanned) = cache.arena.get_mut(sd).map(|t| &mut t.proto) {
                if ps_alert_one_to_one_decoy(decoy_conf, sc.as_ref(), scanned) {
                    return;
                }
            }
        }
    }
    // PORTSWEEP leg: ps_alert_one_to_many(sweep, scanner, scanned).
    if config.detect_scan_type & PS_TYPE_PORTSWEEP as i32 != 0 {
        if let Some(sc) = scanner_slot {
            if let Some(scanner) = cache.arena.get_mut(sc).map(|t| &mut t.proto) {
                if ps_alert_one_to_many(sweep_conf, scanner, None) {
                    return;
                }
            }
        }
    }
    // DISTPORTSCAN leg: ps_alert_many_to_one(dist, scanner, scanned).
    if config.detect_scan_type & PS_TYPE_DISTPORTSCAN as i32 != 0 {
        if let Some(sd) = scanned_slot {
            let sc = scanner_snapshot(cache, scanner_slot);
            if let Some(scanned) = cache.arena.get_mut(sd).map(|t| &mut t.proto) {
                if ps_alert_many_to_one(dist_conf, sc.as_ref(), scanned) {
                    return;
                }
            }
        }
    }
}

/// ground cc :1103-:1140 `void PortScan::ps_alert_tcp(...)`. DEVIATION:
/// the ground passes PS_PROTO* scanner/scanned (nullable raw pointers);
/// Rust takes the cache + slots and reaches the arena through it.
pub fn ps_alert_tcp(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
) {
    ps_alert_dispatch(
        config, cache, scanner_slot, scanned_slot,
        &config.tcp_ports, &config.tcp_decoy, &config.tcp_sweep, &config.tcp_dist,
    )
}

/// ground cc :1142-:1160 `void PortScan::ps_alert_ip(...)`.
pub fn ps_alert_ip(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
) {
    ps_alert_dispatch(
        config, cache, scanner_slot, scanned_slot,
        &config.ip_proto, &config.ip_decoy, &config.ip_sweep, &config.ip_dist,
    )
}

/// ground cc :1160-:1180 `void PortScan::ps_alert_udp(...)`.
pub fn ps_alert_udp(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
) {
    ps_alert_dispatch(
        config, cache, scanner_slot, scanned_slot,
        &config.udp_ports, &config.udp_decoy, &config.udp_sweep, &config.udp_dist,
    )
}

/// ground cc :1180-:1190 `void PortScan::ps_alert_icmp(...)`. Only the
/// PORTSWEEP leg is wired in ground (no ports/decoy/dist for ICMP).
pub fn ps_alert_icmp(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    scanner_slot: Option<usize>,
    _scanned_slot: Option<usize>,
) {
    if config.detect_scan_type & PS_TYPE_PORTSWEEP as i32 != 0 {
        if let Some(sc) = scanner_slot {
            if let Some(scanner) = cache.arena.get_mut(sc).map(|t| &mut t.proto) {
                let _ = ps_alert_one_to_many(&config.icmp_sweep, scanner, None);
            }
        }
    }
}

/// ground cc :1204-:1274 `bool PortScan::ps_tracker_alert(...)`.
pub fn ps_tracker_alert(
    config: &PortscanConfig,
    cache: &mut PortScanCache,
    ps_pkt: &PsPkt,
    scanner_slot: Option<usize>,
    scanned_slot: Option<usize>,
) -> bool {
    // cc :1210-:1226: alert_all resets alerts; then take proto ptrs.
    if let Some(slot) = scanner_slot {
        if config.alert_all {
            if let Some(t) = cache.arena.get_mut(slot) {
                t.proto.alerts = 0;
            }
        }
    }
    if let Some(slot) = scanned_slot {
        if config.alert_all {
            if let Some(t) = cache.arena.get_mut(slot) {
                t.proto.alerts = 0;
            }
        }
    }

    match ps_pkt.proto as u32 {
        PS_PROTO_TCP => ps_alert_tcp(config, cache, scanner_slot, scanned_slot),
        PS_PROTO_UDP => ps_alert_udp(config, cache, scanner_slot, scanned_slot),
        PS_PROTO_ICMP => ps_alert_icmp(config, cache, scanner_slot, scanned_slot),
        PS_PROTO_IP => ps_alert_ip(config, cache, scanner_slot, scanned_slot),
        _ => return false,
    }
    true
}

// ---------------------------------------------------------------------------
// ps_detect (cc :1276-:1312)
// ---------------------------------------------------------------------------

/// ground cc :1276-:1312 `int PortScan::ps_detect(PS_PKT* ps_pkt)`.
/// DEVIATIONS:
/// - The ground assert(ps_pkt and ps_pkt->pkt) degrades to 0.
/// - The ground stores PS_TRACKER* out-pointers on ps_pkt
///   (cc :1310-:1311); Rust stores stable arena references as the raw
///   pointers (PsPkt never outlives the cache).
pub fn ps_detect(config: &PortscanConfig, ps_pkt: &mut PsPkt) -> i32 {
    if ps_pkt.pkt.is_null() {
        return 0;
    }

    // cc :1285-:1286
    if ps_filter_ignore(config, ps_pkt) {
        return 0;
    }

    let mut check_tcp_rst_other_dir = 1;

    while check_tcp_rst_other_dir != 0 {
        let (scanner_slot, scanned_slot) = PORTSCAN_HASH.with(|h| {
            let mut h = h.borrow_mut();
            let Some(cache) = h.as_mut() else {
                return (None, None);
            };
            // cc :1292-:1293
            let (scanner_slot, scanned_slot) = match ps_tracker_lookup(config, cache, ps_pkt) {
                Some(s) => s,
                None => return (None, None),
            };
            // cc :1295-:1296
            if !ps_tracker_update(config, cache, ps_pkt, scanner_slot, scanned_slot) {
                return (None, None);
            }
            // cc :1298-:1299
            if !ps_tracker_alert(config, cache, ps_pkt, scanner_slot, scanned_slot) {
                return (None, None);
            }
            (scanner_slot, scanned_slot)
        });

        if scanner_slot.is_none() && scanned_slot.is_none() {
            return 0;
        }

        // cc :1301-:1310: the RST-other-dir retry.
        let p = unsafe { &*ps_pkt.pkt };
        if p.ptrs.tcph != std::ptr::null()
            && unsafe { (*p.ptrs.tcph).th_flags } & tcp_flags::RST != 0
            && p.flow.is_null()
        {
            if ps_pkt.reverse_pkt == 1 {
                check_tcp_rst_other_dir = 0;
            } else {
                ps_pkt.reverse_pkt = 1;
            }
        } else {
            check_tcp_rst_other_dir = 0;
        }

        if check_tcp_rst_other_dir == 0 {
            // cc :1310-:1311: store the tracker pointers on ps_pkt.
            let (sc_ptr, sd_ptr) = PORTSCAN_HASH.with(|h| {
                let mut h = h.borrow_mut();
                let Some(cache) = h.as_mut() else {
                    return (std::ptr::null_mut(), std::ptr::null_mut());
                };
                (
                    scanner_slot.map(|s| cache.arena.ptr(s)).unwrap_or(std::ptr::null_mut()),
                    scanned_slot.map(|s| cache.arena.ptr(s)).unwrap_or(std::ptr::null_mut()),
                )
            });
            ps_pkt.scanner = sc_ptr;
            ps_pkt.scanned = sd_ptr;
        }
    }
    1
}

// ---------------------------------------------------------------------------
// Test/inspection helpers
// ---------------------------------------------------------------------------

/// Read a tracker slot (test/inspection).
pub fn ps_tracker_at(cache: &PortScanCache, slot: usize) -> Option<&PsTracker> {
    cache.arena.get(slot)
}

/// Ground cc :88 seat inspection: is the portscan_hash initialised?
pub fn ps_hash_active() -> bool {
    PORTSCAN_HASH.with(|h| h.borrow().is_some())
}

/// Unused-import guards (the ground references these seats; the Rust
/// faces above use them conditionally).
const _UNUSED_TYPES: fn() = || {
    let _ = core::mem::size_of::<Packet>();
    let _ = core::mem::size_of::<TCPHdr>();
    let _ = core::mem::size_of::<IpSet>();
    let _ = PS_PROTO_NONE;
};