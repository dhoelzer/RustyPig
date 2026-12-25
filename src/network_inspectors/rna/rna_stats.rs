//! `network_inspectors/rna/rna_module.h` (130 L, md5
//! `722799f9bf8c1c5ecb1ff78ff2bd2419`) + `rna_event_handler.h` (194 L, md5
//! `41cb95b46a4fa7de664e64f7b1b9db1c`) — U6 of the host_tracker substrate
//! campaign: the `RnaStats` counter seat + the `update_rna_pkt_stats`
//! helpers — the SELF-CONTAINED Phase-1 slice. The 17 `RnaXxxEventHandler`
//! classes (rna_event_handler.h:40-194; MEASURED 17 `class Rna` heads) are
//! DEFERRED: they need `RnaPnd`, an un-ported 11 L stub
//! (src/network_inspectors/rna/rna_pnd.rs:3-5 "Stub: C integration point").
//!
//! Ground (READ-ONLY; re-measured 2026-12-25 at HEAD 4d18a43f):
//!   - rna_module.h:40-63 `struct RnaStats` — 21 `PegCount` fields at
//!     :42-62, EXACT ground order; NO NSDMI (zero-init posture).
//!   - rna_module.h:65 `extern THREAD_LOCAL RnaStats rna_stats;` — the
//!     definition rides rna_inspector.cc:62 `THREAD_LOCAL RnaStats
//!     rna_stats;` (zero-init).
//!   - rna_event_handler.h:29-33 `update_rna_pkt_stats(const
//!     snort::Packet*)` + :35-38 `update_rna_pkt_stats(const
//!     snort::DataEvent&)`. (The campaign brief's :28-32/:34-37 cites are
//!     off by one; the MEASURED faces ride.)
//!
//! Rust home note: the ground rides the two helpers in
//! rna_event_handler.h; the port co-locates them with the seat in
//! rna_stats.rs so the self-contained slice lands in ONE file (the
//! deferred handlers import from here when they land).
//!
//! DEVIATIONS (CITED-DEV):
//!   1. `PegCount` is REUSED, never re-forked: framework/counts.rs:20
//!      `pub type PegCount = u64;` (the C `typedef uint64_t PegCount`).
//!      Same reuse as the C48 seat (host_tracker_stats.rs:18-21 dev 1).
//!   2. THREAD_LOCAL = `thread_local!` (the C48/C49/C52 precedent;
//!      host_tracker_stats.rs:33-34 dev 4) + the RefCell closure-seat
//!      shape of host_tracker_stats.rs:52-74 (the
//!      search_engines/pat_stats.rs PMQS lineage, dev 2).
//!   3. `p->pktlen` -> `p.len`: the port `Packet` has `len: u32`
//!      (packet.rs:10) as the `pktlen` twin (packet.rs:1235-1238 DEVIATION
//!      note; ground packet.h:162 `uint32_t pktlen = 0;`). The u32 ->
//!      PegCount(u64) widening is lossless (`u64::from`).
//!   4. Overload rename law: the C++ overloads BOTH faces as
//!      `update_rna_pkt_stats` (h:29 Packet, h:35 DataEvent); Rust cannot
//!      overload, so the Packet face keeps the ground name and the
//!      DataEvent face rides `update_rna_pkt_stats_event` per the house
//!      rename law (rna_mac_cache.rs dev 6; extractor_logger.rs
//!      add_field_* precedent).
//!   5. Null `get_packet()` posture: the C++ DataEvent overload would
//!      UB-deref a null packet; the port's `DefaultDataEvent` returns null
//!      (data_bus.rs:104 trait default + :125-126 impl). The port NO-OPS
//!      on null (documented fold; the house null-default posture,
//!      discovery_filter.rs:734 dev (g) lineage).
//!   6. Unsafe policy: NO unsafe in any public signature. The single
//!      internal deref in `update_rna_pkt_stats_event` rides the house
//!      raw-ptr read pattern with a SAFETY comment + null guard
//!      (rna_flow.rs:306-313 U5 precedent; extractors.rs:263-266).
//!   7. DOCUMENT-DEFER: h:66 `extern THREAD_LOCAL snort::ProfileStats
//!      rna_perf_stats;` + the `Profile profile(rna_perf_stats)` RAII the
//!      handlers ride — `ProfileStats` has NO landed Rust type
//!      (framework/module.rs:215-217 "18a data-free token posture"). The
//!      handlers that use Profile are deferred anyway (intro above).
//!   8. DOCUMENT-DEFER: h:67 `extern THREAD_LOCAL const snort::Trace*
//!      rna_trace;` — the Trace seat is not landed; out of the U6 slice.

use crate::framework::counts::PegCount;
use crate::framework::data_bus::DataEvent;
use crate::protocols::packet::Packet;

/// h:40-63 `struct RnaStats { ... }` — the 21 RNA interval counters in
/// EXACT ground order (:42-62). No NSDMI in the ground -> `Default`
/// zero-init (the rna_inspector.cc:62 `THREAD_LOCAL RnaStats rna_stats;`
/// definition posture). `Copy` rides the snapshot face (the C struct is a
/// POD; the host_tracker_stats.rs:44-45 derive precedent).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RnaStats {
    /// h:42 `PegCount appid_change;`
    pub appid_change: PegCount,
    /// h:43 `PegCount cpe_os;`
    pub cpe_os: PegCount,
    /// h:44 `PegCount icmp_bidirectional;`
    pub icmp_bidirectional: PegCount,
    /// h:45 `PegCount icmp_new;`
    pub icmp_new: PegCount,
    /// h:46 `PegCount ip_bidirectional;`
    pub ip_bidirectional: PegCount,
    /// h:47 `PegCount ip_new;`
    pub ip_new: PegCount,
    /// h:48 `PegCount udp_bidirectional;`
    pub udp_bidirectional: PegCount,
    /// h:49 `PegCount udp_new;`
    pub udp_new: PegCount,
    /// h:50 `PegCount tcp_syn;`
    pub tcp_syn: PegCount,
    /// h:51 `PegCount tcp_syn_ack;`
    pub tcp_syn_ack: PegCount,
    /// h:52 `PegCount tcp_midstream;`
    pub tcp_midstream: PegCount,
    /// h:53 `PegCount other_packets;`
    pub other_packets: PegCount,
    /// h:54 `PegCount change_host_update;`
    pub change_host_update: PegCount,
    /// h:55 `PegCount dhcp_data;`
    pub dhcp_data: PegCount,
    /// h:56 `PegCount dhcp_info;`
    pub dhcp_info: PegCount,
    /// h:57 `PegCount smb;`
    pub smb: PegCount,
    /// h:58 `PegCount netflow_record;`
    pub netflow_record: PegCount,
    /// h:59 `PegCount deviceinfo;`
    pub deviceinfo: PegCount,
    /// h:60 `PegCount total_events_in_interval;`
    pub total_events_in_interval: PegCount,
    /// h:61 `PegCount total_packets_in_interval;`
    pub total_packets_in_interval: PegCount,
    /// h:62 `PegCount total_bytes_in_interval;`
    pub total_bytes_in_interval: PegCount,
}

thread_local! {
    /// h:65 `extern THREAD_LOCAL RnaStats rna_stats;` + the
    /// rna_inspector.cc:62 definition — one zero-init record per thread.
    /// RefCell seat per the host_tracker_stats.rs:52-74 C48 precedent.
    static RNA_STATS: std::cell::RefCell<RnaStats> =
        std::cell::RefCell::new(RnaStats::default());
}

/// The mutate face (the host_tracker_stats.rs:66-68
/// `with_host_tracker_stats` precedent): the caller passes a closure over
/// the thread's record; the borrow is held ONLY for the closure's
/// duration.
pub fn with_rna_stats<R>(f: impl FnOnce(&mut RnaStats) -> R) -> R {
    RNA_STATS.with(|s| f(&mut s.borrow_mut()))
}

/// The read face: a COPY of the thread's record (the
/// host_tracker_stats.rs:73-74 `host_tracker_stats_snapshot` precedent).
/// The twin tests delta against this face (the seat has no reset face).
pub fn rna_stats_snapshot() -> RnaStats {
    RNA_STATS.with(|s| *s.borrow())
}

/// rna_event_handler.h:29-33 `inline static void
/// update_rna_pkt_stats(const snort::Packet* p)` — the ground derefs
/// `p->pktlen` unconditionally; the port folds the pointer param to
/// `&Packet` (the house pointer-param fold, perf_monitor/flow_tracker.rs:297
/// `pub fn update(&self, p: &Packet)`). BOTH statements ride, in the
/// ground order: h:31 packets-first, then h:32 bytes.
pub fn update_rna_pkt_stats(p: &Packet) {
    with_rna_stats(|s| {
        // h:31 `++rna_stats.total_packets_in_interval;`
        s.total_packets_in_interval += 1;
        // h:32 `rna_stats.total_bytes_in_interval += p->pktlen;`
        // (dev 3: the pktlen twin is Packet.len, packet.rs:10; the u32 ->
        // PegCount(u64) widening is lossless)
        s.total_bytes_in_interval += u64::from(p.len);
    });
}

/// rna_event_handler.h:35-38 `inline static void
/// update_rna_pkt_stats(const snort::DataEvent& event)` — h:37
/// `update_rna_pkt_stats(event.get_packet());` routes through the port
/// `DataEvent::get_packet()` (data_bus.rs:104 trait default + :151 the
/// PacketEvent override). Folded per dev 4 (rename law) + dev 5 (null
/// posture).
pub fn update_rna_pkt_stats_event(event: &dyn DataEvent) {
    // h:37 the packet seat of the event.
    let p = event.get_packet();
    if p.is_null() {
        // dev 5: the default-null event seat (data_bus.rs:104/:125-126
        // DefaultDataEvent) no-ops here; the C++ would UB-deref.
        return;
    }
    // SAFETY: `p` comes from the event's `get_packet()` seat, which the
    // caller guarantees points at a live Packet that outlives this call
    // (the house raw-ptr read pattern, rna_flow.rs:306-313 U5 precedent;
    // extractors.rs:263-266). The null leg above is the documented fold.
    let pkt: &Packet = unsafe { &*p };
    update_rna_pkt_stats(pkt);
}