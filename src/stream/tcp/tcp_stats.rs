// tcp_stats - ported from stream/tcp/tcp_module.h (TcpStats, h:59-:139)
// Original struct TcpStats: 84 PegCount fields = SESSION_STATS (session.h:107-:114,
// the 7 leading fields) + 77 explicit PegCount fields (h:61-:138).
//
// ground:
//   struct TcpStats { SESSION_STATS; PegCount instantiated; ... forced_trims_skipped; };
//   extern THREAD_LOCAL struct TcpStats tcpStats;   (h:141, defined tcp_module.cc:147)
//
// The SESSION_STATS macro (session.h:107-:114) expands into the seven leading
// fields (sessions, max, created, released, timeouts, prunes, stale_packets);
// the macro is NOT ported (C++ macro), so the seven ride the struct literal in
// ground field order (the udp_module.rs:89-:99 precedent).
//
// Deviations (documented):
// - ground `extern THREAD_LOCAL struct TcpStats tcpStats` is a C global; the Rust
//   seat is a thread_local RefCell (the udp_module.rs:122 UDP_STATS precedent).
// - `stale_packets` is the field the ground Session::count_stale_packet overrides
//   increment (tcp_session.h:129-:130 `{ tcpStats.stale_packets++; }`).

use crate::framework::counts::PegCount;
use std::cell::RefCell;

/// ground: h:59-:139 `struct TcpStats { SESSION_STATS; ... }` — the 84-PegCount
/// TCP stream stats block. `Copy` for the flatten fold (the udp_module.rs:89
/// UdpStats precedent). The `internalEvents` field name (h:93) is ground-mandated
/// (camelCase in C); it rides the flatten fold verbatim, so the snake_case lint
/// is allowed on the struct (the field name is NOT renamed).
#[allow(non_snake_case)]
#[derive(Clone, Copy)]
pub struct TcpStats {
    pub sessions: PegCount,
    pub max: PegCount,
    pub created: PegCount,
    pub released: PegCount,
    pub timeouts: PegCount,
    pub prunes: PegCount,
    pub stale_packets: PegCount,
    pub instantiated: PegCount,
    pub setups: PegCount,
    pub restarts: PegCount,
    pub resyns: PegCount,
    pub bad_syn_seq: PegCount,
    pub discards: PegCount,
    pub discards_skipped: PegCount,
    pub invalid_seq_left: PegCount,
    pub invalid_seq_right: PegCount,
    pub invalid_sent_seq: PegCount,
    pub invalid_ack: PegCount,
    pub no_flags_set: PegCount,
    pub events: PegCount,
    pub ignored: PegCount,
    pub no_pickups: PegCount,
    pub sessions_on_syn: PegCount,
    pub sessions_on_syn_ack: PegCount,
    pub sessions_on_3way: PegCount,
    pub sessions_on_data: PegCount,
    pub segs_queued: PegCount,
    pub segs_released: PegCount,
    pub segs_split: PegCount,
    pub segs_used: PegCount,
    pub rebuilt_packets: PegCount,
    pub rebuilt_buffers: PegCount,
    pub rebuilt_bytes: PegCount,
    pub overlaps: PegCount,
    pub gaps: PegCount,
    pub exceeded_max_segs: PegCount,
    pub exceeded_max_bytes: PegCount,
    pub payload_fully_trimmed: PegCount,
    pub internalEvents: PegCount,
    pub client_cleanups: PegCount,
    pub server_cleanups: PegCount,
    pub mem_in_use: PegCount,
    pub sessions_initializing: PegCount,
    pub sessions_established: PegCount,
    pub sessions_closing: PegCount,
    pub syns: PegCount,
    pub syn_acks: PegCount,
    pub rsts: PegCount,
    pub rsts_ok_rfc793: PegCount,
    pub rsts_ok_rfc5961: PegCount,
    pub rsts_in_window: PegCount,
    pub rsts_bad_seq: PegCount,
    pub rsts_ack_ok: PegCount,
    pub rsts_ack_bad: PegCount,
    pub fins: PegCount,
    pub meta_acks: PegCount,
    pub total_packets_held: PegCount,
    pub held_packet_rexmits: PegCount,
    pub held_packets_dropped: PegCount,
    pub held_packets_passed: PegCount,
    pub held_packet_timeouts: PegCount,
    pub held_packet_purges: PegCount,
    pub held_packet_retries: PegCount,
    pub current_packets_held: PegCount,
    pub max_packets_held: PegCount,
    pub partial_flushes: PegCount,
    pub partial_flush_bytes: PegCount,
    pub inspector_fallbacks: PegCount,
    pub partial_fallbacks: PegCount,
    pub splitter_restarts: PegCount,
    pub max_segs: PegCount,
    pub max_bytes: PegCount,
    pub zero_len_tcp_opt: PegCount,
    pub zero_win_probes: PegCount,
    pub keep_alive_probes: PegCount,
    pub proxy_mode_flows: PegCount,
    pub proxy_cutover_ooo_drops: PegCount,
    pub full_retransmits: PegCount,
    pub flush_on_asymmetric_flow: PegCount,
    pub asymmetric_flows: PegCount,
    pub max_bytes_exceeded_hole: PegCount,
    pub max_segs_exceeded_hole: PegCount,
    pub ooo_3whs_late_synack: PegCount,
    pub forced_trims_skipped: PegCount,
}

impl TcpStats {
    /// h:141 / tcp_module.cc:455 `reinterpret_cast<PegCount*>(&tcpStats)` — the
    /// contiguous PegCount array in field order (the udp_module.rs:101-:113 flatten
    /// fold). 84 entries.
    pub fn flatten(&self) -> [PegCount; 84] {
        [
            self.sessions,
            self.max,
            self.created,
            self.released,
            self.timeouts,
            self.prunes,
            self.stale_packets,
            self.instantiated,
            self.setups,
            self.restarts,
            self.resyns,
            self.bad_syn_seq,
            self.discards,
            self.discards_skipped,
            self.invalid_seq_left,
            self.invalid_seq_right,
            self.invalid_sent_seq,
            self.invalid_ack,
            self.no_flags_set,
            self.events,
            self.ignored,
            self.no_pickups,
            self.sessions_on_syn,
            self.sessions_on_syn_ack,
            self.sessions_on_3way,
            self.sessions_on_data,
            self.segs_queued,
            self.segs_released,
            self.segs_split,
            self.segs_used,
            self.rebuilt_packets,
            self.rebuilt_buffers,
            self.rebuilt_bytes,
            self.overlaps,
            self.gaps,
            self.exceeded_max_segs,
            self.exceeded_max_bytes,
            self.payload_fully_trimmed,
            self.internalEvents,
            self.client_cleanups,
            self.server_cleanups,
            self.mem_in_use,
            self.sessions_initializing,
            self.sessions_established,
            self.sessions_closing,
            self.syns,
            self.syn_acks,
            self.rsts,
            self.rsts_ok_rfc793,
            self.rsts_ok_rfc5961,
            self.rsts_in_window,
            self.rsts_bad_seq,
            self.rsts_ack_ok,
            self.rsts_ack_bad,
            self.fins,
            self.meta_acks,
            self.total_packets_held,
            self.held_packet_rexmits,
            self.held_packets_dropped,
            self.held_packets_passed,
            self.held_packet_timeouts,
            self.held_packet_purges,
            self.held_packet_retries,
            self.current_packets_held,
            self.max_packets_held,
            self.partial_flushes,
            self.partial_flush_bytes,
            self.inspector_fallbacks,
            self.partial_fallbacks,
            self.splitter_restarts,
            self.max_segs,
            self.max_bytes,
            self.zero_len_tcp_opt,
            self.zero_win_probes,
            self.keep_alive_probes,
            self.proxy_mode_flows,
            self.proxy_cutover_ooo_drops,
            self.full_retransmits,
            self.flush_on_asymmetric_flow,
            self.asymmetric_flows,
            self.max_bytes_exceeded_hole,
            self.max_segs_exceeded_hole,
            self.ooo_3whs_late_synack,
            self.forced_trims_skipped,
        ]
    }

    /// ground: tcp_session.h:129-:130 `void count_stale_packet() override
    /// { tcpStats.stale_packets++; }` — the stale-packet peg increment face.
    pub fn count_stale_packet(&mut self) {
        self.stale_packets += 1;
    }
}

/// ground: tcp_module.cc:147 `THREAD_LOCAL TcpStats tcpStats;` — the global
/// starts zero-initialized; the Default rides the explicit-zeroes posture (the
/// udp_module.rs:115 UdpStats Default precedent). NOT used in the const-init
/// (Default is NOT const; the thread_local rides the literal).
impl Default for TcpStats {
    fn default() -> Self {
        Self {
            sessions: 0,
            max: 0,
            created: 0,
            released: 0,
            timeouts: 0,
            prunes: 0,
            stale_packets: 0,
            instantiated: 0,
            setups: 0,
            restarts: 0,
            resyns: 0,
            bad_syn_seq: 0,
            discards: 0,
            discards_skipped: 0,
            invalid_seq_left: 0,
            invalid_seq_right: 0,
            invalid_sent_seq: 0,
            invalid_ack: 0,
            no_flags_set: 0,
            events: 0,
            ignored: 0,
            no_pickups: 0,
            sessions_on_syn: 0,
            sessions_on_syn_ack: 0,
            sessions_on_3way: 0,
            sessions_on_data: 0,
            segs_queued: 0,
            segs_released: 0,
            segs_split: 0,
            segs_used: 0,
            rebuilt_packets: 0,
            rebuilt_buffers: 0,
            rebuilt_bytes: 0,
            overlaps: 0,
            gaps: 0,
            exceeded_max_segs: 0,
            exceeded_max_bytes: 0,
            payload_fully_trimmed: 0,
            internalEvents: 0,
            client_cleanups: 0,
            server_cleanups: 0,
            mem_in_use: 0,
            sessions_initializing: 0,
            sessions_established: 0,
            sessions_closing: 0,
            syns: 0,
            syn_acks: 0,
            rsts: 0,
            rsts_ok_rfc793: 0,
            rsts_ok_rfc5961: 0,
            rsts_in_window: 0,
            rsts_bad_seq: 0,
            rsts_ack_ok: 0,
            rsts_ack_bad: 0,
            fins: 0,
            meta_acks: 0,
            total_packets_held: 0,
            held_packet_rexmits: 0,
            held_packets_dropped: 0,
            held_packets_passed: 0,
            held_packet_timeouts: 0,
            held_packet_purges: 0,
            held_packet_retries: 0,
            current_packets_held: 0,
            max_packets_held: 0,
            partial_flushes: 0,
            partial_flush_bytes: 0,
            inspector_fallbacks: 0,
            partial_fallbacks: 0,
            splitter_restarts: 0,
            max_segs: 0,
            max_bytes: 0,
            zero_len_tcp_opt: 0,
            zero_win_probes: 0,
            keep_alive_probes: 0,
            proxy_mode_flows: 0,
            proxy_cutover_ooo_drops: 0,
            full_retransmits: 0,
            flush_on_asymmetric_flow: 0,
            asymmetric_flows: 0,
            max_bytes_exceeded_hole: 0,
            max_segs_exceeded_hole: 0,
            ooo_3whs_late_synack: 0,
            forced_trims_skipped: 0,
        }
    }
}

// h:141 `extern THREAD_LOCAL struct TcpStats tcpStats;` (defined tcp_module.cc:147
// `THREAD_LOCAL TcpStats tcpStats;`). The const-init rides the explicit-zeroes
// literal (the E0015 law — `Default::default()` is NOT const; the
// udp_module.rs:122 UDP_STATS precedent).
thread_local! {
    static TCP_STATS: std::cell::RefCell<TcpStats> = const {
        RefCell::new(TcpStats {
            sessions: 0,
            max: 0,
            created: 0,
            released: 0,
            timeouts: 0,
            prunes: 0,
            stale_packets: 0,
            instantiated: 0,
            setups: 0,
            restarts: 0,
            resyns: 0,
            bad_syn_seq: 0,
            discards: 0,
            discards_skipped: 0,
            invalid_seq_left: 0,
            invalid_seq_right: 0,
            invalid_sent_seq: 0,
            invalid_ack: 0,
            no_flags_set: 0,
            events: 0,
            ignored: 0,
            no_pickups: 0,
            sessions_on_syn: 0,
            sessions_on_syn_ack: 0,
            sessions_on_3way: 0,
            sessions_on_data: 0,
            segs_queued: 0,
            segs_released: 0,
            segs_split: 0,
            segs_used: 0,
            rebuilt_packets: 0,
            rebuilt_buffers: 0,
            rebuilt_bytes: 0,
            overlaps: 0,
            gaps: 0,
            exceeded_max_segs: 0,
            exceeded_max_bytes: 0,
            payload_fully_trimmed: 0,
            internalEvents: 0,
            client_cleanups: 0,
            server_cleanups: 0,
            mem_in_use: 0,
            sessions_initializing: 0,
            sessions_established: 0,
            sessions_closing: 0,
            syns: 0,
            syn_acks: 0,
            rsts: 0,
            rsts_ok_rfc793: 0,
            rsts_ok_rfc5961: 0,
            rsts_in_window: 0,
            rsts_bad_seq: 0,
            rsts_ack_ok: 0,
            rsts_ack_bad: 0,
            fins: 0,
            meta_acks: 0,
            total_packets_held: 0,
            held_packet_rexmits: 0,
            held_packets_dropped: 0,
            held_packets_passed: 0,
            held_packet_timeouts: 0,
            held_packet_purges: 0,
            held_packet_retries: 0,
            current_packets_held: 0,
            max_packets_held: 0,
            partial_flushes: 0,
            partial_flush_bytes: 0,
            inspector_fallbacks: 0,
            partial_fallbacks: 0,
            splitter_restarts: 0,
            max_segs: 0,
            max_bytes: 0,
            zero_len_tcp_opt: 0,
            zero_win_probes: 0,
            keep_alive_probes: 0,
            proxy_mode_flows: 0,
            proxy_cutover_ooo_drops: 0,
            full_retransmits: 0,
            flush_on_asymmetric_flow: 0,
            asymmetric_flows: 0,
            max_bytes_exceeded_hole: 0,
            max_segs_exceeded_hole: 0,
            ooo_3whs_late_synack: 0,
            forced_trims_skipped: 0,
        })
    };
}

/// h:141 / tcp_module.cc:455 `PegCount* get_counts()` face — the flatten fold
/// over the thread-local seat (the udp_module.rs:272-:274 get_counts precedent).
pub fn tcp_get_counts() -> [PegCount; 84] {
    TCP_STATS.with(|c| c.borrow().flatten())
}

/// ground: tcp_session.h:129-:130 `tcpStats.stale_packets++` — the stale-packet
/// peg increment seat (the count_stale_packet lever's ONE-HOME increment face).
pub fn tcp_count_stale_packet() {
    TCP_STATS.with(|c| c.borrow_mut().count_stale_packet());
}

/// The stale_packets peg read face (the ground `tcpStats.stale_packets` read).
pub fn tcp_stale_packets() -> PegCount {
    TCP_STATS.with(|c| c.borrow().stale_packets)
}

/// ground: tcp_session.cc:136-140 `TcpSession::setup` stats legs — the
/// `is_restart` branch over `tcpStats.created` / `SESSION_STATS_ADD` /
/// `tcpStats.setups`. `SESSION_STATS_ADD` is ground session.h:118-124:
/// ```text
/// #define SESSION_STATS_ADD(stats) \
///     { \
///         (stats).sessions++; \
///         (stats).created++; \
///         if ( (stats).max < (stats).sessions ) \
///             (stats).max = (stats).sessions; \
///     }
/// ```
pub fn tcp_setup_stats(is_restart: bool) {
    TCP_STATS.with(|c| {
        let mut s = c.borrow_mut();
        if is_restart {
            // ground cc:137 `tcpStats.created++;`
            s.created += 1;
        } else {
            // ground cc:139 `SESSION_STATS_ADD(tcpStats)`
            s.sessions += 1;
            s.created += 1;
            if s.max < s.sessions {
                s.max = s.sessions;
            }
        }
        // ground cc:140 `tcpStats.setups++;`
        s.setups += 1;
    });
}

/// ground: `tcpStats.forced_trims_skipped++` (tcp_normalizer.cc:240).
pub fn tcp_bump_forced_trims_skipped() {
    TCP_STATS.with(|c| c.borrow_mut().forced_trims_skipped += 1);
}

/// ground: `tcpStats.discards++` (tcp_normalizer.cc:191).
pub fn tcp_bump_discards() {
    TCP_STATS.with(|c| c.borrow_mut().discards += 1);
}

/// ground: `tcpStats.discards_skipped++` (tcp_normalizer.cc:196).
pub fn tcp_bump_discards_skipped() {
    TCP_STATS.with(|c| c.borrow_mut().discards_skipped += 1);
}

/// ground: `tcpStats.invalid_seq_left++` (tcp_normalizer.cc:45).
pub fn tcp_bump_invalid_seq_left() {
    TCP_STATS.with(|c| c.borrow_mut().invalid_seq_left += 1);
}

/// ground: `tcpStats.invalid_seq_right++` (tcp_normalizer.cc:50).
pub fn tcp_bump_invalid_seq_right() {
    TCP_STATS.with(|c| c.borrow_mut().invalid_seq_right += 1);
}

// ground: `extern THREAD_LOCAL bool stream_tcp_trace_enabled;`
// (tcp_module.h:142, defined tcp_module.cc). The trace gate the normalizer
// bodies read before emitting trace_logf (tcp_normalizer.cc:154-156).
thread_local! {
    static STREAM_TCP_TRACE_ENABLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// ground: read face of `stream_tcp_trace_enabled`.
pub fn stream_tcp_trace_enabled() -> bool {
    STREAM_TCP_TRACE_ENABLED.with(|c| c.get())
}

/// Test-seam setter (ground has no setter; the module config writes the C
/// thread-local directly).
#[doc(hidden)]
pub fn __set_stream_tcp_trace_enabled_for_test(v: bool) {
    STREAM_TCP_TRACE_ENABLED.with(|c| c.set(v));
}
