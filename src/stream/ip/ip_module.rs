// ip_module - ported from stream/ip/ip_module.h (136 L)
// Original: 136 lines, md5: b98a37828a2b046eac3e4408c87f156c @ fe29cbe7403a
//
// IpModule - module for IP stream processing.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.

use crate::framework::counts::PegCount;
use std::cell::RefCell;

/// ground: ip_module.h:68-:90 `struct IpStats { SESSION_STATS; ...19 frag PegCounts... }`
/// — the SESSION_STATS macro (flow/session.h:107-:114) expands into the seven leading
/// PegCount fields, then the nineteen IP fragment-tracking PegCounts (total_bytes through
/// fragmented_bytes, ip_module.h:70-:88). `Copy` for the flatten fold. Mirrors
/// `UdpStats`/`TcpStats`/`IcmpStats`.
#[derive(Clone, Copy)]
pub struct IpStats {
    pub sessions: PegCount,
    pub max: PegCount,
    pub created: PegCount,
    pub released: PegCount,
    pub timeouts: PegCount,
    pub prunes: PegCount,
    pub stale_packets: PegCount,
    pub total_bytes: PegCount,
    pub total: PegCount,
    pub current_frags: PegCount,
    pub max_frags: PegCount,
    pub reassembles: PegCount,
    pub discards: PegCount,
    pub frag_timeouts: PegCount,
    pub overlaps: PegCount,
    pub anomalies: PegCount,
    pub alerts: PegCount,
    pub drops: PegCount,
    pub trackers_created: PegCount,
    pub trackers_released: PegCount,
    pub trackers_cleared: PegCount,
    pub trackers_completed: PegCount,
    pub nodes_created: PegCount,
    pub nodes_released: PegCount,
    pub reassembled_bytes: PegCount,
    pub fragmented_bytes: PegCount,
}

impl IpStats {
    /// ground: the contiguous PegCount array in field order (SESSION_STATS head of 7 +
    /// the 19 fragment-tracking PegCounts, ip_module.h:68-:90).
    pub fn flatten(&self) -> [PegCount; 26] {
        [
            self.sessions,
            self.max,
            self.created,
            self.released,
            self.timeouts,
            self.prunes,
            self.stale_packets,
            self.total_bytes,
            self.total,
            self.current_frags,
            self.max_frags,
            self.reassembles,
            self.discards,
            self.frag_timeouts,
            self.overlaps,
            self.anomalies,
            self.alerts,
            self.drops,
            self.trackers_created,
            self.trackers_released,
            self.trackers_cleared,
            self.trackers_completed,
            self.nodes_created,
            self.nodes_released,
            self.reassembled_bytes,
            self.fragmented_bytes,
        ]
    }

    /// ground: ip_session.h:104-:105 `ip_stats.stale_packets++` — the stale-packet peg
    /// increment (the count_stale_packet lever's ONE-HOME increment face, mirroring
    /// `UdpStats::count_stale_packet` / `IcmpStats::count_stale_packet`).
    pub fn count_stale_packet(&mut self) {
        self.stale_packets += 1;
    }
}

/// ground: ip_session.h:28 `extern THREAD_LOCAL IpStats ip_stats;` + ip_session.h:104-:105
/// `IpSession::count_stale_packet()` -> `ip_stats.stale_packets++`. The stale-packet peg
/// increment seat (the count_stale_packet lever's ONE-HOME increment face, mirroring
/// `udp_count_stale_packet`).
pub fn ip_count_stale_packet() {
    IP_STATS.with(|c| c.borrow_mut().count_stale_packet());
}

/// The stale_packets peg read face (the ground `ip_stats.stale_packets` read).
pub fn ip_stale_packets() -> PegCount {
    IP_STATS.with(|c| c.borrow().stale_packets)
}

// ip_session.h:28 `extern THREAD_LOCAL IpStats ip_stats;`. The const-init rides the
// explicit-zeroes literal (the E0015 law — `Default::default()` is NOT const).
thread_local! {
    static IP_STATS: std::cell::RefCell<IpStats> = const {
        RefCell::new(IpStats {
            sessions: 0,
            max: 0,
            created: 0,
            released: 0,
            timeouts: 0,
            prunes: 0,
            stale_packets: 0,
            total_bytes: 0,
            total: 0,
            current_frags: 0,
            max_frags: 0,
            reassembles: 0,
            discards: 0,
            frag_timeouts: 0,
            overlaps: 0,
            anomalies: 0,
            alerts: 0,
            drops: 0,
            trackers_created: 0,
            trackers_released: 0,
            trackers_cleared: 0,
            trackers_completed: 0,
            nodes_created: 0,
            nodes_released: 0,
            reassembled_bytes: 0,
            fragmented_bytes: 0,
        })
    };
}

/// IpModule - ground: stream/ip/ip_module.h:30-45 (class IpModule)
pub struct IpModule {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IpModule {
    /// ground: IpModule() { } (ip_module.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for IpModule {
    fn default() -> Self {
        Self::new()
    }
}
