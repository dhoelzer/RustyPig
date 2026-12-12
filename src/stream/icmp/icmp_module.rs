// icmp_module - ported from stream/icmp/icmp_module.h (88 L)
// Original: 88 lines, md5: 8a698b811d0620f1e636243985058694 @ fe29cbe7403a
//
// IcmpModule - module for ICMP stream processing.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.

use crate::framework::counts::PegCount;
use std::cell::RefCell;

/// ground: icmp_module.h:41-:43 `struct IcmpStats { SESSION_STATS; }` — the
/// SESSION_STATS macro (flow/session.h:107-:114) expands into the seven leading
/// PegCount fields (sessions/max/created/released/timeouts/prunes/stale_packets).
/// `Copy` for the flatten fold. Mirrors `UdpStats`/`TcpStats`.
#[derive(Clone, Copy)]
pub struct IcmpStats {
    pub sessions: PegCount,
    pub max: PegCount,
    pub created: PegCount,
    pub released: PegCount,
    pub timeouts: PegCount,
    pub prunes: PegCount,
    pub stale_packets: PegCount,
}

impl IcmpStats {
    /// ground: the SESSION_STATS contiguous PegCount array in field order.
    pub fn flatten(&self) -> [PegCount; 7] {
        [
            self.sessions,
            self.max,
            self.created,
            self.released,
            self.timeouts,
            self.prunes,
            self.stale_packets,
        ]
    }

    /// ground: icmp_session.h:37-:38 `icmpStats.stale_packets++` — the
    /// stale-packet peg increment (the count_stale_packet lever's ONE-HOME
    /// increment face, mirroring `UdpStats::count_stale_packet`).
    pub fn count_stale_packet(&mut self) {
        self.stale_packets += 1;
    }
}

/// ground: icmp_session.h:37-:38 `IcmpSession::count_stale_packet()` ->
/// `icmpStats.stale_packets++`. The stale-packet peg increment seat (the
/// count_stale_packet lever's ONE-HOME increment face, mirroring
/// `udp_count_stale_packet`).
pub fn icmp_count_stale_packet() {
    ICMP_STATS.with(|c| c.borrow_mut().count_stale_packet());
}

/// The stale_packets peg read face (the ground `icmpStats.stale_packets` read).
pub fn icmp_stale_packets() -> PegCount {
    ICMP_STATS.with(|c| c.borrow().stale_packets)
}

// h:30 `extern THREAD_LOCAL struct IcmpStats icmpStats;`. The const-init rides
// the explicit-zeroes literal (the E0015 law — `Default::default()` is NOT const).
thread_local! {
    static ICMP_STATS: std::cell::RefCell<IcmpStats> = const {
        RefCell::new(IcmpStats {
            sessions: 0,
            max: 0,
            created: 0,
            released: 0,
            timeouts: 0,
            prunes: 0,
            stale_packets: 0,
        })
    };
}

/// IcmpModule - ground: stream/icmp/icmp_module.h:30-45 (class IcmpModule)
pub struct IcmpModule {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IcmpModule {
    /// ground: IcmpModule() { } (icmp_module.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for IcmpModule {
    fn default() -> Self {
        Self::new()
    }
}
