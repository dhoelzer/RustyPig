// udp_session - ported from stream/udp/udp_session.h (52 L)
// Original: 52 lines, md5: 60df09eaaf8c79101458db43ba18b64c @ fe29cbe7403a
//
// UdpSession - session for UDP stream processing.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.

/// UdpSession - ground: stream/udp/udp_session.h:30-45 (class UdpSession)
pub struct UdpSession {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl UdpSession {
    /// ground: UdpSession() { } (udp_session.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }

    /// ground: udp_session.cc:236-:239 / udp_session.h:39
    /// `void UdpSession::count_stale_packet() override { udpStats.stale_packets++; }`
    /// — the stale-packet peg increment. Mirrors `TcpSession::count_stale_packet`
    /// (tcp_session.h:129-:130); delegates to the `udp_module` ONE-HOME seat.
    /// Called from `FlowControl::process`'s stale branch (flow_control.cc:515).
    pub fn count_stale_packet(&mut self) {
        crate::stream::udp::udp_module::udp_count_stale_packet();
    }
}

impl Default for UdpSession {
    fn default() -> Self {
        Self::new()
    }
}
