// ip_session - ported from stream/ip/ip_session.h (115 L)
// Original: 115 lines, md5: cf996191eefa49b476dd06bd9fa57ab7 @ fe29cbe7403a
//
// IpSession - session for IP stream processing.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.

/// IpSession - ground: stream/ip/ip_session.h:30-45 (class IpSession)
pub struct IpSession {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IpSession {
    /// ground: IpSession() { } (ip_session.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }

    /// ground: ip_session.h:104-:105
    /// `void count_stale_packet() override { ip_stats.stale_packets++; }`
    /// — the stale-packet peg increment. Mirrors `UdpSession::count_stale_packet` /
    /// `IcmpSession::count_stale_packet` / `TcpSession::count_stale_packet`; delegates to
    /// the `ip_module` ONE-HOME seat. Called from `FlowControl::process`'s stale branch
    /// (flow_control.cc:515).
    pub fn count_stale_packet(&mut self) {
        crate::stream::ip::ip_module::ip_count_stale_packet();
    }
}

impl Default for IpSession {
    fn default() -> Self {
        Self::new()
    }
}
