// icmp_session - ported from stream/icmp/icmp_session.h (48 L)
// Original: 48 lines, md5: 4f717eecda1ac27e7db69efe19844847 @ fe29cbe7403a
//
// IcmpSession - session for ICMP stream processing.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.

/// IcmpSession - ground: stream/icmp/icmp_session.h:30-45 (class IcmpSession)
pub struct IcmpSession {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IcmpSession {
    /// ground: IcmpSession() { } (icmp_session.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }

    /// ground: icmp_session.h:37-:38
    /// `void count_stale_packet() override { icmpStats.stale_packets++; }`
    /// — the stale-packet peg increment. Mirrors `UdpSession::count_stale_packet`
    /// / `TcpSession::count_stale_packet`; delegates to the `icmp_module` ONE-HOME
    /// seat. Called from `FlowControl::process`'s stale branch
    /// (flow_control.cc:515).
    pub fn count_stale_packet(&mut self) {
        crate::stream::icmp::icmp_module::icmp_count_stale_packet();
    }
}

impl Default for IcmpSession {
    fn default() -> Self {
        Self::new()
    }
}
