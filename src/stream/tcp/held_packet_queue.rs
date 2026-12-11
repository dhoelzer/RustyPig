// held_packet_queue - ported from stream/tcp/held_packet_queue.h (117 L)
// Original: 117 lines, md5: 2cdaa3a17e97504d66aede8f6bdbd6eb @ fe29cbe7403a
//
// HeldPacketQueue - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// HeldPacketQueue - ground: stream/tcp/held_packet_queue.h:64-102 (class HeldPacketQueue)
///
/// DEV: ground holds a std::list<HeldPacket> queue + DAQ_Msg_h handles.
/// The DAQ handle leg (p->daq_msg) and TcpStreamTracker back-reference are
/// deferred (parser/DAQ layers not ported). The timeout scalar is ported so
/// the Stream lifecycle trio (set/get/delete) is wired.
pub struct HeldPacketQueue {
    /// ground: timeval timeout = {1, 0} (held_packet_queue.h:99, private)
    /// Rust: stored as milliseconds (get_timeout() = tv_sec*1000 + tv_usec/1000)
    pub timeout_ms: u32,
}

impl HeldPacketQueue {
    /// ground: HeldPacketQueue(uint32_t ht) { set_timeout(ht); } (held_packet_queue.h:66-67)
    pub fn new(ht: u32) -> Self {
        Self { timeout_ms: ht }
    }

    /// ground: void set_timeout(uint32_t ms) (held_packet_queue.h:77-80)
    pub fn set_timeout(&mut self, ms: u32) {
        self.timeout_ms = ms;
    }

    /// ground: uint32_t get_timeout() const (held_packet_queue.h:83-85)
    /// { return timeout.tv_sec * 1000 + timeout.tv_usec / 1000; }
    pub fn get_timeout(&self) -> u32 {
        self.timeout_ms
    }
}

impl Default for HeldPacketQueue {
    fn default() -> Self {
        Self::new(1000)
    }
}
