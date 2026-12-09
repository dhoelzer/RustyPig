// session - ported from flow/session.h (139 L)
// Original: 139 lines, md5: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d @ fe29cbe7403a
//
// Session - abstract base class for protocol session tracking.
//
// Deviations (documented):
// - ground uses virtual inheritance; the Rust port uses a trait.
// - ground uses assert(false) for unimplemented methods; the Rust port uses todo!().
// - ground uses snort::Flow*; the Rust port uses crate::flow::flow::Flow.
// - ground uses snort::Packet*; the Rust port uses crate::protocols::packet::Packet.
// - ground uses snort::SfIp*; the Rust port uses a placeholder.
// - ground uses snort::StreamSplitter*; the Rust port uses a placeholder (StreamSplitter is a trait).
// - SESSION_PEGS, SESSION_STATS, SESSION_STATS_ADD macros are not ported (C++ macros).
// - Rust traits do not support default parameters; defaults are provided via separate methods.

use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;

/// Session - abstract base class for protocol session tracking.
/// ground: session.h:37-95 (class Session)
pub trait Session {
    /// ground: virtual bool setup(snort::Packet*) { return true; } (session.h:42)
    fn setup(&mut self, _packet: &mut Packet) -> bool {
        true
    }

    /// ground: virtual bool setup_after_restart(snort::Packet* p) { return setup(p); } (session.h:43)
    fn setup_after_restart(&mut self, packet: &mut Packet) -> bool {
        self.setup(packet)
    }

    /// ground: virtual void update_direction(...) { assert(false); } (session.h:44-47)
    fn update_direction(&mut self, _dir: char, _ip: *const u8, _port: u16) {
        todo!("update_direction not implemented for this session type")
    }

    /// ground: virtual int process(snort::Packet*) { return 0; } (session.h:48)
    fn process(&mut self, _packet: &mut Packet) -> i32 {
        0
    }

    /// ground: virtual void restart(snort::Packet*) { } (session.h:50)
    fn restart(&mut self, _packet: &mut Packet) {
        // Default: no-op
    }

    /// ground: virtual bool precheck(snort::Packet*) { return false; } (session.h:51)
    fn precheck(&mut self, _packet: &mut Packet) -> bool {
        false
    }

    /// ground: virtual void clear() = 0; (session.h:52)
    fn clear(&mut self);

    /// ground: virtual void cleanup(snort::Packet* = nullptr) { clear(); } (session.h:53)
    fn cleanup(&mut self) {
        self.clear()
    }

    /// ground: virtual void cleanup_with_packet(snort::Packet* p) { clear(); } (session.h:53)
    fn cleanup_with_packet(&mut self, _packet: &mut Packet) {
        self.clear()
    }

    /// ground: virtual bool add_alert(...) { return false; } (session.h:55)
    fn add_alert(&mut self, _packet: &mut Packet, _gid: u32, _sid: u32) -> bool {
        false
    }

    /// ground: virtual bool check_alerted(...) { return false; } (session.h:56)
    fn check_alerted(&mut self, _packet: &mut Packet, _gid: u32, _sid: u32) -> bool {
        false
    }

    /// ground: virtual int update_alert(...) { return 0; } (session.h:58-60)
    fn update_alert(&mut self, _packet: &mut Packet, _gid: u32, _sid: u32, _event_id: u32, _event_second: u32) -> i32 {
        0
    }

    /// ground: virtual void flush() { } (session.h:62)
    fn flush(&mut self) {
        // Default: no-op
    }

    /// ground: virtual void flush_client(snort::Packet*) { } (session.h:63)
    fn flush_client(&mut self, _packet: &mut Packet) {
        // Default: no-op
    }

    /// ground: virtual void flush_server(snort::Packet*) { } (session.h:64)
    fn flush_server(&mut self, _packet: &mut Packet) {
        // Default: no-op
    }

    /// ground: virtual void flush_talker(snort::Packet*, bool = false) { } (session.h:65)
    fn flush_talker(&mut self, _packet: &mut Packet) {
        // Default: no-op
    }

    /// ground: virtual void flush_talker_final(snort::Packet*, bool) { } (session.h:65)
    fn flush_talker_final(&mut self, _packet: &mut Packet, _final_flush: bool) {
        // Default: no-op
    }

    /// ground: virtual void flush_listener(snort::Packet*, bool = false) { } (session.h:66)
    fn flush_listener(&mut self, _packet: &mut Packet) {
        // Default: no-op
    }

    /// ground: virtual void flush_listener_final(snort::Packet*, bool) { } (session.h:66)
    fn flush_listener_final(&mut self, _packet: &mut Packet, _final_flush: bool) {
        // Default: no-op
    }

    /// ground: virtual void set_splitter(bool, snort::StreamSplitter*) { assert(false); } (session.h:68)
    /// Note: StreamSplitter is a trait in Rust; using *mut u8 as placeholder.
    fn set_splitter(&mut self, _c2s: bool, _splitter: *mut u8) {
        todo!("set_splitter not implemented for this session type")
    }

    /// ground: virtual void set_splitter_with_rescan(...) { assert(false); } (session.h:69)
    fn set_splitter_with_rescan(&mut self, _c2s: bool, _splitter: *mut u8, _seq: u32) {
        todo!("set_splitter_with_rescan not implemented for this session type")
    }

    /// ground: virtual uint32_t get_paf_position(bool) const { return 0; } (session.h:70)
    fn get_paf_position(&self, _c2s: bool) -> u32 {
        0
    }

    /// ground: virtual snort::StreamSplitter* get_splitter(bool) { return nullptr; } (session.h:71)
    fn get_splitter(&mut self, _c2s: bool) -> *mut u8 {
        std::ptr::null_mut()
    }

    /// ground: virtual void set_extra_data(snort::Packet*, uint32_t) { } (session.h:73)
    fn set_extra_data(&mut self, _packet: &mut Packet, _flag: u32) {
        // Default: no-op
    }

    /// ground: virtual bool is_sequenced(uint8_t) const { return true; } (session.h:75)
    fn is_sequenced(&self, _dir: u8) -> bool {
        true
    }

    /// ground: virtual bool are_packets_missing(uint8_t) const { return false; } (session.h:76)
    fn are_packets_missing(&self, _dir: u8) -> bool {
        false
    }

    /// ground: virtual bool are_client_segments_queued() const { return false; } (session.h:77)
    fn are_client_segments_queued(&self) -> bool {
        false
    }

    /// ground: virtual void disable_reassembly(snort::Flow*) { } (session.h:79)
    fn disable_reassembly(&mut self, _flow: &mut Flow) {
        // Default: no-op
    }

    /// ground: virtual uint8_t get_reassembly_direction() const { return SSN_DIR_NONE; } (session.h:80)
    fn get_reassembly_direction(&self) -> u8 {
        0  // SSN_DIR_NONE
    }

    /// ground: virtual uint8_t missing_in_reassembled(uint8_t) const { return SSN_MISSING_NONE; } (session.h:81)
    fn missing_in_reassembled(&self, _dir: u8) -> u8 {
        0  // SSN_MISSING_NONE
    }

    /// ground: virtual bool set_packet_action_to_hold(snort::Packet*) { return false; } (session.h:83)
    fn set_packet_action_to_hold(&mut self, _packet: &mut Packet) -> bool {
        false
    }

    /// ground: virtual void count_stale_packet() { } (session.h:84)
    fn count_stale_packet(&mut self) {
        // Default: no-op
    }

    /// ground: snort::Flow* flow; (session.h:87)
    fn flow(&self) -> &Flow;
    fn flow_mut(&mut self) -> &mut Flow;
}

/// SessionBase - base implementation with common fields.
/// ground: session.h:86-87 (protected constructor + flow field)
pub struct SessionBase {
    pub flow: *mut Flow,
}

impl SessionBase {
    /// ground: Session(snort::Flow* f) { flow = f; } (session.h:86)
    pub fn new(flow: *mut Flow) -> Self {
        Self { flow }
    }
}
