// tcp_segment_descriptor - ported from stream/tcp/tcp_segment_descriptor.h (214 L)
// Original: 214 lines, md5: 914e65218a54a8beabaf27c2b87e4be1 @ fe29cbe7403a
//
// SegmentDescriptor - TCP segment descriptor (ground: TcpSegmentDescriptor).
//
// Deviations (documented):
// - ground uses TcpStreamTracker* talker/listener; Rust uses raw pointers.
// - ground EventLogger is a class; Rust uses a function pointer or trait.

use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;
use crate::protocols::tcp::TCPHdr;
use crate::stream::tcp::tcp_event_logger::EventLogger;

/// SESSION_EVENT_SYN_RX - ground: rules.h:39 `#define SESSION_EVENT_SYN_RX 1`
pub const SESSION_EVENT_SYN_RX: u32 = 1;

/// SegmentDescriptor - ground: stream/tcp/tcp_segment_descriptor.h:38-213 (class TcpSegmentDescriptor)
///
/// The primary data structure for TCP stream processing. Encapsulates a TCP
/// segment's sequence/ack/window state, packet metadata, and stream tracker
/// pointers (talker/listener).
pub struct SegmentDescriptor {
    /// ground: snort::Flow* const flow (tcp_segment_descriptor.h:194)
    pub flow: *mut Flow,

    /// ground: snort::Packet* const pkt (tcp_segment_descriptor.h:195)
    pub pkt: *mut Packet,

    /// ground: const snort::tcp::TCPHdr* const tcph (tcp_segment_descriptor.h:196)
    pub tcph: *const TCPHdr,

    /// ground: TcpStreamTracker* talker = nullptr (tcp_segment_descriptor.h:197)
    pub talker: *mut u8,  // placeholder: TcpStreamTracker not yet ported

    /// ground: TcpStreamTracker* listener = nullptr (tcp_segment_descriptor.h:198)
    pub listener: *mut u8,  // placeholder: TcpStreamTracker not yet ported

    /// ground: const uint64_t packet_number (tcp_segment_descriptor.h:200)
    pub packet_number: u64,

    /// ground: uint32_t seq (tcp_segment_descriptor.h:201)
    pub seq: u32,

    /// ground: uint32_t ack (tcp_segment_descriptor.h:202)
    pub ack: u32,

    /// ground: uint32_t wnd (tcp_segment_descriptor.h:203)
    pub wnd: u32,

    /// ground: uint32_t end_seq (tcp_segment_descriptor.h:204)
    pub end_seq: u32,

    /// ground: uint32_t timestamp_option (tcp_segment_descriptor.h:205)
    pub timestamp_option: u32,

    /// ground: uint16_t src_port (tcp_segment_descriptor.h:206)
    pub src_port: u16,

    /// ground: uint16_t dst_port (tcp_segment_descriptor.h:207)
    pub dst_port: u16,

    /// ground: uint32_t packet_timestamp (tcp_segment_descriptor.h:208)
    pub packet_timestamp: u32,

    /// ground: bool packet_from_client (tcp_segment_descriptor.h:209)
    pub packet_from_client: bool,

    /// ground: bool packet_inorder = false (tcp_segment_descriptor.h:210)
    pub packet_inorder: bool,

    /// ground: bool meta_ack_packet = false (tcp_segment_descriptor.h:211)
    pub meta_ack_packet: bool,
}

impl SegmentDescriptor {
    /// ground: TcpSegmentDescriptor(Flow* f, Packet* p, TcpEventLogger& tel) (tcp_segment_descriptor.cc:42-63)
    ///
    /// Constructs a segment descriptor from a Flow, Packet, and TcpEventLogger.
    /// Extracts seq/ack/wnd from the TCP header, sets end_seq, and logs
    /// SESSION_EVENT_SYN_RX if the packet is a SYN (without ACK).
    pub unsafe fn new(f: *mut Flow, p: *mut Packet, _tel: &mut EventLogger) -> Self {
        let flow = f;
        let pkt = p;
        let tcph = unsafe { (*pkt).ptrs.tcph };

        // ground: packet_number(p->context->packet_number) (tcp_segment_descriptor.cc:44)
        let packet_number = unsafe { (*pkt).context.read().packet_number };

        // ground: seq(tcph->seq()), ack(tcph->ack()), wnd(tcph->win()) (:45-47)
        let seq = unsafe { (*tcph).seq() };
        let ack = unsafe { (*tcph).ack() };
        // ground: wnd(tcph->win()) — win() returns u16; ground wnd is uint32_t (:203)
        let wnd = unsafe { (*tcph).win() as u32 };

        // ground: end_seq(seq + (uint32_t)pkt->dsize) (:48)
        let end_seq = seq + unsafe { (*pkt).dsize } as u32;

        // ground: src_port(tcph->src_port()), dst_port(tcph->dst_port()) (:50-51)
        let src_port = unsafe { (*tcph).src_port() };
        let dst_port = unsafe { (*tcph).dst_port() };

        // ground: packet_timestamp = p->pkth->ts.tv_sec (:53)
        let packet_timestamp = if unsafe { (*pkt).pkth.is_null() } {
            0
        } else {
            (unsafe { (*(*pkt).pkth).ts_sec }) as u32
        };

        // ground: packet_from_client = p->is_from_client() (:54)
        let packet_from_client = unsafe { (*pkt).is_from_client() };

        let mut sd = Self {
            flow,
            pkt,
            tcph,
            talker: std::ptr::null_mut(),
            listener: std::ptr::null_mut(),
            packet_number,
            seq,
            ack,
            wnd,
            end_seq,
            timestamp_option: 0,
            src_port,
            dst_port,
            packet_timestamp,
            packet_from_client,
            packet_inorder: false,
            meta_ack_packet: false,
        };

        // ground: if ( tcph->is_syn() ) { end_seq++; if ( !tcph->is_ack() ) tel.log_internal_event(...) } (:57-62)
        if unsafe { (*tcph).is_syn() } {
            sd.end_seq += 1;
            if !unsafe { (*tcph).is_ack() } {
                // ground: tel.log_internal_event(SESSION_EVENT_SYN_RX, *flow);
                // DEVIATION: EventLogger::log_internal_event not yet ported; no-op.
            }
        }

        sd
    }

    /// ground: get_flow() const { return flow; } (tcp_segment_descriptor.h:66)
    pub fn get_flow(&self) -> *mut Flow {
        self.flow
    }

    /// ground: get_pkt() const { return pkt; } (tcp_segment_descriptor.h:69)
    pub fn get_pkt(&self) -> *mut Packet {
        self.pkt
    }

    /// ground: get_tcph() const { return tcph; } (tcp_segment_descriptor.h:72)
    pub fn get_tcph(&self) -> *const TCPHdr {
        self.tcph
    }

    /// ground: get_seq() const { return seq; } (tcp_segment_descriptor.h:81)
    pub fn get_seq(&self) -> u32 {
        self.seq
    }

    /// ground: get_ack() const { return ack; } (tcp_segment_descriptor.h:87)
    pub fn get_ack(&self) -> u32 {
        self.ack
    }

    /// ground: get_end_seq() const { return end_seq; } (tcp_segment_descriptor.h:93)
    pub fn get_end_seq(&self) -> u32 {
        self.end_seq
    }

    /// ground: get_timestamp() const { return timestamp_option; } (tcp_segment_descriptor.h:99)
    pub fn get_timestamp(&self) -> u32 {
        self.timestamp_option
    }

    /// ground: get_wnd() const { return wnd; } (tcp_segment_descriptor.h:107)
    pub fn get_wnd(&self) -> u32 {
        self.wnd
    }

    /// ground: get_dst_port() const { return dst_port; } (tcp_segment_descriptor.h:110)
    pub fn get_dst_port(&self) -> u16 {
        self.dst_port
    }

    /// ground: get_src_port() const { return src_port; } (tcp_segment_descriptor.h:113)
    pub fn get_src_port(&self) -> u16 {
        self.src_port
    }

    /// ground: get_len() const { return pkt->dsize; } (tcp_segment_descriptor.h:119)
    pub fn get_len(&self) -> u16 {
        unsafe { (*self.pkt).dsize }
    }

    /// ground: is_data_segment() const { return pkt->dsize > 0; } (tcp_segment_descriptor.h:125)
    pub fn is_data_segment(&self) -> bool {
        unsafe { (*self.pkt).dsize > 0 }
    }

    /// ground: is_packet_from_client() const { return packet_from_client; } (tcp_segment_descriptor.h:128)
    pub fn is_packet_from_client(&self) -> bool {
        self.packet_from_client
    }

    /// ground: is_packet_from_server() const { return !packet_from_client; } (tcp_segment_descriptor.h:131)
    pub fn is_packet_from_server(&self) -> bool {
        !self.packet_from_client
    }

    /// ground: get_packet_timestamp() const { return packet_timestamp; } (tcp_segment_descriptor.h:140)
    pub fn get_packet_timestamp(&self) -> u32 {
        self.packet_timestamp
    }

    /// ground: is_meta_ack_packet() const { return meta_ack_packet; } (tcp_segment_descriptor.h:149)
    pub fn is_meta_ack_packet(&self) -> bool {
        self.meta_ack_packet
    }

    /// ground: get_packet_number() const { return packet_number; } (tcp_segment_descriptor.h:152)
    pub fn get_packet_number(&self) -> u64 {
        self.packet_number
    }

    /// ground: is_packet_inorder() const { return packet_inorder; } (tcp_segment_descriptor.h:183)
    pub fn is_packet_inorder(&self) -> bool {
        self.packet_inorder
    }

    /// ground: void set_seq(uint32_t seq_num) { seq = seq_num; } (tcp_segment_descriptor.h:75)
    pub fn set_seq(&mut self, seq_num: u32) {
        self.seq = seq_num;
    }

    /// ground: void update_seq(int32_t offset) { seq += offset; } (tcp_segment_descriptor.h:78)
    pub fn update_seq(&mut self, offset: i32) {
        self.seq = (self.seq as i32 + offset) as u32;
    }

    /// ground: void set_ack(uint32_t ack_num) { ack = ack_num; } (tcp_segment_descriptor.h:90)
    pub fn set_ack(&mut self, ack_num: u32) {
        self.ack = ack_num;
    }

    /// ground: void set_end_seq(uint32_t seq_num) { end_seq = seq_num; } (tcp_segment_descriptor.h:96)
    pub fn set_end_seq(&mut self, seq_num: u32) {
        self.end_seq = seq_num;
    }

    /// ground: void set_timestamp(uint32_t timestamp) { timestamp_option = timestamp; } (tcp_segment_descriptor.h:102)
    pub fn set_timestamp(&mut self, timestamp: u32) {
        self.timestamp_option = timestamp;
    }

    /// ground: void scale_wnd(uint16_t wscale) { wnd <<= wscale; } (tcp_segment_descriptor.h:105)
    pub fn scale_wnd(&mut self, wscale: u16) {
        self.wnd <<= wscale;
    }

    /// ground: void set_packet_inorder(bool inorder) { packet_inorder = inorder; } (tcp_segment_descriptor.h:186)
    pub fn set_packet_inorder(&mut self, inorder: bool) {
        self.packet_inorder = inorder;
    }
}