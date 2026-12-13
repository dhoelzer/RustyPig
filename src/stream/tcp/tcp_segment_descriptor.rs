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

/// ground: tcp_segment_descriptor.cc:39 `static THREAD_LOCAL Packet* ma_pseudo_packet;`
/// The meta-ack pseudo-packet, allocated once per thread by setup() (cc:116-119).
static mut MA_PSEUDO_PACKET: *mut Packet = std::ptr::null_mut();

/// ground: tcp_segment_descriptor.cc:40 `static THREAD_LOCAL tcp::TCPHdr ma_pseudo_tcph;`
/// The meta-ack pseudo TCP header, filled in by the meta-ack ctor (cc:70-79).
static mut MA_PSEUDO_TCPH: TCPHdr = TCPHdr {
    th_sport: 0,
    th_dport: 0,
    th_seq: 0,
    th_ack: 0,
    th_offx2: 0,
    th_flags: 0,
    th_win: 0,
    th_sum: 0,
    th_urp: 0,
};

/// ground: tcp_segment_descriptor.cc:116-119 `void TcpSegmentDescriptor::setup() { ma_pseudo_packet = new Packet(false); }`
/// Allocates the per-thread meta-ack pseudo-packet. MUST be called once before
/// the meta-ack ctor runs (ground calls it from the stream setup path).
/// DEVIATION: ground `new Packet(false)` (stateless flag); Rust Packet::new takes
/// (data, linktype) — we build an empty stateless packet and set PKT_STATELESS.
pub unsafe fn setup() {
    let mut p = Box::new(Packet::new(Vec::new(), 0));
    p.packet_flags |= crate::protocols::packet::PKT_STATELESS;
    // SAFETY: static mut write; single-threaded stream setup (ground: thread_local).
    unsafe { std::ptr::addr_of_mut!(MA_PSEUDO_PACKET).write(Box::into_raw(p)) };
}

/// ground: `void TcpSegmentDescriptor::clear()` (tcp_segment_descriptor.cc:122-125)
/// Body: `delete ma_pseudo_packet; ma_pseudo_packet = nullptr;` (cc:123-124)
/// Frees the meta-ack pseudo-packet allocated by setup(). Idempotent: nulling
/// the static means a second clear() is a no-op, matching ground.
pub unsafe fn clear() {
    // SAFETY: static mut read/write; single-threaded stream teardown (ground: thread_local).
    let cur = unsafe { std::ptr::addr_of!(MA_PSEUDO_PACKET).read() };
    if !cur.is_null() {
        // SAFETY: cur was allocated by setup() via Box::into_raw.
        drop(unsafe { Box::from_raw(cur) });
    }
    unsafe { std::ptr::addr_of_mut!(MA_PSEUDO_PACKET).write(std::ptr::null_mut()) };
}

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
    pub talker: *mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker,

    /// ground: TcpStreamTracker* listener = nullptr (tcp_segment_descriptor.h:198)
    pub listener: *mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker,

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
    pub unsafe fn new(f: *mut Flow, p: *mut Packet, tel: &mut EventLogger) -> Self {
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
                // ground: tel.log_internal_event(SESSION_EVENT_SYN_RX, *flow); (:61)
                // SESSION_EVENT_SYN_RX = 1 (rules.h:39)
                if !flow.is_null() {
                    tel.log_internal_event(SESSION_EVENT_SYN_RX, unsafe { &*flow });
                }
            }
        }

        sd
    }

    /// ground: TcpSegmentDescriptor(Flow* f, Packet* p, uint32_t meta_ack, uint16_t window)
    ///         meta-ack overload (tcp_segment_descriptor.cc:65-114)
    ///
    /// Builds a segment descriptor for a meta-ACK pseudo-packet: a packet
    /// synthesized from the incoming Packet's ptrs and the supplied meta-ack
    /// number + window, used by the stream subsystem to generate
    /// acknowledgment-only packets. Depends on setup() having allocated
    /// MA_PSEUDO_PACKET for this thread.
    pub unsafe fn new_meta_ack(f: *mut Flow, p: *mut Packet, meta_ack: u32, window: u16) -> Self {
        let flow = f;
        let p_orig = p;
        let real_tcph = unsafe { (*p_orig).ptrs.tcph };

        // ground: pkt(ma_pseudo_packet), tcph(&ma_pseudo_tcph) (cc:67)
        let ma_pkt = unsafe { std::ptr::addr_of!(MA_PSEUDO_PACKET).read() };

        // ---- init ma_pseudo_tcph (cc:70-81) ----
        // ground: ma_pseudo_tcph.th_dport = p->ptrs.tcph->raw_src_port(); (cc:71)
        let tcp = unsafe { &mut *std::ptr::addr_of_mut!(MA_PSEUDO_TCPH) };
        tcp.th_dport = unsafe { (*real_tcph).raw_src_port() };
        // ground: ma_pseudo_tcph.th_sport = p->ptrs.tcph->raw_dst_port(); (cc:72)
        tcp.th_sport = unsafe { (*real_tcph).raw_dst_port() };
        // ground: ma_pseudo_tcph.th_seq = p->ptrs.tcph->raw_ack(); (cc:73)
        tcp.th_seq = unsafe { (*real_tcph).raw_ack() };
        // ground: ma_pseudo_tcph.th_ack = meta_ack; (cc:74)
        tcp.th_ack = meta_ack;
        // ground: ma_pseudo_tcph.th_offx2 = 0; (cc:75)
        tcp.th_offx2 = 0;
        // ground: ma_pseudo_tcph.th_flags = TH_ACK; (cc:76)
        tcp.th_flags = crate::protocols::tcp::tcp_flags::ACK;
        // ground: ma_pseudo_tcph.th_win = window; (cc:77)
        tcp.th_win = window;
        // ground: ma_pseudo_tcph.th_sum = 0; (cc:78)
        tcp.th_sum = 0;
        // ground: ma_pseudo_tcph.th_urp = 0; (cc:79)
        tcp.th_urp = 0;

        // ---- init meta-ack Packet fields (cc:82-105) ----
        // ground: pkt->pkth = p->pkth; (cc:83)
        unsafe { (*ma_pkt).pkth = (*p_orig).pkth };
        // ground: pkt->ptrs = p->ptrs; (cc:84)
        unsafe { (*ma_pkt).ptrs = (*p_orig).ptrs.clone() };
        // ground: pkt->ptrs.ip_api.set(*p->ptrs.ip_api.get_dst(), *p->ptrs.ip_api.get_src()); (cc:85)
        // DEVIATION: swap dst->src (meta-ack reverses direction). get_dst/get_src return
        // Option<&SfIp>; if unset, leave ip_api as copied.
        unsafe {
            let dst = (*p_orig).ptrs.ip_api.get_dst().copied();
            let src = (*p_orig).ptrs.ip_api.get_src().copied();
            if let (Some(d), Some(s)) = (dst, src) {
                (*ma_pkt).ptrs.ip_api.set_addresses(&d, &s);
            }
        }
        // ground: pkt->ptrs.dp = p->ptrs.sp; (cc:86)
        // ground: pkt->ptrs.sp = p->ptrs.dp; (cc:87)
        unsafe {
            let sp = (*p_orig).ptrs.sp;
            let dp = (*p_orig).ptrs.dp;
            (*ma_pkt).ptrs.dp = sp;
            (*ma_pkt).ptrs.sp = dp;
        }
        // ground: pkt->active = p->active_inst; (cc:88)
        unsafe { (*ma_pkt).active = (*p_orig).active_inst };
        // ground: pkt->action = &p->action_inst; (cc:89)
        // DEVIATION: Rust Packet::action is *mut *mut ActiveAction (a pointer to the
        // action pointer). Ground assigns &p->action_inst (address of the ActiveAction*
        // member). Take the address of the member via addr_of_mut and cast.
        unsafe {
            let pa: *mut *mut crate::packet_io::active_action::ActiveAction =
                std::ptr::addr_of_mut!((*p_orig).action_inst);
            (*ma_pkt).action = pa;
        }
        // ground: if (p->is_from_client()) pkt->packet_flags = PKT_FROM_SERVER; else pkt->packet_flags = PKT_FROM_CLIENT; (cc:90-97)
        unsafe {
            (*ma_pkt).packet_flags = if (*p_orig).is_from_client() {
                crate::protocols::packet::PKT_FROM_SERVER
            } else {
                crate::protocols::packet::PKT_FROM_CLIENT
            };
        }
        // ground: pkt->flow = p->flow; (cc:98)
        unsafe { (*ma_pkt).flow = (*p_orig).flow };
        // ground: pkt->context = p->context; (cc:99)
        unsafe { (*ma_pkt).context = (*p_orig).context };
        // ground: pkt->dsize = 0; (cc:100)
        unsafe { (*ma_pkt).dsize = 0 };
        // ground: pkt->daq_msg = p->daq_msg; (cc:101)
        unsafe { (*ma_pkt).daq_msg = (*p_orig).daq_msg };
        // ground: pkt->daq_instance = p->daq_instance; (cc:102)
        unsafe { (*ma_pkt).daq_instance = (*p_orig).daq_instance };

        // ---- member init (cc:104-114) ----
        // ground: seq = tcph->seq(); ack = tcph->ack(); wnd = tcph->win(); end_seq = seq; (cc:104-107)
        // Rust 2024: take &raw const to the static mut before calling &self accessors.
        let ma_tcph = unsafe { &*std::ptr::addr_of!(MA_PSEUDO_TCPH) };
        let seq = ma_tcph.seq();
        let ack = ma_tcph.ack();
        let wnd = ma_tcph.win() as u32;
        let end_seq = seq;

        let sd = Self {
            flow,
            pkt: ma_pkt,
            tcph: std::ptr::addr_of!(MA_PSEUDO_TCPH),
            talker: std::ptr::null_mut(),
            listener: std::ptr::null_mut(),
            // ground: packet_number(p->context->packet_number) (cc:68)
            packet_number: unsafe { (*p_orig).context.read().packet_number },
            seq,
            ack,
            wnd,
            end_seq,
            // ground: timestamp_option = 0; (cc:108)
            timestamp_option: 0,
            // ground: src_port = tcph->dst_port(); (cc:109)
            src_port: ma_tcph.dst_port(),
            // ground: dst_port = tcph->src_port(); (cc:110)
            dst_port: ma_tcph.src_port(),
            // ground: packet_timestamp = p->pkth->ts.tv_sec; (cc:111)
            packet_timestamp: if unsafe { (*p_orig).pkth.is_null() } {
                0
            } else {
                (unsafe { (*(*p_orig).pkth).ts_sec }) as u32
            },
            // ground: packet_from_client = !p->is_from_client(); (cc:112)
            packet_from_client: !unsafe { (*p_orig).is_from_client() },
            packet_inorder: false,
            // ground: meta_ack_packet = true; (cc:113)
            meta_ack_packet: true,
        };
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

    /// ground: void set_len(uint16_t seg_len) { pkt->dsize = seg_len; } (tcp_segment_descriptor.h:114-115)
    pub fn set_len(&mut self, seg_len: u16) {
        unsafe {
            (*self.pkt).dsize = seg_len;
        }
    }

    /// ground: void set_packet_flags(uint64_t flags) const { pkt->packet_flags |= flags; }
    /// (tcp_segment_descriptor.h:133-134)
    /// DEVIATION: ground's is `const` (mutates through the Packet*); Rust takes
    /// &mut self because the Packet is behind a raw pointer owned elsewhere.
    pub fn set_packet_flags(&mut self, flags: u64) {
        unsafe {
            (*self.pkt).packet_flags |= flags;
        }
    }

    /// ground: bool are_packet_flags_set(uint64_t flags) const
    /// { return (pkt->packet_flags & flags) == flags; } (tcp_segment_descriptor.h:136-137)
    pub fn are_packet_flags_set(&self, flags: u64) -> bool {
        unsafe { ((*self.pkt).packet_flags & flags) == flags }
    }

    /// ground: void set_packet_inorder(bool inorder) { packet_inorder = inorder; } (tcp_segment_descriptor.h:186)
    pub fn set_packet_inorder(&mut self, inorder: bool) {
        self.packet_inorder = inorder;
    }

    /// ground: `void TcpSegmentDescriptor::set_retransmit_flag()`
    /// (tcp_segment_descriptor.cc:184-192)
    /// Body: stream_log(...); if (!pkt->is_retry()) pkt->packet_flags |=
    /// PKT_RETRANSMIT;
    /// DEVIATION: stream_log() is a no-op in the Rust port (log face un-landed).
    pub fn set_retransmit_flag(&mut self) {
        if self.pkt.is_null() {
            return;
        }
        let pkt = unsafe { &mut *self.pkt };
        if !pkt.is_retry() {
            pkt.packet_flags |= crate::protocols::packet::PKT_RETRANSMIT;
        }
    }

    /// ground: `TcpStreamTracker* get_listener() const { return listener; }`
    /// (tcp_segment_descriptor.h:171-172)
    pub fn get_listener(&self) -> *mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker {
        self.listener
    }

    /// ground: `void set_listener(TcpStreamTracker& tracker) { listener = &tracker; }`
    /// (tcp_segment_descriptor.h:174-175)
    pub unsafe fn set_listener(&mut self, tracker: &mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker) {
        self.listener = tracker;
    }

    /// ground: `TcpStreamTracker* get_talker() const { return talker; }`
    /// (tcp_segment_descriptor.h:177-178)
    pub fn get_talker(&self) -> *mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker {
        self.talker
    }

    /// ground: `void set_talker(TcpStreamTracker& tracker) { talker = &tracker; }`
    /// (tcp_segment_descriptor.h:180-181)
    pub unsafe fn set_talker(&mut self, tracker: &mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker) {
        self.talker = tracker;
    }
}