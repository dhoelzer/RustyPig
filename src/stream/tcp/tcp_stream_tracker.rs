// tcp_stream_tracker - ported from stream/tcp/tcp_stream_tracker.h (417 L)
// Original: 417 lines, md5: 8a5406d76aa01bb0efe4528ef96406e2 @ fe29cbe7403a
//
// TcpStreamTracker - tracks per-direction TCP stream state (mss, wscale,
// tf_flags, flush policy, held packet seq, reassembly segments).
//
// Deviations (documented):
// - ground uses a class with TcpState/TcpEvent/PacketOrder nested enums;
//   the Rust port uses top-level enums with the same names.
// - ground uses std::list<HeldPacket>; the Rust port defers held packets
//   (only held_pkt_seq, which Stream::get_held_pkt_seq reads, is ported).
// - ground uses TcpNormalizerPolicy/TcpReassemblySegments/TcpReassembler
//   members; those are deferred (not needed by Stream integration).
// - TcpAlerts is ported (tcp_alerts.rs) and wired as a member.
// - ground has a private splitter member; the Rust port omits it (Stream
//   manages splitters at the Flow level, not the tracker).

/// TcpStreamTracker::TcpState - ground: tcp_stream_tracker.h:54-71
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpState {
    Listen = 0,
    SynSent = 1,
    SynRecv = 2,
    Established = 3,
    MidStreamSent = 4,
    MidStreamRecv = 5,
    FinWait1 = 6,
    FinWait2 = 7,
    CloseWait = 8,
    Closing = 9,
    LastAck = 10,
    TimeWait = 11,
    Closed = 12,
    StateNone = 13,
    MaxStates = 14,
}

/// TcpStreamTracker::TcpEvent - ground: tcp_stream_tracker.h:73-89
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpEvent {
    SynSentEvent = 0,
    SynAckSentEvent = 1,
    AckSentEvent = 2,
    DataSegSentEvent = 3,
    FinSentEvent = 4,
    RstSentEvent = 5,
    NoFlagsEvent = 6,
    SynRecvEvent = 7,
    SynAckRecvEvent = 8,
    AckRecvEvent = 9,
    DataSegRecvEvent = 10,
    FinRecvEvent = 11,
    RstRecvEvent = 12,
    MaxEvents = 13,
}

/// TcpStreamTracker::PacketOrder - ground: tcp_stream_tracker.h:91
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketOrder {
    OutOfSequence = 0,
    InSequence = 1,
    None = 2,
}

/// FinSeqNumStatus - ground: tcp_stream_tracker.h:48
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FinSeqNumStatus {
    FinNotSeen = 0,
    FinWithSeqSeen = 1,
    FinWithSeqAcked = 2,
}

/// ValidSeqStatus - ground: tcp_stream_tracker.h:49
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ValidSeqStatus {
    Valid = 0,
    LeftInvalid = 1,
    RightInvalid = 2,
}

/// FlushPolicy - ground: tcp_defs.h:142-146 (enum FlushPolicy)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlushPolicy {
    /// ground: STREAM_FLPOLICY_IGNORE (tcp_defs.h:143)
    Ignore = 0,
    /// ground: STREAM_FLPOLICY_ON_ACK (tcp_defs.h:144) - protocol aware flushing (PAF)
    OnAck = 1,
    /// ground: STREAM_FLPOLICY_ON_DATA (tcp_defs.h:145) - protocol aware ips
    OnData = 2,
}

/// TF_ flags - ground: tcp_defs.h:40-48
pub mod tf_flags {
    /// ground: TF_NONE (tcp_defs.h:39)
    pub const TF_NONE: u16 = 0x0000;
    /// ground: TF_WSCALE (tcp_defs.h:40)
    pub const TF_WSCALE: u16 = 0x0001;
    /// ground: TF_TSTAMP (tcp_defs.h:41)
    pub const TF_TSTAMP: u16 = 0x0002;
    /// ground: TF_TSTAMP_ZERO (tcp_defs.h:42)
    pub const TF_TSTAMP_ZERO: u16 = 0x0004;
    /// ground: TF_MSS (tcp_defs.h:43)
    pub const TF_MSS: u16 = 0x0008;
    /// ground: TF_FORCE_FLUSH (tcp_defs.h:44)
    pub const TF_FORCE_FLUSH: u16 = 0x0010;
    /// ground: TF_PKT_MISSED (tcp_defs.h:45) - sticky
    pub const TF_PKT_MISSED: u16 = 0x0020;
    /// ground: TF_MISSING_PKT (tcp_defs.h:46) - used internally
    pub const TF_MISSING_PKT: u16 = 0x0040;
    /// ground: TF_MISSING_PREV_PKT (tcp_defs.h:47) - reset for each reassembled
    pub const TF_MISSING_PREV_PKT: u16 = 0x0080;
    /// ground: TF_RCV_WND_SEEN (tcp_defs.h:48)
    pub const TF_RCV_WND_SEEN: u16 = 0x0100;
}

/// ACTION_NOTHING - ground: tcp_defs.h:33
pub const ACTION_NOTHING: u32 = 0x00000000;

/// ACTION_RST - ground: tcp_defs.h:34
pub const ACTION_RST: u32 = 0x00000001;

/// TcpStreamTracker - ground: stream/tcp/tcp_stream_tracker.h:51-410 (class TcpStreamTracker)
///
/// Per-direction TCP stream state tracker. Ground constructs two instances
/// per TcpSession: client(true) and server(false).
pub struct TcpStreamTracker {
    /// ground: bool client_tracker (tcp_stream_tracker.h:343)
    pub client_tracker: bool,

    /// ground: uint32_t held_pkt_seq = 0 (tcp_stream_tracker.h:341)
    pub held_pkt_seq: u32,

    /// ground: bool midstream_initial_ack_flush = false (tcp_stream_tracker.h:344)
    pub midstream_initial_ack_flush: bool,

    /// ground: TcpState tcp_state (tcp_stream_tracker.h:365, private)
    /// Rust: made pub for Stream integration (ground sets via init_tcp_state)
    pub tcp_state: TcpState,

    /// ground: TcpEvent tcp_event = TCP_MAX_EVENTS (tcp_stream_tracker.h:367, private)
    pub tcp_event: u8,

    /// ground: uint16_t mss = 0 (tcp_stream_tracker.h:377, private)
    pub mss: u16,

    /// ground: uint16_t wscale = 0 (tcp_stream_tracker.h:378, private)
    pub wscale: u16,

    /// ground: uint16_t tf_flags = 0 (tcp_stream_tracker.h:379, private)
    pub tf_flags: u16,

    /// ground: uint8_t tcp_options_len = 0 (tcp_stream_tracker.h:380, private)
    pub tcp_options_len: u8,

    /// ground: FlushPolicy flush_policy = STREAM_FLPOLICY_IGNORE (tcp_stream_tracker.h:381, private)
    pub flush_policy: FlushPolicy,

    /// ground: bool rst_pkt_sent = false (tcp_stream_tracker.h:384, private)
    pub rst_pkt_sent: bool,

    /// ground: uint8_t order = IN_SEQUENCE (tcp_stream_tracker.h:386, private)
    pub order: u8,

    /// ground: uint32_t rcv_nxt = 0 (tcp_stream_tracker.h:388, private)
    pub rcv_nxt: u32,

    /// ground: uint32_t rcv_wnd = 0 (tcp_stream_tracker.h:389, private)
    pub rcv_wnd: u32,

    /// ground: uint32_t snd_una = 0 (tcp_stream_tracker.h:390, private)
    pub snd_una: u32,

    /// ground: uint32_t snd_nxt = 0 (tcp_stream_tracker.h:391, private)
    pub snd_nxt: u32,

    /// ground: uint32_t iss = 0 (tcp_stream_tracker.h:395, private)
    pub iss: u32,

    /// ground: uint32_t irs = 0 (tcp_stream_tracker.h:396, private)
    pub irs: u32,

    /// ground: TcpAlerts tcp_alerts (tcp_stream_tracker.h:352, private)
    pub tcp_alerts: crate::stream::tcp::tcp_alerts::TcpAlerts,

    /// ground: uint64_t bytes_skipped = 0 (tcp_stream_tracker.h:354)
    pub bytes_skipped: u64,
    /// ground: uint64_t bytes_missing = 0 (tcp_stream_tracker.h:355)
    pub bytes_missing: u64,
    /// ground: uint32_t holes_detected = 0 (tcp_stream_tracker.h:356)
    pub holes_detected: u32,
    /// ground: uint32_t r_win_base = 0 (tcp_stream_tracker.h:358)
    pub r_win_base: u32,
    /// ground: uint32_t small_seg_count = 0 (tcp_stream_tracker.h:359)
    pub small_seg_count: u32,
    /// ground: uint32_t ts_last_packet = 0 (tcp_stream_tracker.h:371)
    pub ts_last_packet: u32,
    /// ground: uint32_t ts_last = 0 (tcp_stream_tracker.h:372) - last timestamp (for PAWS)
    pub ts_last: u32,
    /// ground: uint32_t fin_final_seq = 0 (tcp_stream_tracker.h:373)
    pub fin_final_seq: u32,
    /// ground: uint32_t fin_i_seq = 0 (tcp_stream_tracker.h:374)
    pub fin_i_seq: u32,
    /// ground: uint32_t fin_seq_adjust = 0 (tcp_stream_tracker.h:375)
    pub fin_seq_adjust: u32,
    /// ground: uint32_t hole_left_edge = 0 (tcp_stream_tracker.h:387) - first left hole
    pub hole_left_edge: u32,
    /// ground: uint32_t hole_right_edge = 0 (tcp_stream_tracker.h:388)
    pub hole_right_edge: u32,
    /// ground: uint32_t snd_wnd = 0 (tcp_stream_tracker.h:394) - SND.WND
    pub snd_wnd: u32,
    /// ground: uint32_t snd_wl1 = 0 (tcp_stream_tracker.h:395) - SND.WL1
    pub snd_wl1: u32,
    /// ground: uint32_t snd_wl2 = 0 (tcp_stream_tracker.h:396) - SND.WL2
    pub snd_wl2: u32,
    /// ground: uint16_t snd_up = 0 (tcp_stream_tracker.h:399) - SND.UP
    pub snd_up: u16,
    /// ground: uint16_t rcv_up = 0 (tcp_stream_tracker.h:400) - RCV.UP
    pub rcv_up: u16,
    /// ground: uint32_t service_search_byte_limit = 0 (tcp_stream_tracker.h:402)
    pub service_search_byte_limit: u32,

    /// ground: bool mac_addr_valid = false (tcp_stream_tracker.h:382, private)
    /// Rust: the mac_addr[6] byte seat itself is deferred (no Ethernet leg
    /// ported); the validity flag rides init_tcp_state's reset subset.
    pub mac_addr_valid: bool,

    /// ground: FinSeqNumStatus fin_seq_status = FIN_NOT_SEEN (tcp_stream_tracker.h:360)
    pub fin_seq_status: FinSeqNumStatus,

    /// ground: bool fin_seq_set = false (tcp_stream_tracker.h:383, private)
    /// (ground FIXIT-M: "should be obviated by tcp state")
    pub fin_seq_set: bool,

    /// ground: StreamSplitter* splitter = nullptr (tcp_stream_tracker.h:369, private)
    /// Rust: boxed trait object for stream splitter
    pub splitter: Option<Box<dyn crate::stream::stream_splitter::StreamSplitter>>,
}

impl TcpStreamTracker {
    /// ground: TcpStreamTracker(bool client) : client_tracker(client),
    ///         tcp_state(client ? TCP_STATE_NONE : TCP_LISTEN) { ... }
    ///         (tcp_stream_tracker.cc:72-80)
    pub fn new(client: bool) -> Self {
        Self {
            client_tracker: client,
            held_pkt_seq: 0,
            midstream_initial_ack_flush: false,
            // ground: tcp_state(client ? TCP_STATE_NONE : TCP_LISTEN)
            tcp_state: if client { TcpState::StateNone } else { TcpState::Listen },
            // ground: tcp_event = TCP_MAX_EVENTS
            tcp_event: TcpEvent::MaxEvents as u8,
            mss: 0,
            wscale: 0,
            tf_flags: 0,
            tcp_options_len: 0,
            // ground: flush_policy = STREAM_FLPOLICY_IGNORE
            flush_policy: FlushPolicy::Ignore,
            rst_pkt_sent: false,
            // ground: order = IN_SEQUENCE
            order: PacketOrder::InSequence as u8,
            rcv_nxt: 0,
            rcv_wnd: 0,
            snd_una: 0,
            snd_nxt: 0,
            iss: 0,
            irs: 0,
            bytes_skipped: 0,
            bytes_missing: 0,
            holes_detected: 0,
            r_win_base: 0,
            small_seg_count: 0,
            ts_last_packet: 0,
            ts_last: 0,
            fin_final_seq: 0,
            fin_i_seq: 0,
            fin_seq_adjust: 0,
            hole_left_edge: 0,
            hole_right_edge: 0,
            snd_wnd: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            snd_up: 0,
            rcv_up: 0,
            service_search_byte_limit: 0,
            // ground: mac_addr_valid = false (tcp_stream_tracker.h:382)
            mac_addr_valid: false,
            // ground: fin_seq_status = FIN_NOT_SEEN (tcp_stream_tracker.h:360)
            fin_seq_status: FinSeqNumStatus::FinNotSeen,
            // ground: fin_seq_set = false (tcp_stream_tracker.h:383)
            fin_seq_set: false,
            // ground: TcpAlerts() = default (tcp_alerts.h:40)
            tcp_alerts: crate::stream::tcp::tcp_alerts::TcpAlerts::new(),
            // ground: splitter = nullptr (tcp_stream_tracker.h:369)
            splitter: None,
        }
    }

    /// ground: void TcpStreamTracker::init_tcp_state(TcpSession* s)
    /// (tcp_stream_tracker.cc:280-314)
    ///
    /// Resets the per-direction tracker to its cold posture. The ground body
    /// also touches seats the Rust port has not landed; those legs are
    /// documented as deferred below:
    /// - `session = s` (cc:282): no `TcpSession*` back-pointer seat on the
    ///   Rust tracker (ground h:351); the session owns the trackers by value.
    /// - `held_packet` iterator reset (cc:304-307): ground walks
    ///   `Stream::get_held_packet_queue()` and resets a
    ///   `std::list<HeldPacket>::const_iterator`; the Rust
    ///   `HeldPacketQueue` has no packet list (parser/DAQ layers deferred).
    /// - `update_flush_policy(nullptr)` (cc:310): needs the reassembler
    ///   seat (tcp_stream_tracker.cc:383-450; not ported).
    /// - `seglist.reset()` (cc:312): `TcpReassemblySegments` not ported
    ///   (ground h:348).
    ///
    /// Everything else is the deterministic scalar-reset subset and is
    /// ported verbatim, including the fields the #18b inline legs in
    /// `TcpSession::setup` did not cover (snd_wnd, r_win_base, ts_last,
    /// ts_last_packet, small_seg_count, fin_i_seq, fin_final_seq,
    /// service_search_byte_limit, mac_addr_valid, fin_seq_status,
    /// fin_seq_set).
    pub fn init_tcp_state(&mut self) {
        // ground cc:283-284: tcp_state = client_tracker ? TCP_STATE_NONE : TCP_LISTEN
        self.tcp_state = if self.client_tracker {
            TcpState::StateNone
        } else {
            TcpState::Listen
        };

        // ground cc:286: snd_una = snd_nxt = 0;
        self.snd_una = 0;
        self.snd_nxt = 0;
        // ground cc:287: rcv_wnd = 0;
        self.rcv_wnd = 0;
        // ground cc:288: snd_wnd = 0;
        self.snd_wnd = 0;
        // ground cc:289: rcv_nxt = r_win_base = iss = irs = 0;
        self.rcv_nxt = 0;
        self.r_win_base = 0;
        self.iss = 0;
        self.irs = 0;
        // ground cc:290: ts_last = ts_last_packet = 0;
        self.ts_last = 0;
        self.ts_last_packet = 0;
        // ground cc:291: small_seg_count = 0;
        self.small_seg_count = 0;
        // ground cc:292: wscale = 0;
        self.wscale = 0;
        // ground cc:293: mss = 0;
        self.mss = 0;
        // ground cc:294: tf_flags = 0;
        self.tf_flags = 0;
        // ground cc:295: mac_addr_valid = false;
        self.mac_addr_valid = false;
        // ground cc:296: fin_i_seq = 0;
        self.fin_i_seq = 0;
        // ground cc:297: fin_final_seq = 0;
        self.fin_final_seq = 0;
        // ground cc:298: fin_seq_status = FIN_NOT_SEEN;
        self.fin_seq_status = FinSeqNumStatus::FinNotSeen;
        // ground cc:299: fin_seq_set = false;
        self.fin_seq_set = false;
        // ground cc:300: rst_pkt_sent = false;
        self.rst_pkt_sent = false;
        // ground cc:301: service_search_byte_limit = 0;
        self.service_search_byte_limit = 0;
        // ground cc:302: order = TcpStreamTracker::IN_SEQUENCE;
        self.order = PacketOrder::InSequence as u8;

        // ground cc:309: flush_policy = STREAM_FLPOLICY_IGNORE;
        self.flush_policy = FlushPolicy::Ignore;
        // cc:310 update_flush_policy(nullptr) deferred (reassembler seat absent)
        // cc:312 seglist.reset() deferred (TcpReassemblySegments not ported)
        // ground cc:313: tcp_alerts.clear();
        self.tcp_alerts.clear();
    }

    /// ground: bool is_client_tracker() const { return client_tracker; }
    /// (tcp_stream_tracker.h:104-106)
    pub fn is_client_tracker(&self) -> bool {
        self.client_tracker
    }

    /// ground: bool is_server_tracker() const { return !client_tracker; }
    /// (tcp_stream_tracker.h:107-109)
    pub fn is_server_tracker(&self) -> bool {
        !self.client_tracker
    }

    /// ground: TcpState get_tcp_state() const { return tcp_state; }
    /// (tcp_stream_tracker.h:110-111)
    pub fn get_tcp_state(&self) -> TcpState {
        self.tcp_state
    }

    /// ground: void set_tcp_state(TcpState state) { tcp_state = state; }
    /// (tcp_stream_tracker.h:113-114)
    pub fn set_tcp_state(&mut self, state: TcpState) {
        self.tcp_state = state;
    }

    /// ground: void update_on_rst_sent() — tcp_stream_tracker.cc:941-945
    /// ```text
    /// void TcpStreamTracker::update_on_rst_sent()
    /// {
    ///     tcp_state = TcpStreamTracker::TCP_CLOSED;
    ///     rst_pkt_sent = true;
    /// }
    /// ```
    pub fn update_on_rst_sent(&mut self) {
        self.tcp_state = TcpState::Closed;
        self.rst_pkt_sent = true;
    }

    /// ground: uint16_t get_tf_flags() const { return tf_flags; }
    /// (tcp_stream_tracker.h:246-247)
    pub fn get_tf_flags(&self) -> u16 {
        self.tf_flags
    }

    /// ground: void set_tf_flags(uint16_t flags) { this->tf_flags |= flags; }
    /// (tcp_stream_tracker.h:249-251)
    pub fn set_tf_flags(&mut self, flags: u16) {
        self.tf_flags |= flags;
    }

    /// ground: void clear_tf_flags(uint16_t flags) { this->tf_flags &= ~flags; }
    /// (tcp_stream_tracker.h:253-255)
    pub fn clear_tf_flags(&mut self, flags: u16) {
        self.tf_flags &= !flags;
    }

    /// ground: uint16_t get_mss() const { return mss; }
    /// (tcp_stream_tracker.h:262-263)
    pub fn get_mss(&self) -> u16 {
        self.mss
    }

    /// ground: void set_mss(uint16_t value) { mss = value; }
    /// (tcp_stream_tracker.h:266-267)
    pub fn set_mss(&mut self, value: u16) {
        self.mss = value;
    }

    /// ground: uint8_t get_tcp_options_len() const { return tcp_options_len; }
    /// (tcp_stream_tracker.h:269-270)
    pub fn get_tcp_options_len(&self) -> u8 {
        self.tcp_options_len
    }

    /// ground: void set_tcp_options_len(uint8_t length) { tcp_options_len = length; }
    /// (tcp_stream_tracker.h:272-273)
    pub fn set_tcp_options_len(&mut self, length: u8) {
        self.tcp_options_len = length;
    }

    /// ground: FlushPolicy get_flush_policy() const { return flush_policy; }
    /// (tcp_stream_tracker.h:282-283)
    pub fn get_flush_policy(&self) -> FlushPolicy {
        self.flush_policy
    }

    /// ground: void set_flush_policy(FlushPolicy policy);
    /// (tcp_stream_tracker.h:281) - Rust: inline (ground has a .cc body)
    pub fn set_flush_policy(&mut self, policy: FlushPolicy) {
        self.flush_policy = policy;
    }

    /// ground: uint16_t get_wscale() const { return wscale; }
    /// (tcp_stream_tracker.h:255-256)
    pub fn get_wscale(&self) -> u16 {
        self.wscale
    }

    /// ground: void set_wscale(uint16_t value) { wscale = value; }
    /// (tcp_stream_tracker.h:259-260)
    pub fn set_wscale(&mut self, value: u16) {
        self.wscale = value;
    }

    /// ground: bool is_rst_pkt_sent() const { return rst_pkt_sent; }
    /// (tcp_stream_tracker.h:278-279)
    pub fn is_rst_pkt_sent(&self) -> bool {
        self.rst_pkt_sent
    }

    /// ground: uint32_t get_rcv_nxt() const { return rcv_nxt; }
    /// (tcp_stream_tracker.h:124-125)
    pub fn get_rcv_nxt(&self) -> u32 {
        self.rcv_nxt
    }

    /// ground: void set_rcv_nxt(uint32_t value) { rcv_nxt = value; }
    /// (tcp_stream_tracker.h:127-128)
    pub fn set_rcv_nxt(&mut self, value: u32) {
        self.rcv_nxt = value;
    }

    /// ground: uint32_t get_rcv_wnd() const { return rcv_wnd; }
    /// (tcp_stream_tracker.h:130-131)
    pub fn get_rcv_wnd(&self) -> u32 {
        self.rcv_wnd
    }

    /// ground: void set_rcv_wnd(uint32_t value) { rcv_wnd = value; tf_flags |=
    /// TF_RCV_WND_SEEN; } (tcp_stream_tracker.h:133-137)
    pub fn set_rcv_wnd(&mut self, value: u32) {
        self.rcv_wnd = value;
        self.tf_flags |= crate::stream::tcp::tcp_stream_tracker::tf_flags::TF_RCV_WND_SEEN;
    }

    /// ground: bool has_rcv_wnd() const { return tf_flags & TF_RCV_WND_SEEN; }
    /// (tcp_stream_tracker.h:139-140)
    pub fn has_rcv_wnd(&self) -> bool {
        self.tf_flags & crate::stream::tcp::tcp_stream_tracker::tf_flags::TF_RCV_WND_SEEN != 0
    }

    /// ground: uint16_t get_rcv_up() const { return rcv_up; }
    /// (tcp_stream_tracker.h:143-144)
    pub fn get_rcv_up(&self) -> u16 {
        self.rcv_up
    }

    /// ground: void set_rcv_up(uint16_t value) { rcv_up = value; }
    /// (tcp_stream_tracker.h:147-148)
    pub fn set_rcv_up(&mut self, value: u16) {
        self.rcv_up = value;
    }

    /// ground: uint32_t get_irs() const { return irs; }
    /// (tcp_stream_tracker.h:150-151)
    pub fn get_irs(&self) -> u32 {
        self.irs
    }

    /// ground: void set_irs(uint32_t value) { irs = value; snd_wl1 = value;
    /// snd_wl2 = 0; } (tcp_stream_tracker.h:153-154)
    pub fn set_irs(&mut self, value: u32) {
        self.irs = value;
        self.snd_wl1 = value;
        self.snd_wl2 = 0;
    }

    /// ground: uint32_t get_snd_una() const { return snd_una; }
    /// (tcp_stream_tracker.h:156-157)
    pub fn get_snd_una(&self) -> u32 {
        self.snd_una
    }

    /// ground: uint32_t get_snd_nxt() const { return snd_nxt; }
    /// (tcp_stream_tracker.h:163-164)
    pub fn get_snd_nxt(&self) -> u32 {
        self.snd_nxt
    }

    /// ground: uint16_t get_snd_up() const { return snd_up; }
    /// (tcp_stream_tracker.h:171-172)
    pub fn get_snd_up(&self) -> u16 {
        self.snd_up
    }

    /// ground: void set_snd_up(uint16_t value) { snd_up = value; }
    /// (tcp_stream_tracker.h:175-176)
    pub fn set_snd_up(&mut self, value: u16) {
        self.snd_up = value;
    }

    /// ground: uint32_t get_snd_wl1() const { return snd_wl1; }
    /// (tcp_stream_tracker.h:179-180)
    pub fn get_snd_wl1(&self) -> u32 {
        self.snd_wl1
    }

    /// ground: void set_snd_wl1(uint32_t value) { snd_wl1 = value; }
    /// (tcp_stream_tracker.h:183-184)
    pub fn set_snd_wl1(&mut self, value: u32) {
        self.snd_wl1 = value;
    }

    /// ground: uint32_t get_snd_wl2() const { return snd_wl2; }
    /// (tcp_stream_tracker.h:187-188)
    pub fn get_snd_wl2(&self) -> u32 {
        self.snd_wl2
    }

    /// ground: void set_snd_wl2(uint32_t value) { snd_wl2 = value; }
    /// (tcp_stream_tracker.h:191-192)
    pub fn set_snd_wl2(&mut self, value: u32) {
        self.snd_wl2 = value;
    }

    /// ground: uint32_t get_snd_wnd() const { return snd_wnd; }
    /// (tcp_stream_tracker.h:195-196)
    pub fn get_snd_wnd(&self) -> u32 {
        self.snd_wnd
    }

    /// ground: void set_snd_wnd(uint32_t value) { snd_wnd = value; }
    /// (tcp_stream_tracker.h:198-199)
    pub fn set_snd_wnd(&mut self, value: u32) {
        self.snd_wnd = value;
    }

    /// ground: uint32_t get_iss() const { return iss; }
    /// (tcp_stream_tracker.h:201-202)
    pub fn get_iss(&self) -> u32 {
        self.iss
    }

    /// ground: void set_iss(uint32_t value) { iss = value; }
    /// (tcp_stream_tracker.h:204-205)
    pub fn set_iss(&mut self, value: u32) {
        self.iss = value;
    }

    /// ground: uint32_t get_fin_final_seq() const { return fin_final_seq +
    /// fin_seq_adjust; } (tcp_stream_tracker.h:207-208)
    pub fn get_fin_final_seq(&self) -> u32 {
        self.fin_final_seq.wrapping_add(self.fin_seq_adjust)
    }

    /// ground: uint32_t get_fin_i_seq() const { return fin_i_seq; }
    /// (tcp_stream_tracker.h:213-214)
    pub fn get_fin_i_seq(&self) -> u32 {
        self.fin_i_seq
    }

    /// ground: uint32_t get_ts_last_packet() const { return ts_last_packet; }
    /// (tcp_stream_tracker.h:222-223)
    pub fn get_ts_last_packet(&self) -> u32 {
        self.ts_last_packet
    }

    /// ground: void set_ts_last_packet(uint32_t timestamp) { ts_last_packet =
    /// timestamp; } (tcp_stream_tracker.h:225-226)
    pub fn set_ts_last_packet(&mut self, timestamp: u32) {
        self.ts_last_packet = timestamp;
    }

    /// ground: uint32_t get_ts_last() const { return ts_last; }
    /// (tcp_stream_tracker.h:240-241)
    pub fn get_ts_last(&self) -> u32 {
        self.ts_last
    }

    /// ground: void set_ts_last(uint32_t timestamp) { ts_last = timestamp; }
    /// (tcp_stream_tracker.h:243-244)
    pub fn set_ts_last(&mut self, timestamp: u32) {
        self.ts_last = timestamp;
    }

    /// ground: void set_order(uint8_t packet_order) { order = packet_order; }
    /// (tcp_stream_tracker.h:285-286)
    pub fn set_order(&mut self, packet_order: u8) {
        self.order = packet_order;
    }

    /// ground: uint32_t get_service_search_byte_limit() const { return
    /// service_search_byte_limit; } (tcp_stream_tracker.h:297-298)
    pub fn get_service_search_byte_limit(&self) -> u32 {
        self.service_search_byte_limit
    }

    /// ground: uint32_t perform_partial_flush();
    /// (tcp_stream_tracker.h:333, tcp_stream_tracker.cc:1083-1104)
    ///
    /// Rust: STUB - full body requires reassembler (deferred).
    /// Returns 0 (no packets flushed).
    pub fn perform_partial_flush(&mut self) -> u32 {
        // ground: uint32_t flushed = 0;
        // ground: if ( is_holding_packet() ) { ... }
        // Rust: STUB - reassembler not ported
        0
    }

    /// ground: void set_splitter(StreamSplitter* ss);
    /// (tcp_stream_tracker.h:289, tcp_stream_tracker.cc:427-451)
    ///
    /// ground: if ( splitter ) { reassembler->release_splitter(); splitter->go_away(); }
    /// ground: splitter = ss;
    /// ground: Flow* flow = session ? session->flow : nullptr;
    /// ground: service_search_byte_limit = ss and flow and flow->searching_for_service() and
    ///         !flow->service and !flow->gadget and ss->is_paf() ? ss->max(flow) : 0;
    /// ground: if ( ss ) {
    /// ground:     if ( normalizer.is_tcp_ips_enabled() ) flush_policy = STREAM_FLPOLICY_ON_DATA;
    /// ground:     else flush_policy = STREAM_FLPOLICY_ON_ACK;
    /// ground: } else flush_policy = STREAM_FLPOLICY_IGNORE;
    /// ground: update_flush_policy(ss);
    ///
    /// DEVIATIONS:
    /// - reassembler->release_splitter() omitted (reassembler not ported)
    /// - flow->searching_for_service(), flow->service, flow->gadget not ported
    /// - normalizer.is_tcp_ips_enabled() not ported
    /// - update_flush_policy(ss) not ported
    pub fn set_splitter(&mut self, ss: Option<Box<dyn crate::stream::stream_splitter::StreamSplitter>>) {
        // ground: if ( splitter ) { reassembler->release_splitter(); splitter->go_away(); }
        if let Some(mut old_splitter) = self.splitter.take() {
            // DEVIATION: reassembler->release_splitter() omitted
            old_splitter.go_away();
        }

        // ground: splitter = ss;
        self.splitter = ss;

        // ground: service_search_byte_limit = ... (simplified: always 0 for now)
        // DEVIATION: flow->searching_for_service() etc. not ported

        // ground: if ( ss ) { ... } else flush_policy = STREAM_FLPOLICY_IGNORE;
        if self.splitter.is_some() {
            // DEVIATION: normalizer.is_tcp_ips_enabled() not ported; defaulting to ON_ACK
            self.flush_policy = FlushPolicy::OnAck;
        } else {
            self.flush_policy = FlushPolicy::Ignore;
        }

        // DEVIATION: update_flush_policy(ss) not ported
    }

    /// ground: StreamSplitter* get_splitter();
    /// (tcp_stream_tracker.h:294-295)
    pub fn get_splitter(&self) -> Option<&dyn crate::stream::stream_splitter::StreamSplitter> {
        self.splitter.as_ref().map(|b| b.as_ref())
    }
}

impl Default for TcpStreamTracker {
    fn default() -> Self {
        Self::new(true)
    }
}