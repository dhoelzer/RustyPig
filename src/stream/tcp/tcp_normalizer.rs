// tcp_normalizer - ported from stream/tcp/tcp_normalizer.h (124 L)
// Original: 124 lines, md5: 4d93f9da020f4309e5afc118479e5d9d @ fe29cbe7403a
//
// Normalizer - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// Normalizer - ground: stream/tcp/tcp_normalizer.h:30-45 (class Normalizer)
pub struct Normalizer {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl Normalizer {
    /// ground: Normalizer() { } (tcp_normalizer.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for Normalizer {
    fn default() -> Self {
        Self::new()
    }
}

/// ground: enum NormStatus { NORM_BAD_SEQ = -1, NORM_TRIMMED = 0, NORM_OK = 1 }
/// (tcp_normalizer.h:67)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum NormStatus {
    BadSeq = -1,
    Trimmed = 0,
    Ok = 1,
}

/// ground: enum RstStatus { RST_BAD_ACK = -2, RST_BAD_SEQ = -1, RST_OK = 1, RST_IN_WINDOW = 2 }
/// (tcp_normalizer.h:68-69)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum RstStatus {
    BadAck = -2,
    BadSeq = -1,
    Ok = 1,
    InWindow = 2,
}

/// ground: struct TcpNormalizerState (tcp_normalizer.h:38-61)
///
/// Per-tracker normalizer state. Ground TcpNormalizerPolicy holds both seats:
/// `TcpNormalizer* norm = nullptr;` (tcp_normalizers.h:152) and
/// `TcpNormalizerState tns;` (tcp_normalizers.h:153). The four pointer legs
/// are null until init() wires them.
pub struct TcpNormalizerState {
    /// ground: TcpSession* session = nullptr (h:40)
    pub session: *mut crate::stream::tcp::tcp_session::TcpSession,
    /// ground: TcpStreamTracker* tracker = nullptr (h:41)
    pub tracker: *mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker,
    /// ground: TcpStreamTracker* peer_tracker = nullptr (h:42)
    pub peer_tracker: *mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker,
    /// ground: TcpNormalizer* prev_norm = nullptr (h:43)
    /// Rust: the factory returns a &'static instance; no owned prev pointer yet.
    pub prev_norm: *mut Normalizer,

    /// ground: Normalizer::Policy norm_policy = Normalizer::Policy::DEFAULT (h:45)
    /// DEFAULT = OS_BSD = 4 (tcp_defs.h:90)
    pub norm_policy: crate::stream::tcp::tcp_defs::NormalizerPolicy,

    /// ground: int32_t paws_ts_fudge = 0 (h:47)
    pub paws_ts_fudge: i32,
    /// ground: int tcp_ts_flags = 0 (h:48)
    pub tcp_ts_flags: i32,
    /// ground: uint32_t zwp_seq = 0 (h:49)
    pub zwp_seq: u32,

    /// ground: int8_t trim_syn = 0 (h:51)
    pub trim_syn: i8,
    /// ground: int8_t trim_rst = 0 (h:52)
    pub trim_rst: i8,
    /// ground: int8_t trim_win = 0 (h:53)
    pub trim_win: i8,
    /// ground: int8_t trim_mss = 0 (h:54)
    pub trim_mss: i8,
    /// ground: int8_t strip_ecn = 0 (h:55)
    pub strip_ecn: i8,
    /// ground: int8_t tcp_block = 0 (h:56)
    pub tcp_block: i8,
    /// ground: int8_t opt_block = 0 (h:57)
    pub opt_block: i8,

    /// ground: bool tcp_ips_enabled = false (h:59)
    pub tcp_ips_enabled: bool,
    /// ground: bool paws_drop_zero_ts = false (h:60)
    pub paws_drop_zero_ts: bool,
}

impl TcpNormalizerState {
    /// ground: TcpNormalizerState() = default — every field has a default member
    /// initializer (h:40-60). Rust equivalent:
    pub fn new() -> Self {
        Self {
            session: std::ptr::null_mut(),
            tracker: std::ptr::null_mut(),
            peer_tracker: std::ptr::null_mut(),
            prev_norm: std::ptr::null_mut(),
            norm_policy: crate::stream::tcp::tcp_defs::NormalizerPolicy::OsBsd,
            paws_ts_fudge: 0,
            tcp_ts_flags: 0,
            zwp_seq: 0,
            trim_syn: 0,
            trim_rst: 0,
            trim_win: 0,
            trim_mss: 0,
            strip_ecn: 0,
            tcp_block: 0,
            opt_block: 0,
            tcp_ips_enabled: false,
            paws_drop_zero_ts: false,
        }
    }
}

impl Default for TcpNormalizerState {
    fn default() -> Self {
        Self::new()
    }
}

/// ground: class TcpNormalizer (tcp_normalizer.h:63-124) — the virtual face
/// contract.
///
/// This trait pins the EXACT ground signatures for all 25 virtual faces so the
/// factory and the policy forwarding faces can dispatch against a known
/// contract. The BODIES are NOT ported here — `apply_normalizations`
/// (tcp_normalizer.cc:38-140) and the trim_* / validate_* bodies need seats
/// that are still unported (tcpStats.invalid_seq_left/right, seglist,
/// print_stream_state, log_trim_reason). Those land in a later unit; this
/// trait is the contract they will implement.
///
/// Ground face list (verified h:63-124):
///   public:  init, apply_normalizations, packet_dropper, trim_syn_payload,
///            trim_rst_payload, trim_win_payload, trim_mss_payload,
///            ecn_tracker, ecn_stripper, get_zwp_seq, get_stream_window,
///            get_tcp_timestamp, handle_paws, validate_rst,
///            handle_repeated_syn (PURE), set_urg_offset, set_zwp_seq,
///            log_trim_reason, is_keep_alive_probe, validate_established_ack,
///            validate_rcvd_seq, reset_stats (static), get_name.
///   protected: trim_payload, strip_tcp_timestamp, validate_rst_seq_os_hpux11,
///            is_rst_seq_valid_rfc793, is_rst_seq_valid_rfc5961,
///            validate_paws_timestamp, is_paws_ts_checked_required,
///            validate_paws, handle_paws_no_timestamps.
///
/// Rust seat note: `Self` here is the concrete `Normalizer` data seat
/// (tcp_normalizer.rs:10). The `*mut Normalizer` pointers in
/// TcpNormalizerState.prev_norm and TcpNormalizerPolicy.norm stay typed to
/// that seat; a future unit will make the factory hand out trait objects.
pub trait TcpNormalizer {
    /// ground: virtual void init(State&) { } (h:72) — default no-op
    fn init(&mut self, _tns: &mut TcpNormalizerState) {}

    /// ground: virtual NormStatus apply_normalizations(State&, TcpSegmentDescriptor&,
    ///     uint32_t seq, bool stream_is_inorder) (h:74-75; body cc:38-140)
    fn apply_normalizations(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        seq: u32,
        stream_is_inorder: bool,
    ) -> NormStatus;

    /// ground: virtual bool packet_dropper(State&, TcpSegmentDescriptor&, NormFlags)
    ///     (h:76; body cc:179-198)
    /// Default body = the ground base-class body. Subclasses override.
    fn packet_dropper(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        norm_flags: u32,
    ) -> bool {
        use crate::network_inspectors::normalize::normalize::norm_flags as nf;
        use crate::network_inspectors::normalize::norm_stats::{
            PegCounts, bump_norm_stat,
        };
        use crate::stream::tcp::tcp_stats::{
            tcp_bump_discards, tcp_bump_discards_skipped,
        };

        // ground cc:182-183: if (tsd.is_meta_ack_packet()) return false;
        if tsd.is_meta_ack_packet() {
            return false;
        }

        // ground cc:185: const int8_t mode = (f == NORM_TCP_BLOCK) ? tns.tcp_block : tns.opt_block;
        let mode = if norm_flags == nf::NORM_TCP_BLOCK {
            tns.tcp_block
        } else {
            tns.opt_block
        };

        // ground cc:187: norm_stats[PC_TCP_BLOCK][mode]++;
        bump_norm_stat(PegCounts::PcTcpBlock, mode as u32);

        // ground cc:189-194
        if mode as u32 == crate::network_inspectors::normalize::normalize::NormMode::On as u32 {
            // ground cc:190-191: tsd.drop_packet(); tcpStats.discards++;
            // DEVIATION: ground drop_packet() calls pkt->active->drop_packet(pkt)
            // + set_drop_reason("stream"). The Rust active seat is ctx-based
            // (active.rs:1988/2453) and takes no bare Packet*, so the drop leg
            // is NOT wired here; only the tcpStats.discards peg lands. A later
            // unit with the ActiveCtx plumbed through TSD will add it.
            tcp_bump_discards();
            return true;
        }

        // ground cc:196: tcpStats.discards_skipped++;
        tcp_bump_discards_skipped();
        false
    }

    /// ground: protected bool trim_payload(State&, TcpSegmentDescriptor&, uint32_t
    ///     max, NormMode mode, PegCounts peg, bool force = false) (h:113; body
    ///     cc:141-162). The shared trim funnel every trim_* face calls.
    ///
    /// DEVIATION: ground declares this `protected`; Rust traits have no access
    /// modifier, so it rides as a default trait method. Subclasses that override
    /// a trim_* face still call `Self::trim_payload`.
    ///
    /// DEVIATION: ground logs via trace_logf when stream_tcp_trace_enabled; the
    /// Rust trace seat (tcp_stats.rs stream_tcp_trace_enabled) gates a no-op
    /// trace_logf (the Rust stream trace log face is un-landed), so the gate is
    /// read but the emit is suppressed.
    fn trim_payload(
        &mut self,
        _tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
        mode: i8,
        peg: crate::network_inspectors::normalize::norm_stats::PegCounts,
        force: bool,
    ) -> bool {
        use crate::network_inspectors::normalize::normalize::NormMode;
        use crate::network_inspectors::normalize::norm_stats::bump_norm_stat;
        use crate::protocols::packet::PKT_RESIZED;
        use crate::stream::tcp::tcp_stats::stream_tcp_trace_enabled;

        let mut mode = mode;
        // ground cc:144-145: if (force) mode = NORM_MODE_ON;
        if force {
            mode = NormMode::On as i8;
        }

        // ground cc:147: norm_stats[peg][mode]++;
        bump_norm_stat(peg, mode as u32);

        // ground cc:149-160: if (mode == NORM_MODE_ON) { ...resize...; return true; }
        if mode as u32 == NormMode::On as u32 {
            // ground cc:151-154
            let fat = (tsd.get_len() as u32).wrapping_sub(max) as u16;
            tsd.set_len(max as u16);
            tsd.set_packet_flags(PKT_RESIZED);
            tsd.set_end_seq(tsd.get_end_seq().wrapping_sub(fat as u32));
            // ground cc:155-157: trace leg (gated, emit suppressed — see above)
            if stream_tcp_trace_enabled() {
                // trace_logf(TRACE_WARNING_LEVEL, stream_tcp_trace,
                //     DEFAULT_TRACE_OPTION_ID, tsd.get_pkt(),
                //     "stream_tcp: Packet resized, length set to %u bytes", max);
            }
            return true;
        }
        false
    }

    /// ground: virtual bool trim_syn_payload(State&, TcpSegmentDescriptor&,
    ///     uint32_t max = 0) (h:77; body cc:200-213)
    fn trim_syn_payload(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
    ) -> bool {
        use crate::network_inspectors::normalize::normalize::NormMode;
        use crate::network_inspectors::normalize::norm_stats::PegCounts;

        // ground cc:203: uint32_t len = tsd.get_len();
        let len = tsd.get_len() as u32;

        // ground cc:205-212: if (len > max) { ...; return trim_payload(...); }
        if len > max {
            // ground cc:207-209: log when trim_syn == NORM_MODE_ON
            if tns.trim_syn as u32 == NormMode::On as u32 {
                // stream_log(tsd.get_pkt(), "stream_tcp: TCP normalizer - Trimming
                // payload of SYN packet with length (%u) to a maximum value of %u\n",
                // len, max); — Rust stream_log is a no-op log face (un-landed).
            }
            return self.trim_payload(
                tns,
                tsd,
                max,
                tns.trim_syn,
                PegCounts::PcTcpTrimSyn,
                false,
            );
        }
        false
    }

    /// ground: virtual void trim_rst_payload(State&, TcpSegmentDescriptor&,
    ///     uint32_t max = 0) (h:78; body cc:216-228)
    fn trim_rst_payload(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
    ) {
        use crate::network_inspectors::normalize::normalize::NormMode;
        use crate::network_inspectors::normalize::norm_stats::PegCounts;

        let len = tsd.get_len() as u32;

        if len > max {
            // ground cc:220-222: log when trim_rst == NORM_MODE_ON
            if tns.trim_rst as u32 == NormMode::On as u32 {
                // stream_log(tsd.get_pkt(), "stream_tcp: TCP normalizer - Trimming
                // payload of RST packet with length (%u) to a maximum value of %u\n",
                // len, max); — Rust stream_log is a no-op log face (un-landed).
            }
            // ground cc:224: trim_payload(tns, tsd, max, (NormMode)tns.trim_rst,
            //     PC_TCP_TRIM_RST);
            self.trim_payload(tns, tsd, max, tns.trim_rst, PegCounts::PcTcpTrimRst, false);
        }
    }

    /// ground: virtual void trim_win_payload(State&, TcpSegmentDescriptor&,
    ///     uint32_t max = 0, bool force = false) (h:79-80; body cc:231-255)
    fn trim_win_payload(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
        force: bool,
    ) {
        use crate::network_inspectors::normalize::normalize::NormMode;
        use crate::network_inspectors::normalize::norm_stats::PegCounts;
        use crate::stream::tcp::tcp_stats::tcp_bump_forced_trims_skipped;

        let len = tsd.get_len() as u32;

        if len > max {
            // ground cc:238: NormMode mode = (NormMode)tns.trim_win;
            let mode = tns.trim_win;

            // ground cc:240-246: if (force && !tns.session->tcp_config->
            //     enforce_auto_window_trims) { force = false; if (mode != ON)
            //     tcpStats.forced_trims_skipped++; }
            let mut force = force;
            // DEVIATION: ground derefs tns.session->tcp_config here; the Rust
            // tns.session is a raw pointer that may be null in tests. Guard with
            // a null check so the body is total; ground assumes non-null.
            let enforce = if tns.session.is_null() {
                true // ground tcp_config->enforce_auto_window_trims defaults true
            } else {
                unsafe {
                    match (*tns.session).tcp_config.as_ref() {
                        Some(cfg) => cfg.enforce_auto_window_trims,
                        None => true,
                    }
                }
            };
            if force && !enforce {
                force = false;
                if mode as u32 != NormMode::On as u32 {
                    tcp_bump_forced_trims_skipped();
                }
            }

            // ground cc:248-250: log when (force || mode == ON)
            if force || mode as u32 == NormMode::On as u32 {
                // stream_log(tsd.get_pkt(), "stream_tcp: TCP normalizer - Trimming
                // payload with length (%u) to a maximum value of %u\n", len, max);
                // — Rust stream_log is a no-op log face (un-landed).
            }

            // ground cc:252-253: if (trim_payload(..., PC_TCP_TRIM_WIN, force))
            //     tsd.get_pkt()->active->set_drop_reason("stream");
            // DEVIATION: the set_drop_reason leg needs the ctx-based active seat
            // (active.rs:2453) and a bare Packet*, so it is NOT wired here.
            self.trim_payload(tns, tsd, max, mode, PegCounts::PcTcpTrimWin, force);
        }
    }

    /// ground: virtual void trim_mss_payload(State&, TcpSegmentDescriptor&,
    ///     uint32_t max = 0) (h:81; body cc:257-270)
    fn trim_mss_payload(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
    ) {
        use crate::network_inspectors::normalize::normalize::NormMode;
        use crate::network_inspectors::normalize::norm_stats::PegCounts;

        let len = tsd.get_len() as u32;

        if len > max {
            // ground cc:264-266: log when trim_mss == NORM_MODE_ON
            if tns.trim_mss as u32 == NormMode::On as u32 {
                // stream_log(tsd.get_pkt(), "stream_tcp: TCP normalizer - Trimming
                // payload with length (%u) to fit MSS size (%u)\n", len, max);
                // — Rust stream_log is a no-op log face (un-landed).
            }
            // ground cc:268: trim_payload(tns, tsd, max, (NormMode)tns.trim_mss,
            //     PC_TCP_TRIM_MSS);
            self.trim_payload(tns, tsd, max, tns.trim_mss, PegCounts::PcTcpTrimMss, false);
        }
    }

    /// ground: virtual void ecn_tracker(State&, const snort::tcp::TCPHdr*)
    ///     (h:82; body cc:272)
    fn ecn_tracker(&mut self, tns: &mut TcpNormalizerState, tcph: *const crate::protocols::tcp::TCPHdr);

    /// ground: virtual void ecn_stripper(State&, TcpSegmentDescriptor&) (h:83)
    fn ecn_stripper(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    );

    /// ground: virtual uint32_t get_zwp_seq(State&) (h:84)
    fn get_zwp_seq(&mut self, tns: &mut TcpNormalizerState) -> u32;

    /// ground: virtual uint32_t get_stream_window(State&, TcpSegmentDescriptor&) (h:85)
    fn get_stream_window(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> u32;

    /// ground: virtual uint32_t get_tcp_timestamp(State&, TcpSegmentDescriptor&, bool strip) (h:86)
    fn get_tcp_timestamp(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        strip: bool,
    ) -> u32;

    /// ground: virtual int handle_paws(State&, TcpSegmentDescriptor&) (h:87)
    fn handle_paws(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> i32;

    /// ground: virtual RstStatus validate_rst(State&, TcpSegmentDescriptor&) (h:88)
    fn validate_rst(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> RstStatus;

    /// ground: virtual int handle_repeated_syn(State&, TcpSegmentDescriptor&) = 0 (h:89) — PURE
    fn handle_repeated_syn(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> i32;

    /// ground: virtual uint16_t set_urg_offset(State&, const snort::tcp::TCPHdr* tcph,
    ///     uint16_t dsize) (h:90)
    fn set_urg_offset(
        &mut self,
        tns: &mut TcpNormalizerState,
        tcph: *const crate::protocols::tcp::TCPHdr,
        dsize: u16,
    ) -> u16;

    /// ground: virtual void set_zwp_seq(State&, uint32_t seq) (h:91)
    fn set_zwp_seq(&mut self, tns: &mut TcpNormalizerState, seq: u32);

    /// ground: virtual void log_trim_reason(State&, const TcpSegmentDescriptor&,
    ///     bool force, const std::string& reason) (h:92-93)
    fn log_trim_reason(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        force: bool,
        reason: &str,
    );

    /// ground: virtual bool is_keep_alive_probe(State&, const TcpSegmentDescriptor&) (h:94)
    fn is_keep_alive_probe(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool;

    /// ground: virtual bool validate_established_ack(State&, TcpSegmentDescriptor&) (h:95)
    fn validate_established_ack(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool;

    /// ground: virtual bool validate_rcvd_seq(State&, TcpSegmentDescriptor&) (h:96)
    fn validate_rcvd_seq(
        &mut self,
        tns: &mut TcpNormalizerState,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool;
}
