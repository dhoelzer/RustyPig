// tcp_normalizers - ported from stream/tcp/tcp_normalizers.h (157 L)
// Original: 157 lines, md5: f4b539bcf90f1066c1fa6307d90ae763 @ fe29cbe7403a
//
// Normalizers - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// Normalizers - ground: stream/tcp/tcp_normalizers.h:30-45 (class Normalizers)
pub struct Normalizers {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl Normalizers {
    /// ground: Normalizers() { } (tcp_normalizers.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for Normalizers {
    fn default() -> Self {
        Self::new()
    }
}

/// ground: class TcpNormalizerPolicy (tcp_normalizers.h:43-155)
///
/// Per-tracker policy wrapper: holds the factory-provided `norm` instance and
/// the `tns` state. The 13 pure getters below read `tns` only (ground h:112-149)
/// and are the legs `update_session_on_rst` needs (`is_tcp_ips_enabled`,
/// h:142). The forwarding faces (apply_normalizations, trim_*_payload, ...)
/// require the factory + concrete policy classes and are deferred.
pub struct TcpNormalizerPolicy {
    /// ground: TcpNormalizer* norm = nullptr (tcp_normalizers.h:152)
    ///
    /// Rust seat: `Option<Box<dyn TcpNormalizer>>` — the nullable trait object
    /// over the `TcpNormalizer` contract (tcp_normalizer.rs). Rust cannot build
    /// a null fat pointer, so `Option` is the null seat (None == ground nullptr).
    /// DEVIATION: ground's factory retains ownership of the 15 static policy
    /// instances (tcp_normalizers.cc:637-669) and `norm` is a non-owning pointer;
    /// the Box here makes the policy the owner until the factory lands, when the
    /// instances become process-lifetime singletons and this seat may need a
    /// retype. `init` must install the instance before any forwarding face runs
    /// (the faces panic on None).
    pub norm: Option<Box<dyn crate::stream::tcp::tcp_normalizer::TcpNormalizer>>,
    /// ground: TcpNormalizerState tns (tcp_normalizers.h:153)
    pub tns: crate::stream::tcp::tcp_normalizer::TcpNormalizerState,
}

impl TcpNormalizerPolicy {
    /// ground: TcpNormalizerPolicy() = default (tcp_normalizers.h:45)
    pub fn new() -> Self {
        Self {
            norm: None,
            tns: crate::stream::tcp::tcp_normalizer::TcpNormalizerState::new(),
        }
    }

    // ---- forwarding faces (ground tcp_normalizers.h:51-110) ----
    // Each is a one-line delegate to `norm`. They panic when `norm` is None
    // (ground null-derefs nullptr) — `init` must install a policy first.

    /// ground: NormStatus apply_normalizations(Tsd&, uint32_t seq, bool inorder)
    ///     { return norm->apply_normalizations(tns, tsd, seq, stream_is_inorder); }
    ///     (tcp_normalizers.h:51-52)
    pub fn apply_normalizations(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        seq: u32,
        stream_is_inorder: bool,
    ) -> crate::stream::tcp::tcp_normalizer::NormStatus {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .apply_normalizations(&mut self.tns, tsd, seq, stream_is_inorder)
    }

    /// ground: bool packet_dropper(Tsd&, NormFlags nflags)
    ///     { return norm->packet_dropper(tns, tsd, nflags); } (tcp_normalizers.h:54-55)
    pub fn packet_dropper(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        nflags: u32,
    ) -> bool {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .packet_dropper(&mut self.tns, tsd, nflags)
    }

    /// ground: bool trim_syn_payload(Tsd&, uint32_t max = 0)
    ///     { return norm->trim_syn_payload(tns, tsd, max); } (tcp_normalizers.h:57-58)
    pub fn trim_syn_payload(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
    ) -> bool {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .trim_syn_payload(&mut self.tns, tsd, max)
    }

    /// ground: void trim_rst_payload(Tsd&, uint32_t max = 0)
    ///     { norm->trim_rst_payload(tns, tsd, max); } (tcp_normalizers.h:60-61)
    ///     — the leg update_session_on_rst needs.
    pub fn trim_rst_payload(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
    ) {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .trim_rst_payload(&mut self.tns, tsd, max)
    }

    /// ground: void trim_win_payload(Tsd&, uint32_t max = 0, bool force = false)
    ///     { norm->trim_win_payload(tns, tsd, max, force); } (tcp_normalizers.h:63-64)
    pub fn trim_win_payload(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
        force: bool,
    ) {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .trim_win_payload(&mut self.tns, tsd, max, force)
    }

    /// ground: void trim_mss_payload(Tsd&, uint32_t max = 0)
    ///     { norm->trim_mss_payload(tns, tsd, max); } (tcp_normalizers.h:66-67)
    pub fn trim_mss_payload(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        max: u32,
    ) {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .trim_mss_payload(&mut self.tns, tsd, max)
    }

    /// ground: void ecn_tracker(const snort::tcp::TCPHdr* tcph)
    ///     { norm->ecn_tracker(tns, tcph); } (tcp_normalizers.h:69-70)
    pub fn ecn_tracker(&mut self, tcph: *const crate::protocols::tcp::TCPHdr) {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .ecn_tracker(&mut self.tns, tcph)
    }

    /// ground: void ecn_stripper(Tsd& tsd) { norm->ecn_stripper(tns, tsd); }
    ///     (tcp_normalizers.h:72-73)
    pub fn ecn_stripper(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .ecn_stripper(&mut self.tns, tsd)
    }

    /// ground: uint32_t get_zwp_seq() { return norm->get_zwp_seq(tns); }
    ///     (tcp_normalizers.h:75-76)
    pub fn get_zwp_seq(&mut self) -> u32 {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .get_zwp_seq(&mut self.tns)
    }

    /// ground: uint32_t get_stream_window(Tsd& tsd)
    ///     { return norm->get_stream_window(tns, tsd); } (tcp_normalizers.h:78-79)
    pub fn get_stream_window(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> u32 {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .get_stream_window(&mut self.tns, tsd)
    }

    /// ground: uint32_t get_tcp_timestamp(Tsd& tsd, bool strip)
    ///     { return norm->get_tcp_timestamp(tns, tsd, strip); } (tcp_normalizers.h:81-82)
    pub fn get_tcp_timestamp(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        strip: bool,
    ) -> u32 {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .get_tcp_timestamp(&mut self.tns, tsd, strip)
    }

    /// ground: int handle_paws(Tsd& tsd) { return norm->handle_paws(tns, tsd); }
    ///     (tcp_normalizers.h:84-85)
    pub fn handle_paws(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> i32 {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .handle_paws(&mut self.tns, tsd)
    }

    /// ground: RstStatus validate_rst(Tsd& tsd)
    ///     { return norm->validate_rst(tns, tsd); } (tcp_normalizers.h:87-88)
    pub fn validate_rst(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> crate::stream::tcp::tcp_normalizer::RstStatus {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .validate_rst(&mut self.tns, tsd)
    }

    /// ground: int handle_repeated_syn(Tsd& tsd)
    ///     { return norm->handle_repeated_syn(tns, tsd); } (tcp_normalizers.h:90-91)
    pub fn handle_repeated_syn(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> i32 {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .handle_repeated_syn(&mut self.tns, tsd)
    }

    /// ground: void set_zwp_seq(uint32_t seq) { return norm->set_zwp_seq(tns, seq); }
    ///     (tcp_normalizers.h:93-94)
    pub fn set_zwp_seq(&mut self, seq: u32) {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .set_zwp_seq(&mut self.tns, seq)
    }

    /// ground: void log_trim_reason(const Tsd& tsd, bool force, const std::string& reason)
    ///     { return norm->log_trim_reason(tns, tsd, force, reason); }
    ///     (tcp_normalizers.h:96-98)
    pub fn log_trim_reason(
        &mut self,
        tsd: &crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
        force: bool,
        reason: &str,
    ) {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .log_trim_reason(&mut self.tns, tsd, force, reason)
    }

    /// ground: bool is_keep_alive_probe(const Tsd& tsd)
    ///     { return norm->is_keep_alive_probe(tns, tsd); } (tcp_normalizers.h:100-101)
    pub fn is_keep_alive_probe(
        &mut self,
        tsd: &crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .is_keep_alive_probe(&mut self.tns, tsd)
    }

    /// ground: bool validate_established_ack(Tsd& tsd)
    ///     { return norm->validate_established_ack(tns, tsd); } (tcp_normalizers.h:103-104)
    pub fn validate_established_ack(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .validate_established_ack(&mut self.tns, tsd)
    }

    /// ground: bool validate_rcvd_seq(Tsd& tsd)
    ///     { return norm->validate_rcvd_seq(tns, tsd); } (tcp_normalizers.h:106-107)
    pub fn validate_rcvd_seq(
        &mut self,
        tsd: &mut crate::stream::tcp::tcp_segment_descriptor::SegmentDescriptor,
    ) -> bool {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .validate_rcvd_seq(&mut self.tns, tsd)
    }

    /// ground: uint16_t set_urg_offset(const snort::tcp::TCPHdr* tcph, uint16_t dsize)
    ///     { return norm->set_urg_offset(tns, tcph, dsize); } (tcp_normalizers.h:109-110)
    pub fn set_urg_offset(
        &mut self,
        tcph: *const crate::protocols::tcp::TCPHdr,
        dsize: u16,
    ) -> u16 {
        self.norm
            .as_mut()
            .expect("norm uninitialized: TcpNormalizerPolicy::init must run first")
            .set_urg_offset(&mut self.tns, tcph, dsize)
    }

    /// ground: Normalizer::Policy get_norm_policy() const { return tns.norm_policy; }
    /// (tcp_normalizers.h:112-113)
    pub fn get_norm_policy(&self) -> crate::stream::tcp::tcp_defs::NormalizerPolicy {
        self.tns.norm_policy
    }

    /// ground: bool is_paws_drop_zero_ts() const { return tns.paws_drop_zero_ts; }
    /// (tcp_normalizers.h:115-116)
    pub fn is_paws_drop_zero_ts(&self) -> bool {
        self.tns.paws_drop_zero_ts
    }

    /// ground: int32_t get_paws_ts_fudge() const { return tns.paws_ts_fudge; }
    /// (tcp_normalizers.h:118-119)
    pub fn get_paws_ts_fudge(&self) -> i32 {
        self.tns.paws_ts_fudge
    }

    /// ground: int8_t get_opt_block() const { return tns.opt_block; }
    /// (tcp_normalizers.h:121-122)
    pub fn get_opt_block(&self) -> i8 {
        self.tns.opt_block
    }

    /// ground: int8_t get_strip_ecn() const { return tns.strip_ecn; }
    /// (tcp_normalizers.h:124-125)
    pub fn get_strip_ecn(&self) -> i8 {
        self.tns.strip_ecn
    }

    /// ground: int8_t get_tcp_block() const { return tns.tcp_block; }
    /// (tcp_normalizers.h:127-128)
    pub fn get_tcp_block(&self) -> i8 {
        self.tns.tcp_block
    }

    /// ground: int8_t get_trim_rst() const { return tns.trim_rst; }
    /// (tcp_normalizers.h:130-131)
    pub fn get_trim_rst(&self) -> i8 {
        self.tns.trim_rst
    }

    /// ground: int8_t get_trim_syn() const { return tns.trim_syn; }
    /// (tcp_normalizers.h:133-134)
    pub fn get_trim_syn(&self) -> i8 {
        self.tns.trim_syn
    }

    /// ground: int8_t get_trim_mss() const { return tns.trim_mss; }
    /// (tcp_normalizers.h:136-137)
    pub fn get_trim_mss(&self) -> i8 {
        self.tns.trim_mss
    }

    /// ground: int8_t get_trim_win() const { return tns.trim_win; }
    /// (tcp_normalizers.h:139-140)
    pub fn get_trim_win(&self) -> i8 {
        self.tns.trim_win
    }

    /// ground: bool is_tcp_ips_enabled() const { return tns.tcp_ips_enabled; }
    /// (tcp_normalizers.h:142-143) — the leg update_session_on_rst reads.
    pub fn is_tcp_ips_enabled(&self) -> bool {
        self.tns.tcp_ips_enabled
    }

    /// ground: bool handling_timestamps() const { return tns.tcp_ts_flags != TF_NONE; }
    /// (tcp_normalizers.h:145-146; TF_NONE = 0x0000, tcp_defs.h:39)
    pub fn handling_timestamps(&self) -> bool {
        self.tns.tcp_ts_flags != 0
    }

    /// ground: uint32_t get_timestamp_flags() { return tns.tcp_ts_flags; }
    /// (tcp_normalizers.h:148-149) — ground int -> Rust i32 widened to u32.
    pub fn get_timestamp_flags(&self) -> u32 {
        self.tns.tcp_ts_flags as u32
    }
}

impl Default for TcpNormalizerPolicy {
    fn default() -> Self {
        Self::new()
    }
}
