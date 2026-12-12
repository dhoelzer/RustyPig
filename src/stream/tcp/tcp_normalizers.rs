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
    /// Rust seat: the existing `Normalizer` stub type (tcp_normalizer.rs:10)
    /// stands in for the ground virtual `TcpNormalizer` base until the full
    /// class lands (factory + concrete policy classes are the next units).
    pub norm: *mut crate::stream::tcp::tcp_normalizer::Normalizer,
    /// ground: TcpNormalizerState tns (tcp_normalizers.h:153)
    pub tns: crate::stream::tcp::tcp_normalizer::TcpNormalizerState,
}

impl TcpNormalizerPolicy {
    /// ground: TcpNormalizerPolicy() = default (tcp_normalizers.h:45)
    pub fn new() -> Self {
        Self {
            norm: std::ptr::null_mut(),
            tns: crate::stream::tcp::tcp_normalizer::TcpNormalizerState::new(),
        }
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
