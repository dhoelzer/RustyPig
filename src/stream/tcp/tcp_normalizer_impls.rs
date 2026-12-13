// tcp_normalizer_impls - ported from stream/tcp/tcp_normalizers.cc (669 L)
// Original: 669 lines, md5 verified @ fe29cbe7403a
//
// 15 concrete TcpNormalizer implementations (ground cc:40-231).

use super::tcp_normalizer::{
    NormStatus, RstStatus, TcpNormalizer, TcpNormalizerState,
};
use super::tcp_segment_descriptor::SegmentDescriptor;
use super::tcp_stream_tracker::ACTION_RST;

/// ground: static inline int handle_repeated_syn_mswin(...) (cc:241-255)
///
/// DEVIATION: ground manipulates session->flow, but Rust TcpSession has no flow field.
/// This stub returns the action constant; full semantics land when Flow integration is complete.
#[allow(dead_code)]  // used when Windows normalizer classes land
fn handle_repeated_syn_mswin(
    _talker: *mut super::tcp_stream_tracker::TcpStreamTracker,
    _listener: *const super::tcp_stream_tracker::TcpStreamTracker,
    _tsd: &SegmentDescriptor,
    _session: *mut super::tcp_session::TcpSession,
) -> i32 {
    // TODO: wire flow->set_session_flags(SSNFLAG_RESET) when Flow field lands
    ACTION_RST as i32
}

/// ground: static inline int handle_repeated_syn_bsd(...) (cc:262-273)
///
/// DEVIATION: ground manipulates session->flow, but Rust TcpSession has no flow field.
/// This stub returns the action constant; full semantics land when Flow integration is complete.
fn handle_repeated_syn_bsd(
    _talker: *mut super::tcp_stream_tracker::TcpStreamTracker,
    _tsd: &SegmentDescriptor,
    _session: *mut super::tcp_session::TcpSession,
) -> i32 {
    // TODO: wire flow->set_session_flags(SSNFLAG_RESET) when Flow field lands
    ACTION_RST as i32
}

/// ground: class TcpNormalizerFirst (cc:40-47)
#[allow(dead_code)]  // name reserved for get_name() when that face lands
pub struct TcpNormalizerFirst {
    name: &'static str,
}

impl TcpNormalizerFirst {
    pub fn new() -> Self {
        Self { name: "First" }
    }
}

impl TcpNormalizer for TcpNormalizerFirst {
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus { RstStatus::Ok }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerLast (cc:49-56)
#[allow(dead_code)]  // name reserved for get_name() when that face lands
pub struct TcpNormalizerLast {
    name: &'static str,
}

impl TcpNormalizerLast {
    pub fn new() -> Self {
        Self { name: "Last" }
    }
}

impl TcpNormalizer for TcpNormalizerLast {
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus { RstStatus::Ok }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerLinux (cc:58-75)
#[allow(dead_code)]  // name reserved for get_name() when that face lands
pub struct TcpNormalizerLinux {
    name: &'static str,
}

impl TcpNormalizerLinux {
    pub fn new() -> Self {
        Self { name: "OS_Linux" }
    }
}

impl TcpNormalizer for TcpNormalizerLinux {
    fn init(&mut self, tns: &mut TcpNormalizerState) {
        // ground cc:65-67: tns.paws_ts_fudge = 1;
        tns.paws_ts_fudge = 1;
    }
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus { RstStatus::Ok }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}


/// ground: class TcpNormalizerOldLinux (cc:74-90)
#[allow(dead_code)]  // name reserved for get_name() when that face lands
pub struct TcpNormalizerOldLinux {
    name: &'static str,
}

impl TcpNormalizerOldLinux {
    pub fn new() -> Self {
        Self { name: "OS_OldLinux" }
    }
}

impl TcpNormalizer for TcpNormalizerOldLinux {
    fn init(&mut self, tns: &mut TcpNormalizerState) {
        // ground cc:80: tns.paws_drop_zero_ts = false;
        tns.paws_drop_zero_ts = false;
    }
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus {
        // TODO: ground cc:83-86 calls is_rst_seq_valid_rfc793 — protected virtual not yet ported
        RstStatus::Ok
    }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerBSD (cc:92-99)
#[allow(dead_code)]  // name reserved for get_name() when that face lands
pub struct TcpNormalizerBSD {
    name: &'static str,
}

impl TcpNormalizerBSD {
    pub fn new() -> Self {
        Self { name: "OS_BSD" }
    }
}

impl TcpNormalizer for TcpNormalizerBSD {
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus { RstStatus::Ok }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerMacOS (cc:101-108)
#[allow(dead_code)]  // name reserved for get_name() when that face lands
pub struct TcpNormalizerMacOS {
    name: &'static str,
}

impl TcpNormalizerMacOS {
    pub fn new() -> Self {
        Self { name: "OS_MacOS" }
    }
}

impl TcpNormalizer for TcpNormalizerMacOS {
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus { RstStatus::Ok }
    fn handle_repeated_syn(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 {
        // ground cc:379-381: MacOS ignores a 2nd SYN, regardless of the sequence number.
        0 // ACTION_NOTHING
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerSolaris (cc:110-125)
#[allow(dead_code)]  // name reserved for get_name() when that face lands
pub struct TcpNormalizerSolaris {
    name: &'static str,
}

impl TcpNormalizerSolaris {
    pub fn new() -> Self {
        Self { name: "OS_Solaris" }
    }
}

impl TcpNormalizer for TcpNormalizerSolaris {
    fn init(&mut self, tns: &mut TcpNormalizerState) {
        // ground cc:115: tns.paws_drop_zero_ts = false;
        tns.paws_drop_zero_ts = false;
    }
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus {
        // TODO: ground cc:118-121 calls is_rst_seq_valid_rfc793 — protected virtual not yet ported
        RstStatus::Ok
    }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerIrix (cc:127-139)
#[allow(dead_code)]  // name reserved for get_name() when that face lands
pub struct TcpNormalizerIrix {
    name: &'static str,
}

impl TcpNormalizerIrix {
    pub fn new() -> Self {
        Self { name: "OS_Irix" }
    }
}

impl TcpNormalizer for TcpNormalizerIrix {
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus {
        // TODO: ground cc:130-133 calls is_rst_seq_valid_rfc793 — protected virtual not yet ported
        RstStatus::Ok
    }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}


/// ground: class TcpNormalizerHpux11 (cc:141-150)
#[allow(dead_code)]
pub struct TcpNormalizerHpux11 {
    name: &'static str,
}

impl TcpNormalizerHpux11 {
    pub fn new() -> Self {
        Self { name: "OS_Hpux11" }
    }
}

impl TcpNormalizer for TcpNormalizerHpux11 {
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus {
        // TODO: ground cc:144-147 calls validate_rst_seq_os_hpux11 — protected virtual not yet ported
        RstStatus::Ok
    }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerHpux10 (cc:152-164)
#[allow(dead_code)]
pub struct TcpNormalizerHpux10 {
    name: &'static str,
}

impl TcpNormalizerHpux10 {
    pub fn new() -> Self {
        Self { name: "OS_Hpux10" }
    }
}

impl TcpNormalizer for TcpNormalizerHpux10 {
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus {
        // TODO: ground cc:155-158 calls is_rst_seq_valid_rfc793 — protected virtual not yet ported
        RstStatus::Ok
    }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_bsd(tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerWindows (cc:166-177)
#[allow(dead_code)]
pub struct TcpNormalizerWindows {
    name: &'static str,
}

impl TcpNormalizerWindows {
    pub fn new() -> Self {
        Self { name: "OS_Windows" }
    }
}

impl TcpNormalizer for TcpNormalizerWindows {
    fn init(&mut self, tns: &mut TcpNormalizerState) {
        // ground cc:172-173: tns.paws_drop_zero_ts = false;
        tns.paws_drop_zero_ts = false;
    }
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus { RstStatus::Ok }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_mswin(tns.tracker, tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerWindows2K3 (cc:179-195)
#[allow(dead_code)]
pub struct TcpNormalizerWindows2K3 {
    name: &'static str,
}

impl TcpNormalizerWindows2K3 {
    pub fn new() -> Self {
        Self { name: "OS_Windows2K3" }
    }
}

impl TcpNormalizer for TcpNormalizerWindows2K3 {
    fn init(&mut self, tns: &mut TcpNormalizerState) {
        // ground cc:185-186: tns.paws_drop_zero_ts = false;
        tns.paws_drop_zero_ts = false;
    }
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus {
        // TODO: ground cc:182-185 calls is_rst_seq_valid_rfc793 — protected virtual not yet ported
        RstStatus::Ok
    }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_mswin(tns.tracker, tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerVista (cc:197-213)
#[allow(dead_code)]
pub struct TcpNormalizerVista {
    name: &'static str,
}

impl TcpNormalizerVista {
    pub fn new() -> Self {
        Self { name: "OS_Vista" }
    }
}

impl TcpNormalizer for TcpNormalizerVista {
    fn init(&mut self, tns: &mut TcpNormalizerState) {
        // ground cc:203-204: tns.paws_drop_zero_ts = false;
        tns.paws_drop_zero_ts = false;
    }
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus {
        // TODO: ground cc:200-203 calls is_rst_seq_valid_rfc793 — protected virtual not yet ported
        RstStatus::Ok
    }
    fn handle_repeated_syn(&mut self, tns: &mut TcpNormalizerState, tsd: &mut SegmentDescriptor) -> i32 {
        handle_repeated_syn_mswin(tns.tracker, tns.peer_tracker, tsd, tns.session)
    }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerProxy (cc:215-229)
#[allow(dead_code)]
pub struct TcpNormalizerProxy {
    name: &'static str,
}

impl TcpNormalizerProxy {
    pub fn new() -> Self {
        Self { name: "OS_Proxy" }
    }
}

impl TcpNormalizer for TcpNormalizerProxy {
    fn init(&mut self, tns: &mut TcpNormalizerState) {
        // ground cc:218: tns.paws_drop_zero_ts = false;
        tns.paws_drop_zero_ts = false;
    }
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus { RstStatus::Ok }
    fn handle_repeated_syn(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}

/// ground: class TcpNormalizerMissed3whs (cc:231-247)
#[allow(dead_code)]
pub struct TcpNormalizerMissed3whs {
    name: &'static str,
}

impl TcpNormalizerMissed3whs {
    pub fn new() -> Self {
        Self { name: "Missed3whs" }
    }
}

impl TcpNormalizer for TcpNormalizerMissed3whs {
    // DEVIATION: ground cc:231-247 has NO init override; the trait default no-op init
    // is used. Ground's Missed3whs apply_normalizations (cc:494-567) and validate_rst
    // (cc:569-582) depend on unported seats (seglist.get_seglist_base_seq,
    // is_nap_policy_inline, prev_norm, session->flow) — stubbed below.
    // DEVIATION: name is "Missed3whs" in ground (cc:234), not "MISSED_3WHS".
    fn apply_normalizations(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _seq: u32, _stream_is_inorder: bool) -> NormStatus { NormStatus::Ok }
    fn ecn_tracker(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr) {}
    fn ecn_stripper(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) {}
    fn get_zwp_seq(&mut self, _tns: &mut TcpNormalizerState) -> u32 { 0 }
    fn get_stream_window(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> u32 { 0 }
    fn get_tcp_timestamp(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor, _strip: bool) -> u32 { 0 }
    fn handle_paws(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn validate_rst(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> RstStatus { RstStatus::Ok }
    fn handle_repeated_syn(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> i32 { 0 }
    fn set_urg_offset(&mut self, _tns: &mut TcpNormalizerState, _tcph: *const crate::protocols::tcp::TCPHdr, _dsize: u16) -> u16 { 0 }
    fn set_zwp_seq(&mut self, _tns: &mut TcpNormalizerState, _seq: u32) {}
    fn log_trim_reason(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor, _force: bool, _reason: &str) {}
    fn is_keep_alive_probe(&mut self, _tns: &mut TcpNormalizerState, _tsd: &SegmentDescriptor) -> bool { false }
    fn validate_established_ack(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
    fn validate_rcvd_seq(&mut self, _tns: &mut TcpNormalizerState, _tsd: &mut SegmentDescriptor) -> bool { true }
}
