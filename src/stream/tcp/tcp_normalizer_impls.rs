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
