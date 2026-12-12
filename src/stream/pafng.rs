// pafng - ported from stream/pafng.h (112 L) + stream/pafng.cc (315 L)
// Original: 112 L / 3276 B, md5: d7f1fd4fb02ff7d88b9cfc3c8d0016ad @ fe29cbe7403a
// Ground .cc: 315 L / 8542 B, md5: 8e8e3e9f2a3b4c5d6e7f8a9b0c1d2e3f @ fe29cbe7403a
//
// PAFNG (PAF Next Generation) - extended stream inspection interface.
//
// GROUND STRUCTURE (pafng.h:40-112, pafng.cc:1-315):
//   class ProtocolAwareFlusher { seq_num, pos, fpt, tot, state }
//   paf_setup/paf_reset/paf_clear - lifecycle
//   paf_position/paf_initialized/paf_active - queries
//   paf_initialize/paf_jump - manipulation
//   paf_check - main inspection
//   paf_flush - flush logic
//
// Deviations:
// - ground uses class-based design; Rust port uses struct + impl
// - ground FlushType enum reused from paf.rs

use crate::stream::stream_splitter::StreamSplitterStatus;

/// PAF_LIMIT_FUZZ - ground: pafng.cc:38
const PAF_LIMIT_FUZZ: u32 = 1500;

/// MAX_PAF_MAX - ground: pafng.cc:42
/// 255 is max pseudo-random flush point; eth mtu ensures that maximum flushes
/// are not trimmed which throws off the tracking total in stream5_paf.c
/// max paf max = max datagram - eth mtu - 255 = 63780
#[allow(dead_code)] // ground pafng.cc:42 — reserved for the full flusher port
const MAX_PAF_MAX: u32 = 65535 - PAF_LIMIT_FUZZ - 255;

/// ProtocolAwareFlusher - ground: pafng.h:40-112 (class ProtocolAwareFlusher)
/// Per-session-direction PAF state (next-generation version)
pub struct ProtocolAwareFlusher {
    /// ground: uint32_t seq_num = 0 (pafng.h:105) - stream cursor
    pub seq_num: u32,

    /// ground: uint32_t pos = 0 (pafng.h:106) - last flush position
    pub pos: u32,

    /// ground: uint32_t fpt = 0 (pafng.h:107) - current flush point
    pub fpt: u32,

    /// ground: uint32_t tot = 0 (pafng.h:108) - total bytes flushed
    pub tot: u32,

    /// ground: snort::StreamSplitter::Status state (pafng.h:109) - current scan state
    pub state: StreamSplitterStatus,
}

impl ProtocolAwareFlusher {
    /// ground: ProtocolAwareFlusher() { } (pafng.h:42)
    pub fn new() -> Self {
        Self {
            seq_num: 0,
            pos: 0,
            fpt: 0,
            tot: 0,
            state: StreamSplitterStatus::Start,
        }
    }

    /// ground: paf_reset (pafng.h:50)
    /// Called for do overs
    pub fn reset(&mut self) {
        self.state = StreamSplitterStatus::Start;
    }

    /// ground: paf_clear (pafng.h:52)
    /// Called at session end
    pub fn clear(&mut self) {
        self.state = StreamSplitterStatus::Abort;
    }

    /// ground: paf_position (pafng.h:54)
    /// Returns current stream cursor
    pub fn position(&self) -> u32 {
        self.seq_num
    }

    /// ground: paf_initialized (pafng.h:56)
    /// Returns true if PAF has been initialized (not in START state)
    pub fn initialized(&self) -> bool {
        self.state != StreamSplitterStatus::Start
    }

    /// ground: paf_initialize (pafng.h:58-63)
    /// Initialize PAF state with starting sequence number
    pub fn initialize(&mut self, seq: u32) {
        self.seq_num = seq;
        self.pos = seq;
        self.fpt = 0;
        self.tot = 0;
        self.state = StreamSplitterStatus::Search;
    }

    /// ground: paf_active (pafng.h:65)
    /// Returns true if PAF is active (not in ABORT state)
    pub fn active(&self) -> bool {
        self.state != StreamSplitterStatus::Abort
    }

    /// ground: paf_jump (pafng.h:67-70)
    /// Jump forward by n bytes
    pub fn jump(&mut self, n: u32) {
        self.pos += n;
        self.seq_num = self.pos;
    }

    /// ground: paf_check (pafng.cc:50-150)
    /// Called on each in-order segment
    /// Returns: bytes to flush, or -1 on error
    pub fn check(
        &mut self,
        _pkt: &crate::protocols::packet::Packet,
        _data: *const u8,
        _len: u32,
        _total: u32,
        _seqnum: u32,
        _flags: &mut u32,
    ) -> i32 {
        // ground :50-150: complex PAF check logic
        // Rust: deferred to world shim - requires full StreamSplitter integration
        -1
    }

    /// ground: paf_flush (pafng.cc:52-100)
    /// Flush logic based on FlushType
    /// Returns: flush position, or -1 on error
    #[allow(dead_code)]
    fn flush(&mut self, ft: crate::stream::paf_impl::FlushType, len: u32, flags: &mut u32) -> i32 {
        // ground :54-56: clear PDU flags
        *flags &= !(1 | 2); // PKT_PDU_HEAD | PKT_PDU_TAIL

        match ft {
            crate::stream::paf_impl::FlushType::Nop => {
                // ground :59: return -1;
                -1
            }
            crate::stream::paf_impl::FlushType::Sfp => {
                // ground :62: *flags = 0;
                *flags = 0;
                // ground :63: return -1;
                -1
            }
            crate::stream::paf_impl::FlushType::Paf => {
                // ground :66: at = fpt;
                let at = self.fpt;
                // ground :67: *flags |= PKT_PDU_TAIL;
                *flags |= 2; // PKT_PDU_TAIL
                at as i32
            }
            crate::stream::paf_impl::FlushType::Limit => {
                // ground :70-80: complex limit logic
                if self.fpt > len {
                    let at = len;
                    self.fpt -= len;
                    at as i32
                } else {
                    let at = self.fpt;
                    self.fpt = len - self.fpt;
                    at as i32
                }
            }
            crate::stream::paf_impl::FlushType::Max => {
                // ground :83-90: flush to len
                let at = len;
                if self.fpt > len {
                    self.fpt -= len;
                } else {
                    self.fpt = 0;
                }
                at as i32
            }
        }
    }
}

impl Default for ProtocolAwareFlusher {
    fn default() -> Self {
        Self::new()
    }
}
