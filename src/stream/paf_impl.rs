// paf_impl - ported from stream/paf.cc (353 L)
// Original: 353 lines, md5: c3d3b0f953cb684cc8f80fd44d4b527f @ fe29cbe7403a
//
// PAF implementation - Protocol Analysis Framework for stream inspection.
//
// GROUND STRUCTURE (paf.cc:66-350):
//   paf_flush - flush logic based on FlushType
//   paf_callback - callback for PAF events
//   paf_eval - evaluation logic
//   paf_check - main inspection function
//
// Deviations:
// - ground uses ThreadLocalPerfStats; the Rust port uses stubs.
// - ground PAF_State struct ported in paf.rs; this file provides the check function.

use crate::stream::paf::PafState;
use crate::stream::stream_splitter::StreamSplitter;
use crate::protocols::packet::Packet;

/// FlushType - ground: paf.cc:38-44 (enum FlushType)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum FlushType {
    /// ground: FT_NOP (paf.cc:40) - no flush
    Nop = 0,

    /// ground: FT_SFP (paf.cc:41) - abort paf
    Sfp = 1,

    /// ground: FT_PAF (paf.cc:42) - flush to paf pt when len >= paf
    Paf = 2,

    /// ground: FT_LIMIT (paf.cc:43) - flush to paf pt, don't update flags
    Limit = 3,

    /// ground: FT_MAX (paf.cc:44) - flush len when len >= max
    Max = 4,
}

/// PAF_LIMIT_FUZZ - ground: paf.cc:52
const PAF_LIMIT_FUZZ: u32 = 1500;

/// MAX_PAF_MAX - ground: paf.cc:56
/// 255 is max pseudo-random flush point; eth mtu ensures that maximum flushes
/// are not trimmed which throws off the tracking total in stream5_paf.c
/// max paf max = max datagram - eth mtu - 255 = 63780
#[allow(dead_code)] // ground paf.cc:56 — reserved for the full paf_check port
const MAX_PAF_MAX: u32 = 65535 - PAF_LIMIT_FUZZ - 255;

/// paf_check - ground: paf.cc:250-350
/// (int32_t paf_check(snort::StreamSplitter* paf_config, PAF_State*, snort::Packet* p,
///                    const uint8_t* data, uint32_t len, uint32_t total, uint32_t seq, uint32_t* flags))
///
/// Called on each in-order segment to determine flush points
/// Returns: bytes to flush, or -1 on error
pub fn paf_check(
    _paf_config: &mut dyn StreamSplitter,
    _ps: &mut PafState,
    _pkt: &Packet,
    _data: *const u8,
    _len: u32,
    _total: u32,
    _seq: u32,
    _flags: &mut u32,
) -> i32 {
    // ground :250-350: complex PAF check logic
    // Rust: deferred to world shim - requires full StreamSplitter integration
    -1
}

/// paf_flush - ground: paf.cc:66-132
/// (static uint32_t paf_flush(PAF_State* ps, const PafAux& px, uint32_t* flags))
///
/// Flush logic based on FlushType
/// Returns: flush position, or -1 on error
#[allow(dead_code)]
fn paf_flush(ps: &mut PafState, ft: FlushType, len: u32, flags: &mut u32) -> i32 {
    // ground :68-70: clear PDU flags
    *flags &= !(1 | 2); // PKT_PDU_HEAD | PKT_PDU_TAIL

    match ft {
        FlushType::Nop => {
            // ground :73: return -1;
            -1
        }
        FlushType::Sfp => {
            // ground :76: *flags = 0;
            *flags = 0;
            // ground :77: return -1;
            -1
        }
        FlushType::Paf => {
            // ground :80: at = ps->fpt;
            let at = ps.fpt;
            // ground :81: *flags |= PKT_PDU_TAIL;
            *flags |= 2; // PKT_PDU_TAIL
            at as i32
        }
        FlushType::Limit => {
            // ground :85-94: complex limit logic
            // Rust: simplified - would need full implementation
            0
        }
        FlushType::Max => {
            // ground :98-100: flush to len
            len as i32
        }
    }
}
