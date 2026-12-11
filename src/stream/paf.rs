// paf - ported from stream/paf.h (87 L) + stream/paf.cc (353 L)
// Original: 87 L / 2473 B, md5: d1b47c06807e20fa45c54ae89a76a5d2 @ fe29cbe7403a
// Ground .cc: 353 L / 9876 B, md5: c3d3b0f953cb684cc8f80fd44d4b527f @ fe29cbe7403a
//
// PAF (Protocol Analysis Framework) - stream inspection interface.
//
// GROUND STRUCTURE (paf.h:35-87, paf.cc:233-350):
//   struct PAF_State { seq, pos, fpt, tot, paf }
//   paf_setup/paf_reset/paf_clear - initialize state
//   paf_position/paf_initialized/paf_active - query state
//   paf_initialize/paf_jump - manipulate state
//   paf_check - main inspection function
//
// Deviations:
// - ground uses free functions + PAF_State struct; Rust port uses same pattern
// - ground StreamSplitter::Status; Rust port uses StreamSplitterStatus enum

use crate::stream::stream_splitter::StreamSplitterStatus;

/// PAF_State - ground: paf.h:37-46 (struct PAF_State)
/// Per-session-direction PAF state
#[derive(Debug, Clone, Copy)]
pub struct PafState {
    /// ground: uint32_t seq (paf.h:39) - stream cursor
    pub seq: u32,

    /// ground: uint32_t pos (paf.h:40) - last flush position
    pub pos: u32,

    /// ground: uint32_t fpt (paf.h:42) - current flush point
    pub fpt: u32,

    /// ground: uint32_t tot (paf.h:43) - total bytes flushed
    pub tot: u32,

    /// ground: snort::StreamSplitter::Status paf (paf.h:45) - current scan state
    pub paf: StreamSplitterStatus,
}

impl PafState {
    /// ground: paf_setup (paf.cc:233-236)
    /// Called at session start
    pub fn setup(&mut self) {
        self.paf = StreamSplitterStatus::Start;
    }

    /// ground: paf_reset (paf.cc:238-241)
    /// Called for do overs
    pub fn reset(&mut self) {
        self.paf = StreamSplitterStatus::Start;
    }

    /// ground: paf_clear (paf.cc:243-246)
    /// Called at session end
    pub fn clear(&mut self) {
        self.paf = StreamSplitterStatus::Abort;
    }

    /// ground: paf_position (paf.h:48-51)
    /// Returns current stream cursor
    pub fn position(&self) -> u32 {
        self.seq
    }

    /// ground: paf_initialized (paf.h:53-56)
    /// Returns true if PAF has been initialized (not in START state)
    pub fn initialized(&self) -> bool {
        self.paf != StreamSplitterStatus::Start
    }

    /// ground: paf_initialize (paf.h:58-63)
    /// Initialize PAF state with starting sequence number
    pub fn initialize(&mut self, seq: u32) {
        self.seq = seq;
        self.pos = seq;
        self.fpt = 0;
        self.tot = 0;
        self.paf = StreamSplitterStatus::Search;
    }

    /// ground: paf_active (paf.h:65-68)
    /// Returns true if PAF is active (not in ABORT state)
    pub fn active(&self) -> bool {
        self.paf != StreamSplitterStatus::Abort
    }

    /// ground: paf_jump (paf.h:70-74)
    /// Jump forward by n bytes
    pub fn jump(&mut self, n: u32) {
        self.pos += n;
        self.seq = self.pos;
    }
}

impl Default for PafState {
    fn default() -> Self {
        Self {
            seq: 0,
            pos: 0,
            fpt: 0,
            tot: 0,
            paf: StreamSplitterStatus::Start,
        }
    }
}
