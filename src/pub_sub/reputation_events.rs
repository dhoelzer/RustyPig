//! `pub_sub/reputation_events.h` (69 L, md5 `db782418180d65434b9f36dcd13ba49a`).
//!
//! Reputation events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/reputation_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :36) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :55) — folded as raw pointer.
//! - `snort::PubKey reputation_pub_key` (ground :29) — NOT landed (needs data_bus).

use std::os::raw::c_void;

/// `ReputationEventIds` (reputation_events.h:27).
/// Reputation event IDs (anonymous enum `: unsigned`).
pub struct ReputationEventIds;

impl ReputationEventIds {
    pub const REP_MATCHED: u32 = 0;
    pub const NUM_IDS: u32 = 1;
}

/// `ReputationVerdict` (reputation_events.h:31-35).
/// Reputation verdict (C++ enum, implicit values 0/1/2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReputationVerdict {
    RepVerdictBlocked = 0,
    RepVerdictTrusted = 1,
    RepVerdictMonitored = 2,
}

/// `ReputationVerdictEvent` (reputation_events.h:36-60).
/// Inherits from `snort::DataEvent` — base NOT landed; packet folded as raw pointer.
pub struct ReputationVerdictEvent {
    packet: *const c_void, // const Packet* (ground :55)
    verdict: ReputationVerdict,
    list_id: u32,
    source_matched: bool,
}

impl ReputationVerdictEvent {
    /// Constructor (ground :38-40).
    pub fn new(packet: *const c_void, verdict: ReputationVerdict, list_id: u32, source_matched: bool) -> Self {
        Self { packet, verdict, list_id, source_matched }
    }

    /// `get_packet` (reputation_events.h:43-44, override).
    pub fn get_packet(&self) -> *const c_void {
        self.packet
    }

    /// `get_verdict` (reputation_events.h:46).
    pub fn get_verdict(&self) -> ReputationVerdict {
        self.verdict
    }

    /// `get_list_id` (reputation_events.h:50).
    pub fn get_list_id(&self) -> u32 {
        self.list_id
    }

    /// `get_source_matched` (reputation_events.h:53).
    pub fn get_source_matched(&self) -> bool {
        self.source_matched
    }
}