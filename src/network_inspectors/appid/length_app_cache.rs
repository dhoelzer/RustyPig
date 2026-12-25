//! Port of the length-sequence keys from snort3
//! src/network_inspectors/appid/length_app_cache.h (:29-:45 region).
//! Ground: network_inspectors/appid/length_app_cache.h
//!
//! Fold notes:
//! * `LENGTH_SEQUENCE_CNT_MAX` (h:29) folds to `LENGTH_SEQUENCE_CNT_MAX: usize = 5`.
//! * `LengthSequenceEntry` (h:33-36) and `LengthKey` (h:38-45) fold to
//!   plain structs. The ground `#pragma pack(1)` layout note is dropped
//!   (Rust manages layout; the structs carry no ground-cast obligation).
//! * The ground `operator<` (h:47-:70, map-key ordering) folds to
//!   `derive(Ord, PartialOrd)` over the field order proto -> sequence_cnt
//!   -> sequence entries, which matches the ground comparison chain.
//! * `LengthAppCache` itself stays a stub (its body rides a later unit);
//!   only the key types land here because AppIdSession embeds a LengthKey.

use crate::framework::codec::ip_protocol::IpProtocol;
use crate::framework::codec::ip_protocol::PROTO_NOT_SET;
use crate::network_inspectors::appid::appid_types::AppIdSessionDirection;

/// `LENGTH_SEQUENCE_CNT_MAX` (h:29) = 5.
pub const LENGTH_SEQUENCE_CNT_MAX: usize = 5;

/// Port of the ground `struct LengthSequenceEntry` (h:33-36).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LengthSequenceEntry {
    /// `AppidSessionDirection direction = APP_ID_FROM_INITIATOR` (h:35).
    pub direction: AppIdSessionDirection,
    /// `uint16_t length = 0` (h:36) — payload size (bytes).
    pub length: u16,
}

impl Default for LengthSequenceEntry {
    fn default() -> Self {
        Self {
            direction: AppIdSessionDirection::AppIdFromInitiator,
            length: 0,
        }
    }
}

/// Port of the ground `struct LengthKey` (h:38-45).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LengthKey {
    /// `IpProtocol proto = IpProtocol::PROTO_NOT_SET` (h:40).
    pub proto: IpProtocol,
    /// `uint8_t sequence_cnt = 0` (h:41) — num valid entries in sequence.
    pub sequence_cnt: u8,
    /// `LengthSequenceEntry sequence[LENGTH_SEQUENCE_CNT_MAX]` (h:42).
    pub sequence: [LengthSequenceEntry; LENGTH_SEQUENCE_CNT_MAX],
}

impl Default for LengthKey {
    fn default() -> Self {
        Self {
            proto: PROTO_NOT_SET,
            sequence_cnt: 0,
            sequence: [LengthSequenceEntry::default(); LENGTH_SEQUENCE_CNT_MAX],
        }
    }
}

pub struct LengthAppCache {
    // Stub: C integration point. Cache body rides a later unit.
}

impl LengthAppCache {
    pub fn new() -> Self {
        Self {}
    }
}