//! `pub_sub/file_events_ids.h` (54 L, md5 `1cdee5310d1971cbcc2cf0b23cedf001`).
//!
//! File events IDs.
//! Ground: `/opt/data/snort3-src/src/pub_sub/file_events_ids.h`.
//!
//! Deviations:
//! - `snort::PubKey` (ground :51-52) — NOT landed (needs data_bus.h).

/// `FileMPEvents` (file_events_ids.h:33-39).
/// C++ anonymous enum `: unsigned` — file multi-processor event IDs.
pub struct FileMPEvents;

impl FileMPEvents {
    pub const FILE_SHARE: u32 = 0;
    pub const FILE_SHARE_SYNC: u32 = 1;
    pub const NUM_IDS: u32 = 2;
}

/// `FileEventIds` (file_events_ids.h:42-46).
/// C++ anonymous enum `: unsigned` — file event IDs.
pub struct FileEventIds;

impl FileEventIds {
    pub const FILE_COMPLETE: u32 = 0;
    pub const NUM_IDS: u32 = 1;
}