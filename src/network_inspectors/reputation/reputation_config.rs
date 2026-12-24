//! reputation_config — ported from network_inspectors/reputation/reputation_config.h
//! (115 L / 2,774 B, md5 bb5a4ec6179fc3da4e645bbba5a9975f, re-measured read-only).
//!
//! FACES LANDED (row 501):
//!   - NestedIP enum (h:34-39)
//!   - AllowAction enum (h:41-45)
//!   - IPdecision enum (h:47-61)
//!   - ReputationConfig struct (h:79-89) + Default
//!   - ReputationStats struct (h:97-109) + Default (the THREAD_LOCAL seat shape)
//!   - NUM_INDEX_PER_ENTRY const (h:30)
//!
//! DEVIATIONS (row 501):
//!   (a) ListFile (h:66-75) / ListFiles (h:77) NOT landed — the ground carries
//!       std::set<unsigned> intfs and a std::string file_name; the reputation
//!       parser face (deferred) owns these. The module face never touches them.
//!   (b) IPrepInfo (h:91-95) NOT landed — the sfrt MEM_OFFSET/table face is a
//!       cite-only seam (the deferred parser owns it).
//!   (c) The ground extern THREAD_LOCAL ReputationStats reputationstats (h:112)
//!       rides as a process-global zero-value seat (the snort_ml SNORT_ML_STATS
//!       precedent, snort_ml_module.rs deviation D-a); get_counts() returns a
//!       snapshot (the capture_module.rs:476-483 precedent).
//!   (d) reputation_peg_names (h:111 extern; defined reputation_inspect.cc:49-63)
//!       is landed here as REPUTATION_PEGS — the module face's get_pegs() rides
//!       it; the ground defines it in the inspect .cc (the module .cc only
//!       returns the extern ptr, cc:117-118).

use crate::framework::counts::PegCount;

/// h:30 `#define NUM_INDEX_PER_ENTRY 4`
pub const NUM_INDEX_PER_ENTRY: usize = 4;

/// h:34-39 `enum NestedIP { INNER, OUTER, ALL }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum NestedIP {
    #[default]
    Inner = 0, // h:36
    Outer = 1, // h:37
    All = 2,   // h:38
}

/// h:41-45 `enum AllowAction { DO_NOT_BLOCK, TRUST }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum AllowAction {
    #[default]
    DoNotBlock = 0, // h:43
    Trust = 1,      // h:44
}

/// h:47-61 `enum IPdecision { DECISION_NULL, BLOCKED, TRUSTED, MONITORED, ... }`.
/// Only the members the module/config face touches carry explicit discriminants;
/// the rest ride their ground ordinal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IPdecision {
    DecisionNull = 0, // h:49
    Blocked = 1,      // h:50
    Trusted = 2,      // h:51
    Monitored = 3,    // h:52
    BlockedSrc = 4,   // h:53
    BlockedDst = 5,   // h:54
    TrustedSrc = 6,   // h:55
    TrustedDst = 7,   // h:56
    TrustedDoNotBlock = 8, // h:57
    MonitoredSrc = 9,      // h:58
    MonitoredDst = 10,     // h:59
    DecisionMax = 11,      // h:60
}

/// h:79-89 `struct ReputationConfig`. DEVIATION (row 501): the ground's three
/// std::string members ride as String (the value.rs get_string() → String face).
#[derive(Clone, Debug)]
pub struct ReputationConfig {
    /// h:81 `uint32_t memcap = 500;`
    pub memcap: u32,
    /// h:82 `bool scanlocal = false;`
    pub scanlocal: bool,
    /// h:83 `IPdecision priority = TRUSTED;`
    pub priority: IPdecision,
    /// h:84 `NestedIP nested_ip = INNER;`
    pub nested_ip: NestedIP,
    /// h:85 `AllowAction allow_action = DO_NOT_BLOCK;`
    pub allow_action: AllowAction,
    /// h:86 `std::string blocklist_path;`
    pub blocklist_path: String,
    /// h:87 `std::string allowlist_path;`
    pub allowlist_path: String,
    /// h:88 `std::string list_dir;`
    pub list_dir: String,
}

impl Default for ReputationConfig {
    fn default() -> Self {
        ReputationConfig {
            memcap: 500,                     // h:81
            scanlocal: false,                // h:82
            priority: IPdecision::Trusted,   // h:83
            nested_ip: NestedIP::Inner,      // h:84
            allow_action: AllowAction::DoNotBlock, // h:85
            blocklist_path: String::new(),   // h:86
            allowlist_path: String::new(),   // h:87
            list_dir: String::new(),         // h:88
        }
    }
}

/// h:97-109 `struct ReputationStats` — ten PegCount faces. DEVIATION (row 501
/// (c)): the ground extern THREAD_LOCAL seat rides as a process-global
/// zero-value seat.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReputationStats {
    pub packets: PegCount,            // h:99
    pub blocked: PegCount,            // h:100
    pub trusted: PegCount,            // h:101
    pub monitored: PegCount,          // h:102
    pub memory_allocated: PegCount,   // h:103
    pub aux_ip_blocked: PegCount,     // h:104
    pub aux_ip_trusted: PegCount,     // h:105
    pub aux_ip_monitored: PegCount,   // h:106
    pub do_not_block: PegCount,       // h:107
    pub aux_ip_do_not_block: PegCount, // h:108
}

// ---------------------------------------------------------------------------
// ADD: ListFile / ListFiles / IPrepInfo (ground reputation_config.h:65-95)
// These were previously deferred (deviations (a)/(b) above); the parser face
// now owns them.
// ---------------------------------------------------------------------------

/// h:65-75 `struct ListFile { std::string file_name; int file_type = 0;
/// uint32_t list_id = 0; bool all_intfs_enabled = false;
/// std::set<unsigned int> intfs; uint8_t list_index = 0;
/// uint8_t list_type = DECISION_NULL; }`.
///
/// DEVIATION: `std::set<unsigned int>` rides `BTreeSet<u32>` (ordered, unique;
/// the ground's `emplace` / `clear` semantics are preserved). `std::string`
/// rides `String`. Field order matches the ground verbatim.
#[derive(Clone, Debug)]
pub struct ListFile {
    /// h:66 `std::string file_name;`
    pub file_name: String,
    /// h:67 `int file_type = 0;`
    pub file_type: i32,
    /// h:68 `uint32_t list_id = 0;`
    pub list_id: u32,
    /// h:69 `bool all_intfs_enabled = false;`
    pub all_intfs_enabled: bool,
    /// h:70 `std::set<unsigned int> intfs;`
    pub intfs: std::collections::BTreeSet<u32>,
    /// h:71 `uint8_t list_index = 0;`
    pub list_index: u8,
    /// h:72 `uint8_t list_type = DECISION_NULL;`
    pub list_type: u8,
}

impl Default for ListFile {
    fn default() -> Self {
        ListFile {
            file_name: String::new(),       // h:66
            file_type: 0,                   // h:67
            list_id: 0,                     // h:68
            all_intfs_enabled: false,       // h:69
            intfs: std::collections::BTreeSet::new(), // h:70
            list_index: 0,                  // h:71
            list_type: 0,                   // h:72 (DECISION_NULL = 0)
        }
    }
}

/// h:77 `typedef std::vector<ListFile*> ListFiles;`
/// DEVIATION: the ground holds raw pointers; the port owns the values
/// (no pointer lifetime management needed — the Vec is the owner).
pub type ListFiles = Vec<ListFile>;

/// h:91-95 `struct IPrepInfo { char list_indexes[NUM_INDEX_PER_ENTRY];
/// MEM_OFFSET next; }`.
///
/// DEVIATION: `MEM_OFFSET` rides `u32` (the ported `MemOffset` type alias);
/// `char[NUM_INDEX_PER_ENTRY]` rides `[char; NUM_INDEX_PER_ENTRY]`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct IPrepInfo {
    /// h:93 `char list_indexes[NUM_INDEX_PER_ENTRY];`
    pub list_indexes: [char; NUM_INDEX_PER_ENTRY],
    /// h:94 `MEM_OFFSET next;`
    pub next: u32,
}

impl Default for IPrepInfo {
    fn default() -> Self {
        IPrepInfo {
            list_indexes: ['\0'; NUM_INDEX_PER_ENTRY], // h:93 (zeroed)
            next: 0,                                    // h:94
        }
    }
}

/// The process-global seat for the ground THREAD_LOCAL reputationstats
/// (h:112). DEVIATION (row 501 (c)): zero-value default, documented no-op
/// counter faces (the snort_ml SNORT_ML_STATS precedent).
pub static REPUTATION_STATS: ReputationStats = ReputationStats {
    packets: 0,
    blocked: 0,
    trusted: 0,
    monitored: 0,
    memory_allocated: 0,
    aux_ip_blocked: 0,
    aux_ip_trusted: 0,
    aux_ip_monitored: 0,
    do_not_block: 0,
    aux_ip_do_not_block: 0,
};