//! Row 90: stream/tcp/tcp_stream_config.cc (76 L, md5
//! `8039a1c16a430eff3c15c9e4ff6c10c3`) + tcp_stream_config.h (69 L, md5
//! `c3d3ad0c30d5abef60660fe5a0aaf89b`) -> this module. OPENS the `stream/`
//! chapter (src/stream/ + src/stream/tcp/).
//!
//! C names ride VERBATIM per the frozen `misc9 :461` gate: TcpStreamConfig,
//! show, policy, flags, flush_factor, session_timeout, max_window,
//! overlap_limit, max_queued_bytes, max_queued_segs,
//! asymmetric_ids_flush_threshold, max_consec_small_segs,
//! max_consec_small_seg_size, paf_max, no_ack, enforce_auto_window_trims,
//! proxy_mode_ooo_drop, trace_seq_relative, embryonic_timeout, idle_timeout,
//! Normalizer, Policy, policy_names, STREAM_CONFIG_SHOW_PACKETS,
//! STREAM_CONFIG_NO_REASSEMBLY, STREAM_DEFAULT_SSN_TIMEOUT,
//! STREAM_DEFAULT_CONSEC_SMALL_SEGS, STREAM_DEFAULT_MAX_SMALL_SEG_SIZE.
//!
//! Ground faces:
//! - h:29-:32 `#define STREAM_CONFIG_SHOW_PACKETS 0x00000001`,
//!   `STREAM_CONFIG_NO_REASSEMBLY 0x00000002`,
//!   `STREAM_DEFAULT_SSN_TIMEOUT 30` -> pub const u32 faces.
//! - h:41 `Normalizer::Policy policy = Normalizer::Policy::DEFAULT;` ->
//!   the C `Normalizer::Policy` enum (tcp_defs.h :70-:92, 17 entries with
//!   `DEFAULT = OS_BSD = 4`) rides the LOCAL-SEAT law as
//!   `pub enum Policy` (PascalCase variants + C-name comment); the header
//!   home `tcp_defs.h` NEVER landed (row 90 cites it, never lands it).
//! - h:34-:66 `class TcpStreamConfig` (no base) -> `pub struct
//!   TcpStreamConfig` with the C NSDMI values verbatim.
//! - cc:32-:34 `static const char* const policy_names[]` (14 entries) ->
//!   `pub static POLICY_NAMES: [&str; 14]`. NOTE: the C table stops at
//!   "proxy" (index 13) while the enum runs to MAX_NORM_POLICY (16) — the
//!   ground reads `policy_names[static_cast<int>(policy)]` unguarded; the
//!   Rust port pins the same table verbatim and the twin pins the 14 entries.
//! - cc:38-:75 `show()` -> `pub fn show(&self, e: &mut LogEngine)` riding
//!   the LANDED `ConfigLogger` ladder (`src/log/messages.rs` :454 log_flag,
//!   :534 log_value_int, :537 log_value_uint, :547 log_value_str).
//!   The C `ConfigLogger::log_value` overloads split onto the landed typed
//!   faces per the house overload-split law: integer captions ride
//!   `log_value_uint` (all C fields are uint32_t/uint16_t/bool), the
//!   string captions ride `log_value_str`.
//! - cc:48-:67 the `std::string str` bracket builders ride owned String
//!   formatting with the exact C spacing.
//! - DEVIATIONS: `Normalizer::Policy` is a LOCAL seat (the tcp_defs.h home
//!   never landed — UNLANDED-HOME SEAT LAW, row 87 precedent). The C
//!   `unsigned last_section`-style NSDMI `= -1` does not appear here.
//!   `show()` takes a `&mut LogEngine` carry (the C `ConfigLogger` static
//!   face is engine-parameterised per the row-17j house law).

use crate::log::messages::{ConfigLogger, LogEngine};

/// tcp_defs.h :70-:92 `namespace Normalizer { enum Policy : uint8_t { FIRST
/// = 0, LAST, OS_LINUX, OS_OLD_LINUX, OS_BSD, OS_MACOS, OS_SOLARIS,
/// OS_IRIX, OS_HPUX11, OS_HPUX10, OS_WINDOWS, OS_WINDOWS2K3, OS_VISTA,
/// PROXY, MISSED_3WHS, MAX_NORM_POLICY, DEFAULT = OS_BSD }; }` — the
/// UNLANDED-HOME seat (tcp_defs.h home never landed; row 90 cites it).
/// Ordinals ride the C enum verbatim: FIRST=0 .. PROXY=13, MISSED_3WHS=14,
/// MAX_NORM_POLICY=15, DEFAULT=OS_BSD=4.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Policy {
    First = 0,
    Last,
    OsLinux,
    OsOldLinux,
    OsBsd,
    OsMacos,
    OsSolaris,
    OsIrix,
    OsHpux11,
    OsHpux10,
    OsWindows,
    OsWindows2K3,
    OsVista,
    Proxy,
    Missed3Whs,
    MaxNormPolicy,
}

/// h:90 `DEFAULT = OS_BSD` — a C enum ALIAS (not a new variant), so it rides
/// a pub const alias face (Rust forbids duplicate discriminants).
pub const DEFAULT: Policy = Policy::OsBsd;

/// h:29 `#define STREAM_CONFIG_SHOW_PACKETS 0x00000001`
pub const STREAM_CONFIG_SHOW_PACKETS: u32 = 0x0000_0001;
/// h:30 `#define STREAM_CONFIG_NO_REASSEMBLY 0x00000002`
pub const STREAM_CONFIG_NO_REASSEMBLY: u32 = 0x0000_0002;
/// h:32 `#define STREAM_DEFAULT_SSN_TIMEOUT 30`
pub const STREAM_DEFAULT_SSN_TIMEOUT: u32 = 30;
/// tcp_defs.h :54 `#define STREAM_DEFAULT_CONSEC_SMALL_SEGS 0 /* disabled */`
pub const STREAM_DEFAULT_CONSEC_SMALL_SEGS: u32 = 0;
/// tcp_defs.h :53 `#define STREAM_DEFAULT_MAX_SMALL_SEG_SIZE 0`
pub const STREAM_DEFAULT_MAX_SMALL_SEG_SIZE: u32 = 0;

/// cc:32-:34 `static const char* const policy_names[] = { "first", "last",
/// "linux", "old_linux", "bsd", "macos", "solaris", "irix", "hpux11",
/// "hpux10", "windows", "win_2003", "vista", "proxy" };` — the ground table
/// stops at "proxy" (14 entries); the C reads it unguarded.
pub static POLICY_NAMES: [&str; 14] = [
    "first",
    "last",
    "linux",
    "old_linux",
    "bsd",
    "macos",
    "solaris",
    "irix",
    "hpux11",
    "hpux10",
    "windows",
    "win_2003",
    "vista",
    "proxy",
];

/// h:34-:66 `class TcpStreamConfig { TcpStreamConfig(); void show() const;
/// Normalizer::Policy policy = Normalizer::Policy::DEFAULT; uint16_t flags
/// = 0; uint16_t flush_factor = 0; uint32_t session_timeout =
/// STREAM_DEFAULT_SSN_TIMEOUT; uint32_t max_window = 0; uint32_t
/// overlap_limit = 0; uint32_t max_queued_bytes = 4194304; uint32_t
/// max_queued_segs = 3072; uint32_t asymmetric_ids_flush_threshold = 65535;
/// uint32_t max_consec_small_segs = STREAM_DEFAULT_CONSEC_SMALL_SEGS;
/// uint32_t max_consec_small_seg_size = STREAM_DEFAULT_MAX_SMALL_SEG_SIZE;
/// uint32_t paf_max = 16384; bool no_ack = false; bool
/// enforce_auto_window_trims = true; bool proxy_mode_ooo_drop = false; bool
/// trace_seq_relative = false; uint32_t embryonic_timeout =
/// STREAM_DEFAULT_SSN_TIMEOUT; uint32_t idle_timeout = 3600; }`
#[derive(Clone, Debug)]
pub struct TcpStreamConfig {
    /// h:41 `Normalizer::Policy policy = Normalizer::Policy::DEFAULT;`
    pub policy: Policy,
    /// h:43 `uint16_t flags = 0;`
    pub flags: u16,
    /// h:44 `uint16_t flush_factor = 0;`
    pub flush_factor: u16,
    /// h:46 `uint32_t session_timeout = STREAM_DEFAULT_SSN_TIMEOUT;`
    pub session_timeout: u32,
    /// h:47 `uint32_t max_window = 0;`
    pub max_window: u32,
    /// h:48 `uint32_t overlap_limit = 0;`
    pub overlap_limit: u32,
    /// h:50 `uint32_t max_queued_bytes = 4194304;`
    pub max_queued_bytes: u32,
    /// h:51 `uint32_t max_queued_segs = 3072;`
    pub max_queued_segs: u32,
    /// h:52 `uint32_t asymmetric_ids_flush_threshold = 65535;`
    pub asymmetric_ids_flush_threshold: u32,
    /// h:54 `uint32_t max_consec_small_segs = STREAM_DEFAULT_CONSEC_SMALL_SEGS;`
    pub max_consec_small_segs: u32,
    /// h:55 `uint32_t max_consec_small_seg_size =
    /// STREAM_DEFAULT_MAX_SMALL_SEG_SIZE;`
    pub max_consec_small_seg_size: u32,
    /// h:57 `uint32_t paf_max = 16384;`
    pub paf_max: u32,
    /// h:59 `bool no_ack = false;`
    pub no_ack: bool,
    /// h:60 `bool enforce_auto_window_trims = true;`
    pub enforce_auto_window_trims: bool,
    /// h:61 `bool proxy_mode_ooo_drop = false;`
    pub proxy_mode_ooo_drop: bool,
    /// h:62 `bool trace_seq_relative = false;`
    pub trace_seq_relative: bool,
    /// h:64 `uint32_t embryonic_timeout = STREAM_DEFAULT_SSN_TIMEOUT;`
    pub embryonic_timeout: u32,
    /// h:65 `uint32_t idle_timeout = 3600;`
    pub idle_timeout: u32,
}

impl Default for TcpStreamConfig {
    /// cc:36 `TcpStreamConfig::TcpStreamConfig() = default;` — the C
    /// defaulted ctor rides the C NSDMI values from h:41-:65.
    fn default() -> Self {
        Self {
            policy: DEFAULT,
            flags: 0,
            flush_factor: 0,
            session_timeout: STREAM_DEFAULT_SSN_TIMEOUT,
            max_window: 0,
            overlap_limit: 0,
            max_queued_bytes: 4194304,
            max_queued_segs: 3072,
            asymmetric_ids_flush_threshold: 65535,
            max_consec_small_segs: STREAM_DEFAULT_CONSEC_SMALL_SEGS,
            max_consec_small_seg_size: STREAM_DEFAULT_MAX_SMALL_SEG_SIZE,
            paf_max: 16384,
            no_ack: false,
            enforce_auto_window_trims: true,
            proxy_mode_ooo_drop: false,
            trace_seq_relative: false,
            embryonic_timeout: STREAM_DEFAULT_SSN_TIMEOUT,
            idle_timeout: 3600,
        }
    }
}

impl TcpStreamConfig {
    /// cc:38-:75 `void TcpStreamConfig::show() const` — the C
    /// `ConfigLogger::log_flag` / `log_value` ladder in the EXACT C call
    /// order. The C static `ConfigLogger` face is engine-parameterised per
    /// the row-17j house law, so `show` carries `&mut LogEngine`.
    pub fn show(&self, e: &mut LogEngine) {
        ConfigLogger::log_flag(e, "enforce_auto_window_trims", self.enforce_auto_window_trims, false);
        ConfigLogger::log_value_uint(e, "flush_factor", self.flush_factor as u64, false);
        ConfigLogger::log_value_uint(e, "max_pdu", self.paf_max as u64, false);
        ConfigLogger::log_value_uint(e, "max_window", self.max_window as u64, false);
        ConfigLogger::log_flag(e, "no_ack", self.no_ack, false);
        ConfigLogger::log_value_uint(e, "overlap_limit", self.overlap_limit as u64, false);
        // cc:46 `policy_names[static_cast<int>(policy)]` — the ground table
        // stops at "proxy" (index 13); the port pins the same 14 entries.
        let policy_name = match self.policy {
            Policy::First => POLICY_NAMES[0],
            Policy::Last => POLICY_NAMES[1],
            Policy::OsLinux => POLICY_NAMES[2],
            Policy::OsOldLinux => POLICY_NAMES[3],
            Policy::OsBsd => POLICY_NAMES[4],
            Policy::OsMacos => POLICY_NAMES[5],
            Policy::OsSolaris => POLICY_NAMES[6],
            Policy::OsIrix => POLICY_NAMES[7],
            Policy::OsHpux11 => POLICY_NAMES[8],
            Policy::OsHpux10 => POLICY_NAMES[9],
            Policy::OsWindows => POLICY_NAMES[10],
            Policy::OsWindows2K3 => POLICY_NAMES[11],
            Policy::OsVista => POLICY_NAMES[12],
            Policy::Proxy => POLICY_NAMES[13],
            Policy::Missed3Whs | Policy::MaxNormPolicy => POLICY_NAMES[13],
        };
        ConfigLogger::log_value_str(e, "policy", Some(policy_name), false);

        // cc:48-:54 the queue_limit bracket builder.
        let str_ = format!(
            "{{ max_bytes = {}, max_segments = {} }}",
            self.max_queued_bytes, self.max_queued_segs
        );
        ConfigLogger::log_value_str(e, "queue_limit", Some(str_.as_str()), false);
        // cc:55-:58 the asymmetric_ids bracket builder.
        let str_ = format!("{{ flush threshold = {} }}", self.asymmetric_ids_flush_threshold);
        ConfigLogger::log_value_str(e, "asymmetric_ids", Some(str_.as_str()), false);
        ConfigLogger::log_value_str(e, "reassemble_async", Some("deprecated, has no effect"), false);
        ConfigLogger::log_value_uint(e, "session_timeout", self.session_timeout as u64, false);

        // cc:62-:67 the small_segments bracket builder.
        let str_ = format!(
            "{{ count = {}, maximum_size = {} }}",
            self.max_consec_small_segs, self.max_consec_small_seg_size
        );
        ConfigLogger::log_value_str(e, "small_segments", Some(str_.as_str()), false);

        ConfigLogger::log_flag(
            e,
            "track_only",
            (self.flags as u32 & STREAM_CONFIG_NO_REASSEMBLY) != 0,
            false,
        );
        ConfigLogger::log_flag(
            e,
            "show_rebuilt_packets",
            (self.flags as u32 & STREAM_CONFIG_SHOW_PACKETS) != 0,
            false,
        );
        ConfigLogger::log_flag(e, "proxy_mode_ooo_drop", self.proxy_mode_ooo_drop, false);
        ConfigLogger::log_flag(e, "trace_seq_relative", self.trace_seq_relative, false);
        ConfigLogger::log_value_uint(e, "embryonic_timeout", self.embryonic_timeout as u64, false);
        ConfigLogger::log_value_uint(e, "idle_timeout", self.idle_timeout as u64, false);
    }
}
