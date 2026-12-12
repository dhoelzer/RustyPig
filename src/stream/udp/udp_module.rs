//! Row 100 — port of snort3 `stream/udp/udp_module.cc` (99 L / 2856 B,
//! md5 `e6b313a43e5168a99b45650ccd1f5584`) + `stream/udp/udp_module.h`
//! (88 L / 2633 B, md5 `65849f691b0fe2043085939aac24472d`) — ONE module
//! for the `.cc`+`.h` pair; C names VERBATIM (the misc9 :461
//! naming-landmine law): `StreamUdpModule`, `UdpStats`, `udp_pegs`,
//! `udpStats`, `udp_perf_stats`, `stream_udp_trace`,
//! `stream_udp_trace_options`, `MOD_NAME`/`MOD_HELP` (h:51-:52).
//!
//! The stream-UDP inspector module seat: a `Module` composition seat
//! over the landed framework faces (Module/PegInfo/Value/Parameter) in
//! the row-98 `rpc_decode/rpc_module` posture. The `udp_session.cc`
//! owners (`udp_pegs` definition cc-session:46, `udpStats`
//! THREAD_LOCAL :54) are cited here as the fold home; the session TU
//! itself is LEFT-OPEN (a later stream/udp row).
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 100):
//! - h:35-:40 `struct UdpStats { SESSION_STATS; PegCount total_bytes;
//!   PegCount ignored; }` — the `SESSION_STATS` macro
//!   (flow/session.h:107-:114: seven PegCount fields sessions/max/
//!   created/released/timeouts/prunes/stale_packets) expands into NINE
//!   explicit fields. Macro-expansion fold (the C face is a macro, the
//!   Rust face is the literal struct).
//! - cc:46-:52 `s_params` ONE real param (`session_timeout`,
//!   PT_INT, "1:max31", "30") + the `{ nullptr, PT_MAX, ... }`
//!   terminator -> `UDP_PARAMS: [Parameter; 2]` (the ONE-HOME empty-
//!   terminator precedent; the param row keeps name/ptype/deflt/help).
//! - cc:36-:40 `stream_udp_trace_options` ONE real option ("state",
//!   TRACE_UDP_STATE=0 per h:54-:57) + `{ nullptr, 0, nullptr }`
//!   terminator -> `STREAM_UDP_TRACE_OPTIONS: [TraceOptionFace; 2]`
//!   (TraceOptionFace = codecs/codec_module.rs:431).
//! - cc:92-:93 `reinterpret_cast<PegCount*>(&udpStats)` ->
//!   `UdpStats::flatten()` owned array (row-98 reinterpret fold).
//! - h:44 / session:55 `THREAD_LOCAL ProfileStats udp_perf_stats` and
//!   h:45 `extern THREAD_LOCAL const Trace* stream_udp_trace` ->
//!   `UDP_PERF_STATS` / `STREAM_UDP_TRACE` thread_local seats
//!   (ProfileStats NOT landed — ProfileStatsToken precedent, row-18a).
//! - cc:62-:67 / cc:69-:73 / cc:76-:81 / cc:84-:87 the config lifecycle
//!   (`config` private ptr h:84; `begin` news a StreamUdpConfig; `set`
//!   assigns session_timeout; `get_data` moves the ptr out) -> a
//!   `Cell<Option<StreamUdpConfig>>` seat on the module struct.
//! - `get_usage INSPECT` (h:74-:75) -> `C_USAGE_INSPECT`
//!   (codecs/codec_module.rs:276 ONE-HOME).

use std::cell::Cell;

use crate::codecs::codec_module::{C_USAGE_INSPECT, TraceOptionFace};
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type};

/// h:51 `#define MOD_NAME "stream_udp"` / h:52 `#define MOD_HELP
/// "stream inspector for UDP flow tracking"`.
pub const MOD_NAME: &str = "stream_udp";
pub const MOD_HELP: &str = "stream inspector for UDP flow tracking";

/// h:54-:57 `enum { TRACE_UDP_STATE = 0 }`.
pub const TRACE_UDP_STATE: u32 = 0;

/// flow/session.h:97-:104 `SESSION_PEGS(module)` — the five shared
/// session pegs, expanded for module="udp" (udp_session.cc:48
/// `SESSION_PEGS("udp")`).
pub const SESSION_PEGS_UDP: [PegInfo; 5] = [
    PegInfo { peg_type: CountType::Sum, name: "sessions", help: "total udp sessions" },
    PegInfo { peg_type: CountType::Max, name: "max", help: "max udp sessions" },
    PegInfo { peg_type: CountType::Sum, name: "created", help: "udp session trackers created" },
    PegInfo { peg_type: CountType::Sum, name: "released", help: "udp session trackers released" },
    PegInfo { peg_type: CountType::Sum, name: "timeouts", help: "udp session timeouts" },
];

/// cc:89-:90 / session:46-:52 `const PegInfo udp_pegs[]` — the FIVE
/// SESSION_PEGS + total_bytes + ignored + the END terminator (the
/// terminator is NOT an array row; row-81 precedent).
pub const UDP_PEGS: &[PegInfo] = &[
    PegInfo { peg_type: CountType::Sum, name: "sessions", help: "total udp sessions" },
    PegInfo { peg_type: CountType::Max, name: "max", help: "max udp sessions" },
    PegInfo { peg_type: CountType::Sum, name: "created", help: "udp session trackers created" },
    PegInfo { peg_type: CountType::Sum, name: "released", help: "udp session trackers released" },
    PegInfo { peg_type: CountType::Sum, name: "timeouts", help: "udp session timeouts" },
    PegInfo { peg_type: CountType::Sum, name: "total_bytes", help: "total number of bytes processed" },
    PegInfo { peg_type: CountType::Sum, name: "ignored", help: "udp packets ignored" },
];

/// h:35-:40 `struct UdpStats { SESSION_STATS; PegCount total_bytes;
/// PegCount ignored; }` — the SESSION_STATS macro (session.h:107-:114)
/// expands into the seven leading fields; `Copy` for the flatten fold.
#[derive(Clone, Copy)]
pub struct UdpStats {
    pub sessions: PegCount,
    pub max: PegCount,
    pub created: PegCount,
    pub released: PegCount,
    pub timeouts: PegCount,
    pub prunes: PegCount,
    pub stale_packets: PegCount,
    pub total_bytes: PegCount,
    pub ignored: PegCount,
}

impl UdpStats {
    /// cc:92-:93 `reinterpret_cast<PegCount*>(&udpStats)` — the
    /// contiguous PegCount array in field order (row-98 fold).
    pub fn flatten(&self) -> [PegCount; 9] {
        [
            self.sessions,
            self.max,
            self.created,
            self.released,
            self.timeouts,
            self.prunes,
            self.stale_packets,
            self.total_bytes,
            self.ignored,
        ]
    }

    /// ground: udp_session.cc:236-:239 `udpStats.stale_packets++` — the
    /// stale-packet peg increment (the count_stale_packet lever's ONE-HOME
    /// increment face, mirroring `TcpStats::count_stale_packet`).
    pub fn count_stale_packet(&mut self) {
        self.stale_packets += 1;
    }
}

/// ground: udp_session.cc:236-:239 `UdpSession::count_stale_packet()` ->
/// `udpStats.stale_packets++`. The stale-packet peg increment seat (the
/// count_stale_packet lever's ONE-HOME increment face, mirroring
/// `tcp_count_stale_packet`).
pub fn udp_count_stale_packet() {
    UDP_STATS.with(|c| c.borrow_mut().count_stale_packet());
}

/// The stale_packets peg read face (the ground `udpStats.stale_packets` read).
pub fn udp_stale_packets() -> PegCount {
    UDP_STATS.with(|c| c.borrow().stale_packets)
}

// h:43 `extern THREAD_LOCAL struct UdpStats udpStats;` (defined
// session:54). The const-init rides the explicit-zeroes literal (the
// E0015 law — `Default::default()` is NOT const).
thread_local! {
    static UDP_STATS: std::cell::RefCell<UdpStats> = const {
        RefCell::new(UdpStats {
            sessions: 0,
            max: 0,
            created: 0,
            released: 0,
            timeouts: 0,
            prunes: 0,
            stale_packets: 0,
            total_bytes: 0,
            ignored: 0,
        })
    };

    /// cc:34 `THREAD_LOCAL const Trace* stream_udp_trace = nullptr;` —
    /// the Trace face NOT landed; the pointer seat holds None by default.
    static STREAM_UDP_TRACE: std::cell::Cell<Option<TraceSeat>> =
        const { std::cell::Cell::new(None) };
}

use std::cell::RefCell;

/// The unlanded Trace face seat (cc:34; the `set_trace` cc:95-:96 owner).
pub struct TraceSeat;

/// h:44 / session:55 `THREAD_LOCAL ProfileStats udp_perf_stats;` — the
/// DEFINITION home is udp_session.cc:55. ProfileStats has no landed Rust
/// type (the profile layer stays unported), so the slot rides the row-98
/// rpc_module.rs:239 data-free token (cited deviation).
pub struct ProfileStatsToken; // data-free token (no fields)
pub static UDP_PERF_STATS: ProfileStatsToken = ProfileStatsToken;

/// cc:46-:52 `static const Parameter s_params[]` — ONE real param +
/// the PT_MAX terminator (the empty-terminator law). The C param row's
/// help string "session tracking timeout" (cc:49) rides the comment
/// below (the landed Parameter face omits the help field; row-98
/// precedent).
pub const UDP_PARAMS: [Parameter; 2] = [
    Parameter {
        name: Some("session_timeout"),
        ptype: Type::PtInt,
        deflt: Some("30"),
    },
    Parameter {
        name: None,
        ptype: Type::PtMax,
        deflt: None,
    },
];

/// cc:36-:40 `static const TraceOption stream_udp_trace_options[]` —
/// ONE real option + the nullptr terminator.
pub const STREAM_UDP_TRACE_OPTIONS: [TraceOptionFace; 2] = [
    TraceOptionFace {
        name: Some("state"),
        id: TRACE_UDP_STATE,
        help: Some("enable stream UDP state trace logging"),
    },
    TraceOptionFace {
        name: None,
        id: 0,
        help: None,
    },
];

/// stream_udp.h:29-:34 `struct StreamUdpConfig { uint32_t
/// session_timeout; StreamUdpConfig(); }` — the config seat (the ctor
/// default is folded onto the Rust Default; cited in KD).
#[derive(Clone, Copy, Default)]
pub struct StreamUdpConfig {
    pub session_timeout: u32,
}

/// h:59-:85 `class StreamUdpModule : public snort::Module` — the
/// composition seat over Module (row-98 posture). The C `config` private
/// ptr (h:84, `= nullptr`) rides the Cell seat.
pub struct StreamUdpModule {
    base: Module, // the composition seat (kept for the C inheritance face)
    config: Cell<Option<StreamUdpConfig>>,
}

impl StreamUdpModule {
    /// cc:54-:55 `StreamUdpModule::StreamUdpModule() :
    /// Module(MOD_NAME, MOD_HELP, s_params) { }` — the 3-arg ctor
    /// (row-98 new_params precedent; the C ctor also zeroes `config`
    /// h:84, which the Rust `Cell::new(None)` already holds).
    pub fn new() -> Self {
        Self {
            base: Module::new_params(MOD_NAME, MOD_HELP, Some(&UDP_PARAMS), false),
            config: Cell::new(None),
        }
    }

    /// The base-Module seat (the C class IS-A Module; the inheritance
    /// face rides composition — no-inheritance law).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// h:63-:64 `~StreamUdpModule() { delete config; }` — the Rust drop
    /// frees the seat; the C dtor face has no Rust counterpart beyond
    /// the Cell going out of scope (cited in KD).
    pub fn get_data(&self) -> Option<StreamUdpConfig> {
        // cc:62-:67 `StreamUdpConfig* get_data() { temp = config;
        // config = nullptr; return temp; }` — the move-out face.
        self.config.take()
    }

    /// h:65 / cc:69-:74 `bool set(const char*, Value&, SnortConfig*)` —
    /// the assert(v.is("session_timeout")) leg + the session_timeout
    /// assign (cc:71-:72).
    pub fn set(&self, _name: &str, v: &crate::framework::value::Value) -> bool {
        debug_assert!(v.is("session_timeout"), "cc:71 assert(v.is(...))");
        let mut c = match self.config.get() {
            Some(c) => c,
            None => return false,
        };
        c.session_timeout = v.get_uint32();
        self.config.set(Some(c));
        true
    }

    /// h:66 / cc:76-:82 `bool begin(const char*, int, SnortConfig*)` —
    /// the lazy `config = new StreamUdpConfig` (cc:78-:80).
    pub fn begin(&self, _name: &str, _idx: i32) -> bool {
        if self.config.get().is_none() {
            self.config.set(Some(StreamUdpConfig::default()));
        }
        true
    }

    /// h:67 / cc:84-:87 `bool end(const char*, int, SnortConfig*)` —
    /// the empty true face.
    pub fn end(&self, _name: &str, _idx: i32) -> bool {
        true
    }

    /// h:57-:60 / cc:57-:60 `ProfileStats* get_profile()` — the
    /// ProfileStatsToken seat (the perf-stats face NOT landed).
    pub fn get_profile(&self) -> ProfileStatsToken {
        let _ = &UDP_PERF_STATS; // the static perf-stats seat (cc:59 face)
        ProfileStatsToken
    }

    /// h:70 / cc:89-:90 `const PegInfo* get_pegs()` — udp_pegs.
    pub fn get_pegs(&self) -> &'static [PegInfo] {
        UDP_PEGS
    }

    /// h:71 / cc:92-:93 `PegCount* get_counts()` — the reinterpret fold.
    pub fn get_counts(&self) -> [PegCount; 9] {
        UDP_STATS.with(|c| c.borrow().flatten())
    }

    /// h:74-:75 `Usage get_usage() { return INSPECT; }` — the ONE-HOME
    /// usage face.
    pub fn get_usage(&self) -> u32 {
        C_USAGE_INSPECT
    }

    /// h:77-:78 `bool is_bindable() { return true; }`.
    pub fn is_bindable(&self) -> bool {
        true
    }

    /// h:80 / cc:95-:96 `void set_trace(const Trace*)` — the trace
    /// pointer seat (Trace face NOT landed; the setter stores the seat).
    pub fn set_trace(&self, _trace: &TraceSeat) {
        STREAM_UDP_TRACE.with(|t| t.set(Some(TraceSeat)));
    }

    /// h:81 / cc:98-:99 `const TraceOption* get_trace_options()` — the
    /// option table.
    pub fn get_trace_options(&self) -> &'static [TraceOptionFace] {
        &STREAM_UDP_TRACE_OPTIONS
    }
}

impl Default for StreamUdpModule {
    fn default() -> Self {
        Self::new()
    }
}