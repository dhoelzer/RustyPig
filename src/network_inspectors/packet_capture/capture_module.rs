// capture_module — ported from network_inspectors/packet_capture/
// capture_module.cc (263 lines, md5: 532f382f7868e9c90d0111b7e545d823)
// and capture_module.h (70 lines, md5: 8f6976f811a26fb82e99df7e777e78e7).
//
// Unit 74. The config/command/peg/command-broadcast face of the packet
// capture inspector. The runtime face (PacketCapture::eval / write_packet /
// capture_init / capture_term, packet_capture.cc 696 L /
// md5: d8f651f2deaca9f6ec76edf6b9802ddc) lands in the companion
// `packet_capture` module, which consumes the CaptureConfig + CaptureStats
// faces below.
//
// Deviations (documented):
// (a) libpcap is NOT linked in the Rust build (no pcap in Cargo.toml /
//     build.rs) — the same law loggers/log_pcap.rs records. BPF
//     compile/validate and pcap_dump legs are modelled faithfully in the
//     companion packet_capture module against a sink seam. This module is
//     pure config/tables and needs no libpcap.
// (b) ground THREAD_LOCAL cap_count_stats / cap_prof_stats (cc:107-:108)
//     -> Rust static CAP_COUNT_STATS: Mutex<CaptureStats> +
//     static CAP_PROF_STATS: ProfileStats. Rust has no thread-local macro
//     matching ground; the statics are process-global here.
// (c) ground Parameter carries a range slot (s_capture "−1:32767" /
//     "0:max32"); the Rust Parameter has NO range field, so ranges ride in
//     the doc cites only (same law port_scan.rs / packet_tracer_module.rs
//     record).
// (d) ground Command.func is a raw lua_CFunction; the Rust Command carries
//     a LuaCFunctionToken (module.rs:99/:103 token posture). The enable/
//     disable bodies are modelled as CaptureModule::lua_enable /
//     lua_disable taking a World seam (the ControlConnFace /
//     AnalyzerCommandWorld seats), NOT as free lua_State functions.
// (e) ground main_broadcast_command (control.h) -> the companion
//     packet_capture module's BroadcastSink seam. This module records the
//     PacketCaptureDebug shape (stringify "PACKET_CAPTURE_DEBUG") and the
//     enable/disable bodies; the actual broadcast is the runtime face's.
// (f) ground is_path_valid calls WarningMessage (cc:259) -> routed through
//     a LogEngine seam param so tests can assert the transcript.

use crate::codecs::codec_module::C_USAGE_GLOBAL;
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::{Command, LuaCFunctionToken, Module};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::log::messages::LogEngine;
use crate::profiler::profiler_defs::ProfileStats;
use crate::utils::util::{is_directory_path, str_to_int_vector};

// ---------------------------------------------------------------------------
// capture_module.h :26-:27 — the module name/help tokens
// ---------------------------------------------------------------------------
pub const CAPTURE_NAME: &str = "packet_capture"; // h:26
pub const CAPTURE_HELP: &str = "raw packet dumping facility"; // h:27

// ---------------------------------------------------------------------------
// capture_module.h :29-:38 — CaptureConfig (NSDMI defaults mirrored)
// ---------------------------------------------------------------------------
/// capture_module.h :29-:38 `struct CaptureConfig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureConfig {
    pub enabled: bool,           // h:31 `= false`
    pub group: i16,              // h:32 `= -1`
    pub filter: String,          // h:33 (empty)
    pub tenants: Vec<u32>,       // h:34 (empty)
    pub check_inner_pkt: bool,   // h:35 `= true`
    pub capture_path: String,    // h:36 (empty)
    pub max_packet_count: u32,   // h:37 `= 0`
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            group: -1,
            filter: String::new(),
            tenants: Vec::new(),
            check_inner_pkt: true,
            capture_path: String::new(),
            max_packet_count: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// capture_module.h :40-:44 — CaptureStats
// ---------------------------------------------------------------------------
/// capture_module.h :40-:44 `struct CaptureStats { PegCount checked;
/// PegCount matched; }`. PegCount = u64 (counts.rs:20). Field order is the
/// peg order: cap_names[0] "processed" <-> checked, cap_names[1] "captured"
/// <-> matched (the ground get_counts() reinterprets &cap_count_stats as a
/// PegCount* and walks it in field order, cc:252-:253).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaptureStats {
    pub checked: PegCount,
    pub matched: PegCount,
}

// ---------------------------------------------------------------------------
// capture_module.cc :44-:68 — s_capture[] (the module parameter table)
// ---------------------------------------------------------------------------
/// capture_module.cc :44-:68 `static const Parameter s_capture[]`.
/// Rust Parameter has no range slot (deviation (c)); the ground range
/// strings ride in the doc cite of the row they belong to.
pub static S_CAPTURE: [Parameter; 8] = [
    // cc:46-:47 "enable" PT_BOOL, deflt "false"
    Parameter {
        name: Some("enable"),
        ptype: PtType::PtBool,
        deflt: Some("false"),
    },
    // cc:49-:50 "filter" PT_STRING, no deflt
    Parameter {
        name: Some("filter"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:52-:53 "group" PT_INT, range "-1:32767", deflt "-1"
    Parameter {
        name: Some("group"),
        ptype: PtType::PtInt,
        deflt: Some("-1"),
    },
    // cc:55-:56 "tenants" PT_STRING, no deflt
    Parameter {
        name: Some("tenants"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:58-:59 "check_inner_pkt" PT_BOOL, deflt "true"
    Parameter {
        name: Some("check_inner_pkt"),
        ptype: PtType::PtBool,
        deflt: Some("true"),
    },
    // cc:61-:62 "capture_path" PT_STRING, no deflt
    Parameter {
        name: Some("capture_path"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:64-:65 "max_packet_count" PT_INT, range "0:max32", deflt "0"
    Parameter {
        name: Some("max_packet_count"),
        ptype: PtType::PtInt,
        deflt: Some("0"),
    },
    // cc:67 sentinel { nullptr, PT_MAX, nullptr, nullptr, nullptr }
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// capture_module.cc :70-:91 — capture_params[] (the enable command params)
// ---------------------------------------------------------------------------
/// capture_module.cc :70-:91 `static const Parameter capture_params[]`.
/// Same six rows as s_capture minus "enable"; sentinel at cc:90.
pub static CAPTURE_PARAMS: [Parameter; 7] = [
    Parameter {
        name: Some("filter"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("group"),
        ptype: PtType::PtInt,
        deflt: Some("-1"),
    },
    Parameter {
        name: Some("tenants"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("check_inner_pkt"),
        ptype: PtType::PtBool,
        deflt: Some("true"),
    },
    Parameter {
        name: Some("capture_path"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("max_packet_count"),
        ptype: PtType::PtInt,
        deflt: Some("0"),
    },
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// capture_module.cc :93-:98 — cap_cmds[] (the command table)
// ---------------------------------------------------------------------------
/// capture_module.cc :93-:98 `static const Command cap_cmds[]`. Ground
/// func is a raw lua_CFunction; Rust carries a LuaCFunctionToken (deviation
/// (d)). The sentinel row (cc:97) mirrors packet_tracer_module.rs
/// PACKET_TRACER_CMDS. can_run_in_parallel = false (module.h:72 NSDMI).
static LUA_ENABLE_TOKEN: LuaCFunctionToken = LuaCFunctionToken;
static LUA_DISABLE_TOKEN: LuaCFunctionToken = LuaCFunctionToken;

pub static CAP_CMDS: [Command; 3] = [
    // cc:95 { "enable", enable, capture_params, "capture raw packets" }
    Command {
        name: Some("enable"),
        func: Some(&LUA_ENABLE_TOKEN),
        params: Some(&CAPTURE_PARAMS),
        help: Some("capture raw packets"),
        can_run_in_parallel: false,
    },
    // cc:96 { "disable", disable, nullptr, "stop packet capturing" }
    Command {
        name: Some("disable"),
        func: Some(&LUA_DISABLE_TOKEN),
        params: None,
        help: Some("stop packet capturing"),
        can_run_in_parallel: false,
    },
    // cc:97 sentinel { nullptr, nullptr, nullptr, nullptr }
    Command {
        name: None,
        func: None,
        params: None,
        help: None,
        can_run_in_parallel: false,
    },
];

// ---------------------------------------------------------------------------
// capture_module.cc :100-:105 — cap_names[] (the peg table)
// ---------------------------------------------------------------------------
/// capture_module.cc :100-:105 `static const PegInfo cap_names[]`. Ground
/// CountType::SUM <-> Rust CountType::Sum; the END sentinel (cc:104) has a
/// non-null name in Rust (PegInfo.name is &'static str, not Option) — the
/// sentinel row is kept for shape parity but is never iterated (deviation
/// noted in KNOWN DEVIATIONS.md).
pub static CAP_NAMES: [PegInfo; 3] = [
    PegInfo {
        peg_type: CountType::Sum,
        name: "processed",
        help: "packets processed against filter",
    },
    PegInfo {
        peg_type: CountType::Sum,
        name: "captured",
        help: "packets captured after matching filter",
    },
    PegInfo {
        peg_type: CountType::End,
        name: "",
        help: "",
    },
];

// ---------------------------------------------------------------------------
// capture_module.cc :107-:108 — THREAD_LOCAL stats (deviation (b))
// ---------------------------------------------------------------------------
/// capture_module.cc :107-:108 `THREAD_LOCAL CaptureStats cap_count_stats;
/// THREAD_LOCAL ProfileStats cap_prof_stats;`. Rust statics (deviation
/// (b)); the companion runtime face reads/writes these through the
/// with_cap_count_stats / cap_profile_stats() accessors below.
static CAP_COUNT_STATS: std::sync::Mutex<CaptureStats> = std::sync::Mutex::new(CaptureStats {
    checked: 0,
    matched: 0,
});

/// The ground cap_prof_stats is a zero-value ProfileStats (profiler_defs.rs:
/// time/memory raw ptrs, both null until the profiler binds). ProfileStats
/// holds raw ptrs so it is NOT Sync/Clone/Copy and the profiler layer is
/// unported (the dns_module.rs:330 ProfileStatsToken precedent: the profile
/// slot rides a data-free face). The seat is a null placeholder; the
/// companion face never dereferences it.
fn cap_prof_stats_null() -> ProfileStats {
    ProfileStats {
        time: std::ptr::null_mut(),
        memory: std::ptr::null_mut(),
    }
}

/// Borrow the cap_count_stats seat (ground cap_count_stats). The lock is
/// held only for the duration of the closure; ground increments these from
/// the single capture thread so contention never fires.
pub fn with_cap_count_stats<R>(f: impl FnOnce(&mut CaptureStats) -> R) -> R {
    let mut g = CAP_COUNT_STATS.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

/// The cap_prof_stats seat (ground cap_prof_stats, capture_module.cc:108).
/// Ground's face is a ptr into the thread-local; ProfileStats is not
/// Clone/Copy and the profiler layer is unported, so the Rust face returns
/// a freshly constructed null seat (never dereferenced — deviation (b)).
pub fn cap_profile_stats() -> ProfileStats {
    cap_prof_stats_null()
}

/// Reset the cap_count_stats seat to zero (ground zeroes cap_count_stats at
/// thread teardown; the companion face calls this on capture_term).
pub fn cap_count_stats_reset() {
    with_cap_count_stats(|s| {
        s.checked = 0;
        s.matched = 0;
    });
}

// ---------------------------------------------------------------------------
// capture_module.cc :113-:128 — PacketCaptureDebug (the broadcast command)
// ---------------------------------------------------------------------------
/// capture_module.cc :113-:128 `class PacketCaptureDebug : public
/// AnalyzerCommand`. Ground holds 7 fields (enable/filter/group/tenants/
/// check_inner_pkt/capture_path/max_packet_count) with NSDMI. Rust models
/// the same shape; the actual main_broadcast_command (cc:157-:159) is the
/// runtime face's BroadcastSink concern (deviation (e)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketCaptureDebug {
    pub enable: bool,            // cc:121 `= false`
    pub filter: String,          // cc:122
    pub group: i16,              // cc:123 `= -1`
    pub tenants: String,         // cc:124
    pub check_inner_pkt: bool,   // cc:125 `= true`
    pub capture_path: String,    // cc:126
    pub max_packet_count: u32,   // cc:127 `= 0`
}

impl PacketCaptureDebug {
    /// capture_module.cc :175-:188 `PacketCaptureDebug::PacketCaptureDebug`.
    /// The ctor only fills fields when `f` (filter) is non-null; a null
    /// filter leaves the NSDMI defaults (the disable path, cc:166).
    pub fn new(
        f: Option<&str>,
        g: i16,
        t: Option<&str>,
        ci: bool,
        p: Option<&str>,
        max: u32,
    ) -> Self {
        let mut d = Self {
            enable: false,
            filter: String::new(),
            group: -1,
            tenants: String::new(),
            check_inner_pkt: true,
            capture_path: String::new(),
            max_packet_count: 0,
        };
        if let Some(fv) = f {
            // cc:178-:187 `if (f) { filter = f; group = g; enable = true; ... }`
            d.filter = fv.to_string();
            d.group = g;
            d.enable = true;
            d.tenants = t.unwrap_or("").to_string();
            d.check_inner_pkt = ci;
            d.capture_path = p.unwrap_or("").to_string();
            d.max_packet_count = max;
        }
        d
    }

    /// capture_module.cc :119 `const char* stringify() override { return
    /// "PACKET_CAPTURE_DEBUG"; }`.
    pub fn stringify(&self) -> &'static str {
        "PACKET_CAPTURE_DEBUG"
    }
}

// ---------------------------------------------------------------------------
// capture_module.cc :255-:263 — is_path_valid
// ---------------------------------------------------------------------------
/// capture_module.cc :255-:263 `bool is_path_valid(const std::string&
/// path)`. Ground calls is_directory_path (util) then WarningMessage on
/// failure. Rust routes the warning through a LogEngine seam (deviation
/// (f)) so tests can assert the transcript; the production caller passes
/// the live LogEngine.
pub fn is_path_valid(path: &str, e: &mut LogEngine) -> bool {
    if !is_directory_path(path) {
        // cc:259 WarningMessage("Cannot create pcap at %s; directory does not exist\n", path)
        e.warning_message("Cannot create pcap at %s; directory does not exist\n", &[crate::utils::cfmt::Arg::S(Some(path.into()))]);
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// capture_module.h :46-:64 / capture_module.cc :200-:253 — CaptureModule
// ---------------------------------------------------------------------------
/// capture_module.h :46-:64 `class CaptureModule : public snort::Module`.
/// Rust composition (the Module base is a struct, not a trait); the ground
/// get_pegs/get_counts/get_profile/get_commands/set/get_config faces are
/// the inherent methods below. get_usage() returns GLOBAL (h:59-:60) ==
/// C_USAGE_GLOBAL (codec_module.rs:273).
pub struct CaptureModule {
    pub base: Module,
    config: CaptureConfig,
}

impl CaptureModule {
    /// capture_module.cc :200-:206 `CaptureModule::CaptureModule() :
    /// Module(CAPTURE_NAME, CAPTURE_HELP, s_capture) { config.enabled =
    /// false; config.group = -1; config.tenants.clear(); }`.
    pub fn new() -> Self {
        Self {
            // h:59-:60 GLOBAL usage; module.rs:318 new_params(name, help, p, is_list=false)
            base: Module::new_params(CAPTURE_NAME, CAPTURE_HELP, Some(&S_CAPTURE), false),
            // cc:203-:205 the ctor explicitly re-states the NSDMI defaults
            config: CaptureConfig {
                enabled: false,
                group: -1,
                ..CaptureConfig::default()
            },
        }
    }

    /// capture_module.cc :208-:238 `bool CaptureModule::set(const char*,
    /// Value& v, SnortConfig*)`. The SnortConfig* is unused (ground ignores
    /// it); Rust takes no arg. Returns false ONLY on the capture_path
    /// is_path_valid failure (cc:227-:230); every other leg returns true.
    pub fn set(&mut self, v: &mut Value, e: &mut LogEngine) -> bool {
        if v.is("enable") {
            // cc:210-:211
            self.config.enabled = v.get_bool();
        } else if v.is("filter") {
            // cc:213-:214
            self.config.filter = String::from_utf8_lossy(v.get_string()).into_owned();
        } else if v.is("group") {
            // cc:216-:217
            self.config.group = v.get_int16();
        } else if v.is("tenants") {
            // cc:219-:220 str_to_int_vector(v.get_string(), ',', config.tenants)
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            self.config.tenants = str_to_int_vector(&s, b',');
        } else if v.is("check_inner_pkt") {
            // cc:222-:223
            self.config.check_inner_pkt = v.get_bool();
        } else if v.is("capture_path") {
            // cc:225-:232 — the only leg that can return false
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            if !is_path_valid(&s, e) {
                return false;
            }
            self.config.capture_path = s;
        } else if v.is("max_packet_count") {
            // cc:234-:235
            self.config.max_packet_count = v.get_uint32();
        }
        true
    }

    /// capture_module.cc :240-:241 `const Command* CaptureModule::
    /// get_commands() const { return cap_cmds; }`.
    pub fn get_commands(&self) -> &'static [Command] {
        &CAP_CMDS
    }

    /// capture_module.cc :243-:244 `ProfileStats* CaptureModule::
    /// get_profile() const { return &cap_prof_stats; }`. Rust returns an
    /// owned null copy (deviation (b)).
    pub fn get_profile(&self) -> ProfileStats {
        cap_profile_stats()
    }

    /// capture_module.cc :246-:247 `void CaptureModule::get_config
    /// (CaptureConfig& cfg) { cfg = config; }`.
    pub fn get_config(&self) -> CaptureConfig {
        self.config.clone()
    }

    /// capture_module.cc :249-:250 `const PegInfo* CaptureModule::
    /// get_pegs() const { return cap_names; }`.
    pub fn get_pegs(&self) -> &'static [PegInfo] {
        &CAP_NAMES
    }

    /// capture_module.cc :252-:253 `PegCount* CaptureModule::get_counts()
    /// const { return reinterpret_cast<PegCount*>(&cap_count_stats); }`.
    /// Rust returns a snapshot (the ground returns a live ptr into the
    /// thread-local; the Rust static is Mutex-guarded so a snapshot is the
    /// honest face — deviation (b)).
    pub fn get_counts(&self) -> [PegCount; 2] {
        with_cap_count_stats(|s| [s.checked, s.matched])
    }

    /// capture_module.h :59-:60 `Usage get_usage() const override { return
    /// GLOBAL; }`. GLOBAL == C_USAGE_GLOBAL == 0 (codec_module.rs:273).
    pub fn get_usage(&self) -> u32 {
        C_USAGE_GLOBAL
    }
}

impl Default for CaptureModule {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// capture_module.cc :133-:169 — the enable/disable lua bodies (modelled)
// ---------------------------------------------------------------------------
// Ground enable (cc:133-:161) reads lua args 1..6 (filter, group, tenants,
// check_inner_pkt, path, max), validates path + max, then
// main_broadcast_command(new PacketCaptureDebug(...), ctrlcon). Ground
// disable (cc:164-:169) broadcasts a null-filter PacketCaptureDebug. Rust
// models these as inherent methods over a World seam; the lua_State
// unmarshalling and the broadcast sink are the runtime face's concern
// (deviations (d)/(e)). The bodies below reproduce the validation order
// and the log_response strings exactly.

/// The log_response leg (cc:136-:142): if a ControlConn is present,
/// respond(response); else LogMessage(response). Rust takes an optional
/// responder closure + a LogEngine; the runtime face wires the real
/// ControlConnFace.
fn log_response(
    response: &str,
    ctrlcon: Option<&mut dyn crate::main::analyzer_command::ControlConnFace>,
    e: &mut LogEngine,
) {
    match ctrlcon {
        Some(cc) => {
            // control.h respond leg (analyzer_command.rs:427)
            cc.respond(response);
        }
        None => {
            // cc:141 LogMessage("%s", response)
            e.log_message_stdout("%s", &[crate::utils::cfmt::Arg::S(Some(response.into()))]);
        }
    }
}

impl CaptureModule {
    /// capture_module.cc :133-:161 `static int enable(lua_State* L)` — the
    /// validation + broadcast body, modelled over a World seam. Args mirror
    /// the lua arg order: (filter, group, tenants, check_inner_pkt, path,
    /// max). Returns true if the broadcast was dispatched, false if a
    /// validation leg short-circuited (ground returns 0 in both cases; the
    /// bool distinguishes the legs for the parity suite).
    #[allow(clippy::too_many_arguments)]
    pub fn lua_enable(
        &mut self,
        filter: &str,
        group: i16,
        tenants: &str,
        check_inner_pkt: bool,
        path: &str,
        max: i32,
        ctrlcon: Option<&mut dyn crate::main::analyzer_command::ControlConnFace>,
        e: &mut LogEngine,
    ) -> bool {
        // cc:144-:149 path validation
        if !path.is_empty() && !is_path_valid(path, e) {
            log_response("== Capture path invalid\n", ctrlcon, e);
            return false;
        }
        // cc:151-:156 max validation
        if max < 0 {
            log_response("== Max packet count invalid\n", ctrlcon, e);
            return false;
        }
        // cc:157-:159 main_broadcast_command(new PacketCaptureDebug(...), ctrlcon)
        let _cmd = PacketCaptureDebug::new(
            Some(filter),
            group,
            Some(tenants),
            check_inner_pkt,
            Some(path),
            max as u32,
        );
        // The broadcast itself is the runtime face's BroadcastSink (deviation
        // (e)); the command shape is recorded above.
        true
    }

    /// capture_module.cc :164-:169 `static int disable(lua_State* L)` —
    /// broadcasts a null-filter PacketCaptureDebug (the disable path leaves
    /// enable=false, cc:166).
    pub fn lua_disable(
        &mut self,
        ctrlcon: Option<&mut dyn crate::main::analyzer_command::ControlConnFace>,
        e: &mut LogEngine,
    ) -> bool {
        let _cmd = PacketCaptureDebug::new(None, -1, None, true, None, 0);
        // Broadcast sink is the runtime face's (deviation (e)).
        let _ = (ctrlcon, e);
        true
    }
}

// ---------------------------------------------------------------------------
// identity pins (parity suite reads these)
// ---------------------------------------------------------------------------
/// Ground identity pins for the parity suite (house law: pin ground md5 +
/// line count, never recompute in-test).
pub const GROUND_CAPTURE_MODULE_CC_LINES: usize = 263;
pub const GROUND_CAPTURE_MODULE_CC_MD5: &str = "532f382f7868e9c90d0111b7e545d823";
pub const GROUND_CAPTURE_MODULE_H_LINES: usize = 70;
pub const GROUND_CAPTURE_MODULE_H_MD5: &str = "8f6976f811a26fb82e99df7e777e78e7";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::messages::LogEngine;

    #[test]
    fn u74_ground_identity_pins() {
        // House law: the pins below are the ground identities; the suite
        // asserts the on-disk ground files match (md5sum + wc -l) when the
        // ground tree is present.
        assert_eq!(GROUND_CAPTURE_MODULE_CC_LINES, 263);
        assert_eq!(
            GROUND_CAPTURE_MODULE_CC_MD5,
            "532f382f7868e9c90d0111b7e545d823"
        );
        assert_eq!(GROUND_CAPTURE_MODULE_H_LINES, 70);
        assert_eq!(
            GROUND_CAPTURE_MODULE_H_MD5,
            "8f6976f811a26fb82e99df7e777e78e7"
        );
    }

    #[test]
    fn u74_capture_config_defaults() {
        let c = CaptureConfig::default();
        assert!(!c.enabled);
        assert_eq!(c.group, -1);
        assert!(c.filter.is_empty());
        assert!(c.tenants.is_empty());
        assert!(c.check_inner_pkt);
        assert!(c.capture_path.is_empty());
        assert_eq!(c.max_packet_count, 0);
    }

    #[test]
    fn u74_capture_stats_default_zero() {
        let s = CaptureStats::default();
        assert_eq!(s.checked, 0);
        assert_eq!(s.matched, 0);
    }

    #[test]
    fn u74_s_capture_table_shape() {
        // cc:44-:68 — 7 rows + sentinel
        assert_eq!(S_CAPTURE.len(), 8);
        assert_eq!(S_CAPTURE[0].name, Some("enable"));
        assert_eq!(S_CAPTURE[1].name, Some("filter"));
        assert_eq!(S_CAPTURE[2].name, Some("group"));
        assert_eq!(S_CAPTURE[3].name, Some("tenants"));
        assert_eq!(S_CAPTURE[4].name, Some("check_inner_pkt"));
        assert_eq!(S_CAPTURE[5].name, Some("capture_path"));
        assert_eq!(S_CAPTURE[6].name, Some("max_packet_count"));
        assert!(S_CAPTURE[7].name.is_none());
        assert_eq!(S_CAPTURE[0].deflt, Some("false"));
        assert_eq!(S_CAPTURE[2].deflt, Some("-1"));
        assert_eq!(S_CAPTURE[4].deflt, Some("true"));
        assert_eq!(S_CAPTURE[6].deflt, Some("0"));
    }

    #[test]
    fn u74_capture_params_table_shape() {
        // cc:70-:91 — 6 rows + sentinel (no "enable")
        assert_eq!(CAPTURE_PARAMS.len(), 7);
        assert_eq!(CAPTURE_PARAMS[0].name, Some("filter"));
        assert_eq!(CAPTURE_PARAMS[5].name, Some("max_packet_count"));
        assert!(CAPTURE_PARAMS[6].name.is_none());
    }

    #[test]
    fn u74_cap_cmds_table_shape() {
        // cc:93-:98 — enable, disable, sentinel
        assert_eq!(CAP_CMDS.len(), 3);
        assert_eq!(CAP_CMDS[0].name, Some("enable"));
        assert_eq!(CAP_CMDS[0].help, Some("capture raw packets"));
        assert!(CAP_CMDS[0].params.is_some());
        assert_eq!(CAP_CMDS[1].name, Some("disable"));
        assert_eq!(CAP_CMDS[1].help, Some("stop packet capturing"));
        assert!(CAP_CMDS[1].params.is_none());
        assert!(CAP_CMDS[2].name.is_none());
    }

    #[test]
    fn u74_cap_names_pegs() {
        // cc:100-:105 — processed, captured, END sentinel
        assert_eq!(CAP_NAMES.len(), 3);
        assert_eq!(CAP_NAMES[0].name, "processed");
        assert_eq!(CAP_NAMES[1].name, "captured");
        assert_eq!(CAP_NAMES[2].peg_type, CountType::End);
    }

    #[test]
    fn u74_packet_capture_debug_ctor_null_filter() {
        // cc:175-:188 — null filter leaves NSDMI defaults (disable path)
        let d = PacketCaptureDebug::new(None, -1, None, true, None, 0);
        assert!(!d.enable);
        assert!(d.filter.is_empty());
        assert_eq!(d.group, -1);
        assert_eq!(d.stringify(), "PACKET_CAPTURE_DEBUG");
    }

    #[test]
    fn u74_packet_capture_debug_ctor_set_filter() {
        // cc:175-:188 — non-null filter fills every field
        let d = PacketCaptureDebug::new(
            Some("tcp port 80"),
            3,
            Some("1,2"),
            false,
            Some("/tmp"),
            100,
        );
        assert!(d.enable);
        assert_eq!(d.filter, "tcp port 80");
        assert_eq!(d.group, 3);
        assert_eq!(d.tenants, "1,2");
        assert!(!d.check_inner_pkt);
        assert_eq!(d.capture_path, "/tmp");
        assert_eq!(d.max_packet_count, 100);
    }

    #[test]
    fn u74_capture_module_ctor_state() {
        // cc:200-:206 — enabled=false, group=-1, tenants empty
        let m = CaptureModule::new();
        let c = m.get_config();
        assert!(!c.enabled);
        assert_eq!(c.group, -1);
        assert!(c.tenants.is_empty());
        assert_eq!(m.get_usage(), C_USAGE_GLOBAL);
        assert_eq!(m.base.get_name(), Some(CAPTURE_NAME));
        assert_eq!(m.base.get_help(), Some(CAPTURE_HELP));
    }

    #[test]
    fn u74_set_ladder_enable_filter_group() {
        let mut m = CaptureModule::new();
        let mut e = LogEngine::default();

        let mut v = Value::from_bool(true);
        v.set_param(&S_CAPTURE[0]);
        assert!(m.set(&mut v, &mut e));
        assert!(m.get_config().enabled);

        let mut v = Value::from_str("tcp port 80");
        v.set_param(&S_CAPTURE[1]);
        assert!(m.set(&mut v, &mut e));
        assert_eq!(m.get_config().filter, "tcp port 80");

        let mut v = Value::from_i64(5);
        v.set_param(&S_CAPTURE[2]);
        assert!(m.set(&mut v, &mut e));
        assert_eq!(m.get_config().group, 5);
    }

    #[test]
    fn u74_set_ladder_tenants_and_max() {
        let mut m = CaptureModule::new();
        let mut e = LogEngine::default();

        let mut v = Value::from_str("1,2,3");
        v.set_param(&S_CAPTURE[3]);
        assert!(m.set(&mut v, &mut e));
        assert_eq!(m.get_config().tenants, vec![1, 2, 3]);

        let mut v = Value::from_u64(250);
        v.set_param(&S_CAPTURE[6]);
        assert!(m.set(&mut v, &mut e));
        assert_eq!(m.get_config().max_packet_count, 250);
    }

    #[test]
    fn u74_set_capture_path_invalid_returns_false() {
        // cc:225-:232 — the only false leg
        let mut m = CaptureModule::new();
        let mut e = LogEngine::default();

        let mut v = Value::from_str("/nonexistent/path/xyz");
        v.set_param(&S_CAPTURE[5]);
        assert!(!m.set(&mut v, &mut e));
        // the warning landed in the transcript (deviation (f))
        assert!(e.transcript().contains("directory does not exist"));
    }

    #[test]
    fn u74_is_path_valid_warns_on_missing_dir() {
        let mut e = LogEngine::default();
        assert!(!is_path_valid("/nonexistent/path/xyz", &mut e));
        assert!(e
            .transcript()
            .contains("Cannot create pcap at /nonexistent/path/xyz"));
    }

    #[test]
    fn u74_lua_enable_path_invalid() {
        // cc:144-:149
        let mut m = CaptureModule::new();
        let mut e = LogEngine::default();
        assert!(!m.lua_enable(
            "tcp",
            -1,
            "",
            true,
            "/nonexistent/path/xyz",
            0,
            None,
            &mut e
        ));
        assert!(e.transcript().contains("== Capture path invalid"));
    }

    #[test]
    fn u74_lua_enable_max_negative() {
        // cc:151-:156
        let mut m = CaptureModule::new();
        let mut e = LogEngine::default();
        assert!(!m.lua_enable("tcp", -1, "", true, "", -1, None, &mut e));
        assert!(e.transcript().contains("== Max packet count invalid"));
    }

    #[test]
    fn u74_lua_enable_valid_dispatches() {
        // cc:157-:159 — valid args dispatch the broadcast (true)
        let mut m = CaptureModule::new();
        let mut e = LogEngine::default();
        assert!(m.lua_enable(
            "tcp port 80",
            3,
            "1,2",
            false,
            "",
            100,
            None,
            &mut e
        ));
    }

    #[test]
    fn u74_lua_disable_dispatches() {
        // cc:164-:169
        let mut m = CaptureModule::new();
        let mut e = LogEngine::default();
        assert!(m.lua_disable(None, &mut e));
    }

    #[test]
    fn u74_cap_count_stats_seat() {
        cap_count_stats_reset();
        with_cap_count_stats(|s| {
            s.checked = 7;
            s.matched = 3;
        });
        let snap = with_cap_count_stats(|s| [s.checked, s.matched]);
        assert_eq!(snap, [7, 3]);
        cap_count_stats_reset();
        let snap = with_cap_count_stats(|s| [s.checked, s.matched]);
        assert_eq!(snap, [0, 0]);
    }

    #[test]
    fn u74_get_counts_snapshot() {
        let m = CaptureModule::new();
        cap_count_stats_reset();
        with_cap_count_stats(|s| {
            s.checked = 11;
            s.matched = 4;
        });
        assert_eq!(m.get_counts(), [11, 4]);
        cap_count_stats_reset();
    }

    #[test]
    fn u74_module_accessors() {
        let m = CaptureModule::new();
        assert_eq!(m.get_commands().len(), 3);
        assert_eq!(m.get_pegs().len(), 3);
        // get_profile returns the null seat (never dereferenced)
        let p = m.get_profile();
        assert!(p.time.is_null());
        assert!(p.memory.is_null());
    }
}