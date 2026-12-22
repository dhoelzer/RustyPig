//! `network_inspectors/perf_monitor/perf_module` — the perf_monitor
//! module's configuration data seat (row 114).
//!
//! Ground pair: `network_inspectors/perf_monitor/perf_module.h` 142 L /
//! 4090 B, md5 `c2381d2167da02db8d824f95cc59f637`;
//! `network_inspectors/perf_monitor/perf_module.cc` 488 L / 13869 B, md5
//! re-measured at author time. This is the foundation header of the
//! perf_monitor campaign: every tracker (base/cpu/flow/flow_ip) and the
//! `perf_monitor` inspector itself build on the `PerfConstraints` /
//! `PerfConfig` / `PerfFormat` / `PerfOutput` faces landed here.
//!
//! This row lands the WALL-FREE data faces of the pair:
//!
//! - `PERF_NAME` / `PERF_HELP` (h :31-:32).
//! - the five `PERF_*` perf flags (h :35-:39) as u32 bitmask consts.
//! - `ROLLOVER_THRESH` / `MAX_PERF_FILE_SIZE` / `MIN_PERF_FILE_SIZE`
//!   (h :41-:43), the file-size-domain consts (u64, matching the
//!   `uint64_t max_file_size` arithmetic context).
//! - `enum class PerfFormat` (h :45-:51) -> `PerfFormat` (Csv/Text/Json/
//!   Mock, the C ordinal order load-bearing).
//! - `enum class PerfOutput` (h :53-:57) -> `PerfOutput` (ToFile/
//!   ToConsole).
//! - `struct PerfConstraints` (h :77-:87) -> `PerfConstraints` with the
//!   four NSDMI fields + the default ctor + the four-arg ctor (the
//!   `PerfConstraints(bool en, unsigned interval, uint32_t cnt, bool
//!   lat)` face).
//! - `static const Parameter module_params[]` (cc :47-:56) ->
//!   `MODULE_PARAMS` (name/pegs rows + the PT_MAX terminator).
//! - `static const Parameter s_params[]` (cc :58-:114) -> `S_PARAMS`
//!   (the fourteen named config rows + the PT_MAX terminator).
//!
//! The landed `Parameter` face (framework/parameter.rs :36-:42) omits the
//! RANGE and HELP seats globally ("range omitted here … until the
//! option-validating layer needs it"); every range/help string rides a
//! CITED comment per the memory_module.rs :126-:127 precedent. The
//! `modules` row's PT_LIST range seat (the `module_params*` sub-table
//! link) stays LEFT-OPEN with the unported range seat — `MODULE_PARAMS`
//! lands as the standalone sub-table data seat.
//!
//! LEFT-OPEN (walled, cited — NEVER invented past a wall):
//!
//! - `struct ModuleConfig` (h :59-:75): the `snort::Module* ptr` raw
//!   pointer wall + `resolve()` rides the NEVER-landed PluginManager
//!   (`PluginManager::get_module`), so the struct defers.
//! - `struct PerfConfig` (h :89-:108): the `modules`/`mods_to_prep`
//!   `snort::Module*` walls + `resolve()` (PluginManager) + the owned
//!   `PerfConstraints* constraints` lifetime wall defer.
//! - `class PerfMonModule` (h :111-:136): the module class rides the
//!   `PerfConfig` seat + the NEVER-landed PluginManager / PerfMonitor /
//!   packet_latency / rule_latency / PigPen / ControlConn / lua /
//!   ProfileStats walls; it defers with the perf_monitor row.
//! - `class PerfMonFlowIPDebug` (cc :105-:121) + the three lua callbacks
//!   (cc :166-:238) + `perf_module_cmds[]` (cc :240-:252): the analyzer
//!   command wall / lua_State / ControlConn walls defer.
//!
//! No landmine token rides this module (the trio src/ census stays 3;
//! the packet-tracer-module holder census stays 6; the sn-conf fold gate
//! stays clean).

use crate::framework::parameter::{Parameter, Type as PtType};
// U85-prep gap 4: the perf_monitor module's Usage face rides the port's
// landed C_USAGE_* representation (framework/module.h:216 `enum Usage {
// GLOBAL, CONTEXT, INSPECT, DETECT };` order pins, carried at
// codecs/codec_module.rs:273-:278 — the import precedent is the
// `use crate::codecs::codec_module::C_USAGE_DETECT;` face at
// ips_options/ips_ip_proto.rs:19).
use crate::codecs::codec_module::C_USAGE_GLOBAL;

/// h :31 `#define PERF_NAME "perf_monitor"`.
pub const PERF_NAME: &str = "perf_monitor";

/// h :32 `#define PERF_HELP "performance monitoring and flow statistics
/// collection"`.
pub const PERF_HELP: &str = "performance monitoring and flow statistics collection";

// ---- the five perf flags (h :35-:39), u32 bitmasks ----

/// h :35 `#define PERF_BASE 0x00000001`.
pub const PERF_BASE: u32 = 0x00000001;
/// h :36 `#define PERF_CPU 0x00000002`.
pub const PERF_CPU: u32 = 0x00000002;
/// h :37 `#define PERF_FLOW 0x00000004`.
pub const PERF_FLOW: u32 = 0x00000004;
/// h :38 `#define PERF_FLOWIP 0x00000008`.
pub const PERF_FLOWIP: u32 = 0x00000008;
/// h :39 `#define PERF_SUMMARY 0x00000010`.
pub const PERF_SUMMARY: u32 = 0x00000010;

// ---- the file-size-domain consts (h :41-:43) ----

/// h :41 `#define ROLLOVER_THRESH 512` — the rollover headroom subtracted
/// from the user max_file_size (the cc :314 `v.get_uint64() -
/// ROLLOVER_THRESH` arithmetic context is `uint64_t`).
pub const ROLLOVER_THRESH: u64 = 512;

/// h :42 `#define MAX_PERF_FILE_SIZE UINT64_MAX`.
pub const MAX_PERF_FILE_SIZE: u64 = u64::MAX;

/// h :43 `#define MIN_PERF_FILE_SIZE 4096`.
pub const MIN_PERF_FILE_SIZE: u64 = 4096;

/// h :45-:51 `enum class PerfFormat { CSV, TEXT, JSON, MOCK }` — the C
/// ordinal order is load-bearing (the cc :326 `(PerfFormat)v.get_uint8()`
/// cast).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum PerfFormat
{
    Csv = 0, // h :47 CSV
    Text = 1, // h :48 TEXT
    Json = 2, // h :49 JSON
    Mock = 3, // h :50 MOCK
}

/// h :53-:57 `enum class PerfOutput { TO_FILE, TO_CONSOLE }`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum PerfOutput
{
    ToFile = 0,   // h :55 TO_FILE
    ToConsole = 1, // h :56 TO_CONSOLE
}

/// h :77-:87 `struct PerfConstraints` — the four NSDMI fields in the
/// load-bearing C order, the default ctor (`PerfConstraints() = default;`
/// h :84) and the four-arg ctor (h :85-:86) both land. The C `unsigned
/// sample_interval` rides u32; `uint32_t pkt_cnt` rides u32.
#[derive(Clone, Copy, Debug, Default)]
pub struct PerfConstraints
{
    pub flow_ip_enabled: bool, // h :79 `= false`
    pub sample_interval: u32,  // h :80 `= 0` (C unsigned)
    pub pkt_cnt: u32,          // h :81 `= 0` (C uint32_t)
    pub flow_ip_all: bool,     // h :82 `= false`
}

impl PerfConstraints
{
    /// h :85-:86 `PerfConstraints(bool en, unsigned interval, uint32_t
    /// cnt, bool lat) : flow_ip_enabled(en), sample_interval(interval),
    /// pkt_cnt(cnt), flow_ip_all(lat) { }` — the four-arg ctor face (the
    /// cc :178 `new PerfConstraints(true, …, …, …)` lua leg).
    pub fn new_with(flow_ip_enabled: bool, sample_interval: u32, pkt_cnt: u32, flow_ip_all: bool)
        -> PerfConstraints
    {
        PerfConstraints { flow_ip_enabled, sample_interval, pkt_cnt, flow_ip_all }
    }
}

/// h :89-:108 `struct PerfConfig` — the MINIMAL data seat (U85-prep gap
/// 3) the port's landed modules need. The nine SCALAR fields land in the
/// load-bearing ground order with the ground's NSDMI defaults; the three
/// MODULE-lifetime legs (`modules`, `mods_to_prep`, `constraints`) and the
/// `resolve()` member STAY LEFT-OPEN with cite-only notes (the NEVER-landed
/// PluginManager wall + the `snort::Module*` raw-pointer wall + the owned
/// `PerfConstraints*` lifetime wall; the perf_module.rs header's existing
/// LEFT-OPEN block at :45-:47 governs them). The C `PerfConfig()` ctor
/// `new`s a default `PerfConstraints`; the port lands `constraints` as an
/// owned inline `PerfConstraints` (the C heap pointer + dtor `delete` are a
/// C lifetime seat with no Rust analogue — deviation, cited below).
#[derive(Clone, Copy, Debug)]
pub struct PerfConfig
{
    pub perf_flags: u32,                          // h :91 `int perf_flags = 0;` (u32 bitmask, PERF_* consts)
    pub pkt_cnt: u32,                             // h :92 `uint32_t pkt_cnt = 0;`
    pub sample_interval: u32,                     // h :93 `unsigned sample_interval = 0;`
    pub max_file_size: u64,                       // h :94 `uint64_t max_file_size = 0;`
    pub flow_max_port_to_track: u32,              // h :95 `int flow_max_port_to_track = 0;` (u32, the flow_tracker.rs :176-:178 deviation (a)/(f) posture)
    pub flowip_memcap: usize,                     // h :96 `size_t flowip_memcap = 0;`
    pub flow_ip_all: bool,                        // h :97 `bool flow_ip_all = false;`
    pub format: PerfFormat,                       // h :98 `PerfFormat format = PerfFormat::CSV;`
    pub output: PerfOutput,                       // h :99 `PerfOutput output = PerfOutput::TO_FILE;`
    // LEFT-OPEN (h :100-:102): `std::vector<ModuleConfig> modules;`
    // `std::vector<snort::Module*> mods_to_prep;` `PerfConstraints* constraints;`
    // — the `snort::Module*` raw-pointer wall + the PluginManager
    // resolve() wall + the owned-pointer lifetime wall defer (the header's
    // LEFT-OPEN block :45-:47). The port rides an owned inline
    // `constraints` field instead of the C heap pointer (deviation, see
    // below).
    pub constraints: PerfConstraints,             // h :102 `PerfConstraints* constraints;` — inline owned seat
}

impl Default for PerfConfig
{
    /// The ground NSDMI defaults (h :91-:99) + `PerfConfig()` ctor's
    /// default-constructed `constraints` (h :104).
    fn default() -> PerfConfig
    {
        PerfConfig {
            perf_flags: 0,
            pkt_cnt: 0,
            sample_interval: 0,
            max_file_size: 0,
            flow_max_port_to_track: 0,
            flowip_memcap: 0,
            flow_ip_all: false,
            format: PerfFormat::Csv,
            output: PerfOutput::ToFile,
            constraints: PerfConstraints::default(),
        }
    }
}

impl PerfConfig
{
    /// h :104 `PerfConfig() { constraints = new PerfConstraints; }` — the
    /// ctor face; the owned inline `constraints` needs no allocation, so
    /// this is just the Default seat (the C heap ctor/dtor are a lifetime
    /// seat with no Rust analogue — deviation, cited in the struct doc).
    pub fn new() -> PerfConfig
    {
        PerfConfig::default()
    }
}

/// h :131-:132 `Usage get_usage() const override { return GLOBAL; }` —
/// the perf_monitor module's Usage face (U85-prep gap 4). The port has no
/// `Module::Usage` enum; the ground's `enum Usage { GLOBAL, CONTEXT,
/// INSPECT, DETECT }` (framework/module.h:216) order pins ride the landed
/// `C_USAGE_*` consts (codecs/codec_module.rs:273-:278, `C_USAGE_GLOBAL =
/// 0`). This const ALIGNS the perf_monitor-facing face to that
/// representation WITHOUT editing src/framework/module.rs (the ModuleVirt
/// `get_usage` default there returns `C_USAGE_CONTEXT`, the ground base
/// default at module.h:218-:219 — untouched). The ground `MockModule::
/// get_usage()` returns `INSPECT` (base_tracker.cc :215-:216), carried by
/// `C_USAGE_INSPECT` (codec_module.rs:276); the port's `ModuleView` trait
/// (base_tracker.rs :182-:219) has no `get_usage` method and CANNOT gain
/// one (the forbidden tests/base_tracker_parity_test.rs:270 `impl
/// ModuleView for MockModule` would break), so the Usage faces ride as
/// cited consts here + the base_tracker deviation note rather than a trait
/// extension.
pub const PERF_MON_USAGE: u32 = C_USAGE_GLOBAL;

/// cc :47-:56 `static const Parameter module_params[]` — the TWO named
/// rows (name/pegs) + the `{ nullptr, Parameter::PT_MAX, … }` terminator
/// (cc :55). This is the PT_LIST sub-table for the `modules` row of
/// `S_PARAMS`; the sub-table LINK stays LEFT-OPEN with the unported range
/// seat (framework/parameter.rs :40-:41), so this lands as the standalone
/// data seat. Range/help strings ride cited comments (the landed Parameter
/// face omits both seats).
pub static MODULE_PARAMS: [Parameter; 3] = [
    // cc :49-:50 `{ "name", Parameter::PT_STRING, nullptr, nullptr, "name of the module" }`
    Parameter { name: Some("name"), ptype: PtType::PtString, deflt: None },
    // cc :52-:53 `{ "pegs", Parameter::PT_STRING, nullptr, nullptr, "list of statistics to track or empty for all counters" }`
    Parameter { name: Some("pegs"), ptype: PtType::PtString, deflt: None },
    // cc :55 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },
];

/// cc :58-:114 `static const Parameter s_params[]` — the FOURTEEN named
/// config rows + the `{ nullptr, Parameter::PT_MAX, … }` terminator
/// (cc :113). The range/help strings ride cited comments (the landed
/// Parameter face omits the range + help seats; the memory_module.rs
/// :126-:127 precedent). The `modules` row's PT_LIST range seat (the
/// `module_params*` sub-table link) stays LEFT-OPEN with the unported
/// range seat.
pub static S_PARAMS: [Parameter; 15] = [
    // cc :60-:61 `{ "base", Parameter::PT_BOOL, nullptr, "true", "enable base statistics" }`
    Parameter { name: Some("base"), ptype: PtType::PtBool, deflt: Some("true") },
    // cc :63-:64 `{ "cpu", Parameter::PT_BOOL, nullptr, "false", "enable cpu statistics" }`
    Parameter { name: Some("cpu"), ptype: PtType::PtBool, deflt: Some("false") },
    // cc :66-:67 `{ "flow", Parameter::PT_BOOL, nullptr, "false", "enable traffic statistics" }`
    Parameter { name: Some("flow"), ptype: PtType::PtBool, deflt: Some("false") },
    // cc :69-:70 `{ "flow_ip", Parameter::PT_BOOL, nullptr, "false", "enable statistics on host pairs" }`
    Parameter { name: Some("flow_ip"), ptype: PtType::PtBool, deflt: Some("false") },
    // cc :72-:73 `{ "flow_ip_all", Parameter::PT_BOOL, nullptr, "false", "enable every stat of flow_ip profiling on host pairs" }`
    Parameter { name: Some("flow_ip_all"), ptype: PtType::PtBool, deflt: Some("false") },
    // cc :75-:76 `{ "packets", Parameter::PT_INT, "0:max32", "10000", "minimum packets to report" }`
    Parameter { name: Some("packets"), ptype: PtType::PtInt, deflt: Some("10000") },
    // cc :78-:79 `{ "seconds", Parameter::PT_INT, "0:max32", "60", "report interval" }`
    Parameter { name: Some("seconds"), ptype: PtType::PtInt, deflt: Some("60") },
    // cc :81-:82 `{ "flow_ip_memcap", Parameter::PT_INT, "236:maxSZ", "52428800", "maximum memory in bytes for flow tracking" }`
    Parameter { name: Some("flow_ip_memcap"), ptype: PtType::PtInt, deflt: Some("52428800") },
    // cc :84-:85 `{ "max_file_size", Parameter::PT_INT, "4096:max53", "1073741824", "files will be rolled over if they exceed this size" }`
    Parameter { name: Some("max_file_size"), ptype: PtType::PtInt, deflt: Some("1073741824") },
    // cc :87-:88 `{ "flow_ports", Parameter::PT_INT, "0:65535", "1023", "maximum ports to track" }`
    Parameter { name: Some("flow_ports"), ptype: PtType::PtInt, deflt: Some("1023") },
    // cc :90-:91 `{ "output", Parameter::PT_ENUM, "file | console", "file", "output location for stats" }`
    Parameter { name: Some("output"), ptype: PtType::PtEnum, deflt: Some("file") },
    // cc :93-:94 `{ "modules", Parameter::PT_LIST, module_params, nullptr, "gather statistics from the specified modules" }`
    // (the module_params* range seat stays LEFT-OPEN — unported range seat)
    Parameter { name: Some("modules"), ptype: PtType::PtList, deflt: None },
    // cc :96-:97 `{ "format", Parameter::PT_ENUM, "csv | text | json", "csv", "output format for stats" }`
    Parameter { name: Some("format"), ptype: PtType::PtEnum, deflt: Some("csv") },
    // cc :99-:100 `{ "summary", Parameter::PT_BOOL, nullptr, "false", "output summary at shutdown" }`
    Parameter { name: Some("summary"), ptype: PtType::PtBool, deflt: Some("false") },
    // cc :113 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },
];
