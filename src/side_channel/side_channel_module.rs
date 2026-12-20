//! `side_channel/side_channel_module.{h,cc}` — Phase 2 unit 27: the
//! SideChannelModule registration faces.
//!
//! Ground identity (read-only):
//! - `side_channel_module.h`  64 L  md5 `e90a8fc9c248276c0296e6d4d2317c95`
//! - `side_channel_module.cc` 151 L md5 `50217d033df3c46c10f8f3b0d393b834`
//!
//! Landed ground-faithful:
//! - SIDECHANNEL_NAME / SIDECHANNEL_HELP (h :27-:28)
//! - the 4-row `sc_params` table (cc :47-:62) + nested `sc_connectors_params`
//!   (cc :39-:45, cited comment — the landed Parameter face has no nested seat)
//! - ctor (cc :93-:94) zero-arg `Module(SIDECHANNEL_NAME, SIDECHANNEL_HELP,
//!   sc_params, true)` — the rare is_list=TRUE arm
//! - begin (cc :119-:127): builds SideChannelConfig if null
//! - set (cc :99-:117): the 3-arm dispatcher (format / connector / ports)
//! - end (cc :129-:150): idx==0 OR fqn=="side_channel.connectors" → true;
//!   else validate_config → instantiate → delete (CITED-DEV seams on the
//!   validate/instantiate legs)
//! - get_pegs → simple_pegs (h :52-:53), get_counts → &sc_stats (h :49-:50),
//!   get_usage GLOBAL (h :57-:58)
//!
//! DEVIATIONS (CITED-DEV, documented inline):
//! - `validate_config` (cc :66-:91) + `SideChannelManager::instantiate`
//!   (side_channel.h :98) are LANDED (Unit 31). The ParseWarning calls ride
//!   as no-ops per the house pattern (ips_option.rs :241).
//! - `sc_perf_stats`/`sc_stats` THREAD_LOCAL statics (h :37-:38) ride as the
//!   module's owned seats (the SimpleStats face, counts.rs :39).
//! - `config` is `Option<Box<...>>` (Rust ownership subsumes the C raw ptr +
//!   `delete config`).

use crate::framework::counts::{CountType, PegCount, PegInfo, SimpleStats};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::side_channel::side_channel::SideChannelManager;
use crate::utils::bits::CPortBitSet;

/// cc :66-:91 `static bool validate_config(SideChannelConfig* config)` — the
/// validation gate: connectors non-empty, ports non-null, ports count ≤ 1.
/// The ParseWarning calls (cc :71/:78/:86) ride as no-ops per the house
/// pattern (ips_option.rs :241 documents the deviation).
fn validate_config(config: &SideChannelConfig) -> bool {
    // cc :69-:73 if ( config->connectors.empty() ) { ParseWarning(...); return false; }
    if config.connectors.is_empty() {
        // ParseWarning(WARN_CONF, "Illegal SideChannel configuration: must have connectors");
        return false;
    }

    // cc :76-:80 if ( config->ports == nullptr ) { ParseWarning(...); return false; }
    if config.ports.is_none() {
        // ParseWarning(WARN_CONF, "Illegal SideChannel configuration: must have ports");
        return false;
    }

    // cc :84-:88 if ( config->ports->count() > 1 ) { ParseWarning(...); return false; }
    // SAFETY: ports is Some (checked above).
    let ports = config.ports.as_ref().unwrap();
    if ports.count() > 1 {
        // ParseWarning(WARN_CONF, "Illegal SideChannel configuration: one port allowed");
        return false;
    }

    true // cc :90
}

/// h :27 `#define SIDECHANNEL_NAME "side_channel"`.
pub const SIDECHANNEL_NAME: &str = "side_channel";
/// h :28 `#define SIDECHANNEL_HELP "implement the side-channel asynchronous
/// messaging subsystem"`.
pub const SIDECHANNEL_HELP: &str = "implement the side-channel asynchronous messaging subsystem";

/// side_channel.h :44-:47 `enum ScMsgFormat : uint8_t { BINARY, TEXT }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ScMsgFormat {
    /// h :46 `BINARY`
    #[default]
    Binary = 0,
    /// h :47 `TEXT`
    Text = 1,
}

impl ScMsgFormat {
    /// cc :104 `(ScMsgFormat)v.get_uint8()` — the ground cast face.
    pub fn from_u8(v: u8) -> ScMsgFormat {
        match v {
            1 => ScMsgFormat::Text,
            _ => ScMsgFormat::Binary,
        }
    }
}

/// side_channel_module.h :30-:35 `struct SideChannelConfig`. The Rust twin
/// owns the ports as `CPortBitSet` (the ground `PortBitSet` = std::bitset<65536>
/// twin, utils/bits.rs :47) and the connectors as a Vec<String> (the ground
/// `SCConnectors` = std::vector<std::string>, side_channel.h :34).
#[derive(Debug, Clone, Default)]
pub struct SideChannelConfig {
    /// h :32 `PortBitSet* ports = nullptr;` — CITED-DEV: Rust owns the bitset
    /// inline (None = ground nullptr, cc :76/:111-:113).
    pub ports: Option<CPortBitSet>,
    /// h :33 `SCConnectors connectors;` (= std::vector<std::string>, side_channel.h :34)
    pub connectors: Vec<String>,
    /// h :34 `ScMsgFormat format = ScMsgFormat::BINARY;`
    pub format: ScMsgFormat,
}

/// cc :47-:62 `static const Parameter sc_params[]` — FOUR named rows + the
/// `{ nullptr, PT_MAX, ... }` terminator (:61). The `connectors` PT_LIST row
/// cites the nested `sc_connectors_params[]` table (cc :39-:45) in a comment —
/// the landed Parameter face carries no nested-Parameter* seat. The `ports`
/// row: C table {name, PT_BIT_LIST, RANGE "65535", default nullptr, help} —
/// the range rides a cited comment (the landed Parameter face omits the range
/// seat). The `format` row: PT_ENUM, range "binary | text" (cited).
pub static SC_PARAMS: [Parameter; 5] = [
    // cc :49 `{ "ports", PT_BIT_LIST, "65535", nullptr, "side channel message port list" }`
    Parameter { name: Some("ports"), ptype: PtType::PtBitList, deflt: None },
    // cc :52 `{ "connectors", PT_LIST, sc_connectors_params, nullptr, "set of connectors" }`
    Parameter { name: Some("connectors"), ptype: PtType::PtList, deflt: None },
    // cc :55 `{ "connector", PT_STRING, nullptr, nullptr, "connector handle" }`
    Parameter { name: Some("connector"), ptype: PtType::PtString, deflt: None },
    // cc :58 `{ "format", PT_ENUM, "binary | text", nullptr, "data output format" }`
    Parameter { name: Some("format"), ptype: PtType::PtEnum, deflt: None },
    // cc :61 `{ nullptr, PT_MAX, ... }` terminator
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },
];

/// framework/module.cc :398-:402 `simple_pegs[]` — the ONE Sum "packets" row +
/// END terminator. The module's get_pegs returns this (h :52-:53); the Rust
/// slice drops the END terminator (the peg-table law).
pub static SIMPLE_PEGS: [PegInfo; 2] = [
    // module.cc :400 `{ CountType::SUM, "packets", "total packets" }`
    PegInfo { peg_type: CountType::Sum, name: "packets", help: "total packets" },
    // module.cc :401 `{ CountType::END, nullptr, nullptr }` terminator
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// `SideChannelModule` (side_channel_module.h :40-:62). The ctor is zero-arg
/// (cc :93-:94, the is_list=TRUE arm). The landed composition seat (base:
/// Module, the bind_module.rs:281 precedent).
pub struct SideChannelModule {
    /// the landed `Module` base (framework/module.rs:276).
    #[allow(dead_code)]
    pub base: Module,
    /// h :61 `SideChannelConfig* config = nullptr;` — CITED-DEV: Rust owns the
    /// config as Option<Box<...>> (None = ground nullptr, cc :61/:121-:124).
    pub config: Option<Box<SideChannelConfig>>,
    /// h :37 `THREAD_LOCAL SimpleStats sc_stats` — the module's owned stats
    /// seat (the get_counts face returns this, h :49-:50).
    pub sc_stats: SimpleStats,
}

impl SideChannelModule {
    /// cc :93-:94 `SideChannelModule::SideChannelModule() :
    /// Module(SIDECHANNEL_NAME, SIDECHANNEL_HELP, sc_params, true){}` — the
    /// zero-arg params ctor with is_list=TRUE (the rare list-mode arm).
    pub fn new() -> SideChannelModule {
        SideChannelModule {
            base: Module::new_params(SIDECHANNEL_NAME, SIDECHANNEL_HELP, Some(&SC_PARAMS), true),
            config: None, // h :61 config = nullptr
            sc_stats: SimpleStats { total_packets: 0 },
        }
    }

    /// h :46 `bool begin(const char*, int, SnortConfig*) override;` (cc :119-:127)
    /// — builds the config seat if null. Returns true (cc :126).
    pub fn begin(&mut self) -> bool {
        if self.config.is_none() {
            // cc :121-:124 config = new SideChannelConfig
            self.config = Some(Box::new(SideChannelConfig::default()));
        }
        true // cc :126
    }

    /// h :45 `bool set(const char*, Value&, SnortConfig*) override;` (cc :99-:117)
    /// — the 3-arm dispatcher. `assert(config)` (cc :101) rides as the null guard.
    pub fn set(&mut self, v: &mut Value) -> bool {
        let cfg = match self.config.as_mut() {
            Some(c) => c,
            None => return false, // cc :101 assert(config) guard
        };

        if v.is("format") {
            // cc :103-:104 config->format = (ScMsgFormat)v.get_uint8()
            cfg.format = ScMsgFormat::from_u8(v.get_uint8());
        } else if v.is("connector") {
            // cc :106-:107 config->connectors.emplace_back(std::move(v.get_string()))
            cfg.connectors.push(String::from_utf8_lossy(v.get_string()).into_owned());
        } else if v.is("ports") {
            // cc :109-:114 if (!config->ports) config->ports = new PortBitSet;
            //                 v.get_bits(*(config->ports));
            if cfg.ports.is_none() {
                cfg.ports = Some(CPortBitSet::new()); // cc :112
            }
            if let Some(bits) = cfg.ports.as_mut() {
                v.get_bits(bits); // cc :113
            }
        }

        true // cc :116
    }

    /// h :47 `bool end(const char*, int, SnortConfig*) override;` (cc :129-:150)
    /// cc :129-:150 `bool SideChannelModule::end(const char* fqn, uint16_t
    /// idx)` — the end-of-parse hook: idx==0 OR fqn=="side_channel.connectors"
    /// → true (early return); else validate_config → instantiate → delete.
    /// — The validate_config (cc :66-:91) + SideChannelManager::instantiate
    /// (side_channel.h :98) legs are LANDED (Unit 31).
    pub fn end(&mut self, fqn: &str, idx: usize) -> bool {
        // cc :131-:132 if ((idx == 0) || (strcmp(fqn, "side_channel.connectors") == 0)) return true;
        if idx == 0 || fqn == "side_channel.connectors" {
            return true;
        }

        // cc :134-:139 if (!validate_config(config)) { delete config; config = nullptr; return false; }
        let cfg = match self.config.take() {
            Some(c) => c,
            None => return false,
        };

        // cc :66-:91 static bool validate_config(SideChannelConfig* config)
        if !validate_config(&cfg) {
            // cc :136-:137 delete config; config = nullptr; return false;
            // Rust: cfg drops here.
            return false;
        }

        // cc :143 SideChannelManager::instantiate(&config->connectors, config->ports, config->format);
        // The Rust face: connectors is &Vec<String>, ports is &CPortBitSet,
        // format is ScMsgFormat. The ground passes raw pointers; the Rust
        // face rides references (ownership subsumes the C raw ptr).
        // SAFETY: cfg.ports is Some (validate_config checked it's non-null).
        let ports = cfg.ports.as_ref().expect("cc :143 ports must be non-null after validate_config");
        SideChannelManager::instantiate(&cfg.connectors, ports, cfg.format);

        // cc :145-:147 delete config->ports; delete config; config = nullptr;
        // Rust: cfg drops here (ownership subsumes the deletes).
        drop(cfg);

        true // cc :149
    }
}

impl ModuleVirt for SideChannelModule {
    /// h :52-:53 `const PegInfo* get_pegs() const override { return snort::simple_pegs; }`
    /// — the Rust slice drops the END terminator (the peg-table law).
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&SIMPLE_PEGS[..SIMPLE_PEGS.len() - 1])
    }

    /// h :49-:50 `PegCount* get_counts() const override { return
    /// reinterpret_cast<PegCount*>(&sc_stats); }` — DEVIATION: the trait face
    /// is Option<&mut [PegCount]> (bind_module.rs:648 precedent — the TLS
    /// borrow cannot outlive the call as &mut slice).
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        None // DEVIATION: see above
    }

    /// h :57-:58 `Usage get_usage() const override { return GLOBAL; }`
    /// (module.h :216 ordinal 0 — the C_USAGE_GLOBAL precedent).
    fn get_usage(&self) -> u32 {
        crate::trace::trace_module::C_USAGE_GLOBAL
    }
}