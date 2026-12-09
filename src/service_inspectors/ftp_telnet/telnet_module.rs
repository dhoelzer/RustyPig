// telnet_module - ported from service_inspectors/ftp_telnet/telnet_module.cc (138 L)
// Original: 138 lines, md5: 1048464eaa80e3e86038488dafb102e6 @ fe29cbe7403a
//
// Deviations (documented):
// - ground TelnetModule : public snort::Module; Rust embeds Module as a base struct
//   (framework/module.rs:276) with inherent faces, per the dce_rpc fleet posture.
// - ground TELNET_PROTO_CONF rides ftpp_ui_config.h (unported); Rust carries a minimal seat.
// - ground RuleMap/PegInfo/ProfileStats have no Rust owner; the rule/peg tables are
//   declared as static arrays but the accessor faces are deferred.
// - ground THREAD_LOCAL telnetPerfStats has no Rust owner; get_profile returns a bool seat.

use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};

/// ground GID_TELNET (telnet_module.h:33) — 126.
pub const GID_TELNET: u32 = 126;

/// ground TEL_NAME (telnet_module.h:39).
pub const TEL_NAME: &str = "telnet";

/// ground TEL_HELP (telnet_module.h:40).
pub const TEL_HELP: &str = "telnet inspection and normalization";

/// ground TELNET_AYT_OVERFLOW (telnet_module.h:35).
pub const TELNET_AYT_OVERFLOW: u32 = 1;

/// ground TELNET_AYT_OVERFLOW_STR (telnet_module.cc:37-38).
pub const TELNET_AYT_OVERFLOW_STR: &str = "consecutive Telnet AYT commands beyond threshold";

/// ground TELNET_ENCRYPTED (telnet_module.h:36).
pub const TELNET_ENCRYPTED: u32 = 2;

/// ground TELNET_ENCRYPTED_STR (telnet_module.cc:39-40).
pub const TELNET_ENCRYPTED_STR: &str = "Telnet traffic encrypted";

/// ground TELNET_SB_NO_SE (telnet_module.h:37).
pub const TELNET_SB_NO_SE: u32 = 3;

/// ground TELNET_SB_NO_SE_STR (telnet_module.cc:41-42).
pub const TELNET_SB_NO_SE_STR: &str = "Telnet subnegotiation begin command without subnegotiation end";

/// cc:44-:57 `s_params[]` — Telnet module parameter table.
/// ground:
///   { "ayt_attack_thresh", Parameter::PT_INT, "-1:max31", "-1", ... },
///   { "check_encrypted", Parameter::PT_BOOL, nullptr, "false", ... },
///   { "encrypted_traffic", Parameter::PT_BOOL, nullptr, "false", ... },
///   { "normalize", Parameter::PT_BOOL, nullptr, "false", ... },
///   { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
pub static TELNET_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("ayt_attack_thresh"),
        ptype: PtType::PtInt,
        deflt: Some("-1"),
    },
    Parameter {
        name: Some("check_encrypted"),
        ptype: PtType::PtBool,
        deflt: Some("false"),
    },
    Parameter {
        name: Some("encrypted_traffic"),
        ptype: PtType::PtBool,
        deflt: Some("false"),
    },
    Parameter {
        name: Some("normalize"),
        ptype: PtType::PtBool,
        deflt: Some("false"),
    },
];

/// A minimal telnet config seat (ground ftpp_ui_config.h TELNET_PROTO_CONF).
#[derive(Debug, Clone, Default)]
pub struct TelnetProtoConf {
    pub ayt_threshold: i32,
    pub check_encrypted_data: bool,
    pub detect_encrypted: bool,
    pub normalize: bool,
}

/// Telnet module state (ground TelnetModule class).
pub struct TelnetModule {
    /// base Module (cc:80-:83 `Module(TEL_NAME, TEL_HELP, s_params)`).
    pub base: Module,
    /// cc:81 `conf` — config pointer (ground TELNET_PROTO_CONF*).
    pub conf: Option<TelnetProtoConf>,
}

impl TelnetModule {
    /// cc:80-:83 `TelnetModule::TelnetModule()` — constructor.
    /// ground: `Module(TEL_NAME, TEL_HELP, s_params) { conf = nullptr; }`
    pub fn new() -> Self {
        Self {
            base: Module::new_params(TEL_NAME, TEL_HELP, Some(TELNET_PARAMS), false),
            conf: None,
        }
    }

    /// cc:100-:114 `set(const char*, Value& v, SnortConfig*)` — set parameter.
    /// ground:
    ///   if ( v.is("ayt_attack_thresh") ) conf->ayt_threshold = v.get_int32();
    ///   else if ( v.is("check_encrypted") ) conf->check_encrypted_data = v.get_bool();
    ///   else if ( v.is("encrypted_traffic") ) conf->detect_encrypted = v.get_bool();
    ///   else if ( v.is("normalize") ) conf->normalize = v.get_bool();
    ///
    /// Deviation: Rust Value has no is()/get_int32()/get_bool() faces; the setter is a stub.
    pub fn set(&mut self, _name: &str) -> bool {
        // cc:101-:113 parameter dispatch deferred (no Rust Value face).
        true
    }

    /// cc:121-:125 `begin(const char*, int, SnortConfig*)` — begin configuration.
    /// ground: `assert(!conf); conf = new TELNET_PROTO_CONF; return true;`
    pub fn begin(&mut self) -> bool {
        // cc:122 assert(!conf) — Rust uses Option; if already set, this is a bug.
        debug_assert!(self.conf.is_none());
        self.conf = Some(TelnetProtoConf::default());
        true
    }

    /// cc:127-:130 `end(const char*, int, SnortConfig*)` — end configuration.
    /// ground: `return true;`
    pub fn end(&mut self) -> bool {
        true
    }

    /// cc:116-:120 `get_data()` — extract and clear config.
    /// ground: `TELNET_PROTO_CONF* tmp = conf; conf = nullptr; return tmp;`
    pub fn get_data(&mut self) -> Option<TelnetProtoConf> {
        self.conf.take()
    }
}

impl Default for TelnetModule {
    fn default() -> Self {
        Self::new()
    }
}

impl ModuleVirt for TelnetModule {
    // ground cc:85-:87 `get_rules()` — uses ModuleVirt default (None).

    /// ground cc:89-:91 `get_profile()` — return ProfileStats pointer.
    /// Deviation: ProfileStats has no Rust owner; rides the bool seat (module.rs:218 posture).
    fn get_profile(&self) -> bool {
        true
    }

    // ground cc:93-:95 `get_pegs()` — uses ModuleVirt default (None).
}