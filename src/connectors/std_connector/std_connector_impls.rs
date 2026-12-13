// Phase 3 unit 19 — std_connector pure-config subset.
//
// Additive landing of the config mass of ground
// connectors/std_connector/std_connector.h (112 L / 3,490 B /
// md5 ec7cb5eab441d57e7410dedf0ec21d9f) and
// connectors/std_connector/std_connector.cc (322 L / 9,137 B /
// md5 8490e1851cdd5b235ed58c50032a06fb).
//
// Faces landed (pure-config subset):
//   - S_NAME / S_HELP                    std_connector.h :33-:34
//   - StdConnectorConfig                 std_connector.h :40-:45
//   - CONN_RECEIVE / CONN_TRANSMIT / CONN_DUPLEX  (ConnectorDirection enum)
//   - STD_CONNECTOR_PARAMS               std_connector.cc :53-:68 (4 rows + PT_MAX)
//   - STD_CONNECTOR_PEGS                 std_connector.cc :70-:76 (3 rows + END)
//   - std_connector_begin                std_connector.cc :85-:111
//   - std_connector_set                  std_connector.cc :113-:141
//   - std_connector_end                  std_connector.cc :143-:149
//
// DEFERRED (no Rust seat) — documented in wiki Deviations:
//   - StdConnectorCommon / StdConnector  std_connector.h :84-:108:
//     runtime connector faces (transmit/receive/flush) need Ring2, TextLog,
//     and the Buffer seat; deferred to a later unit.
//   - get_counts reinterpret_cast       std_connector.cc :157-:158:
//     layout-alias face, unported (unit-12 posture).
//   - std_connector_api / std_connector[]  std_connector.cc :291-:322:
//     api-export tables; deferred to the api-export unit.

#![allow(dead_code)]

use crate::framework::counts::{CountType, PegInfo};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

// ---------------------------------------------------------------------------
// std_connector.h :33-:34 — S_NAME / S_HELP
// ---------------------------------------------------------------------------

/// Ground: sc_h :33-:34
/// #define S_NAME "std_connector"
/// #define S_HELP "implement the stdout/stdin based connector"
pub const S_NAME: &str = "std_connector";
pub const S_HELP: &str = "implement the stdout/stdin based connector";

// ---------------------------------------------------------------------------
// std_connector.h :40-:45 — StdConnectorConfig
// ---------------------------------------------------------------------------

/// Connector direction enum (ground: framework/connector.h).
/// Ground: sc_h :42-:44 (direction field)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ConnectorDirection {
    Receive = 0,    // CONN_RECEIVE
    Transmit = 1,   // CONN_TRANSMIT
    Duplex = 2,     // CONN_DUPLEX
}

/// Ground: sc_h :40-:45
/// class StdConnectorConfig : public snort::ConnectorConfig
/// {
/// public:
///     uint32_t buffer_size = 0;
///     StdConnectorBuffer* buffer = nullptr;
///     std::string output = "stdout";
/// };
#[derive(Clone, Debug)]
pub struct StdConnectorConfig {
    pub buffer_size: u32,
    pub output: String,
    pub direction: ConnectorDirection,
    pub connector_name: String,
}

impl Default for StdConnectorConfig {
    fn default() -> Self {
        Self {
            buffer_size: 0,
            output: "stdout".to_string(),
            direction: ConnectorDirection::Transmit,
            connector_name: String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// std_connector.cc :53-:68 — STD_CONNECTOR_PARAMS
// ---------------------------------------------------------------------------

/// Ground: sc_cc :53-:68
/// static const Parameter std_connector_params[] =
/// {
///     { "connector", Parameter::PT_STRING, nullptr, nullptr, "connector name" },
///     { "direction", Parameter::PT_ENUM, "receive | transmit | duplex", nullptr, "usage" },
///     { "buffer_size", Parameter::PT_INT, "0:max32", "0", "per-instance buffer size..." },
///     { "redirect", Parameter::PT_STRING, nullptr, nullptr, "output file name..." },
///     { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
/// };
pub const STD_CONNECTOR_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("connector"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("direction"),
        ptype: PtType::PtEnum,
        deflt: None,
    },
    Parameter {
        name: Some("buffer_size"),
        ptype: PtType::PtInt,
        deflt: Some("0"),
    },
    Parameter {
        name: Some("redirect"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: None,  // terminator
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// std_connector.cc :70-:76 — STD_CONNECTOR_PEGS
// ---------------------------------------------------------------------------

/// Ground: sc_cc :70-:76
/// static const PegInfo std_connector_pegs[] =
/// {
///     { CountType::SUM, "messages_received", "total number of messages received" },
///     { CountType::SUM, "messages_transmitted", "total number of messages transmitted" },
///     { CountType::SUM, "messages_stalled", "total number of messages attempted..." },
///     { CountType::END, nullptr, nullptr }
/// };
pub const STD_CONNECTOR_PEGS: &[PegInfo] = &[
    PegInfo {
        peg_type: CountType::Sum,
        name: "messages_received",
        help: "total number of messages received",
    },
    PegInfo {
        peg_type: CountType::Sum,
        name: "messages_transmitted",
        help: "total number of messages transmitted",
    },
    PegInfo {
        peg_type: CountType::Sum,
        name: "messages_stalled",
        help: "total number of messages attempted for transmission but overflowed",
    },
    PegInfo {
        peg_type: CountType::End,
        name: "",
        help: "",
    },
];

// ---------------------------------------------------------------------------
// std_connector.cc :85-:111 — std_connector_begin
// ---------------------------------------------------------------------------

/// Ground: sc_cc :85-:111
/// bool StdConnectorModule::begin(const char* mod, int idx, SnortConfig*)
/// {
///     if (idx == 0 and strcmp(mod, "std_connector") == 0)
///     {
///         auto out_conn = std::make_unique<StdConnectorConfig>();
///         out_conn->direction = Connector::CONN_TRANSMIT;
///         out_conn->connector_name = "stdout";
///         out_conn->buffer_size = 0;
///         config_set.push_back(std::move(out_conn));
///         // ... in_conn (RECEIVE/stdin), io_conn (DUPLEX/stdio) ...
///     }
///     if ( !config )
///         config = std::make_unique<StdConnectorConfig>();
///     return true;
/// }
///
/// Lands the default-creation posture: when idx==0 and mod=="std_connector",
/// three default configs are created (stdout/transmit, stdin/receive, stdio/duplex).
/// The actual config_set vector is managed by the caller; this function returns
/// the three defaults and signals whether to create the working config.
pub fn std_connector_begin(
    mod_name: &str,
    idx: usize,
    config: &mut Option<StdConnectorConfig>,
) -> (bool, Vec<StdConnectorConfig>) {
    let mut defaults = Vec::new();

    if idx == 0 && mod_name == S_NAME {
        // Ground: sc_cc :89-:93 — out_conn
        defaults.push(StdConnectorConfig {
            direction: ConnectorDirection::Transmit,
            connector_name: "stdout".to_string(),
            buffer_size: 0,
            output: "stdout".to_string(),
        });

        // Ground: sc_cc :95-:98 — in_conn
        defaults.push(StdConnectorConfig {
            direction: ConnectorDirection::Receive,
            connector_name: "stdin".to_string(),
            buffer_size: 0,
            output: "stdout".to_string(),
        });

        // Ground: sc_cc :100-:104 — io_conn
        defaults.push(StdConnectorConfig {
            direction: ConnectorDirection::Duplex,
            connector_name: "stdio".to_string(),
            buffer_size: 0,
            output: "stdout".to_string(),
        });
    }

    // Ground: sc_cc :107-:108 — create working config if not exists
    if config.is_none() {
        *config = Some(StdConnectorConfig::default());
    }

    (true, defaults)
}

// ---------------------------------------------------------------------------
// std_connector.cc :113-:141 — std_connector_set
// ---------------------------------------------------------------------------

/// Ground: sc_cc :113-:141
/// bool StdConnectorModule::set(const char*, Value& v, SnortConfig*)
/// {
///     if ( v.is("connector") )
///         config->connector_name = v.get_string();
///     else if ( v.is("direction") )
///     {
///         switch ( v.get_uint8() )
///         {
///         case 0: config->direction = Connector::CONN_RECEIVE; break;
///         case 1: config->direction = Connector::CONN_TRANSMIT; break;
///         case 2: config->direction = Connector::CONN_DUPLEX; break;
///         default: return false;
///         }
///     }
///     else if ( v.is("buffer_size") )
///         config->buffer_size = v.get_uint32();
///     else if ( v.is("redirect") )
///         config->output = v.get_string();
///     return true;
/// }
pub fn std_connector_set(config: &mut StdConnectorConfig, v: &Value) -> bool {
    if v.is("connector") {
        let s = v.get_string();
        config.connector_name = String::from_utf8_lossy(s).to_string();
    } else if v.is("direction") {
        match v.get_uint8() {
            0 => config.direction = ConnectorDirection::Receive,
            1 => config.direction = ConnectorDirection::Transmit,
            2 => config.direction = ConnectorDirection::Duplex,
            _ => return false,
        }
    } else if v.is("buffer_size") {
        config.buffer_size = v.get_uint32();
    } else if v.is("redirect") {
        let s = v.get_string();
        config.output = String::from_utf8_lossy(s).to_string();
    }

    true
}

// ---------------------------------------------------------------------------
// std_connector.cc :143-:149 — std_connector_end
// ---------------------------------------------------------------------------

/// Ground: sc_cc :143-:149
/// bool StdConnectorModule::end(const char*, int idx, SnortConfig*)
/// {
///     if (idx != 0)
///         config_set.push_back(std::move(config));
///     return true;
/// }
///
/// Lands the config-finalization posture: when idx!=0, the working config
/// is moved into config_set by the caller. This function signals whether
/// the config should be kept.
pub fn std_connector_end(idx: usize) -> bool {
    // Ground: sc_cc :145-:146 — if idx != 0, push config to config_set
    // The actual push is managed by the caller; we return true to signal success.
    idx != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s_name_matches_ground() {
        assert_eq!(S_NAME, "std_connector");
        assert_eq!(S_HELP, "implement the stdout/stdin based connector");
    }

    #[test]
    fn params_shape_matches_ground() {
        assert_eq!(STD_CONNECTOR_PARAMS.len(), 5); // 4 rows + PT_MAX terminator
        assert_eq!(STD_CONNECTOR_PARAMS[0].name, Some("connector"));
        assert_eq!(STD_CONNECTOR_PARAMS[1].name, Some("direction"));
        assert_eq!(STD_CONNECTOR_PARAMS[2].name, Some("buffer_size"));
        assert_eq!(STD_CONNECTOR_PARAMS[3].name, Some("redirect"));
        assert_eq!(STD_CONNECTOR_PARAMS[4].name, None); // terminator
        assert_eq!(STD_CONNECTOR_PARAMS[4].ptype, PtType::PtMax);
    }

    #[test]
    fn pegs_shape_matches_ground() {
        assert_eq!(STD_CONNECTOR_PEGS.len(), 4); // 3 rows + END terminator
        assert_eq!(STD_CONNECTOR_PEGS[0].name, "messages_received");
        assert_eq!(STD_CONNECTOR_PEGS[1].name, "messages_transmitted");
        assert_eq!(STD_CONNECTOR_PEGS[2].name, "messages_stalled");
        assert_eq!(STD_CONNECTOR_PEGS[3].peg_type, CountType::End);
    }

    #[test]
    fn begin_creates_defaults_when_idx_zero() {
        let mut config = None;
        let (ok, defaults) = std_connector_begin("std_connector", 0, &mut config);
        assert!(ok);
        assert_eq!(defaults.len(), 3);
        assert_eq!(defaults[0].connector_name, "stdout");
        assert_eq!(defaults[0].direction, ConnectorDirection::Transmit);
        assert_eq!(defaults[1].connector_name, "stdin");
        assert_eq!(defaults[1].direction, ConnectorDirection::Receive);
        assert_eq!(defaults[2].connector_name, "stdio");
        assert_eq!(defaults[2].direction, ConnectorDirection::Duplex);
        assert!(config.is_some());
    }

    #[test]
    fn begin_no_defaults_when_idx_nonzero() {
        let mut config = None;
        let (ok, defaults) = std_connector_begin("std_connector", 1, &mut config);
        assert!(ok);
        assert_eq!(defaults.len(), 0);
        assert!(config.is_some());
    }

    #[test]
    fn end_returns_true_when_idx_nonzero() {
        assert!(!std_connector_end(0)); // idx == 0 → false
        assert!(std_connector_end(1));  // idx != 0 → true
    }
}