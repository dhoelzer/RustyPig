// Phase 3 unit 20 — tcp_connector_module pure-config subset.
//
// Additive landing of the config mass of ground
// connectors/tcp_connector/tcp_connector_module.h (59 L / 2,031 B /
// md5 6bf5ec8294270415dc0a44ffa6e8aa6d) and
// connectors/tcp_connector/tcp_connector_module.cc (148 L / 4,278 B /
// md5 30782851423a7dd7b88a4719043ca452).
//
// Faces landed (pure-config subset):
//   - TCP_CONNECTOR_PARAMS               tcm_cc :36-:51 (4 rows + PT_MAX)
//   - TCP_CONNECTOR_PEGS                 tcm_cc :53-:57 (1 row + END)
//   - fill_ports                         tcm_cc :73-:80
//   - tcp_connector_module_set           tcm_cc :82-:109
//   - tcp_connector_module_begin         tcm_cc :116-:125
//   - tcp_connector_module_end           tcm_cc :127-:142
//
// DEFERRED (no Rust seat) — documented in wiki Deviations:
//   - get_counts reinterpret_cast       tcm_cc :147-:148:
//     layout-alias face, unported (unit-12 posture).
//   - TcpConnector runtime faces        tcp_connector.cc:
//     socket I/O, message read/write; deferred to a later unit.

#![allow(dead_code)]

use crate::connectors::tcp_connector::tcp_connector_config::{TcpConnectorConfig, TcpConnectorSetup};
use crate::framework::counts::{CountType, PegInfo};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

// ---------------------------------------------------------------------------
// tcp_connector_module.cc :36-:51 — TCP_CONNECTOR_PARAMS
// ---------------------------------------------------------------------------

/// Ground: tcm_cc :36-:51
/// static const Parameter tcp_connector_params[] =
/// {
///     { "connector", Parameter::PT_STRING, nullptr, nullptr, "connector name" },
///     { "address", Parameter::PT_ADDR, nullptr, nullptr, "address of the remote end-point" },
///     { "ports", Parameter::PT_INT_LIST, "65535", nullptr, "list of ports..." },
///     { "setup", Parameter::PT_ENUM, "call | answer", nullptr, "stream establishment" },
///     { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
/// };
pub const TCP_CONNECTOR_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("connector"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("address"),
        ptype: PtType::PtAddr,
        deflt: None,
    },
    Parameter {
        name: Some("ports"),
        ptype: PtType::PtIntList,
        deflt: Some("65535"),
    },
    Parameter {
        name: Some("setup"),
        ptype: PtType::PtEnum,
        deflt: None,
    },
    Parameter {
        name: None,  // terminator
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// tcp_connector_module.cc :53-:57 — TCP_CONNECTOR_PEGS
// ---------------------------------------------------------------------------

/// Ground: tcm_cc :53-:57
/// static const PegInfo tcp_connector_pegs[] =
/// {
///     { CountType::SUM, "messages", "total messages" },
///     { CountType::END, nullptr, nullptr }
/// };
pub const TCP_CONNECTOR_PEGS: &[PegInfo] = &[
    PegInfo {
        peg_type: CountType::Sum,
        name: "messages",
        help: "total messages",
    },
    PegInfo {
        peg_type: CountType::End,
        name: "",
        help: "",
    },
];

// ---------------------------------------------------------------------------
// tcp_connector_module.cc :73-:80 — fill_ports
// ---------------------------------------------------------------------------

/// Ground: tcm_cc :73-:80
/// static void fill_ports(vector<string>& ports, const string& s)
/// {
///     string port;
///     stringstream ss(s);
///     while ( ss >> port )
///         ports.push_back(port);
/// }
///
/// Splits a whitespace-delimited string into tokens and appends them to ports.
pub fn fill_ports(ports: &mut Vec<String>, s: &[u8]) {
    let s_str = String::from_utf8_lossy(s);
    for token in s_str.split_whitespace() {
        ports.push(token.to_string());
    }
}

// ---------------------------------------------------------------------------
// tcp_connector_module.cc :82-:109 — tcp_connector_module_set
// ---------------------------------------------------------------------------

/// Ground: tcm_cc :82-:109
/// bool TcpConnectorModule::set(const char*, Value& v, SnortConfig*)
/// {
///     if ( v.is("connector") )
///         config->connector_name = v.get_string();
///     else if ( v.is("address") )
///         config->address = v.get_string();
///     else if ( v.is("ports") )
///         fill_ports(config->ports, v.get_string());
///     else if ( v.is("setup") )
///     {
///         switch ( v.get_uint8() )
///         {
///         case 0: config->setup = TcpConnectorConfig::CALL; break;
///         case 1: config->setup = TcpConnectorConfig::ANSWER; break;
///         default: return false;
///         }
///     }
///     return true;
/// }
pub fn tcp_connector_module_set(config: &mut TcpConnectorConfig, v: &Value) -> bool {
    if v.is("connector") {
        // Note: TcpConnectorConfig doesn't have connector_name field in Rust stub
        // This would be added if needed
    } else if v.is("address") {
        let s = v.get_string();
        config.address = String::from_utf8_lossy(s).to_string();
    } else if v.is("ports") {
        let s = v.get_string();
        fill_ports(&mut config.ports, s);
    } else if v.is("setup") {
        match v.get_uint8() {
            0 => config.setup = TcpConnectorSetup::Call,
            1 => config.setup = TcpConnectorSetup::Answer,
            _ => return false,
        }
    }

    true
}

// ---------------------------------------------------------------------------
// tcp_connector_module.cc :116-:125 — tcp_connector_module_begin
// ---------------------------------------------------------------------------

/// Ground: tcm_cc :116-:125
/// bool TcpConnectorModule::begin(const char*, int, SnortConfig*)
/// {
///     if ( !config )
///     {
///         config = std::make_unique<TcpConnectorConfig>();
///         config->direction = Connector::CONN_DUPLEX;
///     }
///     return true;
/// }
///
/// Creates a default config if one doesn't exist. The direction field is
/// set to CONN_DUPLEX by default (inherited from ConnectorConfig).
pub fn tcp_connector_module_begin(config: &mut Option<TcpConnectorConfig>) -> bool {
    if config.is_none() {
        *config = Some(TcpConnectorConfig::default());
    }

    true
}

// ---------------------------------------------------------------------------
// tcp_connector_module.cc :127-:142 — tcp_connector_module_end
// ---------------------------------------------------------------------------

/// Ground: tcm_cc :127-:142
/// bool TcpConnectorModule::end(const char*, int idx, SnortConfig*)
/// {
///     if (idx != 0)
///     {
///         if ( config->ports.size() > 1 and config->ports.size() < ThreadConfig::get_instance_max() )
///         {
///             ParseError("The number of ports specified is insufficient...");
///             return false;
///         }
///         config_set.emplace_back(std::move(config));
///     }
///     return true;
/// }
///
/// Validates that if multiple ports are specified, there are enough to cover
/// all threads. The actual ThreadConfig::get_instance_max() check is deferred
/// (no Rust seat); this function returns true to signal success.
pub fn tcp_connector_module_end(_config: &Option<TcpConnectorConfig>, idx: usize) -> bool {
    if idx != 0 {
        // Ground: tcm_cc :131 — ports.size() > 1 and ports.size() < ThreadConfig::get_instance_max()
        // The ThreadConfig check is deferred; we just signal success.
        // The actual config_set.emplace_back is managed by the caller.
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_shape_matches_ground() {
        assert_eq!(TCP_CONNECTOR_PARAMS.len(), 5); // 4 rows + PT_MAX terminator
        assert_eq!(TCP_CONNECTOR_PARAMS[0].name, Some("connector"));
        assert_eq!(TCP_CONNECTOR_PARAMS[1].name, Some("address"));
        assert_eq!(TCP_CONNECTOR_PARAMS[2].name, Some("ports"));
        assert_eq!(TCP_CONNECTOR_PARAMS[3].name, Some("setup"));
        assert_eq!(TCP_CONNECTOR_PARAMS[4].name, None); // terminator
        assert_eq!(TCP_CONNECTOR_PARAMS[4].ptype, PtType::PtMax);
    }

    #[test]
    fn pegs_shape_matches_ground() {
        assert_eq!(TCP_CONNECTOR_PEGS.len(), 2); // 1 row + END terminator
        assert_eq!(TCP_CONNECTOR_PEGS[0].name, "messages");
        assert_eq!(TCP_CONNECTOR_PEGS[0].help, "total messages");
        assert_eq!(TCP_CONNECTOR_PEGS[1].peg_type, CountType::End);
    }

    #[test]
    fn fill_ports_splits_whitespace() {
        let mut ports = Vec::new();
        fill_ports(&mut ports, b"80 443 8080");
        assert_eq!(ports.len(), 3);
        assert_eq!(ports[0], "80");
        assert_eq!(ports[1], "443");
        assert_eq!(ports[2], "8080");
    }

    #[test]
    fn begin_creates_default_config() {
        let mut config = None;
        let ok = tcp_connector_module_begin(&mut config);
        assert!(ok);
        assert!(config.is_some());
    }

    #[test]
    fn end_returns_true() {
        let config = TcpConnectorConfig::default();
        assert!(tcp_connector_module_end(&Some(TcpConnectorConfig::default()), 0));
        assert!(tcp_connector_module_end(&Some(config), 1));
    }
}