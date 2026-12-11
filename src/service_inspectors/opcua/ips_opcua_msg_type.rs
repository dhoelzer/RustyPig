#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! ips_opcua_msg_type — ported from service_inspectors/opcua/ips_opcua_msg_type.cc (281 L)
//! Original: 281 lines @ fe29cbe7403a
//!
//! OPC UA message type rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (constants instead of C++ class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// OPC UA message types
pub const OPCUA_MSG_UNDEFINED: u8 = 0;
pub const OPCUA_MSG_HEL: u8 = 1;
pub const OPCUA_MSG_ACK: u8 = 2;
pub const OPCUA_MSG_ERR: u8 = 3;
pub const OPCUA_MSG_RHE: u8 = 4;
pub const OPCUA_MSG_OPN: u8 = 5;
pub const OPCUA_MSG_MSG: u8 = 6;
pub const OPCUA_MSG_CLO: u8 = 7;

/// OPC UA packet data direction
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpcuaPacketDataDirectionType {
    Client,
    Server,
}

/// Message type map entry
struct OpcuaMsgTypeMap {
    name: &'static str,
    msg_type: u8,
}

/// OPC UA message type map
static OPCUA_MSG_TYPE_MAP: &[OpcuaMsgTypeMap] = &[
    OpcuaMsgTypeMap { name: "hel", msg_type: OPCUA_MSG_HEL },
    OpcuaMsgTypeMap { name: "HEL", msg_type: OPCUA_MSG_HEL },
    OpcuaMsgTypeMap { name: "hello", msg_type: OPCUA_MSG_HEL },
    OpcuaMsgTypeMap { name: "ack", msg_type: OPCUA_MSG_ACK },
    OpcuaMsgTypeMap { name: "ACK", msg_type: OPCUA_MSG_ACK },
    OpcuaMsgTypeMap { name: "acknowledge", msg_type: OPCUA_MSG_ACK },
    OpcuaMsgTypeMap { name: "err", msg_type: OPCUA_MSG_ERR },
    OpcuaMsgTypeMap { name: "ERR", msg_type: OPCUA_MSG_ERR },
    OpcuaMsgTypeMap { name: "error", msg_type: OPCUA_MSG_ERR },
    OpcuaMsgTypeMap { name: "rhe", msg_type: OPCUA_MSG_RHE },
    OpcuaMsgTypeMap { name: "RHE", msg_type: OPCUA_MSG_RHE },
    OpcuaMsgTypeMap { name: "reverse_hello", msg_type: OPCUA_MSG_RHE },
    OpcuaMsgTypeMap { name: "opn", msg_type: OPCUA_MSG_OPN },
    OpcuaMsgTypeMap { name: "OPN", msg_type: OPCUA_MSG_OPN },
    OpcuaMsgTypeMap { name: "open_secure_channel", msg_type: OPCUA_MSG_OPN },
    OpcuaMsgTypeMap { name: "msg", msg_type: OPCUA_MSG_MSG },
    OpcuaMsgTypeMap { name: "MSG", msg_type: OPCUA_MSG_MSG },
    OpcuaMsgTypeMap { name: "message", msg_type: OPCUA_MSG_MSG },
    OpcuaMsgTypeMap { name: "clo", msg_type: OPCUA_MSG_CLO },
    OpcuaMsgTypeMap { name: "CLO", msg_type: OPCUA_MSG_CLO },
    OpcuaMsgTypeMap { name: "close_secure_channel", msg_type: OPCUA_MSG_CLO },
];

/// Get message type from name
fn get_msg_type(name: &str) -> Option<u8> {
    for entry in OPCUA_MSG_TYPE_MAP {
        if entry.name == name {
            return Some(entry.msg_type);
        }
    }
    None
}

/// OPC UA message type rule option
#[derive(Debug, Clone)]
pub struct OpcuaMsgTypeOption {
    msg_type: u8,
}

impl OpcuaMsgTypeOption {
    pub fn new(msg_type: u8) -> Self {
        Self { msg_type }
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash
        (self.msg_type as u32) * 31
    }

    pub fn equals(&self, other: &OpcuaMsgTypeOption) -> bool {
        self.msg_type == other.msg_type
    }

    pub fn matches(&self, _direction: OpcuaPacketDataDirectionType, session_msg_type: u8) -> bool {
        // In real implementation, this would check the session data
        // For now, simplified matching
        self.msg_type == session_msg_type
    }

    pub fn get_msg_type(&self) -> u8 {
        self.msg_type
    }
}

impl Default for OpcuaMsgTypeOption {
    fn default() -> Self {
        Self::new(OPCUA_MSG_UNDEFINED)
    }
}

/// OPC UA message type rule option configuration
#[derive(Debug)]
pub struct OpcuaMsgTypeConfig {
    options: Vec<OpcuaMsgTypeOption>,
}

impl OpcuaMsgTypeConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: OpcuaMsgTypeOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, direction: OpcuaPacketDataDirectionType, session_msg_type: u8) -> Option<&OpcuaMsgTypeOption> {
        self.options.iter().find(|opt| opt.matches(direction, session_msg_type))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for OpcuaMsgTypeConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opcua_msg_type_constants() {
        assert_eq!(OPCUA_MSG_UNDEFINED, 0);
        assert_eq!(OPCUA_MSG_HEL, 1);
        assert_eq!(OPCUA_MSG_ACK, 2);
        assert_eq!(OPCUA_MSG_ERR, 3);
        assert_eq!(OPCUA_MSG_RHE, 4);
        assert_eq!(OPCUA_MSG_OPN, 5);
        assert_eq!(OPCUA_MSG_MSG, 6);
        assert_eq!(OPCUA_MSG_CLO, 7);
    }

    #[test]
    fn test_get_msg_type_hello() {
        assert_eq!(get_msg_type("hel"), Some(OPCUA_MSG_HEL));
        assert_eq!(get_msg_type("HEL"), Some(OPCUA_MSG_HEL));
        assert_eq!(get_msg_type("hello"), Some(OPCUA_MSG_HEL));
    }

    #[test]
    fn test_get_msg_type_ack() {
        assert_eq!(get_msg_type("ack"), Some(OPCUA_MSG_ACK));
        assert_eq!(get_msg_type("ACK"), Some(OPCUA_MSG_ACK));
        assert_eq!(get_msg_type("acknowledge"), Some(OPCUA_MSG_ACK));
    }

    #[test]
    fn test_get_msg_type_error() {
        assert_eq!(get_msg_type("err"), Some(OPCUA_MSG_ERR));
        assert_eq!(get_msg_type("ERR"), Some(OPCUA_MSG_ERR));
        assert_eq!(get_msg_type("error"), Some(OPCUA_MSG_ERR));
    }

    #[test]
    fn test_get_msg_type_open() {
        assert_eq!(get_msg_type("opn"), Some(OPCUA_MSG_OPN));
        assert_eq!(get_msg_type("OPN"), Some(OPCUA_MSG_OPN));
        assert_eq!(get_msg_type("open_secure_channel"), Some(OPCUA_MSG_OPN));
    }

    #[test]
    fn test_get_msg_type_unknown() {
        assert_eq!(get_msg_type("unknown"), None);
    }

    #[test]
    fn test_opcua_msg_type_option_new() {
        let opt = OpcuaMsgTypeOption::new(OPCUA_MSG_HEL);
        assert_eq!(opt.get_msg_type(), OPCUA_MSG_HEL);
    }

    #[test]
    fn test_opcua_msg_type_option_equals() {
        let opt1 = OpcuaMsgTypeOption::new(OPCUA_MSG_HEL);
        let opt2 = OpcuaMsgTypeOption::new(OPCUA_MSG_HEL);
        let opt3 = OpcuaMsgTypeOption::new(OPCUA_MSG_ACK);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_opcua_msg_type_option_hash() {
        let opt1 = OpcuaMsgTypeOption::new(OPCUA_MSG_HEL);
        let opt2 = OpcuaMsgTypeOption::new(OPCUA_MSG_HEL);
        let opt3 = OpcuaMsgTypeOption::new(OPCUA_MSG_ACK);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_opcua_msg_type_option_matches() {
        let opt = OpcuaMsgTypeOption::new(OPCUA_MSG_HEL);
        
        assert!(opt.matches(OpcuaPacketDataDirectionType::Client, OPCUA_MSG_HEL));
        assert!(!opt.matches(OpcuaPacketDataDirectionType::Server, OPCUA_MSG_ACK));
    }

    #[test]
    fn test_opcua_msg_type_config() {
        let mut config = OpcuaMsgTypeConfig::new();
        assert_eq!(config.option_count(), 0);
        
        config.add_option(OpcuaMsgTypeOption::new(OPCUA_MSG_HEL));
        assert_eq!(config.option_count(), 1);
        
        config.add_option(OpcuaMsgTypeOption::new(OPCUA_MSG_ACK));
        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_opcua_msg_type_config_find_match() {
        let mut config = OpcuaMsgTypeConfig::new();
        config.add_option(OpcuaMsgTypeOption::new(OPCUA_MSG_HEL));
        config.add_option(OpcuaMsgTypeOption::new(OPCUA_MSG_ACK));
        
        let match_result = config.find_match(OpcuaPacketDataDirectionType::Client, OPCUA_MSG_HEL);
        assert!(match_result.is_some());
        
        let no_match = config.find_match(OpcuaPacketDataDirectionType::Client, OPCUA_MSG_CLO);
        assert!(no_match.is_none());
    }

    #[test]
    fn test_opcua_packet_data_direction() {
        assert_eq!(OpcuaPacketDataDirectionType::Client, OpcuaPacketDataDirectionType::Client);
        assert_ne!(OpcuaPacketDataDirectionType::Client, OpcuaPacketDataDirectionType::Server);
    }
}