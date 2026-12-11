//! ips_opcua_node_id — ported from service_inspectors/opcua/ips_opcua_node_id.cc (231 L)
//! Original: 231 lines @ fe29cbe7403a
//!
//! OPC UA message node ID rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (numeric node_id instead of C++ class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// OPC UA message service types (reused for node_id matching)
pub const OPCUA_MSG_SERVICE_UNDEFINED: u32 = 0;
pub const OPCUA_MSG_SERVICE_READ: u32 = 1;
pub const OPCUA_MSG_SERVICE_WRITE: u32 = 2;
pub const OPCUA_MSG_SERVICE_BROWSE: u32 = 3;
pub const OPCUA_MSG_SERVICE_CALL: u32 = 4;

/// OPC UA packet data direction
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpcuaPacketDataDirectionType {
    Client,
    Server,
}

/// OPC UA node ID rule option
#[derive(Debug, Clone)]
pub struct OpcuaNodeIdOption {
    node_id: u32,
}

impl OpcuaNodeIdOption {
    pub fn new(node_id: u32) -> Self {
        Self { node_id }
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash
        (self.node_id as u32) * 31 + 17
    }

    pub fn equals(&self, other: &OpcuaNodeIdOption) -> bool {
        self.node_id == other.node_id
    }

    pub fn matches(&self, _direction: OpcuaPacketDataDirectionType, session_msg_type: u8, session_node_id: u32) -> bool {
        // In real implementation, this would check the session data
        // For now, simplified matching: only matches if msg_type is MSG (6)
        const OPCUA_MSG_MSG: u8 = 6;
        self.node_id == session_node_id && session_msg_type == OPCUA_MSG_MSG
    }

    pub fn get_node_id(&self) -> u32 {
        self.node_id
    }
}

impl Default for OpcuaNodeIdOption {
    fn default() -> Self {
        Self::new(OPCUA_MSG_SERVICE_UNDEFINED)
    }
}

/// OPC UA node ID rule option configuration
#[derive(Debug)]
pub struct OpcuaNodeIdConfig {
    options: Vec<OpcuaNodeIdOption>,
}

impl OpcuaNodeIdConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: OpcuaNodeIdOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, direction: OpcuaPacketDataDirectionType, session_msg_type: u8, session_node_id: u32) -> Option<&OpcuaNodeIdOption> {
        self.options.iter().find(|opt| opt.matches(direction, session_msg_type, session_node_id))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for OpcuaNodeIdConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Parse node ID from string (strtoul equivalent)
pub fn parse_node_id(s: &str) -> Option<u32> {
    s.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opcua_msg_service_constants() {
        assert_eq!(OPCUA_MSG_SERVICE_UNDEFINED, 0);
        assert_eq!(OPCUA_MSG_SERVICE_READ, 1);
        assert_eq!(OPCUA_MSG_SERVICE_WRITE, 2);
        assert_eq!(OPCUA_MSG_SERVICE_BROWSE, 3);
        assert_eq!(OPCUA_MSG_SERVICE_CALL, 4);
    }

    #[test]
    fn test_opcua_node_id_option_new() {
        let opt = OpcuaNodeIdOption::new(42);
        assert_eq!(opt.get_node_id(), 42);
    }

    #[test]
    fn test_opcua_node_id_option_default() {
        let opt = OpcuaNodeIdOption::default();
        assert_eq!(opt.get_node_id(), OPCUA_MSG_SERVICE_UNDEFINED);
    }

    #[test]
    fn test_opcua_node_id_option_equals() {
        let opt1 = OpcuaNodeIdOption::new(42);
        let opt2 = OpcuaNodeIdOption::new(42);
        let opt3 = OpcuaNodeIdOption::new(43);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_opcua_node_id_option_hash() {
        let opt1 = OpcuaNodeIdOption::new(42);
        let opt2 = OpcuaNodeIdOption::new(42);
        let opt3 = OpcuaNodeIdOption::new(43);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_opcua_node_id_option_matches() {
        let opt = OpcuaNodeIdOption::new(42);
        
        // Should match if msg_type is MSG (6) and node_id matches
        assert!(opt.matches(OpcuaPacketDataDirectionType::Client, 6, 42));
        assert!(!opt.matches(OpcuaPacketDataDirectionType::Client, 6, 43));
        assert!(!opt.matches(OpcuaPacketDataDirectionType::Client, 1, 42)); // Wrong msg_type
    }

    #[test]
    fn test_opcua_node_id_config() {
        let mut config = OpcuaNodeIdConfig::new();
        assert_eq!(config.option_count(), 0);
        
        config.add_option(OpcuaNodeIdOption::new(42));
        assert_eq!(config.option_count(), 1);
        
        config.add_option(OpcuaNodeIdOption::new(43));
        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_opcua_node_id_config_find_match() {
        let mut config = OpcuaNodeIdConfig::new();
        config.add_option(OpcuaNodeIdOption::new(42));
        config.add_option(OpcuaNodeIdOption::new(43));
        
        let match_result = config.find_match(OpcuaPacketDataDirectionType::Client, 6, 42);
        assert!(match_result.is_some());
        assert_eq!(match_result.unwrap().get_node_id(), 42);
        
        let no_match = config.find_match(OpcuaPacketDataDirectionType::Client, 6, 99);
        assert!(no_match.is_none());
    }

    #[test]
    fn test_parse_node_id() {
        assert_eq!(parse_node_id("42"), Some(42));
        assert_eq!(parse_node_id("0"), Some(0));
        assert_eq!(parse_node_id("12345"), Some(12345));
        assert_eq!(parse_node_id("abc"), None);
        assert_eq!(parse_node_id(""), None);
    }

    #[test]
    fn test_opcua_packet_data_direction() {
        assert_eq!(OpcuaPacketDataDirectionType::Client, OpcuaPacketDataDirectionType::Client);
        assert_ne!(OpcuaPacketDataDirectionType::Client, OpcuaPacketDataDirectionType::Server);
    }
}