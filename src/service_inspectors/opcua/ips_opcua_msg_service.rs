//! opcua_msg_service — ported from service_inspectors/opcua/ips_opcua_msg_service.cc (345 L)
//! Original: 345 lines @ fe29cbe7403a
//!
//! OPC UA (Open Platform Communications Unified Architecture) message service rule option.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

use std::collections::HashMap;

/// OPC UA message service types
pub const OPCUA_MSG_SERVICE_SERVICE_FAULT: u8 = 0;
pub const OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST: u8 = 1;
pub const OPCUA_MSG_SERVICE_FIND_SERVERS_RESPONSE: u8 = 2;
pub const OPCUA_MSG_SERVICE_GET_ENDPOINTS_REQUEST: u8 = 3;
pub const OPCUA_MSG_SERVICE_GET_ENDPOINTS_RESPONSE: u8 = 4;
pub const OPCUA_MSG_SERVICE_REGISTER_SERVER_REQUEST: u8 = 5;
pub const OPCUA_MSG_SERVICE_REGISTER_SERVER_RESPONSE: u8 = 6;
pub const OPCUA_MSG_SERVICE_OPEN_SECURE_CHANNEL_REQUEST: u8 = 7;
pub const OPCUA_MSG_SERVICE_OPEN_SECURE_CHANNEL_RESPONSE: u8 = 8;
pub const OPCUA_MSG_SERVICE_CLOSE_SECURE_CHANNEL_REQUEST: u8 = 9;
pub const OPCUA_MSG_SERVICE_CLOSE_SECURE_CHANNEL_RESPONSE: u8 = 10;
pub const OPCUA_MSG_SERVICE_CREATE_SESSION_REQUEST: u8 = 11;
pub const OPCUA_MSG_SERVICE_CREATE_SESSION_RESPONSE: u8 = 12;
pub const OPCUA_MSG_SERVICE_ACTIVATE_SESSION_REQUEST: u8 = 13;
pub const OPCUA_MSG_SERVICE_ACTIVATE_SESSION_RESPONSE: u8 = 14;
pub const OPCUA_MSG_SERVICE_CLOSE_SESSION_REQUEST: u8 = 15;
pub const OPCUA_MSG_SERVICE_CLOSE_SESSION_RESPONSE: u8 = 16;

/// OPC UA message service map entry
#[derive(Debug, Clone)]
pub struct OpcuaMsgServiceMap {
    pub name: &'static str,
    pub service_type: u8,
}

/// OPC UA message service map
pub const OPCUA_MSG_SERVICE_MAP: &[OpcuaMsgServiceMap] = &[
    OpcuaMsgServiceMap { name: "ServiceFault", service_type: OPCUA_MSG_SERVICE_SERVICE_FAULT },
    OpcuaMsgServiceMap { name: "FindServersRequest", service_type: OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST },
    OpcuaMsgServiceMap { name: "FindServersResponse", service_type: OPCUA_MSG_SERVICE_FIND_SERVERS_RESPONSE },
    OpcuaMsgServiceMap { name: "GetEndpointsRequest", service_type: OPCUA_MSG_SERVICE_GET_ENDPOINTS_REQUEST },
    OpcuaMsgServiceMap { name: "GetEndpointsResponse", service_type: OPCUA_MSG_SERVICE_GET_ENDPOINTS_RESPONSE },
    OpcuaMsgServiceMap { name: "RegisterServerRequest", service_type: OPCUA_MSG_SERVICE_REGISTER_SERVER_REQUEST },
    OpcuaMsgServiceMap { name: "RegisterServerResponse", service_type: OPCUA_MSG_SERVICE_REGISTER_SERVER_RESPONSE },
    OpcuaMsgServiceMap { name: "OpenSecureChannelRequest", service_type: OPCUA_MSG_SERVICE_OPEN_SECURE_CHANNEL_REQUEST },
    OpcuaMsgServiceMap { name: "OpenSecureChannelResponse", service_type: OPCUA_MSG_SERVICE_OPEN_SECURE_CHANNEL_RESPONSE },
    OpcuaMsgServiceMap { name: "CloseSecureChannelRequest", service_type: OPCUA_MSG_SERVICE_CLOSE_SECURE_CHANNEL_REQUEST },
    OpcuaMsgServiceMap { name: "CloseSecureChannelResponse", service_type: OPCUA_MSG_SERVICE_CLOSE_SECURE_CHANNEL_RESPONSE },
    OpcuaMsgServiceMap { name: "CreateSessionRequest", service_type: OPCUA_MSG_SERVICE_CREATE_SESSION_REQUEST },
    OpcuaMsgServiceMap { name: "CreateSessionResponse", service_type: OPCUA_MSG_SERVICE_CREATE_SESSION_RESPONSE },
    OpcuaMsgServiceMap { name: "ActivateSessionRequest", service_type: OPCUA_MSG_SERVICE_ACTIVATE_SESSION_REQUEST },
    OpcuaMsgServiceMap { name: "ActivateSessionResponse", service_type: OPCUA_MSG_SERVICE_ACTIVATE_SESSION_RESPONSE },
    OpcuaMsgServiceMap { name: "CloseSessionRequest", service_type: OPCUA_MSG_SERVICE_CLOSE_SESSION_REQUEST },
    OpcuaMsgServiceMap { name: "CloseSessionResponse", service_type: OPCUA_MSG_SERVICE_CLOSE_SESSION_RESPONSE },
];

/// OPC UA Message Service Option
#[derive(Debug, Clone)]
pub struct OpcuaMsgServiceOption {
    pub service_types: HashMap<String, u8>,
}

impl OpcuaMsgServiceOption {
    pub fn new(service_types: HashMap<String, u8>) -> Self {
        Self { service_types }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        let a = self.service_types.len() as u32;
        let mut h = a;
        
        for (name, service_type) in &self.service_types {
            for byte in name.bytes() {
                h = h.wrapping_mul(31).wrapping_add(byte as u32);
            }
            h = h.wrapping_mul(31).wrapping_add(*service_type as u32);
        }
        
        h
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &OpcuaMsgServiceOption) -> bool {
        self.service_types == other.service_types
    }

    /// Check if a message service matches this option
    pub fn matches(&self, service_name: &str) -> bool {
        self.service_types.contains_key(service_name)
    }

    /// Look up service type by name
    pub fn lookup_by_name(name: &str) -> Option<u8> {
        OPCUA_MSG_SERVICE_MAP.iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.service_type)
    }

    /// Look up service name by type
    pub fn lookup_by_type(service_type: u8) -> Option<&'static str> {
        OPCUA_MSG_SERVICE_MAP.iter()
            .find(|entry| entry.service_type == service_type)
            .map(|entry| entry.name)
    }

    /// Add a service type to the option
    pub fn add_service(&mut self, name: String, service_type: u8) {
        self.service_types.insert(name, service_type);
    }

    /// Remove a service type from the option
    pub fn remove_service(&mut self, name: &str) -> Option<u8> {
        self.service_types.remove(name)
    }
}

/// OPC UA Message Service Rule Option configuration
#[derive(Debug, Clone)]
pub struct OpcuaMsgServiceConfig {
    pub enabled: bool,
    pub options: Vec<OpcuaMsgServiceOption>,
}

impl OpcuaMsgServiceConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: OpcuaMsgServiceOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &OpcuaMsgServiceOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[OpcuaMsgServiceOption] {
        &self.options
    }

    /// Find matching option for a given service name
    pub fn find_match(&self, service_name: &str) -> Option<&OpcuaMsgServiceOption> {
        self.options.iter().find(|opt| opt.matches(service_name))
    }
}

impl Default for OpcuaMsgServiceConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opcua_msg_service_option_new() {
        let mut service_types = HashMap::new();
        service_types.insert("FindServersRequest".to_string(), OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST);
        
        let opt = OpcuaMsgServiceOption::new(service_types);
        assert_eq!(opt.service_types.len(), 1);
    }

    #[test]
    fn test_opcua_msg_service_option_hash() {
        let mut types1 = HashMap::new();
        types1.insert("FindServersRequest".to_string(), 1);
        
        let mut types2 = HashMap::new();
        types2.insert("FindServersRequest".to_string(), 1);
        
        let mut types3 = HashMap::new();
        types3.insert("GetEndpointsRequest".to_string(), 3);
        
        let opt1 = OpcuaMsgServiceOption::new(types1);
        let opt2 = OpcuaMsgServiceOption::new(types2);
        let opt3 = OpcuaMsgServiceOption::new(types3);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_opcua_msg_service_option_equals() {
        let mut types1 = HashMap::new();
        types1.insert("FindServersRequest".to_string(), 1);
        
        let mut types2 = HashMap::new();
        types2.insert("FindServersRequest".to_string(), 1);
        
        let mut types3 = HashMap::new();
        types3.insert("GetEndpointsRequest".to_string(), 3);
        
        let opt1 = OpcuaMsgServiceOption::new(types1);
        let opt2 = OpcuaMsgServiceOption::new(types2);
        let opt3 = OpcuaMsgServiceOption::new(types3);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_opcua_msg_service_option_matches() {
        let mut service_types = HashMap::new();
        service_types.insert("FindServersRequest".to_string(), OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST);
        
        let opt = OpcuaMsgServiceOption::new(service_types);
        
        assert!(opt.matches("FindServersRequest"));
        assert!(!opt.matches("GetEndpointsRequest"));
    }

    #[test]
    fn test_opcua_msg_service_lookup_by_name() {
        assert_eq!(OpcuaMsgServiceOption::lookup_by_name("FindServersRequest"), Some(OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST));
        assert_eq!(OpcuaMsgServiceOption::lookup_by_name("GetEndpointsRequest"), Some(OPCUA_MSG_SERVICE_GET_ENDPOINTS_REQUEST));
        assert_eq!(OpcuaMsgServiceOption::lookup_by_name("invalid"), None);
    }

    #[test]
    fn test_opcua_msg_service_lookup_by_type() {
        assert_eq!(OpcuaMsgServiceOption::lookup_by_type(OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST), Some("FindServersRequest"));
        assert_eq!(OpcuaMsgServiceOption::lookup_by_type(200), None);
    }

    #[test]
    fn test_opcua_msg_service_option_add_remove() {
        let mut opt = OpcuaMsgServiceOption::new(HashMap::new());
        
        opt.add_service("FindServersRequest".to_string(), OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST);
        assert_eq!(opt.service_types.len(), 1);
        assert!(opt.matches("FindServersRequest"));
        
        opt.remove_service("FindServersRequest");
        assert_eq!(opt.service_types.len(), 0);
        assert!(!opt.matches("FindServersRequest"));
    }

    #[test]
    fn test_opcua_msg_service_config() {
        let mut config = OpcuaMsgServiceConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let mut service_types = HashMap::new();
        service_types.insert("FindServersRequest".to_string(), OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST);
        
        let opt1 = OpcuaMsgServiceOption::new(service_types);
        config.add_option(opt1.clone());
        assert_eq!(config.get_options().len(), 1);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 0);
    }

    #[test]
    fn test_opcua_msg_service_config_find_match() {
        let mut config = OpcuaMsgServiceConfig::new();
        
        let mut service_types = HashMap::new();
        service_types.insert("FindServersRequest".to_string(), OPCUA_MSG_SERVICE_FIND_SERVERS_REQUEST);
        
        let opt = OpcuaMsgServiceOption::new(service_types);
        config.add_option(opt);

        assert!(config.find_match("FindServersRequest").is_some());
        assert!(config.find_match("GetEndpointsRequest").is_none());
    }
}