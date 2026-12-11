//! ips_opcua_node_namespace_index — ported from service_inspectors/opcua/ips_opcua_node_namespace_index.cc (233 L)
//! Original: 233 lines @ fe29cbe7403a
//!
//! OPC UA node namespace index rule option.
//!
//! Deviations (documented):
//! - Simplified OPC UA flow data structure (simplified session data)
//! - Partial node namespace index matching logic (direct comparison only)

/// OPC UA default namespace index
pub const OPCUA_DEFAULT_NAMESPACE_INDEX: u8 = 0;

/// OPC UA node namespace index option (ground ips_opcua_node_namespace_index.cc:43-59)
#[derive(Debug)]
pub struct OpcuaNodeNamespaceIndexOption {
    node_namespace_index: u8,
}

impl OpcuaNodeNamespaceIndexOption {
    pub fn new(node_namespace_index: u8) -> Self {
        Self { node_namespace_index }
    }

    /// Evaluate the option (ground ips_opcua_node_namespace_index.cc:83-125)
    /// Returns true if the message's node_namespace_index matches
    pub fn eval(&self, msg_type: u32, node_namespace_index: u8) -> bool {
        // OPCUA_MSG_MSG = 1 (simplified)
        msg_type == 1 && self.node_namespace_index == node_namespace_index
    }
}

/// OPC UA node namespace index module (ground ips_opcua_node_namespace_index.cc:142-178)
#[derive(Debug)]
pub struct OpcuaNodeNamespaceIndexModule {
    pub node_namespace_index: u8,
}

impl OpcuaNodeNamespaceIndexModule {
    pub fn new() -> Self {
        Self {
            node_namespace_index: OPCUA_DEFAULT_NAMESPACE_INDEX,
        }
    }

    /// Set configuration value (ground ips_opcua_node_namespace_index.cc:166-178)
    pub fn set(&mut self, value: &str) -> bool {
        if let Ok(n) = value.parse::<u64>() {
            self.node_namespace_index = n as u8;
            true
        } else {
            false
        }
    }
}

impl Default for OpcuaNodeNamespaceIndexModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opcua_node_namespace_index_option_new() {
        let option = OpcuaNodeNamespaceIndexOption::new(0);
        // Node namespace index 0 should match
        assert!(option.eval(1, 0));
    }

    #[test]
    fn test_opcua_node_namespace_index_eval_match() {
        let option = OpcuaNodeNamespaceIndexOption::new(5);
        // Node namespace index 5 should match
        assert!(option.eval(1, 5));
    }

    #[test]
    fn test_opcua_node_namespace_index_eval_no_match() {
        let option = OpcuaNodeNamespaceIndexOption::new(5);
        // Node namespace index 6 should not match
        assert!(!option.eval(1, 6));
    }

    #[test]
    fn test_opcua_node_namespace_index_eval_wrong_msg_type() {
        let option = OpcuaNodeNamespaceIndexOption::new(0);
        // Message type 2 (not MSG) should not match
        assert!(!option.eval(2, 0));
    }

    #[test]
    fn test_opcua_node_namespace_index_module_new() {
        let module = OpcuaNodeNamespaceIndexModule::new();
        assert_eq!(module.node_namespace_index, OPCUA_DEFAULT_NAMESPACE_INDEX);
    }

    #[test]
    fn test_opcua_node_namespace_index_module_set_valid() {
        let mut module = OpcuaNodeNamespaceIndexModule::new();
        assert!(module.set("5"));
        assert_eq!(module.node_namespace_index, 5);
    }

    #[test]
    fn test_opcua_node_namespace_index_module_set_invalid() {
        let mut module = OpcuaNodeNamespaceIndexModule::new();
        // Invalid value should fail
        assert!(!module.set("invalid"));
    }
}