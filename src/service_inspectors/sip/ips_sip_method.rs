//! sip_method — ported from service_inspectors/sip/ips_sip_method.cc (254 L)
//! Original: 254 lines @ fe29cbe7403a
//!
//! SIP (Session Initiation Protocol) method rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

use std::collections::HashMap;

/// SIP method rule option
#[derive(Debug, Clone)]
pub struct SipMethodOption {
    pub methods: HashMap<String, bool>, // method name => negated
}

impl SipMethodOption {
    pub fn new(methods: HashMap<String, bool>) -> Self {
        Self { methods }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        let a = self.methods.len() as u32;
        let b = self.methods.values().next().map(|&v| v as u32).unwrap_or(0);
        
        // Simple hash combining method count and first value
        let mut h = a;
        h = h.wrapping_mul(31).wrapping_add(b);
        
        // Mix in method names
        for (name, _) in &self.methods {
            for byte in name.bytes() {
                h = h.wrapping_mul(31).wrapping_add(byte as u32);
            }
        }
        
        h
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &SipMethodOption) -> bool {
        self.methods == other.methods
    }

    /// Check if a SIP method matches this option
    pub fn matches(&self, method: &str, is_request: bool) -> bool {
        // Check if this is a request (no status code)
        if !is_request {
            return false;
        }

        // Check each method in the map
        for (map_method, negated) in &self.methods {
            if method.eq_ignore_ascii_case(map_method) {
                // If negated, return false when method matches
                return !*negated;
            }
        }

        false
    }

    /// Check if method is negated
    pub fn is_negated(&self, method: &str) -> Option<bool> {
        self.methods.get(method).copied()
    }

    /// Get all methods
    pub fn get_methods(&self) -> &HashMap<String, bool> {
        &self.methods
    }

    /// Add a method to the option
    pub fn add_method(&mut self, method: String, negated: bool) {
        self.methods.insert(method, negated);
    }

    /// Remove a method from the option
    pub fn remove_method(&mut self, method: &str) -> Option<bool> {
        self.methods.remove(method)
    }
}

/// SIP method rule option configuration
#[derive(Debug, Clone)]
pub struct SipMethodConfig {
    pub enabled: bool,
    pub options: Vec<SipMethodOption>,
}

impl SipMethodConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: SipMethodOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &SipMethodOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[SipMethodOption] {
        &self.options
    }

    /// Find matching option for a given SIP method
    pub fn find_match(&self, method: &str, is_request: bool) -> Option<&SipMethodOption> {
        self.options.iter().find(|opt| opt.matches(method, is_request))
    }
}

impl Default for SipMethodConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sip_method_option_new() {
        let mut methods = HashMap::new();
        methods.insert("INVITE".to_string(), false);
        methods.insert("BYE".to_string(), false);
        
        let opt = SipMethodOption::new(methods);
        assert_eq!(opt.methods.len(), 2);
    }

    #[test]
    fn test_sip_method_option_hash() {
        let mut methods1 = HashMap::new();
        methods1.insert("INVITE".to_string(), false);
        
        let mut methods2 = HashMap::new();
        methods2.insert("INVITE".to_string(), false);
        
        let mut methods3 = HashMap::new();
        methods3.insert("BYE".to_string(), false);
        
        let opt1 = SipMethodOption::new(methods1);
        let opt2 = SipMethodOption::new(methods2);
        let opt3 = SipMethodOption::new(methods3);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_sip_method_option_equals() {
        let mut methods1 = HashMap::new();
        methods1.insert("INVITE".to_string(), false);
        
        let mut methods2 = HashMap::new();
        methods2.insert("INVITE".to_string(), false);
        
        let mut methods3 = HashMap::new();
        methods3.insert("BYE".to_string(), false);
        
        let opt1 = SipMethodOption::new(methods1);
        let opt2 = SipMethodOption::new(methods2);
        let opt3 = SipMethodOption::new(methods3);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_sip_method_option_matches() {
        let mut methods = HashMap::new();
        methods.insert("INVITE".to_string(), false);
        
        let opt = SipMethodOption::new(methods);
        
        assert!(opt.matches("INVITE", true));
        assert!(opt.matches("invite", true)); // Case insensitive
        assert!(!opt.matches("INVITE", false)); // Not a request
        assert!(!opt.matches("BYE", true));
    }

    #[test]
    fn test_sip_method_option_negated() {
        let mut methods = HashMap::new();
        methods.insert("INVITE".to_string(), true); // Negated
        
        let opt = SipMethodOption::new(methods);
        
        assert!(!opt.matches("INVITE", true)); // Negated, so doesn't match
        assert_eq!(opt.is_negated("INVITE"), Some(true));
    }

    #[test]
    fn test_sip_method_option_add_remove() {
        let mut opt = SipMethodOption::new(HashMap::new());
        
        opt.add_method("INVITE".to_string(), false);
        assert_eq!(opt.methods.len(), 1);
        assert!(opt.matches("INVITE", true));
        
        opt.remove_method("INVITE");
        assert_eq!(opt.methods.len(), 0);
        assert!(!opt.matches("INVITE", true));
    }

    #[test]
    fn test_sip_method_config() {
        let mut config = SipMethodConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let mut methods = HashMap::new();
        methods.insert("INVITE".to_string(), false);
        
        let opt1 = SipMethodOption::new(methods);
        config.add_option(opt1.clone());
        assert_eq!(config.get_options().len(), 1);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 0);
    }

    #[test]
    fn test_sip_method_config_find_match() {
        let mut config = SipMethodConfig::new();
        
        let mut methods = HashMap::new();
        methods.insert("INVITE".to_string(), false);
        
        let opt = SipMethodOption::new(methods);
        config.add_option(opt);

        assert!(config.find_match("INVITE", true).is_some());
        assert!(config.find_match("BYE", true).is_none());
    }
}