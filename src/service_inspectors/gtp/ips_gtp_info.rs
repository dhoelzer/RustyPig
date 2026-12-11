//! gtp_info — ported from service_inspectors/gtp/ips_gtp_info.cc (256 L)
//! Original: 256 lines @ fe29cbe7403a
//!
//! GTP information element rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// Maximum GTP version code
pub const MAX_GTP_VERSION_CODE: usize = 2;

/// GTP Information Option
#[derive(Debug, Clone)]
pub struct GtpInfoOption {
    pub types: [u8; MAX_GTP_VERSION_CODE + 1],
}

impl GtpInfoOption {
    pub fn new(types: [u8; MAX_GTP_VERSION_CODE + 1]) -> Self {
        Self { types }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        // Simple hash combining the type values for each version
        let a = self.types[0] as u32;
        let b = self.types[1] as u32;
        let c = self.types[2] as u32;
        
        // Mix function (simplified from C++ mix macro)
        let mut h = a;
        h = h.wrapping_mul(31).wrapping_add(b);
        h = h.wrapping_mul(31).wrapping_add(c);
        h
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &GtpInfoOption) -> bool {
        self.types == other.types
    }

    /// Check if a GTP message matches this info option for a specific version
    pub fn matches(&self, version: u8, ie_type: u8) -> bool {
        if version as usize > MAX_GTP_VERSION_CODE {
            return false;
        }
        ie_type == self.types[version as usize]
    }

    /// Get the IE type for a specific version
    pub fn get_type_for_version(&self, version: u8) -> Option<u8> {
        if version as usize > MAX_GTP_VERSION_CODE {
            return None;
        }
        Some(self.types[version as usize])
    }
}

/// GTP Information Rule Option configuration
#[derive(Debug, Clone)]
pub struct GtpInfoConfig {
    pub enabled: bool,
    pub options: Vec<GtpInfoOption>,
}

impl GtpInfoConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: GtpInfoOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &GtpInfoOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[GtpInfoOption] {
        &self.options
    }

    /// Find matching option for a given version and IE type
    pub fn find_match(&self, version: u8, ie_type: u8) -> Option<&GtpInfoOption> {
        self.options.iter().find(|opt| opt.matches(version, ie_type))
    }
}

impl Default for GtpInfoConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gtp_info_option_new() {
        let types = [1, 2, 3];
        let opt = GtpInfoOption::new(types);
        assert_eq!(opt.types, types);
    }

    #[test]
    fn test_gtp_info_option_hash() {
        let opt1 = GtpInfoOption::new([1, 2, 3]);
        let opt2 = GtpInfoOption::new([1, 2, 3]);
        let opt3 = GtpInfoOption::new([4, 5, 6]);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_gtp_info_option_equals() {
        let opt1 = GtpInfoOption::new([1, 2, 3]);
        let opt2 = GtpInfoOption::new([1, 2, 3]);
        let opt3 = GtpInfoOption::new([4, 5, 6]);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_gtp_info_option_matches() {
        let opt = GtpInfoOption::new([10, 20, 30]);
        
        assert!(opt.matches(0, 10));
        assert!(opt.matches(1, 20));
        assert!(opt.matches(2, 30));
        
        assert!(!opt.matches(0, 20));
        assert!(!opt.matches(1, 10));
        assert!(!opt.matches(3, 30)); // Invalid version
    }

    #[test]
    fn test_gtp_info_option_get_type_for_version() {
        let opt = GtpInfoOption::new([10, 20, 30]);
        
        assert_eq!(opt.get_type_for_version(0), Some(10));
        assert_eq!(opt.get_type_for_version(1), Some(20));
        assert_eq!(opt.get_type_for_version(2), Some(30));
        assert_eq!(opt.get_type_for_version(3), None); // Invalid version
    }

    #[test]
    fn test_gtp_info_config() {
        let mut config = GtpInfoConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt1 = GtpInfoOption::new([1, 2, 3]);
        let opt2 = GtpInfoOption::new([4, 5, 6]);
        
        config.add_option(opt1.clone());
        config.add_option(opt2.clone());
        assert_eq!(config.get_options().len(), 2);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 1);
    }

    #[test]
    fn test_gtp_info_config_find_match() {
        let mut config = GtpInfoConfig::new();
        let opt = GtpInfoOption::new([10, 20, 30]);
        config.add_option(opt);

        assert!(config.find_match(0, 10).is_some());
        assert!(config.find_match(1, 20).is_some());
        assert!(config.find_match(0, 99).is_none());
    }
}