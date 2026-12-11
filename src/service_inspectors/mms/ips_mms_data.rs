//! ips_mms_data — ported from service_inspectors/mms/ips_mms_data.cc (138 L)
//! Original: 138 lines @ fe29cbe7403a
//!
//! MMS data rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (parameterless stub instead of C++ class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// MMS data option (parameterless)
#[derive(Debug, Clone, Copy)]
pub struct MmsDataOption;

impl MmsDataOption {
    pub fn new() -> Self {
        Self
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash (parameterless)
        0
    }

    pub fn equals(&self, _other: &MmsDataOption) -> bool {
        // All MMS data options are equal (parameterless)
        true
    }

    pub fn matches(&self, packet_dsize: usize) -> bool {
        // Simplified matching: only check if packet has data
        // In real implementation, this would set cursor to MMS data
        packet_dsize > 0
    }

    pub fn get_cursor_type(&self) -> &'static str {
        // In real implementation, this would be CAT_SET_FAST_PATTERN
        "CAT_SET_FAST_PATTERN"
    }
}

impl Default for MmsDataOption {
    fn default() -> Self {
        Self::new()
    }
}

/// MMS data rule option configuration
#[derive(Debug)]
pub struct MmsDataConfig {
    options: Vec<MmsDataOption>,
}

impl MmsDataConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: MmsDataOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize) -> Option<&MmsDataOption> {
        self.options.iter().find(|opt| opt.matches(packet_dsize))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for MmsDataConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mms_data_option_new() {
        let opt = MmsDataOption::new();
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }

    #[test]
    fn test_mms_data_option_default() {
        let opt = MmsDataOption::default();
        assert_eq!(opt.hash(), 0);
    }

    #[test]
    fn test_mms_data_option_equals() {
        let opt1 = MmsDataOption::new();
        let opt2 = MmsDataOption::new();
        
        // All MMS data options are equal (parameterless)
        assert!(opt1.equals(&opt2));
    }

    #[test]
    fn test_mms_data_option_hash() {
        let opt1 = MmsDataOption::new();
        let opt2 = MmsDataOption::new();
        
        // All hashes are 0 (parameterless)
        assert_eq!(opt1.hash(), 0);
        assert_eq!(opt2.hash(), 0);
        assert_eq!(opt1.hash(), opt2.hash());
    }

    #[test]
    fn test_mms_data_option_matches() {
        let opt = MmsDataOption::new();
        
        // Should match if packet has data
        assert!(opt.matches(100));
        assert!(!opt.matches(0));
    }

    #[test]
    fn test_mms_data_config() {
        let mut config = MmsDataConfig::new();
        assert_eq!(config.option_count(), 0);
        
        config.add_option(MmsDataOption::new());
        assert_eq!(config.option_count(), 1);
        
        config.add_option(MmsDataOption::new());
        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_mms_data_config_find_match() {
        let mut config = MmsDataConfig::new();
        config.add_option(MmsDataOption::new());
        
        let match_result = config.find_match(100);
        assert!(match_result.is_some());
        
        let no_match = config.find_match(0);
        assert!(no_match.is_none());
    }

    #[test]
    fn test_mms_data_option_cursor_type() {
        let opt = MmsDataOption::new();
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }
}