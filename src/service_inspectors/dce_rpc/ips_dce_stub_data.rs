//! ips_dce_stub_data — ported from service_inspectors/dce_rpc/ips_dce_stub_data.cc (214 L)
//! Original: 214 lines @ fe29cbe7403a
//!
//! DCE/RPC stub data rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (parameterless stub instead of C++ class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified
//! - Reassembly packet creation not implemented (stub only)

/// DCE/RPC stub data option (parameterless)
#[derive(Debug, Clone, Copy)]
pub struct Dce2StubDataOption;

impl Dce2StubDataOption {
    pub fn new() -> Self {
        Self
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash (parameterless)
        0
    }

    pub fn equals(&self, _other: &Dce2StubDataOption) -> bool {
        // All stub data options are equal (parameterless)
        true
    }

    pub fn matches(&self, packet_dsize: usize, stub_data: Option<*const u8>, _packet_data: Option<*const u8>) -> bool {
        // Simplified matching: only check if stub_data is present
        // In real implementation, this would set cursor to stub data
        stub_data.is_some() && packet_dsize > 0
    }

    pub fn get_cursor_type(&self) -> &'static str {
        // In real implementation, this would be CAT_SET_FAST_PATTERN
        "CAT_SET_FAST_PATTERN"
    }
}

impl Default for Dce2StubDataOption {
    fn default() -> Self {
        Self::new()
    }
}

/// DCE/RPC stub data rule option configuration
#[derive(Debug)]
pub struct Dce2StubDataConfig {
    options: Vec<Dce2StubDataOption>,
}

impl Dce2StubDataConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: Dce2StubDataOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize, stub_data: Option<*const u8>, packet_data: Option<*const u8>) -> Option<&Dce2StubDataOption> {
        self.options.iter().find(|opt| opt.matches(packet_dsize, stub_data, packet_data))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for Dce2StubDataConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dce2_stub_data_option_new() {
        let opt = Dce2StubDataOption::new();
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }

    #[test]
    fn test_dce2_stub_data_option_default() {
        let opt = Dce2StubDataOption::default();
        assert_eq!(opt.hash(), 0);
    }

    #[test]
    fn test_dce2_stub_data_option_equals() {
        let opt1 = Dce2StubDataOption::new();
        let opt2 = Dce2StubDataOption::new();
        
        // All stub data options are equal (parameterless)
        assert!(opt1.equals(&opt2));
    }

    #[test]
    fn test_dce2_stub_data_option_hash() {
        let opt1 = Dce2StubDataOption::new();
        let opt2 = Dce2StubDataOption::new();
        
        // All hashes are 0 (parameterless)
        assert_eq!(opt1.hash(), 0);
        assert_eq!(opt2.hash(), 0);
        assert_eq!(opt1.hash(), opt2.hash());
    }

    #[test]
    fn test_dce2_stub_data_option_matches() {
        let opt = Dce2StubDataOption::new();
        
        // Should match if stub_data is present and packet_dsize > 0
        assert!(opt.matches(100, Some(std::ptr::null()), Some(std::ptr::null())));
        assert!(!opt.matches(0, Some(std::ptr::null()), Some(std::ptr::null())));
        assert!(!opt.matches(100, None, Some(std::ptr::null())));
    }

    #[test]
    fn test_dce2_stub_data_config() {
        let mut config = Dce2StubDataConfig::new();
        assert_eq!(config.option_count(), 0);
        
        config.add_option(Dce2StubDataOption::new());
        assert_eq!(config.option_count(), 1);
        
        config.add_option(Dce2StubDataOption::new());
        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_dce2_stub_data_config_find_match() {
        let mut config = Dce2StubDataConfig::new();
        config.add_option(Dce2StubDataOption::new());
        
        let match_result = config.find_match(100, Some(std::ptr::null()), Some(std::ptr::null()));
        assert!(match_result.is_some());
        
        let no_match = config.find_match(0, Some(std::ptr::null()), Some(std::ptr::null()));
        assert!(no_match.is_none());
    }

    #[test]
    fn test_dce2_stub_data_option_cursor_type() {
        let opt = Dce2StubDataOption::new();
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }
}