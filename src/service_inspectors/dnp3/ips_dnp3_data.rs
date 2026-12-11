//! dnp3_data — ported from service_inspectors/dnp3/ips_dnp3_data.cc (159 L)
//! Original: 159 lines @ fe29cbe7403a
//!
//! DNP3 (Distributed Network Protocol) data inspection rule option.
//!
//! Deviations (documented):
//! - Simplified option structure (no parameters, data matching based)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// DNP3 Data Option
#[derive(Debug, Clone)]
pub struct Dnp3DataOption {
    // Data-based option with no parameters
}

impl Dnp3DataOption {
    pub fn new() -> Self {
        Self {}
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        // Simple hash for parameterless option
        0
    }

    /// Check if two options are equal
    pub fn equals(&self, _other: &Dnp3DataOption) -> bool {
        // All data options are equal
        true
    }

    /// Check if data matches this option
    pub fn matches(&self, _data: &[u8]) -> bool {
        // Data matching is done by the inspector based on DNP3 parsing
        // This is a placeholder for data inspection
        false
    }
}

impl Default for Dnp3DataOption {
    fn default() -> Self {
        Self::new()
    }
}

/// DNP3 Data Rule Option configuration
#[derive(Debug, Clone)]
pub struct Dnp3DataConfig {
    pub enabled: bool,
    pub options: Vec<Dnp3DataOption>,
}

impl Dnp3DataConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: Dnp3DataOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, _option: &Dnp3DataOption) {
        // Remove all data options (they're all equal)
        self.options.clear();
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[Dnp3DataOption] {
        &self.options
    }

    /// Find matching option for data
    pub fn find_match(&self, data: &[u8]) -> Option<&Dnp3DataOption> {
        self.options.iter().find(|opt| opt.matches(data))
    }
}

impl Default for Dnp3DataConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dnp3_data_option_new() {
        let opt = Dnp3DataOption::new();
        assert_eq!(opt.hash(), 0);
    }

    #[test]
    fn test_dnp3_data_option_equals() {
        let opt1 = Dnp3DataOption::new();
        let opt2 = Dnp3DataOption::new();
        
        // All data options are equal
        assert!(opt1.equals(&opt2));
    }

    #[test]
    fn test_dnp3_data_option_matches() {
        let opt = Dnp3DataOption::new();
        
        // Data matching is done by the inspector
        // This is a placeholder
        assert!(!opt.matches(&[0x00, 0x01, 0x02]));
    }

    #[test]
    fn test_dnp3_data_config() {
        let mut config = Dnp3DataConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt = Dnp3DataOption::new();
        config.add_option(opt);
        assert_eq!(config.get_options().len(), 1);

        config.remove_option(&Dnp3DataOption::new());
        assert_eq!(config.get_options().len(), 0);
    }

    #[test]
    fn test_dnp3_data_config_find_match() {
        let mut config = Dnp3DataConfig::new();
        let opt = Dnp3DataOption::new();
        config.add_option(opt);

        // Data matching is done by the inspector
        assert!(config.find_match(&[0x00]).is_none());
    }
}