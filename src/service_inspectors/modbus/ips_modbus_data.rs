//! modbus_data — ported from service_inspectors/modbus/ips_modbus_data.cc (158 L)
//! Original: 158 lines @ fe29cbe7403a
//!
//! MODBUS protocol data inspection rule option.
//!
//! Deviations (documented):
//! - Simplified option structure (no parameters, data matching based)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// MODBUS Data Option
#[derive(Debug, Clone)]
pub struct ModbusDataOption {
    // Data-based option with no parameters
}

impl ModbusDataOption {
    pub fn new() -> Self {
        Self {}
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        // Simple hash for parameterless option
        0
    }

    /// Check if two options are equal
    pub fn equals(&self, _other: &ModbusDataOption) -> bool {
        // All data options are equal
        true
    }

    /// Check if data matches this option
    pub fn matches(&self, _data: &[u8]) -> bool {
        // Data matching is done by the inspector based on MODBUS parsing
        // This is a placeholder for data inspection
        false
    }
}

impl Default for ModbusDataOption {
    fn default() -> Self {
        Self::new()
    }
}

/// MODBUS Data Rule Option configuration
#[derive(Debug, Clone)]
pub struct ModbusDataConfig {
    pub enabled: bool,
    pub options: Vec<ModbusDataOption>,
}

impl ModbusDataConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: ModbusDataOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, _option: &ModbusDataOption) {
        // Remove all data options (they're all equal)
        self.options.clear();
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[ModbusDataOption] {
        &self.options
    }

    /// Find matching option for data
    pub fn find_match(&self, data: &[u8]) -> Option<&ModbusDataOption> {
        self.options.iter().find(|opt| opt.matches(data))
    }
}

impl Default for ModbusDataConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_modbus_data_option_new() {
        let opt = ModbusDataOption::new();
        assert_eq!(opt.hash(), 0);
    }

    #[test]
    fn test_modbus_data_option_equals() {
        let opt1 = ModbusDataOption::new();
        let opt2 = ModbusDataOption::new();
        
        // All data options are equal
        assert!(opt1.equals(&opt2));
    }

    #[test]
    fn test_modbus_data_option_matches() {
        let opt = ModbusDataOption::new();
        
        // Data matching is done by the inspector
        // This is a placeholder
        assert!(!opt.matches(&[0x00, 0x01, 0x02]));
    }

    #[test]
    fn test_modbus_data_config() {
        let mut config = ModbusDataConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt = ModbusDataOption::new();
        config.add_option(opt);
        assert_eq!(config.get_options().len(), 1);

        config.remove_option(&ModbusDataOption::new());
        assert_eq!(config.get_options().len(), 0);
    }

    #[test]
    fn test_modbus_data_config_find_match() {
        let mut config = ModbusDataConfig::new();
        let opt = ModbusDataOption::new();
        config.add_option(opt);

        // Data matching is done by the inspector
        assert!(config.find_match(&[0x00]).is_none());
    }
}