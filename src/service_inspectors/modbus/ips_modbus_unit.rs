//! ips_modbus_unit — ported from service_inspectors/modbus/ips_modbus_unit.cc (186 L)
//! Original: 186 lines @ fe29cbe7403a
//!
//! MODBUS unit ID rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (u8 unit instead of C++ class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// MODBUS unit ID rule option
#[derive(Debug, Clone, Copy)]
pub struct ModbusUnitOption {
    unit: u8,
}

impl ModbusUnitOption {
    pub fn new(unit: u8) -> Self {
        Self { unit }
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash
        let a = self.unit as u32;
        let b = 0u32;
        let mut c = 0u32;
        
        // Simple mix
        c = (c ^ a).wrapping_mul(31) + (c ^ b);
        c ^= c >> 4;
        
        c
    }

    pub fn equals(&self, other: &ModbusUnitOption) -> bool {
        self.unit == other.unit
    }

    pub fn matches(&self, packet_dsize: usize, modbus_unit: u8) -> bool {
        // Simplified matching
        if packet_dsize == 0 {
            return false;
        }

        // Match the MODBUS unit ID
        self.unit == modbus_unit
    }

    pub fn get_unit(&self) -> u8 {
        self.unit
    }
}

/// MODBUS unit ID rule option configuration
#[derive(Debug)]
pub struct ModbusUnitConfig {
    options: Vec<ModbusUnitOption>,
}

impl ModbusUnitConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: ModbusUnitOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize, modbus_unit: u8) -> Option<&ModbusUnitOption> {
        self.options.iter().find(|opt| opt.matches(packet_dsize, modbus_unit))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for ModbusUnitConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_modbus_unit_option_new() {
        let opt = ModbusUnitOption::new(1);
        assert_eq!(opt.get_unit(), 1);
    }

    #[test]
    fn test_modbus_unit_option_equals() {
        let opt1 = ModbusUnitOption::new(1);
        let opt2 = ModbusUnitOption::new(1);
        let opt3 = ModbusUnitOption::new(2);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_modbus_unit_option_hash() {
        let opt1 = ModbusUnitOption::new(1);
        let opt2 = ModbusUnitOption::new(1);
        let opt3 = ModbusUnitOption::new(2);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_modbus_unit_option_matches() {
        let opt = ModbusUnitOption::new(1);
        
        // Should match when unit ID matches
        assert!(opt.matches(100, 1));
        
        // Should not match when unit ID differs
        assert!(!opt.matches(100, 2));
        
        // Should not match when packet size is 0
        assert!(!opt.matches(0, 1));
    }

    #[test]
    fn test_modbus_unit_config() {
        let mut config = ModbusUnitConfig::new();
        assert_eq!(config.option_count(), 0);
        
        config.add_option(ModbusUnitOption::new(1));
        assert_eq!(config.option_count(), 1);
        
        config.add_option(ModbusUnitOption::new(2));
        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_modbus_unit_config_find_match() {
        let mut config = ModbusUnitConfig::new();
        config.add_option(ModbusUnitOption::new(1));
        
        let match_result = config.find_match(100, 1);
        assert!(match_result.is_some());
        
        let no_match = config.find_match(100, 2);
        assert!(no_match.is_none());
        
        let no_match = config.find_match(0, 1);
        assert!(no_match.is_none());
    }
}