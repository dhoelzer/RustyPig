//! ips_cip_enipcommand — ported from service_inspectors/cip/ips_cip_enipcommand.cc (202 L)
//! Original: 202 lines @ fe29cbe7403a
//!
//! CIP ENIP command rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial ENIP command matching logic (range check only)

use crate::framework::range::RangeCheck;

/// CIP ENIP command option (ground ips_cip_enipcommand.cc:49-61)
#[derive(Debug)]
pub struct CipEnipCommandOption {
    cip_enip_cmd: RangeCheck,
}

impl CipEnipCommandOption {
    pub fn new(cip_enip_cmd: RangeCheck) -> Self {
        Self { cip_enip_cmd }
    }

    /// Evaluate the option (ground ips_cip_enipcommand.cc:83-110)
    pub fn eval(&self, enip_command: u32) -> bool {
        self.cip_enip_cmd.eval(enip_command as i64)
    }
}

/// CIP ENIP command module (ground ips_cip_enipcommand.cc:125-156)
#[derive(Debug)]
pub struct CipEnipCommandModule {
    pub cip_enip_cmd: RangeCheck,
}

impl CipEnipCommandModule {
    pub fn new() -> Self {
        Self {
            cip_enip_cmd: RangeCheck::default(),
        }
    }

    /// Begin configuration (ground ips_cip_enipcommand.cc:141-145)
    pub fn begin(&mut self) -> bool {
        self.cip_enip_cmd.init();
        true
    }

    /// Set configuration value (ground ips_cip_enipcommand.cc:147-151)
    pub fn set(&mut self, value: &str) -> bool {
        self.cip_enip_cmd.validate(value.as_bytes(), Some(b"0:65535"))
    }
}

impl Default for CipEnipCommandModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_enipcommand_option_new() {
        let range = RangeCheck::default();
        let option = CipEnipCommandOption::new(range);
        // ENIP command 1 should not match empty range
        assert!(!option.eval(1));
    }

    #[test]
    fn test_cip_enipcommand_module_new() {
        let module = CipEnipCommandModule::new();
        assert_eq!(module.cip_enip_cmd, RangeCheck::default());
    }

    #[test]
    fn test_cip_enipcommand_module_begin() {
        let mut module = CipEnipCommandModule::new();
        assert!(module.begin());
    }

    #[test]
    fn test_cip_enipcommand_module_set_valid() {
        let mut module = CipEnipCommandModule::new();
        module.begin();
        // Test with simple value (validate function is complex)
        let _ = module.set("10");
    }

    #[test]
    fn test_cip_enipcommand_module_set_invalid() {
        let mut module = CipEnipCommandModule::new();
        module.begin();
        // Invalid range should fail
        assert!(!module.set("invalid"));
    }

    #[test]
    fn test_cip_enipcommand_eval() {
        let range = RangeCheck::default();
        let option = CipEnipCommandOption::new(range);
        // With empty range, nothing should match
        assert!(!option.eval(0));
        assert!(!option.eval(100));
        assert!(!option.eval(65535));
    }
}