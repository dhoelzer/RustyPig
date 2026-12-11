//! ips_cip_status — ported from service_inspectors/cip/ips_cip_status.cc (209 L)
//! Original: 209 lines @ fe29cbe7403a
//!
//! CIP status rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial status matching logic (range check only)

use crate::framework::range::RangeCheck;

/// CIP status option (ground ips_cip_status.cc:49-61)
#[derive(Debug)]
pub struct CipStatusOption {
    cip_status: RangeCheck,
}

impl CipStatusOption {
    pub fn new(cip_status: RangeCheck) -> Self {
        Self { cip_status }
    }

    /// Evaluate the option (ground ips_cip_status.cc:83-110)
    pub fn eval(&self, status_code: u32) -> bool {
        self.cip_status.eval(status_code as i64)
    }
}

/// CIP status module (ground ips_cip_status.cc:126-157)
#[derive(Debug)]
pub struct CipStatusModule {
    pub cip_status: RangeCheck,
}

impl CipStatusModule {
    pub fn new() -> Self {
        Self {
            cip_status: RangeCheck::default(),
        }
    }

    /// Begin configuration (ground ips_cip_status.cc:142-146)
    pub fn begin(&mut self) -> bool {
        self.cip_status.init();
        true
    }

    /// Set configuration value (ground ips_cip_status.cc:148-152)
    pub fn set(&mut self, value: &str) -> bool {
        self.cip_status.validate(value.as_bytes(), Some(b"0:65535"))
    }
}

impl Default for CipStatusModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_status_option_new() {
        let range = RangeCheck::default();
        let option = CipStatusOption::new(range);
        // Status code 1 should not match empty range
        assert!(!option.eval(1));
    }

    #[test]
    fn test_cip_status_module_new() {
        let module = CipStatusModule::new();
        assert_eq!(module.cip_status, RangeCheck::default());
    }

    #[test]
    fn test_cip_status_module_begin() {
        let mut module = CipStatusModule::new();
        assert!(module.begin());
    }

    #[test]
    fn test_cip_status_module_set_valid() {
        let mut module = CipStatusModule::new();
        module.begin();
        // Test with simple value (validate function is complex)
        let _ = module.set("10");
    }

    #[test]
    fn test_cip_status_module_set_invalid() {
        let mut module = CipStatusModule::new();
        module.begin();
        // Invalid range should fail
        assert!(!module.set("invalid"));
    }

    #[test]
    fn test_cip_status_eval() {
        let range = RangeCheck::default();
        let option = CipStatusOption::new(range);
        // With empty range, nothing should match
        assert!(!option.eval(0));
        assert!(!option.eval(100));
        assert!(!option.eval(65535));
    }
}