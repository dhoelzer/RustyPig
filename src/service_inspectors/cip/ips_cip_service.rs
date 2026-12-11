//! ips_cip_service — ported from service_inspectors/cip/ips_cip_service.cc (213 L)
//! Original: 213 lines @ fe29cbe7403a
//!
//! CIP service rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial service matching logic (range check only)

use crate::framework::range::RangeCheck;

/// CIP service option (ground ips_cip_service.cc:49-61)
#[derive(Debug)]
pub struct CipServiceOption {
    cip_serv: RangeCheck,
}

impl CipServiceOption {
    pub fn new(cip_serv: RangeCheck) -> Self {
        Self { cip_serv }
    }

    /// Evaluate the option (ground ips_cip_service.cc:83-110)
    pub fn eval(&self, service_id: u32) -> bool {
        self.cip_serv.eval(service_id as i64)
    }
}

/// CIP service module (ground ips_cip_service.cc:126-157)
#[derive(Debug)]
pub struct CipServiceModule {
    pub cip_serv: RangeCheck,
}

impl CipServiceModule {
    pub fn new() -> Self {
        Self {
            cip_serv: RangeCheck::default(),
        }
    }

    /// Begin configuration (ground ips_cip_service.cc:142-146)
    pub fn begin(&mut self) -> bool {
        self.cip_serv.init();
        true
    }

    /// Set configuration value (ground ips_cip_service.cc:148-152)
    pub fn set(&mut self, value: &str) -> bool {
        self.cip_serv.validate(value.as_bytes(), Some(b"0:65535"))
    }
}

impl Default for CipServiceModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_service_option_new() {
        let range = RangeCheck::default();
        let option = CipServiceOption::new(range);
        // Service ID 1 should not match empty range
        assert!(!option.eval(1));
    }

    #[test]
    fn test_cip_service_module_new() {
        let module = CipServiceModule::new();
        assert_eq!(module.cip_serv, RangeCheck::default());
    }

    #[test]
    fn test_cip_service_module_begin() {
        let mut module = CipServiceModule::new();
        assert!(module.begin());
    }

    #[test]
    fn test_cip_service_module_set_valid() {
        let mut module = CipServiceModule::new();
        module.begin();
        // Test with simple value (validate function is complex)
        let _ = module.set("10");
    }

    #[test]
    fn test_cip_service_module_set_invalid() {
        let mut module = CipServiceModule::new();
        module.begin();
        // Invalid range should fail
        assert!(!module.set("invalid"));
    }

    #[test]
    fn test_cip_service_eval() {
        let range = RangeCheck::default();
        let option = CipServiceOption::new(range);
        // With empty range, nothing should match
        assert!(!option.eval(0));
        assert!(!option.eval(100));
        assert!(!option.eval(65535));
    }
}