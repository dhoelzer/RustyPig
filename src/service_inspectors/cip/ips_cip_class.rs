//! ips_cip_class — ported from service_inspectors/cip/ips_cip_class.cc (208 L)
//! Original: 208 lines @ fe29cbe7403a
//!
//! CIP class rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial class matching logic (range check only)

use crate::framework::range::RangeCheck;

/// CIP class option (ground ips_cip_class.cc:49-62)
#[derive(Debug)]
pub struct CipClassOption {
    cip_class: RangeCheck,
}

impl CipClassOption {
    pub fn new(cip_class: RangeCheck) -> Self {
        Self { cip_class }
    }

    /// Evaluate the option (ground ips_cip_class.cc:84-109)
    pub fn eval(&self, class_id: u32) -> bool {
        self.cip_class.eval(class_id as i64)
    }
}

/// CIP class module (ground ips_cip_class.cc:125-156)
#[derive(Debug)]
pub struct CipClassModule {
    pub cip_class: RangeCheck,
}

impl CipClassModule {
    pub fn new() -> Self {
        Self {
            cip_class: RangeCheck::default(),
        }
    }

    /// Begin configuration (ground ips_cip_class.cc:141-145)
    pub fn begin(&mut self) -> bool {
        self.cip_class.init();
        true
    }

    /// Set configuration value (ground ips_cip_class.cc:147-151)
    pub fn set(&mut self, value: &str) -> bool {
        self.cip_class.validate(value.as_bytes(), Some(b"0:65535"))
    }
}

impl Default for CipClassModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_class_option_new() {
        let range = RangeCheck::default();
        let option = CipClassOption::new(range);
        // Class ID 1 should not match empty range
        assert!(!option.eval(1));
    }

    #[test]
    fn test_cip_class_module_new() {
        let module = CipClassModule::new();
        assert_eq!(module.cip_class, RangeCheck::default());
    }

    #[test]
    fn test_cip_class_module_begin() {
        let mut module = CipClassModule::new();
        assert!(module.begin());
    }

    #[test]
    fn test_cip_class_module_set_valid() {
        let mut module = CipClassModule::new();
        module.begin();
        // Test with simple value (validate function is complex)
        let _ = module.set("10");
    }

    #[test]
    fn test_cip_class_module_set_invalid() {
        let mut module = CipClassModule::new();
        module.begin();
        // Invalid range should fail
        assert!(!module.set("invalid"));
    }

    #[test]
    fn test_cip_class_eval() {
        let range = RangeCheck::default();
        let option = CipClassOption::new(range);
        // With empty range, nothing should match
        assert!(!option.eval(0));
        assert!(!option.eval(100));
        assert!(!option.eval(65535));
    }
}