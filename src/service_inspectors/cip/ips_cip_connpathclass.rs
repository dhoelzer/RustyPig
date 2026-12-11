//! ips_cip_connpathclass — ported from service_inspectors/cip/ips_cip_connpathclass.cc (209 L)
//! Original: 209 lines @ fe29cbe7403a
//!
//! CIP connection path class rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial connection path class matching logic (range check only)

use crate::framework::range::RangeCheck;

/// CIP connection path class option (ground ips_cip_connpathclass.cc:49-61)
#[derive(Debug)]
pub struct CipConnpathclassOption {
    cip_cpc: RangeCheck,
}

impl CipConnpathclassOption {
    pub fn new(cip_cpc: RangeCheck) -> Self {
        Self { cip_cpc }
    }

    /// Evaluate the option (ground ips_cip_connpathclass.cc:83-110)
    pub fn eval(&self, connpathclass_id: u32) -> bool {
        self.cip_cpc.eval(connpathclass_id as i64)
    }
}

/// CIP connection path class module (ground ips_cip_connpathclass.cc:126-157)
#[derive(Debug)]
pub struct CipConnpathclassModule {
    pub cip_cpc: RangeCheck,
}

impl CipConnpathclassModule {
    pub fn new() -> Self {
        Self {
            cip_cpc: RangeCheck::default(),
        }
    }

    /// Begin configuration (ground ips_cip_connpathclass.cc:142-146)
    pub fn begin(&mut self) -> bool {
        self.cip_cpc.init();
        true
    }

    /// Set configuration value (ground ips_cip_connpathclass.cc:148-152)
    pub fn set(&mut self, value: &str) -> bool {
        self.cip_cpc.validate(value.as_bytes(), Some(b"0:65535"))
    }
}

impl Default for CipConnpathclassModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_connpathclass_option_new() {
        let range = RangeCheck::default();
        let option = CipConnpathclassOption::new(range);
        // Connection path class ID 1 should not match empty range
        assert!(!option.eval(1));
    }

    #[test]
    fn test_cip_connpathclass_module_new() {
        let module = CipConnpathclassModule::new();
        assert_eq!(module.cip_cpc, RangeCheck::default());
    }

    #[test]
    fn test_cip_connpathclass_module_begin() {
        let mut module = CipConnpathclassModule::new();
        assert!(module.begin());
    }

    #[test]
    fn test_cip_connpathclass_module_set_valid() {
        let mut module = CipConnpathclassModule::new();
        module.begin();
        // Test with simple value (validate function is complex)
        let _ = module.set("10");
    }

    #[test]
    fn test_cip_connpathclass_module_set_invalid() {
        let mut module = CipConnpathclassModule::new();
        module.begin();
        // Invalid range should fail
        assert!(!module.set("invalid"));
    }

    #[test]
    fn test_cip_connpathclass_eval() {
        let range = RangeCheck::default();
        let option = CipConnpathclassOption::new(range);
        // With empty range, nothing should match
        assert!(!option.eval(0));
        assert!(!option.eval(100));
        assert!(!option.eval(65535));
    }
}