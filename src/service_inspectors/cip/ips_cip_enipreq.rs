//! ips_cip_enipreq — ported from service_inspectors/cip/ips_cip_enipreq.cc (165 L)
//! Original: 165 lines @ fe29cbe7403a
//!
//! CIP ENIP request rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial ENIP request matching logic (direction check only)

/// CIP ENIP request option (ground ips_cip_enipreq.cc:48-58)
#[derive(Debug)]
pub struct CipEnipreqOption;

impl CipEnipreqOption {
    pub fn new() -> Self {
        Self
    }

    /// Evaluate the option (ground ips_cip_enipreq.cc:75-95)
    /// Returns true if direction is CIP_FROM_CLIENT
    pub fn eval(&self, direction: u32) -> bool {
        // CIP_FROM_CLIENT = 1 (simplified)
        direction == 1
    }
}

impl Default for CipEnipreqOption {
    fn default() -> Self {
        Self::new()
    }
}

/// CIP ENIP request module (ground ips_cip_enipreq.cc:100-130)
#[derive(Debug)]
pub struct CipEnipreqModule;

impl CipEnipreqModule {
    pub fn new() -> Self {
        Self
    }

    /// Begin configuration (ground ips_cip_enipreq.cc:125-129)
    pub fn begin(&mut self) -> bool {
        true
    }
}

impl Default for CipEnipreqModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_enipreq_option_new() {
        let option = CipEnipreqOption::new();
        // Direction 1 (CIP_FROM_CLIENT) should match
        assert!(option.eval(1));
    }

    #[test]
    fn test_cip_enipreq_eval_client() {
        let option = CipEnipreqOption::new();
        // CIP_FROM_CLIENT = 1
        assert!(option.eval(1));
    }

    #[test]
    fn test_cip_enipreq_eval_server() {
        let option = CipEnipreqOption::new();
        // CIP_FROM_SERVER = 2 (simplified)
        assert!(!option.eval(2));
    }

    #[test]
    fn test_cip_enipreq_eval_unknown() {
        let option = CipEnipreqOption::new();
        // Unknown direction should not match
        assert!(!option.eval(0));
        assert!(!option.eval(255));
    }

    #[test]
    fn test_cip_enipreq_module_new() {
        let _module = CipEnipreqModule::new();
        // Module has no state to check
    }

    #[test]
    fn test_cip_enipreq_module_begin() {
        let mut module = CipEnipreqModule::new();
        assert!(module.begin());
    }
}