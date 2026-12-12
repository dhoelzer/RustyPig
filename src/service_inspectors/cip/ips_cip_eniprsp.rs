//! ips_cip_eniprsp — ported from service_inspectors/cip/ips_cip_eniprsp.cc (165 L)
//! Original: 165 lines @ fe29cbe7403a
//!
//! CIP ENIP response rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial ENIP response matching logic (direction check only)

/// CIP ENIP response option (ground ips_cip_eniprsp.cc:48-58)
#[derive(Debug)]
pub struct CipEnipRspOption;

impl CipEnipRspOption {
    pub fn new() -> Self {
        Self
    }

    /// Evaluate the option (ground ips_cip_eniprsp.cc:75-95)
    /// Returns true if direction is CIP_FROM_SERVER
    pub fn eval(&self, direction: u32) -> bool {
        // CIP_FROM_SERVER = 2 (simplified)
        direction == 2
    }
}

impl Default for CipEnipRspOption {
    fn default() -> Self {
        Self::new()
    }
}

/// CIP ENIP response module (ground ips_cip_eniprsp.cc:100-130)
#[derive(Debug)]
pub struct CipEnipRspModule;

impl CipEnipRspModule {
    pub fn new() -> Self {
        Self
    }

    /// Begin configuration (ground ips_cip_eniprsp.cc:125-129)
    pub fn begin(&mut self) -> bool {
        true
    }
}

impl Default for CipEnipRspModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_eniprsp_option_new() {
        let option = CipEnipRspOption::new();
        // Direction 2 (CIP_FROM_SERVER) should match
        assert!(option.eval(2));
    }

    #[test]
    fn test_cip_eniprsp_eval_server() {
        let option = CipEnipRspOption::new();
        // CIP_FROM_SERVER = 2
        assert!(option.eval(2));
    }

    #[test]
    fn test_cip_eniprsp_eval_client() {
        let option = CipEnipRspOption::new();
        // CIP_FROM_CLIENT = 1 (simplified)
        assert!(!option.eval(1));
    }

    #[test]
    fn test_cip_eniprsp_eval_unknown() {
        let option = CipEnipRspOption::new();
        // Unknown direction should not match
        assert!(!option.eval(0));
        assert!(!option.eval(255));
    }

    #[test]
    fn test_cip_eniprsp_module_new() {
        let _module = CipEnipRspModule::new();
        // Module has no state to check
    }

    #[test]
    fn test_cip_eniprsp_module_begin() {
        let mut module = CipEnipRspModule::new();
        assert!(module.begin());
    }
}