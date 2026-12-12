//! ips_cip_rsp — ported from service_inspectors/cip/ips_cip_rsp.cc (166 L)
//! Original: 166 lines @ fe29cbe7403a
//!
//! CIP response rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial CIP response matching logic (message type and response check only)

/// CIP response option (ground ips_cip_rsp.cc:48-58)
#[derive(Debug)]
pub struct CipRspOption;

impl CipRspOption {
    pub fn new() -> Self {
        Self
    }

    /// Evaluate the option (ground ips_cip_rsp.cc:75-96)
    /// Returns true if message type is explicit AND is NOT a CIP request (i.e., response)
    pub fn eval(&self, message_type: u32, is_request: bool) -> bool {
        // CipMessageTypeExplicit = 1 (simplified)
        message_type == 1 && !is_request
    }
}

impl Default for CipRspOption {
    fn default() -> Self {
        Self::new()
    }
}

/// CIP response module (ground ips_cip_rsp.cc:101-130)
#[derive(Debug)]
pub struct CipRspModule;

impl CipRspModule {
    pub fn new() -> Self {
        Self
    }

    /// Begin configuration (ground ips_cip_rsp.cc:126-130)
    pub fn begin(&mut self) -> bool {
        true
    }
}

impl Default for CipRspModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_rsp_option_new() {
        let option = CipRspOption::new();
        // Explicit message type and response should match
        assert!(option.eval(1, false));
    }

    #[test]
    fn test_cip_rsp_eval_explicit_response() {
        let option = CipRspOption::new();
        // Explicit (1) and response (false) should match
        assert!(option.eval(1, false));
    }

    #[test]
    fn test_cip_rsp_eval_explicit_request() {
        let option = CipRspOption::new();
        // Explicit (1) but request (true) should not match
        assert!(!option.eval(1, true));
    }

    #[test]
    fn test_cip_rsp_eval_non_explicit() {
        let option = CipRspOption::new();
        // Non-explicit message type should not match
        assert!(!option.eval(0, false));
        assert!(!option.eval(2, false));
    }

    #[test]
    fn test_cip_rsp_module_new() {
        let _module = CipRspModule::new();
        // Module has no state to check
    }

    #[test]
    fn test_cip_rsp_module_begin() {
        let mut module = CipRspModule::new();
        assert!(module.begin());
    }
}