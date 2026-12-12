//! ips_cip_req — ported from service_inspectors/cip/ips_cip_req.cc (166 L)
//! Original: 166 lines @ fe29cbe7403a
//!
//! CIP request rule option.
//!
//! Deviations (documented):
//! - Simplified CIP flow data structure (simplified session data)
//! - Partial CIP request matching logic (message type and request check only)

/// CIP request option (ground ips_cip_req.cc:48-58)
#[derive(Debug)]
pub struct CipReqOption;

impl CipReqOption {
    pub fn new() -> Self {
        Self
    }

    /// Evaluate the option (ground ips_cip_req.cc:75-96)
    /// Returns true if message type is explicit AND is a CIP request
    pub fn eval(&self, message_type: u32, is_request: bool) -> bool {
        // CipMessageTypeExplicit = 1 (simplified)
        message_type == 1 && is_request
    }
}

impl Default for CipReqOption {
    fn default() -> Self {
        Self::new()
    }
}

/// CIP request module (ground ips_cip_req.cc:101-130)
#[derive(Debug)]
pub struct CipReqModule;

impl CipReqModule {
    pub fn new() -> Self {
        Self
    }

    /// Begin configuration (ground ips_cip_req.cc:126-130)
    pub fn begin(&mut self) -> bool {
        true
    }
}

impl Default for CipReqModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cip_req_option_new() {
        let option = CipReqOption::new();
        // Explicit message type and request should match
        assert!(option.eval(1, true));
    }

    #[test]
    fn test_cip_req_eval_explicit_request() {
        let option = CipReqOption::new();
        // Explicit (1) and request (true) should match
        assert!(option.eval(1, true));
    }

    #[test]
    fn test_cip_req_eval_explicit_response() {
        let option = CipReqOption::new();
        // Explicit (1) but response (false) should not match
        assert!(!option.eval(1, false));
    }

    #[test]
    fn test_cip_req_eval_non_explicit() {
        let option = CipReqOption::new();
        // Non-explicit message type should not match
        assert!(!option.eval(0, true));
        assert!(!option.eval(2, true));
    }

    #[test]
    fn test_cip_req_module_new() {
        let _module = CipReqModule::new();
        // Module has no state to check
    }

    #[test]
    fn test_cip_req_module_begin() {
        let mut module = CipReqModule::new();
        assert!(module.begin());
    }
}