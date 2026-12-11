//! ips_sip_stat_code — ported from service_inspectors/sip/ips_sip_stat_code.cc (238 L)
//! Original: 238 lines @ fe29cbe7403a
//!
//! SIP status code rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (Vec<u16> stat_codes instead of C++ class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified
//! - Status code constants defined locally (not in separate header)

/// SIP status code constants
pub const SIP_NUM_STAT_CODE_MAX: usize = 16;
pub const MIN_STAT_CODE: u16 = 100;
pub const NUM_OF_RESPONSE_TYPES: u16 = 10; // Simplified

/// SIP status code rule option data
#[derive(Debug, Clone)]
pub struct SipStatCodeRuleOptData {
    pub stat_codes: Vec<u16>,
}

impl SipStatCodeRuleOptData {
    pub fn new() -> Self {
        Self { stat_codes: Vec::new() }
    }

    pub fn add_stat_code(&mut self, code: u16) -> bool {
        if self.stat_codes.len() >= SIP_NUM_STAT_CODE_MAX {
            return false;
        }
        self.stat_codes.push(code);
        true
    }

    pub fn is_valid_stat_code(code: u16) -> bool {
        // Must be a single digit (1-9) or a 3-digit number (100-999)
        (code >= 1 && code <= 9) || (code >= MIN_STAT_CODE && code <= 999)
    }
}

impl Default for SipStatCodeRuleOptData {
    fn default() -> Self {
        Self::new()
    }
}

/// SIP status code rule option
#[derive(Debug, Clone)]
pub struct SipStatCodeOption {
    ssod: SipStatCodeRuleOptData,
}

impl SipStatCodeOption {
    pub fn new(ssod: SipStatCodeRuleOptData) -> Self {
        Self { ssod }
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash
        let _a = 0u32;
        let _b = 0u32;
        let mut c = 0u32;
        
        // Simple mix over stat codes
        for &code in &self.ssod.stat_codes {
            c = c.wrapping_mul(31) + (code as u32);
        }
        
        c
    }

    pub fn equals(&self, other: &SipStatCodeOption) -> bool {
        self.ssod.stat_codes == other.ssod.stat_codes
    }

    pub fn matches(&self, packet_dsize: usize, status_code: u16) -> bool {
        // Simplified matching
        if packet_dsize == 0 || status_code == 0 {
            return false;
        }

        // Match the stat code
        let short_code = status_code / 100;
        
        for &stat_code in &self.ssod.stat_codes {
            if stat_code == 0 {
                break;
            }

            if stat_code == short_code || stat_code == status_code {
                return true;
            }
        }

        false
    }

    pub fn get_cursor_type(&self) -> &'static str {
        // In real implementation, this would be CAT_SET_FAST_PATTERN
        "CAT_SET_FAST_PATTERN"
    }

    pub fn get_stat_codes(&self) -> &Vec<u16> {
        &self.ssod.stat_codes
    }
}

/// SIP status code rule option configuration
#[derive(Debug)]
pub struct SipStatCodeConfig {
    options: Vec<SipStatCodeOption>,
}

impl SipStatCodeConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: SipStatCodeOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize, status_code: u16) -> Option<&SipStatCodeOption> {
        self.options.iter().find(|opt| opt.matches(packet_dsize, status_code))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for SipStatCodeConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sip_stat_code_constants() {
        assert_eq!(SIP_NUM_STAT_CODE_MAX, 16);
        assert_eq!(MIN_STAT_CODE, 100);
    }

    #[test]
    fn test_sip_stat_code_rule_opt_data_new() {
        let ssod = SipStatCodeRuleOptData::new();
        assert_eq!(ssod.stat_codes.len(), 0);
    }

    #[test]
    fn test_sip_stat_code_rule_opt_data_add() {
        let mut ssod = SipStatCodeRuleOptData::new();
        
        assert!(ssod.add_stat_code(200));
        assert!(ssod.add_stat_code(404));
        assert_eq!(ssod.stat_codes.len(), 2);
        assert_eq!(ssod.stat_codes[0], 200);
        assert_eq!(ssod.stat_codes[1], 404);
    }

    #[test]
    fn test_sip_stat_code_rule_opt_data_max() {
        let mut ssod = SipStatCodeRuleOptData::new();
        
        // Add up to max
        for i in 0..SIP_NUM_STAT_CODE_MAX {
            assert!(ssod.add_stat_code(200 + i as u16));
        }
        
        // Should fail when full
        assert!(!ssod.add_stat_code(999));
        assert_eq!(ssod.stat_codes.len(), SIP_NUM_STAT_CODE_MAX);
    }

    #[test]
    fn test_sip_stat_code_is_valid() {
        // Single digit codes
        assert!(SipStatCodeRuleOptData::is_valid_stat_code(1));
        assert!(SipStatCodeRuleOptData::is_valid_stat_code(9));
        
        // 3-digit codes
        assert!(SipStatCodeRuleOptData::is_valid_stat_code(100));
        assert!(SipStatCodeRuleOptData::is_valid_stat_code(999));
        
        // Invalid codes
        assert!(!SipStatCodeRuleOptData::is_valid_stat_code(0));
        assert!(!SipStatCodeRuleOptData::is_valid_stat_code(10));
        assert!(!SipStatCodeRuleOptData::is_valid_stat_code(99));
        assert!(!SipStatCodeRuleOptData::is_valid_stat_code(1000));
    }

    #[test]
    fn test_sip_stat_code_option_new() {
        let ssod = SipStatCodeRuleOptData::new();
        let opt = SipStatCodeOption::new(ssod);
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }

    #[test]
    fn test_sip_stat_code_option_equals() {
        let mut ssod1 = SipStatCodeRuleOptData::new();
        ssod1.add_stat_code(200);
        ssod1.add_stat_code(404);
        
        let mut ssod2 = SipStatCodeRuleOptData::new();
        ssod2.add_stat_code(200);
        ssod2.add_stat_code(404);
        
        let mut ssod3 = SipStatCodeRuleOptData::new();
        ssod3.add_stat_code(500);
        
        let opt1 = SipStatCodeOption::new(ssod1);
        let opt2 = SipStatCodeOption::new(ssod2);
        let opt3 = SipStatCodeOption::new(ssod3);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_sip_stat_code_option_hash() {
        let mut ssod = SipStatCodeRuleOptData::new();
        ssod.add_stat_code(200);
        ssod.add_stat_code(404);
        
        let opt1 = SipStatCodeOption::new(ssod.clone());
        let opt2 = SipStatCodeOption::new(ssod);
        
        assert_eq!(opt1.hash(), opt2.hash());
    }

    #[test]
    fn test_sip_stat_code_option_matches() {
        let mut ssod = SipStatCodeRuleOptData::new();
        ssod.add_stat_code(200);
        ssod.add_stat_code(404);
        
        let opt = SipStatCodeOption::new(ssod);
        
        // Should match on full code
        assert!(opt.matches(100, 200));
        assert!(opt.matches(100, 404));
        
        // Should match on short code (200/100 = 2)
        let mut ssod2 = SipStatCodeRuleOptData::new();
        ssod2.add_stat_code(2);
        let opt2 = SipStatCodeOption::new(ssod2);
        assert!(opt2.matches(100, 200));
        
        // Should not match
        assert!(!opt.matches(0, 200));
        assert!(!opt.matches(100, 0));
        assert!(!opt.matches(100, 500));
    }

    #[test]
    fn test_sip_stat_code_config() {
        let mut config = SipStatCodeConfig::new();
        assert_eq!(config.option_count(), 0);
        
        let ssod = SipStatCodeRuleOptData::new();
        config.add_option(SipStatCodeOption::new(ssod));
        assert_eq!(config.option_count(), 1);
    }

    #[test]
    fn test_sip_stat_code_config_find_match() {
        let mut config = SipStatCodeConfig::new();
        
        let mut ssod = SipStatCodeRuleOptData::new();
        ssod.add_stat_code(200);
        config.add_option(SipStatCodeOption::new(ssod));
        
        let match_result = config.find_match(100, 200);
        assert!(match_result.is_some());
        
        let no_match = config.find_match(0, 200);
        assert!(no_match.is_none());
        
        let no_match = config.find_match(100, 500);
        assert!(no_match.is_none());
    }
}