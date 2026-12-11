//! dnp3_func — ported from service_inspectors/dnp3/ips_dnp3_func.cc (220 L)
//! Original: 220 lines @ fe29cbe7403a
//!
//! DNP3 (Distributed Network Protocol) function code rule option.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// DNP3 function codes
pub const DNP3_FUNC_READ: u16 = 0x01;
pub const DNP3_FUNC_WRITE: u16 = 0x02;
pub const DNP3_FUNC_SELECT: u16 = 0x03;
pub const DNP3_FUNC_DIRECT_OPERATE: u16 = 0x04;
pub const DNP3_FUNC_DIRECT_OPERATE_NR: u16 = 0x05;
pub const DNP3_FUNC_DIRECT_VERIFY: u16 = 0x06;
pub const DNP3_FUNC_INTEGRITY_POLL: u16 = 0x07;
pub const DNP3_FUNC_GET_GROUPS: u16 = 0x20;
pub const DNP3_FUNC_HISTORY_POLL: u16 = 0x21;
pub const DNP3_FUNC_CROB_POLL: u16 = 0x22;
pub const DNP3_FUNC_RESPONSE_OBJECT_NAME: u16 = 0x23;
pub const DNP3_FUNC_RESPONSE_OBJECT: u16 = 0x24;
pub const DNP3_FUNC_UNSOL_RESPONSE: u16 = 0x81;
pub const DNP3_FUNC_UNSOL_CONFIRM: u16 = 0x82;
pub const DNP3_FUNC_UNSOL_CLASS0: u16 = 0x83;
pub const DNP3_FUNC_UNSOL_CLASS1: u16 = 0x84;
pub const DNP3_FUNC_UNSOL_CLASS2: u16 = 0x85;
pub const DNP3_FUNC_UNSOL_CLASS3: u16 = 0x86;

/// DNP3 function code rule option data
#[derive(Debug, Clone)]
pub struct Dnp3FuncRuleOptionData {
    pub func: u16,
}

/// DNP3 Function Code Option
#[derive(Debug, Clone)]
pub struct Dnp3FuncOption {
    pub frtod: Dnp3FuncRuleOptionData,
}

impl Dnp3FuncOption {
    pub fn new(func: u16) -> Self {
        Self {
            frtod: Dnp3FuncRuleOptionData { func },
        }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        let mut h = self.frtod.func as u32;
        h = h.wrapping_mul(31);
        h
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &Dnp3FuncOption) -> bool {
        self.frtod.func == other.frtod.func
    }

    /// Check if a function code matches this option
    pub fn matches(&self, func: u16) -> bool {
        self.frtod.func == func
    }

    /// Check if function is READ
    pub fn is_read(&self) -> bool {
        self.frtod.func == DNP3_FUNC_READ
    }

    /// Check if function is WRITE
    pub fn is_write(&self) -> bool {
        self.frtod.func == DNP3_FUNC_WRITE
    }

    /// Check if function is SELECT
    pub fn is_select(&self) -> bool {
        self.frtod.func == DNP3_FUNC_SELECT
    }

    /// Check if function is DIRECT_OPERATE
    pub fn is_direct_operate(&self) -> bool {
        self.frtod.func == DNP3_FUNC_DIRECT_OPERATE
    }

    /// Check if function is GET_GROUPS
    pub fn is_get_groups(&self) -> bool {
        self.frtod.func == DNP3_FUNC_GET_GROUPS
    }

    /// Check if function is HISTORY_POLL
    pub fn is_history_poll(&self) -> bool {
        self.frtod.func == DNP3_FUNC_HISTORY_POLL
    }

    /// Check if function is UNSOLICITED_RESPONSE
    pub fn is_unsolicited_response(&self) -> bool {
        self.frtod.func == DNP3_FUNC_UNSOL_RESPONSE
    }

    /// Get function code
    pub fn get_func(&self) -> u16 {
        self.frtod.func
    }
}

/// DNP3 Function Code Rule Option configuration
#[derive(Debug, Clone)]
pub struct Dnp3FuncConfig {
    pub enabled: bool,
    pub options: Vec<Dnp3FuncOption>,
}

impl Dnp3FuncConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: Dnp3FuncOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &Dnp3FuncOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[Dnp3FuncOption] {
        &self.options
    }

    /// Find matching option for a given function code
    pub fn find_match(&self, func: u16) -> Option<&Dnp3FuncOption> {
        self.options.iter().find(|opt| opt.matches(func))
    }
}

impl Default for Dnp3FuncConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dnp3_func_option_new() {
        let opt = Dnp3FuncOption::new(DNP3_FUNC_READ);
        assert_eq!(opt.frtod.func, DNP3_FUNC_READ);
    }

    #[test]
    fn test_dnp3_func_option_hash() {
        let opt1 = Dnp3FuncOption::new(DNP3_FUNC_READ);
        let opt2 = Dnp3FuncOption::new(DNP3_FUNC_READ);
        let opt3 = Dnp3FuncOption::new(DNP3_FUNC_WRITE);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_dnp3_func_option_equals() {
        let opt1 = Dnp3FuncOption::new(DNP3_FUNC_READ);
        let opt2 = Dnp3FuncOption::new(DNP3_FUNC_READ);
        let opt3 = Dnp3FuncOption::new(DNP3_FUNC_WRITE);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_dnp3_func_option_matches() {
        let opt = Dnp3FuncOption::new(DNP3_FUNC_READ);
        
        assert!(opt.matches(DNP3_FUNC_READ));
        assert!(!opt.matches(DNP3_FUNC_WRITE));
        assert!(!opt.matches(DNP3_FUNC_SELECT));
    }

    #[test]
    fn test_dnp3_func_option_func_checks() {
        let opt_read = Dnp3FuncOption::new(DNP3_FUNC_READ);
        assert!(opt_read.is_read());
        assert!(!opt_read.is_write());
        assert!(!opt_read.is_select());
        
        let opt_write = Dnp3FuncOption::new(DNP3_FUNC_WRITE);
        assert!(opt_write.is_write());
        assert!(!opt_write.is_read());
        
        let opt_select = Dnp3FuncOption::new(DNP3_FUNC_SELECT);
        assert!(opt_select.is_select());
        assert!(!opt_select.is_read());
        
        let opt_operate = Dnp3FuncOption::new(DNP3_FUNC_DIRECT_OPERATE);
        assert!(opt_operate.is_direct_operate());
        assert!(!opt_operate.is_read());
    }

    #[test]
    fn test_dnp3_func_option_getters() {
        let opt = Dnp3FuncOption::new(DNP3_FUNC_READ);
        assert_eq!(opt.get_func(), DNP3_FUNC_READ);
    }

    #[test]
    fn test_dnp3_func_config() {
        let mut config = Dnp3FuncConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt1 = Dnp3FuncOption::new(DNP3_FUNC_READ);
        let opt2 = Dnp3FuncOption::new(DNP3_FUNC_WRITE);
        
        config.add_option(opt1.clone());
        config.add_option(opt2.clone());
        assert_eq!(config.get_options().len(), 2);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 1);
    }

    #[test]
    fn test_dnp3_func_config_find_match() {
        let mut config = Dnp3FuncConfig::new();
        let opt = Dnp3FuncOption::new(DNP3_FUNC_READ);
        config.add_option(opt);

        assert!(config.find_match(DNP3_FUNC_READ).is_some());
        assert!(config.find_match(DNP3_FUNC_WRITE).is_none());
    }
}