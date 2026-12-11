//! s7comm_opcode — ported from service_inspectors/s7commplus/ips_s7comm_opcode.cc (227 L)
//! Original: 227 lines @ fe29cbe7403a
//!
//! S7CommPlus (Siemens S7 Industrial Protocol) opcode rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// S7CommPlus opcode values
pub const S7COMMPLUS_OPCODE_REQUEST: u8 = 0x31;
pub const S7COMMPLUS_OPCODE_RESPONSE: u8 = 0x32;
pub const S7COMMPLUS_OPCODE_NOTIFICATION: u8 = 0x33;
pub const S7COMMPLUS_OPCODE_RESPONSE2: u8 = 0x02;

/// S7CommPlus opcode map entry
#[derive(Debug, Clone)]
pub struct S7commplusOpcodeMap {
    pub name: &'static str,
    pub opcode: u8,
}

/// S7CommPlus opcode map
pub const S7COMMPLUS_OPCODE_MAP: &[S7commplusOpcodeMap] = &[
    S7commplusOpcodeMap { name: "request", opcode: S7COMMPLUS_OPCODE_REQUEST },
    S7commplusOpcodeMap { name: "response", opcode: S7COMMPLUS_OPCODE_RESPONSE },
    S7commplusOpcodeMap { name: "notification", opcode: S7COMMPLUS_OPCODE_NOTIFICATION },
    S7commplusOpcodeMap { name: "response2", opcode: S7COMMPLUS_OPCODE_RESPONSE2 },
];

/// S7CommPlus Opcode Option
#[derive(Debug, Clone)]
pub struct S7commplusOpcodeOption {
    pub opcode: u8,
}

impl S7commplusOpcodeOption {
    pub fn new(opcode: u8) -> Self {
        Self { opcode }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        self.opcode as u32
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &S7commplusOpcodeOption) -> bool {
        self.opcode == other.opcode
    }

    /// Check if an S7CommPlus opcode matches this option
    pub fn matches(&self, opcode: u8) -> bool {
        opcode == self.opcode
    }

    /// Look up opcode by name
    pub fn lookup_by_name(name: &str) -> Option<u8> {
        S7COMMPLUS_OPCODE_MAP.iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.opcode)
    }

    /// Look up opcode name by code
    pub fn lookup_by_code(opcode: u8) -> Option<&'static str> {
        S7COMMPLUS_OPCODE_MAP.iter()
            .find(|entry| entry.opcode == opcode)
            .map(|entry| entry.name)
    }
}

/// S7CommPlus Opcode Rule Option configuration
#[derive(Debug, Clone)]
pub struct S7commplusOpcodeConfig {
    pub enabled: bool,
    pub options: Vec<S7commplusOpcodeOption>,
}

impl S7commplusOpcodeConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: S7commplusOpcodeOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &S7commplusOpcodeOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[S7commplusOpcodeOption] {
        &self.options
    }

    /// Find matching option for a given opcode
    pub fn find_match(&self, opcode: u8) -> Option<&S7commplusOpcodeOption> {
        self.options.iter().find(|opt| opt.matches(opcode))
    }
}

impl Default for S7commplusOpcodeConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s7commplus_opcode_option_new() {
        let opt = S7commplusOpcodeOption::new(S7COMMPLUS_OPCODE_REQUEST);
        assert_eq!(opt.opcode, S7COMMPLUS_OPCODE_REQUEST);
    }

    #[test]
    fn test_s7commplus_opcode_option_hash() {
        let opt1 = S7commplusOpcodeOption::new(0x31);
        let opt2 = S7commplusOpcodeOption::new(0x31);
        let opt3 = S7commplusOpcodeOption::new(0x32);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_s7commplus_opcode_option_equals() {
        let opt1 = S7commplusOpcodeOption::new(0x31);
        let opt2 = S7commplusOpcodeOption::new(0x31);
        let opt3 = S7commplusOpcodeOption::new(0x32);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_s7commplus_opcode_option_matches() {
        let opt = S7commplusOpcodeOption::new(S7COMMPLUS_OPCODE_REQUEST);
        assert!(opt.matches(S7COMMPLUS_OPCODE_REQUEST));
        assert!(!opt.matches(S7COMMPLUS_OPCODE_RESPONSE));
    }

    #[test]
    fn test_s7commplus_opcode_lookup_by_name() {
        assert_eq!(S7commplusOpcodeOption::lookup_by_name("request"), Some(S7COMMPLUS_OPCODE_REQUEST));
        assert_eq!(S7commplusOpcodeOption::lookup_by_name("response"), Some(S7COMMPLUS_OPCODE_RESPONSE));
        assert_eq!(S7commplusOpcodeOption::lookup_by_name("notification"), Some(S7COMMPLUS_OPCODE_NOTIFICATION));
        assert_eq!(S7commplusOpcodeOption::lookup_by_name("response2"), Some(S7COMMPLUS_OPCODE_RESPONSE2));
        assert_eq!(S7commplusOpcodeOption::lookup_by_name("invalid"), None);
    }

    #[test]
    fn test_s7commplus_opcode_lookup_by_code() {
        assert_eq!(S7commplusOpcodeOption::lookup_by_code(S7COMMPLUS_OPCODE_REQUEST), Some("request"));
        assert_eq!(S7commplusOpcodeOption::lookup_by_code(S7COMMPLUS_OPCODE_RESPONSE), Some("response"));
        assert_eq!(S7commplusOpcodeOption::lookup_by_code(0xFF), None);
    }

    #[test]
    fn test_s7commplus_opcode_config() {
        let mut config = S7commplusOpcodeConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt1 = S7commplusOpcodeOption::new(0x31);
        let opt2 = S7commplusOpcodeOption::new(0x32);
        
        config.add_option(opt1.clone());
        config.add_option(opt2.clone());
        assert_eq!(config.get_options().len(), 2);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 1);
    }

    #[test]
    fn test_s7commplus_opcode_config_find_match() {
        let mut config = S7commplusOpcodeConfig::new();
        let opt = S7commplusOpcodeOption::new(S7COMMPLUS_OPCODE_REQUEST);
        config.add_option(opt);

        assert!(config.find_match(S7COMMPLUS_OPCODE_REQUEST).is_some());
        assert!(config.find_match(0xFF).is_none());
    }
}