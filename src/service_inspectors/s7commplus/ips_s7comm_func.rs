//! s7comm_func — ported from service_inspectors/s7commplus/ips_s7comm_func.cc (235 L)
//! Original: 235 lines @ fe29cbe7403a
//!
//! S7CommPlus (Siemens S7 Industrial Protocol) function code rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// S7CommPlus function codes
pub const S7COMMPLUS_FUNC_EXPLORE: u16 = 0x04BB;
pub const S7COMMPLUS_FUNC_CREATEOBJECT: u16 = 0x04CA;
pub const S7COMMPLUS_FUNC_DELETEOBJECT: u16 = 0x04D4;
pub const S7COMMPLUS_FUNC_SETVARIABLE: u16 = 0x04F2;
pub const S7COMMPLUS_FUNC_GETLINK: u16 = 0x0524;
pub const S7COMMPLUS_FUNC_SETMULTIVAR: u16 = 0x0542;
pub const S7COMMPLUS_FUNC_GETMULTIVAR: u16 = 0x054C;
pub const S7COMMPLUS_FUNC_BEGINSEQUENCE: u16 = 0x0556;
pub const S7COMMPLUS_FUNC_ENDSEQUENCE: u16 = 0x0560;
pub const S7COMMPLUS_FUNC_INVOKE: u16 = 0x056B;
pub const S7COMMPLUS_FUNC_GETVARSUBSTR: u16 = 0x0586;

/// S7CommPlus function map entry
#[derive(Debug, Clone)]
pub struct S7commplusFuncMap {
    pub name: &'static str,
    pub func: u16,
}

/// S7CommPlus function map
pub const S7COMMPLUS_FUNC_MAP: &[S7commplusFuncMap] = &[
    S7commplusFuncMap { name: "explore", func: S7COMMPLUS_FUNC_EXPLORE },
    S7commplusFuncMap { name: "createobject", func: S7COMMPLUS_FUNC_CREATEOBJECT },
    S7commplusFuncMap { name: "deleteobject", func: S7COMMPLUS_FUNC_DELETEOBJECT },
    S7commplusFuncMap { name: "setvariable", func: S7COMMPLUS_FUNC_SETVARIABLE },
    S7commplusFuncMap { name: "getlink", func: S7COMMPLUS_FUNC_GETLINK },
    S7commplusFuncMap { name: "setmultivar", func: S7COMMPLUS_FUNC_SETMULTIVAR },
    S7commplusFuncMap { name: "getmultivar", func: S7COMMPLUS_FUNC_GETMULTIVAR },
    S7commplusFuncMap { name: "beginsequence", func: S7COMMPLUS_FUNC_BEGINSEQUENCE },
    S7commplusFuncMap { name: "endsequence", func: S7COMMPLUS_FUNC_ENDSEQUENCE },
    S7commplusFuncMap { name: "invoke", func: S7COMMPLUS_FUNC_INVOKE },
    S7commplusFuncMap { name: "getvarsubstr", func: S7COMMPLUS_FUNC_GETVARSUBSTR },
];

/// S7CommPlus Function Option
#[derive(Debug, Clone)]
pub struct S7commplusFuncOption {
    pub func: u16,
}

impl S7commplusFuncOption {
    pub fn new(func: u16) -> Self {
        Self { func }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        self.func as u32
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &S7commplusFuncOption) -> bool {
        self.func == other.func
    }

    /// Check if an S7CommPlus function code matches this option
    pub fn matches(&self, func: u16) -> bool {
        func == self.func
    }

    /// Look up function code by name
    pub fn lookup_by_name(name: &str) -> Option<u16> {
        S7COMMPLUS_FUNC_MAP.iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.func)
    }

    /// Look up function name by code
    pub fn lookup_by_code(func: u16) -> Option<&'static str> {
        S7COMMPLUS_FUNC_MAP.iter()
            .find(|entry| entry.func == func)
            .map(|entry| entry.name)
    }
}

/// S7CommPlus Function Rule Option configuration
#[derive(Debug, Clone)]
pub struct S7commplusFuncConfig {
    pub enabled: bool,
    pub options: Vec<S7commplusFuncOption>,
}

impl S7commplusFuncConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: S7commplusFuncOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &S7commplusFuncOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[S7commplusFuncOption] {
        &self.options
    }

    /// Find matching option for a given function code
    pub fn find_match(&self, func: u16) -> Option<&S7commplusFuncOption> {
        self.options.iter().find(|opt| opt.matches(func))
    }
}

impl Default for S7commplusFuncConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s7commplus_func_option_new() {
        let opt = S7commplusFuncOption::new(S7COMMPLUS_FUNC_EXPLORE);
        assert_eq!(opt.func, S7COMMPLUS_FUNC_EXPLORE);
    }

    #[test]
    fn test_s7commplus_func_option_hash() {
        let opt1 = S7commplusFuncOption::new(0x04BB);
        let opt2 = S7commplusFuncOption::new(0x04BB);
        let opt3 = S7commplusFuncOption::new(0x04CA);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_s7commplus_func_option_equals() {
        let opt1 = S7commplusFuncOption::new(0x04BB);
        let opt2 = S7commplusFuncOption::new(0x04BB);
        let opt3 = S7commplusFuncOption::new(0x04CA);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_s7commplus_func_option_matches() {
        let opt = S7commplusFuncOption::new(S7COMMPLUS_FUNC_EXPLORE);
        assert!(opt.matches(S7COMMPLUS_FUNC_EXPLORE));
        assert!(!opt.matches(S7COMMPLUS_FUNC_CREATEOBJECT));
    }

    #[test]
    fn test_s7commplus_func_lookup_by_name() {
        assert_eq!(S7commplusFuncOption::lookup_by_name("explore"), Some(S7COMMPLUS_FUNC_EXPLORE));
        assert_eq!(S7commplusFuncOption::lookup_by_name("createobject"), Some(S7COMMPLUS_FUNC_CREATEOBJECT));
        assert_eq!(S7commplusFuncOption::lookup_by_name("invoke"), Some(S7COMMPLUS_FUNC_INVOKE));
        assert_eq!(S7commplusFuncOption::lookup_by_name("invalid"), None);
    }

    #[test]
    fn test_s7commplus_func_lookup_by_code() {
        assert_eq!(S7commplusFuncOption::lookup_by_code(S7COMMPLUS_FUNC_EXPLORE), Some("explore"));
        assert_eq!(S7commplusFuncOption::lookup_by_code(S7COMMPLUS_FUNC_CREATEOBJECT), Some("createobject"));
        assert_eq!(S7commplusFuncOption::lookup_by_code(0xFFFF), None);
    }

    #[test]
    fn test_s7commplus_func_config() {
        let mut config = S7commplusFuncConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt1 = S7commplusFuncOption::new(0x04BB);
        let opt2 = S7commplusFuncOption::new(0x04CA);
        
        config.add_option(opt1.clone());
        config.add_option(opt2.clone());
        assert_eq!(config.get_options().len(), 2);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 1);
    }

    #[test]
    fn test_s7commplus_func_config_find_match() {
        let mut config = S7commplusFuncConfig::new();
        let opt = S7commplusFuncOption::new(S7COMMPLUS_FUNC_EXPLORE);
        config.add_option(opt);

        assert!(config.find_match(S7COMMPLUS_FUNC_EXPLORE).is_some());
        assert!(config.find_match(0xFFFF).is_none());
    }
}