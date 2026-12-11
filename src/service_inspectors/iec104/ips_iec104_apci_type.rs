#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! ips_iec104_apci_type — ported from service_inspectors/iec104/ips_iec104_apci_type.cc (252 L)
//! Original: 252 lines @ fe29cbe7403a
//!
//! IEC104 APCI type rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (u8 apci_type instead of C++ class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified
//! - APCI type constants defined locally (not in separate header)

/// IEC104 APCI type constants (from iec104_parse_apdu.h)
pub const IEC104_NO_APCI: u8 = 0;
pub const IEC104_APCI_TYPE_U: u8 = 1;  // Unnumbered control function
pub const IEC104_APCI_TYPE_S: u8 = 2;  // Numbered supervisory function
pub const IEC104_APCI_TYPE_I: u8 = 3;  // Information transfer format

/// IEC104 APCI type map entry
struct Iec104ApciTypeMap {
    name: &'static str,
    apci_type: u8,
}

/// Mapping of name -> apci type for 'iec104_apci_type' option
static IEC104_APCI_TYPE_MAP: &[Iec104ApciTypeMap] = &[
    Iec104ApciTypeMap { name: "u", apci_type: IEC104_APCI_TYPE_U },
    Iec104ApciTypeMap { name: "U", apci_type: IEC104_APCI_TYPE_U },
    Iec104ApciTypeMap { name: "unnumbered_control_function", apci_type: IEC104_APCI_TYPE_U },
    Iec104ApciTypeMap { name: "s", apci_type: IEC104_APCI_TYPE_S },
    Iec104ApciTypeMap { name: "S", apci_type: IEC104_APCI_TYPE_S },
    Iec104ApciTypeMap { name: "numbered_supervisory_function", apci_type: IEC104_APCI_TYPE_S },
    Iec104ApciTypeMap { name: "i", apci_type: IEC104_APCI_TYPE_I },
    Iec104ApciTypeMap { name: "I", apci_type: IEC104_APCI_TYPE_I },
    Iec104ApciTypeMap { name: "information_transfer_format", apci_type: IEC104_APCI_TYPE_I },
];

/// Get APCI type from name (ground ips_iec104_apci_type.cc:63-76: get_apci_type)
fn get_apci_type(s: &str) -> Option<u8> {
    for entry in IEC104_APCI_TYPE_MAP {
        if entry.name == s {
            return Some(entry.apci_type);
        }
    }
    None
}

/// IEC104 APCI type rule option
#[derive(Debug, Clone, Copy)]
pub struct Iec104ApciTypeOption {
    apci_type: u8,
}

impl Iec104ApciTypeOption {
    pub fn new(apci_type: u8) -> Self {
        Self { apci_type }
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash
        let a = self.apci_type as u32;
        let b = 0u32;
        let c = 0u32;
        
        // Simple mix (not the full Bob Jenkins mix)
        let a = a.wrapping_mul(31) + b;
        let _ = b.wrapping_mul(37) + c;
        let c = c.wrapping_mul(41) + a;
        
        c
    }

    pub fn equals(&self, other: &Iec104ApciTypeOption) -> bool {
        self.apci_type == other.apci_type
    }

    pub fn matches(&self, packet_dsize: usize, iec104_apci_type: u8) -> bool {
        // Simplified matching
        if packet_dsize == 0 {
            return false;
        }

        // Check APCI type match
        self.apci_type == iec104_apci_type
    }

    pub fn get_cursor_type(&self) -> &'static str {
        // In real implementation, this would be CAT_SET_FAST_PATTERN
        "CAT_SET_FAST_PATTERN"
    }

    pub fn get_apci_type(&self) -> u8 {
        self.apci_type
    }
}

/// IEC104 APCI type rule option configuration
#[derive(Debug)]
pub struct Iec104ApciTypeConfig {
    options: Vec<Iec104ApciTypeOption>,
}

impl Iec104ApciTypeConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: Iec104ApciTypeOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize, iec104_apci_type: u8) -> Option<&Iec104ApciTypeOption> {
        self.options.iter().find(|opt| opt.matches(packet_dsize, iec104_apci_type))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for Iec104ApciTypeConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iec104_apci_type_constants() {
        assert_eq!(IEC104_NO_APCI, 0);
        assert_eq!(IEC104_APCI_TYPE_U, 1);
        assert_eq!(IEC104_APCI_TYPE_S, 2);
        assert_eq!(IEC104_APCI_TYPE_I, 3);
    }

    #[test]
    fn test_get_apci_type_lowercase() {
        assert_eq!(get_apci_type("u"), Some(IEC104_APCI_TYPE_U));
        assert_eq!(get_apci_type("s"), Some(IEC104_APCI_TYPE_S));
        assert_eq!(get_apci_type("i"), Some(IEC104_APCI_TYPE_I));
    }

    #[test]
    fn test_get_apci_type_uppercase() {
        assert_eq!(get_apci_type("U"), Some(IEC104_APCI_TYPE_U));
        assert_eq!(get_apci_type("S"), Some(IEC104_APCI_TYPE_S));
        assert_eq!(get_apci_type("I"), Some(IEC104_APCI_TYPE_I));
    }

    #[test]
    fn test_get_apci_type_full_names() {
        assert_eq!(get_apci_type("unnumbered_control_function"), Some(IEC104_APCI_TYPE_U));
        assert_eq!(get_apci_type("numbered_supervisory_function"), Some(IEC104_APCI_TYPE_S));
        assert_eq!(get_apci_type("information_transfer_format"), Some(IEC104_APCI_TYPE_I));
    }

    #[test]
    fn test_get_apci_type_invalid() {
        assert_eq!(get_apci_type("invalid"), None);
        assert_eq!(get_apci_type(""), None);
    }

    #[test]
    fn test_iec104_apci_type_option_new() {
        let opt = Iec104ApciTypeOption::new(IEC104_APCI_TYPE_U);
        assert_eq!(opt.get_apci_type(), IEC104_APCI_TYPE_U);
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }

    #[test]
    fn test_iec104_apci_type_option_equals() {
        let opt1 = Iec104ApciTypeOption::new(IEC104_APCI_TYPE_U);
        let opt2 = Iec104ApciTypeOption::new(IEC104_APCI_TYPE_U);
        let opt3 = Iec104ApciTypeOption::new(IEC104_APCI_TYPE_S);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_iec104_apci_type_option_hash() {
        let opt1 = Iec104ApciTypeOption::new(IEC104_APCI_TYPE_U);
        let opt2 = Iec104ApciTypeOption::new(IEC104_APCI_TYPE_U);
        let opt3 = Iec104ApciTypeOption::new(IEC104_APCI_TYPE_S);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_iec104_apci_type_option_matches() {
        let opt = Iec104ApciTypeOption::new(IEC104_APCI_TYPE_U);
        
        // Should match if APCI type matches and packet_dsize > 0
        assert!(opt.matches(100, IEC104_APCI_TYPE_U));
        assert!(!opt.matches(0, IEC104_APCI_TYPE_U));
        assert!(!opt.matches(100, IEC104_APCI_TYPE_S));
    }

    #[test]
    fn test_iec104_apci_type_config() {
        let mut config = Iec104ApciTypeConfig::new();
        assert_eq!(config.option_count(), 0);
        
        config.add_option(Iec104ApciTypeOption::new(IEC104_APCI_TYPE_U));
        assert_eq!(config.option_count(), 1);
        
        config.add_option(Iec104ApciTypeOption::new(IEC104_APCI_TYPE_S));
        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_iec104_apci_type_config_find_match() {
        let mut config = Iec104ApciTypeConfig::new();
        config.add_option(Iec104ApciTypeOption::new(IEC104_APCI_TYPE_U));
        
        let match_result = config.find_match(100, IEC104_APCI_TYPE_U);
        assert!(match_result.is_some());
        
        let no_match = config.find_match(0, IEC104_APCI_TYPE_U);
        assert!(no_match.is_none());
        
        let no_match = config.find_match(100, IEC104_APCI_TYPE_S);
        assert!(no_match.is_none());
    }
}