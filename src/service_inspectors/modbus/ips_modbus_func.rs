//! modbus_func — ported from service_inspectors/modbus/ips_modbus_func.cc (241 L)
//! Original: 241 lines @ fe29cbe7403a
//!
//! MODBUS function code rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// MODBUS function codes
pub const MODBUS_FUNC_READ_COILS: u8 = 1;
pub const MODBUS_FUNC_READ_DISCRETE_INPUTS: u8 = 2;
pub const MODBUS_FUNC_READ_HOLDING_REGISTERS: u8 = 3;
pub const MODBUS_FUNC_READ_INPUT_REGISTERS: u8 = 4;
pub const MODBUS_FUNC_WRITE_SINGLE_COIL: u8 = 5;
pub const MODBUS_FUNC_WRITE_SINGLE_REGISTER: u8 = 6;
pub const MODBUS_FUNC_READ_EXCEPTION_STATUS: u8 = 7;
pub const MODBUS_FUNC_DIAGNOSTICS: u8 = 8;
pub const MODBUS_FUNC_GET_COMM_EVENT_COUNTER: u8 = 11;
pub const MODBUS_FUNC_GET_COMM_EVENT_LOG: u8 = 12;
pub const MODBUS_FUNC_WRITE_MULTIPLE_COILS: u8 = 15;
pub const MODBUS_FUNC_WRITE_MULTIPLE_REGISTERS: u8 = 16;
pub const MODBUS_FUNC_REPORT_SLAVE_ID: u8 = 17;
pub const MODBUS_FUNC_READ_FILE_RECORD: u8 = 20;
pub const MODBUS_FUNC_WRITE_FILE_RECORD: u8 = 21;
pub const MODBUS_FUNC_MASK_WRITE_REGISTER: u8 = 22;
pub const MODBUS_FUNC_READ_WRITE_MULTIPLE_REGISTERS: u8 = 23;
pub const MODBUS_FUNC_READ_FIFO_QUEUE: u8 = 24;
pub const MODBUS_FUNC_ENCAPSULATED_INTERFACE_TRANSPORT: u8 = 43;

/// MODBUS function code map entry
#[derive(Debug, Clone)]
pub struct ModbusFuncMap {
    pub name: &'static str,
    pub func: u8,
}

/// MODBUS function code map
pub const MODBUS_FUNC_MAP: &[ModbusFuncMap] = &[
    ModbusFuncMap { name: "read_coils", func: MODBUS_FUNC_READ_COILS },
    ModbusFuncMap { name: "read_discrete_inputs", func: MODBUS_FUNC_READ_DISCRETE_INPUTS },
    ModbusFuncMap { name: "read_holding_registers", func: MODBUS_FUNC_READ_HOLDING_REGISTERS },
    ModbusFuncMap { name: "read_input_registers", func: MODBUS_FUNC_READ_INPUT_REGISTERS },
    ModbusFuncMap { name: "write_single_coil", func: MODBUS_FUNC_WRITE_SINGLE_COIL },
    ModbusFuncMap { name: "write_single_register", func: MODBUS_FUNC_WRITE_SINGLE_REGISTER },
    ModbusFuncMap { name: "read_exception_status", func: MODBUS_FUNC_READ_EXCEPTION_STATUS },
    ModbusFuncMap { name: "diagnostics", func: MODBUS_FUNC_DIAGNOSTICS },
    ModbusFuncMap { name: "get_comm_event_counter", func: MODBUS_FUNC_GET_COMM_EVENT_COUNTER },
    ModbusFuncMap { name: "get_comm_event_log", func: MODBUS_FUNC_GET_COMM_EVENT_LOG },
    ModbusFuncMap { name: "write_multiple_coils", func: MODBUS_FUNC_WRITE_MULTIPLE_COILS },
    ModbusFuncMap { name: "write_multiple_registers", func: MODBUS_FUNC_WRITE_MULTIPLE_REGISTERS },
    ModbusFuncMap { name: "report_slave_id", func: MODBUS_FUNC_REPORT_SLAVE_ID },
    ModbusFuncMap { name: "read_file_record", func: MODBUS_FUNC_READ_FILE_RECORD },
    ModbusFuncMap { name: "write_file_record", func: MODBUS_FUNC_WRITE_FILE_RECORD },
    ModbusFuncMap { name: "mask_write_register", func: MODBUS_FUNC_MASK_WRITE_REGISTER },
    ModbusFuncMap { name: "read_write_multiple_registers", func: MODBUS_FUNC_READ_WRITE_MULTIPLE_REGISTERS },
    ModbusFuncMap { name: "read_fifo_queue", func: MODBUS_FUNC_READ_FIFO_QUEUE },
    ModbusFuncMap { name: "encapsulated_interface_transport", func: MODBUS_FUNC_ENCAPSULATED_INTERFACE_TRANSPORT },
];

/// Lookup function code by name
pub fn lookup_func_by_name(name: &str) -> Option<u8> {
    MODBUS_FUNC_MAP.iter().find(|m| m.name == name).map(|m| m.func)
}

/// Lookup function name by code
pub fn lookup_func_by_code(func: u8) -> Option<&'static str> {
    MODBUS_FUNC_MAP.iter().find(|m| m.func == func).map(|m| m.name)
}

/// MODBUS function code rule option data
#[derive(Debug, Clone)]
pub struct ModbusFuncRuleOptionData {
    pub func: u8,
}

/// MODBUS Function Code Option
#[derive(Debug, Clone)]
pub struct ModbusFuncOption {
    pub mfrtod: ModbusFuncRuleOptionData,
}

impl ModbusFuncOption {
    pub fn new(func: u8) -> Self {
        Self {
            mfrtod: ModbusFuncRuleOptionData { func },
        }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        let mut h = self.mfrtod.func as u32;
        h = h.wrapping_mul(31);
        h
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &ModbusFuncOption) -> bool {
        self.mfrtod.func == other.mfrtod.func
    }

    /// Check if a function code matches this option
    pub fn matches(&self, func: u8) -> bool {
        self.mfrtod.func == func
    }

    /// Check if function is READ_COILS
    pub fn is_read_coils(&self) -> bool {
        self.mfrtod.func == MODBUS_FUNC_READ_COILS
    }

    /// Check if function is WRITE_SINGLE_COIL
    pub fn is_write_single_coil(&self) -> bool {
        self.mfrtod.func == MODBUS_FUNC_WRITE_SINGLE_COIL
    }

    /// Check if function is READ_HOLDING_REGISTERS
    pub fn is_read_holding_registers(&self) -> bool {
        self.mfrtod.func == MODBUS_FUNC_READ_HOLDING_REGISTERS
    }

    /// Check if function is WRITE_SINGLE_REGISTER
    pub fn is_write_single_register(&self) -> bool {
        self.mfrtod.func == MODBUS_FUNC_WRITE_SINGLE_REGISTER
    }

    /// Check if function is DIAGNOSTICS
    pub fn is_diagnostics(&self) -> bool {
        self.mfrtod.func == MODBUS_FUNC_DIAGNOSTICS
    }

    /// Check if function is REPORT_SLAVE_ID
    pub fn is_report_slave_id(&self) -> bool {
        self.mfrtod.func == MODBUS_FUNC_REPORT_SLAVE_ID
    }

    /// Get function code
    pub fn get_func(&self) -> u8 {
        self.mfrtod.func
    }
}

/// MODBUS Function Code Rule Option configuration
#[derive(Debug, Clone)]
pub struct ModbusFuncConfig {
    pub enabled: bool,
    pub options: Vec<ModbusFuncOption>,
}

impl ModbusFuncConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: ModbusFuncOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &ModbusFuncOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[ModbusFuncOption] {
        &self.options
    }

    /// Find matching option for a given function code
    pub fn find_match(&self, func: u8) -> Option<&ModbusFuncOption> {
        self.options.iter().find(|opt| opt.matches(func))
    }
}

impl Default for ModbusFuncConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_modbus_func_option_new() {
        let opt = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        assert_eq!(opt.mfrtod.func, MODBUS_FUNC_READ_COILS);
    }

    #[test]
    fn test_modbus_func_option_hash() {
        let opt1 = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        let opt2 = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        let opt3 = ModbusFuncOption::new(MODBUS_FUNC_WRITE_SINGLE_COIL);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_modbus_func_option_equals() {
        let opt1 = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        let opt2 = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        let opt3 = ModbusFuncOption::new(MODBUS_FUNC_WRITE_SINGLE_COIL);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_modbus_func_option_matches() {
        let opt = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        
        assert!(opt.matches(MODBUS_FUNC_READ_COILS));
        assert!(!opt.matches(MODBUS_FUNC_WRITE_SINGLE_COIL));
        assert!(!opt.matches(MODBUS_FUNC_READ_HOLDING_REGISTERS));
    }

    #[test]
    fn test_modbus_func_option_func_checks() {
        let opt_read_coils = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        assert!(opt_read_coils.is_read_coils());
        assert!(!opt_read_coils.is_write_single_coil());
        
        let opt_write_coil = ModbusFuncOption::new(MODBUS_FUNC_WRITE_SINGLE_COIL);
        assert!(opt_write_coil.is_write_single_coil());
        assert!(!opt_write_coil.is_read_coils());
        
        let opt_diag = ModbusFuncOption::new(MODBUS_FUNC_DIAGNOSTICS);
        assert!(opt_diag.is_diagnostics());
        assert!(!opt_diag.is_report_slave_id());
    }

    #[test]
    fn test_modbus_func_lookup() {
        assert_eq!(lookup_func_by_name("read_coils"), Some(MODBUS_FUNC_READ_COILS));
        assert_eq!(lookup_func_by_name("write_single_coil"), Some(MODBUS_FUNC_WRITE_SINGLE_COIL));
        assert_eq!(lookup_func_by_name("invalid"), None);
        
        assert_eq!(lookup_func_by_code(MODBUS_FUNC_READ_COILS), Some("read_coils"));
        assert_eq!(lookup_func_by_code(MODBUS_FUNC_WRITE_SINGLE_COIL), Some("write_single_coil"));
        assert_eq!(lookup_func_by_code(255), None);
    }

    #[test]
    fn test_modbus_func_config() {
        let mut config = ModbusFuncConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt1 = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        let opt2 = ModbusFuncOption::new(MODBUS_FUNC_WRITE_SINGLE_COIL);
        
        config.add_option(opt1.clone());
        config.add_option(opt2.clone());
        assert_eq!(config.get_options().len(), 2);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 1);
    }

    #[test]
    fn test_modbus_func_config_find_match() {
        let mut config = ModbusFuncConfig::new();
        let opt = ModbusFuncOption::new(MODBUS_FUNC_READ_COILS);
        config.add_option(opt);

        assert!(config.find_match(MODBUS_FUNC_READ_COILS).is_some());
        assert!(config.find_match(MODBUS_FUNC_WRITE_SINGLE_COIL).is_none());
    }
}