//! ips_mms_func — ported from service_inspectors/mms/ips_mms_func.cc (435 L)
//! Original: 435 lines @ fe29cbe7403a
//!
//! MMS function code rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (u16 func instead of C++ class hierarchy)
//! - BER parsing and cursor logic simplified for Rust integration
//! - Hash function simplified

/// MMS function code map entry (ground ips_mms_func.cc:46-50)
#[derive(Debug, Clone, Copy)]
pub struct MmsFuncMap {
    pub name: &'static str,
    pub func: u8,
}

/// MMS function code map (ground ips_mms_func.cc:53-143)
pub static MMS_FUNC_MAP: &[MmsFuncMap] = &[
    MmsFuncMap { name: "status", func: 0 },
    MmsFuncMap { name: "get_name_list", func: 1 },
    MmsFuncMap { name: "identify", func: 2 },
    MmsFuncMap { name: "rename", func: 3 },
    MmsFuncMap { name: "read", func: 4 },
    MmsFuncMap { name: "write", func: 5 },
    MmsFuncMap { name: "get_variable_access_attributes", func: 6 },
    MmsFuncMap { name: "define_named_variable", func: 7 },
    MmsFuncMap { name: "define_scattered_access", func: 8 },
    MmsFuncMap { name: "get_scattered_access_attributes", func: 9 },
    MmsFuncMap { name: "delete_variable_access", func: 10 },
    MmsFuncMap { name: "define_named_variable_list", func: 11 },
    MmsFuncMap { name: "get_named_variable_list_attributes", func: 12 },
    MmsFuncMap { name: "delete_named_variable_list", func: 13 },
    MmsFuncMap { name: "define_named_type", func: 14 },
    MmsFuncMap { name: "get_named_type_attributes", func: 15 },
    MmsFuncMap { name: "delete_named_type", func: 16 },
    MmsFuncMap { name: "input", func: 17 },
    MmsFuncMap { name: "output", func: 18 },
    MmsFuncMap { name: "take_control", func: 19 },
    MmsFuncMap { name: "relinquish_control", func: 20 },
    MmsFuncMap { name: "define_semaphore", func: 21 },
    MmsFuncMap { name: "delete_semaphore", func: 22 },
    MmsFuncMap { name: "report_semaphore_status", func: 23 },
    MmsFuncMap { name: "report_pool_semaphore_status", func: 24 },
    MmsFuncMap { name: "report_semaphore_entry_status", func: 25 },
    MmsFuncMap { name: "initiate_download_sequence", func: 26 },
    MmsFuncMap { name: "download_segment", func: 27 },
    MmsFuncMap { name: "terminate_download_sequence", func: 28 },
    MmsFuncMap { name: "initiate_upload_sequence", func: 29 },
    MmsFuncMap { name: "upload_segment", func: 30 },
    MmsFuncMap { name: "terminate_upload_sequence", func: 31 },
    MmsFuncMap { name: "request_domain_download", func: 32 },
    MmsFuncMap { name: "request_domain_upload", func: 33 },
    MmsFuncMap { name: "load_domain_content", func: 34 },
    MmsFuncMap { name: "store_domain_content", func: 35 },
    MmsFuncMap { name: "delete_domain", func: 36 },
    MmsFuncMap { name: "get_domain_attributes", func: 37 },
    MmsFuncMap { name: "create_program_invocation", func: 38 },
    MmsFuncMap { name: "delete_program_invocation", func: 39 },
    MmsFuncMap { name: "start", func: 40 },
    MmsFuncMap { name: "stop", func: 41 },
    MmsFuncMap { name: "resume", func: 42 },
    MmsFuncMap { name: "reset", func: 43 },
    MmsFuncMap { name: "kill", func: 44 },
    MmsFuncMap { name: "get_program_invocation_attributes", func: 45 },
    MmsFuncMap { name: "obtain_file", func: 46 },
    MmsFuncMap { name: "define_event_condition", func: 47 },
    MmsFuncMap { name: "delete_event_condition", func: 48 },
    MmsFuncMap { name: "get_event_condition_attributes", func: 49 },
    MmsFuncMap { name: "report_event_condition_status", func: 50 },
    MmsFuncMap { name: "alter_event_condition_monitoring", func: 51 },
    MmsFuncMap { name: "trigger_event", func: 52 },
    MmsFuncMap { name: "define_event_action", func: 53 },
    MmsFuncMap { name: "delete_event_action", func: 54 },
    MmsFuncMap { name: "get_event_action_attributes", func: 55 },
    MmsFuncMap { name: "report_event_action_status", func: 56 },
    MmsFuncMap { name: "define_event_enrollment", func: 57 },
    MmsFuncMap { name: "delete_event_enrollment", func: 58 },
    MmsFuncMap { name: "alter_event_enrollment", func: 59 },
    MmsFuncMap { name: "report_event_enrollment_status", func: 60 },
    MmsFuncMap { name: "get_event_enrollment_attributes", func: 61 },
    MmsFuncMap { name: "acknowledge_event_notification", func: 62 },
    MmsFuncMap { name: "get_alarm_summary", func: 63 },
    MmsFuncMap { name: "get_alarm_enrollment_summary", func: 64 },
    MmsFuncMap { name: "read_journal", func: 65 },
    MmsFuncMap { name: "write_journal", func: 66 },
    MmsFuncMap { name: "initialize_journal", func: 67 },
    MmsFuncMap { name: "report_journal_status", func: 68 },
    MmsFuncMap { name: "create_journal", func: 69 },
    MmsFuncMap { name: "delete_journal", func: 70 },
    MmsFuncMap { name: "get_capability_list", func: 71 },
    MmsFuncMap { name: "file_open", func: 72 },
    MmsFuncMap { name: "file_read", func: 73 },
    MmsFuncMap { name: "file_close", func: 74 },
    MmsFuncMap { name: "file_rename", func: 75 },
    MmsFuncMap { name: "file_delete", func: 76 },
    MmsFuncMap { name: "file_directory", func: 77 },
    MmsFuncMap { name: "additional_service", func: 78 },
    // 79 not defined
    MmsFuncMap { name: "get_data_exchange_attributes", func: 80 },
    MmsFuncMap { name: "exchange_data", func: 81 },
    MmsFuncMap { name: "define_access_control_list", func: 82 },
    MmsFuncMap { name: "get_access_control_list_attributes", func: 83 },
    MmsFuncMap { name: "report_access_controlled_objects", func: 84 },
    MmsFuncMap { name: "delete_access_control_list", func: 85 },
    MmsFuncMap { name: "change_access_control", func: 86 },
    MmsFuncMap { name: "reconfigure_program_invocation", func: 87 },
];

/// MMS function code unset (ground ips_mms_func.cc:44)
pub const MMS_FUNC__UNSET: u16 = 255;

/// Get MMS function code by name (ground ips_mms_func.cc:145-159)
pub fn get_func(s: &str) -> Option<u8> {
    for entry in MMS_FUNC_MAP {
        if entry.name == s {
            return Some(entry.func);
        }
    }
    None
}

/// MMS function option
#[derive(Debug, Clone, Copy)]
pub struct MmsFuncOption {
    func: u16,
}

impl MmsFuncOption {
    pub fn new(func: u16) -> Self {
        Self { func }
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash function (ground uses mix/finalize)
        let mut c = 0u32;
        let a = self.func as u32;
        let b = 0u32; // IpsOption::hash() simplified to 0
        c = (c ^ a).wrapping_mul(31) + (c ^ b);
        c ^= c >> 4;
        c
    }

    pub fn equals(&self, other: &MmsFuncOption) -> bool {
        self.func == other.func
    }

    pub fn get_func(&self) -> u16 {
        self.func
    }

    /// Check if MMS function matches (ground ips_mms_func.cc:206-317)
    /// Simplified: just check if the function code matches
    pub fn matches(&self, packet_dsize: usize, mms_func: u16) -> bool {
        if packet_dsize == 0 {
            return false;
        }

        self.func == mms_func
    }
}

/// MMS function option configuration
#[derive(Debug)]
pub struct MmsFuncConfig {
    options: Vec<MmsFuncOption>,
}

impl MmsFuncConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: MmsFuncOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize, mms_func: u16) -> Option<&MmsFuncOption> {
        self.options.iter().find(|opt| opt.matches(packet_dsize, mms_func))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for MmsFuncConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mms_func_map() {
        assert_eq!(MMS_FUNC_MAP.len(), 87);
        assert_eq!(get_func("status"), Some(0));
        assert_eq!(get_func("read"), Some(4));
        assert_eq!(get_func("write"), Some(5));
        assert_eq!(get_func("get_capability_list"), Some(71));
        assert_eq!(get_func("reconfigure_program_invocation"), Some(87));
        assert_eq!(get_func("nonexistent"), None);
    }

    #[test]
    fn test_mms_func_option_new() {
        let opt = MmsFuncOption::new(4);
        assert_eq!(opt.get_func(), 4);
    }

    #[test]
    fn test_mms_func_option_hash() {
        let opt1 = MmsFuncOption::new(4);
        let opt2 = MmsFuncOption::new(4);
        let opt3 = MmsFuncOption::new(5);

        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_mms_func_option_equals() {
        let opt1 = MmsFuncOption::new(4);
        let opt2 = MmsFuncOption::new(4);
        let opt3 = MmsFuncOption::new(5);

        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_mms_func_option_matches() {
        let opt = MmsFuncOption::new(4);
        assert!(opt.matches(100, 4));
        assert!(!opt.matches(100, 5));
        assert!(!opt.matches(0, 4)); // No data
    }

    #[test]
    fn test_mms_func_config() {
        let mut config = MmsFuncConfig::new();
        assert_eq!(config.option_count(), 0);

        config.add_option(MmsFuncOption::new(4));
        assert_eq!(config.option_count(), 1);

        config.add_option(MmsFuncOption::new(5));
        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_mms_func_config_find_match() {
        let mut config = MmsFuncConfig::new();
        config.add_option(MmsFuncOption::new(4));
        config.add_option(MmsFuncOption::new(5));

        let match_result = config.find_match(100, 4);
        assert!(match_result.is_some());
        assert_eq!(match_result.unwrap().get_func(), 4);

        let no_match = config.find_match(100, 6);
        assert!(no_match.is_none());
    }

    #[test]
    fn test_mms_func_unset() {
        assert_eq!(MMS_FUNC__UNSET, 255);
    }
}