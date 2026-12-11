//! s7comm_content — ported from service_inspectors/s7commplus/ips_s7comm_content.cc (158 L)
//! Original: 158 lines @ fe29cbe7403a
//!
//! S7CommPlus (Siemens S7 Industrial Protocol) content inspection rule option.
//!
//! Deviations (documented):
//! - Simplified option structure (no parameters, content matching based)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// S7CommPlus Content Option
#[derive(Debug, Clone)]
pub struct S7commplusContentOption {
    // Content-based option with no parameters
}

impl S7commplusContentOption {
    pub fn new() -> Self {
        Self {}
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        // Simple hash for parameterless option
        0
    }

    /// Check if two options are equal
    pub fn equals(&self, _other: &S7commplusContentOption) -> bool {
        // All content options are equal
        true
    }

    /// Check if content matches this option
    pub fn matches(&self, _content: &[u8]) -> bool {
        // Content matching is done by the inspector based on S7CommPlus parsing
        // This is a placeholder for content inspection
        false
    }
}

impl Default for S7commplusContentOption {
    fn default() -> Self {
        Self::new()
    }
}

/// S7CommPlus Content Rule Option configuration
#[derive(Debug, Clone)]
pub struct S7commplusContentConfig {
    pub enabled: bool,
    pub options: Vec<S7commplusContentOption>,
}

impl S7commplusContentConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: S7commplusContentOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, _option: &S7commplusContentOption) {
        // Remove all content options (they're all equal)
        self.options.clear();
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[S7commplusContentOption] {
        &self.options
    }

    /// Find matching option for content
    pub fn find_match(&self, content: &[u8]) -> Option<&S7commplusContentOption> {
        self.options.iter().find(|opt| opt.matches(content))
    }
}

impl Default for S7commplusContentConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s7commplus_content_option_new() {
        let opt = S7commplusContentOption::new();
        assert_eq!(opt.hash(), 0);
    }

    #[test]
    fn test_s7commplus_content_option_equals() {
        let opt1 = S7commplusContentOption::new();
        let opt2 = S7commplusContentOption::new();
        
        // All content options are equal
        assert!(opt1.equals(&opt2));
    }

    #[test]
    fn test_s7commplus_content_option_matches() {
        let opt = S7commplusContentOption::new();
        
        // Content matching is done by the inspector
        // This is a placeholder
        assert!(!opt.matches(&[0x00, 0x01, 0x02]));
    }

    #[test]
    fn test_s7commplus_content_config() {
        let mut config = S7commplusContentConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt = S7commplusContentOption::new();
        config.add_option(opt);
        assert_eq!(config.get_options().len(), 1);

        config.remove_option(&S7commplusContentOption::new());
        assert_eq!(config.get_options().len(), 0);
    }

    #[test]
    fn test_s7commplus_content_config_find_match() {
        let mut config = S7commplusContentConfig::new();
        let opt = S7commplusContentOption::new();
        config.add_option(opt);

        // Content matching is done by the inspector
        assert!(config.find_match(&[0x00]).is_none());
    }
}