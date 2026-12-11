//! ips_sip — ported from service_inspectors/sip/ips_sip.cc (209 L)
//! Original: 209 lines @ fe29cbe7403a
//!
//! SIP cursor rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (SipIdx enum instead of C++ class hierarchy)
//! - Cursor setting logic simplified for Rust integration
//! - Profile stats simplified

/// SIP index (ground ips_sip.cc:40-43: enum SipIdx)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SipIdx {
    Header,
    Body,
}

/// SIP cursor option
#[derive(Debug, Clone)]
pub struct SipCursorOption {
    key: String,
    idx: SipIdx,
    cat: String,
}

impl SipCursorOption {
    pub fn new(key: &str, idx: SipIdx, cat: &str) -> Self {
        Self {
            key: key.to_string(),
            idx,
            cat: cat.to_string(),
        }
    }

    pub fn get_cursor_type(&self) -> &str {
        &self.cat
    }

    pub fn get_key(&self) -> &str {
        &self.key
    }

    pub fn get_idx(&self) -> SipIdx {
        self.idx
    }

    pub fn get_bufid(&self) -> u32 {
        // In real implementation, this would be SIP_HEADER_ID or SIP_BODY_ID
        match self.idx {
            SipIdx::Header => 1,
            SipIdx::Body => 2,
        }
    }
}

/// SIP cursor rule option configuration
#[derive(Debug)]
pub struct SipCursorConfig {
    options: Vec<SipCursorOption>,
}

impl SipCursorConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: SipCursorOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize) -> Option<&SipCursorOption> {
        // Simplified matching: only check if packet has data
        self.options.iter().find(|_opt| packet_dsize > 0)
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for SipCursorConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// SIP header cursor option (ground ips_sip.cc:116-155)
pub fn create_sip_header_option() -> SipCursorOption {
    SipCursorOption::new("sip_header", SipIdx::Header, "CAT_SET_FAST_PATTERN")
}

/// SIP body cursor option (ground ips_sip.cc:161-200)
pub fn create_sip_body_option() -> SipCursorOption {
    SipCursorOption::new("sip_body", SipIdx::Body, "CAT_SET_FAST_PATTERN")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sip_idx() {
        assert_ne!(SipIdx::Header, SipIdx::Body);
    }

    #[test]
    fn test_sip_cursor_option_new() {
        let opt = SipCursorOption::new("test", SipIdx::Header, "CAT_SET_FAST_PATTERN");
        assert_eq!(opt.get_key(), "test");
        assert_eq!(opt.get_idx(), SipIdx::Header);
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }

    #[test]
    fn test_sip_cursor_option_bufid() {
        let header_opt = SipCursorOption::new("header", SipIdx::Header, "CAT_SET_FAST_PATTERN");
        let body_opt = SipCursorOption::new("body", SipIdx::Body, "CAT_SET_FAST_PATTERN");
        
        assert_eq!(header_opt.get_bufid(), 1);
        assert_eq!(body_opt.get_bufid(), 2);
    }

    #[test]
    fn test_create_sip_header_option() {
        let opt = create_sip_header_option();
        assert_eq!(opt.get_key(), "sip_header");
        assert_eq!(opt.get_idx(), SipIdx::Header);
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }

    #[test]
    fn test_create_sip_body_option() {
        let opt = create_sip_body_option();
        assert_eq!(opt.get_key(), "sip_body");
        assert_eq!(opt.get_idx(), SipIdx::Body);
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
    }

    #[test]
    fn test_sip_cursor_config() {
        let mut config = SipCursorConfig::new();
        assert_eq!(config.option_count(), 0);
        
        config.add_option(create_sip_header_option());
        assert_eq!(config.option_count(), 1);
        
        config.add_option(create_sip_body_option());
        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_sip_cursor_config_find_match() {
        let mut config = SipCursorConfig::new();
        config.add_option(create_sip_header_option());
        
        let match_result = config.find_match(100);
        assert!(match_result.is_some());
        
        let no_match = config.find_match(0);
        assert!(no_match.is_none());
    }
}