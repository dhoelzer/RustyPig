//! ssl_state — ported from service_inspectors/ssl/ips_ssl_state.cc (274 L)
//! Original: 274 lines @ fe29cbe7403a
//!
//! SSL/TLS connection state rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// SSL/TLS state flags
pub const SSL_STATE_NEW: u32 = 0x0001;
pub const SSL_STATE_CLIENT_HELLO: u32 = 0x0002;
pub const SSL_STATE_SERVER_HELLO: u32 = 0x0004;
pub const SSL_STATE_CERTIFICATE: u32 = 0x0008;
pub const SSL_STATE_SERVER_KEY_EXCHANGE: u32 = 0x0010;
pub const SSL_STATE_CERTIFICATE_REQUEST: u32 = 0x0020;
pub const SSL_STATE_SERVER_DONE: u32 = 0x0040;
pub const SSL_STATE_CERTIFICATE_VERIFY: u32 = 0x0080;
pub const SSL_STATE_CLIENT_KEY_EXCHANGE: u32 = 0x0100;
pub const SSL_STATE_FINISHED: u32 = 0x0200;
pub const SSL_STATE_ENCRYPTED: u32 = 0x0400;
pub const SSL_STATE_CLOSED: u32 = 0x0800;

/// SSL/TLS state rule option data
#[derive(Debug, Clone)]
pub struct SslStateRuleOptionData {
    pub flags: u32,
    pub mask: u32,
}

/// SSL/TLS State Option
#[derive(Debug, Clone)]
pub struct SslStateOption {
    pub ssod: SslStateRuleOptionData,
}

impl SslStateOption {
    pub fn new(flags: u32, mask: u32) -> Self {
        Self {
            ssod: SslStateRuleOptionData { flags, mask },
        }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        let mut h = self.ssod.flags;
        h = h.wrapping_mul(31).wrapping_add(self.ssod.mask);
        h
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &SslStateOption) -> bool {
        self.ssod.flags == other.ssod.flags && self.ssod.mask == other.ssod.mask
    }

    /// Check if an SSL/TLS state matches this option
    pub fn matches(&self, state: u32) -> bool {
        (state & self.ssod.mask) == (self.ssod.flags & self.ssod.mask)
    }

    /// Check if state is NEW
    pub fn is_new(&self) -> bool {
        self.ssod.flags & SSL_STATE_NEW != 0
    }

    /// Check if state is CLIENT_HELLO
    pub fn is_client_hello(&self) -> bool {
        self.ssod.flags & SSL_STATE_CLIENT_HELLO != 0
    }

    /// Check if state is SERVER_HELLO
    pub fn is_server_hello(&self) -> bool {
        self.ssod.flags & SSL_STATE_SERVER_HELLO != 0
    }

    /// Check if state is CERTIFICATE
    pub fn is_certificate(&self) -> bool {
        self.ssod.flags & SSL_STATE_CERTIFICATE != 0
    }

    /// Check if state is FINISHED
    pub fn is_finished(&self) -> bool {
        self.ssod.flags & SSL_STATE_FINISHED != 0
    }

    /// Check if state is ENCRYPTED
    pub fn is_encrypted(&self) -> bool {
        self.ssod.flags & SSL_STATE_ENCRYPTED != 0
    }

    /// Check if state is CLOSED
    pub fn is_closed(&self) -> bool {
        self.ssod.flags & SSL_STATE_CLOSED != 0
    }

    /// Get state flags
    pub fn get_flags(&self) -> u32 {
        self.ssod.flags
    }

    /// Get state mask
    pub fn get_mask(&self) -> u32 {
        self.ssod.mask
    }
}

/// SSL/TLS State Rule Option configuration
#[derive(Debug, Clone)]
pub struct SslStateConfig {
    pub enabled: bool,
    pub options: Vec<SslStateOption>,
}

impl SslStateConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: SslStateOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &SslStateOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[SslStateOption] {
        &self.options
    }

    /// Find matching option for a given state
    pub fn find_match(&self, state: u32) -> Option<&SslStateOption> {
        self.options.iter().find(|opt| opt.matches(state))
    }
}

impl Default for SslStateConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssl_state_option_new() {
        let opt = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        assert_eq!(opt.ssod.flags, SSL_STATE_CLIENT_HELLO);
        assert_eq!(opt.ssod.mask, SSL_STATE_CLIENT_HELLO);
    }

    #[test]
    fn test_ssl_state_option_hash() {
        let opt1 = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        let opt2 = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        let opt3 = SslStateOption::new(SSL_STATE_SERVER_HELLO, SSL_STATE_SERVER_HELLO);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_ssl_state_option_equals() {
        let opt1 = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        let opt2 = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        let opt3 = SslStateOption::new(SSL_STATE_SERVER_HELLO, SSL_STATE_SERVER_HELLO);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_ssl_state_option_matches() {
        let opt = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        
        assert!(opt.matches(SSL_STATE_CLIENT_HELLO));
        assert!(!opt.matches(SSL_STATE_SERVER_HELLO));
        assert!(!opt.matches(SSL_STATE_FINISHED));
    }

    #[test]
    fn test_ssl_state_option_state_checks() {
        let opt_new = SslStateOption::new(SSL_STATE_NEW, SSL_STATE_NEW);
        assert!(opt_new.is_new());
        assert!(!opt_new.is_client_hello());
        assert!(!opt_new.is_encrypted());
        
        let opt_hello = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        assert!(opt_hello.is_client_hello());
        assert!(!opt_hello.is_new());
        
        let opt_encrypted = SslStateOption::new(SSL_STATE_ENCRYPTED, SSL_STATE_ENCRYPTED);
        assert!(opt_encrypted.is_encrypted());
        assert!(!opt_encrypted.is_closed());
        
        let opt_closed = SslStateOption::new(SSL_STATE_CLOSED, SSL_STATE_CLOSED);
        assert!(opt_closed.is_closed());
        assert!(!opt_closed.is_encrypted());
    }

    #[test]
    fn test_ssl_state_option_getters() {
        let opt = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        assert_eq!(opt.get_flags(), SSL_STATE_CLIENT_HELLO);
        assert_eq!(opt.get_mask(), SSL_STATE_CLIENT_HELLO);
    }

    #[test]
    fn test_ssl_state_config() {
        let mut config = SslStateConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt1 = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        let opt2 = SslStateOption::new(SSL_STATE_SERVER_HELLO, SSL_STATE_SERVER_HELLO);
        
        config.add_option(opt1.clone());
        config.add_option(opt2.clone());
        assert_eq!(config.get_options().len(), 2);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 1);
    }

    #[test]
    fn test_ssl_state_config_find_match() {
        let mut config = SslStateConfig::new();
        let opt = SslStateOption::new(SSL_STATE_CLIENT_HELLO, SSL_STATE_CLIENT_HELLO);
        config.add_option(opt);

        assert!(config.find_match(SSL_STATE_CLIENT_HELLO).is_some());
        assert!(config.find_match(SSL_STATE_SERVER_HELLO).is_none());
    }
}