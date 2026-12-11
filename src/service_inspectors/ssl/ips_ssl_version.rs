//! ssl_version — ported from service_inspectors/ssl/ips_ssl_version.cc (275 L)
//! Original: 275 lines @ fe29cbe7403a
//!
//! SSL/TLS version rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

use std::collections::HashMap;

/// SSL/TLS version flags
pub const SSL_VERSION_SSLV2: u32 = 0x0002;
pub const SSL_VERSION_SSLV3: u32 = 0x0004;
pub const SSL_VERSION_TLSV1: u32 = 0x0008;
pub const SSL_VERSION_TLSV1_1: u32 = 0x0010;
pub const SSL_VERSION_TLSV1_2: u32 = 0x0020;
pub const SSL_VERSION_TLSV1_3: u32 = 0x0040;

/// SSL/TLS version rule option data
#[derive(Debug, Clone)]
pub struct SslVersionRuleOptionData {
    pub flags: u32,
    pub mask: u32,
}

/// SSL/TLS Version Option
#[derive(Debug, Clone)]
pub struct SslVersionOption {
    pub svod: SslVersionRuleOptionData,
}

impl SslVersionOption {
    pub fn new(flags: u32, mask: u32) -> Self {
        Self {
            svod: SslVersionRuleOptionData { flags, mask },
        }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        let mut h = self.svod.flags;
        h = h.wrapping_mul(31).wrapping_add(self.svod.mask);
        h
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &SslVersionOption) -> bool {
        self.svod.flags == other.svod.flags && self.svod.mask == other.svod.mask
    }

    /// Check if an SSL/TLS version matches this option
    pub fn matches(&self, version: u32) -> bool {
        (version & self.svod.mask) == (self.svod.flags & self.svod.mask)
    }

    /// Check if version is SSLv2
    pub fn is_sslv2(&self) -> bool {
        self.svod.flags & SSL_VERSION_SSLV2 != 0
    }

    /// Check if version is SSLv3
    pub fn is_sslv3(&self) -> bool {
        self.svod.flags & SSL_VERSION_SSLV3 != 0
    }

    /// Check if version is TLSv1
    pub fn is_tlsv1(&self) -> bool {
        self.svod.flags & SSL_VERSION_TLSV1 != 0
    }

    /// Check if version is TLSv1.1
    pub fn is_tlsv1_1(&self) -> bool {
        self.svod.flags & SSL_VERSION_TLSV1_1 != 0
    }

    /// Check if version is TLSv1.2
    pub fn is_tlsv1_2(&self) -> bool {
        self.svod.flags & SSL_VERSION_TLSV1_2 != 0
    }

    /// Check if version is TLSv1.3
    pub fn is_tlsv1_3(&self) -> bool {
        self.svod.flags & SSL_VERSION_TLSV1_3 != 0
    }

    /// Get version flags
    pub fn get_flags(&self) -> u32 {
        self.svod.flags
    }

    /// Get version mask
    pub fn get_mask(&self) -> u32 {
        self.svod.mask
    }
}

/// SSL/TLS Version Rule Option configuration
#[derive(Debug, Clone)]
pub struct SslVersionConfig {
    pub enabled: bool,
    pub options: Vec<SslVersionOption>,
}

impl SslVersionConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: SslVersionOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &SslVersionOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[SslVersionOption] {
        &self.options
    }

    /// Find matching option for a given version
    pub fn find_match(&self, version: u32) -> Option<&SslVersionOption> {
        self.options.iter().find(|opt| opt.matches(version))
    }
}

impl Default for SslVersionConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssl_version_option_new() {
        let opt = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        assert_eq!(opt.svod.flags, SSL_VERSION_TLSV1_2);
        assert_eq!(opt.svod.mask, SSL_VERSION_TLSV1_2);
    }

    #[test]
    fn test_ssl_version_option_hash() {
        let opt1 = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        let opt2 = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        let opt3 = SslVersionOption::new(SSL_VERSION_TLSV1_3, SSL_VERSION_TLSV1_3);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_ssl_version_option_equals() {
        let opt1 = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        let opt2 = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        let opt3 = SslVersionOption::new(SSL_VERSION_TLSV1_3, SSL_VERSION_TLSV1_3);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_ssl_version_option_matches() {
        let opt = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        
        assert!(opt.matches(SSL_VERSION_TLSV1_2));
        assert!(!opt.matches(SSL_VERSION_TLSV1_3));
        assert!(!opt.matches(SSL_VERSION_TLSV1_1));
    }

    #[test]
    fn test_ssl_version_option_version_checks() {
        let opt_v2 = SslVersionOption::new(SSL_VERSION_SSLV2, SSL_VERSION_SSLV2);
        assert!(opt_v2.is_sslv2());
        assert!(!opt_v2.is_sslv3());
        assert!(!opt_v2.is_tlsv1());
        
        let opt_v3 = SslVersionOption::new(SSL_VERSION_SSLV3, SSL_VERSION_SSLV3);
        assert!(opt_v3.is_sslv3());
        assert!(!opt_v3.is_sslv2());
        
        let opt_tls1 = SslVersionOption::new(SSL_VERSION_TLSV1, SSL_VERSION_TLSV1);
        assert!(opt_tls1.is_tlsv1());
        assert!(!opt_tls1.is_sslv2());
        
        let opt_tls1_2 = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        assert!(opt_tls1_2.is_tlsv1_2());
        assert!(!opt_tls1_2.is_tlsv1_3());
        
        let opt_tls1_3 = SslVersionOption::new(SSL_VERSION_TLSV1_3, SSL_VERSION_TLSV1_3);
        assert!(opt_tls1_3.is_tlsv1_3());
        assert!(!opt_tls1_3.is_tlsv1_2());
    }

    #[test]
    fn test_ssl_version_option_getters() {
        let opt = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        assert_eq!(opt.get_flags(), SSL_VERSION_TLSV1_2);
        assert_eq!(opt.get_mask(), SSL_VERSION_TLSV1_2);
    }

    #[test]
    fn test_ssl_version_config() {
        let mut config = SslVersionConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt1 = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        let opt2 = SslVersionOption::new(SSL_VERSION_TLSV1_3, SSL_VERSION_TLSV1_3);
        
        config.add_option(opt1.clone());
        config.add_option(opt2.clone());
        assert_eq!(config.get_options().len(), 2);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 1);
    }

    #[test]
    fn test_ssl_version_config_find_match() {
        let mut config = SslVersionConfig::new();
        let opt = SslVersionOption::new(SSL_VERSION_TLSV1_2, SSL_VERSION_TLSV1_2);
        config.add_option(opt);

        assert!(config.find_match(SSL_VERSION_TLSV1_2).is_some());
        assert!(config.find_match(SSL_VERSION_TLSV1_3).is_none());
    }
}