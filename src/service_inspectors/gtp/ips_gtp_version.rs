//! gtp_version — ported from service_inspectors/gtp/ips_gtp_version.cc (184 L)
//! Original: 184 lines @ fe29cbe7403a
//!
//! GTP version rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration

/// GTP versions
pub const GTP_VERSION_0: u8 = 0;
pub const GTP_VERSION_1: u8 = 1;
pub const GTP_VERSION_2: u8 = 2;

/// GTP Version Option
#[derive(Debug, Clone)]
pub struct GtpVersionOption {
    pub version: u8,
}

impl GtpVersionOption {
    pub fn new(version: u8) -> Self {
        Self { version }
    }

    /// Check if a GTP message matches this version option
    pub fn matches(&self, version: u8) -> bool {
        version == self.version
    }

    /// Get the version name
    pub fn version_name(ver: u8) -> &'static str {
        match ver {
            GTP_VERSION_0 => "GTPv0",
            GTP_VERSION_1 => "GTPv1",
            GTP_VERSION_2 => "GTPv2",
            _ => "unknown",
        }
    }

    /// Check if version is valid
    pub fn is_valid_version(version: u8) -> bool {
        matches!(version, GTP_VERSION_0 | GTP_VERSION_1 | GTP_VERSION_2)
    }
}

/// GTP Version Rule Option configuration
#[derive(Debug, Clone)]
pub struct GtpVersionConfig {
    pub enabled: bool,
    pub versions: Vec<u8>,
}

impl GtpVersionConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            versions: Vec::new(),
        }
    }

    pub fn add_version(&mut self, version: u8) {
        if !self.versions.contains(&version) {
            self.versions.push(version);
        }
    }

    pub fn remove_version(&mut self, version: u8) {
        self.versions.retain(|&v| v != version);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_versions(&self) -> &[u8] {
        &self.versions
    }

    /// Check if a specific version is configured
    pub fn has_version(&self, version: u8) -> bool {
        self.versions.contains(&version)
    }
}

impl Default for GtpVersionConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gtp_version_option_new() {
        let opt = GtpVersionOption::new(GTP_VERSION_1);
        assert_eq!(opt.version, GTP_VERSION_1);
    }

    #[test]
    fn test_gtp_version_option_matches() {
        let opt = GtpVersionOption::new(GTP_VERSION_1);
        assert!(opt.matches(GTP_VERSION_1));
        assert!(!opt.matches(GTP_VERSION_2));
    }

    #[test]
    fn test_gtp_version_name() {
        assert_eq!(GtpVersionOption::version_name(GTP_VERSION_0), "GTPv0");
        assert_eq!(GtpVersionOption::version_name(GTP_VERSION_1), "GTPv1");
        assert_eq!(GtpVersionOption::version_name(GTP_VERSION_2), "GTPv2");
        assert_eq!(GtpVersionOption::version_name(99), "unknown");
    }

    #[test]
    fn test_is_valid_version() {
        assert!(GtpVersionOption::is_valid_version(GTP_VERSION_0));
        assert!(GtpVersionOption::is_valid_version(GTP_VERSION_1));
        assert!(GtpVersionOption::is_valid_version(GTP_VERSION_2));
        assert!(!GtpVersionOption::is_valid_version(99));
    }

    #[test]
    fn test_gtp_version_config() {
        let mut config = GtpVersionConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_versions().len(), 0);

        config.add_version(GTP_VERSION_1);
        config.add_version(GTP_VERSION_2);
        assert_eq!(config.get_versions().len(), 2);
        assert!(config.has_version(GTP_VERSION_1));

        config.remove_version(GTP_VERSION_1);
        assert_eq!(config.get_versions().len(), 1);
        assert!(!config.has_version(GTP_VERSION_1));
    }
}