#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! `pub_sub/domain_fronting.h` (55 L, md5 `956d30b7c972611ed0ee5205978aa7f4`).
//!
//! Domain fronting check event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/domain_fronting.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :32) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.

/// `DomainFrontingStatus` (domain_fronting.h:25-30).
/// C++ enum class — domain fronting check status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainFrontingStatus {
    UNDEFINED = 0,
    MISMATCH = 1,
    MATCHES = 2,
    CERT_NOT_IN_CACHE = 3,
}

/// `TLSDomainFrontCheckEvent` (domain_fronting.h:32-52).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct TLSDomainFrontCheckEvent {
    cert_id: String, // const std::string (ground :48)
    hostname: String, // const std::string (ground :49)
    df_status: DomainFrontingStatus, // (ground :50)
}

impl TLSDomainFrontCheckEvent {
    /// Constructor (domain_fronting.h:35-37).
    pub fn new(certificate_id: &str, hostname: &str) -> Self {
        Self {
            cert_id: certificate_id.to_string(),
            hostname: hostname.to_string(),
            df_status: DomainFrontingStatus::UNDEFINED,
        }
    }

    /// `get_cert_id` (domain_fronting.h:40).
    pub fn get_cert_id(&self) -> &str {
        &self.cert_id
    }

    /// `get_hostname` (domain_fronting.h:42).
    pub fn get_hostname(&self) -> &str {
        &self.hostname
    }

    /// `set_cert_lookup_verdict` (domain_fronting.h:43).
    pub fn set_cert_lookup_verdict(&mut self, status: DomainFrontingStatus) {
        self.df_status = status;
    }

    /// `get_cert_lookup_verdict` (domain_fronting.h:44).
    pub fn get_cert_lookup_verdict(&self) -> DomainFrontingStatus {
        self.df_status
    }
}
