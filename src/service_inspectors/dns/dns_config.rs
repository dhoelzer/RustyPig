//! `service_inspectors/dns/dns_config` — the DNS inspector's configuration
//! seat (row 72).
//!
//! Ground pair: `service_inspectors/dns/dns_config.cc` 34 L / 1289 B, md5
//! `4ec5809455fbf4e24538ca35e3da51e1`; `service_inspectors/dns/dns_config.h`
//! 35 L / 1258 B, md5 `015f02bae24f37b2cca29caac74c2c2a`. ONE module for
//! the `.cc`+`.h` pair; C name `DnsConfig` VERBATIM (misc9 :461 law).
//!
//! Faces:
//! - `DnsConfig() = default` (h:27) -> `impl Default`
//! - `~DnsConfig() = default` (h:28) -> no-op (no Drop face needed)
//! - `void show() const` (h:30, cc:31-:34) -> `show(&self, e: &mut LogEngine)`
//!   riding the landed `ConfigLogger::log_value_int` (log/messages.rs:534).
//!   The ground's `ConfigLogger::log_value("publish_response",
//!   publish_response)` (cc:33) resolves to the `bool`-as-int overload
//!   (messages.h:88); the landed int face takes `i64`, so the bool casts
//!   via `as i64` (false -> 0, true -> 1). The ground's default `subopt =
//!   false` (messages.h:88) rides the `log_value_int` `subopt: bool =
//!   false` seat.
//! - `bool publish_response = false` (h:32) -> field `publish_response:
//!   bool` defaulting to `false`.

use crate::log::messages::{ConfigLogger, LogEngine};

/// The DNS inspector configuration seat (ground `class DnsConfig`,
/// dns_config.h:24-:33).
#[derive(Debug, Clone, Default)]
pub struct DnsConfig
{
    /// `bool publish_response = false` (dns_config.h:32).
    pub publish_response: bool,
}

impl DnsConfig
{
    /// `void show() const` (dns_config.h:30, dns_config.cc:31-:34).
    ///
    /// The ground logs ONE value: `ConfigLogger::log_value("publish_response",
    /// publish_response)` (cc:33), which resolves to the `bool`-as-int
    /// overload (messages.h:88, default `subopt = false`). The landed int
    /// face takes `i64`, so the bool casts via `as i64` (false -> 0,
    /// true -> 1).
    pub fn show(&self, e: &mut LogEngine)
    {
        ConfigLogger::log_value_int(
            e,
            "publish_response",
            self.publish_response as i64,
            false,
        );
    }
}