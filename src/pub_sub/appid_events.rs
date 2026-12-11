#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! `pub_sub/appid_events.h` (159 L, md5 `3c2e263ea00fb096ae2d80def03a6745`).
//!
//! AppID events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/appid_events.h`.
//!
//! Deviations:
//! - `std::bitset<APPID_MAX_BIT>` (ground :61) — NOT landed; folded as `[bool; 24]`.
//! - `snort::AppIdSessionApi` (ground :28, :140) — NOT landed (needs appid_session_api.h); folded as raw pointer.
//! - `snort::Packet` (ground :141) — folded as raw pointer.
//! - `snort::DataEvent` base class (ground :131) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `change_bits_to_string` inline helper (ground :63-128) — folded as Rust function.

use std::os::raw::c_void;

/// `AppidChangeBit` (appid_events.h:33-59).
/// C++ enum — AppID change bit identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppidChangeBit {
    APPID_CREATED_BIT = 0,
    APPID_RESET_BIT = 1,
    APPID_SERVICE_BIT = 2,
    APPID_CLIENT_BIT = 3,
    APPID_PAYLOAD_BIT = 4,
    APPID_MISC_BIT = 5,
    APPID_REFERRED_BIT = 6,
    APPID_HOST_BIT = 7,
    APPID_TLSHOST_BIT = 8,
    APPID_URL_BIT = 9,
    APPID_USERAGENT_BIT = 10,
    APPID_RESPONSE_BIT = 11,
    APPID_REFERER_BIT = 12,
    APPID_DNS_REQUEST_HOST_BIT = 13,
    APPID_DNS_RESPONSE_HOST_BIT = 14,
    APPID_SERVICE_INFO_BIT = 15,
    APPID_CLIENT_INFO_BIT = 16,
    APPID_USER_INFO_BIT = 17,
    APPID_NETBIOS_NAME_BIT = 18,
    APPID_NETBIOS_DOMAIN_BIT = 19,
    APPID_DISCOVERY_FINISHED_BIT = 20,
    APPID_TLS_VERSION_BIT = 21,
    APPID_PROTOCOL_ID_BIT = 22,
    APPID_MAX_BIT = 23,
}

/// `AppidChangeBits` (appid_events.h:61).
/// C++ `std::bitset<APPID_MAX_BIT>` — folded as `[bool; 24]`.
pub type AppidChangeBits = [bool; 24];

/// `change_bits_to_string` (appid_events.h:63-128).
/// Inline helper — converts change bits to comma-separated string.
pub fn change_bits_to_string(change_bits: &AppidChangeBits) -> String {
    let mut n = change_bits.iter().filter(|&&b| b).count();
    let mut str = String::new();

    if change_bits[AppidChangeBit::APPID_CREATED_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("created, "); } else { str.push_str("created"); }
    }
    if change_bits[AppidChangeBit::APPID_RESET_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("reset, "); } else { str.push_str("reset"); }
    }
    if change_bits[AppidChangeBit::APPID_SERVICE_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("service, "); } else { str.push_str("service"); }
    }
    if change_bits[AppidChangeBit::APPID_CLIENT_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("client, "); } else { str.push_str("client"); }
    }
    if change_bits[AppidChangeBit::APPID_PAYLOAD_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("payload, "); } else { str.push_str("payload"); }
    }
    if change_bits[AppidChangeBit::APPID_MISC_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("misc, "); } else { str.push_str("misc"); }
    }
    if change_bits[AppidChangeBit::APPID_REFERRED_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("referred, "); } else { str.push_str("referred"); }
    }
    if change_bits[AppidChangeBit::APPID_HOST_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("host, "); } else { str.push_str("host"); }
    }
    if change_bits[AppidChangeBit::APPID_TLSHOST_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("tls-host, "); } else { str.push_str("tls-host"); }
    }
    if change_bits[AppidChangeBit::APPID_URL_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("url, "); } else { str.push_str("url"); }
    }
    if change_bits[AppidChangeBit::APPID_USERAGENT_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("user-agent, "); } else { str.push_str("user-agent"); }
    }
    if change_bits[AppidChangeBit::APPID_RESPONSE_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("response, "); } else { str.push_str("response"); }
    }
    if change_bits[AppidChangeBit::APPID_REFERER_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("referrer, "); } else { str.push_str("referrer"); }
    }
    if change_bits[AppidChangeBit::APPID_DNS_REQUEST_HOST_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("dns-host, "); } else { str.push_str("dns-host"); }
    }
    if change_bits[AppidChangeBit::APPID_DNS_RESPONSE_HOST_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("dns-response-host, "); } else { str.push_str("dns-response-host"); }
    }
    if change_bits[AppidChangeBit::APPID_SERVICE_INFO_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("service-info, "); } else { str.push_str("service-info"); }
    }
    if change_bits[AppidChangeBit::APPID_CLIENT_INFO_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("client-info, "); } else { str.push_str("client-info"); }
    }
    if change_bits[AppidChangeBit::APPID_USER_INFO_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("user-info, "); } else { str.push_str("user-info"); }
    }
    if change_bits[AppidChangeBit::APPID_NETBIOS_NAME_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("netbios-name, "); } else { str.push_str("netbios-name"); }
    }
    if change_bits[AppidChangeBit::APPID_NETBIOS_DOMAIN_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("netbios-domain, "); } else { str.push_str("netbios-domain"); }
    }
    if change_bits[AppidChangeBit::APPID_DISCOVERY_FINISHED_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("finished, "); } else { str.push_str("finished"); }
    }
    if change_bits[AppidChangeBit::APPID_TLS_VERSION_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("tls-version, "); } else { str.push_str("tls-version"); }
    }
    if change_bits[AppidChangeBit::APPID_PROTOCOL_ID_BIT as usize] {
        n -= 1;
        if n > 0 { str.push_str("protocol-id, "); } else { str.push_str("protocol-id"); }
    }
    if n != 0 {
        str.push_str("change_bits_to_string error!");
    }

    str
}

/// `AppidEvent` (appid_events.h:131-149).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies except folded raw pointers).
pub struct AppidEvent {
    ac_bits: AppidChangeBits, // const AppidChangeBits& (ground :145)
    is_httpx: bool, // (ground :146)
    httpx_stream_index: u32, // (ground :147)
    api: *const c_void, // const snort::AppIdSessionApi& (ground :148)
    p: *const c_void, // const snort::Packet& (ground :149)
}

impl AppidEvent {
    /// Constructor (appid_events.h:133-135).
    pub fn new(ac: &AppidChangeBits, is_httpx: bool, httpx_stream_index: u32, api: *const c_void, p: *const c_void) -> Self {
        Self { ac_bits: *ac, is_httpx, httpx_stream_index, api, p }
    }

    /// `get_change_bitset` (appid_events.h:137-138).
    pub fn get_change_bitset(&self) -> &AppidChangeBits {
        &self.ac_bits
    }

    /// `get_is_httpx` (appid_events.h:140-141).
    pub fn get_is_httpx(&self) -> bool {
        self.is_httpx
    }

    /// `get_httpx_stream_index` (appid_events.h:143-144).
    pub fn get_httpx_stream_index(&self) -> u32 {
        self.httpx_stream_index
    }

    /// `get_appid_session_api` (appid_events.h:146-147).
    pub fn get_appid_session_api(&self) -> *const c_void {
        self.api
    }

    /// `get_packet` (appid_events.h:149-150, override).
    pub fn get_packet(&self) -> *const c_void {
        self.p
    }
}
