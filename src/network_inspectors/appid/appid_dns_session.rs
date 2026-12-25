// appid_dns_session.rs — port of ground appid_dns_session.h (146L).
//
// Nearly all methods are header-inline in ground — highly portable.
// Wall notes: set_host uses snort_free/snort_strdup — port uses String;
// change_bits reset/set legs ported via AppidChangeBits array.

use crate::pub_sub::appid_events::{AppidChangeBit, AppidChangeBits};

/// Ground appid_dns_session.h:26-27 `#define DNS_GOT_QUERY 0x01 / DNS_GOT_RESPONSE 0x02`.
pub const DNS_GOT_QUERY: u8 = 0x01;
pub const DNS_GOT_RESPONSE: u8 = 0x02;

/// Ground appid_dns_session.h:29 `class AppIdDnsSession`.
pub struct AppIdDnsSession {
    /// Ground h:133 `uint8_t state = 0;`.
    pub state: u8,
    /// Ground h:134 `uint16_t id = 0;`.
    pub id: u16,
    /// Ground h:135 `uint16_t record_type = 0;`.
    pub record_type: u16,
    /// Ground h:136 `uint32_t ttl = 0;`.
    pub ttl: u32,
    /// Ground h:137 `uint8_t response_type = 0;`.
    pub response_type: u8,
    /// Ground h:132 `char* host = nullptr;` — port uses String (ground uses snort_free/snort_strdup).
    pub host: Option<String>,
    /// Ground h:138 `uint16_t host_offset = 0;`.
    pub host_offset: u16,
    /// Ground h:139 `uint16_t options_offset = 0;`.
    pub options_offset: u16,
    /// Ground h:140 `bool doh = false;`.
    pub doh: bool,
}

impl AppIdDnsSession {
    /// Ground h:31 `AppIdDnsSession() { }`.
    pub fn new() -> Self {
        Self {
            state: 0,
            id: 0,
            record_type: 0,
            ttl: 0,
            response_type: 0,
            host: None,
            host_offset: 0,
            options_offset: 0,
            doh: false,
        }
    }

    /// Ground h:44-56 `void reset()`.
    pub fn reset(&mut self) {
        self.host = None;
        self.state = 0;
        self.response_type = 0;
        self.id = 0;
        self.host_offset = 0;
        self.record_type = 0;
        self.ttl = 0;
        self.options_offset = 0;
        self.doh = false;
    }

    /// Ground h:58 `uint8_t get_state() const`.
    pub fn get_state(&self) -> u8 { self.state }

    /// Ground h:61 `void set_state(uint8_t new_state)`.
    pub fn set_state(&mut self, new_state: u8) { self.state = new_state; }

    /// Ground h:64 `uint16_t get_id() const`.
    pub fn get_id(&self) -> u16 { self.id }

    /// Ground h:67 `void set_id(uint16_t transaction_id)`.
    pub fn set_id(&mut self, transaction_id: u16) { self.id = transaction_id; }

    /// Ground h:70 `uint16_t get_record_type() const`.
    pub fn get_record_type(&self) -> u16 { self.record_type }

    /// Ground h:73 `void set_record_type(uint16_t recordType)`.
    pub fn set_record_type(&mut self, record_type: u16) { self.record_type = record_type; }

    /// Ground h:76 `uint32_t get_ttl() const`.
    pub fn get_ttl(&self) -> u32 { self.ttl }

    /// Ground h:79 `void set_ttl(uint32_t new_ttl)`.
    pub fn set_ttl(&mut self, new_ttl: u32) { self.ttl = new_ttl; }

    /// Ground h:82 `uint8_t get_response_type() const`.
    pub fn get_response_type(&self) -> u8 { self.response_type }

    /// Ground h:85 `void set_response_type(uint8_t responseType)`.
    pub fn set_response_type(&mut self, response_type: u8) { self.response_type = response_type; }

    /// Ground h:88 `const char* get_host() const`.
    pub fn get_host(&self) -> Option<&str> { self.host.as_deref() }

    /// Ground h:91-108 `void set_host(const char* host_name, AppidChangeBits& change_bits, bool request)`.
    pub fn set_host(&mut self, host_name: &str, change_bits: &mut AppidChangeBits, request: bool) {
        self.host = Some(host_name.to_string());
        if request {
            change_bits[AppidChangeBit::APPID_DNS_RESPONSE_HOST_BIT as usize] = false;
            change_bits[AppidChangeBit::APPID_DNS_REQUEST_HOST_BIT as usize] = true;
        } else {
            change_bits[AppidChangeBit::APPID_DNS_REQUEST_HOST_BIT as usize] = false;
            change_bits[AppidChangeBit::APPID_DNS_RESPONSE_HOST_BIT as usize] = true;
        }
    }

    /// Ground h:110 `uint32_t get_host_len() const`.
    pub fn get_host_len(&self) -> u32 {
        self.host.as_ref().map_or(0, |h| h.len() as u32)
    }

    /// Ground h:113 `uint16_t get_host_offset() const`.
    pub fn get_host_offset(&self) -> u16 { self.host_offset }

    /// Ground h:116 `void set_host_offset(uint16_t hostOffset)`.
    pub fn set_host_offset(&mut self, host_offset: u16) { self.host_offset = host_offset; }

    /// Ground h:119 `uint16_t get_options_offset() const`.
    pub fn get_options_offset(&self) -> u16 { self.options_offset }

    /// Ground h:122 `void set_options_offset(uint16_t optionsOffset)`.
    pub fn set_options_offset(&mut self, options_offset: u16) { self.options_offset = options_offset; }

    /// Ground h:125 `void set_doh(bool Doh)`.
    pub fn set_doh(&mut self, doh: bool) { self.doh = doh; }

    /// Ground h:128 `bool is_doh() const`.
    pub fn is_doh(&self) -> bool { self.doh }
}
