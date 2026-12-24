// dns - ported from service_inspectors/dns/dns.h (326 L)
// Original: 326 lines, md5: 7f97ef97122c92b5ebd85d81e4639f14 @ fe29cbe7403a
//
// DNS service inspector - core data structures and inspector class.
//
// Deviations (documented):
// - ground uses C++ classes with virtual inheritance; the Rust port uses structs and traits.
// - ground uses #define constants; the Rust port uses const items.
// - ground uses std::string, std::vector; the Rust port uses String, Vec.
// - ground uses std::shared_ptr; the Rust port uses raw pointers or owned values.
// - ground uses THREAD_LOCAL; the Rust port uses thread_local!.
// - DnsFlowData and DnsUdpFlowData inherit from snort::FlowData; Rust port uses composition.
// - Dns inherits from snort::Inspector; Rust port uses a struct with Inspector methods.

use crate::protocols::packet::Packet;
use crate::service_inspectors::dns::dns_config::DnsConfig;
use crate::service_inspectors::dns::dns_module::DnsModule;
use std::collections::HashSet;

/// Directional defines (dns.h:39-40)
pub const DNS_DIR_FROM_SERVER: u8 = 1;
pub const DNS_DIR_FROM_CLIENT: u8 = 2;

/// DNS header structure (dns.h:42-49)
#[derive(Debug, Clone, Default)]
#[repr(C)]
pub struct DNSHdr {
    pub id: u16,
    pub flags: u16,
    pub questions: u16,
    pub answers: u16,
    pub authorities: u16,
    pub additionals: u16,
}

/// DNS header flag constants (dns.h:51-66)
pub const DNS_HDR_FLAG_REPLY_CODE_MASK: u16 = 0x000F;
pub const DNS_HDR_FLAG_NON_AUTHENTICATED_OK: u16 = 0x0010;
pub const DNS_HDR_FLAG_ANS_AUTHENTICATED: u16 = 0x0020;
pub const DNS_HDR_FLAG_RESERVED: u16 = 0x0040;
pub const DNS_HDR_FLAG_RECURSION_AVAIL: u16 = 0x0080;
pub const DNS_HDR_FLAG_RECURSION_DESIRED: u16 = 0x0100;
pub const DNS_HDR_FLAG_TRUNCATED: u16 = 0x0200;
pub const DNS_HDR_FLAG_AUTHORITATIVE: u16 = 0x0400;
pub const DNS_HDR_FLAG_OPCODE_MASK: u16 = 0x7800;
pub const DNS_HDR_FLAG_RESPONSE: u16 = 0x8000;
pub const DNS_HDR_FLAG_Z: u16 = DNS_HDR_FLAG_NON_AUTHENTICATED_OK | DNS_HDR_FLAG_ANS_AUTHENTICATED | DNS_HDR_FLAG_RESERVED;
pub const DNS_HDR_FLAG_Z_SHIFT: u32 = 4;

/// DNS question structure (dns.h:68-71)
#[derive(Debug, Clone, Default)]
#[repr(C)]
pub struct DNSQuestion {
    pub type_: u16,
    pub dns_class: u16,
}

/// DNS resource record structure (dns.h:73-78)
#[derive(Debug, Clone, Default)]
#[repr(C)]
pub struct DNSRR {
    pub type_: u16,
    pub dns_class: u16,
    pub ttl: u32,
    pub length: u16,
}

/// DNS name state (dns.h:81-98)
#[derive(Debug, Clone, Default)]
pub struct DNSNameState {
    pub txt_count: u32,
    pub total_txt_len: u32,
    pub txt_len: u8,
    pub txt_bytes_seen: u8,
    pub name_state: u8,
    pub alerted: u8,
    pub name_len_capped: bool,
    pub offset: u16,
    pub relative: u8,
    pub dns_name: String,
}

impl DNSNameState {
    /// ground: void get_dns_name(std::string& name) const (dns.h:90-94)
    pub fn get_dns_name(&self, name: &mut String) {
        if !self.dns_name.is_empty() {
            *name = self.dns_name.clone();
        }
    }
}

/// DNS RR type constants (dns.h:100-133)
pub const DNS_RR_TYPE_A: u16 = 0x0001;
pub const DNS_RR_TYPE_NS: u16 = 0x0002;
pub const DNS_RR_TYPE_CNAME: u16 = 0x0005;
pub const DNS_RR_TYPE_SOA: u16 = 0x0006;
pub const DNS_RR_TYPE_PTR: u16 = 0x000c;
pub const DNS_RR_TYPE_HINFO: u16 = 0x000d;
pub const DNS_RR_TYPE_MX: u16 = 0x000f;
pub const DNS_RR_TYPE_TXT: u16 = 0x0010;
pub const DNS_RR_TYPE_AAAA: u16 = 0x001c;
pub const DNS_RR_TYPE_SRV: u16 = 0x0021;
pub const DNS_RR_TYPE_OPT: u16 = 0x0029;
pub const DNS_RR_TYPE_RRSIG: u16 = 0x002e;
pub const DNS_RR_TYPE_NSEC: u16 = 0x002f;
pub const DNS_RR_TYPE_DS: u16 = 0x002b;
pub const DNS_RR_TYPE_SSHFP: u16 = 0x002c;
pub const DNS_RR_TYPE_DNSKEY: u16 = 0x0030;
pub const DNS_RR_TYPE_NSEC3: u16 = 0x0032;
pub const DNS_RR_TYPE_NSEC3PARAM: u16 = 0x0033;
pub const DNS_RR_TYPE_SVCB: u16 = 0x0040;
pub const DNS_RR_TYPE_HTTPS: u16 = 0x0041;
pub const DNS_RR_TYPE_SPF: u16 = 0x0063;
pub const DNS_RR_TYPE_TKEY: u16 = 0x00f9;
pub const DNS_RR_TYPE_TSIG: u16 = 0x00fa;
pub const DNS_RR_TYPE_CAA: u16 = 0x0101;
pub const DNS_RR_TYPE_BIND9_SIGNING: u16 = 0xfffe;

pub const DNS_RR_PTR: u8 = 0xC0;
pub const DNS_FLAG_NOT_DNS: u8 = 0x01;

// DNS response state constants (dns.h:136-187)
pub const DNS_RESP_STATE_LENGTH: u8 = 0x00;
pub const DNS_RESP_STATE_LENGTH_PART: u8 = 0x01;
pub const DNS_RESP_STATE_HDR: u8 = 0x10;
pub const DNS_RESP_STATE_HDR_ID: u8 = 0x11;
pub const DNS_RESP_STATE_HDR_ID_PART: u8 = 0x12;
pub const DNS_RESP_STATE_HDR_FLAGS: u8 = 0x13;
pub const DNS_RESP_STATE_HDR_FLAGS_PART: u8 = 0x14;
pub const DNS_RESP_STATE_HDR_QS: u8 = 0x15;
pub const DNS_RESP_STATE_HDR_QS_PART: u8 = 0x16;
pub const DNS_RESP_STATE_HDR_ANSS: u8 = 0x17;
pub const DNS_RESP_STATE_HDR_ANSS_PART: u8 = 0x18;
pub const DNS_RESP_STATE_HDR_AUTHS: u8 = 0x19;
pub const DNS_RESP_STATE_HDR_AUTHS_PART: u8 = 0x1a;
pub const DNS_RESP_STATE_HDR_ADDS: u8 = 0x1b;
pub const DNS_RESP_STATE_HDR_ADDS_PART: u8 = 0x1c;
pub const DNS_RESP_STATE_QUESTION: u8 = 0x20;
pub const DNS_RESP_STATE_Q_NAME: u8 = 0x21;
pub const DNS_RESP_STATE_Q_NAME_COMPLETE: u8 = 0x22;
pub const DNS_RESP_STATE_Q_TYPE: u8 = 0x23;
pub const DNS_RESP_STATE_Q_TYPE_PART: u8 = 0x24;
pub const DNS_RESP_STATE_Q_CLASS: u8 = 0x25;
pub const DNS_RESP_STATE_Q_CLASS_PART: u8 = 0x26;
pub const DNS_RESP_STATE_Q_COMPLETE: u8 = 0x27;
pub const DNS_RESP_STATE_NAME_SIZE: u8 = 0x31;
pub const DNS_RESP_STATE_NAME: u8 = 0x32;
pub const DNS_RESP_STATE_NAME_COMPLETE: u8 = 0x33;
pub const DNS_RESP_STATE_ANS_RR: u8 = 0x40;
pub const DNS_RESP_STATE_RR_NAME_SIZE: u8 = 0x41;
pub const DNS_RESP_STATE_RR_NAME: u8 = 0x42;
pub const DNS_RESP_STATE_RR_NAME_COMPLETE: u8 = 0x43;
pub const DNS_RESP_STATE_RR_TYPE: u8 = 0x44;
pub const DNS_RESP_STATE_RR_TYPE_PART: u8 = 0x45;
pub const DNS_RESP_STATE_RR_CLASS: u8 = 0x46;
pub const DNS_RESP_STATE_RR_CLASS_PART: u8 = 0x47;
pub const DNS_RESP_STATE_RR_TTL: u8 = 0x48;
pub const DNS_RESP_STATE_RR_TTL_PART: u8 = 0x49;
pub const DNS_RESP_STATE_RR_RDLENGTH: u8 = 0x4a;
pub const DNS_RESP_STATE_RR_RDLENGTH_PART: u8 = 0x4b;
pub const DNS_RESP_STATE_RR_RDATA_START: u8 = 0x4c;
pub const DNS_RESP_STATE_RR_RDATA_MID: u8 = 0x4d;
pub const DNS_RESP_STATE_RR_COMPLETE: u8 = 0x4e;
pub const DNS_RESP_STATE_AUTH_RR: u8 = 0x50;
pub const DNS_RESP_STATE_ADD_RR: u8 = 0x60;

/// Per-session data block (dns.h:212-247)
#[derive(Debug, Default)]
pub struct DNSData {
    pub state: u32,
    pub curr_rec: u16,
    pub curr_rec_length: u16,
    pub bytes_seen_curr_rec: u16,
    pub length: u16,
    pub bytes_unused: u16,
    pub curr_rec_state: u8,
    pub hdr: DNSHdr,
    pub curr_q: DNSQuestion,
    pub curr_rr: DNSRR,
    pub curr_txt: DNSNameState,
    pub flags: u8,
    pub data: Vec<u8>,
    pub dns_config: *const DnsConfig,
    // dns_events and cur_fqdn_event are complex C++ types; deferred
    pub resp_query: String,
    pub answer_tabs: Vec<u16>,
    pub auth_tabs: Vec<u16>,
    pub addl_tabs: Vec<u16>,
}

impl DNSData {
    /// ground: bool publish_response() const (dns.h:234)
    pub fn publish_response(&self) -> bool {
        if let Some(config) = unsafe { self.dns_config.as_ref() } {
            config.publish_response && self.state as u8 == DNS_RESP_STATE_ANS_RR
        } else {
            false
        }
    }

    /// ground: bool has_events() const (dns.h:237)
    pub fn has_events(&self) -> bool {
        // TODO: check dns_events.empty()
        false
    }

    /// ground: static bool valid_dns(const DNSHdr&) (dns.h:238)
    pub fn valid_dns(_hdr: &DNSHdr) -> bool {
        // TODO: implement validation logic
        true
    }

    // ---------------------------------------------------------------------
    // Task 2 (brief): DNSData::get_answers / get_auth / get_addl wrappers,
    // ground dns.h:244-247:
    //   void get_answers(const snort::Packet *p, std::string& answers, std::string& ttls) const
    //   { get_rr_data(p, answer_tabs, answers, &ttls); }
    //   void get_auth(const snort::Packet *p, std::string& auth) const
    //   { get_rr_data(p, auth_tabs, auth); }
    //   void get_addl(const snort::Packet *p, std::string& addl) const
    //   { get_rr_data(p, addl_tabs, addl); }
    //
    // Port fold (brief): `const snort::Packet*` -> `packet: *const Packet`;
    // read packet.data/packet.dsize with a null-guard mirroring the house
    // `publish_response` unsafe `as_ref()` precedent (dns.rs:193-199).
    // Null packet -> leave outputs empty (no panic).
    // ---------------------------------------------------------------------

    /// ground dns.h:244-245 — render the ANSWERS section via get_rr_data.
    pub fn get_answers(
        &self,
        packet: *const crate::protocols::packet::Packet,
        answers: &mut String,
        ttls: &mut String,
    ) {
        let p = match unsafe { packet.as_ref() } {
            Some(p) => p,
            None => return, // null packet -> leave outputs empty, no panic
        };
        super::dns_rr_decoder::get_rr_data(&p.data, p.dsize as u32, &self.answer_tabs, answers, Some(ttls));
    }

    /// ground dns.h:246 — render the AUTHORITY section via get_rr_data.
    pub fn get_auth(&self, packet: *const crate::protocols::packet::Packet, auth: &mut String) {
        let p = match unsafe { packet.as_ref() } {
            Some(p) => p,
            None => return, // null packet -> leave outputs empty, no panic
        };
        super::dns_rr_decoder::get_rr_data(&p.data, p.dsize as u32, &self.auth_tabs, auth, None);
    }

    /// ground dns.h:247 — render the ADDITIONAL section via get_rr_data.
    pub fn get_addl(&self, packet: *const crate::protocols::packet::Packet, addl: &mut String) {
        let p = match unsafe { packet.as_ref() } {
            Some(p) => p,
            None => return, // null packet -> leave outputs empty, no panic
        };
        super::dns_rr_decoder::get_rr_data(&p.data, p.dsize as u32, &self.addl_tabs, addl, None);
    }
}

/// DNS flow data for TCP (dns.h:265-277)
pub struct DnsFlowData {
    pub session: DNSData,
}

impl DnsFlowData {
    pub fn new() -> Self {
        Self {
            session: DNSData::default(),
        }
    }
}

impl Default for DnsFlowData {
    fn default() -> Self {
        Self::new()
    }
}

/// DNS flow data for UDP (dns.h:280-291)
pub struct DnsUdpFlowData {
    pub trans_ids: HashSet<u16>,
}

impl DnsUdpFlowData {
    pub fn new() -> Self {
        Self {
            trans_ids: HashSet::new(),
        }
    }
}

impl Default for DnsUdpFlowData {
    fn default() -> Self {
        Self::new()
    }
}

/// DNS inspector (dns.h:293-317)
pub struct Dns {
    pub config: *const DnsConfig,
}

impl Dns {
    /// ground: Dns(DnsModule*) (dns.h:295)
    pub fn new(_module: &mut DnsModule) -> Self {
        Self {
            config: std::ptr::null(),
        }
    }

    /// ground: void eval(snort::Packet*) override (dns.h:299)
    pub fn eval(&mut self, _packet: &mut Packet) {
        // TODO: implement DNS evaluation logic
    }

    /// ground: snort::StreamSplitter* get_splitter(bool) override (dns.h:300)
    pub fn get_splitter(&mut self, _to_server: bool) -> *mut crate::stream::stream_splitter::StreamSplitterBase {
        std::ptr::null_mut()
    }

    /// ground: bool configure(snort::SnortConfig*) override (dns.h:301)
    pub fn configure(&mut self, _config: *mut u8) -> bool {
        true
    }

    /// ground: void show(const snort::SnortConfig*) const override (dns.h:302)
    pub fn show(&self, _config: *const u8) {
        // TODO: implement show logic
    }

    /// ground: bool supports_no_ips() const override (dns.h:306)
    pub fn supports_no_ips(&self) -> bool {
        true
    }

    /// ground: void snort_dns(snort::Packet* p, bool udp, bool is_payload = false) (dns.h:308)
    pub fn snort_dns(&mut self, _packet: &mut Packet, _udp: bool, _is_payload: bool) {
        // TODO: implement DNS processing
    }

    /// ground: const DnsConfig* get_config() const (dns.h:310-312)
    pub fn get_config(&self) -> *const DnsConfig {
        self.config
    }
}
