// appid_debug helpers - ported from network_inspectors/appid/appid_debug.h

// Ground appid_debug.h:60+ `struct AppIdDebugSessionConstraints`.
/// Ground h:61 `snort::SfIp sip;`.
/// Ground h:62 `bool sip_flag = false;`.
/// Ground h:63 `snort::SfIp dip;`.
/// Ground h:64 `bool dip_flag = false;`.
/// Ground h:65 `uint16_t sport;`.
/// Ground h:66 `uint16_t dport;`.
/// Ground h:67 `IpProtocol protocol = IpProtocol::PROTO_NOT_SET;`.
/// Ground h:68 `std::vector<uint32_t> tenants;`.
#[derive(Clone, Debug)]
pub struct AppIdDebugSessionConstraints {
    pub sip: crate::sfip::sf_ip::SfIp,
    pub sip_flag: bool,
    pub dip: crate::sfip::sf_ip::SfIp,
    pub dip_flag: bool,
    pub sport: u16,
    pub dport: u16,
    pub protocol: crate::framework::codec::IpProtocol,
    pub tenants: Vec<u32>,
}

impl Default for AppIdDebugSessionConstraints {
    fn default() -> Self {
        Self {
            sip: crate::sfip::sf_ip::SfIp::new(),
            sip_flag: false,
            dip: crate::sfip::sf_ip::SfIp::new(),
            dip_flag: false,
            sport: 0,
            dport: 0,
            protocol: crate::framework::codec::ip_protocol::PROTO_NOT_SET,
            tenants: Vec::new(),
        }
    }
}

impl AppIdDebugSessionConstraints {
    /// Ground h:69-72 `bool proto_match(IpProtocol proto) const`.
    pub fn proto_match(&self, proto: crate::framework::codec::IpProtocol) -> bool {
        self.protocol == crate::framework::codec::ip_protocol::PROTO_NOT_SET || self.protocol == proto
    }

    /// Ground h:73-76 `bool port_match(uint16_t p1, uint16_t p2) const`.
    pub fn port_match(&self, p1: u16, p2: u16) -> bool {
        (self.sport == p1 && self.dport == p2) || (self.sport == p2 && self.dport == p1)
    }

    /// Ground h:77-84 `bool ip_match(const snort::SfIp& ip, bool& flag) const`.
    pub fn ip_match(&self, ip: &crate::sfip::sf_ip::SfIp, flag: &mut bool) -> bool {
        if self.sip_flag && !*flag {
            *flag = true;
            return self.sip == *ip;
        }
        if self.dip_flag && !*flag {
            *flag = true;
            return self.dip == *ip;
        }
        true
    }
}

// Ground appid_debug.h:33 `extern THREAD_LOCAL bool appid_trace_enabled;` — DOCUMENTED-DEFERRED (needs THREAD_LOCAL).
// Ground appid_debug.h:47 `void appid_log(...)` — DOCUMENTED-DEFERRED (needs DetectionEngine).
// Ground appid_debug.h:49-55 `#define APPID_LOG(...)` — DOCUMENTED-DEFERRED.

/// Stub struct kept for mod.rs compatibility.
pub struct AppIdDebug;

impl AppIdDebug {
    pub fn new() -> Self { Self }
}

