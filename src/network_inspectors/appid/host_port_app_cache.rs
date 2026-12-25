// host_port_app_cache helpers - ported from network_inspectors/appid/host_port_app_cache.h

// Ground host_port_app_cache.h:33-56 `struct HostPortKey`.
/// Ground h:34 `snort::SfIp ip;`.
/// Ground h:35 `uint16_t port;`.
/// Ground h:36 `IpProtocol proto;`.
/// Ground h:37 `char padding;`.
#[derive(Clone, Debug, Default)]
pub struct HostPortKey {
    pub ip: crate::sfip::sf_ip::SfIp,
    pub port: u16,
    pub proto: crate::framework::codec::IpProtocol,
    pub padding: i8,
}

// Ground host_port_app_cache.h:59-86 `struct FirstPktkey`.
/// Ground h:60 `uint32_t netmask[4] = {};`.
/// Ground h:61 `snort::SfIp max_network_range;`.
/// Ground h:62 `snort::SfIp network_address;`.
/// Ground h:63 `uint16_t port = 0;`.
/// Ground h:64 `IpProtocol proto = IpProtocol::PROTO_NOT_SET;`.
/// Ground h:65 `char padding = 0;`.
#[derive(Clone, Debug)]
pub struct FirstPktkey {
    pub netmask: [u32; 4],
    pub max_network_range: crate::sfip::sf_ip::SfIp,
    pub network_address: crate::sfip::sf_ip::SfIp,
    pub port: u16,
    pub proto: crate::framework::codec::IpProtocol,
    pub padding: i8,
}

impl Default for FirstPktkey {
    fn default() -> Self {
        Self {
            netmask: [0; 4],
            max_network_range: crate::sfip::sf_ip::SfIp::new(),
            network_address: crate::sfip::sf_ip::SfIp::new(),
            port: 0,
            proto: crate::framework::codec::ip_protocol::PROTO_NOT_SET,
            padding: 0,
        }
    }
}

// Ground host_port_app_cache.h:88-91 `struct HostPortVal`.
/// Ground h:89 `AppId appId;`.
/// Ground h:90 `unsigned type;`.
#[derive(Clone, Debug, Default)]
pub struct HostPortVal {
    pub app_id: crate::network_inspectors::appid::application_ids::AppId,
    pub type_: u32,
}

// Ground host_port_app_cache.h:93-98 `struct HostAppIdsVal`.
/// Ground h:94 `AppId protocol_appId;`.
/// Ground h:95 `AppId client_appId;`.
/// Ground h:96 `AppId web_appId;`.
/// Ground h:97 `unsigned reinspect;`.
#[derive(Clone, Debug, Default)]
pub struct HostAppIdsVal {
    pub protocol_app_id: crate::network_inspectors::appid::application_ids::AppId,
    pub client_app_id: crate::network_inspectors::appid::application_ids::AppId,
    pub web_app_id: crate::network_inspectors::appid::application_ids::AppId,
    pub reinspect: u32,
}

// Ground host_port_app_cache.h:100+ `class HostPortCache` — DOCUMENTED-DEFERRED (needs OdpContext, SnortConfig, SfIp).
// Ground h:101 `find`, h:102 `add`, h:103 `clear` — DOCUMENTED-DEFERRED.

/// Stub struct kept for mod.rs compatibility.
pub struct HostPortAppCache;

impl HostPortAppCache {
    pub fn new() -> Self { Self }
}

