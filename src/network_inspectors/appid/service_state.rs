// service_state helpers - ported from network_inspectors/appid/service_state.h

// Ground service_state.h:45-51 `enum ServiceState : uint8_t`.
/// Ground h:47 `SEARCHING_PORT_PATTERN = 0`.
pub const SEARCHING_PORT_PATTERN: u8 = 0;
/// Ground h:48 `SEARCHING_BRUTE_FORCE`.
pub const SEARCHING_BRUTE_FORCE: u8 = 1;
/// Ground h:49 `FAILED`.
pub const FAILED: u8 = 2;
/// Ground h:50 `VALID`.
pub const VALID: u8 = 3;

// Ground service_state.h:185-204 `struct AppIdServiceStateKey`.
/// Ground h:198 `snort::SfIp ip;`.
/// Ground h:199 `uint16_t port;`.
/// Ground h:200 `uint32_t asid;`.
/// Ground h:201 `int16_t group;`.
/// Ground h:202 `bool decrypted;`.
/// Ground h:203 `IpProtocol proto;`.
#[derive(Clone, Debug)]
pub struct AppIdServiceStateKey {
    pub ip: crate::sfip::sf_ip::SfIp,
    pub port: u16,
    pub asid: u32,
    pub group: i16,
    pub decrypted: bool,
    pub proto: crate::framework::codec::IpProtocol,
}

impl AppIdServiceStateKey {
    /// Ground h:187-189 constructor.
    pub fn new(
        ip: &crate::sfip::sf_ip::SfIp,
        proto: crate::framework::codec::IpProtocol,
        port: u16,
        group: i16,
        asid: u32,
        decrypted: bool,
    ) -> Self {
        Self {
            ip: ip.clone(),
            port,
            asid,
            group,
            decrypted,
            proto,
        }
    }

    /// Ground h:191-196 `operator<` (memcmp over the struct).
    /// Port: compare field-by-field in declaration order (ip8 bytes stand in for the memcmp).
    pub fn less_than(&self, right: &AppIdServiceStateKey) -> bool {
        (self.ip.ip8, self.ip.family, self.port, self.asid, self.group, self.decrypted, self.proto)
            < (right.ip.ip8, right.ip.family, right.port, right.asid, right.group, right.decrypted, right.proto)
    }
}

// Ground service_state.h:53-88 `class AppIdDetectorList` — DOCUMENTED-DEFERRED (needs ServiceDetector, ServiceDiscovery).
// Ground service_state.h:93-163 `class ServiceDiscoveryState` — DOCUMENTED-DEFERRED (needs AppIdSession, SfIp, ServiceDetector).
// Ground service_state.h:166-183 `class AppIdServiceState` — DOCUMENTED-DEFERRED (needs SfIp, AppIdSession, memcap).
// Ground service_state.h:206+ `class MapList` — DOCUMENTED-DEFERRED (needs ServiceDiscoveryState, memcap).

/// Stub struct kept for mod.rs compatibility.
pub struct ServiceStateStub;

impl ServiceStateStub {
    pub fn new() -> Self { Self }
}

