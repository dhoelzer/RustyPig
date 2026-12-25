//! Port of snort3 src/network_inspectors/appid/appid_types.h (74 L).
//! Ground: network_inspectors/appid/appid_types.h :1-:74
//! md5 e9717d31b217a71ea3074b5bce297476

/// Port of the ground `enum HttpFieldIds : uint8_t` (h:30-58). The
/// ground comment block (h:23-29) warns the 0-8 CHP values must NOT be
/// reassigned (Lua consumes them as raw numbers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HttpFieldIds {
    /// `REQ_AGENT_FID` (h:35) = 0.
    ReqAgent = 0,
    /// `REQ_HOST_FID` (h:36) = 1.
    ReqHost = 1,
    /// `REQ_REFERER_FID` (h:37) = 2.
    ReqReferer = 2,
    /// `REQ_URI_FID` (h:38) = 3.
    ReqUri = 3,
    /// `REQ_COOKIE_FID` (h:39) = 4.
    ReqCookie = 4,
    /// `REQ_BODY_FID` (h:40) = 5.
    ReqBody = 5,
    /// `RSP_CONTENT_TYPE_FID` (h:42) = 6.
    RspContentType = 6,
    /// `RSP_LOCATION_FID` (h:43) = 7.
    RspLocation = 7,
    /// `RSP_BODY_FID` (h:44) = 8.
    RspBody = 8,
    /// `MISC_VIA_FID` (h:47) = 9.
    MiscVia = 9,
    /// `MISC_RESP_CODE_FID` (h:48) = 10.
    MiscRespCode = 10,
    /// `MISC_SERVER_FID` (h:49) = 11.
    MiscServer = 11,
    /// `MISC_XWW_FID` (h:50) = 12.
    MiscXww = 12,
    /// `MISC_URL_FID` (h:51) = 13.
    MiscUrl = 13,
    /// `NUM_METADATA_FIELDS` (h:54) = 14.
    NumMetadataFields = 14,
}

impl HttpFieldIds {
    /// `NUM_HTTP_FIELDS = MISC_VIA_FID` (h:57) = 9.
    pub const NUM_HTTP_FIELDS: u8 = 9;
    /// `MAX_KEY_PATTERN = REQ_URI_FID` (h:58) = 3.
    pub const MAX_KEY_PATTERN: u8 = 3;
}

/// Port of the ground `enum AppidSessionDirection` (h:60-64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum AppIdSessionDirection {
    /// `APP_ID_FROM_INITIATOR` (h:62) = 0.
    AppIdFromInitiator = 0,
    /// `APP_ID_FROM_RESPONDER` (h:63) = 1.
    AppIdFromResponder = 1,
    /// `APP_ID_APPID_SESSION_DIRECTION_MAX` (h:64) = 2 (sentinel).
    AppIdAppidSessionDirectionMax = 2,
}

/// Port of the ground `enum ClientAppDetectType` (h:66-69).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ClientAppDetectType {
    /// `CLIENT_APP_DETECT_APPID = 0` (h:68) — ground's implicit zero-init.
    #[default]
    ClientAppDetectAppid = 0,
    /// `CLIENT_APP_DETECT_TLS_FP` (h:69) = 1.
    ClientAppDetectTlsFp = 1,
}

// ---------------------------------------------------------------------------
// Folds: the session-support enums that ground spreads across
// appid_session.h, appid_discovery.h and service_plugins/service_discovery.h
// but that AppIdSession's member layout consumes. Folded here (the appid
// types seat) with per-variant ground cites.
// ---------------------------------------------------------------------------

/// Fold of the ground `enum APPID_DISCOVERY_STATE : uint8_t`
/// (network_inspectors/appid/appid_session.h:77-81).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum AppIdDiscoveryState {
    /// `APPID_DISCO_STATE_NONE = 0` (h:79).
    #[default]
    AppIdDiscoStateNone = 0,
    /// `APPID_DISCO_STATE_STATEFUL` (h:80) = 1.
    AppIdDiscoStateStateful = 1,
    /// `APPID_DISCO_STATE_FINISHED` (h:81) = 2.
    AppIdDiscoStateFinished = 2,
}

/// Fold of the ground `enum MatchedTlsType : uint8_t`
/// (network_inspectors/appid/appid_session.h:83-90).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum MatchedTlsType {
    /// `MATCHED_TLS_NONE = 0` (h:85).
    #[default]
    MatchedTlsNone = 0,
    /// `MATCHED_TLS_SNI` (h:86) = 1.
    MatchedTlsSni = 1,
    /// `MATCHED_TLS_FIRST_SAN` (h:87) = 2.
    MatchedTlsFirstSan = 2,
    /// `MATCHED_TLS_CNAME` (h:88) = 3.
    MatchedTlsCname = 3,
    /// `MATCHED_TLS_ORG_UNIT` (h:89) = 4.
    MatchedTlsOrgUnit = 4,
}

/// Fold of the ground `enum SESSION_SERVICE_SEARCH_STATE`
/// (network_inspectors/appid/service_plugins/service_discovery.h:54-59).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum SessionServiceSearchState {
    /// `START = 0` (h:56).
    #[default]
    Start = 0,
    /// `PORT` (h:57) = 1.
    Port = 1,
    /// `PATTERN` (h:58) = 2.
    Pattern = 2,
    /// `PENDING` (h:59) = 3.
    Pending = 3,
}

/// Fold of the ground `enum FirstPktAppIdDiscovered : uint8_t`
/// (network_inspectors/appid/appid_discovery.h:60-68).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum FirstPktAppIdDiscovered {
    /// `NO_APPID_FOUND = 0` (h:62).
    #[default]
    NoAppidFound = 0,
    /// `FIRST_CLIENT_APPID_FOUND` (h:63) = 1.
    FirstClientAppidFound = 1,
    /// `FIRST_SERVICE_APPID_FOUND` (h:64) = 2.
    FirstServiceAppidFound = 2,
    /// `FIRST_PAYLOAD_APPID_FOUND` (h:65) = 3.
    FirstPayloadAppidFound = 3,
    /// `FIRST_CLIENT_PAYLOAD_APPID_FOUND` (h:66) = 4.
    FirstClientPayloadAppidFound = 4,
    /// `FIRST_SERVICE_PAYLOAD_APPID_FOUND` (h:67) = 5.
    FirstServicePayloadAppidFound = 5,
    /// `FIRST_SERVICE_CLIENT_APPID_FOUND` (h:68) = 6.
    FirstServiceClientAppidFound = 6,
    /// `FIRST_ALL_APPID_FOUND` (h:69) = 7.
    FirstAllAppidFound = 7,
}

// ---------------------------------------------------------------------------
// Fold of the ground `APPID_SESSION_*` flag vocabulary
// (network_inspectors/appid/appid_session_api.h:43-90, all `1ULL << n`).
// u64 constants keep the ground's exact bit positions.
// ---------------------------------------------------------------------------

/// `APPID_SESSION_RESPONDER_MONITORED` (1ULL << 0) (h:43).
pub const APPID_SESSION_RESPONDER_MONITORED: u64 = 1 << 0;
/// `APPID_SESSION_INITIATOR_MONITORED` (1ULL << 1) (h:44).
pub const APPID_SESSION_INITIATOR_MONITORED: u64 = 1 << 1;
/// `APPID_SESSION_SPECIAL_MONITORED` (1ULL << 2) (h:45).
pub const APPID_SESSION_SPECIAL_MONITORED: u64 = 1 << 2;
/// `APPID_SESSION_FUTURE_FLOW` (1ULL << 3) (h:46).
pub const APPID_SESSION_FUTURE_FLOW: u64 = 1 << 3;
/// `APPID_SESSION_EXPECTED_EVALUATE` (1ULL << 4) (h:47).
pub const APPID_SESSION_EXPECTED_EVALUATE: u64 = 1 << 4;
/// `APPID_SESSION_DISCOVER_USER` (1ULL << 5) (h:48).
pub const APPID_SESSION_DISCOVER_USER: u64 = 1 << 5;
/// `APPID_SESSION_HAS_DHCP_FP` (1ULL << 6) (h:49).
pub const APPID_SESSION_HAS_DHCP_FP: u64 = 1 << 6;
/// `APPID_SESSION_HAS_DHCP_INFO` (1ULL << 7) (h:50).
pub const APPID_SESSION_HAS_DHCP_INFO: u64 = 1 << 7;
/// `APPID_SESSION_HAS_SMB_INFO` (1ULL << 8) (h:51).
pub const APPID_SESSION_HAS_SMB_INFO: u64 = 1 << 8;
/// `APPID_SESSION_MID` (1ULL << 9) (h:52).
pub const APPID_SESSION_MID: u64 = 1 << 9;
/// `APPID_SESSION_OOO` (1ULL << 10) (h:53).
pub const APPID_SESSION_OOO: u64 = 1 << 10;
/// `APPID_SESSION_SYN_RST` (1ULL << 11) (h:54).
pub const APPID_SESSION_SYN_RST: u64 = 1 << 11;
/// `APPID_SESSION_UDP_REVERSED` (1ULL << 12) (h:56).
pub const APPID_SESSION_UDP_REVERSED: u64 = 1 << 12;
/// `APPID_SESSION_HTTP_SESSION` (1ULL << 13) (h:57).
pub const APPID_SESSION_HTTP_SESSION: u64 = 1 << 13;
/// `APPID_SESSION_SERVICE_DETECTED` (1ULL << 14) (h:59).
pub const APPID_SESSION_SERVICE_DETECTED: u64 = 1 << 14;
/// `APPID_SESSION_CLIENT_DETECTED` (1ULL << 15) (h:61).
pub const APPID_SESSION_CLIENT_DETECTED: u64 = 1 << 15;
/// `APPID_SESSION_NOT_A_SERVICE` (1ULL << 16) (h:63).
pub const APPID_SESSION_NOT_A_SERVICE: u64 = 1 << 16;
/// `APPID_SESSION_DECRYPTED` (1ULL << 17) (h:64).
pub const APPID_SESSION_DECRYPTED: u64 = 1 << 17;
/// `APPID_SESSION_WAIT_FOR_EXTERNAL` (1ULL << 18) (h:65).
pub const APPID_SESSION_WAIT_FOR_EXTERNAL: u64 = 1 << 18;
/// `APPID_SESSION_CONTINUE` (1ULL << 19) (h:67).
pub const APPID_SESSION_CONTINUE: u64 = 1 << 19;
/// `APPID_SESSION_IGNORE_HOST` (1ULL << 20) (h:69).
pub const APPID_SESSION_IGNORE_HOST: u64 = 1 << 20;
/// `APPID_SESSION_INCOMPATIBLE` (1ULL << 21) (h:71).
pub const APPID_SESSION_INCOMPATIBLE: u64 = 1 << 21;
/// `APPID_SESSION_CLIENT_GETS_SERVER_PACKETS` (1ULL << 22) (h:73).
pub const APPID_SESSION_CLIENT_GETS_SERVER_PACKETS: u64 = 1 << 22;
/// `APPID_SESSION_DISCOVER_APP` (1ULL << 23) (h:74).
pub const APPID_SESSION_DISCOVER_APP: u64 = 1 << 23;
/// `APPID_SESSION_PORT_SERVICE_DONE` (1ULL << 24) (h:75).
pub const APPID_SESSION_PORT_SERVICE_DONE: u64 = 1 << 24;
/// `APPID_SESSION_ADDITIONAL_PACKET` (1ULL << 25) (h:76).
pub const APPID_SESSION_ADDITIONAL_PACKET: u64 = 1 << 25;
/// `APPID_SESSION_RESPONDER_CHECKED` (1ULL << 26) (h:77).
pub const APPID_SESSION_RESPONDER_CHECKED: u64 = 1 << 26;
/// `APPID_SESSION_INITIATOR_CHECKED` (1ULL << 27) (h:78).
pub const APPID_SESSION_INITIATOR_CHECKED: u64 = 1 << 27;
/// `APPID_SESSION_SSL_SESSION` (1ULL << 28) (h:79).
pub const APPID_SESSION_SSL_SESSION: u64 = 1 << 28;
/// `APPID_SESSION_SPDY_SESSION` (1ULL << 29) (h:80).
pub const APPID_SESSION_SPDY_SESSION: u64 = 1 << 29;
/// `APPID_SESSION_ENCRYPTED` (1ULL << 30) (h:81).
pub const APPID_SESSION_ENCRYPTED: u64 = 1 << 30;
/// `APPID_SESSION_APP_REINSPECT` (1ULL << 31) (h:82).
pub const APPID_SESSION_APP_REINSPECT: u64 = 1 << 31;
/// `APPID_SESSION_RESPONSE_CODE_CHECKED` (1ULL << 32) (h:83).
pub const APPID_SESSION_RESPONSE_CODE_CHECKED: u64 = 1 << 32;
/// `APPID_SESSION_REXEC_STDERR` (1ULL << 33) (h:84).
pub const APPID_SESSION_REXEC_STDERR: u64 = 1 << 33;
/// `APPID_SESSION_CHP_INSPECTING` (1ULL << 34) (h:85).
pub const APPID_SESSION_CHP_INSPECTING: u64 = 1 << 34;
/// `APPID_SESSION_STICKY_SERVICE` (1ULL << 35) (h:86).
pub const APPID_SESSION_STICKY_SERVICE: u64 = 1 << 35;
/// `APPID_SESSION_APP_REINSPECT_SSL` (1ULL << 36) (h:87).
pub const APPID_SESSION_APP_REINSPECT_SSL: u64 = 1 << 36;
/// `APPID_SESSION_NO_TPI` (1ULL << 37) (h:88).
pub const APPID_SESSION_NO_TPI: u64 = 1 << 37;
/// `APPID_SESSION_FUTURE_FLOW_IDED` (1ULL << 38) (h:89).
pub const APPID_SESSION_FUTURE_FLOW_IDED: u64 = 1 << 38;
/// `APPID_SESSION_OOO_CHECK_TP` (1ULL << 39) (h:90).
pub const APPID_SESSION_OOO_CHECK_TP: u64 = 1 << 39;
/// `APPID_SESSION_PAYLOAD_SEEN` (1ULL << 40) (h:91).
pub const APPID_SESSION_PAYLOAD_SEEN: u64 = 1 << 40;
/// `APPID_SESSION_HOST_CACHE_MATCHED` (1ULL << 41) (h:92).
pub const APPID_SESSION_HOST_CACHE_MATCHED: u64 = 1 << 41;
/// `APPID_SESSION_DECRYPT_MONITOR` (1ULL << 42) (h:93).
pub const APPID_SESSION_DECRYPT_MONITOR: u64 = 1 << 42;
/// `APPID_SESSION_HTTP_TUNNEL` (1ULL << 43) (h:94).
pub const APPID_SESSION_HTTP_TUNNEL: u64 = 1 << 43;
/// `APPID_SESSION_OPPORTUNISTIC_TLS` (1ULL << 44) (h:95).
pub const APPID_SESSION_OPPORTUNISTIC_TLS: u64 = 1 << 44;
/// `APPID_SESSION_FIRST_PKT_CACHE_MATCHED` (1ULL << 45) (h:96).
pub const APPID_SESSION_FIRST_PKT_CACHE_MATCHED: u64 = 1 << 45;
/// `APPID_SESSION_DO_NOT_DECRYPT` (1ULL << 46) (h:97).
pub const APPID_SESSION_DO_NOT_DECRYPT: u64 = 1 << 46;
/// `APPID_SESSION_INITIATOR_SEEN` (1ULL << 48) (h:98). NOTE: ground skips
/// bit 47 (no define exists for it).
pub const APPID_SESSION_INITIATOR_SEEN: u64 = 1 << 48;
/// `APPID_SESSION_HTTP2_SESSION` (1ULL << 49) (h:99).
pub const APPID_SESSION_HTTP2_SESSION: u64 = 1 << 49;

// Shadow traffic type bits (shadowtraffic_aggregator.h:27-32).
pub const SHADOW_TRAFFIC_TYPE_ENCRYPTED_DNS: u32 = 0x00000001;
pub const SHADOW_TRAFFIC_TYPE_ECH: u32 = 0x00000002;
pub const SHADOW_TRAFFIC_TYPE_EVASIVE_VPN: u32 = 0x00000004;
pub const SHADOW_TRAFFIC_TYPE_MULTIHOP_PROXY: u32 = 0x00000008;
pub const SHADOW_TRAFFIC_TYPE_DOMAIN_FRONTING: u32 = 0x00000010;
pub const SHADOW_TRAFFIC_TYPE_FAKE_TLS: u32 = 0x00000020;
