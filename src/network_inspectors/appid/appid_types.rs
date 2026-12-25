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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ClientAppDetectType {
    /// `CLIENT_APP_DETECT_APPID = 0` (h:68).
    ClientAppDetectAppid = 0,
    /// `CLIENT_APP_DETECT_TLS_FP` (h:69) = 1.
    ClientAppDetectTlsFp = 1,
}
