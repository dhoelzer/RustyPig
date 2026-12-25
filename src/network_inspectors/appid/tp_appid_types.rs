// tp_appid_types helpers - ported from network_inspectors/appid/tp_appid_types.h

// Ground tp_appid_types.h:28 `#define MAX_ATTR_LEN 2048`.
/// Ground h:28 `MAX_ATTR_LEN 2048`.
pub const MAX_ATTR_LEN: usize = 2048;

// Ground tp_appid_types.h:32-39 `enum TPFlags`.
/// Ground h:34 `TP_SESSION_FLAG_DPI = 0x00000001`.
pub const TP_SESSION_FLAG_DPI: u32 = 0x00000001;
/// Ground h:35 `TP_SESSION_FLAG_MUTABLE = 0x00000002`.
pub const TP_SESSION_FLAG_MUTABLE: u32 = 0x00000002;
/// Ground h:36 `TP_SESSION_FLAG_FUTUREFLOW = 0x00000004`.
pub const TP_SESSION_FLAG_FUTUREFLOW: u32 = 0x00000004;
/// Ground h:37 `TP_SESSION_FLAG_ATTRIBUTE = 0x00000008`.
pub const TP_SESSION_FLAG_ATTRIBUTE: u32 = 0x00000008;
/// Ground h:38 `TP_SESSION_FLAG_TUNNELING = 0x00000010`.
pub const TP_SESSION_FLAG_TUNNELING: u32 = 0x00000010;

// Ground tp_appid_types.h:41-49 `enum TPState`.
/// Ground h:43 `TP_STATE_INIT = 0`.
pub const TP_STATE_INIT: u8 = 0;
/// Ground h:44 `TP_STATE_TERMINATED = 1`.
pub const TP_STATE_TERMINATED: u8 = 1;
/// Ground h:45 `TP_STATE_INSPECTING = 2`.
pub const TP_STATE_INSPECTING: u8 = 2;
/// Ground h:46 `TP_STATE_MONITORING = 3`.
pub const TP_STATE_MONITORING: u8 = 3;
/// Ground h:47 `TP_STATE_CLASSIFIED = 4`.
pub const TP_STATE_CLASSIFIED: u8 = 4;
/// Ground h:48 `TP_STATE_HA = 21`.
pub const TP_STATE_HA: u8 = 21;

// Ground tp_appid_types.h:51-58 `enum TPSessionAttr`.
/// Ground h:53 `TP_ATTR_CONTINUE_MONITORING = (1 << 0)`.
pub const TP_ATTR_CONTINUE_MONITORING: u32 = 1 << 0;
/// Ground h:54 `TP_ATTR_COPY_RESPONSE_CONTENT = (1 << 1)`.
pub const TP_ATTR_COPY_RESPONSE_CONTENT: u32 = 1 << 1;
/// Ground h:55 `TP_ATTR_COPY_RESPONSE_LOCATION = (1 << 2)`.
pub const TP_ATTR_COPY_RESPONSE_LOCATION: u32 = 1 << 2;
/// Ground h:56 `TP_ATTR_COPY_RESPONSE_BODY = (1 << 3)`.
pub const TP_ATTR_COPY_RESPONSE_BODY: u32 = 1 << 3;
/// Ground h:57 `TP_ATTR_UNAME_KNOWN = (1 << 4)`.
pub const TP_ATTR_UNAME_KNOWN: u32 = 1 << 4;

// Ground tp_appid_types.h:60-76 `static void set_attr(...)` — DOCUMENTED-DEFERRED (needs raw string* seat).
// Ground tp_appid_types.h:77+ `#define TPAD_GET(...)` — DOCUMENTED-DEFERRED (macro).
// Ground tp_appid_types.h:80+ `class ThirdPartyAppIdSession` — DOCUMENTED-DEFERRED (needs Flow, AppIdSession).

/// Stub struct kept for mod.rs compatibility.
pub struct TpAppIdTypes;

impl TpAppIdTypes {
    pub fn new() -> Self { Self }
}

