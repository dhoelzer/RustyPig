#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// client_detector — ported from network_inspectors/appid/client_plugins/client_detector.h (38 L / 1417 B, md5 ef2bc388e7dec5e62093fcc8e583ce2f)
//                               + network_inspectors/appid/client_plugins/client_detector.cc (65 L / 2213 B, md5 6a617a1e6a809ca2912ca3327b14e7f6)
//
// FACES LANDED (row 919):
//   GENERIC_APP_OFFSET constant (h :25 — 2000000000)
//   ClientDetector struct — the AppID client detector
//     base: AppIdDetector (not yet ported — folded)
//     flow_data_index: u32 (cc :33 — client_module_index++ | APPID_SESSION_DATA_CLIENT_MODSTATE_BIT)
//     client: bool (cc :34 — true)
//   impl ClientDetector:
//     new() -> Self  (cc :32-:35 the ctor)
//     register_appid(&mut self, app_id, extracts_info, odp_ctxt)  (h :31 override; cc :37-:58)
//
// DEVIATIONS (row 919):
//   - AppIdDetector base (h :27) folded — the C class inherits AppIdDetector which is not yet ported;
//     the Rust struct carries the ctor fields (flow_data_index, client) directly.
//   - OdpContext& (h :31) folded to *mut c_void — the ODP context is not yet ported;
//     the C face calls odp_ctxt.get_app_info_mgr().get_app_info_entry(appId) which is stubs.
//   - AppInfoTableEntry* (cc :39) folded to *mut c_void — the app info table entry is not yet ported.
//   - APPINFO_FLAG_CLIENT_ADDITIONAL / APPINFO_FLAG_CLIENT_USER (cc :50) folded to u32 constants.
//   - The C ctor (cc :32-:35) uses THREAD_LOCAL client_module_index; the Rust face uses a
//     thread_local static to mirror the semantics.
//   - register_appid (cc :37-:58) creates a ParseWarning if no entry exists; the Rust face
//     is a no-op placeholder (the warning infrastructure is stubs).

/// h :25 `#define GENERIC_APP_OFFSET 2000000000`
pub const GENERIC_APP_OFFSET: u32 = 2000000000;

/// cc :31 `static THREAD_LOCAL unsigned client_module_index = 0;`
thread_local! {
    static CLIENT_MODULE_INDEX: std::cell::Cell<u32> = std::cell::Cell::new(0);
}

/// cc :50 `APPINFO_FLAG_CLIENT_ADDITIONAL` — folded to u32 constant
const APPINFO_FLAG_CLIENT_ADDITIONAL: u32 = 0x01;

/// cc :50 `APPINFO_FLAG_CLIENT_USER` — folded to u32 constant
const APPINFO_FLAG_CLIENT_USER: u32 = 0x02;

/// h :27-:33 — the AppID client detector
pub struct ClientDetector {
    /// cc :33 `flow_data_index = client_module_index++ | APPID_SESSION_DATA_CLIENT_MODSTATE_BIT;`
    pub flow_data_index: u32,
    /// cc :34 `client = true;`
    pub client: bool,
}

impl ClientDetector {
    /// cc :32-:35 `ClientDetector::ClientDetector() { ... }`
    pub fn new() -> Self {
        // cc :33 `flow_data_index = client_module_index++ | APPID_SESSION_DATA_CLIENT_MODSTATE_BIT;`
        // APPID_SESSION_DATA_CLIENT_MODSTATE_BIT is folded to 0 (not yet ported)
        let flow_data_index = CLIENT_MODULE_INDEX.with(|idx| {
            let val = idx.get();
            idx.set(val + 1);
            val | 0 // APPID_SESSION_DATA_CLIENT_MODSTATE_BIT folded to 0
        });

        ClientDetector {
            flow_data_index,
            client: true, // cc :34
        }
    }

    /// h :31 `void register_appid(AppId, unsigned extractsInfo, OdpContext& odp_ctxt) override;`
    /// cc :37-:58 — the register_appid implementation
    /// The C face:
    ///   1. Gets AppInfoTableEntry from odp_ctxt.get_app_info_mgr().get_app_info_entry(appId)
    ///   2. If no entry, creates ParseWarning (if configured)
    ///   3. Masks extractsInfo with APPINFO_FLAG_CLIENT_ADDITIONAL | APPINFO_FLAG_CLIENT_USER
    ///   4. Sets pEntry->client_detector = this and pEntry->flags |= extractsInfo
    /// The Rust face is a no-op placeholder (the app info table and ODP context are stubs).
    pub fn register_appid(&mut self, _app_id: i32, _extracts_info: u32, _odp_ctxt: *mut std::os::raw::c_void) {
        // cc :39-:58 — stub, no-op
        // The C face creates warnings and sets flags; the Rust face is a placeholder.
    }
}