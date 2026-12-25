// appid_http_session.rs — port of ground appid_http_session.h (216L) + .cc (940L).
//
// Ported: data fields + simple getters/setters.
// Wall notes: process_http_packet, update_url, check_domain_fronting, set_tun_dest,
// reset_ptype_scan_counts, clear_all_fields, set_client, set_payload,
// set_referred_payload all need HttpPatternMatchers/ChpMatchDescriptor — DOCUMENTED-DEFERRED.

use crate::network_inspectors::appid::application_ids::AppId;
use crate::network_inspectors::appid::appid_session_api::{AppIdDescriptor, HttpSessionIds};
use crate::network_inspectors::appid::appid_types::{AppIdSessionDirection, HttpFieldIds};

/// Ground appid_http_session.h:68-73 `struct TunnelDest`.
/// Wall: ip.clear() + ip.set(string_srcip) needs SfIp::set(const char*) — DOCUMENTED-DEFERRED.
#[derive(Clone, Debug, Default)]
pub struct TunnelDest {
    /// Ground h:69 `snort::SfIp ip;`.
    pub ip: crate::sfip::sf_ip::SfIp,
    /// Ground h:70 `uint16_t port = 0;`.
    pub port: u16,
}

/// Ground appid_http_session.h:75 `class AppIdHttpSession`.
///
/// The port composes HttpSessionIds (client/payload/referred/misc/stream_id)
/// rather than inheriting ClientAppDescriptor/PayloadAppDescriptor — the port
/// folds both into AppIdDescriptor (ground appid_app_descriptor.h:413/465).
pub struct AppIdHttpSession {
    /// Ground h:208 `HttpSessionIds` base — client/payload/referred/misc/stream_id.
    pub ids: HttpSessionIds,
    /// Ground h:179 `uint16_t scan_flags = 0;`.
    pub scan_flags: u16,
    /// Ground h:192 `const std::string* meta_data[NUM_METADATA_FIELDS] = { };` — DOCUMENTED-DEFERRED (needs String* array).
    /// Ground h:194 `bool is_webdav = false;`.
    pub is_webdav: bool,
    /// Ground h:195 `bool chp_finished = false;`.
    pub chp_finished: bool,
    /// Ground h:196 `AppId chp_candidate = APP_ID_NONE;`.
    pub chp_candidate: AppId,
    /// Ground h:197 `AppId chp_alt_candidate = APP_ID_NONE;`.
    pub chp_alt_candidate: AppId,
    /// Ground h:198 `bool chp_hold_flow = false;`.
    pub chp_hold_flow: bool,
    /// Ground h:200 `unsigned app_type_flags = 0;`.
    pub app_type_flags: u32,
    /// Ground h:202 `bool skip_simple_detect = false;`.
    pub skip_simple_detect: bool,
    /// Ground h:204 `int ptype_req_counts[NUM_HTTP_FIELDS] = { };` — NUM_HTTP_FIELDS=9.
    pub ptype_req_counts: [i32; 9],
    /// Ground h:205 `int ptype_scan_counts[NUM_HTTP_FIELDS] = { };`.
    pub ptype_scan_counts: [i32; 9],
    /// Ground h:206 `const TunnelDest* tun_dest = nullptr;` — DOCUMENTED-DEFERRED (raw pointer).
    pub tun_dest: Option<TunnelDest>,
    /// Ground h:210 `int64_t httpx_stream_id = -1;` — folded into ids.stream_id.
    /// (not duplicated here; use ids.stream_id)
    /// Ground h:211 `bool is_payload_processed = false;`.
    pub is_payload_processed: bool,
    /// Ground h:212 `bool rcvd_full_req_body = false;`.
    pub rcvd_full_req_body: bool,
    /// Ground h:213 `bool is_tunnel = false;`.
    pub is_tunnel: bool,
}

impl AppIdHttpSession {
    /// Ground cc:39-41 `AppIdHttpSession(AppIdSession& asd, int64_t stream_id)`.
    /// The asd reference is DOCUMENTED-DEFERRED (no port AppIdSession back-ref).
    pub fn new(stream_id: i64) -> Self {
        Self {
            ids: HttpSessionIds {
                client: AppIdDescriptor::default(),
                payload: AppIdDescriptor::default(),
                referred_payload_app_id: 0,
                misc_app_id: 0,
                stream_id,
            },
            scan_flags: 0,
            is_webdav: false,
            chp_finished: false,
            chp_candidate: 0,
            chp_alt_candidate: 0,
            chp_hold_flow: false,
            app_type_flags: 0,
            skip_simple_detect: false,
            ptype_req_counts: [0; 9],
            ptype_scan_counts: [0; 9],
            tun_dest: None,
            is_payload_processed: false,
            rcvd_full_req_body: false,
            is_tunnel: false,
        }
    }

    /// Ground h:100 `void set_is_webdav(bool webdav)`.
    pub fn set_is_webdav(&mut self, webdav: bool) {
        self.is_webdav = webdav;
    }

    /// Ground h:103 `AppId get_chp_candidate() const`.
    pub fn get_chp_candidate(&self) -> AppId {
        self.chp_candidate
    }

    /// Ground h:106 `bool is_chp_finished() const`.
    pub fn is_chp_finished(&self) -> bool {
        self.chp_finished
    }

    /// Ground h:109 `bool is_chp_hold_flow() const`.
    pub fn is_chp_hold_flow(&self) -> bool {
        self.chp_hold_flow
    }

    /// Ground h:112 `void set_chp_hold_flow(bool chpHoldFlow = false)`.
    pub fn set_chp_hold_flow(&mut self, chp_hold_flow: bool) {
        self.chp_hold_flow = chp_hold_flow;
    }

    /// Ground h:118 `AppId get_chp_alt_candidate() const`.
    pub fn get_chp_alt_candidate(&self) -> AppId {
        self.chp_alt_candidate
    }

    /// Ground h:122 `void set_chp_alt_candidate(AppId chpAltCandidate = APP_ID_NONE)`.
    pub fn set_chp_alt_candidate(&mut self, chp_alt_candidate: AppId) {
        self.chp_alt_candidate = chp_alt_candidate;
    }

    /// Ground h:128 `bool is_skip_simple_detect() const`.
    pub fn is_skip_simple_detect(&self) -> bool {
        self.skip_simple_detect
    }

    /// Ground h:132 `void set_skip_simple_detect(bool skipSimpleDetect = false)`.
    pub fn set_skip_simple_detect(&mut self, skip_simple_detect: bool) {
        self.skip_simple_detect = skip_simple_detect;
    }

    /// Ground h:137 `void set_chp_finished(bool chpFinished = false)`.
    pub fn set_chp_finished(&mut self, chp_finished: bool) {
        self.chp_finished = chp_finished;
    }

    /// Ground h:143 `const TunnelDest* get_tun_dest() const`.
    pub fn get_tun_dest(&self) -> Option<&TunnelDest> {
        self.tun_dest.as_ref()
    }

    /// Ground h:151 `int get_ptype_scan_count(enum HttpFieldIds type) const`.
    pub fn get_ptype_scan_count(&self, field: HttpFieldIds) -> i32 {
        self.ptype_scan_counts[field as usize]
    }

    /// Ground h:212 `void set_rcvd_full_req_body(bool req_full_body)`.
    pub fn set_rcvd_full_req_body(&mut self, req_full_body: bool) {
        self.rcvd_full_req_body = req_full_body;
    }

    /// Ground h:216 `bool get_rcvd_full_req_body()`.
    pub fn get_rcvd_full_req_body(&self) -> bool {
        self.rcvd_full_req_body
    }

    /// Ground h:220 `void set_tunnel(bool tunnel)`.
    pub fn set_tunnel(&mut self, tunnel: bool) {
        self.is_tunnel = tunnel;
    }

    /// Ground h:224 `bool get_tunnel()`.
    pub fn get_tunnel(&self) -> bool {
        self.is_tunnel
    }

    /// Ground h:155 `void clear_all_fields();` — DOCUMENTED-DEFERRED (needs HttpPatternMatchers).
    /// Ground cc:777-803 clear_all_fields body resets client/payload/referred/misc + meta_data + ptype counts.
    /// Port folds the ptype count reset leg only.
    pub fn clear_all_fields_counts(&mut self) {
        self.ptype_req_counts = [0; 9];
        self.ptype_scan_counts = [0; 9];
    }
}
