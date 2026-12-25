//! Port of snort3 src/network_inspectors/appid/appid_session_api.{h,cc}:
//! the read-side API seat over an AppId session's detected app ids.
//! Ground: network_inspectors/appid/appid_session_api.h 257 L / 10517 B /
//! md5 f3913613268b4b87dc97ee42dbc945af
//! Ground: network_inspectors/appid/appid_session_api.cc 612 L / 20341 B /
//! md5 6ec939759933f2c53fb4a5e6e44b6836
//!
//! Stand-in note: the real AppIdHttpSession (appid_http_session.h:72-82) and
//! the AppId app descriptors (appid_app_descriptor.h) are separate seats that
//! are NOT ported yet. This file carries local minimal stand-ins
//! (HttpSessionIds, AppIdDescriptor) that expose only the faces this seat's
//! read-side folds touch (client.get_id(), payload.get_id(), misc_app_id,
//! referred_payload_app_id). They stand in until those units land; the
//! appid_http_session.rs / appid_app_descriptor.rs stubs are NOT edited here.
//!
//! DEFERRED faces (each needs a seat that is not ported yet): see the
//! one-line comments grouped at the bottom of the impl block.

use crate::network_inspectors::appid::application_ids::{AppId, ApplicationIds, AppProtoIdIndex};
use crate::sfip::sf_ip::SfIp;

// ---------------------------------------------------------------------------
// AppId constants (application_ids.h). Values are reused from the
// ApplicationIds enum, never redefined (the AppId seat is application_ids.rs).
// ---------------------------------------------------------------------------

/// `APP_ID_UNKNOWN` (application_ids.h:41) — AppId not yet determined.
pub const APP_ID_UNKNOWN: AppId = ApplicationIds::UNKNOWN as AppId;
/// `APP_ID_NONE` (application_ids.h:42) — AppId not searched / not present.
pub const APP_ID_NONE: AppId = ApplicationIds::NONE as AppId;
/// `APP_ID_HTTP2` (application_ids.h:1004).
pub const APP_ID_HTTP2: AppId = ApplicationIds::HTTP2 as AppId;
/// `APP_ID_HTTP3` (application_ids.h:1019).
pub const APP_ID_HTTP3: AppId = ApplicationIds::HTTP3 as AppId;
/// `APP_ID_QUIC` (application_ids.h:1013).
pub const APP_ID_QUIC: AppId = ApplicationIds::QUIC as AppId;
/// `APP_ID_HTTP_TUNNEL` (application_ids.h:2296).
pub const APP_ID_HTTP_TUNNEL: AppId = ApplicationIds::HTTPTUNNEL as AppId;
/// `APP_ID_HTTPS` (application_ids.h:1122).
pub const APP_ID_HTTPS: AppId = ApplicationIds::HTTPS as AppId;
/// `APP_ID_FTPS` (application_ids.h:168).
pub const APP_ID_FTPS: AppId = ApplicationIds::FTPS as AppId;
/// `APP_ID_IMAPS` (application_ids.h:1114).
pub const APP_ID_IMAPS: AppId = ApplicationIds::IMAPS as AppId;
/// `APP_ID_IRCS` (application_ids.h:1118).
pub const APP_ID_IRCS: AppId = ApplicationIds::IRCS as AppId;
/// `APP_ID_SMB_OVER_QUIC` (application_ids.h:1020).
pub const APP_ID_SMB_OVER_QUIC: AppId = ApplicationIds::SMBOVERQUIC as AppId;
/// `APP_ID_DNS_OVER_QUIC` (application_ids.h:1026).
pub const APP_ID_DNS_OVER_QUIC: AppId = ApplicationIds::DNSOVERQUIC as AppId;
/// `APP_ID_CIP` (application_ids.h:1022) — CIP service app id.
pub const APP_ID_CIP: AppId = ApplicationIds::CIP as AppId;

// ---------------------------------------------------------------------------
// Local minimal stand-ins for the unported descriptor / http-session seats.
// ---------------------------------------------------------------------------

/// Minimal stand-in for the ground app descriptors
/// (`ClientAppDescriptor` / `PayloadAppDescriptor` / `ServiceAppDescriptor`,
/// appid_app_descriptor.h). Ground `ApplicationDescriptor::get_id()` is
/// appid_app_descriptor.h:259-262 and the field `AppId my_id = APP_ID_NONE;`
/// is appid_app_descriptor.h:285. Only `get_id()` is folded here; the full
/// descriptor seat (version/user/eve_client faces) lands later. The
/// appid_app_descriptor.rs stub is NOT edited.
#[derive(Clone, Debug, Default)]
pub struct AppIdDescriptor {
    /// ground appid_app_descriptor.h:285 `AppId my_id = APP_ID_NONE;`
    pub my_id: AppId,
    /// ground appid_app_descriptor.h:286 `std::string my_version;` — folded to
    /// Option<String> (ground get_version returns nullptr when empty, cc:268-271).
    pub my_version: Option<String>,
    /// ground appid_app_descriptor.h:409 `uint16_t service_port = 0;` — the
    /// ServiceAppDescriptor member, folded into the flat descriptor seat.
    pub service_port: u16,
    /// ground appid_app_descriptor.h:408 `snort::SfIp service_ip;` — the
    /// ServiceAppDescriptor service IP member.
    pub service_ip: SfIp,
    /// ground appid_app_descriptor.h:410 `int16_t service_group =
    /// DAQ_PKTHDR_UNKNOWN;` — the ServiceAppDescriptor service group member.
    pub service_group: i16,
    /// ground appid_app_descriptor.h:390 `AppId alpn_service_app_id = APP_ID_NONE;`
    pub alpn_service_app_id: AppId,
    /// ground appid_app_descriptor.h:404 `bool deferred = false;`
    pub deferred: bool,
    /// ground appid_app_descriptor.h:402 `AppId port_service_id = APP_ID_NONE;`
    pub port_service_id: AppId,
    /// ground appid_app_descriptor.h:461 `AppId eve_client_app_id = APP_ID_NONE;`
    pub eve_client_app_id: AppId,
    /// ground appid_app_descriptor.h:448-459 `eve_client_app_detect_type`
    pub eve_client_app_detect_type: super::appid_types::ClientAppDetectType,
}

impl AppIdDescriptor {
    /// ground appid_app_descriptor.h:243-256 default-constructs to
    /// `my_id = APP_ID_NONE`.
    pub fn new() -> Self {
        Self {
            my_id: APP_ID_NONE,
            my_version: None,
            service_port: 0,
            service_ip: SfIp::new(),
            service_group: crate::flow::flow_key::DAQ_PKTHDR_UNKNOWN,
            alpn_service_app_id: APP_ID_NONE,
            deferred: false,
            port_service_id: APP_ID_NONE,
            eve_client_app_id: APP_ID_NONE,
            eve_client_app_detect_type: super::appid_types::ClientAppDetectType::ClientAppDetectAppid,
        }
    }

    /// ground appid_app_descriptor.h:259-262 `AppId get_id() const { return my_id; }`
    pub fn get_id(&self) -> AppId {
        self.my_id
    }

    /// ground appid_app_descriptor.cc:21-24 `void set_id(AppId app_id) { my_id = app_id; }`
    pub fn set_id(&mut self, app_id: AppId) {
        self.my_id = app_id;
    }

    /// ground appid_app_descriptor.h:268-271 `const char* get_version() const { return
    /// my_version.empty() ? nullptr : my_version.c_str(); }` — folded to Option<&str>.
    pub fn get_version(&self) -> Option<&str> {
        self.my_version.as_deref()
    }

    /// ground appid_app_descriptor.h:273-277 `void set_version(const char* app_version) { if
    /// (app_version) my_version = app_version; }` — null seat is DOCUMENTED-DEFERRED.
    pub fn set_version(&mut self, app_version: Option<&str>) {
        if let Some(v) = app_version {
            self.my_version = Some(v.to_string());
        }
    }

    /// ground appid_app_descriptor.h:279-282 `void reset_version() { my_version.clear(); }`
    pub fn reset_version(&mut self) {
        self.my_version = None;
    }

    /// ground appid_app_descriptor.h:247-251 `virtual void reset() { my_id = APP_ID_NONE;
    /// my_version.clear(); }`
    pub fn reset(&mut self) {
        self.my_id = APP_ID_NONE;
        self.my_version = None;
        self.service_port = 0;
        self.service_ip = SfIp::new();
        self.service_group = crate::flow::flow_key::DAQ_PKTHDR_UNKNOWN;
        self.alpn_service_app_id = APP_ID_NONE;
        self.deferred = false;
        self.port_service_id = APP_ID_NONE;
        self.eve_client_app_id = APP_ID_NONE;
        self.eve_client_app_detect_type = super::appid_types::ClientAppDetectType::ClientAppDetectAppid;
    }

    /// ground appid_app_descriptor.h:253-256 `virtual void update(AppId id, const char*
    /// app_version) { set_id(id); set_version(app_version); }`
    pub fn update(&mut self, id: AppId, app_version: Option<&str>) {
        self.set_id(id);
        self.set_version(app_version);
    }

    /// ground appid_app_descriptor.h:371-374 `void set_service_port(uint16_t port)`.
    pub fn set_service_port(&mut self, port: u16) {
        self.service_port = port;
    }

    /// ground appid_app_descriptor.h:376-379 `uint16_t get_service_port() const`.
    pub fn get_service_port_desc(&self) -> u16 {
        self.service_port
    }

    /// ground appid_app_descriptor.h:356-359 `void set_service_ip(const snort::SfIp& ip)` —
    /// writes the service_ip field.
    pub fn set_service_ip(&mut self, ip: SfIp) {
        self.service_ip = ip;
    }

    /// ground appid_app_descriptor.h:361-364 `const snort::SfIp& get_service_ip() const` —
    /// returns a reference to the service_ip field.
    pub fn get_service_ip(&self) -> &SfIp {
        &self.service_ip
    }

    /// ground appid_app_descriptor.h:366-369 `bool is_service_ip_set() const` —
    /// returns true when service_ip.is_set().
    pub fn is_service_ip_set(&self) -> bool {
        self.service_ip.is_set()
    }

    /// ground appid_app_descriptor.h:381-384 `void set_service_group(int16_t group)` —
    /// writes the service_group field.
    pub fn set_service_group(&mut self, group: i16) {
        self.service_group = group;
    }

    /// ground appid_app_descriptor.h:386-389 `int16_t get_service_group() const` —
    /// returns the service_group field.
    pub fn get_service_group(&self) -> i16 {
        self.service_group
    }

    /// ground appid_app_descriptor.cc:42-49 `void ServiceAppDescriptor::set_id(AppId app_id,
    /// OdpContext& odp_ctxt)` — the ServiceAppDescriptor overload of `set_id`
    /// (ground h:296 declares it; h:405 `using ApplicationDescriptor::set_id;`
    /// keeps the 1-arg base overload). Rust cannot overload, so the 2-arg leg
    /// rides a distinct name. Body is verbatim: on a change, set the id and
    /// fold `deferred = odp_ctxt.get_app_info_mgr().get_app_info_flags(app_id,
    /// APPINFO_FLAG_DEFER)` (the ground implicit unsigned->bool is `!= 0`).
    pub fn set_id_with_odp_context(&mut self, app_id: AppId, odp_ctxt: &crate::network_inspectors::appid::appid_config::OdpContext) {
        if self.my_id != app_id {
            self.my_id = app_id;
            self.deferred = odp_ctxt
                .get_app_info_mgr()
                .get_app_info_flags(app_id, crate::network_inspectors::appid::app_info_table::AppInfoFlags::DEFER)
                != 0;
        }
    }

    /// ground appid_app_descriptor.h:396-399 `AppId get_alpn_service_app_id() const`.
    pub fn get_alpn_service_app_id(&self) -> AppId {
        self.alpn_service_app_id
    }

    /// ground appid_app_descriptor.h:391-394 `void set_alpn_service_app_id(AppId id)`.
    pub fn set_alpn_service_app_id(&mut self, id: AppId) {
        self.alpn_service_app_id = id;
    }

    /// ground appid_app_descriptor.h:318-321 `bool get_deferred() const`.
    pub fn get_deferred(&self) -> bool {
        self.deferred
    }

    /// ground appid_app_descriptor.h:311-314 `AppId get_port_service_id() const`.
    pub fn get_port_service_id(&self) -> AppId {
        self.port_service_id
    }

    /// ground appid_app_descriptor.h:316 `void set_port_service_id(AppId id)` —
    /// the .cc body (appid_app_descriptor.cc:36-40) also sets port_service_id
    /// from the session; folded here.
    pub fn set_port_service_id(&mut self, id: AppId) {
        self.port_service_id = id;
    }

    /// ground appid_app_descriptor.h:443-446 `AppId get_eve_client_app_id() const`.
    pub fn get_eve_client_app_id(&self) -> AppId {
        self.eve_client_app_id
    }

    /// ground appid_app_descriptor.h:438-441 `void set_eve_client_app_id(AppId id)`.
    pub fn set_eve_client_app_id(&mut self, id: AppId) {
        self.eve_client_app_id = id;
    }

    /// ground appid_app_descriptor.h:448-459 `void set_eve_client_app_detect_type(...)`.
    pub fn set_eve_client_app_detect_type(&mut self, t: super::appid_types::ClientAppDetectType) {
        self.eve_client_app_detect_type = t;
    }

    /// ground appid_app_descriptor.h:460 `ClientAppDetectType get_eve_client_app_detect_type() const`
    /// (inferred from the setter/getter pair).
    pub fn get_eve_client_app_detect_type(&self) -> super::appid_types::ClientAppDetectType {
        self.eve_client_app_detect_type
    }
}

/// Minimal stand-in for the ground `AppIdHttpSession`
/// (appid_http_session.h:72). Ground keeps the per-HTTP-session app ids at
/// appid_http_session.h:80-82 (`client`, `payload`, `referred_payload_app_id`,
/// `misc_app_id`, all defaulting to APP_ID_NONE). This local type stands in
/// for the full seat until the appid_http_session unit lands; the
/// appid_http_session.rs stub is NOT edited here.
#[derive(Clone, Debug)]
pub struct HttpSessionIds {
    /// ground appid_http_session.h:80 `ClientAppDescriptor client;`
    pub client: AppIdDescriptor,
    /// ground appid_http_session.h:81 `PayloadAppDescriptor payload;`
    pub payload: AppIdDescriptor,
    /// ground appid_http_session.h:82 `AppId referred_payload_app_id = APP_ID_NONE;`
    pub referred_payload_app_id: AppId,
    /// ground appid_http_session.h:83 `AppId misc_app_id = APP_ID_NONE;`
    pub misc_app_id: AppId,
    /// ground appid_http_session.h:210 `int64_t httpx_stream_id = -1;` — folded in
    /// (named stream_id here).
    pub stream_id: i64,
}

impl HttpSessionIds {
    /// Default-constructs to the ground field defaults: ids APP_ID_NONE and
    /// stream_id = -1 (ground appid_http_session.h:210, which Default cannot
    /// express — hence the manual impl instead of #[derive(Default)]).
    pub fn new() -> Self {
        Self {
            client: AppIdDescriptor::new(),
            payload: AppIdDescriptor::new(),
            referred_payload_app_id: APP_ID_NONE,
            misc_app_id: APP_ID_NONE,
            stream_id: -1,
        }
    }
}

impl Default for HttpSessionIds {
    fn default() -> Self {
        Self::new()
    }
}

/// Fold of the ground `flags` bitfield struct (h:172-178): four one-bit
/// booleans. Ground defaults them to `{}` (all false).
#[derive(Clone, Copy, Debug, Default)]
pub struct SessionFlags {
    /// h:174 `bool published : 1;`
    pub published: bool,
    /// h:175 `bool stored_in_stash : 1;`
    pub stored_in_stash: bool,
    /// h:176 `bool finished : 1;`
    pub finished: bool,
    /// h:177 `bool user_logged_in : 1;`
    pub user_logged_in: bool,
}

// ---------------------------------------------------------------------------
// AppIdSessionApi (h:109).
// ---------------------------------------------------------------------------

/// Port of the ground `AppIdSessionApi` (h:109), the read-side API over an
/// AppId session's detected application ids.
///
/// Field layout mirrors ground h:169-194. The `asd` member (h:169,
/// `const AppIdSession*`) and the DNS-session members (h:180-181) are NOT
/// folded here — the AppIdSession and DNS-session seats are unported, and the
/// faces that read them are DEFERRED (see the bottom of the impl block).
///
/// Storage fold: ground keeps `application_ids` private and lets the friend
/// `AppIdSession` (h:253) populate it. This port exposes the state fields so
/// the next unit (ips_appid_option) and the parity twin can populate them.
pub struct AppIdSessionApi {
    /// h:170-171 `AppId application_ids[APP_PROTOID_MAX]` — APP_PROTOID_MAX is
    /// 5 (application_ids.h:29-34); every seat defaults to APP_ID_NONE.
    pub application_ids: [AppId; 5],
    /// h:172-178 `flags` bitfield struct.
    pub flags: SessionFlags,
    /// h:179 `std::vector<std::unique_ptr<AppIdHttpSession>> hsessions` —
    /// folded to a Vec of the local HttpSessionIds stand-in.
    pub hsessions: Vec<HttpSessionIds>,
    /// h:182 `snort::SfIp initiator_ip`.
    pub initiator_ip: SfIp,
    /// h:183 `ServiceAppDescriptor service`.
    pub service: AppIdDescriptor,
    /// h:184 `char* tls_host = nullptr;`
    pub tls_host: Option<String>,
    /// h:185 `char* tls_sni = nullptr;`
    pub tls_sni: Option<String>,
    /// h:186 `char* netbios_name = nullptr;`
    pub netbios_name: Option<String>,
    /// h:187 `char* netbios_domain = nullptr;`
    pub netbios_domain: Option<String>,
    /// h:188 `char* session_id = nullptr;`
    pub session_id: Option<String>,
    /// h:193 `ClientAppDescriptor client` (non-HTTP sessions only).
    pub client: AppIdDescriptor,
    /// h:194 `PayloadAppDescriptor payload` (non-HTTP sessions only).
    pub payload: AppIdDescriptor,
    /// Fold of `asd->get_session_flags(...)` (cc:356). Ground reads the flag
    /// bits off the AppIdSession; that seat is unported, so the attribute
    /// bits ride in a local u64 (the APPID_SESSION_* vocabulary, h:42-99)
    /// until the AppIdSession unit lands. Defaults to 0, matching ground's
    /// `if (!asd) return 0;` path (cc:353-354).
    pub session_flags: u64,
    /// Fold of `get_instance_id()` (cc:53; main/thread.h:47). Ground reads a
    /// process-global; folded to a per-session field defaulting to 0.
    pub instance_id: u32,
    /// Fold of the THREAD_LOCAL `appid_flow_data_id` counter (cc:43), used by
    /// get_session_id (cc:49-57). Ground shares one thread-local counter; the
    /// task fold uses a simple per-session counter field.
    pub flow_data_id: u32,
    /// Fold of `service.get_service_ip()` (cc:380;
    /// appid_app_descriptor.h:361). The placeholder descriptor carries only
    /// get_id(), so the service IP rides on the session until the
    /// ServiceAppDescriptor seat lands.
    pub service_ip: SfIp,
    /// Fold of `service.get_service_port()` (cc:385;
    /// appid_app_descriptor.h:376). Same fold as service_ip.
    pub service_port: u16,
}

impl Default for AppIdSessionApi {
    fn default() -> Self {
        Self {
            // h:170-171: every seat APP_ID_NONE.
            application_ids: [APP_ID_NONE; 5],
            flags: SessionFlags::default(),
            hsessions: Vec::new(),
            initiator_ip: SfIp::new(),
            service: AppIdDescriptor::new(),
            tls_host: None,
            tls_sni: None,
            netbios_name: None,
            netbios_domain: None,
            session_id: None,
            client: AppIdDescriptor::new(),
            payload: AppIdDescriptor::new(),
            session_flags: 0,
            instance_id: 0,
            flow_data_id: 0,
            service_ip: SfIp::new(),
            service_port: 0,
        }
    }
}

impl AppIdSessionApi {
    /// Ground ctor (cc:45-47) takes `(const AppIdSession* asd, const SfIp& ip)`.
    /// The AppIdSession seat is unported, so the fold keeps only the initiator
    /// IP; `new()` yields the all-default state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ground ctor fold for AppIdSession's ctor (cc:154
    /// `api(*(new AppIdSessionApi(this, *ip)))`): stores the initiator IP.
    pub fn with_ip(ip: SfIp) -> Self {
        Self {
            initiator_ip: ip,
            ..Self::default()
        }
    }

    /// cc:59-62 `get_service_app_id()` returns
    /// `application_ids[APP_PROTOID_SERVICE]`.
    pub fn get_service_app_id(&self) -> AppId {
        self.application_ids[AppProtoIdIndex::Service as usize]
    }

    /// cc:79-94 `get_misc_app_id(stream_index)`.
    ///
    /// EXACT fold: for HTTP2/HTTP3, an out-of-range non-zero stream index
    /// yields APP_ID_NONE; otherwise the hsession's misc_app_id is read, and
    /// HTTP3 at index 0 with no hsession falls back to
    /// application_ids[MISC]. A non-HTTP2/3 service at index 0 returns
    /// application_ids[MISC]; everything else yields APP_ID_NONE.
    pub fn get_misc_app_id(&self, stream_index: u32) -> AppId {
        let service = self.get_service_app_id();
        if service == APP_ID_HTTP2 || service == APP_ID_HTTP3 {
            if stream_index != 0 && stream_index as usize >= self.hsessions.len() {
                return APP_ID_NONE;
            } else if let Some(hsession) = self.get_hsession(stream_index) {
                return hsession.misc_app_id;
            } else if service == APP_ID_HTTP3 && stream_index == 0 {
                return self.application_ids[AppProtoIdIndex::Misc as usize];
            }
        } else if stream_index == 0 {
            return self.application_ids[AppProtoIdIndex::Misc as usize];
        }
        APP_ID_NONE
    }

    /// cc:102-120 `get_client_app_id(stream_index)`.
    ///
    /// EXACT fold: HTTP2/HTTP3 branches (out-of-range non-zero index yields
    /// APP_ID_NONE; the HTTP2 prefer-eve-client branch, then the hsession's
    /// client.get_id(), then HTTP3 index-0 fallback to application_ids[CLIENT]);
    /// a non-HTTP2/3 service at index 0 returns application_ids[CLIENT];
    /// otherwise APP_ID_NONE.
    pub fn get_client_app_id(&self, stream_index: u32) -> AppId {
        let service = self.get_service_app_id();
        if service == APP_ID_HTTP2 || service == APP_ID_HTTP3 {
            if stream_index != 0 && stream_index as usize >= self.hsessions.len() {
                return APP_ID_NONE;
            } else if service == APP_ID_HTTP2 && self.prefer_eve_client_over_appid_http_client() {
                return self.application_ids[AppProtoIdIndex::Client as usize];
            } else if let Some(hsession) = self.get_hsession(stream_index) {
                return hsession.client.get_id();
            } else if service == APP_ID_HTTP3 && stream_index == 0 {
                return self.application_ids[AppProtoIdIndex::Client as usize];
            }
        } else if stream_index == 0 {
            return self.application_ids[AppProtoIdIndex::Client as usize];
        }
        APP_ID_NONE
    }

    /// cc:122-137 `get_payload_app_id(stream_index)`.
    ///
    /// EXACT fold: same HTTP2/HTTP3 shape as get_misc_app_id but reading the
    /// hsession's payload.get_id() and falling back to
    /// application_ids[PAYLOAD] for HTTP3 index 0 / non-HTTP2/3 index 0.
    pub fn get_payload_app_id(&self, stream_index: u32) -> AppId {
        let service = self.get_service_app_id();
        if service == APP_ID_HTTP2 || service == APP_ID_HTTP3 {
            if stream_index != 0 && stream_index as usize >= self.hsessions.len() {
                return APP_ID_NONE;
            } else if let Some(hsession) = self.get_hsession(stream_index) {
                return hsession.payload.get_id();
            } else if service == APP_ID_HTTP3 && stream_index == 0 {
                return self.application_ids[AppProtoIdIndex::Payload as usize];
            }
        } else if stream_index == 0 {
            return self.application_ids[AppProtoIdIndex::Payload as usize];
        }
        APP_ID_NONE
    }

    /// cc:139-152 `get_referred_app_id(stream_index)`.
    ///
    /// EXACT fold: for HTTP2/HTTP3 an out-of-range non-zero stream index
    /// yields APP_ID_UNKNOWN (cc:144 — NOT APP_ID_NONE, preserved); otherwise
    /// the hsession's referred_payload_app_id. A non-HTTP2/3 service at index
    /// 0 returns application_ids[REFERRED]; otherwise APP_ID_NONE. Note there
    /// is no HTTP3 index-0 fallback here (unlike misc/client/payload).
    pub fn get_referred_app_id(&self, stream_index: u32) -> AppId {
        let service = self.get_service_app_id();
        if service == APP_ID_HTTP2 || service == APP_ID_HTTP3 {
            if stream_index != 0 && stream_index as usize >= self.hsessions.len() {
                return APP_ID_UNKNOWN;
            } else if let Some(hsession) = self.get_hsession(stream_index) {
                return hsession.referred_payload_app_id;
            }
        } else if stream_index == 0 {
            return self.application_ids[AppProtoIdIndex::Referred as usize];
        }
        APP_ID_NONE
    }

    /// cc:529-560 `get_first_stream_app_ids(service, client, payload, misc)`.
    ///
    /// EXACT fold, returned as the (service, client, payload, misc) tuple:
    /// non-HTTP2/3 reads all three off application_ids; HTTP2/HTTP3 with a
    /// first hsession reads client/payload/misc off it (honoring the
    /// prefer-eve-client branch); HTTP3 with no first hsession falls back to
    /// application_ids; any other HTTP2/HTTP3 case yields APP_ID_NONE for the
    /// three.
    pub fn get_first_stream_app_ids(&self) -> (AppId, AppId, AppId, AppId) {
        let service = self.application_ids[AppProtoIdIndex::Service as usize];
        if service != APP_ID_HTTP2 && service != APP_ID_HTTP3 {
            (
                service,
                self.application_ids[AppProtoIdIndex::Client as usize],
                self.application_ids[AppProtoIdIndex::Payload as usize],
                self.application_ids[AppProtoIdIndex::Misc as usize],
            )
        } else if let Some(hsession) = self.get_hsession(0) {
            let client = if service == APP_ID_HTTP2
                && self.prefer_eve_client_over_appid_http_client()
            {
                self.application_ids[AppProtoIdIndex::Client as usize]
            } else {
                hsession.client.get_id()
            };
            (service, client, hsession.payload.get_id(), hsession.misc_app_id)
        } else if service == APP_ID_HTTP3 {
            (
                service,
                self.application_ids[AppProtoIdIndex::Client as usize],
                self.application_ids[AppProtoIdIndex::Payload as usize],
                self.application_ids[AppProtoIdIndex::Misc as usize],
            )
        } else {
            (service, APP_ID_NONE, APP_ID_NONE, APP_ID_NONE)
        }
    }

    /// h:160-162 `void delete_all_http_sessions() { hsessions.clear(); }`
    pub fn delete_all_http_sessions(&mut self) {
        self.hsessions.clear();
    }

    /// h:152-155 `get_hsessions_size()` returns `hsessions.size()`.
    pub fn get_hsessions_size(&self) -> u32 {
        self.hsessions.len() as u32
    }

    /// cc:240-251 `is_service_over_quic()` — true when the service id is
    /// HTTP3, QUIC, SMB over QUIC or DNS over QUIC.
    pub fn is_service_over_quic(&self) -> bool {
        match self.get_service_app_id() {
            APP_ID_HTTP3 | APP_ID_QUIC | APP_ID_SMB_OVER_QUIC | APP_ID_DNS_OVER_QUIC => true,
            _ => false,
        }
    }

    /// cc:49-57 `get_session_id()` — lazily builds
    /// `"<instance_id>.<++appid_flow_data_id>"` and caches it. Ground uses the
    /// process-global get_instance_id() (main/thread.h:47) and a THREAD_LOCAL
    /// counter (cc:43); the fold keeps both as per-session fields.
    pub fn get_session_id(&mut self) -> String {
        if self.session_id.is_none() {
            self.flow_data_id = self.flow_data_id.wrapping_add(1);
            let tmp = format!("{}.{}", self.instance_id, self.flow_data_id);
            self.session_id = Some(tmp);
        }
        self.session_id.clone().unwrap_or_default()
    }

    /// h:163 `get_tls_sni()` returns the tls_sni member (nullptr when unset).
    pub fn get_tls_sni(&self) -> Option<&str> {
        self.tls_sni.as_deref()
    }

    /// cc:359-362 `get_tls_host()` returns the tls_host member.
    pub fn get_tls_host(&self) -> Option<&str> {
        self.tls_host.as_deref()
    }

    /// cc:425-428 `get_netbios_name()` returns the netbios_name member.
    pub fn get_netbios_name(&self) -> Option<&str> {
        self.netbios_name.as_deref()
    }

    /// cc:430-433 `get_netbios_domain()` returns the netbios_domain member.
    pub fn get_netbios_domain(&self) -> Option<&str> {
        self.netbios_domain.as_deref()
    }

    /// cc:373-376 `get_initiator_ip()` returns `&initiator_ip`.
    pub fn get_initiator_ip(&self) -> &SfIp {
        &self.initiator_ip
    }

    /// cc:378-381 `get_service_ip()` returns the service IP (folded to the
    /// session's service_ip field; see the field comment).
    pub fn get_service_ip(&self) -> &SfIp {
        &self.service_ip
    }

    /// cc:383-386 `get_service_port()` returns the service port (folded to the
    /// session's service_port field; see the field comment).
    pub fn get_service_port(&self) -> u16 {
        self.service_port
    }

    /// cc:351-357 `get_appid_session_attribute(flag_mask)`.
    ///
    /// Ground returns 0 when `asd` is null, else `asd->get_session_flags(mask)`.
    /// The AppIdSession seat is unported, so the fold masks the local
    /// session_flags u64 (the APPID_SESSION_* vocabulary, h:42-99). Defaults
    /// to 0, matching ground's null-asd path.
    pub fn get_appid_session_attribute(&self, mask: u64) -> u64 {
        self.session_flags & mask
    }

    /// cc:606-612 `get_hsession(stream_index)` — ground returns the hsession
    /// pointer when in range, else nullptr. Folded to Option<&HttpSessionIds>
    /// (Vec::get yields None out of range). Private, mirroring ground h:208.
    fn get_hsession(&self, stream_index: u32) -> Option<&HttpSessionIds> {
        self.hsessions.get(stream_index as usize)
    }

    /// cc:96-100 `prefer_eve_client_over_appid_http_client()`.
    ///
    /// DEFERRED to the OdpContext unit: ground reads
    /// `client.get_eve_client_app_id()` and `pkt_thread_odp_ctxt->eve_http_client`;
    /// both seats are unported, so the fold is false until they land.
    fn prefer_eve_client_over_appid_http_client(&self) -> bool {
        false
    }

    // DEFERRED to the AppIdSession/OdpContext unit: is_appid_inspecting_session (cc:253-313 — reaches deep into AppIdSession + OdpContext).
    // DEFERRED to the AppIdSession/OdpContext unit: is_http_inspection_done (cc:414-423 — reads asd session flags / tp state).
    // DEFERRED to the AppIdSession/OdpContext unit: get_dns_session (cc:388-412 — needs the DNS-session seat + flow stream_intf).
    // DEFERRED to the AppIdSession/OdpContext unit: get_tls_version (cc:364-371 — needs asd->tsession).
    // DEFERRED to the AppIdSession/OdpContext unit: get_client_info (cc:326-349 — needs client version/eve faces).
    // DEFERRED to the AppIdSession/OdpContext unit: get_user_info (cc:72-77 — needs client username/user_id faces).
    // DEFERRED to the AppIdSession/OdpContext unit: get_service_info (cc:64-70 — needs service vendor/version/subtypes).
    // DEFERRED to the AppIdSession/OdpContext unit: get_app_id (ref overload, cc:154-181 — needs AppidChangeBits + Flow).
    // DEFERRED to the AppIdSession/OdpContext unit: get_app_id (ptr overload, cc:183-238 — needs AppidChangeBits + Flow).
    /// Ground appid_session_api.cc:514-525 `set_application_ids_service(AppId service_id, AppidChangeBits&, Flow&)`.
    ///
    /// Wall note: `AppIdPegCounts::inc_service_count` is DOCUMENTED-DEFERRED
    /// (peg counts stub); `target_flow.ha_state` is DOCUMENTED-DEFERRED (Flow
    /// has no ha_state seat in the port).
    pub fn set_application_ids_service(&mut self, service_id: AppId, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        if self.application_ids[AppProtoIdIndex::Service as usize] != service_id {
            self.application_ids[AppProtoIdIndex::Service as usize] = service_id;
            change_bits[crate::pub_sub::appid_events::AppidChangeBit::APPID_SERVICE_BIT as usize] = true;
        }
    }

    /// Ground appid_session_api.cc:487-496 `set_ss_application_ids_payload(AppId payload_id, AppidChangeBits&, Flow&)`.
    pub fn set_ss_application_ids_payload(&mut self, payload_id: AppId, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        if self.application_ids[AppProtoIdIndex::Payload as usize] != payload_id {
            self.application_ids[AppProtoIdIndex::Payload as usize] = payload_id;
            change_bits[crate::pub_sub::appid_events::AppidChangeBit::APPID_PAYLOAD_BIT as usize] = true;
        }
    }

    /// Ground appid_session_api.cc:498-512 `set_ss_application_ids(AppId client_id, AppId payload_id, AppidChangeBits&, Flow&)`.
    pub fn set_ss_application_ids_client_payload(&mut self, client_id: AppId, payload_id: AppId, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        if self.application_ids[AppProtoIdIndex::Client as usize] != client_id {
            self.application_ids[AppProtoIdIndex::Client as usize] = client_id;
            change_bits[crate::pub_sub::appid_events::AppidChangeBit::APPID_CLIENT_BIT as usize] = true;
        }
        self.set_ss_application_ids_payload(payload_id, change_bits);
    }

    /// Ground appid_session_api.cc:464-485 `set_ss_application_ids(AppId service_id, AppId client_id, AppId payload_id, AppId misc_id, AppId referred_id, AppidChangeBits&, Flow&)`.
    pub fn set_ss_application_ids(&mut self, service_id: AppId, client_id: AppId, payload_id: AppId, misc_id: AppId, referred_id: AppId, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        self.set_application_ids_service(service_id, change_bits);
        self.set_ss_application_ids_client_payload(client_id, payload_id, change_bits);

        if self.application_ids[AppProtoIdIndex::Misc as usize] != misc_id {
            self.application_ids[AppProtoIdIndex::Misc as usize] = misc_id;
            change_bits[crate::pub_sub::appid_events::AppidChangeBit::APPID_MISC_BIT as usize] = true;
        }
        if self.application_ids[AppProtoIdIndex::Referred as usize] != referred_id {
            self.application_ids[AppProtoIdIndex::Referred as usize] = referred_id;
            change_bits[crate::pub_sub::appid_events::AppidChangeBit::APPID_REFERRED_BIT as usize] = true;
        }
    }
    // DEFERRED to the AppIdSession/OdpContext unit: delete_session_data (h:210-228 — frees the dns/http/session seats).
}