//! Port of the ground AppIdSession seat (appid_session.h:307-390 member
//! layout + cc:140-162 ctor). Ground: network_inspectors/appid/appid_session.h
//! and appid_session.cc.
//!
//! Fold notes (walls are documented at each seat):
//! * Ground `class AppIdSession : public snort::FlowData` (h:307). The port
//!   COMPOSES a `base: FlowData` seat (house precedent: extractor_rate_filter
//!   composes FlowData; no inheritance substrate exists). Ground ctor
//!   `FlowData(inspector_id)` (cc:148) folds to `FlowData::new(id)` where the
//!   id is a thread-local seat from `create_flow_data_id()` (the ONE-home
//!   census at survivor_flow_data.rs:143) — ground's `static unsigned
//!   inspector_id` (h:411) initialised by `init()` (h:414).
//! * `inspector` (h:331, `AppIdInspector&`) — WALL: the port's AppIdInspector
//!   is an API-record carrier (appid_inspector.rs), not a live inspector
//!   object. The reference seat is DEFERRED; the ctor body's
//!   `inspector.add_ref()` (cc:161) has no port face.
//! * `config` (h:333, `AppIdConfig&`) — WALL: ground takes it from
//!   `inspector.get_ctxt().config` (cc:150); with the inspector seat deferred,
//!   the config rides as an owned default until a later unit wires the real
//!   path. Ground ctor cc:150 `config(inspector.get_ctxt().config)`.
//! * `flow` (h:334, `snort::Flow*`) — ground sets it post-construction via
//!   `set_flow`; folded to a raw pointer seat, default null.
//! * `flow_data` map (h:339) — folded to a HashMap seat; the add/get/free
//!   bodies ride C3+ units.
//! * `service_detector` / `service_candidates` (h:344-345) — WALL: the
//!   ServiceDetector trait face is unported. Deferred seats.
//! * `client_detector` / `client_candidates` (h:361-362) — WALL: same.
//! * `tsession` (h:364, TlsSession*) / `tpsession` (h:367,
//!   ThirdPartyAppIdSession*) — WALL: both classes unported. Raw pointer
//!   seats, default null.
//! * `length_sequence` (h:388) — ported via LengthKey (C0).
//! * `misc_app_id` / `expected_external_app_id` (h:346/358) — AppId
//!   members, default APP_ID_NONE (application_ids.rs:25).
//! * ctor body cc:160-161: `inspector.add_ref()` WALLS (inspector seat
//!   deferred); `appid_stats.total_sessions++` WALLS (appid_stats.rs is an
//!   11-L stub). Both are DOCUMENTED-DEFERRED seats below.

use std::collections::HashMap;

use crate::framework::codec::ip_protocol::IpProtocol;
use crate::framework::codec::ip_protocol::PROTO_NOT_SET;
use crate::framework::survivor_flow_data::create_flow_data_id;
use crate::network_inspectors::appid::appid_config::{AppIdConfig, OdpContext};
use crate::network_inspectors::appid::appid_flow_data::AppIdFlowData;
use crate::network_inspectors::appid::appid_session_api::{AppIdSessionApi, HttpSessionIds, APP_ID_HTTP2, APP_ID_HTTP3, APP_ID_HTTPS, APP_ID_HTTP_TUNNEL, APP_ID_FTPS, APP_ID_IMAPS, APP_ID_IRCS, APP_ID_QUIC, APP_ID_UNKNOWN, APP_ID_SMB_OVER_QUIC};
use crate::network_inspectors::appid::appid_types::{
    AppIdDiscoveryState, ClientAppDetectType, FirstPktAppIdDiscovered, MatchedTlsType,
    SessionServiceSearchState, APPID_SESSION_FUTURE_FLOW, APPID_SESSION_APP_REINSPECT,
    APPID_SESSION_APP_REINSPECT_SSL, APPID_SESSION_SPDY_SESSION, APPID_SESSION_CHP_INSPECTING,
    APPID_SESSION_SERVICE_DETECTED, APPID_SESSION_CLIENT_DETECTED, APPID_SESSION_DECRYPTED,
    APPID_SESSION_FIRST_PKT_CACHE_MATCHED, APPID_SESSION_NO_TPI, APPID_SESSION_CONTINUE,
    APPID_SESSION_STICKY_SERVICE, APPID_SESSION_SSL_SESSION, APPID_SESSION_HTTP_SESSION,
    APPID_SESSION_DO_NOT_DECRYPT, APPID_SESSION_ENCRYPTED,
};
use crate::network_inspectors::appid::app_info_table::{AppInfoFlags, APP_ID_NONE};
use crate::network_inspectors::appid::application_ids::AppId;
use crate::network_inspectors::appid::application_ids::ApplicationIds;
use crate::network_inspectors::appid::length_app_cache::LengthKey;
use crate::network_inspectors::appid::user_data_map::UserDataMap;
use crate::sfip::sf_ip::SfIp;
use crate::flow::flow_data::FlowData;

/// Ground `static unsigned inspector_id = 0` (h:411) + `init()` (h:414).
/// The port folds the one-time `FlowData::create_flow_data_id()` allocation
/// to a thread-local seat (house precedent: extractor_rate_filter.rs:118-120).
fn appid_inspector_id() -> u32 {
    use std::sync::OnceLock;
    static INSPECTOR_ID: OnceLock<u32> = OnceLock::new();
    *INSPECTOR_ID.get_or_init(create_flow_data_id)
}

/// Ground application_ids.h:1002 `APP_ID_HTTP` (ApplicationIds::HTTP = 676).
pub const APP_ID_HTTP: AppId = ApplicationIds::HTTP as AppId;

/// Ground application_ids.h:868 `APP_ID_SMTP` (ApplicationIds::SMTP = 836).
pub const APP_ID_SMTP: AppId = ApplicationIds::SMTP as AppId;

/// Ground application_ids.h:893 `APP_ID_TELNET` (ApplicationIds::TELNET = 861).
pub const APP_ID_TELNET: AppId = ApplicationIds::TELNET as AppId;

/// Ground application_ids.h:208 `APP_ID_FTP_DATA` = 166 (no port enum variant).
pub const APP_ID_FTP_DATA: AppId = 166;

/// Ground application_ids.h:978 `APP_ID_DDM_SSL` = 1111 (no port enum variant).
pub const APP_ID_DDM_SSL: AppId = 1111;

/// Ground application_ids.h:987 `APP_ID_MSFT_GC_SSL` = 1120 (no port enum variant).
pub const APP_ID_MSFT_GC_SSL: AppId = 1120;

/// Ground application_ids.h:988 `APP_ID_SF_APPLIANCE_MGMT` = 1121 (no port enum variant).
pub const APP_ID_SF_APPLIANCE_MGMT: AppId = 1121;
/// Ground application_ids.h:993 `APP_ID_SSL_CLIENT` (ApplicationIds::SSLCLIENT = 1296).
pub const APP_ID_SSL_CLIENT: AppId = ApplicationIds::SSLCLIENT as AppId;

/// Port of the ground `class AppIdSession : public snort::FlowData`
/// (appid_session.h:307). Member layout mirrors ground h:330-390; walls and
/// deferred seats are documented per-field.
pub struct AppIdSession {
    /// Ground h:330 `snort::FlowData` base — composed seat.
    pub base: FlowData,
    /// Ground h:331 `AppIdInspector& inspector` — WALL (deferred seat).
    /// The port AppIdInspector is an API-record carrier; the reference and
    /// the ctor's add_ref() ride a later unit.
    pub _inspector_seat: (),
    /// Ground h:332 `snort::Flow* flow` — post-ctor set_flow seat, null default.
    pub flow: *mut crate::flow::flow::Flow,
    /// Ground h:333 `AppIdConfig& config` — owned-default fold (ground reads
    /// inspector.get_ctxt().config; inspector seat deferred).
    pub config: AppIdConfig,
    /// Ground h:335-337 `#ifndef DISABLE_TENANT_ID uint32_t tenant_id`
    /// (h:336) — folded in (the port does not define DISABLE_TENANT_ID).
    pub tenant_id: u32,
    /// Ground h:338 `uint32_t asid = 0`.
    pub asid: u32,
    /// Ground h:339 `std::unordered_map<unsigned, AppIdFlowData*> flow_data`
    /// — folded to a HashMap seat; add/get/free bodies ride C3+.
    pub flow_data: HashMap<u32, *mut AppIdFlowData>,
    /// Ground h:340 `uint64_t flags = 0` — the APPID_SESSION_* vocabulary
    /// (appid_types.rs flags seat, appid_session_api.h:43-99).
    pub flags: u64,
    /// Ground h:341 `uint32_t odp_ctxt_version = 0` — ctor cc:158
    /// `odp_ctxt_version(odp_ctxt.get_version())`.
    pub odp_ctxt_version: u32,
    /// Ground h:342 `APPID_DISCOVERY_STATE client_disco_state =
    /// APPID_DISCO_STATE_NONE` (h:342).
    pub client_disco_state: AppIdDiscoveryState,

    /// Ground h:363 `APPID_DISCOVERY_STATE service_disco_state =
    /// APPID_DISCO_STATE_NONE;`.
    pub service_disco_state: AppIdDiscoveryState,

    /// Ground h:908 `uint32_t appid_shadow_traffic_bits = 0;`.
    pub appid_shadow_traffic_bits: u32,

    /// Ground h:909 `AppId shadow_traffic_appid = APP_ID_NONE;`.
    pub shadow_traffic_appid: AppId,

    /// Ground h:912 `uint32_t appid_previous_shadow_traffic_bits = 0;`.
    pub appid_previous_shadow_traffic_bits: u32,
    /// Ground h:343 `SESSION_SERVICE_SEARCH_STATE service_search_state =
    /// START` (h:343; service_discovery.h:56).
    pub service_search_state: SessionServiceSearchState,
    /// Ground h:344 `ServiceDetector* service_detector = nullptr` — WALL
    /// (ServiceDetector trait face unported); null seat.
    pub service_detector: *mut (),
    /// Ground h:345 `std::vector<ServiceDetector*> service_candidates` —
    /// WALL; empty seat.
    pub service_candidates: Vec<*mut ()>,
    /// Ground h:346 `AppId misc_app_id = APP_ID_NONE` (h:346).
    pub misc_app_id: AppId,
    /// Ground h:356 `FirstPktAppIdDiscovered first_pkt_appid_prefix =
    /// NO_APPID_FOUND`.
    pub first_pkt_appid_prefix: FirstPktAppIdDiscovered,
    /// Ground h:353-355 `AppId first_pkt_service_id/payload_id/client_id = 0`.
    pub first_pkt_service_id: AppId,
    pub first_pkt_payload_id: AppId,
    pub first_pkt_client_id: AppId,
    /// Ground h:358 `AppId expected_external_app_id = APP_ID_NONE`.
    pub expected_external_app_id: AppId,
    /// Ground h:363 `MatchedTlsType matched_tls_type = MATCHED_TLS_NONE`.
    pub matched_tls_type: MatchedTlsType,
    /// Ground h:361 `ClientDetector* client_detector = nullptr` — WALL; null seat.
    pub client_detector: *mut (),
    /// Ground h:362 `std::vector<ClientDetector*> client_candidates` — WALL.
    pub client_candidates: Vec<*mut ()>,
    /// Ground h:364 `TlsSession* tsession = nullptr` — WALL; null seat.
    pub tsession: *mut (),
    /// Ground h:365 `bool is_external_server = false`.
    pub is_external_server: bool,
    /// Ground h:366 `bool is_tp_app_id_available = false`.
    pub is_tp_app_id_available: bool,
    /// Ground h:367 `ThirdPartyAppIdSession* tpsession = nullptr` — WALL; null seat.
    pub tpsession: *mut (),
    /// Ground h:368 `bool is_tp_processing_done = false`.
    pub is_tp_processing_done: bool,
    /// Ground h:369 `bool is_tp_appid_done = false`.
    pub is_tp_appid_done: bool,
    /// Ground h:370 `AppId tp_app_id = APP_ID_NONE`.
    pub tp_app_id: AppId,
    /// Ground h:371 `AppId tp_payload_app_id = APP_ID_NONE`.
    pub tp_payload_app_id: AppId,
    /// Ground h:372 `bool tp_app_id_deferred = false`.
    pub tp_app_id_deferred: bool,
    /// Ground h:373 `bool tp_payload_app_id_deferred = false`.
    pub tp_payload_app_id_deferred: bool,
    /// Ground h:374 `ThirdPartyAppIdContext* tp_appid_ctxt` — ctor cc:157
    /// `tp_appid_ctxt(pkt_thread_tp_appid_ctxt)`; the thread-local context
    /// seat is unported. Null seat.
    pub tp_appid_ctxt: *mut (),
    /// Ground h:375 `SnortProtocolId snort_protocol_id =
    /// UNKNOWN_PROTOCOL_ID` (h:375) — folded to u32; UNKNOWN_PROTOCOL_ID = 0.
    pub snort_protocol_id: u32,
    /// Ground h:376 `bool is_sip_inv_transaction = false`.
    pub is_sip_inv_transaction: bool,
    /// Ground h:387 `uint16_t initiator_port = 0`.
    pub initiator_port: u16,
    /// Ground h:359 `IpProtocol protocol = PROTO_NOT_SET`.
    pub protocol: IpProtocol,
    /// Ground h:380 `OdpContext& odp_ctxt` — owned-default fold (ground takes
    /// the ctor reference; see config fold above).
    pub odp_ctxt: OdpContext,
    /// Ground h:381 `uint16_t my_inferred_svcs_ver = 0` + static
    /// `inferred_svcs_ver` (h:412-413, cc:61) — the per-session mirror.
    pub my_inferred_svcs_ver: u16,
    /// Ground h:382 `AppIdSessionApi api` — ctor cc:154
    /// `api(*(new AppIdSessionApi(this, *ip)))`.
    pub api: AppIdSessionApi,
    /// Ground h:383 `std::unordered_map<std::string, AppIdFlowData*>
    /// user_data_map` — folded to the UserDataMap seat (user_data_map.rs).
    pub user_data_map: UserDataMap,
    /// Ground h:388 `LengthKey length_sequence` (C0 port).
    pub length_sequence: LengthKey,
    /// Ground h:389 `struct { ... }` stats block (cc:200-203 usage) —
    /// WALL (appid_stats seat unported); empty seat.
    pub _stats_seat: (),
    /// Ground h:910 `bool client_info_unpublished = false` — folded in.
    pub client_info_unpublished: bool,

    /// Ground h:907 `bool consumed_ha_data = false;`.
    pub consumed_ha_data: bool,
    /// Ground h:915 `AppId client_inferred_service_id = APP_ID_NONE` — folded in.
    pub client_inferred_service_id: AppId,
    /// Ground h:341 `uint16_t init_pkts_without_reply = 0` — folded in.
    pub init_pkts_without_reply: u16,
    /// Ground h:342 `uint16_t resp_pkts_before_init = 0` — folded in.
    pub resp_pkts_before_init: u16,
    /// Ground h:350 `uint64_t init_bytes_without_reply = 0` — folded in.
    pub init_bytes_without_reply: u64,
    /// Ground h:351 `uint16_t srv_midstream_packet_inspected = 0` — folded in.
    pub srv_midstream_packet_inspected: u16,

    /// Ground h:380 `uint16_t init_tpPackets = 0;`.
    pub init_tpPackets: u16,

    /// Ground h:381 `uint16_t resp_tpPackets = 0;`.
    pub resp_tpPackets: u16,
    /// Ground h:402-409 anonymous `encrypted` struct — appIds picked from an
    /// encrypted session; all APP_ID_NONE.
    pub encrypted: EncryptedIds,
}

/// Ground appid_session.h:402-409 anonymous struct `encrypted`.
#[derive(Clone, Copy, Debug)]
pub struct EncryptedIds {
    pub service_id: AppId,
    pub client_id: AppId,
    pub payload_id: AppId,
    pub misc_id: AppId,
    pub referred_id: AppId,
}

impl Default for EncryptedIds {
    fn default() -> Self {
        Self {
            service_id: APP_ID_NONE,
            client_id: APP_ID_NONE,
            payload_id: APP_ID_NONE,
            misc_id: APP_ID_NONE,
            referred_id: APP_ID_NONE,
        }
    }
}

impl AppIdSession {
    /// Ground ctor (cc:140-162): `AppIdSession(IpProtocol proto, const SfIp* ip,
    /// uint16_t port, AppIdInspector&, OdpContext&, uint32_t asid [, uint32_t
    /// tenant_id])`.
    ///
    /// Wall notes:
    /// * `inspector` param (h:310) — the reference seat is deferred (see the
    ///   `_inspector_seat` field); the ctor body's `inspector.add_ref()`
    ///   (cc:161) is DOCUMENTED-DEFERRED.
    /// * `appid_stats.total_sessions++` (cc:161) — DOCUMENTED-DEFERRED
    ///   (appid_stats.rs stub).
    /// * `tenant_id` (h:336) — ground takes it as a trailing param under
    ///   `#ifndef DISABLE_TENANT_ID`; folded as a field defaulting to 0
    ///   (the port does not define DISABLE_TENANT_ID).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        proto: IpProtocol,
        ip: &SfIp,
        port: u16,
        odp_ctxt: &OdpContext,
        asid: u32,
    ) -> Self {
        Self {
            base: FlowData::new(appid_inspector_id()),
            _inspector_seat: (),
            flow: std::ptr::null_mut(),
            config: AppIdConfig::new(),
            tenant_id: 0,
            asid,
            flow_data: HashMap::new(),
            flags: 0,
            odp_ctxt_version: odp_ctxt.get_version(),
            client_disco_state: AppIdDiscoveryState::default(),
            service_disco_state: AppIdDiscoveryState::default(),
            appid_shadow_traffic_bits: 0,
            shadow_traffic_appid: APP_ID_NONE,
            appid_previous_shadow_traffic_bits: 0,
            service_search_state: SessionServiceSearchState::default(),
            service_detector: std::ptr::null_mut(),
            service_candidates: Vec::new(),
            misc_app_id: APP_ID_NONE,
            first_pkt_appid_prefix: FirstPktAppIdDiscovered::default(),
            first_pkt_service_id: 0,
            first_pkt_payload_id: 0,
            first_pkt_client_id: 0,
            expected_external_app_id: APP_ID_NONE,
            matched_tls_type: MatchedTlsType::default(),
            client_detector: std::ptr::null_mut(),
            client_candidates: Vec::new(),
            tsession: std::ptr::null_mut(),
            is_external_server: false,
            is_tp_app_id_available: false,
            tpsession: std::ptr::null_mut(),
            is_tp_processing_done: false,
            is_tp_appid_done: false,
            tp_app_id: APP_ID_NONE,
            tp_payload_app_id: APP_ID_NONE,
            tp_app_id_deferred: false,
            tp_payload_app_id_deferred: false,
            tp_appid_ctxt: std::ptr::null_mut(),
            snort_protocol_id: 0,
            is_sip_inv_transaction: false,
            initiator_port: port,
            protocol: proto,
            odp_ctxt: OdpContext::default(),
            my_inferred_svcs_ver: 0,
            api: AppIdSessionApi::with_ip(ip.clone()),
            user_data_map: UserDataMap::new(),
            length_sequence: LengthKey::default(),
            _stats_seat: (),
            client_info_unpublished: false,
            consumed_ha_data: false,
            client_inferred_service_id: APP_ID_NONE,
            init_pkts_without_reply: 0,
            resp_pkts_before_init: 0,
            init_bytes_without_reply: 0,
            srv_midstream_packet_inspected: 0,
            init_tpPackets: 0,
            resp_tpPackets: 0,
            encrypted: EncryptedIds::default(),
        }
    }

    /// Ground h:596-599 `void set_client_inferred_service_id(AppId id)`.
    pub fn set_client_inferred_service_id(&mut self, id: AppId) {
        self.client_inferred_service_id = id;
    }

    /// Ground h:601-604 `AppId get_client_inferred_service_id() const`.
    pub fn get_client_inferred_service_id(&self) -> AppId {
        self.client_inferred_service_id
    }

    /// Ground h:558-561 `void set_service_id(AppId id, OdpContext &context)` —
    /// delegates to `api.service.set_id(id, context)` (the 2-arg ServiceAppDescriptor
    /// overload; folded to `set_id_with_odp_context` in Rust because the 1-arg base
    /// overload `set_id(app_id)` already exists on ApplicationDescriptor).
    ///
    /// DEVIATION (E0502): ground takes an explicit `OdpContext&` param, but all 28
    /// ground call sites pass `asd.get_odp_ctxt()` (the session's own context).
    /// The explicit-param form `asd.set_service_id(id, &asd.odp_ctxt)` triggers
    /// E0502 (mutable + immutable borrow of `asd` simultaneously). The fold reads
    /// `self.odp_ctxt` internally via disjoint fields (the V2 borrow-probe pattern),
    /// which is semantically equivalent and compiles.
    pub fn set_service_id(&mut self, id: AppId) {
        self.api.service.set_id_with_odp_context(id, &self.odp_ctxt);
    }

    /// Ground h:611-614 `void set_client_id(AppId id)` — delegates to
    /// `api.client.set_id(id)`.
    pub fn set_client_id(&mut self, id: AppId) {
        self.api.client.set_id(id);
    }

    /// Ground h:739-743 `void set_server_info(const snort::SfIp& ip, uint16_t port,
    /// int16_t group = DAQ_PKTHDR_UNKNOWN)` — delegates the three AppIdDescriptor
    /// setters: set_service_ip, set_service_port, set_service_group.
    pub fn set_server_info(&mut self, ip: SfIp, port: u16, group: i16) {
        self.api.service.set_service_ip(ip);
        self.api.service.set_service_port(port);
        self.api.service.set_service_group(group);
    }

    /// Ground h:797-800 `void set_client_info_unpublished(bool val)`.
    pub fn set_client_info_unpublished(&mut self, val: bool) {
        self.client_info_unpublished = val;
    }

    /// Ground cc:713-735 `set_client_appid_data(AppId, const char*, bool published)`.
    ///
    /// Wall notes:
    /// * The 3-arg overload (cc:737-742) takes `AppidChangeBits&` — DOCUMENTED-DEFERRED
    ///   (AppidChangeBits is a bitset seat; the change_bits.set() call is a no-op until
    ///   the pub_sub/appid_events port lands).
    /// * `client_detector` / `check_detector_callback` — WALL (detector trait face unported);
    ///   the ground body does NOT call check_detector_callback in this overload, so no wall
    ///   affects the port.
    pub fn set_client_appid_data(&mut self, id: AppId, version: Option<&str>, published: bool) {
        if id <= APP_ID_NONE || id == APP_ID_HTTP {
            return;
        }

        let mut id = id;
        if id == APP_ID_SSL_CLIENT && self.api.service.get_id() == APP_ID_QUIC {
            id = APP_ID_QUIC;
        }

        let cur_id = self.api.client.get_id();
        if id != cur_id {
            if cur_id != 0 {
                let cur_prio = self.odp_ctxt.get_app_info_mgr().get_priority(cur_id);
                let new_prio = self.odp_ctxt.get_app_info_mgr().get_priority(id);
                if cur_prio > new_prio {
                    return;
                }
            }
            self.api.client.set_id(id);
        }

        if version.is_none() {
            return;
        }
        self.api.client.set_version(version);

        if !published {
            self.client_info_unpublished = true;
        }
    }

    /// Ground cc:747-758 `set_payload_appid_data(AppId id, const char* version)`.
    pub fn set_payload_appid_data(&mut self, id: AppId, version: Option<&str>) {
        if id <= APP_ID_NONE {
            return;
        }

        let cur_prio = self.odp_ctxt.get_app_info_mgr().get_priority(self.api.payload.get_id());
        let new_prio = self.odp_ctxt.get_app_info_mgr().get_priority(id);
        if cur_prio > new_prio {
            return;
        }
        self.api.payload.set_id(id);
        self.api.payload.set_version(version);
    }

    /// Ground cc:759-776 `set_service_appid_data(AppId id, AppidChangeBits&, const char* version)`.
    ///
    /// Wall notes:
    /// * `AppidChangeBits& change_bits` — DOCUMENTED-DEFERRED (the change_bits.set(
    ///   APPID_SERVICE_INFO_BIT) call is a no-op until the pub_sub/appid_events port lands).
    pub fn set_service_appid_data(&mut self, id: AppId, version: Option<&str>) {
        if id <= APP_ID_NONE {
            return;
        }

        if id == APP_ID_HTTP {
            if self.client_inferred_service_id == APP_ID_NONE {
                self.client_inferred_service_id = id;
            }
            return;
        }

        self.api.service.update(id, version);
        // ground: if (version) change_bits.set(APPID_SERVICE_INFO_BIT);
        // DOCUMENTED-DEFERRED: AppidChangeBits seat unported.
    }

    /// Ground cc:1330-1345 `set_tp_app_id(const Packet&, AppidSessionDirection, AppId,
    /// AppidChangeBits&)`.
    ///
    /// Wall notes:
    /// * `const Packet& p` — DOCUMENTED-DEFERRED (the Packet seat is unported; the
    ///   check_detector_callback call is a no-op until the detector trait face lands).
    /// * `AppidSessionDirection dir` — DOCUMENTED-DEFERRED.
    /// * `AppidChangeBits& change_bits` — DOCUMENTED-DEFERRED.
    pub fn set_tp_app_id(&mut self, app_id: AppId) {
        if self.tp_app_id != app_id {
            self.tp_app_id = app_id;
            if let Some(entry) = self.odp_ctxt.get_app_info_mgr().get_app_info_entry(self.tp_app_id) {
                self.tp_app_id_deferred = (entry.flags & AppInfoFlags::DEFER) != 0;
            }
            // ground: check_detector_callback(p, *this, dir, app_id, change_bits, entry);
            // DOCUMENTED-DEFERRED: detector trait face unported.
        }
    }

    /// Ground cc:1346-1361 `set_tp_payload_app_id(const Packet&, AppidSessionDirection, AppId,
    /// AppidChangeBits&)`.
    pub fn set_tp_payload_app_id(&mut self, app_id: AppId) {
        if self.tp_payload_app_id != app_id {
            self.tp_payload_app_id = app_id;
            if let Some(entry) = self.odp_ctxt.get_app_info_mgr().get_app_info_entry(self.tp_payload_app_id) {
                self.tp_payload_app_id_deferred = (entry.flags & AppInfoFlags::DEFER_PAYLOAD) != 0;
            }
            // ground: check_detector_callback(p, *this, dir, app_id, change_bits, entry);
            // DOCUMENTED-DEFERRED: detector trait face unported.
        }
    }

    /// Ground cc:804-812 `int add_flow_data(AppIdFlowData* data, unsigned id)`.
    /// Returns -1 if the id is already present, 0 on success.
    pub fn add_flow_data(&mut self, data: *mut AppIdFlowData, id: u32) -> i32 {
        if self.flow_data.contains_key(&id) {
            return -1;
        }
        self.flow_data.insert(id, data);
        0
    }

    /// Ground cc:814-824 `AppIdFlowData* get_flow_data(unsigned id) const`.
    /// Returns null if the id is not present.
    pub fn get_flow_data(&self, id: u32) -> *mut AppIdFlowData {
        self.flow_data.get(&id).copied().unwrap_or(std::ptr::null_mut())
    }

    /// Ground cc:826-834 `void free_flow_data()`.
    /// Deletes all flow_data entries and clears the map.
    ///
    /// Wall note: the ground deletes each pointer (`delete p.second`). The port
    /// cannot safely delete arbitrary raw pointers; the entries are dropped here
    /// (the map is cleared). If the caller owns the allocations, they must free
    /// them separately. DOCUMENTED-DEFERRED: the delete semantics ride a later
    /// unit that owns the AppIdFlowData allocation.
    pub fn free_flow_data(&mut self) {
        self.flow_data.clear();
    }

    /// Ground cc:836-845 `void free_flow_data_by_id(unsigned id)`.
    /// Deletes the entry for the given id if present.
    pub fn free_flow_data_by_id(&mut self, id: u32) {
        self.flow_data.remove(&id);
    }

    /// Ground cc:847-859 `void free_flow_data_by_mask(unsigned mask)`.
    /// Deletes entries whose id has any bit set in mask (or all entries if mask == 0).
    pub fn free_flow_data_by_mask(&mut self, mask: u32) {
        if mask == 0 {
            self.flow_data.clear();
            return;
        }
        self.flow_data.retain(|&k, _| (k & mask) == 0);
    }

    /// Ground cc:861-868 `int add_flow_data_id(uint16_t port, ServiceDetector* service)`.
    /// Returns -1 if service_detector is already set, 0 on success.
    ///
    /// Wall note: `ServiceDetector* service` — WALL (detector trait face unported);
    /// the port folds the pointer to a raw seat. `set_service_port(port)` is ported.
    pub fn add_flow_data_id(&mut self, port: u16, service: *mut ()) -> i32 {
        if !self.service_detector.is_null() {
            return -1;
        }
        self.service_detector = service;
        self.api.service.set_service_port(port);
        0
    }

    /// Ground h:418 `uint64_t get_session_flags(uint64_t get_flags) const { return
    /// (flags & get_flags); }`.
    pub fn get_session_flags(&self, get_flags: u64) -> u64 {
        self.flags & get_flags
    }

    /// Ground cc:777-780 `bool is_svc_server_only() const`.
    pub fn is_svc_server_only(&self) -> bool {
        self.resp_pkts_before_init > self.odp_ctxt.max_packet_before_server_only
    }

    /// Ground cc:782-787 `bool is_svc_taking_too_much_time() const`.
    pub fn is_svc_taking_too_much_time(&self) -> bool {
        (self.init_pkts_without_reply > self.odp_ctxt.max_packet_service_fail_ignore_bytes
            || (self.init_pkts_without_reply > self.odp_ctxt.max_packet_before_service_fail
                && self.init_bytes_without_reply > self.odp_ctxt.max_bytes_before_service_fail))
    }

    /// Ground cc:789-792 `bool is_midstream_svc_taking_too_much_time() const`.
    pub fn is_midstream_svc_taking_too_much_time(&self) -> bool {
        self.srv_midstream_packet_inspected >= self.odp_ctxt.max_midstream_packet_before_service_fail
    }

    /// Ground cc:1169-1175 `AppIdHttpSession* get_http_session(uint32_t stream_index) const`.
    /// Returns None if stream_index is out of range.
    ///
    /// Wall note: the ground returns `AppIdHttpSession*` (a full session object);
    /// the port's hsessions vector holds `HttpSessionIds` (the ids fold). The
    /// returned seat is the ids entry; the full AppIdHttpSession object is
    /// DOCUMENTED-DEFERRED (appid_http_session.rs is an 11-L stub).
    pub fn get_http_session(&self, stream_index: u32) -> Option<&HttpSessionIds> {
        if (stream_index as usize) < self.api.hsessions.len() {
            Some(&self.api.hsessions[stream_index as usize])
        } else {
            None
        }
    }

    /// Ground cc:1189-1207 `AppIdHttpSession* get_matching_http_session(int64_t stream_id,
    /// uint32_t& matched_stream_index) const`. Returns None if no match.
    pub fn get_matching_http_session(&self, stream_id: i64) -> Option<(usize, &HttpSessionIds)> {
        for (idx, hs) in self.api.hsessions.iter().enumerate() {
            if stream_id == hs.stream_id {
                return Some((idx, hs));
            }
        }
        None
    }

    /// Ground cc:1226-1228 `void delete_all_http_sessions() { api.delete_all_http_sessions(); }`
    pub fn delete_all_http_sessions(&mut self) {
        self.api.delete_all_http_sessions();
    }

    /// Ground h:416 `void set_session_flags(uint64_t set_flags) { flags |= set_flags; }`.
    pub fn set_session_flags(&mut self, set_flags: u64) {
        self.flags |= set_flags;
    }

    /// Ground h:417 `void clear_session_flags(uint64_t clear_flags) { flags &= ~clear_flags; }`.
    pub fn clear_session_flags(&mut self, clear_flags: u64) {
        self.flags &= !clear_flags;
    }

    /// Ground cc:1152-1160 `void clear_http_flags()`.
    ///
    /// Wall note: `this->tpsession->clear_attr(TP_ATTR_CONTINUE_MONITORING)` —
    /// WALL (ThirdPartyAppIdSession unported); DOCUMENTED-DEFERRED.
    pub fn clear_http_flags(&mut self) {
        if self.get_session_flags(APPID_SESSION_SPDY_SESSION) == 0 {
            self.clear_session_flags(APPID_SESSION_CHP_INSPECTING);
        }
    }

    /// Ground cc:1162-1167 `void clear_http_data()`.
    ///
    /// Wall note: `api.hsessions[0]->clear_all_fields()` operates on the full
    /// AppIdHttpSession object (unported); the port resets the ids seat instead.
    pub fn clear_http_data(&mut self) {
        if self.api.hsessions.is_empty() {
            return;
        }
        self.api.hsessions[0].client.reset();
        self.api.hsessions[0].payload.reset();
        self.api.hsessions[0].referred_payload_app_id = APP_ID_NONE;
        self.api.hsessions[0].misc_app_id = APP_ID_NONE;
    }

    /// Ground h:419 `void set_service_detected() { flags |= APPID_SESSION_SERVICE_DETECTED; }`.
    pub fn set_service_detected(&mut self) {
        self.flags |= APPID_SESSION_SERVICE_DETECTED;
    }

    /// Ground h:420-421 `bool is_service_detected() const`.
    pub fn is_service_detected(&self) -> bool {
        (self.flags & APPID_SESSION_SERVICE_DETECTED) != 0
    }

    /// Ground h:422 `void set_client_detected() { flags |= APPID_SESSION_CLIENT_DETECTED; }`.
    pub fn set_client_detected(&mut self) {
        self.flags |= APPID_SESSION_CLIENT_DETECTED;
    }

    /// Ground h:423-424 `bool is_client_detected() const`.
    pub fn is_client_detected(&self) -> bool {
        (self.flags & APPID_SESSION_CLIENT_DETECTED) != 0
    }

    /// Ground h:425 `bool is_decrypted() const`.
    pub fn is_decrypted(&self) -> bool {
        (self.flags & APPID_SESSION_DECRYPTED) != 0
    }

    /// Ground cc:893-955 `AppId pick_service_app_id() const`.
    ///
    /// Wall note: the `encrypted.service_id` fallback (cc:948-950) is ported via
    /// the encrypted seat. `is_tp_appid_available()` is DOCUMENTED-DEFERRED
    /// (ThirdPartyAppIdSession unported) — folded to the is_tp_app_id_available
    /// flag seat.
    pub fn pick_service_app_id(&self) -> AppId {
        let mut rval = APP_ID_NONE;

        if self.api.service.get_alpn_service_app_id() > APP_ID_NONE {
            return self.api.service.get_alpn_service_app_id();
        }

        if self.tp_appid_ctxt.is_null() {
            if self.is_service_detected() {
                if self.api.service.get_id() > APP_ID_NONE {
                    return self.api.service.get_id();
                } else if self.first_pkt_service_id > APP_ID_NONE {
                    return self.first_pkt_service_id;
                } else {
                    rval = APP_ID_UNKNOWN;
                }
            } else if self.first_pkt_service_id > APP_ID_NONE {
                return self.first_pkt_service_id;
            }
        } else {
            if self.is_service_detected() {
                let deferred = self.api.service.get_deferred() || self.tp_app_id_deferred;

                if self.api.service.get_id() > APP_ID_NONE && !deferred {
                    return self.api.service.get_id();
                }
                if self.first_pkt_service_id > APP_ID_NONE {
                    return self.first_pkt_service_id;
                }

                if self.is_tp_appid_available() {
                    if self.tp_app_id > APP_ID_NONE {
                        return self.tp_app_id;
                    } else if deferred {
                        return self.api.service.get_id();
                    } else {
                        rval = APP_ID_UNKNOWN;
                    }
                } else {
                    rval = self.tp_app_id;
                }
            } else if self.tp_app_id > APP_ID_NONE {
                return self.tp_app_id;
            } else if self.first_pkt_service_id > APP_ID_NONE {
                return self.first_pkt_service_id;
            }
        }

        if self.client_inferred_service_id > APP_ID_NONE {
            return self.client_inferred_service_id;
        }

        if self.api.service.get_port_service_id() > APP_ID_NONE {
            return self.api.service.get_port_service_id();
        }

        if rval == APP_ID_NONE
            || (rval == APP_ID_UNKNOWN && self.encrypted.service_id > APP_ID_NONE)
        {
            return self.encrypted.service_id;
        }

        rval
    }

    /// Ground cc:915-925 `bool is_tp_appid_available() const` — the port folds
    /// the ThirdPartyAppIdSession state check to the is_tp_app_id_available
    /// flag seat (DOCUMENTED-DEFERRED: tpsession unported).
    pub fn is_tp_appid_available(&self) -> bool {
        if !self.tp_appid_ctxt.is_null() {
            return self.is_tp_app_id_available;
        }
        true
    }

    /// Ground h:654-660 `bool use_eve_client_app_id() const` — the port folds
    /// the pkt_thread_odp_ctxt->eve_http_client check to false (DOCUMENTED-DEFERRED:
    /// pkt_thread_odp_ctxt unported).
    pub fn use_eve_client_app_id(&self) -> bool {
        if self.api.client.get_eve_client_app_id() <= APP_ID_NONE {
            return false;
        }
        // ground: return pkt_thread_odp_ctxt->eve_http_client; — folded to false
        false
    }

    /// Ground cc:956-971 `AppId pick_ss_misc_app_id() const`.
    pub fn pick_ss_misc_app_id(&self) -> AppId {
        if self.api.service.get_id() == APP_ID_HTTP2
            || (self.api.service.get_id() == APP_ID_HTTP3 && !self.api.hsessions.is_empty())
        {
            return APP_ID_NONE;
        }

        if self.misc_app_id > APP_ID_NONE {
            return self.misc_app_id;
        }

        let mut tmp_id = APP_ID_NONE;
        if !self.api.hsessions.is_empty() {
            tmp_id = self.api.hsessions[0].misc_app_id;
        }
        if tmp_id > APP_ID_NONE {
            return tmp_id;
        }

        self.encrypted.misc_id
    }

    /// Ground cc:973-1015 `AppId pick_ss_client_app_id() const`.
    ///
    /// Wall note: the ground mutates api.client (set_eve_client_app_detect_type)
    /// inside a const method via mutable descriptor access; the port folds the
    /// mutation to a documented seat.
    pub fn pick_ss_client_app_id(&mut self) -> AppId {
        let prefer_eve_client = self.use_eve_client_app_id();
        if self.api.service.get_id() == APP_ID_HTTP2 && !prefer_eve_client {
            self.api.client.set_eve_client_app_detect_type(ClientAppDetectType::ClientAppDetectAppid);
            return APP_ID_NONE;
        }

        if self.api.service.get_id() == APP_ID_HTTP3 && !self.api.hsessions.is_empty() {
            return APP_ID_NONE;
        }

        if prefer_eve_client {
            self.api.client.set_eve_client_app_detect_type(ClientAppDetectType::ClientAppDetectTlsFp);
            return self.api.client.get_eve_client_app_id();
        }

        let mut tmp_id = APP_ID_NONE;
        if !self.api.hsessions.is_empty() {
            tmp_id = self.api.hsessions[0].client.get_id();
        }
        if tmp_id > APP_ID_NONE {
            self.api.client.set_eve_client_app_detect_type(ClientAppDetectType::ClientAppDetectAppid);
            return tmp_id;
        }

        if self.api.client.get_id() > APP_ID_NONE {
            self.api.client.set_eve_client_app_detect_type(ClientAppDetectType::ClientAppDetectAppid);
            return self.api.client.get_id();
        }

        if self.first_pkt_client_id > APP_ID_NONE {
            self.api.client.set_eve_client_app_detect_type(ClientAppDetectType::ClientAppDetectAppid);
            return self.first_pkt_client_id;
        }

        self.api.client.set_eve_client_app_detect_type(ClientAppDetectType::ClientAppDetectAppid);
        self.encrypted.client_id
    }

    /// Ground cc:1017-1029 `AppId check_first_pkt_tp_payload_app_id() const`.
    pub fn check_first_pkt_tp_payload_app_id(&self) -> AppId {
        if (self.flags & APPID_SESSION_FIRST_PKT_CACHE_MATCHED) != 0
            && self.api.payload.get_id() <= APP_ID_NONE
        {
            if self.first_pkt_payload_id > APP_ID_NONE && self.tp_payload_app_id > APP_ID_NONE {
                return self.tp_payload_app_id;
            }
        }
        APP_ID_NONE
    }

    /// Ground appid_api.h:59-73 `bool is_service_http_type(AppId app_id) const` —
    /// folded as a free function on the session (the port has no AppIdApi seat).
    pub fn is_service_http_type(app_id: AppId) -> bool {
        matches!(
            app_id,
            APP_ID_HTTP | APP_ID_HTTPS | APP_ID_HTTP2 | APP_ID_FTPS | APP_ID_IMAPS | APP_ID_IRCS
        )
    }

    /// Ground cc:1030-1088 `AppId pick_ss_payload_app_id(AppId service_id) const`.
    ///
    /// Wall note: `appid_api.is_service_http_type` is folded to the session's
    /// own free face (the port has no AppIdApi seat).
    pub fn pick_ss_payload_app_id_with(&self, service_id: AppId) -> AppId {
        if service_id == APP_ID_HTTP2
            || (service_id == APP_ID_HTTP3 && !self.api.hsessions.is_empty())
        {
            return APP_ID_NONE;
        }

        if self.tp_payload_app_id_deferred {
            return self.tp_payload_app_id;
        }

        let mut tmp_id = APP_ID_NONE;
        if !self.api.hsessions.is_empty() {
            tmp_id = self.api.hsessions[0].payload.get_id();
        }
        if tmp_id > APP_ID_NONE {
            if tmp_id == APP_ID_HTTP_TUNNEL {
                let first_pkt_payload_appid = self.check_first_pkt_tp_payload_app_id();
                if first_pkt_payload_appid > APP_ID_NONE {
                    return first_pkt_payload_appid;
                } else if self.api.payload.get_id() > APP_ID_NONE {
                    return self.api.payload.get_id();
                } else if self.tp_payload_app_id > APP_ID_NONE {
                    return self.tp_payload_app_id;
                } else if self.first_pkt_payload_id > APP_ID_NONE {
                    return self.first_pkt_payload_id;
                }
            } else {
                return tmp_id;
            }
        }

        let first_pkt_payload_appid = self.check_first_pkt_tp_payload_app_id();
        if first_pkt_payload_appid > APP_ID_NONE {
            return first_pkt_payload_appid;
        }

        if self.api.payload.get_id() > APP_ID_NONE {
            return self.api.payload.get_id();
        }

        if self.tp_payload_app_id > APP_ID_NONE {
            return self.tp_payload_app_id;
        }

        if self.encrypted.payload_id > APP_ID_NONE {
            return self.encrypted.payload_id;
        }

        if self.first_pkt_payload_id > APP_ID_NONE {
            return self.first_pkt_payload_id;
        }

        if tmp_id == APP_ID_UNKNOWN {
            return tmp_id;
        }

        if self.api.payload.get_id() == APP_ID_UNKNOWN && Self::is_service_http_type(service_id) {
            return APP_ID_UNKNOWN;
        }

        APP_ID_NONE
    }

    /// Ground cc:1090-1094 `AppId pick_ss_payload_app_id() const` — the
    /// no-arg overload picks the service id first.
    pub fn pick_ss_payload_app_id(&self) -> AppId {
        let service_id = self.pick_service_app_id();
        self.pick_ss_payload_app_id_with(service_id)
    }

    /// Ground cc:1096-1107 `AppId pick_ss_referred_payload_app_id() const`.
    pub fn pick_ss_referred_payload_app_id(&self) -> AppId {
        if self.api.service.get_id() == APP_ID_HTTP2 || self.api.service.get_id() == APP_ID_HTTP3 {
            return APP_ID_NONE;
        }

        let mut tmp_id = APP_ID_NONE;
        if !self.api.hsessions.is_empty() {
            tmp_id = self.api.hsessions[0].referred_payload_app_id;
        }
        if tmp_id > APP_ID_NONE {
            return tmp_id;
        }

        self.encrypted.referred_id
    }

    /// Ground cc:1108-1113 `void set_ss_application_ids(AppId service_id, AppId client_id, AppId payload_id, AppId misc_id, AppId referred_id, AppidChangeBits&)`.
    ///
    /// Wall note: ground asserts `flow` and delegates to
    /// `api.set_ss_application_ids(..., *flow)`; the port folds the flow
    /// leg away (DOCUMENTED-DEFERRED: Flow has no ha_state seat).
    pub fn set_ss_application_ids(&mut self, service_id: AppId, client_id: AppId, payload_id: AppId, misc_id: AppId, referred_id: AppId, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        self.api.set_ss_application_ids(service_id, client_id, payload_id, misc_id, referred_id, change_bits);
    }

    /// Ground cc:1115-1119 `void set_ss_application_ids(AppId client_id, AppId payload_id, AppidChangeBits&)`.
    pub fn set_ss_application_ids_client_payload(&mut self, client_id: AppId, payload_id: AppId, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        self.api.set_ss_application_ids_client_payload(client_id, payload_id, change_bits);
    }

    /// Ground cc:1121-1126 `void set_ss_application_ids_payload(AppId payload_id, AppidChangeBits&)`.
    pub fn set_ss_application_ids_payload(&mut self, payload_id: AppId, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        self.api.set_ss_application_ids_payload(payload_id, change_bits);
    }

    /// Ground cc:1128-1133 `void set_application_ids_service(AppId service_id, AppidChangeBits&)`.
    pub fn set_application_ids_service(&mut self, service_id: AppId, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        self.api.set_application_ids_service(service_id, change_bits);
    }

    /// Ground cc:794-803 `void delete_session_data()`.
    ///
    /// Wall note: ground `delete tsession; tsession = nullptr;` is
    /// DOCUMENTED-DEFERRED (TlsSession unported).
    pub fn delete_session_data(&mut self) {
        self.api.service.reset();
        self.api.client.reset();
        self.api.payload.reset();
    }

    /// Ground cc:1135-1150 `void reset_session_data(AppidChangeBits&)`.
    ///
    /// Wall note: `delete_session_data()` is ported; `tpsession->reset()` /
    /// `tpsession->set_state(TP_STATE_TERMINATED)` are DOCUMENTED-DEFERRED
    /// (ThirdPartyAppIdSession unported); `api.hsessions.clear()` is folded.
    pub fn reset_session_data(&mut self, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        self.delete_session_data();
        self.api.hsessions.clear();

        self.tp_payload_app_id = APP_ID_UNKNOWN;
        self.tp_app_id = APP_ID_UNKNOWN;

        change_bits.iter_mut().for_each(|b| *b = false);
        change_bits[crate::pub_sub::appid_events::AppidChangeBit::APPID_RESET_BIT as usize] = true;
    }

    /// Ground cc:870-892 `void stop_service_inspection(Packet* p, AppIdSessionDirection direction)`.
    ///
    /// Wall note: the `set_service_ip`/`set_service_port` legs need `Packet`
    /// and are DOCUMENTED-DEFERRED; the direction-agnostic core is ported.
    pub fn stop_service_inspection_core(&mut self) {
        self.service_disco_state = AppIdDiscoveryState::AppIdDiscoStateFinished;

        if self.api.payload.get_id() <= APP_ID_NONE
            && (self.is_tp_appid_available() || (self.flags & APPID_SESSION_NO_TPI) != 0)
        {
            self.api.payload.set_id(APP_ID_UNKNOWN);
        }

        self.set_session_flags(APPID_SESSION_SERVICE_DETECTED);
        self.clear_session_flags(APPID_SESSION_CONTINUE);
    }

    /// Ground service_ssl.cc:652-677 `bool is_service_over_ssl(AppId appId)`.
    pub fn is_service_over_ssl(app_id: AppId) -> bool {
        const SSL_OVER_IDS: [AppId; 19] = [
            338,   // APP_ID_NSIIOPS
            1122,  // APP_ID_HTTPS
            1111,  // APP_ID_DDM_SSL
            1112,  // APP_ID_SMTPS
            1113,  // APP_ID_NNTPS
            1114,  // APP_ID_IMAPS
            1115,  // APP_ID_SSHELL
            1116,  // APP_ID_LDAPS
            167,   // APP_ID_FTPSDATA
            168,   // APP_ID_FTPS
            1117,  // APP_ID_TELNETS
            1118,  // APP_ID_IRCS
            1119,  // APP_ID_POP3S
            1120,  // APP_ID_MSFT_GC_SSL
            1121,  // APP_ID_SF_APPLIANCE_MGMT
            847,   // APP_ID_SSL
            4023,  // APP_ID_QUIC
            4667,  // APP_ID_HTTP3
            11086, // APP_ID_PXGRID
        ];
        SSL_OVER_IDS.contains(&app_id)
    }

    /// Ground cc:294-344 `void reinit_session_data(AppidChangeBits&, const ThirdPartyAppIdContext*)`.
    ///
    /// Wall notes: `api.hsessions[0]->set_field(MISC_URL_FID, ...)` needs the
    /// real AppIdHttpSession (DOCUMENTED-DEFERRED); tpsession legs
    /// DOCUMENTED-DEFERRED; `scan_flags` leg DOCUMENTED-DEFERRED (hsessions
    /// are HttpSessionIds seats, not full sessions).
    pub fn reinit_session_data(&mut self, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        self.misc_app_id = APP_ID_NONE;

        //data
        if Self::is_service_over_ssl(self.tp_app_id) {
            self.api.payload.reset();
            self.tp_payload_app_id = APP_ID_NONE;
            self.clear_session_flags(APPID_SESSION_CONTINUE);
        }

        //service
        if (self.flags & APPID_SESSION_STICKY_SERVICE) == 0 {
            self.api.service.reset();
            self.tp_app_id = APP_ID_NONE;
            self.service_disco_state = AppIdDiscoveryState::AppIdDiscoStateNone;
            self.service_search_state = SessionServiceSearchState::Start;
        }

        //client
        self.api.client.reset();
        self.client_inferred_service_id = APP_ID_NONE;
        self.client_disco_state = AppIdDiscoveryState::AppIdDiscoStateNone;

        //3rd party cleaning — DOCUMENTED-DEFERRED (tpsession unported)

        self.init_tpPackets = 0;
        self.resp_tpPackets = 0;

        //scan_flags leg — DOCUMENTED-DEFERRED (hsessions are HttpSessionIds)

        self.clear_session_flags(APPID_SESSION_SERVICE_DETECTED | APPID_SESSION_CLIENT_DETECTED | APPID_SESSION_SSL_SESSION | APPID_SESSION_HTTP_SESSION | APPID_SESSION_APP_REINSPECT);
    }

    /// Ground h:812-814 `void set_shadow_traffic_bits(uint32_t lv_bits)`.
    pub fn set_shadow_traffic_bits(&mut self, bits: u32) {
        self.appid_shadow_traffic_bits = bits;
    }

    /// Ground h:817-819 `void reset_shadow_traffic_bits()`.
    pub fn reset_shadow_traffic_bits(&mut self) {
        self.appid_shadow_traffic_bits = 0;
    }

    /// Ground h:827-829 `void set_shadow_traffic_publishing_appid(AppId id)`.
    pub fn set_shadow_traffic_publishing_appid(&mut self, id: AppId) {
        self.shadow_traffic_appid = id;
    }

    /// Ground h:832-834 `AppId get_shadow_traffic_publishing_appid() const`.
    pub fn get_shadow_traffic_publishing_appid(&self) -> AppId {
        self.shadow_traffic_appid
    }

    /// Ground h:875-877 `void set_previous_shadow_traffic_bits(uint32_t lv_bits)`.
    pub fn set_previous_shadow_traffic_bits(&mut self, bits: u32) {
        self.appid_previous_shadow_traffic_bits = bits;
    }

    /// Ground h:881 `uint32_t get_previous_shadow_traffic_bits()`.
    pub fn get_previous_shadow_traffic_bits(&self) -> u32 {
        self.appid_previous_shadow_traffic_bits
    }

    /// Ground cc:1484-1516 `void check_shadow_traffic_bits(AppId id, uint32_t& shadow_bits, AppId& publishing_appid, bool& is_publishing_set)`.
    pub fn check_shadow_traffic_bits(
        &self,
        id: AppId,
        shadow_bits: &mut u32,
        publishing_appid: &mut AppId,
        is_publishing_set: &mut bool,
    ) {
        if id > APP_ID_NONE {
            let attr_bits = self.odp_ctxt.get_app_info_mgr().get_attribute_bits(id);
            if attr_bits & crate::network_inspectors::appid::app_info_table::AppInfoAttributes::APPENCRYPTEDDNS != 0 {
                *shadow_bits |= crate::network_inspectors::appid::appid_types::SHADOW_TRAFFIC_TYPE_ENCRYPTED_DNS;
                if !*is_publishing_set {
                    *publishing_appid = id;
                    *is_publishing_set = true;
                }
            }
            if attr_bits & crate::network_inspectors::appid::app_info_table::AppInfoAttributes::APPEVASIVEVPN != 0 {
                *shadow_bits |= crate::network_inspectors::appid::appid_types::SHADOW_TRAFFIC_TYPE_EVASIVE_VPN;
                if !*is_publishing_set {
                    *publishing_appid = id;
                    *is_publishing_set = true;
                }
            }
            if attr_bits & crate::network_inspectors::appid::app_info_table::AppInfoAttributes::APPMULTIHOPPROXY != 0 {
                *shadow_bits |= crate::network_inspectors::appid::appid_types::SHADOW_TRAFFIC_TYPE_MULTIHOP_PROXY;
                if !*is_publishing_set {
                    *publishing_appid = id;
                    *is_publishing_set = true;
                }
            }
        }
    }

    /// Ground cc:1519-1544 `void process_shadow_traffic_appids()`.
    ///
    /// Wall note: `set_shadow_traffic_bits` + `publish_shadow_traffic_event`
    /// legs are ported; `publish_shadow_traffic_event` itself needs
    /// `api.asd` (AppIdSessionData, DOCUMENTED-DEFERRED).
    pub fn process_shadow_traffic_appids(&mut self) {
        let mut shadow_bits: u32 = 0;
        let mut publishing_appid: AppId = APP_ID_NONE;
        let mut is_publishing_set = false;

        let service_id = self.api.application_ids[0];
        let payload_id = self.api.application_ids[2];
        let client_id = self.api.application_ids[1];
        let misc_id = self.api.application_ids[3];

        if service_id > 0 {
            self.check_shadow_traffic_bits(service_id, &mut shadow_bits, &mut publishing_appid, &mut is_publishing_set);
        }
        if payload_id > 0 {
            self.check_shadow_traffic_bits(payload_id, &mut shadow_bits, &mut publishing_appid, &mut is_publishing_set);
        }
        if client_id > 0 {
            self.check_shadow_traffic_bits(client_id, &mut shadow_bits, &mut publishing_appid, &mut is_publishing_set);
        }
        if misc_id > 0 {
            self.check_shadow_traffic_bits(misc_id, &mut shadow_bits, &mut publishing_appid, &mut is_publishing_set);
        }

        if shadow_bits != 0 {
            self.set_shadow_traffic_bits(shadow_bits);
            self.set_shadow_traffic_publishing_appid(publishing_appid);
            // publish_shadow_traffic_event — DOCUMENTED-DEFERRED (api.asd unported)
        }
    }

    /// Ground h:871-873 `uint32_t get_shadow_traffic_bits()`.
    pub fn get_shadow_traffic_bits(&self) -> u32 {
        self.appid_shadow_traffic_bits
    }

    /// Ground cc:1557-1576 `void handle_http2_stream_end_event(const int64_t stream_id)`.
    ///
    /// Wall notes: `api.dsessions` leg DOCUMENTED-DEFERRED (port has no
    /// dsessions map); APPID_LOG leg DOCUMENTED-DEFERRED.
    pub fn handle_http2_stream_end_event(&mut self, stream_id: i64) {
        // hsessions leg: erase the session whose httpx_stream_id matches.
        let mut i = 0;
        while i < self.api.hsessions.len() {
            if self.api.hsessions[i].stream_id == stream_id {
                self.api.hsessions.remove(i);
                break;
            }
            i += 1;
        }
        // dsessions leg — DOCUMENTED-DEFERRED (no port dsessions map)
    }

    /// Ground cc:495-546 `void update_encrypted_app_id(AppId service_id)`.
    pub fn update_encrypted_app_id(&mut self, service_id: AppId) {
        if service_id == APP_ID_HTTP {
            if self.misc_app_id == ApplicationIds::NSIIOPS as AppId
                || self.misc_app_id == APP_ID_DDM_SSL
                || self.misc_app_id == APP_ID_MSFT_GC_SSL
                || self.misc_app_id == APP_ID_SF_APPLIANCE_MGMT
            {
                return;
            }
            self.misc_app_id = APP_ID_HTTPS;
        } else if service_id == APP_ID_SMTP {
            self.misc_app_id = ApplicationIds::SMTPS as AppId;
        } else if service_id == ApplicationIds::NNTP as AppId {
            self.misc_app_id = ApplicationIds::NNTPS as AppId;
        } else if service_id == ApplicationIds::IMAP as AppId {
            self.misc_app_id = ApplicationIds::IMAPS as AppId;
        } else if service_id == ApplicationIds::SHELL as AppId {
            self.misc_app_id = ApplicationIds::SSHELL as AppId;
        } else if service_id == ApplicationIds::LDAP as AppId {
            self.misc_app_id = ApplicationIds::LDAPS as AppId;
        } else if service_id == APP_ID_FTP_DATA {
            self.misc_app_id = ApplicationIds::FTPSDATA as AppId;
        } else if service_id == ApplicationIds::FTP as AppId {
            self.misc_app_id = APP_ID_FTPS;
        } else if service_id == APP_ID_TELNET {
            self.misc_app_id = ApplicationIds::TELNETS as AppId;
        } else if service_id == ApplicationIds::IRC as AppId {
            self.misc_app_id = APP_ID_IRCS;
        } else if service_id == ApplicationIds::POP3 as AppId {
            self.misc_app_id = ApplicationIds::POP3S as AppId;
        } else if service_id == APP_ID_HTTP3 || service_id == APP_ID_SMB_OVER_QUIC {
            self.misc_app_id = APP_ID_QUIC;
        }
    }

    /// Ground h:772-775 `void set_consumed_ha_data(bool val)`.
    pub fn set_consumed_ha_data(&mut self, val: bool) {
        self.consumed_ha_data = val;
    }

    /// Ground cc:1423-1483 `void publish_appid_event(AppidChangeBits&, const Packet&, bool, uint32_t)` — flag-setting legs only.
    ///
    /// Wall notes: `p.flow->set_attr(STASH_APPID_DATA, &api)` needs Packet
    /// (DOCUMENTED-DEFERRED); `DataBus::publish(AppIdEventIds::ANY_CHANGE, ...)`
    /// needs `AppIdInspector::get_pub_id()` (DOCUMENTED-DEFERRED);
    /// `tsession->set_tls_host_published(true)` needs TlsSession
    /// (DOCUMENTED-DEFERRED); APPID_LOG legs DOCUMENTED-DEFERRED.
    pub fn publish_appid_event_flags(&mut self, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        if !self.api.flags.published {
            change_bits[crate::pub_sub::appid_events::AppidChangeBit::APPID_CREATED_BIT as usize] = true;
            self.api.flags.published = true;
        }

        if self.consumed_ha_data {
            // consumed_ha_data leg: get_http_session + get_tls_host — DOCUMENTED-DEFERRED
            self.consumed_ha_data = false;
        }

        if !self.api.flags.finished {
            // ground: !(api.flags.finished || api.is_appid_inspecting_session())
            // is_appid_inspecting_session is DOCUMENTED-DEFERRED (cc:253-313).
            change_bits[crate::pub_sub::appid_events::AppidChangeBit::APPID_DISCOVERY_FINISHED_BIT as usize] = true;
            self.api.flags.finished = true;
        }

        if (self.flags & APPID_SESSION_DO_NOT_DECRYPT) != 0 {
            self.clear_session_flags(APPID_SESSION_DO_NOT_DECRYPT);
        }
    }

    /// Ground cc:399-439 `void check_ssl_detection_restart(AppidChangeBits&, const ThirdPartyAppIdContext*)`.
    ///
    /// Wall notes: `flow->is_proxied()` leg ported via raw pointer deref;
    /// `odp_ctxt.is_appid_cpu_profiler_running()` + cpu profiler table entry
    /// DOCUMENTED-DEFERRED; APPID_LOG leg DOCUMENTED-DEFERRED.
    pub fn check_ssl_detection_restart(&mut self, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        // Ground cc:402-403: if (get_session_flags(APPID_SESSION_DECRYPTED) or
        // !flow->is_proxied()) return;  — continue only when NOT decrypted AND proxied.
        // The flow null case folds to the ground's NOT-proxied return.
        if (self.flags & APPID_SESSION_DECRYPTED) != 0 {
            return;
        }
        let proxied = if self.flow.is_null() {
            false
        } else {
            // SAFETY: flow is non-null (checked above); Flow::is_proxied is a plain bool read.
            unsafe { (*self.flow).is_proxied() }
        };
        if !proxied {
            return;
        }

        let service_id = self.pick_service_app_id();
        let is_ssl = Self::is_service_over_ssl(service_id);

        if (self.flags & APPID_SESSION_ENCRYPTED) != 0 || is_ssl {
            self.set_session_flags(APPID_SESSION_DECRYPTED);
            self.encrypted.service_id = service_id;
            self.encrypted.payload_id = self.pick_ss_payload_app_id();
            self.encrypted.client_id = self.pick_ss_client_app_id();
            self.encrypted.misc_id = self.pick_ss_misc_app_id();
            self.encrypted.referred_id = self.pick_ss_referred_payload_app_id();

            // cpu profiler legs — DOCUMENTED-DEFERRED

            self.reinit_session_data(change_bits);

            // APPID_LOG leg — DOCUMENTED-DEFERRED

            if is_ssl {
                self.set_session_flags(APPID_SESSION_APP_REINSPECT_SSL);
            }
        }
    }

    /// Ground cc:488-494 `void check_app_detection_restart(AppidChangeBits&, const ThirdPartyAppIdContext*)`.
    pub fn check_app_detection_restart(&mut self, change_bits: &mut crate::pub_sub::appid_events::AppidChangeBits) {
        self.check_ssl_detection_restart(change_bits);
        // check_tunnel_detection_restart — DOCUMENTED-DEFERRED (needs get_current_http_session, WALL)
    }
}
