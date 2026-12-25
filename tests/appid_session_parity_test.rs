//! Parity twin for unit C1: AppIdSession struct + ctor fold.
//! Ground: network_inspectors/appid/appid_session.h:307-390 + cc:140-162.
//! Crate name is `snort3`.

use snort3::framework::codec::ip_protocol::PROTO_NOT_SET;
use snort3::network_inspectors::appid::app_info_table::APP_ID_NONE;
use snort3::network_inspectors::appid::appid_flow_data::AppIdFlowData;
use snort3::network_inspectors::appid::appid_session_api::HttpSessionIds;
use snort3::network_inspectors::appid::appid_types::{APPID_SESSION_FUTURE_FLOW, APPID_SESSION_APP_REINSPECT, APPID_SESSION_APP_REINSPECT_SSL, APPID_SESSION_SPDY_SESSION, APPID_SESSION_CHP_INSPECTING, APPID_SESSION_FIRST_PKT_CACHE_MATCHED, APPID_SESSION_SERVICE_DETECTED};
use snort3::network_inspectors::appid::appid_session::{APP_ID_HTTP, APP_ID_SSL_CLIENT};
use snort3::network_inspectors::appid::appid_config::OdpContext;
use snort3::network_inspectors::appid::appid_session::AppIdSession;
use snort3::network_inspectors::appid::appid_types::{
    AppIdDiscoveryState, FirstPktAppIdDiscovered, MatchedTlsType, SessionServiceSearchState,
};
use snort3::sfip::sf_ip::SfIp;

/// Ground ctor cc:140-162: proto/ip/port/asid land verbatim; odp_ctxt_version
/// mirrors odp_ctxt.get_version() (cc:158).
#[test]
fn session_ctor_basic_fields() {
    let odp = OdpContext::default();
    let ip = SfIp::new();
    let s = AppIdSession::new(PROTO_NOT_SET, &ip, 443, &odp, 77);
    assert_eq!(s.protocol, PROTO_NOT_SET, "cc:153 protocol(proto)");
    assert_eq!(s.initiator_port, 443, "cc:152 initiator_port(port)");
    assert_eq!(s.asid, 77, "cc:151 asid(asid)");
    assert_eq!(s.odp_ctxt_version, odp.get_version(), "cc:158 odp_ctxt_version");
    assert_eq!(s.api.initiator_ip.family, ip.family, "cc:154 api initiator_ip");
}

/// Ground member defaults h:340-376.
#[test]
fn session_ctor_member_defaults() {
    let odp = OdpContext::default();
    let s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert_eq!(s.flags, 0, "h:340 flags = 0");
    assert_eq!(s.client_disco_state, AppIdDiscoveryState::AppIdDiscoStateNone, "h:342");
    assert_eq!(s.service_search_state, SessionServiceSearchState::Start, "h:343");
    assert_eq!(s.misc_app_id, APP_ID_NONE, "h:346");
    assert_eq!(s.first_pkt_appid_prefix, FirstPktAppIdDiscovered::NoAppidFound, "h:356");
    assert_eq!(s.first_pkt_service_id, 0, "h:353");
    assert_eq!(s.expected_external_app_id, APP_ID_NONE, "h:358");
    assert_eq!(s.matched_tls_type, MatchedTlsType::MatchedTlsNone, "h:363");
    assert!(!s.is_external_server, "h:365");
    assert_eq!(s.tp_app_id, APP_ID_NONE, "h:370");
    assert_eq!(s.tp_payload_app_id, APP_ID_NONE, "h:371");
    assert!(!s.tp_app_id_deferred, "h:372");
    assert_eq!(s.snort_protocol_id, 0, "h:375 UNKNOWN_PROTOCOL_ID");
    assert_eq!(s.my_inferred_svcs_ver, 0, "h:381");
    assert!(s.flow_data.is_empty(), "h:339 empty map");
    assert!(s.service_candidates.is_empty(), "h:345");
    assert!(s.client_candidates.is_empty(), "h:362");
}

/// Ground ctor cc:148 `FlowData(inspector_id)` — the composed base seat
/// carries the ONE process-global inspector_id (h:411, static unsigned,
/// initial 0, set once by init() h:414). Every AppIdSession shares the SAME
/// id — ground never re-allocates it per session.
#[test]
fn session_base_flow_data_seat() {
    let odp = OdpContext::default();
    let s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    let s2 = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    // Ground: inspector_id is ONE static (h:411); both sessions get the same.
    assert_eq!(s.base.get_id(), s2.base.get_id(), "h:411 one static inspector_id");
    // And it is a real allocated id (create_flow_data_id returns ++counter).
    assert!(s.base.get_id() >= 1, "cc:148 create_flow_data_id allocates >= 1");
}

/// Ground cc:713-735 set_client_appid_data: id <= APP_ID_NONE or APP_ID_HTTP returns early;
/// SSL_CLIENT + QUIC service folds to QUIC; priority guard; version sets; unpublished flag.
#[test]
fn session_set_client_appid_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    // id <= APP_ID_NONE returns
    s.set_client_appid_data(APP_ID_NONE, Some("test"), true);
    assert_eq!(s.api.client.get_id(), APP_ID_NONE, "cc:715 id <= APP_ID_NONE returns");

    // id == APP_ID_HTTP returns
    s.set_client_appid_data(APP_ID_HTTP, Some("test"), true);
    assert_eq!(s.api.client.get_id(), APP_ID_NONE, "cc:715 id == APP_ID_HTTP returns");

    // valid id sets
    s.set_client_appid_data(676, Some("1.0"), true);  // APP_ID_HTTP is 676, but we already returned above
    // Actually 676 IS APP_ID_HTTP, so this returns too. Use a different id.
    s.set_client_appid_data(1296, Some("2.0"), true);  // APP_ID_SSL_CLIENT
    assert_eq!(s.api.client.get_id(), 1296, "cc:726 valid id sets");
    assert_eq!(s.api.client.get_version(), Some("2.0"), "cc:732 version sets");

    // published=false sets client_info_unpublished
    s.set_client_appid_data(1296, Some("3.0"), false);
    assert!(s.client_info_unpublished, "cc:734 published=false sets flag");
}

/// Ground cc:747-758 set_payload_appid_data: id <= APP_ID_NONE returns; priority guard; sets id + version.
#[test]
fn session_set_payload_appid_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    s.set_payload_appid_data(APP_ID_NONE, Some("test"));
    assert_eq!(s.api.payload.get_id(), APP_ID_NONE, "cc:749 id <= APP_ID_NONE returns");

    s.set_payload_appid_data(42, Some("1.0"));
    assert_eq!(s.api.payload.get_id(), 42, "cc:755 sets id");
    assert_eq!(s.api.payload.get_version(), Some("1.0"), "cc:756 sets version");
}

/// Ground cc:759-776 set_service_appid_data: id <= APP_ID_NONE returns; APP_ID_HTTP sets
/// client_inferred_service_id; otherwise updates service descriptor.
#[test]
fn session_set_service_appid_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    s.set_service_appid_data(APP_ID_NONE, Some("test"));
    assert_eq!(s.api.service.get_id(), APP_ID_NONE, "cc:761 id <= APP_ID_NONE returns");

    s.set_service_appid_data(APP_ID_HTTP, Some("1.0"));
    assert_eq!(s.client_inferred_service_id, APP_ID_HTTP, "cc:765-767 HTTP sets inferred");
    assert_eq!(s.api.service.get_id(), APP_ID_NONE, "cc:768 HTTP returns without setting service");

    s.set_service_appid_data(676, Some("2.0"));  // APP_ID_HTTP again
    assert_eq!(s.client_inferred_service_id, APP_ID_HTTP, "cc:765-767 already set, no change");

    s.set_service_appid_data(1234, Some("3.0"));  // valid service id
    assert_eq!(s.api.service.get_id(), 1234, "cc:771 updates service");
    assert_eq!(s.api.service.get_version(), Some("3.0"), "cc:771 version");
}

/// Ground cc:1330-1345 set_tp_app_id: deferred flag from AppInfoTableEntry.flags.
#[test]
fn session_set_tp_app_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    // No entry for id 9999, so deferred stays false
    s.set_tp_app_id(9999);
    assert_eq!(s.tp_app_id, 9999, "cc:1333 sets tp_app_id");
    assert!(!s.tp_app_id_deferred, "cc:1338 no entry => deferred false");
}

/// Ground cc:1346-1361 set_tp_payload_app_id: same shape as set_tp_app_id.
#[test]
fn session_set_tp_payload_app_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    s.set_tp_payload_app_id(8888);
    assert_eq!(s.tp_payload_app_id, 8888, "cc:1349 sets tp_payload_app_id");
    assert!(!s.tp_payload_app_id_deferred, "cc:1354 no entry => deferred false");
}

/// Ground h:596-604 set/get_client_inferred_service_id.
#[test]
fn session_client_inferred_service_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert_eq!(s.get_client_inferred_service_id(), APP_ID_NONE, "ctor default");
    s.set_client_inferred_service_id(42);
    assert_eq!(s.get_client_inferred_service_id(), 42, "h:596-599 set");
}

/// Ground cc:804-812 add_flow_data: returns -1 if id present, 0 on success.
#[test]
fn session_add_flow_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    let data = Box::leak(Box::new(AppIdFlowData::new()));
    let ptr: *mut AppIdFlowData = data;

    assert_eq!(s.add_flow_data(ptr, 1), 0, "cc:808 first add succeeds");
    assert_eq!(s.add_flow_data(ptr, 1), -1, "cc:806 duplicate id returns -1");
    assert_eq!(s.add_flow_data(ptr, 2), 0, "cc:808 different id succeeds");
}

/// Ground cc:814-824 get_flow_data: returns null if absent.
#[test]
fn session_get_flow_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    assert!(s.get_flow_data(99).is_null(), "cc:822 absent id returns null");

    let data = Box::leak(Box::new(AppIdFlowData::new()));
    let data_ptr: *mut AppIdFlowData = data;
    s.add_flow_data(data_ptr, 42);
    assert_eq!(s.get_flow_data(42) as usize, data_ptr as usize, "cc:818 present id returns pointer");
}

/// Ground cc:826-834 free_flow_data: clears the map.
#[test]
fn session_free_flow_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    let data = Box::leak(Box::new(AppIdFlowData::new()));
    s.add_flow_data(data, 1);
    s.add_flow_data(data, 2);
    assert_eq!(s.flow_data.len(), 2);

    s.free_flow_data();
    assert!(s.flow_data.is_empty(), "cc:833 map cleared");
}

/// Ground cc:836-845 free_flow_data_by_id: removes one entry.
#[test]
fn session_free_flow_data_by_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    let data = Box::leak(Box::new(AppIdFlowData::new()));
    s.add_flow_data(data, 1);
    s.add_flow_data(data, 2);

    s.free_flow_data_by_id(1);
    assert!(s.get_flow_data(1).is_null(), "cc:842 removed");
    assert!(!s.get_flow_data(2).is_null(), "cc:842 other entries kept");
}

/// Ground cc:847-859 free_flow_data_by_mask: removes entries matching mask.
#[test]
fn session_free_flow_data_by_mask() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    let data = Box::leak(Box::new(AppIdFlowData::new()));
    s.add_flow_data(data, 0b1010);
    s.add_flow_data(data, 0b0101);
    s.add_flow_data(data, 0b1111);

    s.free_flow_data_by_mask(0b1010);
    assert!(s.get_flow_data(0b1010).is_null(), "cc:853 mask bit set removed");
    assert!(s.get_flow_data(0b1111).is_null(), "cc:853 mask bit set removed");
    assert!(!s.get_flow_data(0b0101).is_null(), "cc:855 mask bit clear kept");
}

/// Ground cc:861-868 add_flow_data_id: returns -1 if service_detector set.
#[test]
fn session_add_flow_data_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    let svc = Box::leak(Box::new(()));
    let svc_ptr: *mut () = svc;

    assert_eq!(s.add_flow_data_id(443, svc_ptr), 0, "cc:865 first add succeeds");
    assert_eq!(s.api.service.service_port, 443, "cc:866 set_service_port");

    // Second call returns -1 because service_detector is now set
    assert_eq!(s.add_flow_data_id(80, svc_ptr), -1, "cc:863 already set returns -1");
}

/// Ground h:418 get_session_flags: returns (flags & get_flags).
#[test]
fn session_get_session_flags() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert_eq!(s.get_session_flags(APPID_SESSION_FUTURE_FLOW), 0, "ctor flags = 0");
    s.flags = APPID_SESSION_FUTURE_FLOW | APPID_SESSION_APP_REINSPECT;
    assert_eq!(s.get_session_flags(APPID_SESSION_FUTURE_FLOW), APPID_SESSION_FUTURE_FLOW, "h:418 mask");
    assert_eq!(s.get_session_flags(APPID_SESSION_APP_REINSPECT_SSL), 0, "h:418 not set");
}

/// Ground cc:777-780 is_svc_server_only: resp_pkts_before_init > max_packet_before_server_only.
#[test]
fn session_is_svc_server_only() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert!(!s.is_svc_server_only(), "cc:779 default 0 > max is false");
    s.resp_pkts_before_init = odp.max_packet_before_server_only + 1;
    assert!(s.is_svc_server_only(), "cc:779 above threshold");
}

/// Ground cc:782-787 is_svc_taking_too_much_time: compound condition.
#[test]
fn session_is_svc_taking_too_much_time() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert!(!s.is_svc_taking_too_much_time(), "cc:784 default false");

    // init_pkts_without_reply > max_packet_service_fail_ignore_bytes
    s.init_pkts_without_reply = odp.max_packet_service_fail_ignore_bytes + 1;
    assert!(s.is_svc_taking_too_much_time(), "cc:784 first clause");
}

/// Ground cc:789-792 is_midstream_svc_taking_too_much_time.
#[test]
fn session_is_midstream_svc_taking_too_much_time() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert!(!s.is_midstream_svc_taking_too_much_time(), "cc:791 default 0 >= max is false when max > 0");
    s.srv_midstream_packet_inspected = odp.max_midstream_packet_before_service_fail;
    assert!(s.is_midstream_svc_taking_too_much_time(), "cc:791 at threshold");
}

/// Ground cc:1169-1175 get_http_session: None if out of range.
#[test]
fn session_get_http_session() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert!(s.get_http_session(0).is_none(), "cc:1173 empty hsessions");

    s.api.hsessions.push(HttpSessionIds::new());
    assert!(s.get_http_session(0).is_some(), "cc:1171 present");
    assert!(s.get_http_session(1).is_none(), "cc:1173 out of range");
}

/// Ground cc:1189-1207 get_matching_http_session: matches on stream_id.
#[test]
fn session_get_matching_http_session() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    let mut hs = HttpSessionIds::new();
    hs.stream_id = 42;
    s.api.hsessions.push(hs);

    assert!(s.get_matching_http_session(99).is_none(), "cc:1206 no match");
    let (idx, m) = s.get_matching_http_session(42).expect("cc:1201 match");
    assert_eq!(idx, 0);
    assert_eq!(m.stream_id, 42);
}

/// Ground cc:1226-1228 delete_all_http_sessions: clears hsessions.
#[test]
fn session_delete_all_http_sessions() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.api.hsessions.push(HttpSessionIds::new());
    s.api.hsessions.push(HttpSessionIds::new());
    assert_eq!(s.api.hsessions.len(), 2);

    s.delete_all_http_sessions();
    assert!(s.api.hsessions.is_empty(), "cc:1227 cleared");
}

/// Ground h:416-417 set/clear_session_flags.
#[test]
fn session_set_clear_session_flags() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.set_session_flags(APPID_SESSION_CHP_INSPECTING);
    assert!(s.get_session_flags(APPID_SESSION_CHP_INSPECTING) != 0, "h:416 set");
    s.clear_session_flags(APPID_SESSION_CHP_INSPECTING);
    assert_eq!(s.get_session_flags(APPID_SESSION_CHP_INSPECTING), 0, "h:417 clear");
}

/// Ground cc:1152-1160 clear_http_flags: clears CHP_INSPECTING unless SPDY.
#[test]
fn session_clear_http_flags() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.set_session_flags(APPID_SESSION_CHP_INSPECTING);
    s.clear_http_flags();
    assert_eq!(s.get_session_flags(APPID_SESSION_CHP_INSPECTING), 0, "cc:1156 cleared");

    // SPDY session: not cleared
    s.set_session_flags(APPID_SESSION_CHP_INSPECTING | APPID_SESSION_SPDY_SESSION);
    s.clear_http_flags();
    assert!(s.get_session_flags(APPID_SESSION_CHP_INSPECTING) != 0, "cc:1153 spdy keeps flag");
}

/// Ground cc:1162-1167 clear_http_data: resets the first session's ids.
#[test]
fn session_clear_http_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);

    // Empty hsessions: no-op
    s.clear_http_data();

    let mut hs = HttpSessionIds::new();
    hs.client.set_id(676);
    hs.payload.set_id(200);
    s.api.hsessions.push(hs);

    s.clear_http_data();
    assert_eq!(s.api.hsessions[0].client.get_id(), 0, "cc:1166 client reset");
    assert_eq!(s.api.hsessions[0].payload.get_id(), 0, "cc:1166 payload reset");
}

/// Ground h:419-425 set_service_detected / is_service_detected etc.
#[test]
fn session_detection_flags() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert!(!s.is_service_detected(), "h:420 default false");
    s.set_service_detected();
    assert!(s.is_service_detected(), "h:419 set");
    assert!(!s.is_client_detected(), "h:423 default false");
    s.set_client_detected();
    assert!(s.is_client_detected(), "h:422 set");
    assert!(!s.is_decrypted(), "h:425 default false");
}

/// Ground cc:893-955 pick_service_app_id: alpn wins first.
#[test]
fn session_pick_service_app_id_alpn() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.api.service.set_alpn_service_app_id(676);
    assert_eq!(s.pick_service_app_id(), 676, "cc:897 alpn wins");
}

/// Ground cc:900-913 pick_service_app_id: service detected branch.
#[test]
fn session_pick_service_app_id_detected() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.set_service_detected();
    s.api.service.set_id(80);
    assert_eq!(s.pick_service_app_id(), 80, "cc:904 service id wins");

    // No service id: falls to first_pkt_service_id
    let mut s2 = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s2.set_service_detected();
    s2.first_pkt_service_id = 443;
    assert_eq!(s2.pick_service_app_id(), 443, "cc:906 first_pkt wins");
}

/// Ground cc:940-950 pick_service_app_id: encrypted fallback.
#[test]
fn session_pick_service_app_id_encrypted() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.set_service_detected();
    s.encrypted.service_id = 22;
    assert_eq!(s.pick_service_app_id(), 22, "cc:949 encrypted fallback");
}

/// Ground cc:915-925 is_tp_appid_available: true when no ctxt.
#[test]
fn session_is_tp_appid_available() {
    let odp = OdpContext::default();
    let s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert!(s.is_tp_appid_available(), "cc:924 no ctxt -> true");
}

/// Ground cc:956-971 pick_ss_misc_app_id: misc_app_id wins.
#[test]
fn session_pick_ss_misc_app_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.misc_app_id = 99;
    assert_eq!(s.pick_ss_misc_app_id(), 99, "cc:963 misc wins");

    // HTTP2 service -> NONE
    let mut s2 = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s2.api.service.set_id(2889);
    s2.misc_app_id = 99;
    assert_eq!(s2.pick_ss_misc_app_id(), 0, "cc:958 http2 -> NONE");
}

/// Ground cc:973-1015 pick_ss_client_app_id: client id wins.
#[test]
fn session_pick_ss_client_app_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.api.client.set_id(50);
    assert_eq!(s.pick_ss_client_app_id(), 50, "cc:1005 client id wins");
}

/// Ground cc:973-1015 pick_ss_client_app_id: first_pkt_client_id fallback.
#[test]
fn session_pick_ss_client_app_id_first_pkt() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.first_pkt_client_id = 77;
    assert_eq!(s.pick_ss_client_app_id(), 77, "cc:1010 first_pkt client wins");
}

/// Ground h:654-660 use_eve_client_app_id: false when no eve id.
#[test]
fn session_use_eve_client_app_id() {
    let odp = OdpContext::default();
    let s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert!(!s.use_eve_client_app_id(), "h:656 no eve id -> false");
}

/// Ground cc:1030-1088 pick_ss_payload_app_id: payload id wins.
#[test]
fn session_pick_ss_payload_app_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.api.payload.set_id(55);
    assert_eq!(s.pick_ss_payload_app_id_with(676), 55, "cc:1064 payload wins");

    // HTTP2 service -> NONE
    assert_eq!(s.pick_ss_payload_app_id_with(2889), 0, "cc:1032 http2 -> NONE");
}

/// Ground cc:1096-1107 pick_ss_referred_payload_app_id: referred wins.
#[test]
fn session_pick_ss_referred_payload_app_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.encrypted.referred_id = 88;
    assert_eq!(s.pick_ss_referred_payload_app_id(), 88, "cc:1106 encrypted referred wins");

    // HTTP2 -> NONE
    s.api.service.set_id(2889);
    assert_eq!(s.pick_ss_referred_payload_app_id(), 0, "cc:1098 http2 -> NONE");
}

/// Ground cc:1017-1029 check_first_pkt_tp_payload_app_id.
#[test]
fn session_check_first_pkt_tp_payload() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.flags |= APPID_SESSION_FIRST_PKT_CACHE_MATCHED;
    s.first_pkt_payload_id = 10;
    s.tp_payload_app_id = 20;
    assert_eq!(s.check_first_pkt_tp_payload_app_id(), 20, "cc:1023 tp wins");
}

/// Ground cc:1108-1113 set_ss_application_ids: service+client+payload+misc+referred.
#[test]
fn session_set_ss_application_ids() {
    use snort3::pub_sub::appid_events::{AppidChangeBits, AppidChangeBit};
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    let mut cb: AppidChangeBits = [false; 24];
    s.set_ss_application_ids(676, 50, 55, 99, 88, &mut cb);
    assert_eq!(s.api.application_ids[0], 676, "cc:470 service set");
    assert_eq!(s.api.application_ids[1], 50, "cc:501 client set");
    assert_eq!(s.api.application_ids[2], 55, "cc:490 payload set");
    assert_eq!(s.api.application_ids[3], 99, "cc:473 misc set");
    assert_eq!(s.api.application_ids[4], 88, "cc:479 referred set");
    assert!(cb[AppidChangeBit::APPID_SERVICE_BIT as usize], "cc:521 service bit");
    assert!(cb[AppidChangeBit::APPID_CLIENT_BIT as usize], "cc:504 client bit");
}

/// Ground cc:1128-1133 set_application_ids_service: only service changes.
#[test]
fn session_set_application_ids_service() {
    use snort3::pub_sub::appid_events::{AppidChangeBits, AppidChangeBit};
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    let mut cb: AppidChangeBits = [false; 24];
    s.set_application_ids_service(80, &mut cb);
    assert_eq!(s.api.application_ids[0], 80, "cc:518 service set");
    assert!(cb[AppidChangeBit::APPID_SERVICE_BIT as usize], "cc:521 service bit");
}

/// Ground cc:794-803 delete_session_data: resets service/client/payload.
#[test]
fn session_delete_session_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.api.service.set_id(676);
    s.api.client.set_id(50);
    s.api.payload.set_id(55);
    s.delete_session_data();
    assert_eq!(s.api.service.get_id(), 0, "cc:796 service reset");
    assert_eq!(s.api.client.get_id(), 0, "cc:797 client reset");
    assert_eq!(s.api.payload.get_id(), 0, "cc:798 payload reset");
}

/// Ground cc:1135-1150 reset_session_data: resets tp ids + change bits.
#[test]
fn session_reset_session_data() {
    use snort3::pub_sub::appid_events::{AppidChangeBits, AppidChangeBit};
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.tp_payload_app_id = 55;
    s.tp_app_id = 50;
    let mut cb: AppidChangeBits = [true; 24];
    s.reset_session_data(&mut cb);
    assert_eq!(s.tp_payload_app_id, -1, "cc:1140 tp_payload UNKNOWN");
    assert_eq!(s.tp_app_id, -1, "cc:1141 tp_app UNKNOWN");
    assert!(cb[AppidChangeBit::APPID_RESET_BIT as usize], "cc:1149 reset bit");
}

/// Ground cc:870-892 stop_service_inspection_core: sets SERVICE_DETECTED.
#[test]
fn session_stop_service_inspection_core() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.api.payload.set_id(0);
    s.stop_service_inspection_core();
    assert_eq!(s.service_disco_state as u32, 2, "cc:884 disco FINISHED");
    assert_eq!(s.api.payload.get_id(), -1, "cc:886 payload UNKNOWN");
    assert!((s.flags & APPID_SESSION_SERVICE_DETECTED) != 0, "cc:889 SERVICE_DETECTED");
}

/// Ground service_ssl.cc:652-677 is_service_over_ssl: HTTPS/SSL/QUIC/HTTP3 true.
#[test]
fn session_is_service_over_ssl() {
    assert!(AppIdSession::is_service_over_ssl(1122), "service_ssl.cc:659 HTTPS");
    assert!(AppIdSession::is_service_over_ssl(847), "service_ssl.cc:670 SSL");
    assert!(AppIdSession::is_service_over_ssl(4023), "service_ssl.cc:671 QUIC");
    assert!(AppIdSession::is_service_over_ssl(4667), "service_ssl.cc:672 HTTP3");
    assert!(!AppIdSession::is_service_over_ssl(676), "service_ssl.cc:676 HTTP false");
    assert!(!AppIdSession::is_service_over_ssl(50), "service_ssl.cc:676 DNS false");
}

/// Ground cc:294-344 reinit_session_data: resets misc/service/client.
#[test]
fn session_reinit_session_data() {
    use snort3::pub_sub::appid_events::AppidChangeBits;
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.misc_app_id = 676;
    s.api.service.set_id(676);
    s.api.client.set_id(50);
    let mut cb: AppidChangeBits = [false; 24];
    s.reinit_session_data(&mut cb);
    assert_eq!(s.misc_app_id, 0, "cc:296 misc NONE");
    assert_eq!(s.api.service.get_id(), 0, "cc:308 service reset");
    assert_eq!(s.api.client.get_id(), 0, "cc:316 client reset");
    assert_eq!(s.init_tpPackets, 0, "cc:321 init_tpPackets 0");
}

/// Ground h:812-814 set_shadow_traffic_bits + h:817-819 reset.
#[test]
fn session_shadow_traffic_bits_set_reset() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.set_shadow_traffic_bits(0x0F);
    assert_eq!(s.appid_shadow_traffic_bits, 0x0F, "h:814 bits set");
    s.reset_shadow_traffic_bits();
    assert_eq!(s.appid_shadow_traffic_bits, 0, "h:819 bits reset");
}

/// Ground h:827-834 set/get_shadow_traffic_publishing_appid.
#[test]
fn session_shadow_traffic_publishing_appid() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.set_shadow_traffic_publishing_appid(676);
    assert_eq!(s.get_shadow_traffic_publishing_appid(), 676, "h:833 appid");
}

/// Ground h:875-881 set/get_previous_shadow_traffic_bits.
#[test]
fn session_previous_shadow_traffic_bits() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.set_previous_shadow_traffic_bits(0x10);
    assert_eq!(s.get_previous_shadow_traffic_bits(), 0x10, "h:881 prev bits");
}

/// Ground h:871-873 get_shadow_traffic_bits.
#[test]
fn session_get_shadow_traffic_bits() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert_eq!(s.get_shadow_traffic_bits(), 0, "h:873 default 0");
    s.set_shadow_traffic_bits(0x04);
    assert_eq!(s.get_shadow_traffic_bits(), 0x04, "h:873 set 0x04");
}

/// Ground cc:1557-1576 handle_http2_stream_end_event: erases matching hsessions.
#[test]
fn session_handle_http2_stream_end_event() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.api.hsessions.push(HttpSessionIds {
        client: Default::default(),
        payload: Default::default(),
        referred_payload_app_id: 0,
        misc_app_id: 0,
        stream_id: 42,
    });
    s.api.hsessions.push(HttpSessionIds {
        client: Default::default(),
        payload: Default::default(),
        referred_payload_app_id: 0,
        misc_app_id: 0,
        stream_id: 99,
    });
    assert_eq!(s.api.hsessions.len(), 2);
    s.handle_http2_stream_end_event(42);
    assert_eq!(s.api.hsessions.len(), 1, "cc:1565 erased stream 42");
    assert_eq!(s.api.hsessions[0].stream_id, 99, "cc:1565 remaining stream 99");
}

/// Ground cc:495-546 update_encrypted_app_id: HTTP->HTTPS, SMTP->SMTPS, etc.
#[test]
fn session_update_encrypted_app_id() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    s.update_encrypted_app_id(676);  // APP_ID_HTTP
    assert_eq!(s.misc_app_id, 1122, "cc:509 HTTP->HTTPS");
    s.update_encrypted_app_id(836);  // APP_ID_SMTP
    assert_eq!(s.misc_app_id, 1112, "cc:512 SMTP->SMTPS");
    s.update_encrypted_app_id(1111);  // APP_ID_DDM_SSL guard: HTTP should NOT overwrite
    // misc_app_id is now 1112 (SMTPS), not DDM_SSL, so HTTP would overwrite
    // Actually test the guard: set misc to DDM_SSL first
    s.misc_app_id = 1111;  // APP_ID_DDM_SSL
    s.update_encrypted_app_id(676);  // APP_ID_HTTP
    assert_eq!(s.misc_app_id, 1111, "cc:500-505 DDM_SSL guard");
}

/// Ground cc:1423-1483 publish_appid_event_flags: sets CREATED_BIT + DISCOVERY_FINISHED_BIT.
#[test]
fn session_publish_appid_event_flags() {
    use snort3::pub_sub::appid_events::{AppidChangeBit, AppidChangeBits};
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    let mut cb: AppidChangeBits = [false; 24];
    s.publish_appid_event_flags(&mut cb);
    assert!(cb[AppidChangeBit::APPID_CREATED_BIT as usize], "cc:1438 CREATED_BIT set");
    assert!(cb[AppidChangeBit::APPID_DISCOVERY_FINISHED_BIT as usize], "cc:1458 DISCOVERY_FINISHED_BIT set");
    assert!(s.api.flags.published, "cc:1439 published=true");
    assert!(s.api.flags.finished, "cc:1459 finished=true");
}

/// Ground h:907/h:772-775 consumed_ha_data set/get.
#[test]
fn session_consumed_ha_data() {
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    assert!(!s.consumed_ha_data, "h:907 default false");
    s.set_consumed_ha_data(true);
    assert!(s.consumed_ha_data, "h:774 set true");
}

/// Ground cc:399-439 check_ssl_detection_restart: sets DECRYPTED + encrypted ids.
#[test]
fn session_check_ssl_detection_restart() {
    use snort3::pub_sub::appid_events::AppidChangeBits;
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    // flow is null, so is_proxied() folds to false -> early return
    let mut cb: AppidChangeBits = [false; 24];
    s.check_ssl_detection_restart(&mut cb);
    // With null flow, the method returns early (not proxied)
    assert_eq!(s.flags & (1 << 17), 0, "null flow -> early return");
}

/// Ground cc:488-494 check_app_detection_restart: delegates to check_ssl_detection_restart.
#[test]
fn session_check_app_detection_restart() {
    use snort3::pub_sub::appid_events::AppidChangeBits;
    let odp = OdpContext::default();
    let mut s = AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0);
    let mut cb: AppidChangeBits = [false; 24];
    s.check_app_detection_restart(&mut cb);
    // With null flow, check_ssl_detection_restart returns early
    assert_eq!(s.flags & (1 << 17), 0, "delegated early return");
}

/// Ground ctor cc:154 `api(*(new AppIdSessionApi(this, *ip)))` — the api
/// seat stores the initiator IP.
#[test]
fn session_api_initiator_ip() {
    let mut ip = SfIp::new();
    ip.set_addr_str("10.1.2.3");
    let odp = OdpContext::default();
    let s = AppIdSession::new(PROTO_NOT_SET, &ip, 0, &odp, 0);
    assert_eq!(s.api.initiator_ip, ip, "cc:154 api.initiator_ip = *ip");
}

