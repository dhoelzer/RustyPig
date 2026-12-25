//! Parity twin for unit C1: AppIdSession struct + ctor fold.
//! Ground: network_inspectors/appid/appid_session.h:307-390 + cc:140-162.
//! Crate name is `snort3`.

use snort3::framework::codec::ip_protocol::PROTO_NOT_SET;
use snort3::network_inspectors::appid::app_info_table::APP_ID_NONE;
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

