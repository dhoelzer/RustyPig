//! Ground-behavior twin: extractor_conn getters (extractor_conn.cc:43-146).
//! Proves the unit-13 getters-only slice: the Flow-backed getters read real
//! landed Flow fields (value assertions, not delegation-only), the buf
//! getters delegate to EofEvent/ProtocolReference, and both field maps carry
//! the ground's membership (order-verbatim). NOT an identity pin.

use snort3::flow::flow::Flow;
use snort3::network_inspectors::extractor::extractor_conn::*;
use snort3::pub_sub::eof_event::EofEvent;
use snort3::stream::tcp::tcp_session::TcpSession;
use snort3::target_based::snort_protocols::ProtocolReference;

#[test]
fn orig_resp_pkts_delegate() {
    let mut flow = Flow::default();
    flow.flowstats.client_pkts = 7;
    flow.flowstats.server_pkts = 11;
    assert_eq!(get_orig_pkts(&flow), 7);
    assert_eq!(get_resp_pkts(&flow), 11);
}

#[test]
fn duration_delegates() {
    let mut flow = Flow::default();
    flow.last_data_seen = 1000;
    flow.flowstats.start_time.tv_sec = 990;
    assert_eq!(get_duration(&flow), 10);
    // zero-default leg: 0 - 0 == 0
    let flow0 = Flow::default();
    assert_eq!(get_duration(&flow0), 0);
}

#[test]
fn proto_map_membership() {
    // ground cc:115-121 order: TCP, UDP, IP, ICMP
    assert_eq!(
        PKTTYPE_TO_PROTOCOL,
        [(PKT_TYPE_TCP, "TCP"), (PKT_TYPE_UDP, "UDP"), (PKT_TYPE_IP, "IP"), (PKT_TYPE_ICMP, "ICMP")]
    );
    // ground discriminants (decode_data.h:45-48): TCP=2, UDP=3, IP=1, ICMP=4
    assert_eq!(PKT_TYPE_TCP, 2);
    assert_eq!(PKT_TYPE_UDP, 3);
    assert_eq!(PKT_TYPE_IP, 1);
    assert_eq!(PKT_TYPE_ICMP, 4);

    let mut flow = Flow::default();
    flow.pkt_type = PKT_TYPE_TCP;
    assert_eq!(get_proto(&flow), "TCP");
    flow.pkt_type = PKT_TYPE_UDP;
    assert_eq!(get_proto(&flow), "UDP");
    flow.pkt_type = PKT_TYPE_IP;
    assert_eq!(get_proto(&flow), "IP");
    flow.pkt_type = PKT_TYPE_ICMP;
    assert_eq!(get_proto(&flow), "ICMP");
    // unknown pkt_type -> "" (ground cc:126)
    flow.pkt_type = 99;
    assert_eq!(get_proto(&flow), "");
}

#[test]
fn tcp_bytes_delegate() {
    // ground cc:58-65: snd_nxt - iss, minus 1 when non-zero
    let mut tcpssn = TcpSession::new();
    tcpssn.client.iss = 100;
    tcpssn.client.snd_nxt = 150; // 50 bytes seen, snd_nxt = last+1
    assert_eq!(get_orig_bytes_tcp(&tcpssn), 49);
    // zero leg: snd_nxt == iss -> 0 (no -1)
    let tcpssn0 = TcpSession::new();
    assert_eq!(get_orig_bytes_tcp(&tcpssn0), 0);

    // ground cc:79-85: same shape on the server tracker
    let mut tcpssn2 = TcpSession::new();
    tcpssn2.server.iss = 200;
    tcpssn2.server.snd_nxt = 210;
    assert_eq!(get_resp_bytes_tcp(&tcpssn2), 9);
    let tcpssn20 = TcpSession::new();
    assert_eq!(get_resp_bytes_tcp(&tcpssn20), 0);
}

#[test]
fn orig_resp_bytes_legs() {
    let mut flow = Flow::default();
    let tcpssn = TcpSession::new();

    // null-session guard (ground cc:69-70, cc:89-90): Flow::default() has a
    // null session -> 0
    assert!(null_session_is_guarded(&flow));
    assert_eq!(get_orig_bytes(&flow, &tcpssn), 0);
    assert_eq!(get_resp_bytes(&flow, &tcpssn), 0);

    // TCP leg rides the tracker getters. Flow::session is a raw pointer the
    // getters do not dereference; set it to the session's address so the
    // guard reads non-null (matches ground's non-null session branch).
    flow.pkt_type = PKT_TYPE_TCP;
    flow.session = &tcpssn as *const TcpSession as *mut TcpSession;
    let mut tcpssn_live = TcpSession::new();
    tcpssn_live.client.iss = 10;
    tcpssn_live.client.snd_nxt = 20;
    tcpssn_live.server.iss = 30;
    tcpssn_live.server.snd_nxt = 40;
    flow.session = &tcpssn_live as *const TcpSession as *mut TcpSession;
    assert_eq!(get_orig_bytes(&flow, &tcpssn_live), 9);
    assert_eq!(get_resp_bytes(&flow, &tcpssn_live), 9);

    // non-TCP/UDP pkt_type -> 0 (ground cc:76, cc:97)
    flow.pkt_type = 99;
    assert_eq!(get_orig_bytes(&flow, &tcpssn_live), 0);
    assert_eq!(get_resp_bytes(&flow, &tcpssn_live), 0);
}

#[test]
fn eof_history_state_delegate() {
    let ev = EofEvent::new(std::ptr::null());
    // the port's EofEvent has no setters; defaults are empty strings
    assert_eq!(get_history(&ev), ev.get_history());
    assert_eq!(get_state(&ev), ev.get_state());
    assert_eq!(get_history(&ev), "");
    assert_eq!(get_state(&ev), "");
}

#[test]
fn service_delegates_via_proto_ref() {
    // ground cc:109-112: proto_ref->get_name(ssn_state.snort_protocol_id).
    // The port threads &ProtocolReference as a param (no main-conf
    // accessor in this slice).
    let proto_ref = ProtocolReference::new();
    let mut flow = Flow::default();
    // init seeds: 0=unknown, 3=tcp
    flow.ssn_state.snort_protocol_id = 3;
    assert_eq!(get_service(&proto_ref, &flow), "tcp");
    flow.ssn_state.snort_protocol_id = 0;
    assert_eq!(get_service(&proto_ref, &flow), "unknown");
}

#[test]
fn deferred_seats_return_zero() {
    // UDP byte legs (ground cc:73-74, cc:94-95): UdpSession is a placeholder
    // stub (payload_bytes_seen_client/server not landed) -> documented
    // deferred seat returning 0.
    let mut flow = Flow::default();
    let tcpssn = TcpSession::new();
    flow.pkt_type = PKT_TYPE_UDP;
    flow.session = &tcpssn as *const TcpSession as *mut TcpSession;
    assert_eq!(get_orig_bytes(&flow, &tcpssn), 0);
    assert_eq!(get_resp_bytes(&flow, &tcpssn), 0);
}

#[test]
fn num_and_buf_map_membership() {
    // ground cc:100-108, order-verbatim (5 entries)
    let num: Vec<_> = sub_num_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(num, vec!["orig_pkts", "resp_pkts", "duration", "orig_bytes", "resp_bytes"]);
    // ground cc:139-146, order-verbatim (4 entries)
    let buf: Vec<_> = sub_buf_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(buf, vec!["proto", "service", "history", "conn_state"]);

    // value tags identify the ground's getter per key
    let num_tags: Vec<_> = sub_num_getters()
        .into_iter()
        .map(|(_, t)| t)
        .collect();
    assert_eq!(
        num_tags,
        vec![
            ExtractorConnGetter::OrigPkts,
            ExtractorConnGetter::RespPkts,
            ExtractorConnGetter::Duration,
            ExtractorConnGetter::OrigBytes,
            ExtractorConnGetter::RespBytes,
        ]
    );
    let buf_tags: Vec<_> = sub_buf_getters().into_iter().map(|(_, t)| t).collect();
    assert_eq!(
        buf_tags,
        vec![
            ExtractorConnGetter::Proto,
            ExtractorConnGetter::Service,
            ExtractorConnGetter::History,
            ExtractorConnGetter::ConnState,
        ]
    );
}