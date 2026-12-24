//! Ground-behavior twin: extractor_dns getters (extractor_dns.cc:36-163).
//! Proves the unit-15 getters-only slice: the 19 static getters take
//! &DnsResponseEvent / &Flow directly (the port event's own getters are
//! stubs, so the twin asserts DELEGATION IDENTITY — getter(&ev) ==
//! ev.get_x() — not non-zero values, unit-12 convention), get_proto keys
//! the 2-entry TCP/UDP pkt_type table, and both field maps carry the
//! ground's membership (order-verbatim). NOT an identity pin.

use snort3::flow::flow::Flow;
use snort3::network_inspectors::extractor::extractor_dns::*;
use snort3::pub_sub::dns_events::DnsResponseEvent;

#[test]
fn numeric_getters_delegate() {
    let ev = DnsResponseEvent::new();
    // ground cc:36-58: uint64_t getters over u16/u8 port faces.
    // Delegation identity + stub leg (port faces return 0).
    assert_eq!(get_trans_id(&ev), ev.get_trans_id() as u64);
    assert_eq!(get_qclass(&ev), ev.get_query_class() as u64);
    assert_eq!(get_qtype(&ev), ev.get_query_type() as u64);
    assert_eq!(get_rcode(&ev), ev.get_rcode() as u64);
    assert_eq!(get_Z(&ev), ev.get_z() as u64);
    // stub leg: every port face is 0 -> every ground u64 is 0
    assert_eq!(get_trans_id(&ev), 0);
    assert_eq!(get_qclass(&ev), 0);
    assert_eq!(get_qtype(&ev), 0);
    assert_eq!(get_rcode(&ev), 0);
    assert_eq!(get_Z(&ev), 0);
}

#[test]
fn buf_getters_delegate() {
    let ev = DnsResponseEvent::new();
    // ground cc:82-145: &str / bool faces. Delegation identity only —
    // the port event's getters are stubs (unit 12 convention).
    assert_eq!(get_query(&ev), ev.get_query());
    assert_eq!(get_qclass_name(&ev), ev.get_query_class_name());
    assert_eq!(get_qtype_name(&ev), ev.get_query_type_name());
    assert_eq!(get_rcode_name(&ev), ev.get_rcode_name());
    assert_eq!(get_AA(&ev), ev.get_aa());
    assert_eq!(get_TC(&ev), ev.get_tc());
    assert_eq!(get_RD(&ev), ev.get_rd());
    assert_eq!(get_RA(&ev), ev.get_ra());
    assert_eq!(get_answers(&ev), ev.get_answers());
    assert_eq!(get_TTLs(&ev), ev.get_ttls());
    assert_eq!(get_rejected(&ev), ev.get_rejected());
    assert_eq!(get_auth(&ev), ev.get_auth());
    assert_eq!(get_addl(&ev), ev.get_addl());
}

#[test]
fn get_proto_two_entry_map() {
    // ground cc:70-74: pkttype_to_protocol = {TCP, UDP} ONLY.
    // Discriminants (decode_data.h:45-48 / decode_data.rs:13-23): TCP=2, UDP=3.
    assert_eq!(PKTTYPE_TO_PROTOCOL, [(PKT_TYPE_TCP, "TCP"), (PKT_TYPE_UDP, "UDP")]);
    assert_eq!(PKT_TYPE_TCP, 2);
    assert_eq!(PKT_TYPE_UDP, 3);

    let mut flow = Flow::default();
    flow.pkt_type = PKT_TYPE_TCP;
    assert_eq!(get_proto(&flow), "TCP");
    flow.pkt_type = PKT_TYPE_UDP;
    assert_eq!(get_proto(&flow), "UDP");
    // unknown pkt_type -> "" (ground cc:79)
    flow.pkt_type = 99;
    assert_eq!(get_proto(&flow), "");
    // IP (1) is NOT in the dns map (unlike extractor_conn's 4-entry table)
    flow.pkt_type = 1;
    assert_eq!(get_proto(&flow), "");
}

#[test]
fn sub_num_map_membership() {
    // ground cc:61-68, order-verbatim (5 entries)
    let num: Vec<_> = sub_num_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(num, vec!["trans_id", "qclass", "qtype", "rcode", "Z"]);

    // value tags identify the ground's getter per key
    let num_tags: Vec<_> = sub_num_getters()
        .into_iter()
        .map(|(_, t)| t)
        .collect();
    assert_eq!(
        num_tags,
        vec![
            ExtractorDnsGetter::TransId,
            ExtractorDnsGetter::Qclass,
            ExtractorDnsGetter::Qtype,
            ExtractorDnsGetter::Rcode,
            ExtractorDnsGetter::Z,
        ]
    );
}

#[test]
fn sub_buf_map_membership() {
    // ground cc:147-163, order-verbatim (14 entries)
    let buf: Vec<_> = sub_buf_getters().into_iter().map(|(k, _)| k).collect();
    assert_eq!(
        buf,
        vec![
            "proto",
            "query",
            "qclass_name",
            "qtype_name",
            "rcode_name",
            "AA",
            "TC",
            "RD",
            "RA",
            "answers",
            "TTLs",
            "rejected",
            "auth",
            "addl",
        ]
    );

    let buf_tags: Vec<_> = sub_buf_getters()
        .into_iter()
        .map(|(_, t)| t)
        .collect();
    assert_eq!(
        buf_tags,
        vec![
            ExtractorDnsGetter::Proto,
            ExtractorDnsGetter::Query,
            ExtractorDnsGetter::QclassName,
            ExtractorDnsGetter::QtypeName,
            ExtractorDnsGetter::RcodeName,
            ExtractorDnsGetter::AA,
            ExtractorDnsGetter::TC,
            ExtractorDnsGetter::RD,
            ExtractorDnsGetter::RA,
            ExtractorDnsGetter::Answers,
            ExtractorDnsGetter::TTLs,
            ExtractorDnsGetter::Rejected,
            ExtractorDnsGetter::Auth,
            ExtractorDnsGetter::Addl,
        ]
    );
}