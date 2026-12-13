//! ipobj unit-2 twin — the port_scan ipobj wall-free struct faces
//! (PORTRANGE / PORTSET / IP_PORT / IPSET + ipset_new / ipset_add /
//! ipset_contains). The twin re-parses the GROUND header mechanically
//! and compares every face; it does NOT re-assert the values from memory.

use std::fs;

use snort3::network_inspectors::port_scan::ipobj::*;
use snort3::sfip::sf_cidr::SfCidr;
use snort3::sfip::sf_ip::SfIp;

fn ground(path: &str) -> String {
    fs::read_to_string(path).expect("ground header missing")
}

const GROUND_IPOBJH: &str = "/opt/data/snort3-src/src/network_inspectors/port_scan/ipobj.h";

#[test]
fn ground_identity() {
    let h = ground(GROUND_IPOBJH);
    assert_eq!(h.lines().count(), 86, "ipobj.h 86 L");
    assert_eq!(h.len(), 2373, "ipobj.h 2373 B");
}

#[test]
fn struct_fields_match_ground() {
    let h = ground(GROUND_IPOBJH);
    // PORTRANGE: port_lo, port_hi (h :39-:40)
    let pr = h.split("struct PORTRANGE").nth(1).unwrap();
    assert!(pr.contains("unsigned port_lo"), "PORTRANGE.port_lo");
    assert!(pr.contains("unsigned port_hi"), "PORTRANGE.port_hi");
    // IP_PORT: ip, portset, notflag (h :50-:52)
    let ip = h.split("struct IP_PORT").nth(1).unwrap();
    assert!(ip.contains("snort::SfCidr ip"), "IP_PORT.ip");
    assert!(ip.contains("PORTSET portset"), "IP_PORT.portset");
    assert!(ip.contains("char notflag"), "IP_PORT.notflag");
    // IPSET: ip_list (h :56)
    let ipset = h.split("struct IPSET").nth(1).unwrap();
    assert!(ipset.contains("SF_LIST ip_list"), "IPSET.ip_list");
    // PORTSET: port_list (h :44)
    let ps = h.split("struct PORTSET").nth(1).unwrap();
    assert!(ps.contains("SF_LIST port_list"), "PORTSET.port_list");
}

#[test]
fn struct_sizes() {
    use std::mem;
    // PORTRANGE = 2 x u32 = 8 bytes.
    assert_eq!(mem::size_of::<PortRange>(), 8, "PortRange is 2 x u32");
    // PortRange field offsets.
    assert_eq!(mem::offset_of!(PortRange, port_lo), 0);
    assert_eq!(mem::offset_of!(PortRange, port_hi), 4);
}

#[test]
fn ipset_new_starts_empty() {
    let s = ipset_new();
    assert_eq!(s.ip_list.count(), 0, "fresh ipset is empty");
}

#[test]
fn ipset_add_tail_then_head_order() {
    // ipset_add cc :95/:97: notflag → head, normal → tail.
    let mut s = ipset_new();
    let mut a = SfCidr::default();
    a.set_str("10.0.0.0");
    let mut ps = PortSet::default();
    ps.add(80, 80);

    assert_eq!(ipset_add(&mut s, &a, &ps, 0), 0, "normal add returns 0");
    let mut b = SfCidr::default();
    b.set_str("10.0.1.0");
    assert_eq!(ipset_add(&mut s, &b, &ps, 1), 0, "notflag add returns 0");

    // notflag (head) first, then normal (tail).
    assert_eq!(s.ip_list.count(), 2, "two entries");
    let mut cur = snort3::utils::sflsq::ListCursor::default();
    let first = s.ip_list.first(&mut cur).copied().unwrap();
    let fp: &IpPort = unsafe { &*first };
    assert_eq!(fp.notflag, 1, "head entry is the notflag one (cc :95)");
}

#[test]
fn ipset_contains_wildcard_and_range() {
    let mut s = ipset_new();
    let mut a = SfCidr::default();
    a.set_str("10.0.0.0/8");
    let mut ps = PortSet::default();
    ps.add(20, 25);
    ipset_add(&mut s, &a, &ps, 0);

    let ip = SfIp::default();
    // set_str on SfIp for 10.1.2.3
    let mut ip10 = SfIp::default();
    ip10.set_str("10.1.2.3");

    // wildcard: port_hi == 0 → match any port (cc :136)
    let mut ps2 = PortSet::default();
    ps2.add(0, 0);
    let mut s2 = ipset_new();
    ipset_add(&mut s2, &a, &ps2, 0);
    assert!(ipset_contains(&s2, &ip10, None), "wildcard port matches");
    assert!(ipset_contains(&s2, &ip10, Some(9999)), "wildcard matches any port");

    // range match (cc :137)
    assert!(ipset_contains(&s, &ip10, Some(22)), "port 22 in [20,25]");
    assert!(ipset_contains(&s, &ip10, Some(25)), "port 25 in [20,25]");
    assert!(!ipset_contains(&s, &ip10, Some(19)), "port 19 not in [20,25]");
    assert!(!ipset_contains(&s, &ip10, Some(26)), "port 26 not in [20,25]");

    // wrong IP → no match
    let mut ip11 = SfIp::default();
    ip11.set_str("11.1.2.3");
    assert!(!ipset_contains(&s, &ip11, Some(22)), "wrong IP no match");

    let _ = ip;  // silence
}

#[test]
fn ipset_contains_notflag_excludes() {
    // cc :138-:139: a notflag item that matches → return 0 (excluded).
    let mut s = ipset_new();
    let mut a = SfCidr::default();
    a.set_str("10.0.0.0/8");
    let mut ps = PortSet::default();
    ps.add(20, 25);
    ipset_add(&mut s, &a, &ps, 1);  // notflag

    let mut ip10 = SfIp::default();
    ip10.set_str("10.1.2.3");
    assert!(!ipset_contains(&s, &ip10, Some(22)), "notflag match excludes");
}
