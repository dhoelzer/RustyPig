//! ipobj unit-2 twin — the port_scan ipobj wall-free struct faces
//! (PORTRANGE / PORTSET / IP_PORT / IPSET + ipset_new / ipset_add /
//! ipset_contains). The twin re-parses the GROUND header mechanically
//! and compares every face; it does NOT re-assert the values from memory.

use std::fs;

use snort3::network_inspectors::port_scan::ipobj::*;
use snort3::sfip::sf_cidr::SfCidr;
use snort3::sfip::sf_ip::SfIp;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn ground(path: &str) -> String {
    fs::read_to_string(path).expect("ground header missing")
}

#[expect(non_snake_case)]
fn GROUND_IPOBJH() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/ipobj.h", ground_base())).as_str()
}

#[test]
fn ground_identity() {
    let h = ground(GROUND_IPOBJH());
    assert_eq!(h.lines().count(), 86, "ipobj.h 86 L");
    assert_eq!(h.len(), 2373, "ipobj.h 2373 B");
}

#[test]
fn struct_fields_match_ground() {
    let h = ground(GROUND_IPOBJH());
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

/* ======================================================================
 * U72 — ipobj.cc parse faces (cc :148-:459): check_delimiter, port_parse,
 * ip_parse, ipset_parse. Ground ipobj.cc 459 L / 10700 B /
 * md5 b3437a9a0aafa368b3e465859a26fb45 (pinned in-test below).
 * ====================================================================== */

#[expect(non_snake_case)]
fn GROUND_IPOBJCC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/ipobj.cc", ground_base())).as_str()
}

#[test]
fn u72_ground_identity() {
    // House law: shell out to md5sum; never a pure-Rust MD5 copy.
    let cc = ground(GROUND_IPOBJCC());
    assert_eq!(cc.lines().count(), 459, "ipobj.cc 459 L");
    assert_eq!(cc.len(), 10700, "ipobj.cc 10700 B");
    let out = std::process::Command::new("md5sum")
        .arg(GROUND_IPOBJCC())
        .output()
        .expect("md5sum");
    let md5 = String::from_utf8_lossy(&out.stdout);
    assert!(
        md5.starts_with("b3437a9a0aafa368b3e465859a26fb45"),
        "ipobj.cc md5: {md5}"
    );
}

#[test]
fn u72_port_parse_single_and_range() {
    // cc :240-:301: "80" → one range 80:80; "80:90" → 80:90.
    let mut ps = PortSet::default();
    assert_eq!(port_parse(b"80", &mut ps), Ok(()), "single port ok");
    assert_eq!(ps.port_list.count(), 1, "one range");
    let mut cur = snort3::utils::sflsq::ListCursor::default();
    let p = ps.port_list.first(&mut cur).copied().unwrap();
    let r: &PortRange = unsafe { &*p };
    assert_eq!((r.port_lo, r.port_hi), (80, 80), "80:80");

    let mut ps2 = PortSet::default();
    assert_eq!(port_parse(b"80:90", &mut ps2), Ok(()), "range ok");
    let mut cur2 = snort3::utils::sflsq::ListCursor::default();
    let p2 = ps2.port_list.first(&mut cur2).copied().unwrap();
    let r2: &PortRange = unsafe { &*p2 };
    assert_eq!((r2.port_lo, r2.port_hi), (80, 90), "80:90");
}

#[test]
fn u72_port_parse_errors() {
    // cc :275-:279: "0:0" → -2. cc :280-:286: "90:80" → -3.
    let mut ps = PortSet::default();
    assert_eq!(port_parse(b"0:0", &mut ps), Err(-2), "0:0 is -2");
    let mut ps2 = PortSet::default();
    assert_eq!(port_parse(b"90:80", &mut ps2), Err(-3), "reversed is -3");
    let mut ps3 = PortSet::default();
    assert_eq!(port_parse(b"70000", &mut ps3), Err(-3), "out of bounds is -3");
    let mut ps4 = PortSet::default();
    assert_eq!(port_parse(b"0:65535", &mut ps4), Err(-4), "full set is -4");
    // empty token → Ok (cc :243-:248).
    let mut ps5 = PortSet::default();
    assert_eq!(port_parse(b"", &mut ps5), Ok(()), "empty ok");
}

#[test]
fn u72_ip_parse_ip_only() {
    // cc :303-:385: "10.0.0.0/8" → one wildcard range (0:0), notflag 0.
    let (cidr, notflag, portset) = ip_parse("10.0.0.0/8").expect("parse ok");
    assert_eq!(notflag, 0, "no notflag");
    assert_eq!(portset.port_list.count(), 1, "one range (the 0:0 filler)");
    let mut cur = snort3::utils::sflsq::ListCursor::default();
    let p = portset.port_list.first(&mut cur).copied().unwrap();
    let r: &PortRange = unsafe { &*p };
    assert_eq!((r.port_lo, r.port_hi), (0, 0), "wildcard filler 0:0");
    let _ = cidr;
}

#[test]
fn u72_ip_parse_with_ports() {
    // "10.0.0.0/8#20:25" → range 20:25, notflag 0.
    let (_cidr, notflag, portset) = ip_parse("10.0.0.0/8#20:25").expect("parse ok");
    assert_eq!(notflag, 0, "no notflag");
    assert_eq!(portset.port_list.count(), 1, "one range");
    let mut cur = snort3::utils::sflsq::ListCursor::default();
    let p = portset.port_list.first(&mut cur).copied().unwrap();
    let r: &PortRange = unsafe { &*p };
    assert_eq!((r.port_lo, r.port_hi), (20, 25), "20:25");
}

#[test]
fn u72_ip_parse_notflag() {
    // cc :309-:317: leading '!' → notflag 1.
    let (_cidr, notflag, _portset) = ip_parse("!10.0.0.0/8").expect("parse ok");
    assert_eq!(notflag, 1, "notflag set");
}

#[test]
fn u72_ipset_parse_single() {
    // cc :387-:459: "10.0.0.0/8#20:25" → one item, 0.
    let mut s = ipset_new();
    assert_eq!(ipset_parse(&mut s, "10.0.0.0/8#20:25"), 0, "single parse ok");
    assert_eq!(s.ip_list.count(), 1, "one item");
    // The item matches 10.1.2.3:22.
    let mut ip10 = SfIp::default();
    ip10.set_str("10.1.2.3");
    assert!(ipset_contains(&s, &ip10, Some(22)), "10.1.2.3:22 contained");
    assert!(!ipset_contains(&s, &ip10, Some(30)), "10.1.2.3:30 not contained");
}

#[test]
fn u72_ipset_parse_comma_list() {
    // "10.0.0.0/8#20,10.1.0.0/16#30" → two items.
    let mut s = ipset_new();
    assert_eq!(ipset_parse(&mut s, "10.0.0.0/8#20,10.1.0.0/16#30"), 0, "comma list ok");
    assert_eq!(s.ip_list.count(), 2, "two items");
    let mut ip10 = SfIp::default();
    ip10.set_str("10.0.0.1");
    assert!(ipset_contains(&s, &ip10, Some(20)), "first item matches :20");
    let mut ip11 = SfIp::default();
    ip11.set_str("10.1.1.1");
    assert!(ipset_contains(&s, &ip11, Some(30)), "second item matches :30");
}

#[test]
fn u72_ipset_parse_bracket_list() {
    // "[10.0.0.0/8#20],[10.1.0.0/16#30]" → two items (check_delimiter inserts
    // the ',' after each top-level ']').
    let mut s = ipset_new();
    assert_eq!(ipset_parse(&mut s, "[10.0.0.0/8#20],[10.1.0.0/16#30]"), 0, "bracket list ok");
    assert_eq!(s.ip_list.count(), 2, "two items");
    let mut ip10 = SfIp::default();
    ip10.set_str("10.0.0.1");
    assert!(ipset_contains(&s, &ip10, Some(20)), "bracket first matches :20");
}

#[test]
fn u72_ipset_parse_notflag_set() {
    // cc :401-:405 + cc :432: the leading '!' sets set_not_flag=1, and the
    // item's own '!' sets item_not_flag=1; ipset_add XORs them (1^1=0), so
    // the item is INCLUDED (the two '!' cancel). A list-level '!' alone
    // (no per-item '!') XORs to 1 → excluded.
    let mut s = ipset_new();
    assert_eq!(ipset_parse(&mut s, "!10.0.0.0/8#20"), 0, "notflag set parse ok");
    let mut ip10 = SfIp::default();
    ip10.set_str("10.1.2.3");
    assert!(ipset_contains(&s, &ip10, Some(20)), "list '!' cancels item '!' → included");

    // An item-only '!' (no list-level '!') → item_not_flag=1, set_not_flag=0
    // → 1^0=1 → excluded.
    let mut s2 = ipset_new();
    assert_eq!(ipset_parse(&mut s2, "[!10.0.0.0/8#20]"), 0, "bracketed item notflag parse ok");
    let mut ip10b = SfIp::default();
    ip10b.set_str("10.1.2.3");
    assert!(!ipset_contains(&s2, &ip10b, Some(20)), "item-only '!' excludes");
}

#[test]
fn u72_ipset_parse_errors() {
    // cc :452-:456: no items → -7; unclosed bracket → -8.
    let mut s = ipset_new();
    assert_eq!(ipset_parse(&mut s, ""), -7, "empty is -7");
    let mut s2 = ipset_new();
    // "[10.0.0.0/8#20" opens a bracket that never closes → -8.
    assert_eq!(ipset_parse(&mut s2, "[10.0.0.0/8#20"), -8, "unclosed bracket is -8");
    // A bad port → ip_parse failure → -5.
    let mut s3 = ipset_new();
    assert_eq!(ipset_parse(&mut s3, "10.0.0.0/8#90:80"), -5, "bad port is -5");
}

#[test]
fn u72_check_delimiter_splits_on_comma() {
    // cc :195-:238: the C normalises the list; the net effect ipset_parse
    // depends on is the split on ','. Empty items are dropped.
    let items = check_delimiter("10.0.0.0/8#20,10.1.0.0/16#30");
    assert_eq!(items.len(), 2, "two items: {items:?}");
    assert_eq!(items[0], "10.0.0.0/8#20");
    assert_eq!(items[1], "10.1.0.0/16#30");
    // An empty item is dropped.
    let items2 = check_delimiter("10.0.0.0/8,");
    assert_eq!(items2.len(), 1, "trailing comma drops the empty item");
}
