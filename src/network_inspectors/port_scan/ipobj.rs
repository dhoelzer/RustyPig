//! ipobj helpers — ported from network_inspectors/port_scan/ipobj.h.
//!
//! The four ipobj data structs (PORTRANGE / PORTSET / IP_PORT / IPSET)
//! and the ipset list-op faces (ipset_new / ipset_add / ipset_contains).
//! Ground ipobj.h is 86 L / 2373 B / md5 fa720824ff377f0159735ed412bdca22;
//! ipobj.cc 459 L / 10700 B.
//!
//! DEVIATIONS (unit 2 scope — the parse faces are deferred):
//! - ipset_parse (cc :387) + the port/ip parse helpers (port_parse cc :240,
//!   ip_parse cc :303) are NOT landed — they need the tokenizer/string face
//!   (check_ipv6 cc :182, check_delimiter cc :195, search_mask cc :170).
//! - The C stores heap IP_PORT*/PORTRANGE* pointers in the SF_LIST
//!   (ipobj.h :44/:56); Rust SfList is impl<T: Copy> (sflsq.rs:34), so the
//!   payload slot carries a raw pointer (*mut IpPort / *mut PortRange) and
//!   IpSet/PortSet OWN the pointed-to values in a Vec arena. This mirrors
//!   the C pointer-in-list semantics without the heap-calloc/free traffic.
//!   RAW-POINTER LAWS: the raw fields bind to locals before any &mut call;
//!   the arena outlives the list within each set.
//! - ipset_contains' `void* port` (a raw u16 pointer, cc :111-:115) lands
//!   as Option<u16> (None = wildcard, mirroring the C `port == nullptr`).
//! - ipset_free (cc :63-:78) is NOT a face: Rust drop releases the arenas.

#![allow(dead_code)]

use crate::sfip::sf_cidr::SfCidr;
use crate::sfip::sf_ip::SfIp;
use crate::sfip::sf_returns::SfIpRet;
use crate::utils::sflsq::{ListCursor, SfList};

/// PORTRANGE (ipobj.h :37-:41) — unsigned port_lo, unsigned port_hi.
/// DEVIATION: C `unsigned` (u32) rides u32; ground cc :137 compares
/// portu (u16) against port_lo/port_hi with the implicit widening.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortRange {
    pub port_lo: u32,  // ipobj.h :39
    pub port_hi: u32,  // ipobj.h :40
}

/// PORTSET (ipobj.h :43-:45) — SF_LIST port_list of PORTRANGE*.
/// DEVIATION: the C list payload is PORTRANGE* (heap, portset_add cc :159);
/// Rust carries *mut PortRange in the list and owns the values in `arena`.
/// DEVIATION: no Debug derive — the landed SfList (sflsq.rs:34) does not
/// implement Debug.
#[derive(Default)]
pub struct PortSet {
    pub port_list: SfList<*mut PortRange>,  // ipobj.h :44 (SF_LIST port_list)
    arena: Vec<PortRange>,                  // owns the pointed-to values
}

impl PortSet {
    /// portset_add (cc :153-:167): append a PORTRANGE to the tail.
    /// Returns 0 on success; the C returns -1 on a null portset (cc :156-:157),
    /// which Rust maps to an always-present set.
    pub fn add(&mut self, port_lo: u32, port_hi: u32) -> i32 {
        // cc :159 snort_calloc + cc :161-:162 field fill; the arena push is
        // the calloc. Re-bind the pointer AFTER the push (the Vec may have
        // reallocated, invalidating any earlier &mut).
        self.arena.push(PortRange { port_lo, port_hi });
        let idx = self.arena.len() - 1;
        let p = &mut self.arena[idx] as *mut PortRange;
        self.port_list.add_tail(p);  // cc :164 sflist_add_tail
        0  // cc :166 return 0
    }
}

/// IP_PORT (ipobj.h :48-:52) — SfCidr ip, PORTSET portset, char notflag.
/// DEVIATION: the C stores a heap IP_PORT* in the ip_list (ipset_add cc :88);
/// Rust carries *mut IpPort and IpSet owns the values in `arena`.
/// DEVIATION: no Debug derive — the landed SfList does not implement Debug.
#[derive(Default)]
pub struct IpPort {
    pub ip: SfCidr,                 // ipobj.h :50 (snort::SfCidr ip)
    pub portset: PortSet,           // ipobj.h :51 (PORTSET portset)
    pub notflag: i8,                // ipobj.h :52 (char notflag)
}

/// IPSET (ipobj.h :55-:57) — SF_LIST ip_list of IP_PORT*.
/// DEVIATION: the C list payload is IP_PORT* (heap, ipset_add cc :88);
/// Rust carries *mut IpPort in the list and owns the values in `arena`.
/// DEVIATION: no Debug derive — the landed SfList does not implement Debug.
#[derive(Default)]
pub struct IpSet {
    pub ip_list: SfList<*mut IpPort>,  // ipobj.h :56 (SF_LIST ip_list)
    arena: Vec<IpPort>,                // owns the pointed-to values
}

/// ipset_new (cc :56-:61): snort_calloc + sflist_init.
pub fn ipset_new() -> IpSet {
    IpSet::default()
}

/// ipset_add (cc :81-:101): append an IP_PORT to the set. notflag items
/// go to the HEAD (cc :95, "test NOT items 1st"), normal items to the TAIL
/// (cc :97). Returns 0 on success; the C returns -1 on a null ipset
/// (cc :83-:84), which Rust maps to an always-present set.
/// DEVIATION: the C `void* vport` is a PORTSET* (cc :86); Rust takes the
/// PortSet by value and deep-copies it into the owned IpPort (the C copies
/// the PORTSET struct pointer-wise, cc :89).
pub fn ipset_add(ipset: &mut IpSet, ip: &SfCidr, vport: &PortSet, notflag: i8) -> i32 {
    let mut p = IpPort::default();
    p.ip = *ip;  // cc :88 p->ip.set(*ip) — Rust SfCidr is Copy
    // cc :89 p->portset = *portset — deep-copy the port ranges into the arena.
    let mut cur = ListCursor::default();
    let mut pr = vport.port_list.first(&mut cur).copied();
    while let Some(ptr) = pr {
        // RAW-POINTER LAW: bind the pointed-to value to a local.
        let range = unsafe { *ptr };
        p.portset.add(range.port_lo, range.port_hi);
        pr = vport.port_list.next(&mut cur).copied();
    }
    p.notflag = notflag;  // cc :90 p->notflag = (char)notflag

    ipset.arena.push(p);
    let idx = ipset.arena.len() - 1;
    let p = &mut ipset.arena[idx] as *mut IpPort;
    if notflag != 0 {
        ipset.ip_list.add_head(p);  // cc :95 sflist_add_head
    } else {
        ipset.ip_list.add_tail(p);  // cc :97 sflist_add_tail
    }
    0  // cc :100 return 0
}

/// ipset_contains (cc :103-:145): does the set contain ip:port?
/// DEVIATIONS:
/// - `port` (C `void*`, cc :79/:111) lands as Option<u16>; None = wildcard
///   (mirrors the C `port == nullptr` → portu = 0, cc :114-:115).
/// - The C walks IP_PORT* and PORTRANGE* via sflist_first/sflist_next
///   (cc :120-:123, :127-:130); Rust walks SfList<*mut _> via ListCursor,
///   binding each raw pointer to a local before use (RAW-POINTER LAW).
pub fn ipset_contains(ipset: &IpSet, ip: &SfIp, port: Option<u16>) -> bool {
    let portu = port.unwrap_or(0);  // cc :111-:115
    let mut cur_ip = ListCursor::default();
    let mut pptr = ipset.ip_list.first(&mut cur_ip).copied();
    while let Some(pp) = pptr {
        // RAW-POINTER LAW: bind the IP_PORT to a local.
        let ip_port: &IpPort = unsafe { &*pp };
        // cc :123 p->ip.contains(ip) == SFIP_CONTAINS
        if ip_port.ip.contains(Some(ip)) == SfIpRet::Contains {
            let mut cur_port = ListCursor::default();
            let mut rptr = ip_port.portset.port_list.first(&mut cur_port).copied();
            while let Some(r) = rptr {
                // RAW-POINTER LAW: bind the PORTRANGE to a local.
                let range: &PortRange = unsafe { &*r };
                // cc :136-:137: wildcard port_hi == 0, OR port in [lo, hi]
                if range.port_hi == 0
                    || (portu as u32 >= range.port_lo && portu as u32 <= range.port_hi)
                {
                    if ip_port.notflag != 0 {
                        return false;  // cc :139 notflag → no match
                    }
                    return true;  // cc :141 match
                }
                rptr = ip_port.portset.port_list.next(&mut cur_port).copied();
            }
        }
        pptr = ipset.ip_list.next(&mut cur_ip).copied();
    }
    false  // cc :145 return 0
}