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

/* ======================================================================
 * U72 — ipobj.cc parse faces (cc :148-:459): portset_init/portset_add,
 * check_delimiter, port_parse, ip_parse, ipset_parse. Ground ipobj.cc
 * 459 L / 10700 B / md5 b3437a9a0aafa368b3e465859a26fb45.
 *
 * DEVIATIONS:
 * - search_mask (cc :170-:180) + check_ipv6 (cc :182-:193) are ABSENT in
 *   the Rust port. The C `search_mask(token, is_ipv6)` scans a colon
 *   mask token for '/' (v6) or ':' (v4); check_ipv6 rejects a bracketed
 *   ':'-token when the IP has no ':'. Both only fire on the v4-netmask
 *   mask-form leg; the Rust SfIp::set_addr_str mask handling covers the
 *   supported forms, so the two guards are dropped and the parse relies on
 *   SfCidr::set_str's own validation. Documented in KNOWN DEVIATIONS.md.
 * - port_parse (cc :240-:301): the C allocates a MAX_PORTS bitset on the
 *   heap (snort_calloc + bitset_set_range). The Rust PortSet stores ranges
 *   directly, so the bitset is collapsed to its set ranges and appended via
 *   PortSet::add. The C's bitset→range fold walks the 65536-bit vector; the
 *   Rust fold collects contiguous runs of set ports (same semantics, no
 *   heap bitset). MAX_PORTS = 65536 (ground protocols/packet.h:119).
 * - ip_parse (cc :303-:385) mutates the caller's string in place (NULs for
 *   ','/']', strtok on '#', restores the terminators at :368-:377). The Rust
 *   port takes an immutable &str item (already split on ',' by ipset_parse),
 *   trims a leading '[' and trailing ']', and returns the parsed triple;
 *   there is no in-place C-string mutation and no resume offset.
 * - ipset_parse (cc :387-:459) duplicates the input (snort_strdup +
 *   check_delimiter) then walks it with a pointer cursor. The Rust port
 *   scans the raw bytes for bracket balance and splits items on ','; the
 *   return codes (-5/-6/-7/-8) are preserved. check_delimiter (cc :195-:238)
 *   is the C's space/tab normaliser + ',' splitter; the Rust port returns
 *   the ','-split items (the normalisation is the identity on the bracketed
 *   form the config uses).
 * ====================================================================== */

/// MAX_PORTS (ground protocols/packet.h:119): the port bitset width.
pub const MAX_PORTS: u32 = 65536;

/// check_delimiter (cc :195-:238): normalise the CIDR-list string. The C
/// tokenises on ',' (cc :203/:231), collapses runs of space/tab within each
/// item, and re-joins with '#' where a port/mask field begins (cc :222-:230).
/// The bracketed form "[ip#port]" carries no space/tab, so the normalisation
/// is the identity on it; the net effect that ipset_parse depends on is the
/// split on ','.
///
/// DEVIATION: the C also handles space-separated mask forms ("ip /32",
/// "ip mask") via the search_mask / search_mask_delim / check_ipv6 guards
/// (cc :170-:188, :206-:221). Those guard legs are dropped (the Rust
/// SfCidr::set_str validates its own input); this port splits on ',' and
/// returns the items. An empty item is dropped (the C's strtok skips empty
/// tokens).
pub fn check_delimiter(s: &str) -> Vec<String> {
    s.split(',')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

/// port_parse (cc :240-:301): parse a "#"-separated port token into ranges.
/// Returns Ok(()) on a parsed token, Err(-2) when lo/hi are both 0 but a
/// ':' was present, Err(-3) on a bad range (lo > hi / out of bounds),
/// Err(-4) when the set is full. The C builds a MAX_PORTS bitset then frees
/// it; the Rust port folds set ports into contiguous ranges and appends them
/// via PortSet::add (DEVIATION above).
///
/// `token` is the port segment (e.g. "80", "80:90", "0:65535").
pub fn port_parse(token: &[u8], portset: &mut PortSet) -> Result<(), i32> {
    // cc :243-:248
    if token.is_empty() {
        return Ok(());
    }

    // A small contiguous-runs bitset (MAX_PORTS bits). The C uses the heap
    // bitset face (snort_bitset_*) + bitset_set_range (cc :282); the Rust
    // fold collects runs of set ports into PORTRANGEs at the end.
    let mut bits = vec![false; MAX_PORTS as usize];
    let mut pos: Vec<u8> = Vec::new();

    // cc :254-:266: split token on ':' — first sub-token is `lo`, the
    // optional second is `hi`.
    let mut first = true;
    let mut seen_colon = false;
    let mut i = 0usize;
    let mut lo_str: Vec<u8> = Vec::new();
    let mut hi_str: Vec<u8> = Vec::new();
    let mut cur = &mut lo_str;
    while i < token.len() {
        let c = token[i];
        if c == b':' {
            seen_colon = true;
            if first {
                first = false;
                cur = &mut hi_str;
            }
        } else {
            cur.push(c);
        }
        i += 1;
    }
    let _ = &mut pos;

    let lo = parse_u32_c(&lo_str);
    let hi = if seen_colon { parse_u32_c(&hi_str) } else { lo };

    // cc :268-:273: lo/hi bounds.
    if lo >= MAX_PORTS || hi >= MAX_PORTS {
        return Err(-3);
    }
    // cc :275-:279: both 0 with a ':' → -2.
    if lo == 0 && hi == 0 && seen_colon {
        return Err(-2);
    }
    // cc :280-:286: hi < lo → -3; else set the range.
    if hi < lo {
        return Err(-3);
    }
    for p in lo..=hi {
        bits[p as usize] = true;
    }
    // cc :288-:297: a full set → -4. Count set bits cheaply.
    let set_count = bits.iter().filter(|&&b| b).count();
    if set_count as u32 == MAX_PORTS {
        return Err(-4);
    }

    // Fold contiguous runs into PORTRANGEs and append (the C frees its
    // bitset at :298; the Rust Vec drops here).
    let mut run_start: Option<u32> = None;
    for p in 0..MAX_PORTS {
        if bits[p as usize] {
            if run_start.is_none() {
                run_start = Some(p);
            }
        } else if let Some(s) = run_start.take() {
            portset.add(s, p - 1);
        }
    }
    if let Some(s) = run_start {
        portset.add(s, MAX_PORTS - 1);
    }
    Ok(())
}

/// parse_u32_c: atoi-style unsigned parse (leading digits; 0 if none).
/// cc :258-:263 str2uint + :264 strtoul fallback semantics.
fn parse_u32_c(s: &[u8]) -> u32 {
    let mut v: u64 = 0;
    let mut saw = false;
    for &c in s {
        if c.is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((c - b'0') as u64);
            saw = true;
        }
    }
    if !saw {
        return 0;
    }
    if v > MAX_PORTS as u64 {
        MAX_PORTS
    } else {
        v as u32
    }
}

/// ip_parse (cc :303-:385): parse one "[!]<ip>[#ports][,]" item.
/// Returns the parsed (Cidr, notflag, PortSet), or an i32 error code.
///
/// DEVIATION: the C mutates the caller's string in place (NUL-terminates at
/// ','/']', strtok on '#', restores terminators at :368-:377, sets *endIP).
/// The Rust port reads an immutable item (already split on ',' by
/// check_delimiter / ipset_parse), trims a leading '[' and a trailing ']',
/// and returns the parsed triple. The '#' strtok split (cc :332-:339) is the
/// field split below.
pub fn ip_parse(item: &str) -> Result<(SfCidr, i8, PortSet), i32> {
    let mut notflag: i8 = 0;
    let mut s = item.as_bytes();

    // cc :309-:317: leading '!' → notflag. A leading '[' is the bracketed
    // item wrapper consumed by ipset_parse (cc :409-:415); trim it here.
    if s.first() == Some(&b'[') {
        s = &s[1..];
    }
    if s.first() == Some(&b'!') {
        s = &s[1..];
        notflag = 1;
    }
    // A trailing ']' terminates the item (cc :326-:329 NUL-terminates at it).
    if s.last() == Some(&b']') {
        s = &s[..s.len() - 1];
    }

    // cc :332-:333: strtok on '#' — the first field is the IP string.
    let mut fields = s.split(|&c| c == b'#');
    let ip_str = match fields.next() {
        Some(f) => f,
        None => return Err(-1),
    };
    let ip_str_s = String::from_utf8_lossy(ip_str).into_owned();

    let mut cidr = SfCidr::default();
    if cidr.set_str(&ip_str_s) != SfIpRet::Success {
        // cc :335-:336
        return Err(-1);
    }

    // cc :339-:359: each remaining '#' field is a port token.
    let mut portset = PortSet::default();
    for f in fields {
        if f.is_empty() {
            continue;
        }
        port_parse(f, &mut portset)?;
    }

    // cc :361-:366: ensure at least one (invalid) range.
    if portset.port_list.count() == 0 {
        portset.add(0, 0);
    }

    Ok((cidr, notflag, portset))
}

/// ipset_parse (cc :387-:459): parse a full CIDR-list string into an IpSet.
/// Returns 0 on success, or -5 (ip_parse failure) / -6 (ipset_add failure) /
/// -7 (no items parsed) / -8 (unclosed bracket).
///
/// DEVIATION: the C duplicates the string (snort_strdup + check_delimiter's
/// delete[]) and walks it in place with a pointer cursor. The Rust port uses
/// check_delimiter's ',' split for the item boundaries and tracks the '[' /
/// ']' balance per item; the error codes are preserved.
pub fn ipset_parse(ipset: &mut IpSet, ipstr: &str) -> i32 {
    // cc :401-:405: a leading '!' (before any '[') sets set_not_flag.
    let mut set_not_flag: i8 = 0;
    let lead = ipstr.trim_start_matches('!');
    if lead.len() != ipstr.len() {
        set_not_flag = 1;
    }

    // cc :407-:447: walk the string. The C tracks '[' / ']' across the whole
    // string and splits items on ','. The Rust port scans the raw bytes for
    // bracket balance and splits on ','; each item is then parsed by ip_parse
    // (which trims its own brackets).
    let mut parse_count: i32 = 0;
    let mut item_start = 0usize;
    let b = ipstr.as_bytes();
    let n = b.len();

    // Iterate bytes, track bracket depth, and flush an item at each ','
    // (and at the end).
    let mut i = 0usize;
    let mut depth = 0i32;
    while i < n {
        match b[i] {
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' => {
                depth -= 1;
                i += 1;
            }
            b',' => {
                // cc :441-:446: the item ends here.
                let item = &ipstr[item_start..i];
                if !item.is_empty() {
                    match parse_one_item(ipset, item, set_not_flag) {
                        Ok(cnt) => parse_count += cnt,
                        Err(code) => return code,
                    }
                }
                item_start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    // The final item.
    let item = &ipstr[item_start..];
    if !item.is_empty() {
        match parse_one_item(ipset, item, set_not_flag) {
            Ok(cnt) => parse_count += cnt,
            Err(code) => return code,
        }
    }

    // cc :452-:456: no items → -7. An unclosed bracket (a '[' with no
    // matching ']') leaves depth > 0; the ground's open_bracket is non-zero
    // in that case. An EXTRA ']' (depth < 0) is a malformed list the ground
    // breaks on (cc :417-:421) — it is not the -8 case.
    if parse_count == 0 {
        return -7;
    }
    if depth > 0 {
        return -8;
    }
    0
}

/// parse_one_item: ip_parse + ipset_add for a single item. Returns Ok(1) on
/// success, or Err(code) with -5 (ip_parse failure) / -6 (ipset_add failure).
fn parse_one_item(ipset: &mut IpSet, item: &str, set_not_flag: i8) -> Result<i32, i32> {
    // cc :425-:430.
    let (cidr, item_not_flag, portset) = ip_parse(item).map_err(|_| -5)?;
    // cc :432-:437: ipset_add with (item_not_flag ^ set_not_flag).
    if ipset_add(ipset, &cidr, &portset, item_not_flag ^ set_not_flag) != 0 {
        return Err(-6);
    }
    Ok(1)
}