//! Port of snort3 `src/helpers/discovery_filter.{h,cc}` (U88-item-1: the
//! data/list layer ONLY — see the out-of-scope seams below).
//!
//! Ground: `/opt/data/snort3-src/src/helpers/discovery_filter.h` (84 L) and
//! `discovery_filter.cc` (631 L), md5-pinned in the twin
//! `tests/discovery_filter_parity_test.rs`.
//!
//! # Deviations (each cites ground)
//!
//! (a) POINTERS -> OWNED. Ground stores `sfip_var_t*` values created inside
//!     the vartable (`unordered_map<IntfType, sfip_var_t*> intf_ip_list[DF_MAX]`,
//!     h :72; `unordered_map<uint32_t, sfip_var_t*> port_ip_list[NUM_DIRECTIONS]`,
//!     h :77). The landed `SfIpVar` (src/sfip/sf_ipvar.rs:42) is an owned
//!     struct, so the caches hold owned `SfIpVar` clones; the vartable row
//!     added by `Vartable::add_str` is the canonical entry and the cache
//!     clone carries the same parsed nodes (documented in the twin header).
//!
//! (b) NULL VARTABLE. Ground `vartable` is a `vartable_t*` defaulting to
//!     nullptr (h :73); it is allocated only when a config path is given
//!     (cc :59). The Rust field is `Option<Vartable>`; while `None`, ground's
//!     null-table faces apply: `sfvt_add_str(nullptr, ...)` returns
//!     SFIP_FAILURE (sf_vartable.cc:217), so `add_ip`/`add_ip_port` are
//!     no-ops — faithful.
//!
//! (c) `Direction` IS PRIVATE in the ground class (h :49-:51, under
//!     `private:`), but the landed methods take it as a parameter, so it is
//!     `pub` here. Discriminants preserved: CLIENT=0, SERVER=1,
//!     NUM_DIRECTIONS=2 (h :51).
//!
//! (d) OUT-OF-SCOPE SEAMS (follow-up items; cite-only, NOT ported here):
//!     - ctor config-file parsing cc :44-:200 (ifstream loop, per-key
//!       Analyze* dispatch, portexclusion dispatch, any-intf merge): the
//!       Rust `Default` mirrors the empty-`conf_path` early return
//!       (cc :50-:53) — empty caches, `vartable: None`.
//!     - Packet-walk faces `is_app_monitored`/`is_host_monitored`/
//!       `is_user_monitored`/`is_monitored` (cc :202-:286),
//!       `is_port_excluded` (cc :288-:333) — they walk `snort::Packet`,
//!       DAQ pkthdr, flow and ip_api, all out of this item's scope.
//!     - `UNIT_TEST` friend `is_port_excluded_test` (cc :395-:400, h
//!       :79-:81) — out of scope.
//!     - Ground TEST_CASEs (cc :402-:629) are Packet-driven; the twin
//!       instead re-parses the ground faces mechanically (enum
//!       discriminants, flag constants, the `proto_port_key` shift/or, the
//!       named_ip concatenation orders) and round-trips the landed list
//!       caches. See the twin header.

use crate::sfip::sf_ipvar::SfIpVar;
use crate::sfip::sf_returns::SfIpRet;
use crate::sfip::sf_vartable::Vartable;
use std::collections::HashMap;

/// `typedef int32_t IntfType; // matching daq header` (h :33).
pub type IntfType = i32;

/// `#define DF_ANY_INTF INT32_MAX` (h :34).
pub const DF_ANY_INTF: IntfType = i32::MAX;

/// `enum FilterType { DF_APP, DF_HOST, DF_USER, DF_MAX };` (h :30) —
/// unscoped C++ enum: discriminants 0..=3, preserved.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FilterType {
    /// DF_APP (h :30)
    App = 0,
    /// DF_HOST (h :30)
    Host = 1,
    /// DF_USER (h :30)
    User = 2,
    /// DF_MAX (h :30) — array bound for `intf_ip_list` (h :72)
    Max = 3,
}

/// `enum FlowCheckDirection { DF_NONE, DF_CLIENT, DF_SERVER };` (h :31) —
/// discriminants 0..=2, preserved. The Packet-walk consumers
/// (cc :209-:286) are out of scope (deviation (d)).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowCheckDirection {
    /// DF_NONE (h :31)
    None = 0,
    /// DF_CLIENT (h :31)
    Client = 1,
    /// DF_SERVER (h :31)
    Server = 2,
}

/// Ground has this enum PRIVATE inside the class (h :49-:51, under
/// `private:`); it is public here because the landed `add_ip_port` /
/// `get_port_list` methods take it as a parameter (deviation (c)).
/// Discriminants preserved: CLIENT=0, SERVER=1, NUM_DIRECTIONS=2 (h :51).
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// CLIENT (h :51)
    Client = 0,
    /// SERVER (h :51)
    Server = 1,
    /// NUM_DIRECTIONS (h :51) — array bound for `port_ip_list` (h :77)
    NumDirections = 2,
}

/// `#define DF_APP_CHECKED 0x01` (cc :43).
pub const DF_APP_CHECKED: u8 = 0x01;
/// `#define DF_APP_MONITORED 0x02` (cc :44).
pub const DF_APP_MONITORED: u8 = 0x02;
/// `#define DF_HOST_CHECKED 0x04` (cc :45).
pub const DF_HOST_CHECKED: u8 = 0x04;
/// `#define DF_HOST_MONITORED 0x08` (cc :46).
pub const DF_HOST_MONITORED: u8 = 0x08;
/// `#define DF_USER_CHECKED 0x10` (cc :47).
pub const DF_USER_CHECKED: u8 = 0x10;
/// `#define DF_USER_MONITORED 0x20` (cc :48).
pub const DF_USER_MONITORED: u8 = 0x20;

/// Number of `FilterType` entries — the ground array bound `DF_MAX`
/// (h :30, used at h :72): DF_MAX is the DF_USER-successor discriminant,
/// i.e. 3 entries.
pub const DF_MAX: usize = FilterType::Max as usize;

/// Number of `Direction` entries — the ground array bound `NUM_DIRECTIONS`
/// (h :51, used at h :77): 2 entries (CLIENT, SERVER).
pub const NUM_DIRECTIONS: usize = Direction::NumDirections as usize;

/// "Holds configurations to filter traffic discovery based network address,
/// port, and interface" (h :36).
///
/// Data/list layer only (deviation (d)): the ctor's config-file parsing leg
/// (cc :44-:200) and the Packet-walk faces are follow-up items; `Default`
/// mirrors the ground empty-`conf_path` early return (cc :50-:53).
#[derive(Debug, Default)]
pub struct DiscoveryFilter {
    /// `std::unordered_map<IntfType, sfip_var_t*> intf_ip_list[DF_MAX];`
    /// (h :72). Owned clone per deviation (a); indexed by `FilterType as
    /// usize` (0..DF_MAX-1).
    pub intf_ip_list: [HashMap<IntfType, SfIpVar>; DF_MAX],
    /// `vartable_t* vartable = nullptr;` (h :73). `None` mirrors nullptr:
    /// while None, `Vartable`-backed faces are no-ops per ground's
    /// null-table returns (deviation (b); sf_vartable.cc:217).
    pub vartable: Option<Vartable>,
    /// `std::unordered_map<uint32_t, sfip_var_t*> port_ip_list[NUM_DIRECTIONS];`
    /// (h :77), keyed by `proto_port_key` (h :65-:68). Owned clone per
    /// deviation (a); indexed by `Direction as usize` (0..NUM_DIRECTIONS-1).
    pub port_ip_list: [HashMap<u32, SfIpVar>; NUM_DIRECTIONS],
}

impl DiscoveryFilter {
    /// Ground ctor (cc :36-:44): an empty `conf_path` returns immediately,
    /// leaving `vartable` nullptr (h :73) and the caches empty — mirrored by
    /// `std::default::Default` (the config-file leg, cc :44-:200, is a
    /// follow-up item — deviation (d)).
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self::default()
    }

    /// cc :335-:351.
    ///
    /// Existing list -> `sfvt_add_to_var(vartable, varip, ip.c_str())`
    /// (cc :337-:339; the landed `Vartable::add_to_var` is `&self` +
    /// `&mut SfIpVar`, src/sfip/sf_vartable.rs:99). Otherwise build
    /// `named_ip = to_string((int)type) + "_" + to_string(intf) + " " + ip`
    /// (cc :342-:346, exact order) and, when `sfvt_add_str(vartable,
    /// named_ip, &varip) == SFIP_SUCCESS` (cc :348), `emplace` into
    /// `intf_ip_list[type]` (cc :349).
    ///
    /// Deviation (b): with `vartable == None` ground's `sfvt_add_str(nullptr,
    /// ...)` returns SFIP_FAILURE (sf_vartable.cc:217) so nothing is added;
    /// the Rust face short-circuits the same way instead of parsing into a
    /// table-less var.
    pub fn add_ip(&mut self, filter_type: FilterType, intf: IntfType, ip: &str) {
        // cc :337: `auto varip = get_list(type, intf);` — default
        // exclude_empty = false (h :59). Cloned up front so the &self
        // borrow ends before the table/cache mutation below.
        let existing = self.get_list(filter_type, intf, false).cloned();
        if let Some(mut varip) = existing {
            // cc :339: sfvt_add_to_var(vartable, varip, ip.c_str()). With a
            // null vartable ground still parses into dst (no $refs allowed:
            // sf_vartable.cc:303-314) — the landed none_add_to_var face
            // (sf_vartable.rs:109) mirrors that (deviation (b)).
            match self.vartable.as_ref() {
                Some(vt) => {
                    let _ = vt.add_to_var(&mut varip, ip);
                }
                None => {
                    let _ = Vartable::none_add_to_var(&mut varip, ip);
                }
            }
            self.intf_ip_list[filter_type as usize].insert(intf, varip);
            return;
        }

        // cc :340-:350
        // cc :342-:346 exact order: to_string((int)type) + "_" +
        // to_string(intf) + " " + ip
        let named_ip = format!("{}_{} {}", filter_type as i32, intf, ip);
        let table = match self.vartable.as_mut() {
            None => return, // deviation (b): ground sfvt_add_str(nullptr,..) == SFIP_FAILURE
            Some(t) => t,
        };
        // cc :348: `sfvt_add_str(vartable, named_ip.c_str(), &varip)`; the
        // landed face returns (SfIpRet, Option<usize>) — index into the
        // table's sorted row vector (sf_vartable.rs:55).
        let (ret, idx) = table.add_str(&named_ip);
        if ret == SfIpRet::Success {
            if let Some(i) = idx {
                // cc :349: `intf_ip_list[type].emplace(intf, varip)` — the
                // var the table owns; the cache holds an owned clone
                // (deviation (a)).
                if let Some(var) = table.vars.get(i) {
                    self.intf_ip_list[filter_type as usize].insert(intf, var.clone());
                }
            }
        }
    }

    /// cc :353-:363. Lookup in `intf_ip_list[type]`; `None` when the entry
    /// is missing OR (`exclude_empty` AND the head list is empty) — the
    /// faithful equivalent of `entry->second->head == nullptr` (cc :360):
    /// the landed `SfIpVar.head` is a `Vec` (empty == C nullptr head,
    /// sf_ipvar.rs:43), so `head.is_empty()` is the equivalent face.
    pub fn get_list(&self, filter_type: FilterType, intf: IntfType, exclude_empty: bool) -> Option<&SfIpVar> {
        // cc :355-:356
        let list = &self.intf_ip_list[filter_type as usize];
        let entry = list.get(&intf)?;
        // cc :358-:361: "If head is empty and the boolean flag is true,
        // treat every IP as excluded."
        if exclude_empty && entry.head.is_empty() {
            return None;
        }
        Some(entry)
    }

    /// cc :365-:386. Same pattern as `add_ip` against `port_ip_list`, with
    /// key `proto_port_key(proto, port)` (cc :367) and
    /// `named_ip = to_string(dir) + "_" + to_string(proto) + "_" +
    /// to_string(port) + " " + ip` (cc :375-:381, exact order).
    pub fn add_ip_port(&mut self, dir: Direction, proto: u16, port: u16, ip: &str) {
        // cc :367: `uint32_t key = proto_port_key(proto, port);`
        let key = Self::proto_port_key(proto, port);

        // cc :370: `auto varip = get_port_list(dir, key);` — cloned up
        // front so the &self borrow ends before the mutation below.
        let existing = self.get_port_list(dir, key).cloned();
        if let Some(mut varip) = existing {
            // cc :372 — null-table face via none_add_to_var (see add_ip).
            match self.vartable.as_ref() {
                Some(vt) => {
                    let _ = vt.add_to_var(&mut varip, ip);
                }
                None => {
                    let _ = Vartable::none_add_to_var(&mut varip, ip);
                }
            }
            self.port_ip_list[dir as usize].insert(key, varip);
            return;
        }

        // cc :373-:385
        // cc :375-:381 exact order: to_string(dir) + "_" + to_string(proto)
        // + "_" + to_string(port) + " " + ip
        let named_ip = format!("{}_{}_{} {}", dir as i32, proto, port, ip);
        let table = match self.vartable.as_mut() {
            None => return, // deviation (b): ground sfvt_add_str(nullptr,..) == SFIP_FAILURE
            Some(t) => t,
        };
        let (ret, idx) = table.add_str(&named_ip);
        if ret == SfIpRet::Success {
            if let Some(i) = idx {
                // cc :384: `port_ip_list[dir].emplace(key, varip)` — owned
                // clone per deviation (a).
                if let Some(var) = table.vars.get(i) {
                    self.port_ip_list[dir as usize].insert(key, var.clone());
                }
            }
        }
    }

    /// cc :388-:393. Lookup in `port_ip_list[dir]` by key; `None` when the
    /// entry is missing (no exclude_empty leg in ground).
    pub fn get_port_list(&self, dir: Direction, key: u32) -> Option<&SfIpVar> {
        // cc :390-:392
        let list = &self.port_ip_list[dir as usize];
        list.get(&key)
    }

    /// `static inline uint32_t proto_port_key(uint16_t proto, uint16_t
    /// port) { return (proto << 16) | port; }` (h :65-:68). The C shifts
    /// through `int` promotion; the Rust widening to u32 before the shift
    /// yields the identical bits for every (proto, port) pair.
    pub fn proto_port_key(proto: u16, port: u16) -> u32 {
        ((proto as u32) << 16) | (port as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_matches_empty_conf_ctor() {
        // cc :50-:53: empty conf_path -> early return, vartable nullptr.
        let df = DiscoveryFilter::default();
        assert!(df.vartable.is_none());
        assert!(df.intf_ip_list.iter().all(|m| m.is_empty()));
        assert!(df.port_ip_list.iter().all(|m| m.is_empty()));
    }

    #[test]
    fn add_get_roundtrip_with_table() {
        let mut df = DiscoveryFilter::default();
        df.vartable = Some(Vartable::new());
        df.add_ip(FilterType::App, DF_ANY_INTF, "1.1.1.0/24");
        let got = df.get_list(FilterType::App, DF_ANY_INTF, false).expect("list");
        assert_eq!(got.head.len(), 1);
        // sfvar_alloc names the var with the token before the first space
        // (sf_ipvar.rs:651): "0_2147483647 1.1.1.0/24" -> name "0_2147483647"
        assert_eq!(got.name.as_deref(), Some("0_2147483647"));
        // cc :337-:339 second add goes through add_to_var into the same var
        df.add_ip(FilterType::App, DF_ANY_INTF, "2.2.2.0/24");
        let got = df.get_list(FilterType::App, DF_ANY_INTF, false).expect("list");
        assert_eq!(got.head.len(), 2);
    }

    #[test]
    fn add_ip_without_table_is_noop() {
        // deviation (b): ground sfvt_add_str(nullptr,..) == SFIP_FAILURE
        let mut df = DiscoveryFilter::default();
        df.add_ip(FilterType::Host, 1, "1.1.1.1");
        assert!(df.get_list(FilterType::Host, 1, false).is_none());
    }

    #[test]
    fn exclude_empty_semantics() {
        let mut df = DiscoveryFilter::default();
        df.vartable = Some(Vartable::new());
        // "any" allocates a head node, so an entry parsed from it is
        // non-empty; an explicitly empty-named var would keep head empty.
        df.add_ip(FilterType::User, 0, "any");
        assert!(df.get_list(FilterType::User, 0, true).is_some());
        assert!(df.get_list(FilterType::User, 7, false).is_none());
    }

    #[test]
    fn port_roundtrip_and_key() {
        let mut df = DiscoveryFilter::default();
        assert_eq!(DiscoveryFilter::proto_port_key(6, 80), 0x0006_0050);
        assert_eq!(DiscoveryFilter::proto_port_key(17, 53), 0x0011_0035);
        df.vartable = Some(Vartable::new());
        df.add_ip_port(Direction::Server, 6, 80, "10.0.0.2");
        let key = DiscoveryFilter::proto_port_key(6, 80);
        let got = df.get_port_list(Direction::Server, key).expect("port list");
        assert_eq!(got.head.len(), 1);
        assert_eq!(got.name.as_deref(), Some("1_6_80"));
        df.add_ip_port(Direction::Client, 6, 80, "10.0.0.1");
        let ckey = DiscoveryFilter::proto_port_key(6, 80);
        assert_eq!(key, ckey);
        let s = df.get_port_list(Direction::Server, key).expect("server");
        let c = df.get_port_list(Direction::Client, key).expect("client");
        // directions stay separate caches (h :77 arrays indexed by dir)
        assert_eq!(s.name.as_deref(), Some("1_6_80"));
        assert_eq!(c.name.as_deref(), Some("0_6_80"));
    }
}