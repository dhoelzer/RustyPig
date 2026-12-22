//! Port of snort3 `src/helpers/discovery_filter.{h,cc}` (U88-item-2: the
//! ctor config-file parsing leg and the Packet-walk faces, on top of the
//! U88-item-1 data/list layer).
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
//! (d) OUT-OF-SCOPE SEAMS (carried from U88-item-1; now landed):
//!     - ctor config-file parsing cc :44-:200 (ifstream loop, per-key
//!       Analyze* dispatch, portexclusion dispatch, any-intf merge) —
//!       landed in item-2 as `from_config` (deviation (e) covers its legs).
//!     - Packet-walk faces `is_app_monitored`/`is_host_monitored`/
//!       `is_user_monitored`/`is_monitored` (cc :202-:286),
//!       `is_port_excluded` (cc :288-:333) — landed in item-2 (deviations
//!       (f)-(h)).
//!     - `UNIT_TEST` friend `is_port_excluded_test` (cc :395-:400, h
//!       :79-:81) — still out of scope: the ground TEST_CASEs that drive
//!       it are Packet-driven and the twin re-parses the ground faces
//!       mechanically instead (see the twin header).
//!     - Ground TEST_CASEs (cc :402-:629) are Packet-driven; the twin
//!       instead re-parses the ground faces mechanically (enum
//!       discriminants, flag constants, the `proto_port_key` shift/or, the
//!       named_ip concatenation orders, the config-key cascade, the
//!       flag-cache semantics, the intf fallback) and round-trips the
//!       landed list caches and config parsing. See the twin header.
//!
//! (e) CTOR LEG — WarningMessage cite-only + getprotobyname seam.
//!     Ground's ctor (cc :50-:200) logs `WarningMessage(...)` at each
//!     reject site (cc :81-:83 empty config items, cc :100-:103 invalid
//!     interface, cc :140-:142 invalid port, cc :147-:150 invalid
//!     protocol, cc :168-:171 invalid direction, cc :189-:190 any-intf
//!     merge failure). The C WarningMessage has NO landed static seat —
//!     house precedent perf_monitor.rs:440-441 "the C WarningMessage has
//!     no landed seat — dev. (k)" — so each warn site rides as a cite-only
//!     comment here and the CONTROL FLOW (the `continue` legs) is the
//!     faithful part. The ground `getprotobyname(proto_str)` seat
//!     (cc :146) rides the landed row-scoped proto-name face
//!     `ips_options::ips_ip_proto::getprotobyname` (that face's provider
//!     is LEFT-OPEN / never resolves — the cd_user.rs :274 witness-mirror
//!     precedent, ips_ip_proto.rs:359-:377) instead of libc netdb;
//!     `portexclusion` name legs therefore take the invalid-protocol
//!     continue arm until a proto-name provider lands (documented in the
//!     twin). NO libc getprotobyname is linked (law 9, no new deps).
//!
//! (f) DAQ_PKTHDR_UNKNOWN POSTURE. Ground's Packet-walk reads
//!     `p->pkth->ingress_index` (cc :256) and compares flow
//!     `server_intf`/`client_intf` against `DAQ_PKTHDR_UNKNOWN`
//!     (cc :260, :266, :273). The landed `DAQ_PktHdr_t.ingress_index` is
//!     i32 (ips_context.rs:112) and the sentinel face is the landed
//!     `packet_io::sfdaq::DAQ_PKTHDR_UNKNOWN: i32 = -1` (sfdaq.rs:150-151,
//!     "api/daq_common.h:132-133 UNKNOWN -1"). The landed `Flow`
//!     client_intf/server_intf default to 0 (flow.rs:353-:355 "ground:
//!     int32_t client_intf = 0" flow.h:582-583), NOT to the -1 sentinel:
//!     a flow whose intfs were never set reads 0, which the ground
//!     comparison `!= DAQ_PKTHDR_UNKNOWN` treats as a KNOWN interface, so
//!     the ground would override intf with 0 — the Rust face preserves
//!     that same observable posture (0 flows through the `intf < 0` /
//!     `intf == DAQ_PKTHDR_UNKNOWN` gate at cc :273 unchanged). This is a
//!     ground-faithful carry of the landed 0-default, not a re-derivation.
//!
//! (g) POINTERS -> SOUND ACCESSORS on the Packet walk. Ground derefs
//!     `p->pkth` (cc :256) and `p->flow` (cc :260-:268) unguarded; the
//!     landed `Packet` holds `pkth: *const DAQ_PktHdr_t` and
//!     `flow: *mut Flow` as raw pointers (packet.rs:49, packet.rs:13).
//!     The house raw-ptr read pattern `if let Some(pkth) = unsafe {
//!     p.pkth.as_ref() }` (packet_capture.rs:612, packet.rs:990
//!     precedent) guards them: a null pkth/flow takes the documented
//!     no-override leg (intf stays at ingress_index / host_ip stays at
//!     ip_api.get_src()) rather than dereferencing null. `is_from_client`
//!     / `is_from_server` ride the landed packet.rs:391 / packet.rs:396
//!     faces. The `ip` override (cc :275-:276) rides `Option<&SfIp>`;
//!     `host_ip == nullptr` (cc :282-:283) rides `None` -> the landed
//!     "Don't check for non-IP, non ARP" true leg.
//!
//! (h) is_monitored FLAG OVERLOAD -> &mut u8. Ground's flag overload takes
//!     `uint8_t& flag` (h :54) and mutates checked/monitored in place
//!     (cc :224-:240); the no-flag overload takes `uint8_t* flag` with a
//!     nullptr default (h :43-:47). The Rust faces take `flag:
//!     Option<&mut u8>` for the no-flag/public overload (None == ground's
//!     nullptr default) and a private `&mut u8` for the flag-cache
//!     overload, preserving the exact bit arithmetic:
//!     `if flag & checked { return flag & monitored } flag |= checked;
//!     ... flag |= monitored | flag &= ~monitored`. The public
//!     is_*_monitored faces mirror ground h :43-:47 defaults
//!     (`flag = nullptr`, `ip = nullptr`, `flowdir = DF_NONE`).

use crate::framework::value::Value;
use crate::ips_options::ips_ip_proto::getprotobyname;
use crate::packet_io::sfdaq::DAQ_PKTHDR_UNKNOWN;
use crate::protocols::packet::Packet;
use crate::protocols::protocol_ids::protocol_ids::{PROTO_TCP, PROTO_UDP};
use crate::sfip::sf_ip::SfIp;
use crate::sfip::sf_ipvar::{SfIpVar, sfvar_add, sfvar_ip_in};
use crate::sfip::sf_returns::SfIpRet;
use crate::sfip::sf_vartable::Vartable;
use std::collections::HashMap;
use std::io::BufRead;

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
/// `get_port_list` / `is_port_excluded` faces take it as a parameter or
/// return through it (deviation (c) — no UNIT_TEST-friend mechanism in
/// Rust). Discriminants preserved: CLIENT=0, SERVER=1,
/// NUM_DIRECTIONS=2 (h :51).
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
/// U88-item-2 lands the ctor config-file parsing leg (`from_config`,
/// cc :44-:200) and the Packet-walk faces (deviations (d)-(h)). `Default`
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
    /// `std::default::Default` and by `DiscoveryFilter::new`.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self::default()
    }

    /// cc :50-:200 `DiscoveryFilter::DiscoveryFilter(const string&
    /// conf_path)` — the config-file parsing leg (U88-item-2). An empty
    /// path (cc :52-:53) or an unopenable stream (cc :55-:57) returns
    /// early; otherwise `vartable = sfvt_alloc_table()` (cc :59, the
    /// landed `Vartable::new()`), then the line walk. DEVIATION (e):
    /// every `WarningMessage` seat rides as a cite-only comment (the C
    /// WarningMessage has no landed static seat — perf_monitor.rs:440-441
    /// precedent); the `continue` control flow is faithful.
    pub fn from_config(conf_path: &str) -> Self {
        // cc :52-:53: `if (conf_path.empty()) return;`
        if conf_path.is_empty() {
            return Self::default();
        }

        // cc :55-:57: `ifstream in_stream(conf_path); if (!in_stream)
        // return;` — an unopenable file leaves vartable nullptr.
        let file = match std::fs::File::open(conf_path) {
            Ok(f) => f,
            Err(_) => return Self::default(),
        };
        let mut df = Self::default();
        // cc :59: `vartable = sfvt_alloc_table();`
        df.vartable = Some(Vartable::new());

        // cc :61-:177: the line walk. `uint32_t line_num = 0;` (cc :60),
        // `++line_num` BEFORE the empty/# skip (cc :64-:67). Ground reads
        // with `getline` (cc :63); the Rust face rides `BufRead::lines`
        // (one `\n`-terminated record per line, no trailing empty record —
        // the only observable delta is the unlogged `line_num` of a
        // hypothetical trailing empty read).
        let reader = std::io::BufReader::new(file);
        // cc :60 `uint32_t line_num = 0;` — kept faithful to the ground
        // counter, but its only ground consumers are the cite-only
        // WarningMessage seats (deviation (e)), so the binding is
        // underscore-prefixed to silence the dead-code lint (house
        // context_switcher.rs:762 `let _ = id;` precedent).
        let mut _line_num: u32 = 0;
        for line in reader.lines() {
            let Ok(line) = line else { continue };
            _line_num += 1;
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // cc :70-:72: `istringstream line_stream(line); string
            // config_type(""); line_stream >> config_type;` — the landed
            // token face is a whitespace split (ground `>>` semantics).
            let mut toks = line.split_whitespace();
            let config_type = match toks.next() {
                Some(t) => t,
                None => continue,
            };

            if config_type == "config" {
                // cc :74-:76: `line_stream >> config_key >> config_value;`
                let config_key = toks.next().unwrap_or("");
                let config_value = toks.next().unwrap_or("");

                // cc :78-:85: empty items -> warn + continue.
                // cc :81-:83: WarningMessage("Discovery Filter: Empty
                // configuration items at line %u from %s\n", ...) — cite-only
                // per deviation (e).
                if config_key.is_empty() || config_value.is_empty() {
                    continue;
                }

                // cc :87-:88: `config_key.find("Analyze", 0,
                // sizeof("Analyze")-1) != 0` — the prefix gate (the key
                // must START with "Analyze"; a non-matching key is skipped
                // silently, no warn).
                if !config_key.starts_with("Analyze") {
                    continue;
                }

                // cc :90-:108: config_intf parsing. Default DF_ANY_INTF.
                let mut intf: i64 = DF_ANY_INTF as i64;
                let config_intf = toks.next().unwrap_or("");
                if !config_intf.is_empty() && config_intf != "-1" {
                    if config_intf == "0" {
                        // cc :96-:97
                        intf = 0;
                    } else {
                        // cc :99-:107: `strtoll(config_intf.c_str(),
                        // nullptr, 0)` — base 0 rides the landed
                        // Value::strtol_tok face (value.rs:326-:329, the
                        // ip_proto_parse cc:176 precedent); parse failure
                        // (endptr != end, e.g. "kidding") folds to 0,
                        // which the range gate rejects.
                        let (_, v) = Value::strtol_tok(config_intf);
                        intf = v;
                        if intf < 1 || intf >= DF_ANY_INTF as i64 {
                            // cc :101-:106: WarningMessage("Discovery
                            // Filter: Invalid interface at line %u from
                            // %s; supported range is -1 (any) to
                            // %d\n", ...) — cite-only per deviation (e).
                            continue;
                        }
                    }
                }

                // cc :110-:129: the five-way key cascade. "host or user
                // discovery will also enable application discovery"
                // (cc :109).
                if config_key == "AnalyzeApplication" {
                    df.add_ip(FilterType::App, intf as IntfType, config_value);
                } else if config_key == "AnalyzeHost" {
                    df.add_ip(FilterType::App, intf as IntfType, config_value);
                    df.add_ip(FilterType::Host, intf as IntfType, config_value);
                } else if config_key == "AnalyzeUser" {
                    df.add_ip(FilterType::App, intf as IntfType, config_value);
                    df.add_ip(FilterType::User, intf as IntfType, config_value);
                } else if config_key == "AnalyzeHostUser" || config_key == "Analyze" {
                    df.add_ip(FilterType::App, intf as IntfType, config_value);
                    df.add_ip(FilterType::Host, intf as IntfType, config_value);
                    df.add_ip(FilterType::User, intf as IntfType, config_value);
                }
                // An Analyze* key outside the cascade (e.g.
                // "AnalyzeNothing") falls through silently — ground TEST
                // "[is_monitored_config]" cc :445-:463 pins that posture.
            } else if config_type == "portexclusion" {
                // cc :131-:176.
                // cc :133-:134: `string dir_str, proto_str, port_str, ip;
                // line_stream >> dir_str >> proto_str >> port_str >> ip;`
                let dir_str = toks.next().unwrap_or("");
                let proto_str = toks.next().unwrap_or("");
                let port_str = toks.next().unwrap_or("");
                let ip = toks.next().unwrap_or("");

                // cc :136-:144: `uint16_t port = 0; if (all_of(isdigit))
                // port = strtol(port_str, nullptr, 10); if (port == 0)
                // warn+continue`. The all-digit gate mirrors
                // `std::all_of(port_str.begin(), port_str.end(),
                // ::isdigit)` (a missing token folds to "" — isdigit-all
                // of "" is true, strtol("") == 0, the port==0 gate
                // rejects). Base 10 rides `str::parse::<i64>` (the ground
                // `strtol(..., 10)` seat, cc :137 — NOT base 0; the intf
                // seat above IS base 0, cc :99). The ERANGE clamp rides
                // `unwrap_or(i64::MAX)`: ground strtol saturates at LONG_MAX
                // on overflow, and `(uint16_t)LONG_MAX` == 0xFFFF ==
                // `i64::MAX as u16`, so the cast mirrors the ground
                // `port = strtol(...)` into `uint16_t` bit-for-bit.
                let mut port: u16 = 0;
                if !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) {
                    port = port_str.parse::<i64>().unwrap_or(i64::MAX) as u16;
                }
                if port == 0 {
                    // cc :139-:143: WarningMessage("Discovery Filter:
                    // Invalid port at line %u from %s;", ...) — cite-only
                    // per deviation (e).
                    continue;
                }

                // cc :146-:152: `const protoent* pt =
                // getprotobyname(proto_str.c_str()); if (pt == nullptr)
                // warn+continue`. Rides the landed row-scoped proto-name
                // face (ips_ip_proto.rs:372) whose provider is LEFT-OPEN
                // (never resolves) — deviation (e): the name legs take
                // this invalid-protocol arm until a proto-name provider
                // lands. NO libc getprotobyname is linked (law 9).
                match getprotobyname(proto_str) {
                    None => continue,
                    Some(p_proto) => {
                        // cc :154-:176: the direction cascade. "Port
                        // exclusion is done from a session standpoint
                        // rather than from a packet standpoint" (cc
                        // :154-:156). NOTE the ground calls the
                        // Direction-overload `add_ip` (h :63) — landed as
                        // `add_ip_port` in item-1 (deviation (d)).
                        if dir_str == "dst" {
                            df.add_ip_port(Direction::Server, p_proto as u16, port, ip);
                        } else if dir_str == "src" {
                            df.add_ip_port(Direction::Client, p_proto as u16, port, ip);
                        } else if dir_str == "both" {
                            // cc :162-:166: both legs — SERVER then CLIENT
                            df.add_ip_port(Direction::Server, p_proto as u16, port, ip);
                            df.add_ip_port(Direction::Client, p_proto as u16, port, ip);
                        } else {
                            // cc :168-:172: WarningMessage("Discovery
                            // Filter: Invalid direction %s at line %u
                            // from %s; supported values are src and
                            // dst\n", ...) — cite-only per deviation (e).
                            continue;
                        }
                    }
                }
            }
            // An unknown config_type falls through silently (ground: no
            // else branch after cc :131).
        }

        // cc :179-:192: merge any-interface rules to interface-based
        // rules. DEVIATION: the ground `get_list` returns a
        // `sfip_var_t*` it owns no more after the ctor; the Rust face
        // clones the any-list up front so the immutable borrow ends
        // before the mutable merge (deviation (a) owned posture). The
        // `intf_entry.second != any_list` pointer-compare rides the
        // `intf == DF_ANY_INTF` key compare (the cache holds one entry
        // per intf key; deviation (a)). The `sfvar_add(...) !=
        // SFIP_SUCCESS` warn leg (cc :189-:190) is cite-only — the
        // landed sfvar_add always returns Success (sf_ipvar.rs:360-374).
        for ftype in [FilterType::App, FilterType::Host, FilterType::User] {
            let any_list = match df.get_list(ftype, DF_ANY_INTF, false) {
                Some(l) => l.clone(),
                None => continue,
            };
            // Collect the intf keys first so the immutable borrow of the
            // table ends before the mutable merge (deviation (a) owned
            // posture: clone up front, mutate through get_mut).
            let intf_keys: Vec<i32> = df.intf_ip_list[ftype as usize].keys().copied().collect();
            for intf in intf_keys {
                if intf == DF_ANY_INTF {
                    continue;
                }
                // cc :186-:191: `if (intf_entry.second != any_list and
                // sfvar_add(intf_entry.second, any_list) !=
                // SFIP_SUCCESS) WarningMessage(...)` — the merge itself
                // (sfvar_add) is faithful; the warn seat is cite-only.
                if let Some(entry_mut) = df.intf_ip_list[ftype as usize].get_mut(&intf) {
                    let _ = sfvar_add(entry_mut, &any_list);
                }
            }
        }

        // cc :194: `in_stream.close();` — the Rust File closes on drop.
        df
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

    // ========================================================================
    // U88-item-2: the Packet-walk faces (cc :202-:333). Ground keeps
    // `is_monitored` (both overloads) and `is_port_excluded` PRIVATE (h
    // :53-:57, :70); Rust has no UNIT_TEST-friend mechanism, so they ride
    // as `pub` faces (deviation (c) posture). The two ground `is_monitored`
    // overloads land as `is_monitored` (core, cc :242-:286) and
    // `is_monitored_flag` (the flag-cache overload, cc :224-:240).
    // ========================================================================

    /// cc :202-:207 `is_app_monitored(const Packet* p, uint8_t* flag =
    /// nullptr)`: null flag -> the core no-flag overload; otherwise the
    /// flag-cache overload seeded with the caller's byte (deviation (h)).
    pub fn is_app_monitored(&self, p: &Packet, flag: Option<&mut u8>) -> bool {
        match flag {
            None => self.is_monitored(p, FilterType::App, None, FlowCheckDirection::None),
            Some(f) => self.is_monitored_flag(
                p,
                FilterType::App,
                f,
                DF_APP_CHECKED,
                DF_APP_MONITORED,
                None,
                FlowCheckDirection::None,
            ),
        }
    }

    /// cc :209-:215 `is_host_monitored(const Packet* p, uint8_t* flag =
    /// nullptr, const SfIp* ip = nullptr, FlowCheckDirection flowdir =
    /// FlowCheckDirection::DF_NONE)` (h :44-:46 defaults ride as explicit
    /// `None`/`None`/`FlowCheckDirection::None` arguments).
    pub fn is_host_monitored(
        &self,
        p: &Packet,
        flag: Option<&mut u8>,
        ip: Option<&SfIp>,
        flowdir: FlowCheckDirection,
    ) -> bool {
        match flag {
            None => self.is_monitored(p, FilterType::Host, ip, flowdir),
            Some(f) => self.is_monitored_flag(
                p,
                FilterType::Host,
                f,
                DF_HOST_CHECKED,
                DF_HOST_MONITORED,
                ip,
                flowdir,
            ),
        }
    }

    /// cc :217-:222 `is_user_monitored(const Packet* p, uint8_t* flag =
    /// nullptr)`.
    pub fn is_user_monitored(&self, p: &Packet, flag: Option<&mut u8>) -> bool {
        match flag {
            None => self.is_monitored(p, FilterType::User, None, FlowCheckDirection::None),
            Some(f) => self.is_monitored_flag(
                p,
                FilterType::User,
                f,
                DF_USER_CHECKED,
                DF_USER_MONITORED,
                None,
                FlowCheckDirection::None,
            ),
        }
    }

    /// cc :224-:240 — the flag-cache overload (ground: `is_monitored(const
    /// Packet*, FilterType, uint8_t& flag, uint8_t checked, uint8_t
    /// monitored, const SfIp* ip = nullptr, FlowCheckDirection flowdir =
    /// DF_NONE)`, h :53-:56). DEVIATION (h): the ground `return flag &
    /// monitored;` uint8_t -> bool implicit conversion rides the explicit
    /// `!= 0` compare; the bit arithmetic is otherwise byte-identical:
    /// checked-first short-circuit, `flag |= checked`, then monitored-set
    /// on match / cleared on miss.
    fn is_monitored_flag(
        &self,
        p: &Packet,
        filter_type: FilterType,
        flag: &mut u8,
        checked: u8,
        monitored: u8,
        ip: Option<&SfIp>,
        flowdir: FlowCheckDirection,
    ) -> bool {
        // cc :227-:228: `if (flag & checked) return flag & monitored;`
        if *flag & checked != 0 {
            return *flag & monitored != 0;
        }
        // cc :230: `flag |= checked;`
        *flag |= checked;
        // cc :232-:236
        if self.is_monitored(p, filter_type, ip, flowdir) {
            *flag |= monitored;
            return true;
        }
        // cc :238: `flag &= ~monitored;`
        *flag &= !monitored;
        false
    }

    /// cc :242-:286 — the core no-flag overload (ground: `is_monitored(const
    /// Packet*, FilterType type, const SfIp* ip = nullptr, FlowCheckDirection
    /// flowdir = DF_NONE)`, h :57-:58).
    ///
    /// Deviation (g): the ground derefs `p->pkth` (cc :256) and
    /// `p->flow` (cc :260-:268) unguarded. The landed `Packet` holds both
    /// as raw pointers; the house `as_ref` guard pattern (packet.rs:990
    /// precedent) maps a null pkth to ingress_index 0 — the ground
    /// default-constructed Packet value-inits its `DAQ_PktHdr_t`
    /// (packet.cc:56, test comment "interface 0 by default" cc :411) —
    /// and a null flow takes the no-override leg (host_ip stays unset,
    /// which rides the cc :282-:283 "Don't check for non-IP, non ARP"
    /// true leg unless the `ip` override applies).
    pub fn is_monitored(
        &self,
        p: &Packet,
        filter_type: FilterType,
        ip: Option<&SfIp>,
        flowdir: FlowCheckDirection,
    ) -> bool {
        // cc :244-:245: `if (!vartable) return true;` — deviation (b)
        // None posture.
        if self.vartable.is_none() {
            return true;
        }

        // cc :247-:249: port exclusion.
        if self.is_port_excluded(p) {
            return false;
        }

        // cc :251-:254: `if (intf_ip_list[type].empty()) return false;`
        // "the configuration did not have this type of rule".
        if self.intf_ip_list[filter_type as usize].is_empty() {
            return false;
        }

        // cc :256: `int32_t intf = p->pkth->ingress_index;` — deviation
        // (g) null-pkth posture: 0 (ground default-Packet value-init).
        let mut intf: i32 = match unsafe { p.pkth.as_ref() } {
            Some(pkth) => pkth.ingress_index,
            None => 0,
        };

        // cc :257-:272: host_ip selection per flowdir.
        let mut host_ip: Option<&SfIp> = None;
        if flowdir == FlowCheckDirection::Server {
            // deviation (g): null flow -> no intf override, host_ip unset.
            if let Some(flow) = unsafe { p.flow.as_ref() } {
                // cc :260-:261: `if (p->flow->server_intf !=
                // DAQ_PKTHDR_UNKNOWN) intf = p->flow->server_intf;`
                if flow.server_intf != DAQ_PKTHDR_UNKNOWN {
                    intf = flow.server_intf;
                }
                // cc :262: `host_ip = &p->flow->server_ip;`
                host_ip = Some(&flow.server_ip);
            }
        } else if flowdir == FlowCheckDirection::Client {
            if let Some(flow) = unsafe { p.flow.as_ref() } {
                // cc :266-:267
                if flow.client_intf != DAQ_PKTHDR_UNKNOWN {
                    intf = flow.client_intf;
                }
                // cc :268
                host_ip = Some(&flow.client_ip);
            }
        } else {
            // cc :271: `host_ip = p->ptrs.ip_api.get_src();`
            host_ip = p.ptrs.ip_api.get_src();
        }

        // cc :273-:274: `if (intf == DAQ_PKTHDR_UNKNOWN or intf < 0)
        // intf = DF_ANY_INTF;`
        if intf == DAQ_PKTHDR_UNKNOWN || intf < 0 {
            intf = DF_ANY_INTF;
        }

        // cc :275-:276: `if (ip) host_ip = ip;`
        if let Some(i) = ip {
            host_ip = Some(i);
        }

        // cc :278-:280: `auto varip = get_list(type, intf, true); if (!varip
        // and intf != DF_ANY_INTF) varip = get_list(type, DF_ANY_INTF,
        // true);`
        let mut varip = self.get_list(filter_type, intf, true);
        if varip.is_none() && intf != DF_ANY_INTF {
            varip = self.get_list(filter_type, DF_ANY_INTF, true);
        }

        // cc :282-:283: `if (!host_ip) return true;` — "Don't check for
        // non-IP, non ARP".
        let host_ip = match host_ip {
            None => return true,
            Some(h) => h,
        };

        // cc :285: `return sfvar_ip_in(varip, host_ip);` — the ground
        // NULL-var guard (`if (!var || !ip) return false;`,
        // sf_ipvar.cc:1150-:1152) maps the Rust None list to false.
        match varip {
            Some(v) => sfvar_ip_in(v, host_ip),
            None => false,
        }
    }

    /// cc :288-:333 `is_port_excluded(const Packet* p)` (ground private, h
    /// :70; pub per deviation (c)). "Port exclusion: if the ip is in the
    /// port x protocol list, return true." (cc :289).
    pub fn is_port_excluded(&self, p: &Packet) -> bool {
        // cc :293: `auto proto = p->ptrs.ip_api.proto();` — the landed
        // unsafe face (ip_api.rs:273-:281); SAFETY: the caller guarantees
        // the packet's ip_api header (if any) is live, the ground
        // deref posture.
        let proto = unsafe { p.ptrs.ip_api.proto() };

        // cc :295-:296: both port lists empty -> no exclusion rules.
        if self.port_ip_list[Direction::Client as usize].is_empty()
            && self.port_ip_list[Direction::Server as usize].is_empty()
        {
            return false;
        }

        // cc :298-:300: `if (!(proto == TCP or proto == UDP) or sp == 0
        // or dp == 0) return false;` (De Morgan on the proto gate).
        if (proto as u16 != PROTO_TCP && proto as u16 != PROTO_UDP)
            || p.ptrs.sp == 0
            || p.ptrs.dp == 0
        {
            return false;
        }

        // cc :302-:317: from-client leg — (sp, src) vs CLIENT then (dp,
        // dst) vs SERVER. The ground `sfvar_ip_in(get_port_list(...), ip)`
        // NULL guards (sf_ipvar.cc:1150-:1152) map the Rust None list /
        // None ip to the skip (false) leg.
        if p.is_from_client() {
            let key = Self::proto_port_key(proto as u16, p.ptrs.sp);
            if let (Some(list), Some(ip)) =
                (self.get_port_list(Direction::Client, key), p.ptrs.ip_api.get_src())
                && sfvar_ip_in(list, ip)
            {
                return true;
            }
            let key = Self::proto_port_key(proto as u16, p.ptrs.dp);
            if let (Some(list), Some(ip)) =
                (self.get_port_list(Direction::Server, key), p.ptrs.ip_api.get_dst())
                && sfvar_ip_in(list, ip)
            {
                return true;
            }
        } else if p.is_from_server() {
            // cc :319-:332: from-server mirror — (dp, dst) vs CLIENT then
            // (sp, src) vs SERVER.
            let key = Self::proto_port_key(proto as u16, p.ptrs.dp);
            if let (Some(list), Some(ip)) =
                (self.get_port_list(Direction::Client, key), p.ptrs.ip_api.get_dst())
                && sfvar_ip_in(list, ip)
            {
                return true;
            }
            let key = Self::proto_port_key(proto as u16, p.ptrs.sp);
            if let (Some(list), Some(ip)) =
                (self.get_port_list(Direction::Server, key), p.ptrs.ip_api.get_src())
                && sfvar_ip_in(list, ip)
            {
                return true;
            }
        }

        // cc :333-ish: `return false;`
        false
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