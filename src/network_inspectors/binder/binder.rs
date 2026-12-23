//! network_inspectors/binder/binder.cc — the binder inspector's pure-data
//! faces. Ground: /opt/data/snort3-src/src/network_inspectors/binder/binder.cc
//! (1,167 lines; class Binder at cc :485, class Stuff at cc :329-:347).
//!
//! UNIT 13 — Phase 3. Landed faces (all pure / data-only):
//! - to_string(sfip_var_t*)            cc :64-:94   -> to_string_sfip_var
//! - to_string(bitset<N>)              cc :96-:113  -> to_string_bitset
//! - to_string(unordered_set<T>)       cc :115-:133 -> to_string_set
//! - to_string(Role)                   cc :136-:148 -> role_to_string
//! - proto_to_string                   cc :149-:168 -> proto_to_string
//! - to_string(Action)                 cc :170-:184 -> action_to_string
//! - to_string(BindWhen)               cc :185-:292 -> bind_when_to_string
//! - to_string(BindUse)                cc :293-:323 -> bind_use_to_string
//! - Stuff::update                     cc :348-:388 -> Stuff::update
//! - check_id                          cc :631-:636 -> check_id
//! - is_ssl_transport_service          cc :752-:757 -> is_ssl_transport_service
//! - Binder ctor/dtor faces            cc :617-:629
//! - bind_api / nin_binder             cc :1122-:1166 (data faces)
//!
//! DEFERRED (seat gaps, documented in Deviations-from-Snort-3.md):
//! - handle_packet/handle_flow_setup/handle_flow_service_change/
//!   handle_appid_service_change/handle_assistant_gadget/
//!   handle_flow_after_reload: need Flow seats + InspectorManager + DetectionEngine.
//! - get_bindings/get_policy_bindings/find_gadget/apply/apply_assistant:
//!   need Inspector instances + DataBus publish.
//! - configure/show: need SnortConfig policy_map + ConfigLogger transcript.
//! - The seven DataHandler classes (cc :514-:616): need DataBus subscribe.

#![allow(dead_code)]

use crate::network_inspectors::binder::binding::{
    BindAction, BindRole, BindUse, BindWhat, BindWhen, Binding,
};
use crate::network_inspectors::binder::bind_module::{BIND_HELP, BIND_NAME};
use crate::sfip::sf_returns::{AF_INET, AF_INET6};
use crate::sfip::sf_ipvar::SfIpVar;
use crate::utils::bits::FixedBitSet;
// Class A inspector campaign task 5 — the bind_api registration record +
// record->BaseApi bridge + 'static nin storage + load face (ground
// binder.cc:1139-:1167; the perf_monitor.rs:173-:183 import precedent).
use crate::file_api::file_inspect::{
    API_OPTIONS, API_RESERVED, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR,
    InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::decode_data::PROTO_BIT__ANY_TYPE;
use crate::framework::inspector::InspectorType;

// ---------------------------------------------------------------------------
// cc :64-:94 — static std::string to_string(const sfip_var_t* list)
//
// Ground: walks list->head linked list, prints each node's addr via ntop,
// appends "/bits" for non-full-length prefixes, joins with ", ".
// DEVIATION: Rust SfIpVar is a Vec-based node list (not C linked list);
// the walk is over head.iter().
// ---------------------------------------------------------------------------

pub fn to_string_sfip_var(list: Option<&SfIpVar>) -> String {
    let Some(list) = list else {
        return String::new();
    };
    if list.head.is_empty() {
        return String::new();
    }

    let mut ipset = String::new();
    for node in list.head.iter() {
        let cidr = &node.ip;
        let addr = cidr.get_addr();
        // cc :76: ip->get_addr()->ntop(ip_str);
        if let Some(s) = addr.ntop(false) {
            ipset.push_str(&s);
        }

        // cc :77-:84: append /bits for partial prefixes
        let family = addr.get_family();
        let bits = cidr.get_bits();
        if (family as i16 == AF_INET6 && bits != 128) || (family as i16 == AF_INET && bits != 32) {
            let mut b = bits;
            if family as i16 == AF_INET && bits != 0 {
                b -= 96; // IPv4-mapped IPv6: subtract the 96-bit prefix
            }
            ipset.push('/');
            ipset.push_str(&b.to_string());
        }

        ipset.push_str(", ");
    }

    // cc :90-:91: erase trailing ", "
    if !ipset.is_empty() {
        ipset.truncate(ipset.len().saturating_sub(2));
    }

    ipset
}

// ---------------------------------------------------------------------------
// cc :96-:113 — template to_string(const std::bitset<N>& bitset)
//
// Ground: if none() or all() -> "". Otherwise list set indices space-joined.
// DEVIATION: Rust FixedBitSet has no none()/all() face; we compute them.
// ---------------------------------------------------------------------------

pub fn to_string_bitset<const N: usize>(bs: &FixedBitSet<N>) -> String {
    let count = bs.count();
    if count == 0 || count == N {
        return String::new();
    }

    let mut parts: Vec<String> = Vec::new();
    for i in 0..N {
        if bs.test(i) {
            parts.push(i.to_string());
        }
    }
    parts.join(" ")
}

// ---------------------------------------------------------------------------
// cc :115-:133 — template to_string(const std::unordered_set<T>& set)
//
// Ground: sort elements, join with " ". DEVIATION: Rust HashSet has no
// order; we collect + sort.
// ---------------------------------------------------------------------------

pub fn to_string_set<T: Ord + Copy + std::fmt::Display>(set: &std::collections::HashSet<T>) -> String {
    if set.is_empty() {
        return String::new();
    }
    let mut elements: Vec<T> = set.iter().copied().collect();
    elements.sort();
    elements
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<String>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// cc :136-:148 — static std::string to_string(const BindWhen::Role& role)
// ---------------------------------------------------------------------------

pub fn role_to_string(role: BindRole) -> &'static str {
    match role {
        BindRole::Client => "client",
        BindRole::Server => "server",
        _ => "", // BR_EITHER / BR_MAX -> "" (cc :145-:146)
    }
}

// ---------------------------------------------------------------------------
// cc :149-:168 — static std::string proto_to_string(unsigned proto)
//
// NOTE: the ground switches on PROTO_BIT__ values (bit flags), NOT protocol
// numbers. Each arm returns the name for that single bit.
// ---------------------------------------------------------------------------

use crate::framework::decode_data::{
    PROTO_BIT__FILE, PROTO_BIT__ICMP, PROTO_BIT__IP, PROTO_BIT__TCP, PROTO_BIT__UDP,
    PROTO_BIT__USER,
};

pub fn proto_to_string(proto: u32) -> &'static str {
    match proto {
        PROTO_BIT__IP => "ip",
        PROTO_BIT__ICMP => "icmp",
        PROTO_BIT__TCP => "tcp",
        PROTO_BIT__UDP => "udp",
        PROTO_BIT__USER => "user",
        PROTO_BIT__FILE => "file",
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// cc :170-:184 — static std::string to_string(const BindUse::Action& action)
// ---------------------------------------------------------------------------

pub fn action_to_string(action: BindAction) -> &'static str {
    match action {
        BindAction::Reset => "reset",
        BindAction::Block => "block",
        BindAction::Allow => "allow",
        _ => "", // BA_INSPECT / BA_MAX -> "" (cc :181-:182)
    }
}

// ---------------------------------------------------------------------------
// cc :185-:292 — static std::string to_string(const BindWhen& bw)
//
// Builds "{ role = X, ips_policy_id = N, vlans = ..., ... }" with criteria
// guards. The trailing comma before " }" is popped (cc :285-:286).
// ---------------------------------------------------------------------------

use crate::network_inspectors::binder::binding::bwc;

pub fn bind_when_to_string(bw: &BindWhen) -> String {
    let mut when = String::new();
    when.push('{');

    // cc :191-:193: role
    let role = role_to_string(bw.role);
    if !role.is_empty() {
        when.push_str(" role = ");
        when.push_str(role);
        when.push(',');
    }

    // cc :195-:196: ips_policy_id
    if bw.has_criteria(bwc::BWC_IPS_ID) {
        when.push_str(" ips_policy_id = ");
        when.push_str(&bw.ips_id_user.to_string());
        when.push(',');
    }

    // cc :198-:203: vlans
    if bw.has_criteria(bwc::BWC_VLANS) {
        let vlans = to_string_bitset(&bw.vlans);
        when.push_str(" vlans = ");
        when.push_str(&vlans);
        when.push(',');
    }

    // cc :204-:205: service
    if bw.has_criteria(bwc::BWC_SVC) {
        when.push_str(" service = ");
        when.push_str(&bw.svc);
        when.push(',');
    }

    // cc :207-:221: nets (split or combined)
    if bw.has_criteria(bwc::BWC_SPLIT_NETS) {
        let src_nets = to_string_sfip_var(bw.src_nets.as_deref());
        let dst_nets = to_string_sfip_var(bw.dst_nets.as_deref());
        if !src_nets.is_empty() {
            when.push_str(" src_nets = ");
            when.push_str(&src_nets);
            when.push(',');
        }
        if !dst_nets.is_empty() {
            when.push_str(" dst_nets = ");
            when.push_str(&dst_nets);
            when.push(',');
        }
    } else if bw.has_criteria(bwc::BWC_NETS) {
        let nets = to_string_sfip_var(bw.src_nets.as_deref());
        when.push_str(" nets = ");
        when.push_str(&nets);
        when.push(',');
    }

    // cc :222-:226: proto
    if bw.has_criteria(bwc::BWC_PROTO) {
        let proto = proto_to_string(bw.protos);
        when.push_str(" proto = ");
        when.push_str(proto);
        when.push(',');
    }

    // cc :228-:242: ports (split or combined)
    if bw.has_criteria(bwc::BWC_SPLIT_PORTS) {
        let src_ports = to_string_bitset(&bw.src_ports);
        let dst_ports = to_string_bitset(&bw.dst_ports);
        if !src_ports.is_empty() {
            when.push_str(" src_ports = ");
            when.push_str(&src_ports);
            when.push(',');
        }
        if !dst_ports.is_empty() {
            when.push_str(" dst_ports = ");
            when.push_str(&dst_ports);
            when.push(',');
        }
    } else if bw.has_criteria(bwc::BWC_PORTS) {
        let ports = to_string_bitset(&bw.src_ports);
        when.push_str(" ports = ");
        when.push_str(&ports);
        when.push(',');
    }

    // cc :243-:257: groups (split or combined)
    if bw.has_criteria(bwc::BWC_SPLIT_GROUPS) {
        let src_groups = to_string_set(&bw.src_groups);
        let dst_groups = to_string_set(&bw.dst_groups);
        if !src_groups.is_empty() {
            when.push_str(" src_groups = ");
            when.push_str(&src_groups);
            when.push(',');
        }
        if !dst_groups.is_empty() {
            when.push_str(" dst_groups = ");
            when.push_str(&dst_groups);
            when.push(',');
        }
    } else if bw.has_criteria(bwc::BWC_GROUPS) {
        let groups = to_string_set(&bw.src_groups);
        when.push_str(" groups = ");
        when.push_str(&groups);
        when.push(',');
    }

    // cc :258-:272: intfs (split or combined)
    if bw.has_criteria(bwc::BWC_SPLIT_INTFS) {
        let src_intfs = to_string_set(&bw.src_intfs);
        let dst_intfs = to_string_set(&bw.dst_intfs);
        if !src_intfs.is_empty() {
            when.push_str(" src_intfs = ");
            when.push_str(&src_intfs);
            when.push(',');
        }
        if !dst_intfs.is_empty() {
            when.push_str(" dst_intfs = ");
            when.push_str(&dst_intfs);
            when.push(',');
        }
    } else if bw.has_criteria(bwc::BWC_INTFS) {
        let intfs = to_string_set(&bw.src_intfs);
        when.push_str(" intfs = ");
        when.push_str(&intfs);
        when.push(',');
    }

    // cc :273-:278: addr_spaces
    if bw.has_criteria(bwc::BWC_ADDR_SPACES) {
        let addr_spaces = to_string_set(&bw.addr_spaces);
        when.push_str(" addr_spaces = ");
        when.push_str(&addr_spaces);
        when.push(',');
    }

    // cc :279-:282: tenants
    if bw.has_criteria(bwc::BWC_TENANTS) {
        let tenants = to_string_set(&bw.tenants);
        when.push_str(" tenants = ");
        when.push_str(&tenants);
        when.push(',');
    }

    // cc :285-:288: pop trailing comma, append " }"
    if when.len() > 1 {
        when.pop();
    }
    when.push_str(" }");

    when
}

// ---------------------------------------------------------------------------
// cc :293-:323 — static std::string to_string(const BindUse& bu)
//
// Builds "{ action = X, service = Y, type = Z, name = W }". The type field
// strips a leading '.' (cc :306). The name field appends " (reuse)" when
// same_file is set (cc :310-:311).
// ---------------------------------------------------------------------------

pub fn bind_use_to_string(bu: &BindUse) -> String {
    let mut use_ = String::new();
    use_.push('{');

    // cc :300-:301: action
    let action = action_to_string(bu.action);
    if !action.is_empty() {
        use_.push_str(" action = ");
        use_.push_str(action);
        use_.push(',');
    }

    // cc :304-:305: service
    if !bu.svc.is_empty() {
        use_.push_str(" service = ");
        use_.push_str(&bu.svc);
        use_.push(',');
    }

    // cc :307-:308: type (strip leading '.')
    if !bu.type_.is_empty() {
        let t = if bu.type_.starts_with('.') {
            &bu.type_[1..]
        } else {
            &bu.type_[..]
        };
        use_.push_str(" type = ");
        use_.push_str(t);
        use_.push(',');
    }

    // cc :309-:314: name (only if different from type; append "(reuse)")
    if !bu.name.is_empty() && bu.type_ != bu.name {
        use_.push_str(" name = ");
        use_.push_str(&bu.name);
        if bu.same_file {
            use_.push_str(" (reuse)");
        }
        use_.push(',');
    }

    // cc :317-:318: pop trailing comma, append " }"
    if use_.len() > 1 {
        use_.pop();
    }
    use_.push_str(" }");

    use_
}

// ---------------------------------------------------------------------------
// cc :329-:347 — struct Stuff
//
// Ground: holds action + five Inspector* slots (client/server/wizard/gadget/
// data) + update(). DEVIATION: Rust has no Inspector seat, so the five
// Inspector* fields are replaced with Option<u32> placeholder IDs (the
// ground's InspectorManager::get_inspector returns pointers; we store
// opaque IDs). The update() logic is ported verbatim.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct Stuff {
    /// ground: BindUse::Action action = BindUse::BA_INSPECT (cc :331)
    pub action: BindAction,
    /// ground: Inspector* client = nullptr (cc :333)
    pub client: Option<u32>,
    /// ground: Inspector* server = nullptr (cc :334)
    pub server: Option<u32>,
    /// ground: Inspector* wizard = nullptr (cc :335)
    pub wizard: Option<u32>,
    /// ground: Inspector* gadget = nullptr (cc :336)
    pub gadget: Option<u32>,
    /// ground: Inspector* data = nullptr (cc :337)
    pub data: Option<u32>,
}

impl Default for Stuff {
    fn default() -> Self {
        Self {
            action: BindAction::Inspect,
            client: None,
            server: None,
            wizard: None,
            gadget: None,
            data: None,
        }
    }
}

impl Stuff {
    /// cc :348-:388 — bool Stuff::update(const Binding& pb)
    ///
    /// DEVIATION: the ground reads pb.use.inspector (an Inspector*); Rust
    /// has no inspector seat, so we store the opaque ID from a new field
    /// on BindUse. For now, the ID is 0 (placeholder).
    pub fn update(&mut self, pb: &Binding) -> bool {
        // cc :350-:354: if action != BA_INSPECT, set and return true
        if pb.use_.action != BindAction::Inspect {
            self.action = pb.use_.action;
            return true;
        }

        // cc :356-:387: switch on what
        match pb.use_.what {
            BindWhat::None => {}
            BindWhat::Passive => {
                if self.data.is_none() {
                    self.data = Some(0); // DEVIATION: inspector ID placeholder
                }
            }
            BindWhat::Client => {
                if self.client.is_none() {
                    self.client = Some(0);
                }
            }
            BindWhat::Server => {
                if self.server.is_none() {
                    self.server = Some(0);
                }
            }
            BindWhat::Stream => {
                if self.client.is_none() {
                    self.client = Some(0);
                }
                if self.server.is_none() {
                    self.server = Some(0);
                }
            }
            BindWhat::Wizard => {
                self.wizard = Some(0);
                return true;
            }
            BindWhat::Gadget => {
                self.gadget = Some(0);
                return true;
            }
            _ => {}
        }
        false
    }
}

// ---------------------------------------------------------------------------
// cc :631-:636 — static void check_id(std::set<uint64_t>& ids, uint64_t id, const char* s)
//
// Ground: inserts id into set; if already present, ParseError.
// DEVIATION: Rust has no ParseError seat; we return false on duplicate.
// ---------------------------------------------------------------------------

pub fn check_id(ids: &mut std::collections::HashSet<u64>, id: u64, _s: &str) -> bool {
    // cc :633-:635: auto ret = ids.insert(id); if (!ret.second) ParseError(...)
    ids.insert(id)
}

// ---------------------------------------------------------------------------
// cc :752-:757 — static bool is_ssl_transport_service(const char* svc)
// ---------------------------------------------------------------------------

pub fn is_ssl_transport_service(svc: &str) -> bool {
    // cc :754-:755: static const std::set<std::string> ssl_transport_services
    const SSL_SERVICES: &[&str] = &[
        "https", "smtps", "imaps", "pop3s", "ftps", "telnets", "nntps", "ldaps",
    ];
    SSL_SERVICES.contains(&svc)
}

// ---------------------------------------------------------------------------
// cc :485-:513 — class Binder : public Inspector
//
// Landed data faces only (ctor/dtor fields). The runtime methods
// (handle_packet, get_bindings, configure, show, etc.) are deferred.
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct Binder {
    /// ground: std::vector<Binding> bindings (cc :512)
    pub bindings: Vec<Binding>,
    /// ground: std::vector<Binding> policy_bindings (cc :513)
    pub policy_bindings: Vec<Binding>,
}

impl Binder {
    /// cc :617-:620 — Binder(std::vector<Binding>&&, std::vector<Binding>&&)
    pub fn new(bindings: Vec<Binding>, policy_bindings: Vec<Binding>) -> Self {
        Self {
            bindings,
            policy_bindings,
        }
    }

    /// cc :622-:629 — ~Binder() { for each binding: b.clear(); }
    /// DEVIATION: Rust Binding has no clear() method yet; the drop is implicit.
    pub fn clear(&mut self) {
        // The ground calls b.clear() on each binding in the dtor. Rust's
        // Drop handles this implicitly. No-op for now.
    }
}

// ---------------------------------------------------------------------------
// cc :1122-:1166 — api stuff
//
// Ground: mod_ctor, mod_dtor, bind_ctor, bind_dtor, bind_api, nin_binder.
// Landed as data faces (the API struct shape). DEVIATION: the ground's
// InspectApi is a C struct with function pointers; Rust has no equivalent
// seat, so we land the name/help/type/proto_bits fields only.
// ---------------------------------------------------------------------------

/// cc :1122-:1123 — static Module* mod_ctor() { return new BinderModule; }
/// DEVIATION: Rust BinderModule::new() is the ctor face.
pub fn bind_mod_ctor() -> crate::network_inspectors::binder::bind_module::BinderModule {
    crate::network_inspectors::binder::bind_module::BinderModule::new()
}

/// cc :1125-:1126 — static void mod_dtor(Module* m) { delete m; }
/// DEVIATION: Rust drops the module implicitly.
pub fn bind_mod_dtor(_m: crate::network_inspectors::binder::bind_module::BinderModule) {}

/// cc :1128-:1132 — static Inspector* bind_ctor(Module* m)
/// DEVIATION: Rust has no Inspector seat; we return a Binder built from
/// the module's binding vectors.
pub fn bind_ctor(m: &mut crate::network_inspectors::binder::bind_module::BinderModule) -> Binder {
    Binder::new(m.get_bindings(), m.get_policy_bindings())
}

/// cc :1134-:1136 — static void bind_dtor(Inspector* p) { delete p; }
/// DEVIATION: Rust drops implicitly.
pub fn bind_dtor(_b: Binder) {}

/// cc :1139-:1165 — static const InspectApi bind_api
///
/// Landed as a data record (name, help, type, proto_bits). DEVIATION: the
/// ground's InspectApi has function-pointer slots (ctor, dtor, ssn, reset);
/// Rust has no equivalent seat.
#[derive(Clone, Debug)]
pub struct BindApi {
    /// ground: BIND_NAME (cc :1148)
    pub name: &'static str,
    /// ground: BIND_HELP (cc :1149)
    pub help: &'static str,
    /// ground: IT_PASSIVE (cc :1153)
    pub inspector_type: u32,
    /// ground: PROTO_BIT__ANY_TYPE (cc :1154)
    pub proto_bits: u32,
}

impl Default for BindApi {
    fn default() -> Self {
        Self {
            name: BIND_NAME,
            help: BIND_HELP,
            inspector_type: 1, // IT_PASSIVE (ground inspector.h :230)
            proto_bits: crate::framework::decode_data::PROTO_BIT__ANY_TYPE,
        }
    }
}

/// cc :1167 — const BaseApi* nin_binder = &bind_api.base;
/// DEVIATION: Rust has no BaseApi seat; we expose the BindApi record.
pub static NIN_BINDER: BindApi = BindApi {
    name: BIND_NAME,
    help: BIND_HELP,
    inspector_type: 1, // IT_PASSIVE
    proto_bits: crate::framework::decode_data::PROTO_BIT__ANY_TYPE,
};

// ============================================================================
// Class A inspector campaign task 5 — the bind_api registration record
// + record->BaseApi bridge + 'static nin storage + load face
// (ground binder.cc:1139-:1167; the perf_monitor.rs:1080-:1155 template)
// ============================================================================

/// cc:1139-:1165 — `static const InspectApi bind_api = { ... };` as the
/// landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the arp_spoof registration-only law). NOTE the features
/// seat here is API_RESERVED (cc:1146, 0) — NOT PLUGIN_SO_RELOAD. The
/// `mod_ctor`/`mod_dtor` module slots (cc:1150-:1151) carry no Rust
/// counterpart (R3) — documented, absent (the file_inspect.rs:484 law).
pub const BIND_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:1142
    size: PROBE_SIZEOF_INSPECT_API, // cc:1143 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:1144
    version: 0, // cc:1145
    features: API_RESERVED, // cc:1146 (API_RESERVED = 0)
    options: API_OPTIONS, // cc:1147
    name: BIND_NAME, // cc:1148 ("binder", bind_module.rs :53)
    help: BIND_HELP, // cc:1149 (bind_module.rs :55)
    itype: InspectorType::Passive as u32, // cc:1153 IT_PASSIVE (inspector.h :247)
    proto_bits: PROTO_BIT__ANY_TYPE, // cc:1154 (decode_data.rs :85)
    buffers: None, // cc:1155 nullptr
    service: "", // cc:1156 nullptr -> ""
    pinit: false, // cc:1157 nullptr
    pterm: false, // cc:1158 nullptr
    tinit: false, // cc:1159 nullptr
    tterm: false, // cc:1160 nullptr
    ctor: true, // cc:1161 bind_ctor
    dtor: true, // cc:1162 bind_dtor
    ssn: false, // cc:1163 nullptr
    reset: false, // cc:1164 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground bind_api
/// base seat, cc:1141-:1152). Slot map: plugin_type=PT_INSPECTOR
/// (cc:1142), size=the 152 probe pin (cc:1143, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:1144), version (cc:1145),
/// features=API_RESERVED (cc:1146), name=BIND_NAME (cc:1148),
/// help=BIND_HELP (cc:1149). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:1147, a
/// 0 constant); the Rust record stores it as u32 (file_inspect.rs:492
/// `pub options: u32`), so the head face maps it to None — the load walk
/// never dereferences the C string (register_plugin plugin_manager.rs
/// reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:1147 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:1167 `const BaseApi* nin_binder = &bind_api.base;` as 'static
/// storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry;
/// the ground bare pointer carries no terminator (the 19p posture).
static NIN_BINDER_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&BIND_API)];

/// The load face: `&[&BaseApi]` — the single cc:1167 `&bind_api.base`
/// head. The ground nin_binder is a BARE POINTER (cc:1167), but the port's
/// load_plugins takes a slice, so this rides a 1-element slice.
static NIN_BINDER_REFS: [&'static BaseApi; 1] = [&NIN_BINDER_STORAGE[0]];

/// cc:1167 nin_binder as the loader consumes it —
/// network_inspectors.cc:49-:55 the network_inspectors[] array's first
/// head (cc:51 `nin_binder,`), fed by cc:59
/// `PluginManager::load_plugins(network_inspectors);`. ONE real head; the
/// cc:54 nullptr terminator rides the slice length (the 19p posture). The
/// legacy BindApi record + NIN_BINDER static above stay intact as the
/// simplified-shape twin.
pub fn nin_binder_api_refs() -> &'static [&'static BaseApi] {
    &NIN_BINDER_REFS
}
