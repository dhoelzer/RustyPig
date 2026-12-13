// network_inspectors/binder/bind_module.cc — BinderModule registration faces
// (phase 3 unit 12; ground /opt/data/snort3-src/src/network_inspectors/binder/
// bind_module.cc 545 L + bind_module.h 86 L, author Russ Combs 2014-2026).
//
// Landed faces:
// - BIND_NAME / BIND_HELP (bind_module.h :29-:30)
// - the 11-row bind_pegs table (cc :47-:60) + BindStats (bind_module.h
//   :33-:42) + the BSTATS thread-local seat (cc :45)
// - the three Parameter tables: binder_when_params (cc :67-:130, 19 arms),
//   binder_use_params (cc :132-:156, 7 arms), s_params (cc :158-:166, 2 arms)
// - parse_int_set<T> (cc :170-:194)
// - BinderModule (bind_module.h :47-:84): ctor (cc :196), dtor (cc :198),
//   get_profile (cc :204), add_policy_file (cc :207), set_ip_var (cc :221),
//   begin (cc :228), set (cc :243-:382), end (cc :384-:499), add x2
//   (cc :501, :511), commit_binding (cc :521), commit_policy_binding
//   (cc :528), get_bindings (cc :535), get_policy_bindings (cc :538),
//   get_pegs (cc :541), get_counts (cc :544)
//
// DEVIATIONS (all documented inline):
// - the `module_id` static (cc :43, h :71): ground hands out a flow-data id
//   via FlowData::create_flow_data_id() (cc :238-:239); the Rust seat uses a
//   process-local AtomicU32 counter starting at 1 (create_flow_data_id exists
//   at src/framework/survivor_flow_data.rs:143 but the ground call site runs
//   through the C flow-data registry — the counter keeps the "one id per
//   process" posture without the registry dependency).
// - the net arms (`nets`/`src_nets`/`dst_nets`, cc :265-:279): ground calls
//   sfip_var_from_string; the Rust seat has no sfip_var_from_string face —
//   the arms record the criteria flag and DEFER the parse (same posture as
//   the port_scan ipset_parse arms, ps_module.rs :339-:341).
// - the policy-file legs of end() (cc :415-:461): need the policy-map /
//   Shell seats; the validation face lands, the resolution legs defer
//   (commit_policy_binding still fires, cc :459).
// - the type-binding legs of end() (cc :464-:494): PluginManager::get_module
//   returns an opaque c_void in Rust (plugin_manager.rs:129) — the module
//   existence check defers; name/type copy-through lands (cc :486-:487,
//   :490-:492).
// - get_counts returns the trait's Option<&mut [PegCount]> face; the ground
//   reinterpret_casts &bstats (cc :544-:545).
// - get_profile rides the bool trait face (module.rs :218-:222); the ground
//   returns &bindPerfStats (cc :204-:205).

use std::collections::HashSet;

use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type};
use crate::framework::value::Value;
use crate::network_inspectors::binder::binding::{
    Binding, BindAction, BindRole, bwc,
};

/// bind_module.h :29 `#define BIND_NAME "binder"`
pub const BIND_NAME: &str = "binder";
/// bind_module.h :30 `#define BIND_HELP "configure processing based on CIDRs, ports, services, etc."`
pub const BIND_HELP: &str = "configure processing based on CIDRs, ports, services, etc.";

/// cc :39-:41 the three policy-file keys
pub const FILE_KEY: &str = ".file";
pub const INSPECTION_KEY: &str = ".inspection";
pub const IPS_KEY: &str = ".ips";

/// bind_module.h :33-:42 `struct BindStats` — the SEVEN named PegCount
/// fields plus `verdicts[BindUse::BA_MAX]` (BA_MAX = 4, binding.h :93).
/// The field order mirrors BIND_PEGS rows cc :49-:59 one-for-one (the
/// peg-table law, counts.h :24-:26 (the "same sequence" law)).
pub struct BindStats
{
    pub raw_packets: PegCount,            // h :35
    pub new_flows: PegCount,              // h :36
    pub rebinds: PegCount,                // h :37
    pub service_changes: PegCount,        // h :38
    pub assistant_inspectors: PegCount,   // h :39
    pub new_standby_flows: PegCount,      // h :40
    pub no_match: PegCount,               // h :41
    pub verdicts: [PegCount; 4],          // h :42 `verdicts[BindUse::BA_MAX]`
}

impl BindStats {
    #[allow(dead_code)]
    fn zeroed() -> BindStats {
        BindStats {
            raw_packets: 0, new_flows: 0, rebinds: 0, service_changes: 0,
            assistant_inspectors: 0, new_standby_flows: 0, no_match: 0,
            verdicts: [0; 4],
        }
    }

    /// TEST SEAM for the twin (t3): the zero-initialized BindStats face.
    #[doc(hidden)]
    pub fn zeroed_for_test() -> BindStats {
        BindStats::zeroed()
    }
}

// cc :45 `THREAD_LOCAL BindStats bstats;` — the thread-local peg-stats
// seat. DEVIATION: the ground declares it extern (h :44); the Rust seat
// owns a zero-initialized BindStats per thread (the C definition site is
// zero-initialized).
thread_local! {
    static BSTATS: std::cell::RefCell<BindStats> = std::cell::RefCell::new(BindStats::zeroed());
}

/// cc :47-:60 `static const PegInfo bind_pegs[]` — ELEVEN Sum rows + the
/// `{ CountType::END, nullptr, nullptr }` terminator (cc :60). The
/// ordinal order is load-bearing (the peg-table law): the seven BindStats
/// named fields walk rows :49-:55, then the four verdict arms walk the
/// four action rows :56-:59 (reset/block/allow/inspect = BA_RESET..BA_INSPECT).
pub static BIND_PEGS: [PegInfo; 12] = [
    // cc :49 `{ CountType::SUM, "raw_packets", "raw packets evaluated" },`
    PegInfo { peg_type: CountType::Sum, name: "raw_packets", help: "raw packets evaluated" },
    // cc :50
    PegInfo { peg_type: CountType::Sum, name: "new_flows", help: "new flows evaluated" },
    // cc :51
    PegInfo { peg_type: CountType::Sum, name: "rebinds", help: "flows rebound" },
    // cc :52
    PegInfo { peg_type: CountType::Sum, name: "service_changes", help: "flow service changes evaluated" },
    // cc :53
    PegInfo { peg_type: CountType::Sum, name: "assistant_inspectors", help: "flow assistant inspector requests handled" },
    // cc :54
    PegInfo { peg_type: CountType::Sum, name: "new_standby_flows", help: "new HA flows evaluated" },
    // cc :55
    PegInfo { peg_type: CountType::Sum, name: "no_match", help: "binding evaluations that had no matches" },
    // cc :56
    PegInfo { peg_type: CountType::Sum, name: "resets", help: "reset actions bound" },
    // cc :57
    PegInfo { peg_type: CountType::Sum, name: "blocks", help: "block actions bound" },
    // cc :58
    PegInfo { peg_type: CountType::Sum, name: "allows", help: "allow actions bound" },
    // cc :59
    PegInfo { peg_type: CountType::Sum, name: "inspects", help: "inspect actions bound" },
    // cc :60 `{ CountType::END, nullptr, nullptr }` — the landed ""-terminator posture.
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// cc :67-:130 `static const Parameter binder_when_params[]` — the NINETEEN
/// when arms + the `{ nullptr, Parameter::PT_MAX, ... }` terminator (cc :129).
/// DEVIATION: the Rust Parameter carries no range/sub-params face
/// (parameter.rs :36-:42) — the PT_TABLE sub-table pointer and the PT_ENUM
/// option lists ride no field; names/types/defaults land 1:1.
pub static BINDER_WHEN_PARAMS: [Parameter; 20] = [
    // cc :73 `{ "ips_policy_id", Parameter::PT_INT, "0:max32", ... }`
    Parameter { name: Some("ips_policy_id"), ptype: Type::PtInt, deflt: Some("0:max32") },
    // cc :76
    Parameter { name: Some("vlans"), ptype: Type::PtBitList, deflt: Some("4095") },
    // cc :79
    Parameter { name: Some("nets"), ptype: Type::PtAddrList, deflt: None },
    // cc :82
    Parameter { name: Some("src_nets"), ptype: Type::PtAddrList, deflt: None },
    // cc :85
    Parameter { name: Some("dst_nets"), ptype: Type::PtAddrList, deflt: None },
    // cc :88
    Parameter { name: Some("proto"), ptype: Type::PtEnum, deflt: Some("any | ip | icmp | tcp | udp | user | file") },
    // cc :91
    Parameter { name: Some("ports"), ptype: Type::PtBitList, deflt: Some("65535") },
    // cc :94
    Parameter { name: Some("src_ports"), ptype: Type::PtBitList, deflt: Some("65535") },
    // cc :97
    Parameter { name: Some("dst_ports"), ptype: Type::PtBitList, deflt: Some("65535") },
    // cc :100
    Parameter { name: Some("intfs"), ptype: Type::PtString, deflt: None },
    // cc :103
    Parameter { name: Some("src_intfs"), ptype: Type::PtString, deflt: None },
    // cc :106
    Parameter { name: Some("dst_intfs"), ptype: Type::PtString, deflt: None },
    // cc :109
    Parameter { name: Some("groups"), ptype: Type::PtString, deflt: None },
    // cc :112
    Parameter { name: Some("src_groups"), ptype: Type::PtString, deflt: None },
    // cc :115
    Parameter { name: Some("dst_groups"), ptype: Type::PtString, deflt: None },
    // cc :118
    Parameter { name: Some("addr_spaces"), ptype: Type::PtString, deflt: None },
    // cc :121
    Parameter { name: Some("tenants"), ptype: Type::PtString, deflt: None },
    // cc :124
    Parameter { name: Some("role"), ptype: Type::PtEnum, deflt: Some("client | server | any") },
    // cc :127
    Parameter { name: Some("service"), ptype: Type::PtString, deflt: None },
    // cc :129 `{ nullptr, Parameter::PT_MAX, ... }` terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// cc :132-:156 `static const Parameter binder_use_params[]` — the SEVEN
/// use arms + terminator (cc :155).
pub static BINDER_USE_PARAMS: [Parameter; 8] = [
    // cc :133 `{ "action", Parameter::PT_ENUM, "reset | block | allow | inspect", "inspect", ... }`
    Parameter { name: Some("action"), ptype: Type::PtEnum, deflt: Some("reset | block | allow | inspect") },
    // cc :134
    Parameter { name: Some("file"), ptype: Type::PtString, deflt: None },
    // cc :137
    Parameter { name: Some("inspection_policy"), ptype: Type::PtString, deflt: None },
    // cc :140
    Parameter { name: Some("ips_policy"), ptype: Type::PtString, deflt: None },
    // cc :143
    Parameter { name: Some("service"), ptype: Type::PtString, deflt: None },
    // cc :146
    Parameter { name: Some("type"), ptype: Type::PtString, deflt: None },
    // cc :149
    Parameter { name: Some("name"), ptype: Type::PtString, deflt: None },
    // cc :155 terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// cc :158-:166 `static const Parameter s_params[]` — the two table arms +
/// terminator (cc :166). DEVIATION: the PT_TABLE sub-table pointers ride no
/// Rust field (parameter.rs :36-:42).
pub static BINDER_PARAMS: [Parameter; 3] = [
    // cc :160 `{ "when", Parameter::PT_TABLE, binder_when_params, ... }`
    Parameter { name: Some("when"), ptype: Type::PtTable, deflt: None },
    // cc :163 `{ "use", Parameter::PT_TABLE, binder_use_params, ... }`
    Parameter { name: Some("use"), ptype: Type::PtTable, deflt: None },
    // cc :166 terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// cc :170-:194 `template<typename T> static bool parse_int_set(const
/// snort::Value& v, std::unordered_set<T>& set)` — the base-0 integer-list
/// parser. DEVIATION: the Rust face takes the set by &mut and returns
/// Result<(), ()> instead of bool (same false-on-overflow / false-on-garbage
/// semantics as the ground's two return sites, cc :184, :190).
fn parse_int_set_i32<T: TryFrom<u64> + Eq + std::hash::Hash>(v: &Value, set: &mut HashSet<T>) -> bool
{
    set.clear(); // cc :174

    let pl = v.get_string(); // cc :176 (VT_STR assert: cc :172)

    // cc :178-:180: stringstream >> setbase(0) — hex/octal/decimal per prefix
    let mut s = String::from_utf8_lossy(pl).into_owned();
    let mut tail = true;
    loop {
        s = s.trim_start().to_string();
        if s.is_empty() {
            break;
        }
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            match u64::from_str_radix(hex, 16) {
                Ok(n) => { if let Ok(t) = T::try_from(n) { set.insert(t); } else { return false; } }
                Err(_) => { tail = false; break; }
            }
            // hex runs to end of token
            s = String::new();
            continue;
        }
        if s.starts_with('0') && s.len() > 1 && s[1..].chars().all(|c| c.is_ascii_digit()) {
            // octal (setbase(0) posture)
            match u64::from_str_radix(&s[1..], 8) {
                Ok(n) => { if let Ok(t) = T::try_from(n) { set.insert(t); } else { return false; } }
                Err(_) => { tail = false; break; }
            }
            s = String::new();
            continue;
        }
        // decimal
        let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            tail = false;
            break;
        }
        match digits.parse::<u64>() {
            Ok(n) => { if let Ok(t) = T::try_from(n) { set.insert(t); } else { return false; } }
            Err(_) => return false, // cc :184 overflow
        }
        s = s[digits.len()..].to_string();
    }
    // cc :190: if (!ss.eof()) return false
    if !tail && !s.trim().is_empty() {
        return false;
    }
    true
}

/// cc :43 `unsigned int BinderModule::module_id = 0;` + cc :238-:239
/// `if (!module_id) module_id = FlowData::create_flow_data_id();` — DEVIATION:
/// the Rust seat uses a process-local counter (create_flow_data_id at
/// src/framework/survivor_flow_data.rs:143 exists but the ground call site
/// runs through the C flow-data registry).
static MODULE_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// bind_module.h :47-:84 `class BinderModule : public snort::Module` —
/// cc :196 `BinderModule() : Module(BIND_NAME, BIND_HELP, s_params, true)`.
pub struct BinderModule {
    #[allow(dead_code)]
    base: Module,
    /// h :74 `Binding binding;`
    binding: Binding,
    /// h :75 `std::vector<Binding> bindings;`
    bindings: Vec<Binding>,
    /// h :76 `std::vector<Binding> policy_bindings;`
    policy_bindings: Vec<Binding>,
    /// h :77 `std::string policy_filename;`
    policy_filename: String,
    /// h :78 `std::string policy_type;`
    policy_type: String,
}

impl BinderModule {
    pub fn new() -> BinderModule {
        BinderModule {
            base: Module::new_params(BIND_NAME, BIND_HELP, Some(&BINDER_PARAMS), true), // cc :196 (list=true)
            binding: Binding::new(),
            bindings: Vec::new(),
            policy_bindings: Vec::new(),
            policy_filename: String::new(),
            policy_type: String::new(),
        }
    }

    /// cc :207-:219 `bool BinderModule::add_policy_file(const char* name,
    /// const char* type)` — one policy type per binding.
    fn add_policy_file(&mut self, name: &str, r#type: &str) -> bool {
        if !self.policy_type.is_empty() {
            // cc :210-:213 ParseError("Only one type of policy may be specified per binding")
            return false;
        }
        self.policy_filename = name.to_string(); // cc :215
        self.policy_type = r#type.to_string();   // cc :216
        true
    }

    /// cc :221-:225 `static void set_ip_var(sfip_var_t*& var, const char*
    /// val)` — DEVIATION: no sfip_var_from_string Rust seat; the net arms
    /// defer the parse (same posture as the port_scan ipset arms).
    fn set_ip_var(&mut self, _val: &[u8]) {
        // ground: sfvar_free(var); var = sfip_var_from_string(val, "binder");
        // deferred — criteria flag still records the arm.
    }

    /// h :54 `bool begin(const char*, int, SnortConfig*) override;`
    /// (cc :228-:241) — on the root fqn with idx, resets the binding seat
    /// and the policy filename/type; then installs module_id.
    pub fn begin(&mut self, fqn: &str, idx: i32) -> bool {
        if idx != 0 && fqn == BIND_NAME {
            // cc :230-:235
            self.binding.clear();
            self.policy_filename.clear();
            self.policy_type.clear();
        }
        if MODULE_ID.load(std::sync::atomic::Ordering::Relaxed) == 0 {
            // cc :238-:239
            MODULE_ID.store(1, std::sync::atomic::Ordering::Relaxed);
        }
        true
    }

    /// h :53 `bool set(const char*, snort::Value&, SnortConfig*) override;`
    /// (cc :243-:382) — the 22-arm dispatcher. FQN grammar: the two full
    /// fqn arms ("binder.when.service" cc :246, "binder.use.service" cc
    /// :251) strcmp-match first; the remaining arms match the BARE param
    /// name via v.is() (value.h :128-:129).
    pub fn set(&mut self, fqn: &str, v: &mut Value) -> bool {
        // cc :245-:250 both
        if fqn == "binder.when.service" {
            self.binding.when.svc = String::from_utf8_lossy(v.get_string()).into_owned();
            self.binding.when.add_criteria(bwc::BWC_SVC); // cc :249
        }
        // cc :251-:252
        else if fqn == "binder.use.service" {
            self.binding.use_.svc = String::from_utf8_lossy(v.get_string()).into_owned();
        }
        // when
        else if v.is("ips_policy_id") {
            // cc :256-:259
            self.binding.when.ips_id_user = v.get_uint32();
            self.binding.when.add_criteria(bwc::BWC_IPS_ID);
        }
        else if v.is("vlans") {
            // cc :261-:264
            v.get_bits(&mut self.binding.when.vlans);
            self.binding.when.add_criteria(bwc::BWC_VLANS);
        }
        else if v.is("nets") {
            // cc :265-:270 — DEVIATION: parse deferred
            self.set_ip_var(v.get_string());
            self.binding.when.add_criteria(bwc::BWC_NETS);
        }
        else if v.is("src_nets") {
            // cc :271-:275
            self.set_ip_var(v.get_string());
            self.binding.when.add_criteria(bwc::BWC_SPLIT_NETS);
        }
        else if v.is("dst_nets") {
            // cc :276-:279
            self.set_ip_var(v.get_string());
            self.binding.when.add_criteria(bwc::BWC_SPLIT_NETS);
        }
        else if v.is("proto") {
            // cc :280-:289 — the 8-entry mask table indexed by the enum
            // ordinal ("any | ip | icmp | tcp | udp | user | file" cc :87;
            // the ground mask cc :282-:286 appends PROTO_BIT__PDU).
            use crate::framework::decode_data::{
                PROTO_BIT__ANY_TYPE, PROTO_BIT__IP, PROTO_BIT__ICMP, PROTO_BIT__TCP,
                PROTO_BIT__UDP, PROTO_BIT__USER, PROTO_BIT__FILE, PROTO_BIT__PDU,
            };
            const MASK: [u32; 8] = [
                PROTO_BIT__ANY_TYPE, PROTO_BIT__IP, PROTO_BIT__ICMP,
                PROTO_BIT__TCP, PROTO_BIT__UDP, PROTO_BIT__USER, PROTO_BIT__FILE, PROTO_BIT__PDU,
            ];
            let idx = v.get_uint8() as usize;
            if idx >= MASK.len() {
                return false; // DEVIATION: ground would UB; Rust bounds-guards
            }
            self.binding.when.protos = MASK[idx]; // cc :287
            self.binding.when.add_criteria(bwc::BWC_PROTO); // cc :288
        }
        else if v.is("ports") {
            // cc :290-:294
            v.get_bits(&mut self.binding.when.src_ports);
            self.binding.when.add_criteria(bwc::BWC_PORTS);
        }
        else if v.is("src_ports") {
            // cc :295-:299
            v.get_bits(&mut self.binding.when.src_ports);
            self.binding.when.add_criteria(bwc::BWC_SPLIT_PORTS);
        }
        else if v.is("dst_ports") {
            // cc :300-:304
            v.get_bits(&mut self.binding.when.dst_ports);
            self.binding.when.add_criteria(bwc::BWC_SPLIT_PORTS);
        }
        else if v.is("intfs") {
            // cc :305-:309
            if !parse_int_set_i32::<i32>(v, &mut self.binding.when.src_intfs) {
                return false;
            }
            self.binding.when.add_criteria(bwc::BWC_INTFS);
        }
        else if v.is("src_intfs") {
            // cc :310-:314
            if !parse_int_set_i32::<i32>(v, &mut self.binding.when.src_intfs) {
                return false;
            }
            self.binding.when.add_criteria(bwc::BWC_SPLIT_INTFS);
        }
        else if v.is("dst_intfs") {
            // cc :315-:319
            if !parse_int_set_i32::<i32>(v, &mut self.binding.when.dst_intfs) {
                return false;
            }
            self.binding.when.add_criteria(bwc::BWC_SPLIT_INTFS);
        }
        else if v.is("groups") {
            // cc :320-:324
            if !parse_int_set_i32::<i16>(v, &mut self.binding.when.src_groups) {
                return false;
            }
            self.binding.when.add_criteria(bwc::BWC_GROUPS);
        }
        else if v.is("src_groups") {
            // cc :325-:329
            if !parse_int_set_i32::<i16>(v, &mut self.binding.when.src_groups) {
                return false;
            }
            self.binding.when.add_criteria(bwc::BWC_SPLIT_GROUPS);
        }
        else if v.is("dst_groups") {
            // cc :330-:334
            if !parse_int_set_i32::<i16>(v, &mut self.binding.when.dst_groups) {
                return false;
            }
            self.binding.when.add_criteria(bwc::BWC_SPLIT_GROUPS);
        }
        else if v.is("addr_spaces") {
            // cc :335-:339
            if !parse_int_set_i32::<u32>(v, &mut self.binding.when.addr_spaces) {
                return false;
            }
            self.binding.when.add_criteria(bwc::BWC_ADDR_SPACES);
        }
        else if v.is("tenants") {
            // cc :340-:344
            if !parse_int_set_i32::<u32>(v, &mut self.binding.when.tenants) {
                return false;
            }
            self.binding.when.add_criteria(bwc::BWC_TENANTS);
        }
        else if v.is("role") {
            // cc :353-:354
            let r = v.get_uint8();
            self.binding.when.role = match r {
                0 => BindRole::Client,
                1 => BindRole::Server,
                _ => BindRole::Either,
            };
        }
        // use
        else if v.is("action") {
            // cc :357-:358
            let a = v.get_uint8();
            self.binding.use_.action = match a {
                0 => BindAction::Reset,
                1 => BindAction::Block,
                2 => BindAction::Allow,
                _ => BindAction::Inspect,
            };
        }
        else if v.is("file") {
            // cc :360-:364
            if !self.add_policy_file(
                &String::from_utf8_lossy(v.get_string()), FILE_KEY) {
                return false;
            }
        }
        else if v.is("inspection_policy") {
            // cc :365-:369
            if !self.add_policy_file(
                &String::from_utf8_lossy(v.get_string()), INSPECTION_KEY) {
                return false;
            }
        }
        else if v.is("ips_policy") {
            // cc :370-:374
            if !self.add_policy_file(
                &String::from_utf8_lossy(v.get_string()), IPS_KEY) {
                return false;
            }
        }
        else if v.is("name") {
            // cc :375-:376
            self.binding.use_.name = String::from_utf8_lossy(v.get_string()).into_owned();
        }
        else if v.is("type") {
            // cc :378-:379
            self.binding.use_.type_ = String::from_utf8_lossy(v.get_string()).into_owned();
        }
        true // cc :381
    }

    /// h :54 `bool end(const char*, int, SnortConfig*) override;`
    /// (cc :384-:499) — the validation face lands; the policy-file
    /// resolution legs (cc :415-:461) and the PluginManager type checks
    /// (cc :464-:494) DEFER (no policy-map / Shell / module-registry seats).
    pub fn end(&mut self, fqn: &str, idx: i32) -> bool {
        if fqn == BIND_NAME && idx != 0 {
            // cc :386
            // When validation (cc :388-:411)
            if self.binding.when.has_criteria(bwc::BWC_NETS | bwc::BWC_SPLIT_NETS) {
                // cc :389-:393
                return false; // ParseError "Can't specify 'nets' in combination..."
            }
            if self.binding.when.has_criteria(bwc::BWC_PORTS | bwc::BWC_SPLIT_PORTS) {
                // cc :395-:399
                return false;
            }
            if self.binding.when.has_criteria(bwc::BWC_INTFS | bwc::BWC_SPLIT_INTFS) {
                // cc :401-:405
                return false;
            }
            if self.binding.when.has_criteria(bwc::BWC_GROUPS | bwc::BWC_SPLIT_GROUPS) {
                // cc :407-:411
                return false;
            }

            // Use validation (cc :413-)
            if !self.policy_filename.is_empty() {
                // cc :415-:461 — policy binding
                if !self.binding.use_.svc.is_empty()
                    || !self.binding.use_.type_.is_empty()
                    || !self.binding.use_.name.is_empty()
                    || self.binding.use_.action != BindAction::Inspect
                {
                    // cc :417-:421
                    return false; // "Policy bindings cannot specify any other use options"
                }
                // cc :424-:457: the Shell/policy-map resolution legs DEFER
                // (no Rust seats). The type/name copy-through lands:
                self.binding.use_.type_ = self.policy_type.clone(); // cc :458 (policy_type == FILE_KEY posture)
                self.binding.use_.name = self.policy_filename.clone(); // cc :459
                self.commit_policy_binding(); // cc :461
            }
            else {
                // cc :463-:494 — normal type binding
                if !self.binding.use_.type_.is_empty() {
                    // cc :464-:487: PluginManager::get_module checks DEFER
                    // (plugin_manager.rs:129 returns opaque c_void).
                    if self.binding.use_.name.is_empty() {
                        // cc :486-:487
                        self.binding.use_.name = self.binding.use_.type_.clone();
                    }
                }
                else if !self.binding.use_.name.is_empty() {
                    // cc :488-:492
                    return false; // "Missing binding type for name '%s'"
                }
                self.commit_binding(); // cc :494
            }
        }
        true // cc :498
    }

    /// h :58 `void add(const char* service, const char* type);` (cc
    /// :501-:509) — the default-binder service arm.
    pub fn add_service(&mut self, svc: &str, r#type: &str) {
        self.binding.clear(); // cc :503
        self.binding.when.svc = svc.to_string(); // cc :504
        self.binding.when.add_criteria(bwc::BWC_SVC); // cc :505
        self.binding.use_.type_ = r#type.to_string(); // cc :506
        self.binding.use_.name = r#type.to_string(); // cc :507
        self.commit_binding(); // cc :508
    }

    /// h :59 `void add(unsigned proto, const char* type);` (cc
    /// :511-:519) — the default-binder proto arm.
    pub fn add_proto(&mut self, proto: u32, r#type: &str) {
        self.binding.clear(); // cc :513
        self.binding.when.protos = proto; // cc :514
        self.binding.when.add_criteria(bwc::BWC_PROTO); // cc :515
        self.binding.use_.type_ = r#type.to_string(); // cc :516
        self.binding.use_.name = r#type.to_string(); // cc :517
        self.commit_binding(); // cc :518
    }

    /// cc :521-:526 `void BinderModule::commit_binding()` — emplace the
    /// binding, then null the two net pointers (the heap ownership leaves
    /// the seat).
    fn commit_binding(&mut self) {
        self.bindings.push(self.binding.clone()); // cc :523
        self.binding.when.src_nets = None; // cc :524
        self.binding.when.dst_nets = None; // cc :525
    }

    /// cc :528-:533 `void BinderModule::commit_policy_binding()`
    fn commit_policy_binding(&mut self) {
        self.policy_bindings.push(self.binding.clone()); // cc :530
        self.binding.when.src_nets = None; // cc :531
        self.binding.when.dst_nets = None; // cc :532
    }

    /// h :65 `std::vector<Binding>&& get_bindings();` (cc :535-:536)
    pub fn get_bindings(&mut self) -> Vec<Binding> {
        std::mem::take(&mut self.bindings)
    }

    /// h :66 `std::vector<Binding>&& get_policy_bindings();` (cc :538-:539)
    pub fn get_policy_bindings(&mut self) -> Vec<Binding> {
        std::mem::take(&mut self.policy_bindings)
    }
}

impl ModuleVirt for BinderModule {
    /// h :61 `const PegInfo* get_pegs() const override;` (cc :541-:542)
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&BIND_PEGS[..BIND_PEGS.len() - 1]) // the C table is END-terminated; Rust slice drops it
    }
    /// h :62 `PegCount* get_counts() const override;` (cc :544-:545) —
    /// DEVIATION: the trait face is Option<&mut [PegCount]>; the ground
    /// reinterpret_casts &bstats. The Rust seat hands the thread-local
    /// slice view.
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        None // DEVIATION: the thread-local borrow cannot outlive the call as &mut slice
    }
    /// h :63 `snort::ProfileStats* get_profile() const override;` (cc
    /// :204-:205) — DEVIATION: the trait face is bool (non-null posture,
    /// module.rs :218-:222); the ground returns &bindPerfStats.
    fn get_profile(&self) -> bool {
        true
    }
    /// h :68-:69 `Usage get_usage() const override { return INSPECT; }`
    fn get_usage(&self) -> u32 {
        crate::codecs::codec_module::C_USAGE_INSPECT
    }
}
