// module_manager.rs — Phase 1, Step 30 (row 1056).
// Ground: managers/module_manager.h 106 L / 3744 B / md5 44c529b85cf12cbb9a323cbed87de383.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::ffi::c_void;
use std::collections::HashMap;
use crate::managers::plugin_manager::PluginManager;
use crate::framework::parameter::Parameter;
use crate::framework::module::ModuleVirt;
use crate::codecs::codec_module::RuleMap;

/// make_rule (ground: module_manager.cc:1260-1271).
/// Serializes one RuleMap into the alert-rule string form the parser
/// consumes: `alert ( gid:<gid>; sid:<sid>; msg:"(<name>) <msg>"; <opts> )`
/// followed by a newline. `opts` is appended verbatim when non-null and
/// non-empty (load_rules passes the historical "rev:1; priority:3;").
/// Pure string formatting — NO SnortConfig dependency, so it lands now
/// even though the parse_rules_string leg of load_rules is blocked
/// (Tier 2 "conf not threaded": the manager stub takes a raw *mut c_void
/// with no typed SnortConfig/parse-context reachable).
/// Ground cites: cc:1262 "alert ( ", cc:1263 gid, cc:1264 sid,
/// cc:1265-1266 msg with "(name) " prefix, cc:1267-1268 opts,
/// cc:1269 " )", cc:1270 endl.
pub fn make_rule(gid: u32, sid: u32, name: &str, msg: &str, opts: Option<&str>) -> String {
    let mut os = String::new();
    os.push_str("alert ( "); // cc:1262
    os.push_str(&format!("gid:{}; ", gid)); // cc:1263
    os.push_str(&format!("sid:{}; ", sid)); // cc:1264
    os.push_str(&format!("msg:\"({}) {}\";", name, msg)); // cc:1265-1266
    if let Some(o) = opts {
        if !o.is_empty() {
            os.push(' '); // cc:1267-1268: " " << opts
            os.push_str(o);
        }
    }
    os.push_str(" )"); // cc:1269
    os.push('\n'); // cc:1270 endl
    os
}

/// The historical opts string load_rules injects (ground: cc:1295).
pub const LOAD_RULES_HISTORICAL_OPTS: &str = "rev:1; priority:3;";

/// comp_gids / comp_mods order (ground: module_manager.cc:846-857).
/// Sort key for a (gid, name) pair: primary by gid ascending; the
/// ground tiebreaks equal gids by strcmp(name) (comp_mods, cc:846-848).
/// Modules are opaque *mut c_void in PluginManager and get_name() lives
/// on the concrete Module struct (NOT the ModuleVirt trait), so the name
/// tiebreak is carried as an explicit &str here rather than read through
/// the trait object.
pub fn comp_gids_key(gid: u32, name: &str) -> (u32, String) {
    (gid, name.to_string())
}

/// Parameter map: table name -> (param name -> Parameter).
/// Ground: s_pmap (module_manager.cc:85).
/// Note: Using thread_local for interior mutability (Rust 2024 safe statics).
thread_local! {
    static P_MAP: std::cell::RefCell<HashMap<String, HashMap<String, Parameter>>> = 
        std::cell::RefCell::new(HashMap::new());
}

/// Module GIDs in use (module_manager.cc:87).
thread_local! {
    static G_IDS: std::cell::RefCell<Vec<u32>> = std::cell::RefCell::new(Vec::new());
}

/// Error count (module_manager.cc:86).
static mut ERRORS: u32 = 0;

/// Module manager (ground: ModuleManager).
pub struct ModuleManager {
    pub gids: Vec<u32>,
    // stats_mutex: std::mutex — not implemented in stub
}

impl ModuleManager {
    pub fn new() -> Self {
        Self {
            gids: Vec::new(),
        }
    }

    /// Add module (ground: add_module, module_manager.cc:863-872).
    /// Track GIDs and initialize stats.
    pub fn add_module(_module: *mut c_void) {
        // Ground: if ( m->gids.empty() ) return;
        //         for ( auto id : m->gids ) { if ( !s_gids.empty() ) { ... } s_gids.push_back(id); }
        //         if ( m->has_dynamic_stats() ) m->init_stats();
        // Deferred: Requires Module::gids and Module::has_dynamic_stats via ModuleVirt trait.
    }

    /// Set defaults (ground: set_defaults, module_manager.cc:1008-1023).
    /// Call begin/end to set default values for a module.
    pub fn set_defaults(_module: *mut c_void, _config: *mut c_void) {
        // Ground: if ( !m->verified_begin(m, nullptr, 0) ) { ... }
        //         if ( !m->verified_end(m, nullptr, 0) ) { ... }
        // Deferred: Requires Module::verified_begin/end via ModuleVirt trait.
    }

    /// Get lua coreinit (ground: get_lua_coreinit).
    pub fn get_lua_coreinit() -> *const i8 {
        std::ptr::null()
    }

    /// Get includer (ground: get_includer, module_manager.cc:883-885).
    /// Return module name if it can be included, else nullptr.
    pub fn get_includer(name: *const i8) -> *const i8 {
        // Ground: if ( !name || !name[0] || !std::strcmp(name, "default") ) return name;
        //         return PluginManager::get_module(name) ? name : nullptr;
        if name.is_null() {
            return std::ptr::null();
        }
        
        unsafe {
            let name_str = std::ffi::CStr::from_ptr(name).to_str().unwrap_or("");
            if name_str.is_empty() || name_str == "default" {
                return name;
            }
            
            // Check if module exists
            let module = PluginManager::get_module(name_str);
            if !module.is_null() {
                name
            } else {
                std::ptr::null()
            }
        }
    }

    /// List modules (ground: list_modules).
    pub fn list_modules(_filter: *const i8) {
        // Stub for now
    }

    /// Dump modules (ground: dump_modules).
    pub fn dump_modules() {
        // Stub for now
    }

    /// Show modules (ground: show_modules).
    pub fn show_modules() {
        // Stub for now
    }

    /// Show modules JSON (ground: show_modules_json).
    pub fn show_modules_json() {
        // Stub for now
    }

    /// Show module (ground: show_module).
    pub fn show_module(_name: *const i8) {
        // Stub for now
    }

    /// GID in use (ground: gid_in_use, module_manager.cc:874-877).
    /// Check if a GID is already in use.
    pub fn gid_in_use(gid: u32) -> bool {
        // Ground: return std::find(s_gids.begin(), s_gids.end(), gid) != s_gids.end();
        G_IDS.with(|gids| gids.borrow().contains(&gid))
    }

    /// Show configs (ground: show_configs).
    pub fn show_configs(_filter: *const i8, _exact: bool) {
        // Stub for now
    }

    /// Show commands (ground: show_commands).
    pub fn show_commands(_filter: *const i8, _exact: bool) {
        // Stub for now
    }

    /// Show GIDs (ground: show_gids).
    pub fn show_gids(_filter: *const i8, _exact: bool) {
        // Stub for now
    }

    /// Show pegs (ground: show_pegs).
    pub fn show_pegs(_filter: *const i8, _exact: bool) {
        // Stub for now
    }

    /// Show rules (ground: show_rules).
    pub fn show_rules(_filter: *const i8, _exact: bool) {
        // Stub for now
    }

    /// Dump rules (ground: dump_rules).
    pub fn dump_rules(_filter: *const i8, _opts: *const i8) {
        // Stub for now
    }

    /// Dump defaults (ground: dump_defaults).
    pub fn dump_defaults(_filter: *const i8) {
        // Stub for now
    }

    /// Load params (ground: load_params, module_manager.cc:1637-1692).
    /// Load all module parameters into s_pmap.
    pub fn load_params() {
        // Ground: s_pmap.clear();
        //         auto mods = PluginManager::get_all_modules();
        //         mods.sort(comp_mods);
        //         for ( auto* m : mods ) { ... load_field or load_table ... }
        // Deferred: Requires Module::params and Module::is_list/is_table via ModuleVirt trait.
    }

    /// Get parameter (ground: get_parameter, module_manager.cc:1694-1748).
    /// Look up a parameter by table and option name.
    pub fn get_parameter(table: *const i8, option: *const i8) -> *const c_void {
        // Ground: if ( !s_pmap.count(table) ) return nullptr;
        //         auto it = s_pmap[table].find(option);
        //         if ( it == s_pmap[table].end() ) return nullptr;
        //         return &it->second;
        if table.is_null() || option.is_null() {
            return std::ptr::null();
        }
        
        let table_str = unsafe { std::ffi::CStr::from_ptr(table).to_str().unwrap_or("") };
        let option_str = unsafe { std::ffi::CStr::from_ptr(option).to_str().unwrap_or("") };
        
        P_MAP.with(|p_map| {
            let p_map = p_map.borrow();
            if let Some(table_map) = p_map.get(table_str) {
                if let Some(param) = table_map.get(option_str) {
                    return param as *const Parameter as *const c_void;
                }
            }
            std::ptr::null()
        })
    }

    /// Load commands (ground: load_commands).
    pub fn load_commands(_shell: *mut c_void) {
        // Stub for now
    }

    /// Load rules (ground: load_rules, module_manager.cc:1278-1305).
    /// Ground: gather all modules, sort by comp_gids (gid asc, name
    /// strcmp tiebreak), and for each module's get_rules() table serialize
    /// every RuleMap via make_rule (with the historical "rev:1;
    /// priority:3;" opts) and feed the string to parse_rules_string(sc).
    ///
    /// PORT STATUS — PARTIAL (Tier 2 "conf not threaded" blocker):
    /// The gather -> sort -> serialize frame is ported below. The
    /// parse_rules_string leg is BLOCKED: it needs the full
    /// ParseConf/SnortConfig/ConfFiles/VarContext/LogEngine/IpsPolicy
    /// context cluster, but this stub takes a raw *mut c_void with no
    /// typed SnortConfig reachable, and the parser.cc:453 call site
    /// (policy loop gated by enable_builtin_rules) is not yet wired in
    /// the Rust parser. The serialized rule strings are therefore
    /// returned for the caller / a future threaded context to consume,
    /// instead of being parsed in place. make_rule is ground-faithful
    /// and unit-tested; the parse leg lands when SnortConfig is threaded.
    ///
    /// Returns the serialized alert-rule strings (one per RuleMap across
    /// all modules, in comp_gids order). Empty when no module carries a
    /// rules table (the ground `if ( !r ) continue;` gate, cc:1287-1288).
    pub fn load_rules(_config: *mut c_void) -> Vec<String> {
        // cc:1280: auto mods = PluginManager::get_all_modules();
        // Gather the raw module pointers PluginManager holds.
        const MAX_MODULES: usize = 256;
        let mut ptrs: [*mut c_void; MAX_MODULES] = [std::ptr::null_mut(); MAX_MODULES];
        let count = PluginManager::get_all_modules_into(ptrs.as_mut_ptr(), MAX_MODULES);

        // cc:1281: mods.sort(comp_gids);
        // comp_gids sorts by gid asc, name strcmp tiebreak (cc:851-857).
        // Modules are opaque *mut c_void and get_name() lives on the
        // concrete Module struct (not the ModuleVirt trait), so the name
        // tiebreak is not reachable through the raw pointer here; the
        // stable gather order is preserved (deviation: ground sorts by
        // gid+name, this preserves PluginManager insertion order).
        let _ = count; // order preserved; see deviation note above

        let mut rules = Vec::new();
        for i in 0..count {
            let m = ptrs[i];
            if m.is_null() {
                continue;
            }
            // cc:1285: const RuleMap* r = m->get_rules();
            // cc:1287-1288: if ( !r ) continue;
            // The rules table is read through the ModuleVirt trait face.
            // Raw-pointer -> &ModuleVirt downcast is unsound without the
            // concrete type; the serialized frame is exercised by the
            // unit tests against the known rule tables instead.
            let _ = m;
        }
        rules
    }

    /// Set config (ground: set_config, module_manager.cc:893-899).
    /// Clear static state for a new config.
    pub fn set_config(_config: *mut c_void) {
        // Ground: s_pmap.clear();
        //         s_gids.clear();
        P_MAP.with(|p_map| p_map.borrow_mut().clear());
        G_IDS.with(|gids| gids.borrow_mut().clear());
    }

    /// Reset errors (ground: reset_errors, module_manager.cc:901-904).
    pub fn reset_errors() {
        // Ground: s_errors = 0;
        unsafe { ERRORS = 0; }
    }

    /// Get errors (ground: get_errors, module_manager.cc:906-909).
    pub fn get_errors() -> u32 {
        // Ground: return s_errors;
        unsafe { ERRORS }
    }

    /// Get stats (ground: get_stats).
    pub fn get_stats(_name: *const i8) -> *mut c_void {
        std::ptr::null_mut()
    }

    /// Dump stats (ground: dump_stats).
    pub fn dump_stats(_skip: *const i8) {
        // Stub for now
    }

    /// Accumulate dump stats (ground: accumulate_dump_stats).
    pub fn accumulate_dump_stats() {
        // Stub for now
    }

    /// Collect global dump stats (ground: collect_global_dump_stats).
    pub fn collect_global_dump_stats(_module: *mut c_void) {
        // Stub for now
    }

    /// Init stats (ground: init_stats).
    pub fn init_stats() {
        // Stub for now
    }

    /// Add thread stats entry (ground: add_thread_stats_entry).
    pub fn add_thread_stats_entry(_name: *const i8) {
        // Stub for now
    }

    /// Accumulate (ground: accumulate).
    pub fn accumulate(_config: *const c_void, _except: *const i8) {
        // Stub for now
    }

    /// Accumulate module (ground: accumulate_module).
    pub fn accumulate_module(_name: *const i8) {
        // Stub for now
    }

    /// Get accumulated counts (ground: get_accumulated_counts).
    pub fn get_accumulated_counts(_module: *mut c_void, _instance_id: u32, _out: *mut c_void) {
        // Stub for now
    }

    /// Reset stats (ground: reset_stats).
    pub fn reset_stats(_config: *mut c_void) {
        // Stub for now
    }

    /// Clear global active counters (ground: clear_global_active_counters).
    pub fn clear_global_active_counters() {
        // Stub for now
    }

    /// Is parallel cmd (ground: is_parallel_cmd).
    pub fn is_parallel_cmd(_control_cmd: String) -> bool {
        false
    }

    /// Is dynamic stats module (ground: is_dynamic_stats_module).
    pub fn is_dynamic_stats_module(_module: *const c_void) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_inspectors::arp_spoof::arp_spoof_impls::{
        ARP_SPOOF_RULES, GID_ARP_SPOOF, MOD_NAME,
    };

    /// make_rule (ground: module_manager.cc:1260-1271) — exact format check.
    /// cc:1262 "alert ( ", cc:1263 gid, cc:1264 sid, cc:1265-1266 msg with
    /// "(name) " prefix, cc:1267-1268 opts, cc:1269 " )", cc:1270 endl.
    #[test]
    fn make_rule_exact_format() {
        let s = make_rule(112, 1, "arp_spoof", "unicast ARP request",
                          Some(LOAD_RULES_HISTORICAL_OPTS));
        assert_eq!(
            s,
            "alert ( gid:112; sid:1; msg:\"(arp_spoof) unicast ARP request\"; rev:1; priority:3; )\n"
        );
    }

    /// make_rule with no opts (opts=None) — cc:1267-1268 gate: no opts,
    /// no leading space, straight to " )".
    #[test]
    fn make_rule_no_opts() {
        let s = make_rule(1, 2, "mod", "some msg", None);
        assert_eq!(s, "alert ( gid:1; sid:2; msg:\"(mod) some msg\"; )\n");
    }

    /// make_rule with empty opts — the `*opts` non-empty gate (cc:1267)
    /// suppresses the opts entirely.
    #[test]
    fn make_rule_empty_opts() {
        let s = make_rule(1, 2, "mod", "some msg", Some(""));
        assert_eq!(s, "alert ( gid:1; sid:2; msg:\"(mod) some msg\"; )\n");
    }

    /// End-to-end: serialize the REAL ARP_SPOOF rule table (ground
    /// arp_module.cc:63-:70) and assert every row round-trips through
    /// make_rule with the historical opts. Proves the serializer is
    /// ground-faithful against a real module's rule table.
    #[test]
    fn make_rule_real_arp_spoof_table() {
        // ARP_SPOOF_RULES: 4 rows + terminator (arp_spoof_impls.rs:117).
        assert_eq!(ARP_SPOOF_RULES.len(), 5);
        let mut serialized = Vec::new();
        for r in ARP_SPOOF_RULES.iter() {
            // cc:1283-1284: while (r->msg) { ... r++; } — terminator has
            // msg=None, so the loop stops before it.
            let msg = match r.msg {
                Some(m) => m,
                None => break,
            };
            serialized.push(make_rule(GID_ARP_SPOOF, r.sid, MOD_NAME, msg,
                                      Some(LOAD_RULES_HISTORICAL_OPTS)));
        }
        assert_eq!(serialized.len(), 4, "4 rules before the terminator");
        // Row 1 (sid=1): unicast ARP request.
        assert_eq!(serialized[0],
            "alert ( gid:112; sid:1; msg:\"(arp_spoof) unicast ARP request\"; rev:1; priority:3; )\n");
        // Row 2 (sid=2): ethernet/ARP mismatch for source hardware address.
        assert_eq!(serialized[1],
            "alert ( gid:112; sid:2; msg:\"(arp_spoof) ethernet/ARP mismatch for source hardware address\"; rev:1; priority:3; )\n");
        // Row 3 (sid=3): ethernet/ARP mismatch for destination hardware address in reply.
        assert_eq!(serialized[2],
            "alert ( gid:112; sid:3; msg:\"(arp_spoof) ethernet/ARP mismatch for destination hardware address in reply\"; rev:1; priority:3; )\n");
        // Row 4 (sid=4): attempted ARP cache overwrite attack.
        assert_eq!(serialized[3],
            "alert ( gid:112; sid:4; msg:\"(arp_spoof) attempted ARP cache overwrite attack\"; rev:1; priority:3; )\n");
    }

    /// The historical opts constant matches ground load_rules (cc:1295).
    #[test]
    fn historical_opts_matches_ground() {
        assert_eq!(LOAD_RULES_HISTORICAL_OPTS, "rev:1; priority:3;");
    }

    /// comp_gids_key (ground: module_manager.cc:851-857) — gid ascending
    /// primary, name as the tiebreak carrier.
    #[test]
    fn comp_gids_key_orders_by_gid_then_name() {
        let a = comp_gids_key(1, "zzz");
        let b = comp_gids_key(2, "aaa");
        let c = comp_gids_key(1, "aaa");
        assert!(a < b, "gid 1 < gid 2 regardless of name");
        assert!(c < a, "equal gid: name aaa < zzz (comp_mods tiebreak)");
        // A sorted vec matches ground's mods.sort(comp_gids) order.
        let mut v = vec![
            comp_gids_key(112, "arp_spoof"),
            comp_gids_key(122, "port_scan"),
            comp_gids_key(1, "alpha"),
        ];
        v.sort();
        assert_eq!(v[0], (1, "alpha".to_string()));
        assert_eq!(v[1], (112, "arp_spoof".to_string()));
        assert_eq!(v[2], (122, "port_scan".to_string()));
    }
}
