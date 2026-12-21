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
/// Pure string formatting — NO SnortConfig dependency. The parse leg
/// (parse_rules_string) is driven by parse_rules_driver (detection/
/// parse_rule.rs) over the strings load_rules() returns, via parse_stream
/// — the same sink as the -R aux leg (parse_rule.rs :2235).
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

/// Typed builtin-rule-table registry — the Rust face of ground's
/// `m->get_rules()` walk (module_manager.cc:1285).
///
/// WHY THIS EXISTS (recorded deviation): ground reads the table through
/// the ModuleVirt vtable. In Rust PluginManager stores opaque
/// `*mut c_void` module pointers and ModuleVirt::get_rules defaults to
/// None (framework/module.rs:174-190), so a typed read through the raw
/// pointer is an unsound downcast. This registry carries the same
/// (gid, name, RuleMap table) triples that ground's registered modules
/// would yield under `add_independent_modules` (modules.cc:2367-2418).
///
/// REGISTERED SOURCES:
///  - output / gid 2 (GID_TAG, modules.rs:482): OUTPUT_RULES
///    (modules.rs:472; ground modules.cc:846-848, class :883-900 —
///    registered by ground at modules.cc:2389). 1 real row + terminator.
///  - arp_spoof / gid 112 (GID_ARP_SPOOF, arp_spoof_impls.rs:51):
///    ARP_SPOOF_RULES (arp_spoof_impls.rs:117; ground arp_module.cc:63-70).
///    4 real rows + terminator.
///
/// DELIBERATELY NOT REGISTERED (would change ground-parity counts):
///  - file_id / gid 150: FMOD_RULES (file_module.rs:222). Ground does NOT
///    register FileIdModule in add_independent_modules (modules.cc:2367-
///    2418 lists FilePolicyModule, whose Rust twin owns no rule table),
///    so registering it here would ADD a table ground never walks.
///  - the remaining ~30 ground modules (codec, detection, memory, ...):
///    not registered in the Rust spine (spine_world.rs :658-683 registers
///    only snort/ips_actions/network/file_policy), and their RuleMap
///    tables are not ported. Ground's 672 builtin rules therefore exceed
///    this port's 5 until those modules land (deviation, recorded).
pub fn builtin_rule_tables() -> Vec<(u32, &'static str, &'static [RuleMap])> {
    vec![
        (
            crate::main::modules::GID_TAG,
            "output",
            &crate::main::modules::OUTPUT_RULES,
        ),
        (
            crate::network_inspectors::arp_spoof::arp_spoof_impls::GID_ARP_SPOOF,
            crate::network_inspectors::arp_spoof::arp_spoof_impls::MOD_NAME,
            &crate::network_inspectors::arp_spoof::arp_spoof_impls::ARP_SPOOF_RULES,
        ),
    ]
}

/// Parameter map: table name -> (param name -> Parameter).
/// Ground: s_pmap (module_manager.cc:85).
/// Note: Using thread_local for interior mutability (Rust 2024 safe statics).
thread_local! {
    static P_MAP: std::cell::RefCell<HashMap<String, HashMap<String, Parameter>>> = 
        std::cell::RefCell::new(HashMap::new());
}

/// The typed rule-table registration — the Rust face of ground's
/// `m->get_rules()` walk (module_manager.cc:1283-1303).
///
/// WHY A REGISTRY (recorded deviation): ground reads the table through
/// the ModuleVirt vtable on each registered Module. In Rust
/// PluginManager stores opaque `*mut c_void` module pointers and
/// ModuleVirt::get_rules defaults to None (framework/module.rs:181), so
/// a typed read through the raw pointer is an unsound downcast — there
/// is no type-erased vtable to dispatch through. This registry is the
/// typed seam: a module that carries a RuleMap table registers
/// (gid, name, table) here, and load_rules() walks the registration in
/// comp_gids order exactly like ground's `mods.sort(comp_gids)` +
/// `m->get_rules()` loop. A future module with rules lands by
/// REGISTERING its table, NOT by editing a hardcoded list.
///
/// The seeded entries mirror builtin_rule_tables() (output/gid 2 +
/// arp_spoof/gid 112 — the two ported RuleMap sources). file_id/gid 150
/// and the remaining ~30 ground modules stay unregistered (ground does
/// not register FileIdModule in add_independent_modules; the others'
/// tables are unported — deviation, recorded in builtin_rule_tables()).
thread_local! {
    static RULE_TABLE_REGISTRY: std::cell::RefCell<Vec<(u32, &'static str, &'static [RuleMap])>> =
        std::cell::RefCell::new(Vec::new());
}

/// Register a rule-carrying module's (gid, name, RuleMap table) into the
/// typed seam that load_rules() walks. Idempotent on (name): re-
/// registering a name replaces its table (ground's per-module
/// get_rules() is single-valued, so a duplicate name would be a
/// double-count — the replace keeps the walk ground-faithful).
pub fn register_rule_table(gid: u32, name: &'static str, table: &'static [RuleMap]) {
    RULE_TABLE_REGISTRY.with(|r| {
        let mut reg = r.borrow_mut();
        let existing = reg.iter().position(|(_, n, _)| *n == name);
        match existing {
            Some(i) => reg[i].2 = table,
            None => reg.push((gid, name, table)),
        }
    });
}

/// Seed the registry with the ported builtin rule tables. Called from
/// plugin_manager_init (the spine's module-registration leg,
/// spine_world.rs) so the registration happens at the same point ground
/// registers its modules. Idempotent (register_rule_table replaces by
/// name). The single source of truth stays builtin_rule_tables().
pub fn seed_builtin_rule_tables() {
    for (gid, name, table) in builtin_rule_tables() {
        register_rule_table(gid, name, table);
    }
}

/// Module GIDs in use (module_manager.cc:87).
thread_local! {
    static G_IDS: std::cell::RefCell<Vec<u32>> = std::cell::RefCell::new(Vec::new());
}

/// Error count (module_manager.cc:86).
static mut ERRORS: u32 = 0;

/// Ground module_manager.h:102 `static std::mutex stats_mutex;` (defined
/// module_manager.cc:68) — the process-wide stats lock. The eight
/// lock_guard sites in module_manager.cc (:1338/:1405/:1429/:1435/:1459/
/// :1465/:1484/:1502) and BaseTracker::update_global_proxies'
/// try_lock/lock legs (base_tracker.cc:98-:111) ride this one home. Rides
/// as a const-init process-wide std::sync::Mutex (the C static mutex's
/// Rust seat); the ground's std::unique_lock defer_lock + try_lock/lock +
/// owns_lock discipline maps onto std Mutex::try_lock()/lock() guards.
pub static STATS_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Module manager (ground: ModuleManager).
pub struct ModuleManager {
    pub gids: Vec<u32>,
    // stats_mutex: seated above as the process-wide STATS_MUTEX static
    // (ground module_manager.h:102 / cc:68) — one home, not a per-instance
    // field (the C face is a static).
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

    /// `get_module_version` (ground: get_module_version, module_manager.cc:683-700).
    ///
    /// Ground body (verbatim):
    /// ```cpp
    /// int get_module_version(const char* name, const char* type)
    /// {
    ///     // not all modules are plugins
    ///     // not all plugins have modules
    ///     const BaseApi* api;
    ///     const Module* mod = PluginManager::get_module(name, api);
    ///
    ///     if ( !mod )
    ///     {
    ///         if ( !type )
    ///             return -1;
    ///
    ///         return PluginManager::get_api(name) ? 0 : -1;
    ///     }
    ///
    ///     return api ? (int)api->version : 0;
    /// }
    /// ```
    /// Ground's 2-arg `PluginManager::get_module(name, api)` fills the api
    /// out-param while returning the module pointer; Rust's `get_module(name)`
    /// returns the module pointer only, so the api is fetched separately via
    /// `PluginManager::get_api(name)` (same lookup path, plugin_manager.cc:890-894).
    /// `name`/`type` arrive as raw C strings (Lua FFI leg, bootstrap.lua:67-68).
    /// RAW-POINTER LAW: explicit `unsafe { CStr::from_ptr(...) }` for each read.
    pub fn get_module_version(name: *const i8, type_: *const i8) -> i32 {
        if name.is_null() {
            return -1;
        }
        let name_str = unsafe { std::ffi::CStr::from_ptr(name) }.to_string_lossy();
        let has_type = !type_.is_null();

        // const Module* mod = PluginManager::get_module(name, api);
        let mod_ptr = PluginManager::get_module(name_str.as_ref());
        if mod_ptr.is_null() {
            // not all plugins have modules
            if !has_type {
                return -1;
            }
            // return PluginManager::get_api(name) ? 0 : -1;
            return if !PluginManager::get_api(name_str.as_ref()).is_null() {
                0
            } else {
                -1
            };
        }

        // const BaseApi* api — fetched via the same get_api lookup.
        let api = PluginManager::get_api(name_str.as_ref());
        if api.is_null() {
            return 0;
        }
        // return api ? (int)api->version : 0;
        let version = unsafe { (*api).version };
        i32::try_from(version).unwrap_or(i32::MAX)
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
    /// TYPED-SEAM SHAPE (deviation, recorded): ground reads `m->get_rules()`
    /// through the ModuleVirt vtable. In Rust PluginManager holds opaque
    /// `*mut c_void` module pointers and ModuleVirt::get_rules defaults to
    /// None (framework/module.rs:174-190), so the vtable is not readable
    /// through the raw pointer (unsound downcast). This port instead
    /// gathers from the typed `builtin_rule_tables()` registry below, which
    /// the driver registers at spine setup — the same (gid, name, table)
    /// triples ground's `add_independent_modules` (modules.cc:2367-2418)
    /// produces for OutputModule (modules.cc:2389, gid GID_TAG=2) and the
    /// inspector modules. Ground's `if ( !r ) continue;` gate (cc:1287-1288)
    /// becomes "module absent from the registry".
    ///
    /// The parse leg (parse_rules_string) is NOT called here: the driver
    /// (parse_rules_driver, detection/parse_rule.rs) owns the mutable
    /// RuleCoreState + immutable SnortConfig borrow and parses the returned
    /// strings via parse_stream, exactly like the -R aux leg
    /// (parse_rule.rs:2235). Ground calls parse_rules_string with
    /// ips_policy defaulting true (parse_conf.h:42); the driver leaves
    /// ParseConf.ips_policy at its true default (parse_conf.rs:125).
    ///
    /// Returns the serialized alert-rule strings (one per RuleMap across
    /// all registered modules, in comp_gids order). Empty when no module
    /// carries a rules table.
    pub fn load_rules() -> Vec<String> {
        // cc:1280: auto mods = PluginManager::get_all_modules();
        // cc:1281: mods.sort(comp_gids);  — gid asc, name strcmp tiebreak.
        // The typed rule-table registration (register_rule_table /
        // seed_builtin_rule_tables) carries the (gid, name, rules)
        // triples that ground's registered modules would yield under
        // `m->get_rules()` (cc:1285); comp_gids_key encodes the ground
        // comparator (cc:846-857).
        //
        // Seed unconditionally before the walk: the spine calls
        // seed_builtin_rule_tables() in plugin_manager_init (the ground
        // registration point), but a bare RuleCoreState harness that
        // drives the driver without a spine — and this module's own unit
        // tests, which register synthetic tables on a fresh thread-local
        // registry — would otherwise walk a registry missing the builtin
        // tables. Seeding is idempotent (register_rule_table replaces by
        // name), so re-seeding on every walk is a no-op once seeded.
        seed_builtin_rule_tables();
        let mods: Vec<(u32, &'static str, &'static [RuleMap])> =
            RULE_TABLE_REGISTRY.with(|r| r.borrow().clone());
        let mut mods = mods;
        mods.sort_by_key(|(gid, name, _)| comp_gids_key(*gid, name));

        let mut rules = Vec::new();
        for (gid, name, tbl) in mods {
            // cc:1293: while ( r->msg ) — the walk gate is msg, NOT sid.
            // The tables are null-terminated on the msg field; a
            // terminator row (msg None / sid 0) ends the walk.
            for r in tbl {
                let Some(msg) = r.msg else { break };
                // cc:1295: const char* historical_opts = "rev:1; priority:3;";
                // cc:1300: parse_rules_string(sc, rule.c_str());  (in driver)
                rules.push(make_rule(
                    gid,
                    r.sid,
                    name,
                    msg,
                    Some(LOAD_RULES_HISTORICAL_OPTS),
                ));
            }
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

    /// builtin_rule_tables — the typed registry carries exactly the two
    /// ported RuleMap sources: output (gid 2) and arp_spoof (gid 112).
    /// Ground parity note: ground walks ~30 registered modules (672 rules
    /// under enable_builtin_rules); this port registers the two whose
    /// RuleMap tables are landed (deviation, recorded in the registry doc).
    #[test]
    fn builtin_rule_tables_carries_the_two_ported_sources() {
        let t = builtin_rule_tables();
        assert_eq!(t.len(), 2);
        let gids: Vec<u32> = t.iter().map(|(g, _, _)| *g).collect();
        assert!(gids.contains(&crate::main::modules::GID_TAG));
        assert!(gids.contains(&GID_ARP_SPOOF));
        // The output table is OUTPUT_RULES (1 real row + terminator).
        let out = t.iter().find(|(_, n, _)| *n == "output").unwrap();
        assert_eq!(out.2.len(), 2);
        // arp_spoof table is ARP_SPOOF_RULES (4 real rows + terminator).
        let arp = t.iter().find(|(_, n, _)| *n == MOD_NAME).unwrap();
        assert_eq!(arp.2.len(), 5);
    }

    /// load_rules — the gather+serialize frame (ground cc:1278-1305):
    /// comp_gids order (gid asc) + make_rule per row + the msg gate stops
    /// at the terminator. Expect 5 rules: gid 2 (output) first, then the
    /// 4 arp_spoof rows (gid 112).
    #[test]
    fn load_rules_gathers_five_in_comp_gids_order() {
        let rules = ModuleManager::load_rules();
        assert_eq!(rules.len(), 5, "1 output + 4 arp_spoof rows");
        // gid 2 sorts first (comp_gids: gid asc).
        assert!(rules[0].starts_with("alert ( gid:2; sid:1; msg:\"(output) tagged packet\";"));
        // gid 112 rows follow, sid order 1..4.
        assert!(rules[1].starts_with("alert ( gid:112; sid:1; msg:\"(arp_spoof) unicast ARP request\";"));
        assert!(rules[4].starts_with("alert ( gid:112; sid:4; msg:\"(arp_spoof) attempted ARP cache overwrite attack\";"));
        // Every row carries the historical opts (cc:1295).
        for r in &rules {
            assert!(r.contains("rev:1; priority:3;"), "opts missing: {r}");
            assert!(r.ends_with(" )\n"), "endl missing: {r}");
        }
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

    /// The typed rule-table registration seam: register_rule_table adds a
    /// (gid, name, table) the load_rules() walk picks up, and re-
    /// registering the same name REPLACES the table (ground's per-module
    /// get_rules() is single-valued — a duplicate name would double-count,
    /// so the replace keeps the walk ground-faithful). Uses a synthetic
    /// name so it does not disturb the seeded output/arp_spoof tables.
    #[test]
    fn register_rule_table_adds_and_replaces_by_name() {
        // A synthetic 1-row table + terminator (the walk gate is msg).
        static SYNTH: [RuleMap; 2] = [
            RuleMap { sid: 777, msg: Some("synthetic row") },
            RuleMap { sid: 0, msg: None },
        ];
        register_rule_table(500, "unit9_synth", &SYNTH);
        // Re-register the SAME name with a different table — replace, not
        // append (no double-count).
        static SYNTH2: [RuleMap; 2] = [
            RuleMap { sid: 888, msg: Some("synthetic row 2") },
            RuleMap { sid: 0, msg: None },
        ];
        register_rule_table(500, "unit9_synth", &SYNTH2);

        let rules = ModuleManager::load_rules();
        // Exactly ONE synthetic row survives the replace (sid 888, not 777).
        let synth_rows: Vec<&String> = rules
            .iter()
            .filter(|r| r.contains("(unit9_synth)"))
            .collect();
        assert_eq!(synth_rows.len(), 1, "the re-register must replace, not append");
        assert!(synth_rows[0].contains("sid:888"), "the replaced table must win");
        assert!(!synth_rows[0].contains("sid:777"), "the stale table must not survive");
        // The seeded tables are untouched (5 builtin rules still present).
        assert!(rules.iter().any(|r| r.contains("(output)")), "output table still walked");
        assert!(rules.iter().any(|r| r.contains("(arp_spoof)")), "arp_spoof table still walked");
    }

    /// seed_builtin_rule_tables is idempotent: seeding twice must not
    /// double the walked tables (register_rule_table replaces by name).
    #[test]
    fn seed_builtin_rule_tables_is_idempotent() {
        let before = ModuleManager::load_rules().len();
        seed_builtin_rule_tables(); // second seed — must be a no-op
        let after = ModuleManager::load_rules().len();
        assert_eq!(before, after, "double-seed must not change the rule count");
        assert_eq!(after, 5, "the two seeded tables yield 5 rules");
    }

    /// get_module_version — null name is a hard -1 (ground's Lua FFI leg
    /// never passes null, but the C face guards it; module_manager.cc:683-700
    /// would deref a null name inside get_module, so the Rust twin returns -1
    /// up front — a CITED-DEV hardening over the C face).
    #[test]
    fn get_module_version_null_name_returns_minus_one() {
        assert_eq!(ModuleManager::get_module_version(std::ptr::null(), std::ptr::null()), -1);
        let cname = std::ffi::CString::new("no_such_module_xyz").unwrap();
        assert_eq!(
            ModuleManager::get_module_version(cname.as_ptr(), std::ptr::null()),
            -1,
            "unknown module with no type => -1 (ground cc:690-691)"
        );
    }

    /// get_module_version — unknown module WITH a type string: ground falls
    /// through to `PluginManager::get_api(name) ? 0 : -1` (cc:693). An unknown
    /// module has no api => -1.
    #[test]
    fn get_module_version_unknown_module_with_type() {
        let cname = std::ffi::CString::new("no_such_module_xyz").unwrap();
        let ctype = std::ffi::CString::new("IPS").unwrap();
        assert_eq!(
            ModuleManager::get_module_version(cname.as_ptr(), ctype.as_ptr()),
            -1,
            "unknown module with type but no api => -1 (ground cc:693)"
        );
    }
}
