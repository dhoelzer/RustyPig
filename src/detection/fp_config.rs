// FastPatternConfig (detection/fp_config.h): the portlists knobs the rule
// tree reads. Literal transcription of the inline members; the ctor body
// (MPSE search-api resolution + method defaults) is the documented harness
// deviation — bleedover_port_limit keeps its in-class initializer (1024)
// exactly as the compiled harness pins it (vectors: finish_ports limits).
#![allow(dead_code)]

pub const PL_BLEEDOVER_WARNINGS_ENABLED: u32 = 0x01;
pub const PL_DEBUG_PRINT_NC_DETECT_RULES: u32 = 0x02;
pub const PL_DEBUG_PRINT_RULEGROUP_BUILD: u32 = 0x04;
pub const PL_DEBUG_PRINT_RULEGROUPS_UNCOMPILED: u32 = 0x08;
pub const PL_DEBUG_PRINT_RULEGROUPS_COMPILED: u32 = 0x10;
pub const PL_SINGLE_RULE_GROUP: u32 = 0x20;

#[derive(Debug, Clone)]
pub struct FastPatternConfig {
    portlists_flags: u32,
    bleedover_port_limit: u32,

    // debug/print flags (fp_config.h inline members; parse_rule paths
    // read them, the probe never sets them):
    pub debug: bool,

    // U35: search_api seats (fp_config.h:150-151). The C ctor calls
    // MpseManager::get_search_api("ac_bnfa") (fp_config.cc:43); P2n: the
    // ctor rides that face now — the boot registers se_ac_bnfa before the
    // rule tree builds, so production resolves non-null; an unregistered
    // context (test threads, no LOAD_SET) keeps the null arm.
    pub search_api: *const crate::framework::mpse::MpseApi,
    pub offload_search_api: *const crate::framework::mpse::MpseApi,
    pub dedup: bool, // fp_config.h:156 in-class init true
}

impl FastPatternConfig {
    pub fn new() -> FastPatternConfig {
        FastPatternConfig {
            portlists_flags: 0,
            bleedover_port_limit: 1024, // fp_config.h:159 in-class init
            debug: false,
            // Ground: fp_config.cc:43 — search_api = MpseManager::get_search_api("ac_bnfa");
            // and cc:44 `assert(search_api)` — the assert is cited per the house
            // is_null() guard posture (no hard assert in the port). P2n: the
            // boot's load_plugins leg now registers se_ac_bnfa (search_engines.rs
            // load_search_engines), so the production boot resolves a NON-null
            // seat here; test threads without the registration keep the null arm
            // (the PluginManager LOAD_SET is thread_local — plugin_manager.rs:91).
            search_api: crate::managers::mpse_manager::MpseManager::get_search_api("ac_bnfa"),
            offload_search_api: std::ptr::null(),
            dedup: true, // fp_config.h:156 in-class init
        }
    }

    pub fn set_bleed_over_port_limit(&mut self, n: u32) {
        self.bleedover_port_limit = n;
    }
    pub fn get_bleed_over_port_limit(&self) -> u32 {
        self.bleedover_port_limit
    }
    pub fn get_single_rule_group(&self) -> bool {
        self.portlists_flags & PL_SINGLE_RULE_GROUP != 0
    }
    pub fn get_bleed_over_warnings(&self) -> bool {
        self.portlists_flags & PL_BLEEDOVER_WARNINGS_ENABLED != 0
    }
    pub fn set_single_rule_group(&mut self) {
        self.portlists_flags |= PL_SINGLE_RULE_GROUP;
    }
    pub fn set_bleed_over_warnings(&mut self) {
        self.portlists_flags |= PL_BLEEDOVER_WARNINGS_ENABLED;
    }

    /// `get_search_api` (fp_config.h:135-136).
    /// Ground: `return search_api;`
    /// The Rust seat defaults to null (the plugin may not be registered at
    /// construction time); the ground ctor calls
    /// `MpseManager::get_search_api("ac_bnfa")` and asserts non-null.
    pub fn get_search_api(&self) -> *const crate::framework::mpse::MpseApi {
        self.search_api
    }

    /// `get_offload_search_api` (fp_config.h:138-139).
    /// Ground: `return offload_search_api;`
    pub fn get_offload_search_api(&self) -> *const crate::framework::mpse::MpseApi {
        self.offload_search_api
    }

    /// `set_search_method` (fp_config.cc:47-62).
    /// Ground: resolves `MpseManager::get_search_api(method)`, returns false
    /// on null, sets `search_api = api`, and disables `dedup` for
    /// "hyperscan". The Rust seat rides the landed `MpseManager::get_search_api`
    /// (U34); the `dedup` leg is cited per the ground `strcmp` check.
    pub fn set_search_method(&mut self, method: &str) -> bool {
        let api = crate::managers::mpse_manager::MpseManager::get_search_api(method);
        if api.is_null() {
            return false;
        }
        self.search_api = api;
        // ground: if (!strcmp(method, "hyperscan")) dedup = false;
        if method == "hyperscan" {
            self.dedup = false;
        }
        true
    }

    /// `get_search_method` (fp_config.cc:65-70).
    /// Ground: returns `search_api->base.name` or null. The Rust seat rides
    /// `base.name` (`Option<&'static str>` — the None arm IS the ground null
    /// arm; base_api.rs:56 landing).
    pub fn get_search_method(&self) -> Option<&'static str> {
        if self.search_api.is_null() {
            return None;
        }
        // SAFETY: search_api is non-null (checked above); `base.name` is the
        // ground seat (fp_config.cc:69 `return search_api->base.name;`).
        unsafe { (*self.search_api).base.name }
    }

    /// `deduplicate` (fp_config.h:146-147).
    /// Ground: `return dedup;`
    pub fn deduplicate(&self) -> bool {
        self.dedup
    }
}

impl Default for FastPatternConfig {
    fn default() -> Self {
        FastPatternConfig::new()
    }
}
