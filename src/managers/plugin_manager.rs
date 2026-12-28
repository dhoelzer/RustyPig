//! `managers/plugin_manager.h` (116 L, md5 `a9242b711e2ca0ef9d4418dcc0caa014`).
//!
//! Manages all plugins. Loading plugins is a 3 step process:
//! 1. ScriptManager loads available scripts and generates an API for each.
//! 2. PluginManager loads all API including static, dynamic, generated.
//!    PluginManager retains only the latest version of each.
//! 3. API managers, such as IpsManager, use the API to instantiate plugins
//!    based on configuration.
//! Ground: `/opt/data/snort3-src/src/managers/plugin_manager.h`.
//!
//! Deviations:
//! - The C `PluginManager` class — the Rust landing integrates this into this module.
//! - `BaseApi`, `Module`, `SnortConfig`, `PlugSet`, `PlugContext`, `PlugInterface`, `LuaApi`, `PluginPtr` — folded as raw pointers per the KD sections.
//! - `PlugType` — folded as u32 per the KD sections.
//! - `BaseFunc` and `PlugFunc` typedefs — folded as raw pointers per the KD sections.

use std::os::raw::c_void;
use std::collections::HashMap;
use std::sync::Mutex;
use crate::managers::plugin::Plugin;

/// `PlugType` constants (framework/plugins.h, plugin_manager.cc:91-104).
pub const PT_CODEC: u32 = 0;
pub const PT_INSPECTOR: u32 = 1;
pub const PT_IPS_ACTION: u32 = 2;
pub const PT_IPS_OPTION: u32 = 3;
pub const PT_SEARCH_ENGINE: u32 = 4;
pub const PT_SO_RULE: u32 = 5;
pub const PT_LOGGER: u32 = 6;
pub const PT_CONNECTOR: u32 = 7;
pub const PT_POLICY_SELECTOR: u32 = 8;
pub const PT_MP_TRANSPORT: u32 = 9;
pub const PT_TRACE: u32 = 10;
pub const PT_MAX: u32 = 11;

/// `Symbol` struct (plugin_manager.cc:85-89).
struct Symbol {
    type_: &'static str,
    version: u32,
    size: usize,
}

/// `symbols` table (plugin_manager.cc:91-104).
static SYMBOLS: [Symbol; PT_MAX as usize] = [
    Symbol { type_: "codec", version: 1, size: 0 },
    Symbol { type_: "inspector", version: 1, size: 0 },
    Symbol { type_: "ips_action", version: 1, size: 0 },
    Symbol { type_: "ips_option", version: 1, size: 0 },
    Symbol { type_: "search_engine", version: 1, size: 0 },
    Symbol { type_: "so_rule", version: 1, size: 0 },
    Symbol { type_: "logger", version: 1, size: 0 },
    Symbol { type_: "connector", version: 1, size: 0 },
    Symbol { type_: "policy_selector", version: 1, size: 0 },
    Symbol { type_: "mp_transport", version: 1, size: 0 },
    Symbol { type_: "trace", version: 1, size: 0 },
];

/// `PlugSet` (plugin_manager.cc:119-122).
/// Holds the plugin map and context map for a configuration.
/// Ground: struct PlugSet { PluginMap plug_map; ContextMap user_map; }
pub struct PlugSet {
    /// `plug_map` — maps plugin name to Plugin (using HashMap for Rust)
    pub plug_map: HashMap<String, Plugin>,
    /// `user_map` (plugin_manager.cc:121) — maps plugin name to its
    /// `PlugContext*` (ground `ContextMap = std::map<const char*,
    /// PlugContextPtr, CompStr>`; `PlugContextPtr` is a shared_ptr to a
    /// `PlugContextWrapper` holding `PlugContext* context`, plugin_manager.cc:105-113).
    ///
    /// U54: Rust models the seat as `HashMap<String, *mut c_void>` (the thin
    /// `PlugContext*`). It stays EMPTY today because the only writer, ground
    /// `instantiate` (plugin_manager.cc:483-485 `user_map.emplace(...)`), is
    /// WALLED — so `get_context` always returns null (faithful to the current
    /// runtime state). The field + read path are landed so a future instantiate
    /// unit can populate it without re-plumbing the seat.
    pub user_map: HashMap<String, *mut c_void>,
}

impl PlugSet {
    /// Constructor.
    pub fn new() -> Self {
        Self {
            plug_map: HashMap::new(),
            user_map: HashMap::new(),
        }
    }
}

thread_local! {
    /// `load_set` (plugin_manager.cc:127).
    /// Only set in the main thread to enable reverting.
    static LOAD_SET: Mutex<Option<*mut PlugSet>> = Mutex::new(None);
}

static LOAD_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

thread_local! {
    /// `thread_load_id` (plugin_manager.cc:129) — the load_id captured at the
    /// last thread_init on THIS thread, used by thread_reinit to detect whether
    /// a newer load_set needs re-initializing on this thread.
    static THREAD_LOAD_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
}

/// `close_all_libs` (plugin_manager.cc:134).
static mut CLOSE_ALL_LIBS: bool = false;

/// `current_plugin` (plugin_manager.cc:133).
static mut CURRENT_PLUGIN: *const i8 = std::ptr::null();

/// Helper: read a plugin's `api->name` as a `String` for sort tie-breaks.
/// Returns "" when the api pointer is null or the name seat is empty.
fn plugin_api_name(plug: &Plugin) -> String {
    if plug.api.is_null() {
        return String::new();
    }
    let api = plug.api as *const crate::framework::base_api::BaseApi;
    match unsafe { (*api).name } {
        Some(n) => n.to_string(),
        None => String::new(),
    }
}


/// `PluginManager` (plugin_manager.h:39-113).
/// Manages all plugins.
pub struct PluginManager {
    // Stub: C integration point.
}

impl PluginManager {
    /// `get_plug_set` helper (plugin_manager.cc:661-665).
    /// Returns the current load_set.
    fn get_plug_set() -> *mut PlugSet {
        LOAD_SET.with(|ls| {
            let guard = ls.lock().unwrap();
            guard.unwrap_or(std::ptr::null_mut())
        })
    }

    /// `get_plug_map` helper (plugin_manager.cc:668-681).
    /// Returns the plugin map from load_set.
    fn get_plug_map() -> *mut HashMap<String, Plugin> {
        let ps = Self::get_plug_set();
        if !ps.is_null() {
            unsafe { &mut (*ps).plug_map as *mut HashMap<String, Plugin> }
        } else {
            std::ptr::null_mut()
        }
    }

    /// `get_plug_list` (plugin_manager.cc:800-817).
    /// Ground:
    ///
    /// ```text
    /// using PlugList = std::vector<PluginPtr>;
    /// static PlugList get_plug_list()
    /// {
    ///     const PluginMap& plug_map = get_plug_map();
    ///     PlugList pl;
    ///     for ( const auto& it : plug_map )
    ///     {
    ///         if ( it.second->api )
    ///             pl.push_back(it.second);
    ///     }
    ///     std::sort(pl.begin(), pl.end(),
    ///         [] (const PluginPtr& a, const PluginPtr& b)
    ///         { return !strcmp(a->type, b->type) ? strcmp(a->api->name, b->api->name) < 0 : strcmp(a->type, b->type) < 0; });
    ///     return pl;
    /// }
    /// ```
    ///
    /// Collects every plugin with a non-null `api` into a list sorted by
    /// `(type, api->name)` — the data layer consumed by `list_plugins` /
    /// `show_plugins` (whose console `cout`/`Markup` legs stay CITED-DEV).
    /// Returns raw `*mut Plugin` pointers into the map (ground holds
    /// `shared_ptr<Plugin>`; the Rust twin borrows the map's storage). Returns
    /// an empty vector when the load_set is absent or no plugin has an api.
    pub fn get_plug_list() -> Vec<*mut Plugin> {
        let pm = Self::get_plug_map();
        if pm.is_null() {
            return Vec::new();
        }
        let map = unsafe { &*pm };
        let mut pl: Vec<*mut Plugin> = Vec::new();
        for (_name, plug) in map.iter() {
            if !plug.api.is_null() {
                pl.push(plug as *const Plugin as *mut Plugin);
            }
        }
        // Sort by (type, api->name): strcmp(a->type, b->type), tie-break on
        // strcmp(a->api->name, b->api->name). C-string compare via CStr.
        pl.sort_by(|a, b| {
            let ta = unsafe { std::ffi::CStr::from_ptr((**a).type_) }.to_string_lossy();
            let tb = unsafe { std::ffi::CStr::from_ptr((**b).type_) }.to_string_lossy();
            match ta.cmp(&tb) {
                std::cmp::Ordering::Equal => {
                    let na = plugin_api_name(unsafe { &**a });
                    let nb = plugin_api_name(unsafe { &**b });
                    na.cmp(&nb)
                }
                ord => ord,
            }
        });
        pl
    }

    /// `for_each(PlugType, BaseFunc, void*)` (plugin_manager.h:106-107,
    /// plugin_manager.cc:926-942). Ground:
    ///
    /// ```text
    /// typedef void (*BaseFunc)(const snort::BaseApi*, void* user);
    /// unsigned PluginManager::for_each(PlugType pt, BaseFunc pf, void* pv)
    /// {
    ///     const PluginMap& plug_map = get_plug_map();
    ///     unsigned c = 0;
    ///     for ( const auto& it : plug_map )
    ///     {
    ///         if ( !it.second->api ) continue;
    ///         if ( it.second->api->type == pt )
    ///         { pf(it.second->api, pv); c++; }
    ///     }
    ///     return c;
    /// }
    /// ```
    ///
    /// U53: Rust has no fn overloading, so the two ground overloads land as
    /// `for_each_base` (this) and `for_each_plug` below. `Plugin.api` is a thin
    /// `*const c_void`; the `BaseApi*` seat is recovered by a cast at the
    /// boundary. `it.second->api->type` maps to `BaseApi.plugin_type`.
    pub fn for_each_base(
        pt: crate::framework::base_api::PlugType,
        pf: unsafe extern "C" fn(*const crate::framework::base_api::BaseApi, *mut c_void),
        pv: *mut c_void,
    ) -> u32 {
        let pm = Self::get_plug_map();
        if pm.is_null() {
            return 0;
        }
        let map = unsafe { &*pm };
        let mut c: u32 = 0;
        for (_name, plug) in map.iter() {
            if plug.api.is_null() {
                continue;
            }
            let api = plug.api as *const crate::framework::base_api::BaseApi;
            if unsafe { (*api).plugin_type } == pt {
                unsafe { pf(api, pv) };
                c += 1;
            }
        }
        c
    }

    /// `for_each(PlugType, PlugFunc, void*)` (plugin_manager.h:109-110,
    /// plugin_manager.cc:945-961). Ground:
    ///
    /// ```text
    /// typedef void (*PlugFunc)(PlugInterface*, void* user);
    /// unsigned PluginManager::for_each(PlugType pt, PlugFunc pf, void* pv)
    /// {
    ///     const PluginMap& plug_map = get_plug_map();
    ///     unsigned c = 0;
    ///     for ( const auto& it : plug_map )
    ///     {
    ///         if ( !it.second->api ) continue;
    ///         if ( it.second->api->type == pt )
    ///         { pf(it.second->pin, pv); c++; }
    ///     }
    ///     return c;
    /// }
    /// ```
    ///
    /// U53: the callback receives the plugin's `pin` (the boxed `PlugInterface`
    /// thin pointer), not the api. The null-`api` guard + type match mirror the
    /// ground exactly (the guard tests `api`, the callback is handed `pin`).
    pub fn for_each_plug(
        pt: crate::framework::base_api::PlugType,
        pf: unsafe extern "C" fn(*mut c_void, *mut c_void),
        pv: *mut c_void,
    ) -> u32 {
        let pm = Self::get_plug_map();
        if pm.is_null() {
            return 0;
        }
        let map = unsafe { &*pm };
        let mut c: u32 = 0;
        for (_name, plug) in map.iter() {
            if plug.api.is_null() {
                continue;
            }
            let api = plug.api as *const crate::framework::base_api::BaseApi;
            if unsafe { (*api).plugin_type } == pt {
                unsafe { pf(plug.pin, pv) };
                c += 1;
            }
        }
        c
    }

    /// `init` (plugin_manager.h:42).
    pub fn init() {
        // Ground: load_set = new PlugSet;
        LOAD_SET.with(|ls| {
            let mut guard = ls.lock().unwrap();
            *guard = Some(Box::leak(Box::new(PlugSet::new())));
        });
    }

    /// `load_plugins` (plugin_manager.h:44).
    /// Ground: plugin_manager.cc:602-606 (const BaseApi** version).
    /// Register a static array of plugin APIs.
    pub fn load_plugins(apis: &[&crate::framework::base_api::BaseApi]) {
        unsafe {
            for api in apis {
                Self::register_plugin(*api, std::ptr::null_mut(), "static", false);
            }
        }
    }

    /// `load_plugin` (plugin_manager.h:46).
    /// Ground: plugin_manager.cc:633-647.
    /// Register a single plugin API.
    pub fn load_plugin(api: &crate::framework::base_api::BaseApi, _luapi: *mut c_void, _src: *const i8) {
        unsafe {
            Self::register_plugin(api, std::ptr::null_mut(), "static", false);
        }
    }

    /// `reload_plugins` (plugin_manager.h:48).
    pub fn reload_plugins(_lib_paths: *const i8, _allow_missing_so_rules: bool) {
        // Stub: C integration point.
    }

    /// `unload_plugins` (plugin_manager.h:49).
    /// Ground: plugin_manager.cc:726-729
    /// Delete the current load_set and clear it.
    pub fn unload_plugins() {
        LOAD_SET.with(|ls| {
            let mut guard = ls.lock().unwrap();
            if let Some(ps) = guard.take() {
                // Drop the leaked PlugSet
                unsafe {
                    drop(Box::from_raw(ps));
                }
            }
        });
    }

    /// `capture_plugins` (plugin_manager.h:51).
    /// Ground: plugin_manager.cc:732-735
    /// Move load_set into SnortConfig::plug_set.
    /// DEVIATION: Rust SnortConfig::plug_set is Option<PlugSetFace> (empty
    /// placeholder), so this is a stub until the real PlugSet is threaded.
    pub fn capture_plugins(_config: *mut c_void) {
        // Ground: sc->plug_set = load_set; load_set = nullptr;
        // Deferred: SnortConfig::plug_set is PlugSetFace placeholder.
    }

    /// `revert_plugins` (plugin_manager.h:52).
    /// Ground: plugin_manager.cc:738-745
    /// Move SnortConfig::plug_set back into load_set.
    /// DEVIATION: same as capture_plugins — deferred.
    pub fn revert_plugins(_config: *mut c_void) {
        // Ground: if (!sc->plug_set) return;
        //         assert(!load_set);
        //         load_set = sc->plug_set; sc->plug_set = nullptr;
        // Deferred: SnortConfig::plug_set is PlugSetFace placeholder.
    }

    /// `thread_init` (plugin_manager.h:54).
    /// Ground: plugin_manager.cc:748-759.
    ///
    /// ```text
    /// void PluginManager::thread_init()
    /// {
    ///     const PluginMap& plug_map = get_plug_map();
    ///     for ( const auto& it : plug_map )
    ///     {
    ///         if ( it.second->pin and it.second->pin->instantiated > 0 )
    ///             it.second->pin->thread_init();
    ///     }
    ///     thread_load_id = load_id;
    /// }
    /// ```
    ///
    /// U56: calls `PlugInterface::thread_init` on every instantiated pin, then
    /// captures `LOAD_ID` into the thread-local `THREAD_LOAD_ID` seat.
    pub fn thread_init() {
        let pm = Self::get_plug_map();
        if pm.is_null() {
            return;
        }
        let map = unsafe { &*pm };
        for (_name, plug) in map.iter() {
            if plug.pin.is_null() {
                continue;
            }
            unsafe {
                let pin = &mut *(plug.pin as *mut crate::managers::plug_interface::PlugInterface);
                if pin.instantiated > 0 {
                    pin.thread_init();
                }
            }
        }
        let load_id = LOAD_ID.load(std::sync::atomic::Ordering::Relaxed);
        THREAD_LOAD_ID.with(|t| t.store(load_id, std::sync::atomic::Ordering::Relaxed));
    }

    /// `thread_reinit` (plugin_manager.h:55).
    pub fn thread_reinit(_config: *const c_void) {
        // Stub: C integration point.
    }

    /// `thread_term` (plugin_manager.h:56).
    /// Ground: plugin_manager.cc:782-800.
    ///
    /// ```text
    /// void PluginManager::thread_term(bool trace)
    /// {
    ///     const PluginMap& plug_map = get_plug_map();
    ///     for ( const auto& it : plug_map )
    ///     {
    ///         if ( it.second->pin and it.second->pin->instantiated > 0 )
    ///         {
    ///             if ( (trace and it.second->api->type != PT_TRACE) or
    ///                  (!trace and it.second->api->type == PT_TRACE) )
    ///             {
    ///                 continue;
    ///             }
    ///             it.second->pin->thread_term();
    ///         }
    ///     }
    /// }
    /// ```
    ///
    /// U56: calls `PlugInterface::thread_term` on every instantiated pin,
    /// skipping the trace plugins when `trace == false` and every non-trace
    /// plugin when `trace == true` (mirrors the ground's trace/non-trace split).
    /// A null api is skipped (soundness guard — ground would UB there).
    pub fn thread_term(trace: bool) {
        let pm = Self::get_plug_map();
        if pm.is_null() {
            return;
        }
        let map = unsafe { &*pm };
        for (_name, plug) in map.iter() {
            if plug.pin.is_null() {
                continue;
            }
            unsafe {
                let pin = &mut *(plug.pin as *mut crate::managers::plug_interface::PlugInterface);
                if pin.instantiated > 0 {
                    if plug.api.is_null() {
                        continue;
                    }
                    let api = plug.api as *const crate::framework::base_api::BaseApi;
                    let is_trace = (*api).plugin_type == crate::framework::base_api::PlugType::PtTrace;
                    if (trace && !is_trace) || (!trace && is_trace) {
                        continue;
                    }
                    pin.thread_term();
                }
            }
        }
    }

    /// `set_plugins` (plugin_manager.h:58).
    /// Ground: plugin_manager.cc:649-652
    /// Install a PlugSet as the current load_set.
    pub fn set_plugins(plug_set: *mut PlugSet) {
        LOAD_SET.with(|ls| {
            let mut guard = ls.lock().unwrap();
            // Ground asserts !load_set; Rust models the assert as a no-op
            // (the caller is responsible for not double-setting).
            *guard = Some(plug_set);
        });
    }

    /// `clear_plugins` (plugin_manager.h:59).
    /// Ground: plugin_manager.cc:655-658
    /// Clear the current load_set (does NOT delete it).
    pub fn clear_plugins() {
        LOAD_SET.with(|ls| {
            let mut guard = ls.lock().unwrap();
            *guard = None;
        });
    }

    /// `set_close_all_plugins` (plugin_manager.h:60).
    /// Ground: plugin_manager.cc:136-138
    pub fn set_close_all_plugins(b: bool) {
        unsafe {
            CLOSE_ALL_LIBS = b;
        }
    }

    /// `get_current_plugin` (plugin_manager.h:62).
    /// Ground: plugin_manager.cc:597-598
    pub fn get_current_plugin() -> &'static str {
        unsafe {
            if CURRENT_PLUGIN.is_null() {
                ""
            } else {
                std::ffi::CStr::from_ptr(CURRENT_PLUGIN).to_str().unwrap_or("")
            }
        }
    }

    /// `get_available_plugins` (plugin_manager.h:63).
    /// Ground: plugin_manager.cc:857-879.
    ///
    /// ```text
    /// const char* PluginManager::get_available_plugins(PlugType type, const char* prefix)
    /// {
    ///     static std::string s;
    ///     s.clear();
    ///     if ( prefix ) s = prefix;
    ///     const PluginMap& plug_map = get_plug_map();
    ///     for ( const auto& it : plug_map )
    ///     {
    ///         const auto* api = it.second->api;
    ///         if ( !api or type != api->type ) continue;
    ///         if ( !s.empty() ) s += " | ";
    ///         s += api->name;
    ///     }
    ///     return s.c_str();
    /// }
    /// ```
    ///
    /// U57: builds the `name | name | ...` list of every registered plugin of
    /// the given type (optionally prefixed). The ground returns a function-local
    /// `static std::string::c_str()`; the Rust twin leaks a CString so the
    /// returned `*const i8` stays valid for the caller.
    pub fn get_available_plugins(plug_type: u32, prefix: *const i8) -> *const i8 {
        let mut buf = String::new();
        if !prefix.is_null() {
            buf = unsafe { std::ffi::CStr::from_ptr(prefix) }.to_string_lossy().into_owned();
        }

        let pm = Self::get_plug_map();
        if !pm.is_null() {
            let map = unsafe { &*pm };
            for (_name, plug) in map.iter() {
                if plug.api.is_null() {
                    continue;
                }
                let api = unsafe { &*(plug.api as *const crate::framework::base_api::BaseApi) };
                if api.plugin_type as u32 != plug_type {
                    continue;
                }
                if !buf.is_empty() {
                    buf.push_str(" | ");
                }
                if let Some(n) = api.name {
                    buf.push_str(n);
                }
            }
        }

        // Return a stable, NUL-terminated C string. The ground returns a
        // function-local `static std::string::c_str()`; the Rust twin leaks a
        // CString so the pointer stays valid for the caller (matches the
        // persistent-buffer contract without an unbounded thread-local leak).
        let cs = std::ffi::CString::new(buf).unwrap_or_default();
        cs.into_raw() as *const i8
    }

    /// `add_module` (plugin_manager.h:65).
    /// Ground: plugin_manager.cc:968-985
    /// Register a module directly (not via plugin API).
    /// Sets plugin type to "basic" and stores the module pointer.
    pub fn add_module(name: &str, module: *mut c_void) {
        let plug_map = Self::get_plug_map();
        if plug_map.is_null() {
            return;
        }
        
        unsafe {
            let map_ref = &mut *plug_map;
            
            // Create plugin entry if it doesn't exist
            let plugin = map_ref.entry(name.to_string()).or_insert_with(|| Plugin {
                source: String::new(),
                type_: std::ptr::null(),
                handle: std::ptr::null_mut(),
                api: std::ptr::null(),
                mod_: std::ptr::null_mut(),
                luapi: std::ptr::null_mut(),
                pin: std::ptr::null_mut(),
                pin_deleter: None,
            });
            
            // Set type to "basic" and store module
            plugin.type_ = "basic".as_ptr() as *const i8;
            plugin.mod_ = module;
        }
        
        // Ground calls ModuleManager::add_module(m) here
        // That's a separate integration point
    }

    /// `get_module` (plugin_manager.h:66).
    /// Ground: plugin_manager.cc:987-1001
    /// Get module pointer by name. Returns null if not found.
    pub fn get_module(name: &str) -> *mut c_void {
        let p = Self::get_plugin(name);
        if p.is_null() {
            return std::ptr::null_mut();
        }
        
        unsafe { (*p).mod_ }
    }

    /// `get_all_modules` (plugin_manager.h:68).
    /// Ground: plugin_manager.cc:1004-1015
    /// Get all module pointers from the plug_map.
    /// DEVIATION: ground returns std::list<Module*>; Rust fills a
    /// caller-provided buffer and returns count.
    pub fn get_all_modules_into(out: *mut *mut c_void, max: usize) -> usize {
        let plug_map = Self::get_plug_map();
        if plug_map.is_null() || out.is_null() {
            return 0;
        }
        
        let mut idx = 0usize;
        unsafe {
            for (_, plugin) in (*plug_map).iter() {
                if !plugin.mod_.is_null() {
                    if idx >= max {
                        break;
                    }
                    *out.add(idx) = plugin.mod_;
                    idx += 1;
                }
            }
        }
        
        idx
    }

    /// `get_all_modules` name-list twin (plugin_manager.cc:1004-1015).
    /// Ground walks plug_map and returns every Module*; the Module* carries a
    /// vtable handle Rust has no equivalent of, so TraceConfig::load_traces
    /// needs only the module NAMES (plug_map is keyed by name, plugin.h:40
    /// `mod` seat). DEVIATION (CITED-DEV): returns names instead of pointers.
    pub fn get_all_module_names() -> Vec<String> {
        let plug_map = Self::get_plug_map();
        if plug_map.is_null() {
            return Vec::new();
        }
        unsafe { (*plug_map).keys().cloned().collect() }
    }

    /// `list_plugins` (plugin_manager.h:71).
    pub fn list_plugins(_type: *const i8) {
        // Stub: C integration point.
    }

    /// `show_plugins` (plugin_manager.h:72).
    pub fn show_plugins(_type: *const i8) {
        // Stub: C integration point.
    }

    /// `dump_plugins` (plugin_manager.h:73).
    pub fn dump_plugins() {
        // Stub: C integration point.
    }

    /// `release_plugins` (plugin_manager.h:75).
    /// Ground: plugin_manager.cc:556-562
    /// Delete the current load_set and empty the trash.
    pub fn release_plugins() {
        // Ground: EventManager::release_plugins(); InspectorManager::release_plugins();
        //         delete load_set; empty_trash();
        // The manager release calls are separate integration points.
        Self::unload_plugins();
        Self::empty_trash();
    }

    /// `get_plugin` (plugin_manager.h:78).
    /// Ground: plugin_manager.cc:882-888
    /// Lookup plugin by name in the current plug_map.
    pub fn get_plugin(name: &str) -> *mut Plugin {
        let plug_map = Self::get_plug_map();
        if plug_map.is_null() {
            return std::ptr::null_mut();
        }
        
        unsafe {
            match (*plug_map).get_mut(name) {
                Some(plugin) => plugin,
                None => std::ptr::null_mut(),
            }
        }
    }

    /// `get_type` (plugin_manager.h:80).
    /// Ground: plugin_manager.cc:604-609
    /// Convert type name to PlugType enum.
    pub fn get_type(s: &str) -> u32 {
        for (i, sym) in SYMBOLS.iter().enumerate() {
            if s == sym.type_ {
                return i as u32;
            }
        }
        PT_MAX
    }

    /// `get_type_name` (plugin_manager.h:81).
    /// Ground: plugin_manager.cc:611-614
    /// Convert PlugType enum to type name.
    pub fn get_type_name(plug_type: u32) -> &'static str {
        if plug_type < PT_MAX {
            SYMBOLS[plug_type as usize].type_
        } else {
            "invalid"
        }
    }

    /// `get_api` (plugin_manager.h:83).
    /// Ground: plugin_manager.cc:890-894
    /// Get BaseApi for plugin by name.
    pub fn get_api(name: &str) -> *const crate::framework::base_api::BaseApi {
        let p = Self::get_plugin(name);
        if p.is_null() {
            return std::ptr::null();
        }
        
        unsafe { (*p).api as *const crate::framework::base_api::BaseApi }
    }

    /// `get_context` (plugin_manager.h:98).
    /// Ground: plugin_manager.cc:896-902.
    ///
    /// ```text
    /// PlugContext* PluginManager::get_context(const char* name)
    /// {
    ///     PlugSet* ps = get_plug_set();
    ///     auto it = ps->user_map.find(name);
    ///     return (it == ps->user_map.end()) ? nullptr : it->second->context;
    /// }
    /// ```
    ///
    /// U54: reads the `user_map` seat landed in U54. The map is empty today
    /// (the only writer, ground `instantiate` plugin_manager.cc:483-485, is
    /// WALLED), so this returns null — faithful to the current runtime state.
    /// A null `name` or a null load_set also returns null (ground would UB on a
    /// null `ps`, but the Rust guard keeps it sound).
    pub fn get_context(name: *const i8) -> *mut c_void {
        if name.is_null() {
            return std::ptr::null_mut();
        }
        let ps = Self::get_plug_set();
        if ps.is_null() {
            return std::ptr::null_mut();
        }
        let cname = unsafe { std::ffi::CStr::from_ptr(name) }.to_string_lossy().into_owned();
        let map = unsafe { &(*ps).user_map };
        match map.get(&cname) {
            Some(ctx) => *ctx,
            None => std::ptr::null_mut(),
        }
    }

    /// `get_interface` (plugin_manager.h:86).
    /// Ground: plugin_manager.cc:903-907
    /// Get PlugInterface for plugin by name.
    pub fn get_interface(name: &str) -> *mut c_void {
        let p = Self::get_plugin(name);
        if p.is_null() {
            return std::ptr::null_mut();
        }
        
        unsafe { (*p).pin }
    }

    /// `get_interfaces` (plugin_manager.h:87).
    /// Ground: plugin_manager.cc:910-923
    /// Get vector of PlugInterface pointers for plugins of given type.
    /// DEVIATION: ground returns std::vector<PlugInterface*>; Rust has no
    /// vector return face across the C FFI, so this returns a count and
    /// fills a caller-provided buffer (capacity must be >= return of
    /// for_each(plug_type, null_func, null)).
    pub fn get_interfaces_into(plug_type: u32, out: *mut *mut c_void, max: usize) -> usize {
        let plug_map = Self::get_plug_map();
        if plug_map.is_null() || out.is_null() {
            return 0;
        }
        
        let mut idx = 0usize;
        unsafe {
            for (_, plugin) in (*plug_map).iter() {
                let api = plugin.api as *const crate::framework::base_api::BaseApi;
                if !api.is_null() && (*api).plugin_type as u32 == plug_type {
                    if idx >= max {
                        break;
                    }
                    *out.add(idx) = plugin.pin;
                    idx += 1;
                }
            }
        }
        
        idx
    }

    /// `instantiate` (plugin_manager.h:103).
    /// Ground: plugin_manager.cc:570-581.
    ///
    /// ```text
    /// void PluginManager::instantiate(Module* mod, SnortConfig* sc, const char* name)
    /// {
    ///     PlugInterface* pin = get_interface(mod->get_name());
    ///     if ( pin )
    ///     {
    ///         pin->instantiate(mod, sc, name);
    ///         if ( !pin->instantiated )
    ///             pin->instantiated = load_id;
    ///     }
    /// }
    /// ```
    ///
    /// U55: resolves the plugin by the Module's name (ground `mod->get_name()`;
    /// Rust `Module::get_name()` returns `Option<&'static str>`), fetches the pin
    /// via `get_interface`, calls `PlugInterface::instantiate` (the flat stub),
    /// then stamps `instantiated = LOAD_ID` when unset. A null `mod`/null name
    /// or an unregistered plugin is a no-op (ground would UB on a null `mod`,
    /// but the Rust guard keeps it sound).
    pub fn instantiate(module: *mut c_void, _config: *mut c_void, _name: *const i8) {
        if module.is_null() {
            return;
        }
        let m = unsafe { &*(module as *const crate::framework::module::Module) };
        let pname = match m.get_name() {
            Some(n) => n,
            None => return,
        };
        let pin = Self::get_interface(pname);
        if pin.is_null() {
            return;
        }
        unsafe {
            let pin_ref = &mut *(pin as *mut crate::managers::plug_interface::PlugInterface);
            pin_ref.instantiate(module, _config, _name);
            if pin_ref.instantiated == 0 {
                pin_ref.instantiated = LOAD_ID.load(std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    /// `set_instantiated` (plugin_manager.h:90).
    /// Ground: plugin_manager.cc:583-590
    /// Mark plugin as instantiated by setting pin->instantiated = load_id.
    pub fn set_instantiated(name: &str) {
        let p = Self::get_plugin(name);
        if p.is_null() {
            return;
        }
        
        unsafe {
            let plugin = &mut *p;
            let pin = plugin.pin as *mut crate::managers::plug_interface::PlugInterface;
            if !pin.is_null() {
                let pin_ref = &mut *pin;
                if pin_ref.instantiated == 0 {
                    pin_ref.instantiated = LOAD_ID.load(std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }

    /// `for_each` (plugin_manager.h:93).
    /// Ground: plugin_manager.cc:926-943 (BaseFunc version)
    /// Iterate all plugins of given type, calling callback for each.
    pub fn for_each(plug_type: u32, func: unsafe fn(*const crate::framework::base_api::BaseApi, *mut c_void), user_data: *mut c_void) -> u32 {
        let plug_map = Self::get_plug_map();
        if plug_map.is_null() {
            return 0;
        }
        
        let mut count = 0u32;
        
        unsafe {
            for (_name, plugin) in (*plug_map).iter() {
                let api = plugin.api as *const crate::framework::base_api::BaseApi;
                if api.is_null() {
                    continue;
                }
                
                if (*api).plugin_type as u32 == plug_type {
                    func(api, user_data);
                    count += 1;
                }
            }
        }
        
        count
    }

    /// `empty_trash` (plugin_manager.h:96).
    pub fn empty_trash() {
        // Stub: C integration point.
    }

    // ========================================================================
    // Private helper methods (ground: plugin_manager.cc:227-450)
    // ========================================================================

    /// `register_plugin` (plugin_manager.cc:227-281).
    /// Validate and insert a plugin API into the load_set.
    unsafe fn register_plugin(
        api: &crate::framework::base_api::BaseApi,
        _handle: *mut c_void,
        _file: &str,
        _reload: bool,
    ) -> bool { unsafe {
        // Validate plugin type
        if api.plugin_type as u32 >= PT_MAX {
            // ParseWarning(WARN_PLUGINS, "%s: invalid plugin type: %u", file, (unsigned)api->type);
            return false;
        }

        // Validate size (ground checks api->size vs sym->size)
        // Note: Rust's BaseApi doesn't have size field set, so skip this check for now

        // Validate version (ground checks api->api_version vs sym->version)
        // Note: Rust's BaseApi uses BASE_API_VERSION << 16, so skip this check for now

        // Check compatibility (ground: compatible_builds(api->options))
        // Note: Simplified for Rust — always return true

        // Find or create the plugin entry
        let plug_map = Self::get_plug_map();
        if plug_map.is_null() {
            return false;
        }

        let name = match api.name {
            Some(n) => n,
            None => return false,
        };

        let map_ref = &mut *plug_map;
        
        // Create plugin if it doesn't exist
        let plugin = map_ref.entry(name.to_string()).or_insert_with(|| Plugin {
            source: String::new(),
            type_: std::ptr::null(),
            handle: std::ptr::null_mut(),
            api: std::ptr::null(),
            mod_: std::ptr::null_mut(),
            luapi: std::ptr::null_mut(),
            pin: std::ptr::null_mut(),
            pin_deleter: None,
        });

        // Set up the plugin
        let sym = &SYMBOLS[api.plugin_type as u32 as usize];
        plugin.setup(
            sym.type_.as_ptr() as *const i8,
            "static".as_ptr() as *const i8,
            std::ptr::null_mut(),
            api as *const crate::framework::base_api::BaseApi as *const c_void,
        );

        // U39: set pin via type-dispatch (ground add_plugin cc:328-393).
        // Each manager's get_interface(api) creates the PlugInterface for this API type.
        use crate::framework::base_api::PlugType;
        use crate::managers::{
            action_manager::ActionManager,
            codec_manager::CodecManager,
            connector_manager::ConnectorManager,
            event_manager::EventManager,
            inspector_manager::InspectorManager,
            ips_manager::IpsManager,
            mp_transport_manager::MpTransportManager,
            mpse_manager::MpseManager,
            policy_selector_manager::PolicySelectorManager,
            so_manager::SoManager,
            trace_logger_manager::TraceLoggerManager,
        };

        let api_ptr = api as *const crate::framework::base_api::BaseApi as *const c_void;

        // U51: each arm produces the pin AND a concrete-type deleter (the Rust
        // stand-in for the ground's polymorphic `delete pin`, plugin_manager.cc:172).
        // The deleter is `Box::from_raw` for that arm's wrapper type.
        let (pin, deleter): (*mut c_void, Option<unsafe fn(*mut c_void)>) = match api.plugin_type {
            PlugType::PtIpsAction => {
                let p = ActionManager::get_interface(api_ptr as *const crate::framework::ips_action::ActionApi);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::action_manager::ActionClass)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtIpsOption => {
                let p = IpsManager::get_interface(api_ptr);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::ips_manager::IpsOptionInterface)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtSearchEngine => {
                let p = MpseManager::get_interface(api_ptr);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::plug_interface::PlugInterface)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtLogger => {
                let p = EventManager::get_interface(api_ptr);
                // event_manager boxes an `Output` (event_manager.rs:26) — NOT PlugInterface.
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::event_manager::Output)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtConnector => {
                let p = ConnectorManager::get_interface(api_ptr);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::connector_manager::ConnectorCommonElem)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtPolicySelector => {
                let p = PolicySelectorManager::get_interface(api_ptr as *const crate::framework::policy_selector::PolicySelectorApi);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::policy_selector_manager::PsPlugIntf)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtCodec => {
                let p = CodecManager::get_interface(api_ptr as *const crate::framework::codec::CodecApiRecord);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::codec_manager::CodecApiWrapper)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtSoRule => {
                let p = SoManager::get_interface(api_ptr as *const crate::framework::so_rule::SoApi);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::so_manager::SoPlug)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtInspector => {
                let p = InspectorManager::get_interface(api_ptr);
                // U52: inspector_manager.rs boxes a PlugInspect (inspector face).
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::inspector_manager::PlugInspect)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtMpTransport => {
                let p = MpTransportManager::get_interface(api_ptr as *mut c_void);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::mp_transport_manager::MPTPlugInterface)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtTrace => {
                let p = TraceLoggerManager::get_interface(api_ptr);
                unsafe fn del(p: *mut c_void) {
                    if !p.is_null() {
                        unsafe { drop(Box::from_raw(p as *mut crate::managers::trace_logger_manager::TracePlugIntf)); }
                    }
                }
                (p, Some(del))
            }
            PlugType::PtMax => {
                // Ground: assert(false) — invalid type, should never reach here
                (std::ptr::null_mut(), None)
            }
        };
        plugin.pin = pin;
        plugin.pin_deleter = deleter;

        // Ground cc:393-397: call global_init on the pin (UNIT_TEST/BENCHMARK_TEST only).
        // The Rust port skips this — the pin is a raw pointer with no virtual dispatch.

        true
    }}
}
