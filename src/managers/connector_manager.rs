#![allow(dead_code)] // U40: ground-faithful faces; some not yet wired by callers
//! `managers/connector_manager.cc` (216 L, 6525 B, md5 `0e2b095858364f2764570af2aee29a1d`)
//! + `managers/connector_manager.h` (53 L, md5 `29178817c311d2f719b52f9755bf7f8c`).
//!
//! Factory for Connectors. The ground defines two private types INSIDE the .cc
//! (`ConnectorElem` cc:44-52 and `ConnectorCommonElem` cc:55-132) and six static
//! faces on `ConnectorManager` (connector_manager.h:37-49).
//!
//! Ground: `/opt/data/snort3-src/src/managers/connector_manager.cc`.
//!
//! U40 lands the typed `ConnectorCommonElem` wrapper (the PT_CONNECTOR pin), the
//! `ConnectorElem` per-connector seat, and the five retrieval faces:
//!   - get_interface          cc:136-137
//!   - get_connector          cc:139-156
//!   - update_thread_connector cc:158-179
//!   - thread_reinit          cc:181-196
//!   - is_instantiated        cc:198-216
//!
//! Deviations (CITED-DEV):
//! - The C `ConnectorCommonElem : public PlugInterface` inheritance is folded:
//!   the Rust wrapper EMBEDS a `plug_interface::PlugInterface` as field 0 so the
//!   `instantiated` seat stays at offset 0 (the `set_instantiated` cast reads it).
//! - `ConnectorApi`'s six function pointers (pinit/pterm/tinit/tterm/ctor/dtor,
//!   connector.h:185-193) ride the Rust `ConnectorApiRecord` PRESENCE BOOLS. The
//!   wrapper records the shape but cannot CALL through them (no fn pointers), so
//!   global_init/global_term/thread_init/thread_term/instantiate are no-ops that
//!   preserve the ground control flow. CITED-DEV.
//! - The `ParseError("redefinition of \"%s\" connector", ...)` leg (cc:124) is a
//!   free function on the ground; the Rust twin has NO global LogEngine seat, so
//!   the redefinition branch is a cited no-op (the is_instantiated guard still
//!   runs, so the connector is correctly skipped). CITED-DEV.
//! - Ground `ConnectorManager::release_plugins` is DECLARED (connector_manager.h:41)
//!   but NEVER DEFINED in the .cc and has NO callers. The Rust stub clears the
//!   (unused) instance map; kept as a cited no-op. CITED-DEV.
//! - `Connector` objects (thread_connectors) ride `*mut c_void` — the connector
//!   runtime is a separate unit.

use std::collections::HashMap;
use std::os::raw::c_void;

use crate::framework::base_api::PlugType;
use crate::framework::connector::{ConnectorApiRecord, ConnectorCommon, Direction};
use crate::main::thread::get_instance_id;
use crate::main::thread_config::ThreadConfig;
use crate::managers::plug_interface::PlugInterface;
use crate::managers::plugin_manager::PluginManager;

/// Ground `ConnectorElem` (connector_manager.cc:44-52).
///
/// One `ConnectorElem` for each Connector within the `ConnectorCommon`
/// configuration. Ground shape:
/// ```text
/// struct ConnectorElem
/// {
///     ConnectorElem(const ConnectorConfig& config) : config(config),
///         thread_connectors(ThreadConfig::get_instance_max(), nullptr)
///     { }
///
///     const ConnectorConfig& config;
///     std::vector<Connector*> thread_connectors;
/// };
/// ```
///
/// The C `const ConnectorConfig&` reference rides an owned `ConnectorConfig`
/// (it is `Clone`, connector.rs:111). The `thread_connectors` vector is sized to
/// `ThreadConfig::get_instance_max()` and filled with null connectors.
#[derive(Debug)]
pub struct ConnectorElem {
    /// Ground `const ConnectorConfig& config` (cc:50).
    pub config: crate::framework::connector::ConnectorConfig,
    /// Ground `std::vector<Connector*> thread_connectors` (cc:51).
    pub thread_connectors: Vec<*mut c_void>,
}

impl ConnectorElem {
    /// Ground ctor (cc:46-47): config + thread_connectors(instance_max, nullptr).
    pub fn new(config: crate::framework::connector::ConnectorConfig) -> Self {
        let n = ThreadConfig::get_instance_max() as usize;
        Self {
            config,
            thread_connectors: vec![std::ptr::null_mut(); n],
        }
    }
}

/// Ground `ConnectorCommonElem` (connector_manager.cc:55-132).
///
/// The `PT_CONNECTOR` PlugInterface. One per connector plugin. Ground shape:
/// ```text
/// class ConnectorCommonElem : public PlugInterface
/// {
/// public:
///     const ConnectorApi* api;
///     ConnectorCommon* connector_common = nullptr;
///     std::map<std::string, ConnectorElem> connectors;
///     ...
/// };
/// ```
///
/// The Rust twin embeds a `PlugInterface` as field 0 so the `instantiated` seat
/// (read by `PluginManager::set_instantiated`) stays at offset 0.
///
/// (No `Debug` derive: the embedded `PlugInterface` base does not implement it.)
pub struct ConnectorCommonElem {
    /// Field 0 — the embedded PlugInterface base (ground inheritance).
    /// `instantiated` must remain the FIRST field of PlugInterface.
    pub plug: PlugInterface,
    /// Ground `const ConnectorApi* api` (cc:57).
    pub api: *const ConnectorApiRecord,
    /// Ground `ConnectorCommon* connector_common = nullptr` (cc:58).
    pub connector_common: Option<Box<ConnectorCommon>>,
    /// Ground `std::map<std::string, ConnectorElem> connectors` (cc:59).
    pub connectors: HashMap<String, ConnectorElem>,
}

impl ConnectorCommonElem {
    /// Ground ctor (cc:62-63): `ConnectorCommonElem(const ConnectorApi* p) { api = p; }`.
    /// The `connectors` map starts empty; `connector_common` starts None.
    pub fn new(api: *const ConnectorApiRecord) -> Self {
        Self {
            plug: PlugInterface::new(),
            api,
            connector_common: None,
            connectors: HashMap::new(),
        }
    }

    /// Ground `global_init` (cc:65-68): `if (api->pinit) api->pinit();`.
    /// CITED-DEV: the Rust `ConnectorApiRecord` rides presence bools, not fn
    /// pointers, so the call cannot be made. Control flow preserved.
    pub fn global_init(&mut self) {
        // if self.api.pinit { self.api.pinit() }  -- CITED-DEV: no fn pointer.
    }

    /// Ground `global_term` (cc:70-76): `if (api->dtor) api->dtor(connector_common);
    /// if (api->pterm) api->pterm();`.
    /// CITED-DEV: presence bools; no fn pointer to call.
    pub fn global_term(&mut self) {
        // if api.dtor { api.dtor(connector_common) }  -- CITED-DEV.
        // if api.pterm { api.pterm() }                 -- CITED-DEV.
    }

    /// Ground `thread_init` (cc:78-94): for each connector, assert the slot is
    /// null, then `api->tinit(config)` and store the result.
    /// CITED-DEV: no fn pointer to call; the assert posture is preserved (the
    /// ground asserts `!thread_connectors[instance]`, which holds for a fresh
    /// elem). The per-connector loop shape is preserved.
    pub fn thread_init(&mut self) {
        // if !api.tinit { return; }  -- CITED-DEV: bool seat.
        let instance = get_instance_id() as usize;
        for conn in self.connectors.values_mut() {
            // assert(!conn.thread_connectors[instance]);  -- holds for fresh elem.
            if instance < conn.thread_connectors.len() {
                debug_assert!(conn.thread_connectors[instance].is_null());
                // conn.thread_connectors[instance] = api.tinit(conn.config);  -- CITED-DEV.
            }
        }
    }

    /// Ground `thread_term` (cc:96-111): for each connector, if the slot is
    /// non-null, `api->tterm(connector)` then null it.
    /// CITED-DEV: no fn pointer; the null-out is preserved.
    pub fn thread_term(&mut self) {
        // if !api.tterm { return; }  -- CITED-DEV: bool seat.
        let instance = get_instance_id() as usize;
        for conn in self.connectors.values_mut() {
            if instance < conn.thread_connectors.len()
                && !conn.thread_connectors[instance].is_null()
            {
                // api.tterm(conn.thread_connectors[instance]);  -- CITED-DEV.
                conn.thread_connectors[instance] = std::ptr::null_mut();
            }
        }
    }

    /// Ground `instantiate` (cc:113-131): `con_com = api->ctor(mod)`; for each
    /// cfg in con_com->config_set, skip redefinitions (ParseError), else
    /// `connectors.emplace(cfg->connector_name, ConnectorElem(*cfg))`; then
    /// `connector_common = con_com`.
    ///
    /// CITED-DEV: the Rust `ConnectorApiRecord` has only a `ctor: bool`, so the
    /// wrapper cannot CALL `api->ctor(mod)` to obtain a `ConnectorCommon`. The
    /// caller supplies the `ConnectorCommon` via this method's parameter (the
    /// ground obtains it from the ctor). The redefinition guard + ParseError leg
    /// are preserved; the ParseError itself is a cited no-op (no global LogEngine).
    pub fn instantiate(&mut self, con_com: ConnectorCommon, _mod: *mut c_void) {
        debug_assert!(!_mod.is_null()); // ground assert(mod), cc:115.

        for cfg in &con_com.config_set {
            // cc:120-125: skip redefinitions.
            if Self::is_instantiated_name(&cfg.connector_name) != Direction::ConnUndefined {
                // cc:124: ParseError("redefinition of \"%s\" connector", ...).
                // CITED-DEV: no global LogEngine seat; the guard still skips.
                continue;
            }
            let elem = ConnectorElem::new(cfg.clone());
            self.connectors.insert(cfg.connector_name.clone(), elem);
        }

        // cc:130: connector_common = con_com;
        self.connector_common = Some(Box::new(con_com));
    }

    /// Ground `ConnectorManager::is_instantiated` (cc:198-216) — the shared
    /// walk used by both the public face and the `instantiate` redefinition
    /// guard. Returns the direction of the first matching connector, else
    /// `ConnUndefined`.
    fn is_instantiated_name(name: &str) -> Direction {
        let mut out = [std::ptr::null_mut::<c_void>(); 64];
        let count = PluginManager::get_interfaces_into(PlugType::PtConnector as u32, out.as_mut_ptr(), 64);
        for i in 0..count {
            let pin = out[i];
            if pin.is_null() {
                continue;
            }
            let c = unsafe { &*(pin as *const ConnectorCommonElem) };
            // cc:207-208: if (!c->connector_common) continue;
            if c.connector_common.is_none() {
                continue;
            }
            if let Some(conn) = c.connectors.get(name) {
                return conn.config.direction;
            }
        }
        Direction::ConnUndefined
    }
}

/// Ground `ConnectorManager` (connector_manager.h:37-49).
/// Factory for Connectors. All faces are static.
pub struct ConnectorManager {
    // Ground has no members — pure static faces.
}

impl ConnectorManager {
    /// Ground `get_interface` (cc:136-137):
    /// ```text
    /// PlugInterface* ConnectorManager::get_interface(const ConnectorApi* api)
    /// { return new ConnectorCommonElem(api); }
    /// ```
    /// The Rust twin heap-allocates a `ConnectorCommonElem` and returns it as a
    /// `*mut c_void` pin. A null api guard is added (ground has none; the guard
    /// prevents a UB cast on a null seat — house null posture).
    pub fn get_interface(api: *const c_void) -> *mut c_void {
        if api.is_null() {
            return std::ptr::null_mut();
        }
        let elem = ConnectorCommonElem::new(api as *const ConnectorApiRecord);
        Box::into_raw(Box::new(elem)) as *mut c_void
    }

    /// Ground `release_plugins` (connector_manager.h:41).
    /// CITED-DEV: ground NEVER DEFINES this face and has NO callers. Kept as a
    /// cited no-op.
    pub fn release_plugins() {
        // No ground body. No-op.
    }

    /// Ground `is_instantiated` (cc:198-216):
    /// ```text
    /// Connector::Direction ConnectorManager::is_instantiated(const std::string& name)
    /// ```
    /// Walks `get_interfaces(PT_CONNECTOR)`, skips pins with a null
    /// `connector_common`, returns the matching connector's direction, else
    /// `CONN_UNDEFINED`.
    pub fn is_instantiated(name: &str) -> Direction {
        ConnectorCommonElem::is_instantiated_name(name)
    }

    /// Ground `update_thread_connector` (cc:158-179):
    /// ```text
    /// void ConnectorManager::update_thread_connector(
    ///     const std::string& connector_name, int instance_id, snort::Connector* connector)
    /// ```
    /// Finds the connector in the first matching pin; if the slot is occupied by
    /// a DIFFERENT connector, calls `api->tterm(old)` (CITED-DEV: no fn pointer);
    /// then stores the new connector and breaks.
    pub fn update_thread_connector(
        connector_name: &str,
        instance_id: i32,
        connector: *mut c_void,
    ) {
        let instance = instance_id as usize;
        let mut out = [std::ptr::null_mut::<c_void>(); 64];
        let count = PluginManager::get_interfaces_into(PlugType::PtConnector as u32, out.as_mut_ptr(), 64);
        for i in 0..count {
            let pin = out[i];
            if pin.is_null() {
                continue;
            }
            let c = unsafe { &mut *(pin as *mut ConnectorCommonElem) };
            if let Some(conn) = c.connectors.get_mut(connector_name) {
                if instance < conn.thread_connectors.len() {
                    let old = conn.thread_connectors[instance];
                    if !old.is_null() && old != connector {
                        // cc:170: c->api->tterm(old);  -- CITED-DEV: no fn pointer.
                    }
                    conn.thread_connectors[instance] = connector;
                }
                break; // cc:176
            }
        }
    }

    /// Ground `thread_reinit` (cc:181-196):
    /// ```text
    /// void ConnectorManager::thread_reinit()
    /// ```
    /// For each pin, for each connector, if the thread slot is non-null call
    /// `connector->reinit()` (CITED-DEV: the Connector runtime is a separate
    /// unit; the slot walk is preserved).
    pub fn thread_reinit() {
        let instance = get_instance_id() as usize;
        let mut out = [std::ptr::null_mut::<c_void>(); 64];
        let count = PluginManager::get_interfaces_into(PlugType::PtConnector as u32, out.as_mut_ptr(), 64);
        for i in 0..count {
            let pin = out[i];
            if pin.is_null() {
                continue;
            }
            let c = unsafe { &mut *(pin as *mut ConnectorCommonElem) };
            for conn in c.connectors.values_mut() {
                if instance < conn.thread_connectors.len()
                    && !conn.thread_connectors[instance].is_null()
                {
                    // cc:192: conn.thread_connectors[instance]->reinit();
                    // CITED-DEV: Connector runtime is a separate unit.
                }
            }
        }
    }

    /// Ground `get_connector` (cc:139-156):
    /// ```text
    /// Connector* ConnectorManager::get_connector(const std::string& connector_name)
    /// ```
    /// Returns the thread-specific connector for this instance, or null. Walks
    /// `get_interfaces(PT_CONNECTOR)`, finds the named connector, returns its
    /// `thread_connectors[instance]` slot if non-null.
    pub fn get_connector(name: &str) -> *mut c_void {
        let instance = get_instance_id() as usize;
        let mut out = [std::ptr::null_mut::<c_void>(); 64];
        let count = PluginManager::get_interfaces_into(PlugType::PtConnector as u32, out.as_mut_ptr(), 64);
        for i in 0..count {
            let pin = out[i];
            if pin.is_null() {
                continue;
            }
            let c = unsafe { &*(pin as *const ConnectorCommonElem) };
            if let Some(conn) = c.connectors.get(name) {
                if instance < conn.thread_connectors.len()
                    && !conn.thread_connectors[instance].is_null()
                {
                    return conn.thread_connectors[instance];
                }
            }
        }
        std::ptr::null_mut()
    }
}