//! `managers/inspector_manager.h` (139 L, md5 `babb19979eeb25e32dbadb5ca30c385f`).
//!
//! The inspector manager interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/managers/inspector_manager.h`.
//!
//! Deviations:
//! - The C `InspectorManager` class — the Rust landing integrates this into this module.
//! - `SnortConfig`, `Packet`, `Inspector`, `InspectApi`, `Module` — folded as raw pointers per the KD sections.
//! - `PlugInterface`, `GlobalPig`, `ServicePig`, `TrafficPig`, `InspectorVector` — folded as raw pointers per the KD sections.
//! - Static methods — represented as associated functions per the KD sections.

use std::os::raw::c_void;

use crate::file_api::file_inspect::InspectApiRecord;
use crate::managers::plug_interface::PlugInterface;

/// `PlugInspect` class (inspector_manager.cc:89-127).
///
/// The inspector face of `PlugInterface`. Ground ctor (`:92`) merely stores
/// the `InspectApi*`; the four lifecycle faces (`global_init` `:94-98`,
/// `global_term` `:100-104`, `thread_init` `:106-110`, `thread_term`
/// `:112-116`) each guard a real fn-ptr call (`if ( api->pinit ) api->pinit();`).
///
/// CITED-DEV (U52):
/// - The Rust `InspectApiRecord` carries presence BOOLS for `pinit`/`pterm`/
///   `tinit`/`tterm` (file_inspect.rs:502-505), not raw fn-ptrs, so the four
///   faces below mirror the null-check SHAPE (a presence read), not a raw call
///   (U49 `IpsOptionInterface` precedent, ips_manager.rs).
/// - `get_context()` (ground `:123-124` -> `new InspectorContext(api)`) is NOT
///   landed: there is no Rust `InspectorContext` twin.
/// - `instantiate()` (ground `:118-121` -> `::instantiate(api, mod, sc, name)`,
///   free fn at `:1300`) is NOT landed: it drives `Module`/`SnortConfig` (WALLED).
pub struct PlugInspect {
    /// Base PlugInterface (first-declared per the U42 law; the thin-pin cast
    /// in PluginManager resolves any offset).
    pub base: PlugInterface,
    /// The InspectApi record (ground `const InspectApi* api;` `:126`).
    pub api: *const InspectApiRecord,
}

impl PlugInspect {
    /// Constructor (inspector_manager.cc:92) — stores the api pointer.
    pub fn new(api: *const InspectApiRecord) -> Self {
        PlugInspect {
            base: PlugInterface::new(),
            api,
        }
    }

    /// `global_init` (inspector_manager.cc:94-98) — `if ( api->pinit ) api->pinit();`
    pub fn global_init(&mut self) {
        if !self.api.is_null() && unsafe { (*self.api).pinit } {
            // ground: api->pinit() — presence bool stands in for the call
        }
    }

    /// `global_term` (inspector_manager.cc:100-104) — `if ( api->pterm ) api->pterm();`
    pub fn global_term(&mut self) {
        if !self.api.is_null() && unsafe { (*self.api).pterm } {
            // ground: api->pterm()
        }
    }

    /// `thread_init` (inspector_manager.cc:106-110) — `if ( api->tinit ) api->tinit();`
    pub fn thread_init(&mut self) {
        if !self.api.is_null() && unsafe { (*self.api).tinit } {
            // ground: api->tinit()
        }
    }

    /// `thread_term` (inspector_manager.cc:112-116) — `if ( api->tterm ) api->tterm();`
    pub fn thread_term(&mut self) {
        if !self.api.is_null() && unsafe { (*self.api).tterm } {
            // ground: api->tterm()
        }
    }
}

/// `InspectorManager` (inspector_manager.h:45-137).
/// Factory for Inspectors. Also provides packet evaluation.
pub struct InspectorManager {
    // Stub: C integration point.
}

impl InspectorManager {
    pub fn new() -> Self {
        Self {}
    }

    /// `get_interface` (inspector_manager.h:48).
    /// Ground: inspector_manager.cc:1114-1117 — UNCONDITIONAL:
    ///
    /// ```text
    /// PlugInterface* InspectorManager::get_interface(const InspectApi* api)
    /// {
    ///     return new PlugInspect(api);
    /// }
    /// ```
    ///
    /// U52: boxes a real `PlugInspect` wrapper unconditionally (the null guard
    /// the old stub carried is removed — the ground has none). The api seat is
    /// typed `*const InspectApiRecord` with the arm's cast at the boundary.
    pub fn get_interface(api: *const c_void) -> *mut c_void {
        Box::into_raw(Box::new(PlugInspect::new(api as *const InspectApiRecord))) as *mut c_void
    }

    /// `new_map` (inspector_manager.h:50).
    pub fn new_map() {
        // Stub: C integration point.
    }

    /// `abort_map` (inspector_manager.h:51).
    pub fn abort_map() {
        // Stub: C integration point.
    }

    /// `update_map` (inspector_manager.h:52).
    pub fn update_map() {
        // Stub: C integration point.
    }

    /// `revert_map` (inspector_manager.h:53).
    pub fn revert_map() {
        // Stub: C integration point.
    }

    /// `restore_map` (inspector_manager.h:54).
    pub fn restore_map() {
        // Stub: C integration point.
    }

    /// `prepare_map` (inspector_manager.h:55).
    pub fn prepare_map() {
        // Stub: C integration point.
    }

    /// `reconcile_map` (inspector_manager.h:56).
    pub fn reconcile_map(_config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `get_map` (inspector_manager.h:58).
    pub fn get_map() -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `set_map` (inspector_manager.h:59).
    pub fn set_map(_map: *mut c_void) {
        // Stub: C integration point.
    }

    /// `tear_down` (inspector_manager.h:61).
    pub fn tear_down(_config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `cleanup` (inspector_manager.h:62).
    pub fn cleanup() {
        // Stub: C integration point.
    }

    /// `load_buffer_map` (inspector_manager.h:64).
    pub fn load_buffer_map() {
        // Stub: C integration point.
    }

    /// `dump_buffers` (inspector_manager.h:65).
    pub fn dump_buffers() {
        // Stub: C integration point.
    }

    /// `release_plugins` (inspector_manager.h:68).
    /// Ground: inspector_manager.cc:1149-1153.
    /// Release all inspector plugins.
    pub fn release_plugins() {
        // Ground: PluginManager::release_plugins();
        crate::managers::plugin_manager::PluginManager::release_plugins();
    }

    /// `get_apis` (inspector_manager.h:72).
    pub fn get_apis() -> Vec<*const c_void> {
        // Stub: C integration point.
        Vec::new()
    }

    /// `get_inspector_type` (inspector_manager.h:73).
    pub fn get_inspector_type(_name: *const i8) -> *const i8 {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `create_traffic_group` (inspector_manager.h:75).
    pub fn create_traffic_group() -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `delete_group` (traffic) (inspector_manager.h:76).
    pub fn delete_group_traffic(_group: *mut c_void) {
        // Stub: C integration point.
    }

    /// `create_service_group` (inspector_manager.h:78).
    pub fn create_service_group() -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `delete_group` (service) (inspector_manager.h:79).
    pub fn delete_group_service(_group: *mut c_void) {
        // Stub: C integration point.
    }

    /// `create_global_group` (inspector_manager.h:81).
    pub fn create_global_group() -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `delete_group` (global) (inspector_manager.h:82).
    pub fn delete_group_global(_group: *mut c_void) {
        // Stub: C integration point.
    }

    /// `get_session` (inspector_manager.h:84).
    pub fn get_session(_name: *const i8, _proto: u16) -> Option<unsafe extern "C" fn(*mut c_void, *mut c_void)> {
        // Stub: C integration point.
        None
    }

    /// `configure` (inspector_manager.h:86).
    pub fn configure(_config: *mut c_void) -> bool {
        // Stub: C integration point.
        true
    }

    /// `prepare_inspectors` (inspector_manager.h:87).
    pub fn prepare_inspectors(_config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `print_config` (inspector_manager.h:88).
    pub fn print_config(_config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `thread_init` (inspector_manager.h:90).
    pub fn thread_init() {
        // Stub: C integration point.
    }

    /// `thread_term` (inspector_manager.h:91).
    pub fn thread_term() {
        // Stub: C integration point.
    }

    /// `thread_term_removed` (inspector_manager.h:92).
    pub fn thread_term_removed() {
        // Stub: C integration point.
    }

    /// `thread_drain_pending_tterm` (inspector_manager.h:93) — FOUND-0 LEFT-OPEN:
    /// the REAL drain body NEVER lands (sfd twin pin: zero def sites in src/).
    /// The face is documented here but deliberately NOT defined.

    /// `thread_drain_pending_tterm_if_pending` (inspector_manager.h:94).
    pub fn thread_drain_pending_tterm_if_pending(_inspector: *const c_void) {
        // Stub: C integration point.
    }

    /// `is_pending_tterm` (inspector_manager.h:95).
    pub fn is_pending_tterm(_inspector: *const c_void) -> bool {
        // Stub: C integration point.
        false
    }

    /// `thread_reinit` (inspector_manager.h:96).
    pub fn thread_reinit(_config: *const c_void) {
        // Stub: C integration point.
    }

    /// `execute` (inspector_manager.h:98).
    pub fn execute(_packet: *mut c_void) {
        // Stub: C integration point.
    }

    /// `probe` (inspector_manager.h:99).
    pub fn probe(_packet: *mut c_void) {
        // Stub: C integration point.
    }

    /// `probe_first` (inspector_manager.h:100).
    pub fn probe_first(_packet: *mut c_void) {
        // Stub: C integration point.
    }

    /// `clear` (inspector_manager.h:102).
    pub fn clear(_packet: *mut c_void) {
        // Stub: C integration point.
    }

    /// `empty_trash` (inspector_manager.h:103).
    pub fn empty_trash() {
        // Stub: C integration point.
    }

    /// `get_binder` (inspector_manager.h:109).
    pub fn get_binder() -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `acquire_file_inspector` (inspector_manager.h:111).
    pub fn acquire_file_inspector() -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_file_inspector` (inspector_manager.h:112).
    pub fn get_file_inspector(_config: *const c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_service_inspector` (by protocol id) (inspector_manager.h:114).
    pub fn get_service_inspector_by_protocol(_proto_id: u32) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_service_inspector` (by name) (inspector_manager.h:115).
    pub fn get_service_inspector_by_name(_name: *const i8) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_inspector` (inspector_manager.h:118).
    pub fn get_inspector(_key: *const i8, _usage: u32) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_new_inspector` (inspector_manager.h:121).
    pub fn get_new_inspector(_key: *const i8) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_old_inspector` (inspector_manager.h:124).
    pub fn get_old_inspector(_key: *const i8, _usage: u32) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `release` (inspector_manager.h:126).
    pub fn release(_inspector: *mut c_void) {
        // Stub: C integration point.
    }
}

// ============================================================================
// InspectorVector indirection types — inspector_manager.cc :130-207 + :365-491.
//
// THE PORTABLE CORE (this block): the key/index/comparator types and the
// vector's add / fill_map / get_pin / get_inspector faces.
//
// CITE-ONLY (unlanded machinery):
// - InspectorKey(const char*, Module::Usage) (cc:159, ctor :170-187) — the
//   CONTEXT/INSPECT arms read the get_network_policy()/get_inspection_policy()
//   globals, which are NOT ported (file_flows.rs:1495 records the same
//   pinned-absent posture). Only the explicit-id ctor lands.
// - thread_init / pending_tterm flush (cc:386+) — reload-survivor +
//   SnortConfig policy_map machinery unported (DEV-028 seam).
//
// POINTER FOLDING (per this file's KD doc-block): NetworkPolicy*,
// InspectionPolicy*, Inspector* ride as raw pointers — the Rust faces carry
// NO policy bodies, matching the ground struct shapes without re-authoring.
// ============================================================================

/// cc:134 `using InspectorIndex = unsigned;`
pub type InspectorIndex = u32;

/// cc:136-150 `struct InspectorData` — one registered inspector slot.
/// Ctor cc:138-139: `np(n), ip(i), name(s), pin(h = nullptr)`.
pub struct InspectorData {
    /// cc:143 `NetworkPolicy* np;`
    pub np: *const c_void,
    /// cc:144 `InspectionPolicy* ip;`
    pub ip: *const c_void,
    /// cc:146 `std::string name;`
    pub name: String,
    /// cc:147 `Inspector* pin;` (ctor default nullptr, cc:138)
    pub pin: *mut c_void,
    /// cc:149 NSDMI `= true`
    pub needs_tinit: bool,
    /// cc:150 NSDMI `= false`
    pub needs_tterm: bool,
    /// cc:151 NSDMI `= false`
    pub was_configured: bool,
}

impl InspectorData {
    /// cc:138-139 — the ground ctor face (pin defaults null).
    pub fn new(np: *const c_void, ip: *const c_void, name: &str) -> Self {
        Self {
            np,
            ip,
            name: name.to_string(),
            pin: std::ptr::null_mut(),
            needs_tinit: true, // cc:149 NSDMI
            needs_tterm: false, // cc:150 NSDMI
            was_configured: false, // cc:151 NSDMI
        }
    }

    /// cc:138-139 — the ground ctor face with an explicit pin.
    pub fn with_pin(np: *const c_void, ip: *const c_void, name: &str, pin: *mut c_void) -> Self {
        let mut d = Self::new(np, ip, name);
        d.pin = pin;
        d
    }
}

/// cc:152-160 `struct InspectorKey` — the map key.
///
/// DEVIATION: only the explicit-id ctor (cc:189-194) lands; the usage ctor
/// (cc:159, body :170-187) is CITE-ONLY because its CONTEXT/INSPECT arms
/// read unported policy globals.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct InspectorKey {
    /// cc:153 `string name;`
    pub name: String,
    /// cc:154 NSDMI `= 0`
    pub np_id: u64,
    /// cc:155 NSDMI `= 0`
    pub ip_id: u64,
}

impl InspectorKey {
    /// cc:163-167 `InspectorKey(const InspectorData& insd)` — np_id/ip_id
    /// from the policy user_policy_id faces, 0 when the policy ptr is null.
    pub fn from_data(insd: &InspectorData) -> Self {
        let np_id = if insd.np.is_null() {
            0
        } else {
            // cc:166 `insd.np ? insd.np->user_policy_id : 0`
            unsafe { (*(insd.np as *const crate::main::policy::NetworkPolicy)).user_policy_id }
        };
        let ip_id = if insd.ip.is_null() {
            0
        } else {
            // cc:166 `insd.ip ? insd.ip->user_policy_id : 0`
            unsafe { (*(insd.ip as *const crate::main::policy::InspectionPolicy)).user_policy_id }
        };
        Self {
            name: insd.name.clone(),
            np_id,
            ip_id,
        }
    }

    /// cc:189-194 `InspectorKey(const char* s, uint64_t npid, uint64_t ipid)`.
    pub fn new(name: &str, np_id: u64, ip_id: u64) -> Self {
        Self {
            name: name.to_string(),
            np_id,
            ip_id,
        }
    }
}

/// cc:196-207 `struct IdComp` — the map ordering: np_id, then ip_id, then
/// name. Landed as `Ord` on InspectorKey (the BTreeMap comparator face).
impl Ord for InspectorKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // cc:199-205: np_id first, ip_id second, name last.
        self.np_id
            .cmp(&other.np_id)
            .then(self.ip_id.cmp(&other.ip_id))
            .then(self.name.cmp(&other.name))
    }
}

impl PartialOrd for InspectorKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// cc:365-492 `struct InspectorVector` — the inspector registry.
///
/// DEVIATION: the ground carries `std::vector<InspectorData> iv` +
/// `std::map<InspectorKey, InspectorIndex, IdComp> im`; the Rust face uses
/// `Vec` + `BTreeMap` with the IdComp ordering folded into InspectorKey's
/// Ord. The thread-lifecycle methods (thread_init etc.) are CITE-ONLY.
pub struct InspectorVector {
    /// cc:367 `std::vector<InspectorData> iv;`
    pub iv: Vec<InspectorData>,
    /// cc:368 `std::map<InspectorKey, InspectorIndex, IdComp> im;`
    pub im: std::collections::BTreeMap<InspectorKey, InspectorIndex>,
}

impl InspectorVector {
    pub fn new() -> Self {
        Self {
            iv: Vec::new(),
            im: std::collections::BTreeMap::new(),
        }
    }

    /// cc:370-374 `InspectorIndex add(NetworkPolicy*, InspectionPolicy*,
    /// const char*, Inspector* h)` — append + return the new index.
    pub fn add(
        &mut self,
        np: *const c_void,
        ip: *const c_void,
        name: &str,
        pin: *mut c_void,
    ) -> InspectorIndex {
        self.iv.push(InspectorData::with_pin(np, ip, name, pin));
        (self.iv.len() - 1) as InspectorIndex // cc:373 `iv.size() - 1`
    }

    /// cc:376-384 `fill_map()` — rebuild im from iv. Ground computes the
    /// index by pointer arithmetic (`&insd - &iv[0]`); the Rust face uses
    /// enumerate (same index identity).
    pub fn fill_map(&mut self) {
        self.im.clear();
        for (iid, insd) in self.iv.iter().enumerate() {
            let ink = InspectorKey::from_data(insd);
            self.im.insert(ink, iid as InspectorIndex);
        }
    }

    /// cc:480-485 `Inspector* get_pin(InspectorIndex iid)` — the ground
    /// asserts iid < iv.size() AND iv[iid].pin non-null; the Rust face
    /// keeps both assert faces.
    pub fn get_pin(&self, iid: InspectorIndex) -> *mut c_void {
        assert!((iid as usize) < self.iv.len(), "get_pin: iid out of range (cc:482)");
        let pin = self.iv[iid as usize].pin; // raw-pointer field COPY — no deref, no unsafe
        assert!(!pin.is_null(), "get_pin: null pin (cc:483)");
        pin
    }

    /// cc:487-491 `Inspector* get_inspector(const InspectorKey&)` — map
    /// lookup; miss returns null (no assert on the miss path).
    pub fn get_inspector(&self, ink: &InspectorKey) -> *mut c_void {
        match self.im.get(ink) {
            Some(&iid) => self.get_pin(iid),
            None => std::ptr::null_mut(),
        }
    }
}

impl Default for InspectorVector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cc:370-374 add() appends and returns size()-1.
    #[test]
    fn add_returns_appended_index() {
        let mut v = InspectorVector::new();
        let i0 = v.add(std::ptr::null(), std::ptr::null(), "http_inspect", std::ptr::null_mut());
        let i1 = v.add(std::ptr::null(), std::ptr::null(), "ssh_inspect", std::ptr::null_mut());
        assert_eq!(i0, 0);
        assert_eq!(i1, 1);
        assert_eq!(v.iv.len(), 2);
    }

    /// cc:376-384 fill_map() + cc:487-491 get_inspector() round-trip:
    /// a filled key finds its pin; an unknown key misses null.
    #[test]
    fn fill_map_then_get_inspector() {
        let mut v = InspectorVector::new();
        let pin = 0xDEADu32 as *mut c_void; // opaque sentinel, never deref'd
        v.add(std::ptr::null(), std::ptr::null(), "dnp3_inspect", pin);
        v.fill_map();

        let ink = InspectorKey::new("dnp3_inspect", 0, 0);
        assert_eq!(v.get_inspector(&ink), pin);

        let miss = InspectorKey::new("nope", 0, 0);
        assert!(v.get_inspector(&miss).is_null());
    }

    /// cc:163-167 from_data(): null policy ptrs -> ids 0; non-null -> the
    /// policy's user_policy_id.
    #[test]
    fn key_from_data_reads_policy_ids() {
        use crate::main::policy::{InspectionPolicy, NetworkPolicy};

        let mut np = NetworkPolicy::new(0, 0); // PolicyId = u32 (policy.rs:65)
        np.user_policy_id = 7;
        let mut ip = InspectionPolicy::new(0);
        ip.user_policy_id = 9;

        let d = InspectorData::new(&np as *const _ as *const c_void, std::ptr::null(), "x");
        let k = InspectorKey::from_data(&d);
        assert_eq!(k.np_id, 7); // cc:166 np arm
        assert_eq!(k.ip_id, 0); // cc:166 null-ip arm

        let d2 = InspectorData::new(std::ptr::null(), &ip as *const _ as *const c_void, "y");
        let k2 = InspectorKey::from_data(&d2);
        assert_eq!(k2.np_id, 0);
        assert_eq!(k2.ip_id, 9);
    }

    /// cc:196-207 IdComp ordering: np_id dominates, then ip_id, then name.
    #[test]
    fn id_ordering_np_then_ip_then_name() {
        let a = InspectorKey::new("a", 1, 0);
        let b = InspectorKey::new("b", 0, 0);
        assert!(b < a, "np_id dominates (cc:199-200)");

        let c = InspectorKey::new("c", 1, 2);
        let d = InspectorKey::new("d", 1, 1);
        assert!(d < c, "ip_id second (cc:202-203)");

        let e = InspectorKey::new("alpha", 1, 1);
        let f = InspectorKey::new("beta", 1, 1);
        assert!(e < f, "name last (cc:205)");
    }

    /// cc:149-151 NSDMI defaults: needs_tinit true, the rest false.
    #[test]
    fn data_nsdmi_defaults() {
        let d = InspectorData::new(std::ptr::null(), std::ptr::null(), "z");
        assert!(d.needs_tinit);
        assert!(!d.needs_tterm);
        assert!(!d.was_configured);
        assert!(d.pin.is_null()); // cc:138 default nullptr
    }
}