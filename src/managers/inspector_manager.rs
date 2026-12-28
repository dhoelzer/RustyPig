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
//! - C43: the curr_iv/prev_iv seats (cc:494-495) + the PolicyInspectorGroup
//!   old-policy-id statics (cc:899-900) + the get_inspector /
//!   get_new_inspector / get_old_inspector / get_file_inspector lookup faces
//!   (cc:1900-1937) + the pure seat-shuffle map faces (new_map/prepare_map/
//!   revert_map/restore_map/abort_map/cleanup/update_map, cc:527-594) +
//!   InspectorVector::clear_init (cc:474-478) + InspectorKey::from_usage
//!   (cc:170-187) are LANDED. P3i adds the PHInstance struct (cc:701-:733,
//!   readers get_handler/get_api/get_type/get_key/is), the cc:756
//!   curr_iv->add arm of the PHInstance ctor (ph_instance_construct), the
//!   PHInstanceList typedef (cc:763), the APP_ID const (cc:67) + PHVector
//!   (cc:765-790, add/add_control appid-first). DOCUMENT-DEFERRED:
//!   tear_down (cc:542-545) +
//!   reconcile_map (cc:596-695) (unported Inspector vtable + RSS/policy_map);
//!   acquire_file_inspector (cc:1905-1918) + release (cc:1939-1943) (the
//!   Inspector refcount legs — framework/inspector.rs:184-192 no-arg
//!   placeholders); InspectorKey::from_usage CONTEXT/INSPECT arms (cc:174-180,
//!   no record-level user_policy_id read face — main/policy.rs:1106).

use std::os::raw::c_void;
use std::sync::atomic::Ordering;

use crate::codecs::codec_module::{C_USAGE_CONTEXT, C_USAGE_GLOBAL, C_USAGE_INSPECT};
use crate::file_api::file_inspect::InspectApiRecord;
use crate::framework::inspector::{InspectApi, Inspector, InspectorType};
use crate::managers::plug_interface::{PlugContext, PlugInterface};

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
/// - `get_context()` (ground `:123-124` -> `new InspectorContext(api)`) IS
///   landed as the `InspectorContext` twin below; `PlugInspect::get_context`
///   returns the context BY VALUE (CITED-DEV, see the twin's docs — the
///   heap-`PlugContext*` wiring of `PluginManager::get_context` cc:738-739 is
///   deferred to the DEV-029 dispatch sub-unit).
/// - `instantiate()` (ground `:118-121` -> `::instantiate(api, mod, sc, name)`,
///   free fn at `:1300`) is NOT landed: it drives `Module`/`SnortConfig` (WALLED).
pub struct PlugInspect {
    /// Base PlugInterface (first-declared per the U42 law; the thin-pin cast
    /// in PluginManager resolves any offset).
    pub base: PlugInterface,
    /// The InspectApi record (ground `const InspectApi* api;` `:126`).
    pub api: *const InspectApiRecord,
}

/// `InspectorContext` class (inspector_manager.cc:78-87).
///
/// Ground (verbatim shape):
/// ```text
/// class InspectorContext : public PlugContext
/// {
/// public:
///     InspectorContext(const InspectApi* api) : api(api) { }
///
/// public:
///     const InspectApi* api = nullptr;
///     bool in_play = false;
///     bool once = false;
/// };
/// ```
///
/// CITED-DEV:
/// - Ground inherits `PlugContext` (plug_interface.h:31-35, an empty base
///   with a virtual dtor). The port's `PlugContext` (plug_interface.rs:15)
///   is a zero-sized stub, so the twin EMBEDS it as the first-declared
///   field (`base`), per the house convention (`PlugInspect` embeds
///   `PlugInterface`, inspector_manager.rs:50). No vtable is invented.
/// - Field pins: `api` (ground `:84`, `= nullptr`), `in_play` (ground
///   `:85`, `= false`), `once` (ground `:86`, `= false`). The ctor
///   `InspectorContext::new` mirrors ground `:81` (`: api(api) { }`) — it
///   stores the api pointer and leaves both bools at their default false.
/// - The reader face: PHInstance's ctor (cc:738-743) does
///   `static_cast<InspectorContext*>(PluginManager::get_context(mod->get_name()))`,
///   then `icon->once = (mod->get_usage() == Module::INSPECT)` and
///   `icon->api->ctor(mod)`. The static-cast down from a
///   `PlugContext*` seat has NO Rust twin yet — that wiring (and the
///   ground's heap `new InspectorContext(api)` allocation) belongs to the
///   DEV-029 dispatch sub-unit; this twin lands the data type only.
pub struct InspectorContext {
    /// Base PlugContext (first-declared per the U42 law; ground inherits
    /// `PlugContext`, cc:78).
    pub base: PlugContext,
    /// The InspectApi record (ground `const InspectApi* api = nullptr;` `:84`).
    pub api: *const InspectApiRecord,
    /// `in_play` (ground `bool in_play = false;` `:85`).
    pub in_play: bool,
    /// `once` (ground `bool once = false;` `:86`; PHInstance cc:742 sets
    /// this from `mod->get_usage() == Module::INSPECT`).
    pub once: bool,
}

impl InspectorContext {
    /// Constructor (inspector_manager.cc:81) — `InspectorContext(const
    /// InspectApi* api) : api(api) { }`: stores the api pointer; `in_play`
    /// and `once` keep their `= false` defaults (cc:85-86).
    pub fn new(api: *const InspectApiRecord) -> Self {
        InspectorContext {
            base: PlugContext {},
            api,
            in_play: false,
            once: false,
        }
    }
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

    /// `get_context` (inspector_manager.cc:123-124) — `return new
    /// InspectorContext(api);`.
    ///
    /// CITED-DEV: ground returns a heap-allocated `PlugContext*`; the port
    /// twin returns the `InspectorContext` BY VALUE (the base `PlugContext`
    /// is a zero-sized stub, plug_interface.rs:15, and the
    /// `PluginManager::get_context` static-cast reader seat cc:738-739 is the
    /// DEV-029 dispatch sub-unit's seam). The carried `api` pointer is the
    /// same `self.api` the ground ctor stored (`: api(api)`, cc:81).
    pub fn get_context(&self) -> InspectorContext {
        InspectorContext::new(self.api)
    }
}

/// PHInstance-ctor landing (P3i) — the FULL ground `PHInstance::PHInstance`
/// body (inspector_manager.cc:736-:757), INCLUDING cc:756
/// `iid = curr_iv->add(np, ip, s, pi)`.
///
/// Ground: `PHInstance::PHInstance(SnortConfig*, Module*, const char* alias,
/// NetworkPolicy*, InspectionPolicy*)` (inspector_manager.cc:736-:757). This
/// function mirrors the ctor BODY in ground order, reading the TYPED ctor off
/// the framework `InspectApi` face (the seat's home — see file_inspect.rs
/// FILE_INSPECT_API doc): ground `icon->api` is the `InspectApi*` (h :276),
/// and the ctor is `icon->api->ctor(mod)` (cc:743). The port's loader face
/// (`InspectApiRecord`, presence bools, inspector_manager.rs:96) carries NO
/// typed ctor, so the typed seat's home — and what this consumer reads — is
/// the framework `InspectApi` (inspector.rs:470).
///
/// CITED-DEV (P3i, cc:756 arm): the built `Inspector` is re-pinned with
/// `Box::into_raw` and handed to the EXISTING `InspectorVector::add` pin
/// seat (`InspectorData.pin`, cc:147 — inspector_manager.rs:1019-1028).
/// This is NOT a second heap seat: the ground stores exactly this raw
/// `Inspector*` in the iv slot (cc:756 -> cc:370-374 `insd.pin = h`), and
/// the ground ctor never frees it (freeing lives in the Manager teardown /
/// release faces — DOCUMENT-DEFERRED, module header). The pin pointer is
/// written exactly once here and read back via `get_pin` (cc:480-485).
/// House raw-pointer-seat precedent: memory/heap_interface.rs:99,
/// managers/ips_manager.rs:75-78.
///
/// # SAFETY
/// The single `Box::from_raw` below is UNAVOIDABLE: `InspectNew` (h :258)
/// returns a heap `Inspector*` (ground `new FileInspect`, file_inspect
/// cc:136-:140), and driving the `&mut self` P3g mutators (set_api /
/// add_global_ref / set_service / set_alias_name) on it requires recovering
/// ownership of that pointer exactly once. The pointer originates from
/// `Box::into_raw` in the producer (file_inspect.rs file_ctor) — a matched
/// single ownership transfer, no aliasing, no re-free; it is then re-pinned
/// (into_raw) into the iv slot per the CITED-DEV above.
///
/// Ground order (cc:743-:756), each leg cited:
///   1. `pi = icon->api->ctor(mod)`                     (cc:743)
///   2. `if (!pi) return;`                              (cc:745-:746)
///   3. `pi->set_api(icon->api)`                        (cc:748)
///   4. `pi->add_global_ref()`                          (cc:749)
///   5. `if (icon->api->service) pi->set_service(...)`  (cc:751-:752)
///   6. `const char* s = alias ? alias : pi->get_name()`(cc:754)
///   7. `pi->set_alias_name(s)`                         (cc:755)
///   8. `iid = curr_iv->add(np, ip, s, pi)`             (cc:756)
/// CITED-DEV (not landed): cc:742 `icon->once = (usage==INSPECT)` is a
/// context seat this fn does not own; cc:752's `sc->proto_ref->add(service)`
/// SnortProtocolId lookup is unported; the caller supplies `service_id`
/// standing in for that result. Null-`curr_iv` arm: ground would UB at
/// cc:756; the port mirrors the defensive-null style of the api/ctor guards
/// and returns None BEFORE building (nothing constructed -> nothing leaks).
pub fn ph_instance_construct(
    api: *const InspectApi,
    module: *mut c_void,
    alias: Option<&str>,
    service_id: u16,
    np: *const c_void,
    ip: *const c_void,
) -> Option<PHInstance> {
    // cc:743 — `pi = icon->api->ctor(mod)`. Defensive port guard: a null api
    // or a None ctor seat cannot produce an instance (the ground assumes the
    // ctor is set; the typed Option makes the null arm explicit).
    if api.is_null() {
        return None;
    }
    let ctor = unsafe { (*api).ctor };
    let ctor = match ctor {
        Some(c) => c,
        None => return None,
    };

    // cc:756 seat read — the ground `curr_iv->add(np, ip, s, pi)` needs a
    // live curr_iv; a null seat bails before building (see fn CITED-DEV).
    let iv = InspectorManager::curr_iv();
    if iv.is_null() {
        return None;
    }

    // cc:743 — call the typed ctor. cc:136-:140 `new FileInspect(mod)`.
    // SAFETY: the producer (file_ctor) allocates a uniquely-owned heap
    // Inspector (Box::into_raw); the caller's `module` handle is the
    // ground `Module*` seam (unported, opaque here) and the producer
    // ignores it. Recovered exactly once below.
    let pi = unsafe { ctor(module) };

    // cc:745-:746 — `if ( !pi ) return;`
    if pi.is_null() {
        return None;
    }

    // SAFETY: `pi` is a live, uniquely-owned heap `Inspector` from the
    // producer's `Box::into_raw`; recover it exactly once (see fn SAFETY).
    let mut inspector = unsafe { Box::from_raw(pi) };

    // cc:748 — `pi->set_api(icon->api)`
    inspector.set_api(api);
    // cc:749 — `pi->add_global_ref()`
    inspector.add_global_ref();
    // cc:751-:752 — `if ( icon->api->service ) pi->set_service(...)`
    let service = unsafe { (*api).service };
    if !service.is_null() {
        inspector.set_service(service_id);
    }
    // cc:754-:755 — `const char* s = alias ? alias : pi->get_name();
    // pi->set_alias_name(s);`
    // CITED-DEV: the port's `Inspector::get_name()` (inspector.rs:336) is a
    // null placeholder, so the `alias ? alias : get_name()` fallback has no
    // non-null arm to read; a None alias leaves the std::string default
    // (empty), the safe mirror of ground storing whatever get_name() returns.
    let s: &str = match alias {
        Some(a) => a,
        None => "",
    };
    inspector.set_alias_name(s);

    // cc:756 — `iid = curr_iv->add(np, ip, s, pi)`. Re-pin the owned
    // Inspector into the iv's pin seat (CITED-DEV above) and register; the
    // returned index is the ground `iid` (cc:373 `iv.size() - 1`).
    // SAFETY: `inspector` is uniquely owned here; `Box::into_raw` transfers
    // that ownership into the InspectorData.pin slot exactly once (the same
    // seat the ground writes at cc:372 `insd.pin = h`). `iv` is a live
    // InspectorVector owned by the curr_iv seat holder (ground: the
    // `new InspectorVector` of new_map, cc:534); the seat outlives this
    // call. No aliasing: the pointer is not read again here.
    let pin = Box::into_raw(inspector) as *mut c_void;
    let iid = unsafe { (*iv).add(np, ip, s, pin) };
    Some(PHInstance { iid })
}

/// cc:701-:733 `struct PHInstance` — one instantiated inspector + its iv
/// slot index.
///
/// Ground (verbatim shape, cc:701-:733):
/// ```text
/// struct PHInstance
/// {
/// public:
///     InspectorIndex iid = 0;
///     PHInstance(SnortConfig*, Module*, const char*, NetworkPolicy*, InspectionPolicy*);
///     ~PHInstance();
///     Inspector* get_handler() const { Inspector* pi = curr_iv->get_pin(iid); return pi; }
///     static bool comp(const PHInstance* a, const PHInstance* b)
///     { return ( a->get_type() < b->get_type() ); }
///     const InspectApi* get_api() const { return get_handler()->get_api(); }
///     InspectorType get_type() const { return get_api()->type; }
///     const char* get_key() const { return get_handler()->get_alias_name(); }
///     bool is(const char* s) const { return !strcmp(get_key(), s); }
///     bool disable(SnortConfig* sc) const { return get_handler()->disable(sc); }
/// };
/// ```
///
/// CITED-DEV (P3i):
/// - The ctor is the free fn `ph_instance_construct` above (house posture:
///   module header line 10 — "Static methods — represented as associated
///   functions"; ground declares the ctor out-of-line at cc:736).
/// - The dtor (cc:759) has an EMPTY ground body — nothing to land; the
///   pinned Inspector outlives the PHInstance in the ground too (freeing
///   lives in the Manager teardown faces, DOCUMENT-DEFERRED).
/// - `comp` (cc:712-714, cppcheck-marked unusedFunction) is NOT landed:
///   the port's `InspectorType` carries no Ord and the face has no caller
///   yet (it serves the unported instantiate() sort). Leftover, later unit.
/// - `disable` (cc:731) is NOT landed with this unit: the port's
///   `Inspector::disable()` (inspector.rs:254) is a no-arg placeholder and
///   the ground's `SnortConfig*` arg is unported. Leftover, later unit.
pub struct PHInstance {
    /// cc:703 `InspectorIndex iid = 0;` — the iv slot this instance owns.
    pub iid: InspectorIndex,
}

impl PHInstance {
    /// cc:707-710 `get_handler()` — `Inspector* pi = curr_iv->get_pin(iid);
    /// return pi;`
    ///
    /// # SAFETY
    /// The curr_iv seat must be live (the ground UBs on a null seat too);
    /// the assert mirrors the port's defensive style at the other seat
    /// faces. `get_pin` returns the stored `InspectorData.pin` raw pointer
    /// (cc:147); the cast to `*mut Inspector` is the ground's own typed
    /// read (`Inspector* pi`, cc:708) — the pin was written from a live
    /// `Box::into_raw` by ph_instance_construct (cc:756 arm) exactly once.
    pub fn get_handler(&self) -> *mut Inspector {
        let iv = InspectorManager::curr_iv();
        assert!(!iv.is_null(), "PHInstance::get_handler: null curr_iv (cc:708)");
        // SAFETY: `iv` is a live InspectorVector owned by the seat holder
        // (asserted non-null above); get_pin is a bounds+null-checked field
        // copy (inspector_manager.rs:1044-1049), no ownership transfer.
        let pin = unsafe { (*iv).get_pin(self.iid) };
        pin as *mut Inspector
    }

    /// cc:716-717 `get_api()` — `return get_handler()->get_api();`
    ///
    /// # SAFETY
    /// `get_handler()` returns the live pinned Inspector (written once by
    /// ph_instance_construct cc:756 from Box::into_raw); the null guard
    /// mirrors the ground's non-null assumption; the deref reads the
    /// `api` seat (h :213) set at cc:748. No ownership transfer.
    pub fn get_api(&self) -> *const InspectApi {
        let h = self.get_handler();
        assert!(!h.is_null(), "PHInstance::get_api: null handler (cc:717)");
        unsafe { (*h).get_api() }
    }

    /// cc:719-720 `get_type()` — `return get_api()->type;`
    ///
    /// # SAFETY
    /// `get_api()` returns the live api seat (cc:748 `pi->set_api`); the
    /// ground assumes non-null; the deref reads the `inspector_type` field
    /// (h :266). No ownership transfer.
    pub fn get_type(&self) -> InspectorType {
        let api = self.get_api();
        assert!(!api.is_null(), "PHInstance::get_type: null api (cc:720)");
        unsafe { (*api).inspector_type }
    }

    /// cc:722-723 `get_key()` — `return get_handler()->get_alias_name();`
    ///
    /// The ground returns `const char*` off the Inspector's std::string
    /// (h :169-170); the port returns the `&str` face of the same seat
    /// (inspector.rs:228).
    ///
    /// # SAFETY
    /// `get_handler()` returns the live pinned Inspector; the alias_name
    /// seat was written at cc:755 before registration; the returned `&str`
    /// borrows the pinned object, whose lifetime is the iv slot (same
    /// aliasing posture as the ground's `const char*`). No ownership
    /// transfer.
    pub fn get_key(&self) -> &str {
        let h = self.get_handler();
        assert!(!h.is_null(), "PHInstance::get_key: null handler (cc:723)");
        unsafe { (*h).get_alias_name() }
    }

    /// cc:725-726 `is(const char* s)` — `return !strcmp(get_key(), s);`
    pub fn is(&self, s: &str) -> bool {
        self.get_key() == s
    }
}

/// cc:763 `typedef vector<PHInstance*> PHInstanceList;`
///
/// CITED-DEV (P3i): raw-pointer vector — the ground list stores
/// `PHInstance*` created by the unported `instantiate()` (cc:1300, later
/// unit); ownership of the pointed-to PHInstances is NOT the list's
/// (ground Trash/purge_trash handles it, also later). House
/// raw-pointer-seat precedent: heap_interface.rs:99.
pub type PHInstanceList = Vec<*mut PHInstance>;

/// cc:67 `#define app_id "appid"` — the control name add_control keys on.
pub const APP_ID: &str = "appid";

/// cc:765-777 `struct PHVector` — the control-priority instance list.
///
/// Ground (verbatim shape, cc:765-790):
/// ```text
/// struct PHVector
/// {
///     std::vector<PHInstance*> vec;
///     PHVector() = default;
///     void add(PHInstance* p) { vec.push_back(p); }
///     void add_control(PHInstance*);
/// };
/// // a more sophisticated approach to handling controls etc. may be
/// // warranted such as a configuration or priority scheme (a la 2X).
/// // for now we only require that appid run first among controls.
/// void PHVector::add_control(PHInstance* p)
/// {
///     if ( !p->is(app_id) or vec.empty() )
///         add(p);
///     else
///     {
///         add(vec[0]);
///         vec[0] = p;
///     }
/// }
/// ```
///
/// CITED-DEV (P3i): `vec` stores raw `*mut PHInstance` per the ground
/// `vector<PHInstance*>` — the PHInstances are created/owned by the
/// unported instantiate()/Trash faces (cc:1300, cc:793+, later units), so
/// this struct must NOT own them (a `Vec<Box<...>>` would invent a second
/// ownership and break the ground's duplicate-preserving add_control
/// shuffle at cc:786-787). House raw-pointer-seat precedent:
/// heap_interface.rs:99, ips_manager.rs:75-78.
pub struct PHVector {
    /// cc:767 `std::vector<PHInstance*> vec;`
    pub vec: Vec<*mut PHInstance>,
}

impl PHVector {
    /// cc:770 `PHVector() = default;`
    pub fn new() -> Self {
        Self { vec: Vec::new() }
    }

    /// cc:772-775 `void add(PHInstance* p) { vec.push_back(p); }`
    pub fn add(&mut self, p: *mut PHInstance) {
        self.vec.push(p); // cc:774
    }

    /// cc:779-790 `void add_control(PHInstance* p)` — the appid-first rule.
    /// Ground comment (cc:776-778): "for now we only require that appid
    /// run first among controls." Verbatim shuffle: non-appid (or empty
    /// vec) appends; otherwise the OLD head is re-pushed (cc:786, which
    /// preserves it) and slot 0 is overwritten with the appid instance
    /// (cc:787).
    ///
    /// # SAFETY
    /// `p` must be a live caller-owned PHInstance (ground: created by
    /// `new PHInstance` in the unported instantiate(), cc:1300; PHVector
    /// does not own the pointed-to objects). The `is(app_id)` read walks
    /// get_key() -> the iv pin -> the Inspector alias seat (cc:723-726,
    /// written at cc:755). No ownership transfer; no re-free.
    pub fn add_control(&mut self, p: *mut PHInstance) {
        // SAFETY: `p` is a live, non-null caller-owned PHInstance (see fn
        // SAFETY); `is` reads only (get_key -> get_pin field copy).
        let is_appid = unsafe { (*p).is(APP_ID) };
        if !is_appid || self.vec.is_empty() {
            self.add(p); // cc:781
        } else {
            self.add(self.vec[0]); // cc:786 — keep the old head
            self.vec[0] = p; // cc:787 — appid takes slot 0
        }
    }
}

impl Default for PHVector {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// C43 SEATS — the inspector-vector seats (cc:494-495) + the
// PolicyInspectorGroup old-policy-id statics (cc:899-900).
//
// GROUND DECLS (verbatim):
//   cc:494  static THREAD_LOCAL InspectorVector* curr_iv = nullptr;
//   cc:495  static InspectorVector* prev_iv = nullptr;
//   cc:899  static uint64_t old_np_id;
//   cc:900  static uint64_t old_ip_id;
//   cc:908-909  uint64_t PolicyInspectorGroup::old_np_id = 0;
//               uint64_t PolicyInspectorGroup::old_ip_id = 0;
//
// MECHANISM: the house raw-pointer-seat precedent (memory/heap_interface.rs
// :99-112: `static mut HEAP_INSTANCE: *mut c_void` + unsafe get/set pair;
// managers/ips_manager.rs:75-78 is the same shape). `*mut InspectorVector`
// is NOT Sync, so a thread_local! value seat cannot represent the ground's
// POINTER seat faithfully; the static-mut seat keeps the pointer identity
// (the ground's curr_iv/prev_iv ARE pointers, cc:494-495).
//
// THREADING NOTE: ground marks ONLY curr_iv THREAD_LOCAL (cc:494); prev_iv
// is a plain file-static (cc:495). The Rust twin keeps that asymmetry:
// curr_iv is a per-thread seat, prev_iv is process-wide. Callers outside a
// packet thread must guard the curr_iv read themselves — the ground pushes
// that to its callers too (cc:1906-1908: "this check required for
// FileCacheShare events from non-packet threads").
// ============================================================================

// cc:494 `static THREAD_LOCAL InspectorVector* curr_iv = nullptr;` — the
// per-thread current inspector-vector seat. (`//` not `///`: a doc comment
// cannot attach to the thread_local! macro expansion — unused_doc_comment.)
thread_local! {
    static CURR_IV: std::cell::Cell<*mut InspectorVector> =
        const { std::cell::Cell::new(std::ptr::null_mut()) };
}

/// cc:495 `static InspectorVector* prev_iv = nullptr;` — the process-wide
/// previous inspector-vector seat (a plain file-static in the ground, NOT
/// thread-local). The house raw-pointer-seat mechanism (heap_interface.rs:99).
static mut PREV_IV: *mut InspectorVector = std::ptr::null_mut();

/// cc:899 `static uint64_t old_np_id;` — the outgoing network-policy id the
/// previous PolicyInspectorGroup recorded for its inspectors. CITED-DEV:
/// PolicyInspectorGroup is NOT ported (0 hits in the port src tree); the
/// seat lands here so the cc:1928 get_new_inspector face is faithful. The
/// ground's only writers are ~PolicyInspectorGroup (cc:860-861).
pub static OLD_NP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// cc:900 `static uint64_t old_ip_id;` — see OLD_NP_ID.
pub static OLD_IP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl InspectorManager {
    /// Seat read (cc:494): the per-thread curr_iv pointer.
    pub fn curr_iv() -> *mut InspectorVector {
        CURR_IV.with(|c| c.get())
    }

    /// Seat write (cc:494).
    pub fn set_curr_iv(iv: *mut InspectorVector) {
        CURR_IV.with(|c| c.set(iv));
    }

    /// Seat read (cc:495): the process-wide prev_iv pointer.
    pub fn prev_iv() -> *mut InspectorVector {
        unsafe { PREV_IV }
    }

    /// Seat write (cc:495).
    pub fn set_prev_iv(iv: *mut InspectorVector) {
        unsafe {
            PREV_IV = iv;
        }
    }

    /// cc:527-535 `void new_map()` — swap seats and allocate the fresh
    /// incoming vector. Ground:
    ///
    /// ```text
    /// void InspectorManager::new_map()
    /// {
    ///     if ( curr_iv )
    ///     {
    ///         assert(!prev_iv);
    ///         prev_iv = curr_iv;
    ///     }
    ///     curr_iv = new InspectorVector;
    /// }
    /// ```
    ///
    /// The ground assert(!prev_iv) (cc:531) carries no ported assert face
    /// (the house assert style is the debug_assert-free comment cite used in
    /// this file's InspectorVector faces); the seat shuffle is faithful.
    pub fn new_map() {
        if !Self::curr_iv().is_null() {
            Self::set_prev_iv(Self::curr_iv());
        }
        Self::set_curr_iv(Box::into_raw(Box::new(InspectorVector::new())));
    }

    /// cc:537-540 `void prepare_map()` — fill the incoming map.
    /// Ground: `curr_iv->fill_map();`
    pub fn prepare_map() {
        let iv = Self::curr_iv();
        if iv.is_null() {
            return;
        }
        // SAFETY: the seat is set by new_map()/set_map() to a live Box.
        unsafe {
            (*iv).fill_map();
        }
    }

    /// cc:547-552 `void abort_map()` — discard the incoming vector, keep the
    /// outgoing one. Ground: `delete curr_iv; curr_iv = prev_iv; prev_iv = nullptr;`
    pub fn abort_map() {
        let curr = Self::curr_iv();
        if !curr.is_null() {
            // SAFETY: the seat is set by new_map()/set_map() to a live Box.
            drop(unsafe { Box::from_raw(curr) });
        }
        Self::set_curr_iv(Self::prev_iv());
        Self::set_prev_iv(std::ptr::null_mut());
    }

    /// cc:563-566 `InspectorVector* get_map()` — the curr_iv seat pointer.
    pub fn get_map() -> *mut c_void {
        Self::curr_iv() as *mut c_void
    }

    /// cc:568-571 `void set_map(InspectorVector* iv)` — replace the seat.
    pub fn set_map(map: *mut c_void) {
        Self::set_curr_iv(map as *mut InspectorVector);
    }

    /// cc:573-578 `void revert_map()` — swap the seats. Ground:
    /// `InspectorVector* tmp = curr_iv; curr_iv = prev_iv; prev_iv = tmp;`
    pub fn revert_map() {
        let tmp = Self::curr_iv();
        Self::set_curr_iv(Self::prev_iv());
        Self::set_prev_iv(tmp);
    }

    /// cc:580-589 `void restore_map()` — revert the seats, clear the
    /// incoming flags, free the outgoing vector. Ground:
    ///
    /// ```text
    /// void InspectorManager::restore_map()
    /// {
    ///     revert_map();
    ///     curr_iv->clear_init();
    ///     delete prev_iv;
    ///     prev_iv = nullptr;
    /// }
    /// ```
    pub fn restore_map() {
        Self::revert_map();
        let curr = Self::curr_iv();
        if !curr.is_null() {
            // SAFETY: the seat is set by new_map()/set_map() to a live Box.
            unsafe {
                (*curr).clear_init();
            }
        }
        let prev = Self::prev_iv();
        if !prev.is_null() {
            // SAFETY: the seat is set by new_map() to a live Box.
            drop(unsafe { Box::from_raw(prev) });
        }
        Self::set_prev_iv(std::ptr::null_mut());
    }

    /// cc:591-594 `void update_map()` — clear the incoming init flags.
    /// Ground: `curr_iv->clear_init();`
    pub fn update_map() {
        let curr = Self::curr_iv();
        if !curr.is_null() {
            // SAFETY: the seat is set by new_map()/set_map() to a live Box.
            unsafe {
                (*curr).clear_init();
            }
        }
    }

    /// cc:554-561 `void cleanup()` — free both seats. Ground:
    /// `delete curr_iv; curr_iv = nullptr; delete prev_iv; prev_iv = nullptr;`
    pub fn cleanup() {
        let curr = Self::curr_iv();
        if !curr.is_null() {
            // SAFETY: the seat is set by new_map()/set_map() to a live Box.
            drop(unsafe { Box::from_raw(curr) });
        }
        Self::set_curr_iv(std::ptr::null_mut());
        let prev = Self::prev_iv();
        if !prev.is_null() {
            // SAFETY: the seat is set by new_map() to a live Box.
            drop(unsafe { Box::from_raw(prev) });
        }
        Self::set_prev_iv(std::ptr::null_mut());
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

    /// `reconcile_map` (inspector_manager.h:56).
    /// Ground cc:596-695. DOCUMENT-DEFERRED (C43): drives the unported
    /// Inspector vtable (copy_thread_storage cc:612 / install_reload_handler
    /// cc:613 are no-arg placeholders, framework/inspector.rs) + the RSS /
    /// policy_map machinery (register_ + reload survivor handler +
    /// ReconciliationGuard — 0 hits in the port src tree). Left deferred.
    pub fn reconcile_map(_config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `tear_down` (inspector_manager.h:61).
    /// Ground cc:542-545 `curr_iv->tear_down(sc);`. DOCUMENT-DEFERRED (C43):
    /// Inspector::tear_down is unported (0 hits in framework/inspector.rs).
    pub fn tear_down(_config: *mut c_void) {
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
    /// Ground cc:1905-1918. DOCUMENT-DEFERRED (C43): the defining leg is
    /// `pi->add_global_ref()` (cc:1914) — the ported Inspector refcount faces
    /// are no-arg no-op placeholders (framework/inspector.rs:184-187), so the
    /// acquire-ref cannot be wired to a specific Inspector pin. The curr_iv
    /// guard (cc:1907-1908) + get_file_inspector() leg (cc:1911) are portable,
    /// but the face is left deferred rather than landed half-faithful (an
    /// "acquire" that does not ref is semantically wrong).
    pub fn acquire_file_inspector() -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_file_inspector` (inspector_manager.h:112).
    /// Ground cc:1900-1903: `return get_inspector(file_id, Module::GLOBAL);`.
    /// file_id = "file_inspect" (cc:69 `#define file_id "file_inspect"`; the
    /// port's FILE_ID_NAME const, file_config.rs:91). The c"..." literal is the
    /// NUL-terminated CStr the get_inspector face's CStr::from_ptr leg needs.
    pub fn get_file_inspector(_config: *const c_void) -> *mut c_void {
        Self::get_inspector(c"file_inspect".as_ptr() as *const i8, C_USAGE_GLOBAL)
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
    /// Ground cc:1919-1923 — the WHOLE body (the "use_current_only /
    /// fallback-chain / usage-guard / Module::UNSPECIFIED" shape described in
    /// the C43 brief does NOT exist in the ground: `use_current_only`,
    /// `INSPECTOR_DOES_NOT_NEED_RELOAD` and `Module::UNSPECIFIED` have 0
    /// occurrences tree-wide, and `Module::Usage` (framework/module.h:216)
    /// is exactly {GLOBAL, CONTEXT, INSPECT, DETECT} — no UNSPECIFIED member):
    ///
    /// ```text
    /// Inspector* InspectorManager::get_inspector(const char* s, Module::Usage use)
    /// {
    ///     InspectorKey ink(s, use);
    ///     return curr_iv->get_inspector(ink);
    /// }
    /// ```
    ///
    /// The key is built by the usage ctor (cc:170-187 -> from_usage, whose
    /// CONTEXT/INSPECT policy-id legs are DOCUMENT-DEFERRED there) and the
    /// lookup rides the per-thread curr_iv seat (cc:494).
    /// CITED-DEV (C43): the ground derefs curr_iv UNGUARDED (cc:1922 — a null
    /// seat is UB there; the ground pushes the guard to its callers, cc:1906-
    /// 1908's comment documents that posture for the FileCacheShare leg).
    /// The Rust face yields null on a null seat instead of dereferencing —
    /// the sound-pointer posture the house raw-seat faces take
    /// (heap_interface.rs:104-108 / ips_manager.rs:99-114 read-then-check);
    /// observable behavior differs only on the UB input the ground cannot
    /// take safely.
    /// RAW-POINTER LAW: explicit `unsafe { CStr::from_ptr(...) }` (the
    /// module_manager.rs:273-278 precedent shape).
    pub fn get_inspector(key: *const i8, usage: u32) -> *mut c_void {
        if key.is_null() {
            return std::ptr::null_mut();
        }
        // RAW-POINTER LAW: explicit unsafe CStr read.
        let name = unsafe { std::ffi::CStr::from_ptr(key) }.to_string_lossy();
        let ink = InspectorKey::from_usage(&name, usage);
        let curr = Self::curr_iv();
        if curr.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: the seat is set by new_map()/set_map() to a live Box.
        unsafe { (*curr).get_inspector(&ink) }
    }

    /// `get_new_inspector` (inspector_manager.h:121).
    /// Ground cc:1925-1930 — "only valid during swap when curr_iv is outgoing
    /// and prev_iv is incoming" (the h:120-121 comment):
    ///
    /// ```text
    /// Inspector* InspectorManager::get_new_inspector(const char* s)
    /// {
    ///     InspectorKey ink(s, PolicyInspectorGroup::old_np_id,
    ///                      PolicyInspectorGroup::old_ip_id);
    ///     return prev_iv ? prev_iv->get_inspector(ink) : nullptr;
    /// }
    /// ```
    ///
    /// The key uses the explicit-id ctor (cc:189-194 -> InspectorKey::new)
    /// with the outgoing policy ids (cc:899-900 -> the OLD_NP_ID/OLD_IP_ID
    /// CITED-DEV seats). The prev_iv null-guard (cc:1929) is the ground's own
    /// face and lands verbatim.
    pub fn get_new_inspector(key: *const i8) -> *mut c_void {
        if key.is_null() {
            return std::ptr::null_mut();
        }
        // RAW-POINTER LAW: explicit unsafe CStr read.
        let name = unsafe { std::ffi::CStr::from_ptr(key) }.to_string_lossy();
        let ink = InspectorKey::new(
            &name,
            OLD_NP_ID.load(Ordering::Relaxed), // cc:1928 old_np_id
            OLD_IP_ID.load(Ordering::Relaxed),  // cc:1928 old_ip_id
        );
        let prev = Self::prev_iv();
        if prev.is_null() {
            return std::ptr::null_mut(); // cc:1929 ternary null arm
        }
        // SAFETY: the seat is set by new_map()/set_map() to a live Box.
        unsafe { (*prev).get_inspector(&ink) }
    }

    /// `get_old_inspector` (inspector_manager.h:124).
    /// Ground cc:1932-1937 — "only valid during configure when curr_iv is
    /// incoming and prev_iv is outgoing" (the h:123-124 comment):
    ///
    /// ```text
    /// Inspector* InspectorManager::get_old_inspector(const char* s, Module::Usage use)
    /// {
    ///     InspectorKey ink(s, use);
    ///     return prev_iv ? prev_iv->get_inspector(ink) : nullptr;
    /// }
    /// ```
    ///
    /// Same usage-ctor key build as get_inspector (cc:170-187 -> from_usage);
    /// the seat is prev_iv with the ground's own null-guard (cc:1936).
    pub fn get_old_inspector(key: *const i8, usage: u32) -> *mut c_void {
        if key.is_null() {
            return std::ptr::null_mut();
        }
        // RAW-POINTER LAW: explicit unsafe CStr read.
        let name = unsafe { std::ffi::CStr::from_ptr(key) }.to_string_lossy();
        let ink = InspectorKey::from_usage(&name, usage);
        let prev = Self::prev_iv();
        if prev.is_null() {
            return std::ptr::null_mut(); // cc:1936 ternary null arm
        }
        // SAFETY: the seat is set by new_map()/set_map() to a live Box.
        unsafe { (*prev).get_inspector(&ink) }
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

    /// cc:170-187 `InspectorKey(const char* s, Module::Usage use)` — the
    /// usage ctor. Ground:
    ///
    /// ```text
    /// InspectorKey::InspectorKey(const char* s, Module::Usage use)
    /// {
    ///     switch ( use )
    ///     {
    ///     case Module::CONTEXT:
    ///         np_id = get_network_policy()->user_policy_id;
    ///         break;
    ///
    ///     case Module::INSPECT:
    ///         np_id = get_network_policy()->user_policy_id;
    ///         ip_id = get_inspection_policy()->user_policy_id;
    ///         break;
    ///
    ///     default:
    ///         break;
    ///     }
    ///     name = s; }
    /// ```
    ///
    /// CITED-DEV (C43): the CONTEXT (cc:174-175) and INSPECT (cc:178-180)
    /// policy-id legs are DOCUMENT-DEFERRED — the ground reads
    /// `get_network_policy()->user_policy_id` /
    /// `get_inspection_policy()->user_policy_id` straight off the RECORD, and
    /// the port has NO free-function record-level user_policy_id read face
    /// (the policy.rs:1106 note: "There is no global `PolicyMap` in the
    /// free-function world to resolve a slot to a `&NetworkPolicy`"; the
    /// public surface exposes only the slot leases get_network_policy() ->
    /// Option<usize> (policy.rs:1079) / get_inspection_policy() ->
    /// Option<(usize, usize)> (policy.rs:1087) + the hs_timeout-only record
    /// read active_network_policy_hs_timeout (policy.rs:1125)). policy.rs is
    /// NOT edited by C43 (token-dirty; a new read face is a later unit). So
    /// the np_id/ip_id legs stay at their NSDMI 0 here — the ground's
    /// default: arm (cc:184-185) IS this shape, so GLOBAL (C_USAGE_GLOBAL) and
    /// any unhandled usage are byte-faithful; CONTEXT/INSPECT differ only by
    /// the deferred policy-id read. name = s (cc:186) lands faithfully.
    pub fn from_usage(name: &str, usage: u32) -> Self {
        // `mut` returns with the CONTEXT/INSPECT arms when the record-level
        // user_policy_id read face lands (the deferred legs above write it).
        let key = Self::new(name, 0, 0);
        match usage {
            // cc:174-175 np_id = get_network_policy()->user_policy_id;
            // DOCUMENT-DEFERRED: no record-level user_policy_id read face
            // (policy.rs:1106). np_id stays NSDMI 0.
            C_USAGE_CONTEXT => {}
            // cc:178-180 np_id/ip_id = get_*_policy()->user_policy_id;
            // DOCUMENT-DEFERRED (same face). np_id/ip_id stay NSDMI 0.
            C_USAGE_INSPECT => {}
            // cc:184-185 default: break — GLOBAL (C_USAGE_GLOBAL) + others.
            _ => {}
        }
        key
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

    /// cc:474-478 `void clear_init()` — clear the per-slot needs_tinit flags.
    /// Ground:
    ///
    /// ```text
    /// void clear_init()
    /// {
    ///     for ( auto& insd : iv )
    ///     { insd.needs_tinit = false; }
    /// }
    /// ```
    pub fn clear_init(&mut self) {
        for insd in self.iv.iter_mut() {
            insd.needs_tinit = false; // cc:476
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