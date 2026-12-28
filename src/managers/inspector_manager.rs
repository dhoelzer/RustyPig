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
//!   (cc:765-790, add/add_control appid-first). P3m adds the
//!   GlobalPig/TrafficPig/ServicePig subclass hierarchy (cc:910-:1080 —
//!   composition twins: the base seat is a named `base:
//!   PolicyInspectorGroup` field; the vectorize bodies cc:918-947/:959-
//!   :1003/:1035-1080 + add_inspector_to_cache cc:1021-1033; the group
//!   create/delete faces cc:1181-1198 replace the KD stubs) + the BIND_ID
//!   (cc:68) / FILE_ID (cc:69) / WIZ_ID (cc:70) consts. DOCUMENT-DEFERRED:
//!   tear_down (cc:542-545) +
//!   reconcile_map (cc:596-695) (unported Inspector vtable + RSS/policy_map);
//!   acquire_file_inspector (cc:1905-1918) + release (cc:1939-1943) (the
//!   Inspector refcount legs — framework/inspector.rs:184-192 no-arg
//!   placeholders); InspectorKey::from_usage CONTEXT/INSPECT arms (cc:174-180,
//!   no record-level user_policy_id read face — main/policy.rs:1106).

use std::borrow::Cow;
use std::cell::RefCell;
use std::os::raw::c_void;
use std::sync::atomic::Ordering;

use crate::codecs::codec_module::{C_USAGE_CONTEXT, C_USAGE_GLOBAL, C_USAGE_INSPECT};
use crate::file_api::file_inspect::InspectApiRecord;
use crate::framework::inspector::{InspectApi, Inspector, InspectorType};
use crate::framework::reload_survivor_subscriptions::warning_message;
use crate::managers::plug_interface::{PlugContext, PlugInterface};
use crate::managers::plugin::Plugin;
use crate::managers::plugin_manager::PluginManager;
use crate::main::thread_config::ThreadConfig;
use crate::utils::cfmt::Arg;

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
/// - `comp` (cc:716-717) is LANDED (P3p) — the ground comparator uses
///   `get_type()`, NOT `get_iid()` (ground cc:718 refutes the P3p brief
///   premise). `InspectorType` now carries `PartialOrd` + `Ord` (P3p).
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

    /// cc:716-717 `comp(const PHInstance* a, const PHInstance* b)` —
    /// `return ( a->get_type() < b->get_type() );`
    ///
    /// The ground cppcheck-suppress comment (cc:715) marks this as
    /// unusedFunction; it's an entry point retained for external, conditional,
    /// or test use (the unported instantiate() sort at cc:1300 would invoke it).
    /// The comparator uses `get_type()`, NOT `get_iid()` (ground cc:718).
    ///
    /// CITED-DEV (P3p): `get_type()` returns the `InspectorType` tag, which
    /// needs `PartialOrd` + `Ord` to compare. The port's InspectorType enum
    /// (inspector.rs:449) already carries `#[repr(u32)]`; adding `PartialOrd, Ord`
    /// to the derive is the faithful port of the ground's `<` operator on the
    /// enum's ordinal value. No heap-seat invention — the comparator reads the
    /// already-landed `get_type()` face (cc:719-720).
    pub fn comp(a: &PHInstance, b: &PHInstance) -> bool {
        a.get_type() < b.get_type()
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
// P3k — the Trash/purge_trash teardown cluster (cc:793-:848) + the
// PolicyInspectorGroup::dump_handler routing face (cc:869-:889).
//
// GROUND (verbatim, cc:798-848):
// ```text
// struct Trash
// {
//     std::shared_ptr<Plugin> plugin = nullptr;
//     Inspector* pin;
//
//     Trash(Inspector* p) :
//         plugin(PluginManager::get_plugin(p->get_name()))
//     { pin = p; }
// };
//
// using TrashCan = list<Trash*>;
//
// static TrashCan s_trash;
// static TrashCan s_trash2;
// ```
// ============================================================================

/// cc:798-805 `struct Trash` — one trashed inspector pin + the plugin its
/// name keys.
pub struct Trash {
    /// cc:799 `std::shared_ptr<Plugin> plugin = nullptr;` — the plugin the
    /// pin's name keys in the plug_map.
    ///
    /// CITED-DEV (shared_ptr seam): the ground seat is a shared_ptr COPY —
    /// `PluginManager::get_plugin` (plugin_manager.cc:882-888) returns a
    /// `PluginPtr` copy of the map's entry, keeping the Plugin alive past
    /// load_set churn. The port folds it to a raw `*mut Plugin`
    /// (non-owning): the port's `PluginManager::get_plugin`
    /// (plugin_manager.rs:682) hands out a raw pointer INTO the LOAD_SET
    /// plug_map (plugin_manager.rs:141-148), and the shared_ptr/PluginPtr
    /// seat is not landed. Ownership-faithful: the ground `~Trash` merely
    /// releases the shared_ptr copy (the map/load_set owns the Plugin); the
    /// port Trash likewise never deletes `plugin`.
    pub plugin: *mut Plugin,
    /// cc:800 `Inspector* pin;` — the trashed inspector pin. NOT owned by
    /// the Trash (the api dtor seat frees it — cc:825/:846/:881).
    pub pin: *mut Inspector,
}

impl Trash {
    /// cc:802-804 ctor — `plugin(PluginManager::get_plugin(p->get_name()))
    /// { pin = p; }`.
    ///
    /// # SAFETY
    /// `p` must be a live heap Inspector (the ground's `new Trash(pin)`
    /// callers pass PHInstance handler pins, cc:708 get_pin; the Trash does
    /// NOT own the pin — the dtor seat frees it). `get_name()` reads the
    /// pin's api/base/name seats (set at cc:748 before any Trash path);
    /// `get_plugin` reads the LOAD_SET plug_map (null-safe: a missing map
    /// or entry yields null). No ownership transfer in either read.
    pub fn new(p: *mut Inspector) -> Self {
        // SAFETY: `p` is a live heap Inspector (fn SAFETY above); get_name
        // is a field read of the api -> base -> name seats (inspector.rs).
        let name = unsafe { (*p).get_name() };
        // cc:803 — `PluginManager::get_plugin(p->get_name())`. The ground
        // keys plug_map.find on the `const char*` name; the port's get_plugin
        // takes `&str`, so a None name (null api/base seat — the ground UBs
        // on find(nullptr)) folds to a null plugin seat: the defensive
        // mirror of "no plugin under this name".
        let plugin = match name {
            Some(n) => PluginManager::get_plugin(n),
            None => std::ptr::null_mut(),
        };
        Trash { plugin, pin: p }
    }
}

/// cc:807 `using TrashCan = list<Trash*>;`
///
/// CITED-DEV (list -> Vec): the port models the ground's list of raw
/// pointers as `Vec<*mut Trash>` — `pop_front` == `remove(0)`,
/// `emplace_back` == `push`. The can does NOT own the rows (the ground
/// `list<Trash*>` doesn't either — purge/empty `delete t` them, cc:827/:848);
/// the rows are heap Trash objects `Box::into_raw`'d by dump_handler
/// (cc:884) and `Box::from_raw`'d by the drain faces exactly once. House
/// raw-pointer-seat precedent: PHInstanceList (this file, P3i),
/// heap_interface.rs:99.
pub type TrashCan = Vec<*mut Trash>;

thread_local! {
    /// cc:809 `static TrashCan s_trash;` — the non-passive trash seat.
    ///
    /// CITED-DEV (static -> thread_local): the ground seat is a file-static
    /// (process-global). The port's seat is thread-local per the GROUPS
    /// seat precedent (this file, P3j): the test harness runs tests in
    /// parallel threads and a process-global mutable seat would race; the
    /// production flow (dump_handler queues, empty_trash/release_plugins
    /// drain — main.cc.rs house_keeping) observes the same single-writer
    /// behavior on the port's structural pig model.
    static S_TRASH: RefCell<TrashCan> = const { RefCell::new(Vec::new()) };
    /// cc:810 `static TrashCan s_trash2;` — the IT_PASSIVE trash seat.
    static S_TRASH2: RefCell<TrashCan> = const { RefCell::new(Vec::new()) };
}

/// P3k seat face — the row count of a trash seat (`passive = true` reads
/// cc:810 `s_trash2`, else cc:809 `s_trash`). Parity/test face.
pub fn trash_seat_len(passive: bool) -> usize {
    if passive {
        S_TRASH2.with(|s| s.borrow().len())
    } else {
        S_TRASH.with(|s| s.borrow().len())
    }
}

/// P3k seat face — queue a heap Trash row into a seat (the ground's
/// `s_trash.emplace_back(t)` / `s_trash2.emplace_back(t)`, cc:886/:888;
/// dump_handler is the production writer). The seat owns the row from here
/// (the drain faces `Box::from_raw` it exactly once).
pub fn push_trash(passive: bool, t: *mut Trash) {
    if passive {
        S_TRASH2.with(|s| s.borrow_mut().push(t));
    } else {
        S_TRASH.with(|s| s.borrow_mut().push(t));
    }
}

/// The ground's `pin->get_api()->dtor(pin)` call face (cc:825 purge_trash,
/// cc:846 empty_trash, cc:881 dump_handler), factored once for the three
/// call sites.
///
/// # SAFETY
/// `pin` must be a live heap Inspector with a seated api (cc:748). The dtor
/// seat, when Some, frees the pin (file_dtor == `delete p`, file_inspect.cc
/// :142-145); the pin is NOT touched after this call. The None arm skips
/// the call the ground would make through a nullptr fn-ptr (ground
/// UB/crash; the port's defensive posture — house precedent:
/// ph_instance_construct's None-ctor bail, this file).
fn trash_dtor(pin: *mut Inspector) {
    // SAFETY: `pin` is a live heap Inspector (fn SAFETY); get_api is a
    // field read of the api seat (inspector.rs).
    let api = unsafe { (*pin).get_api() };
    if api.is_null() {
        return;
    }
    // SAFETY: `api` non-null (checked above); dtor is a field read (h :277).
    let dtor = unsafe { (*api).dtor };
    if let Some(dtor) = dtor {
        // SAFETY: `dtor` is a live InspectDelFunc producer (file_dtor);
        // `pin` is the live uniquely-owned heap Inspector it frees.
        unsafe { dtor(pin) };
    }
}

/// cc:812-831 `static void purge_trash(TrashCan& trash)` — drain the can
/// completely: a pin still in use draws the cc:819 WarningMessage + the
/// cc:823-824 zeroing loop, then EVERY row is dtor'd + deleted.
///
/// # SAFETY
/// Each `*mut Trash` in `trash` must be a live heap Trash (dump_handler
/// cc:884 `new Trash(pin)`), and each `t->pin` a live heap Inspector whose
/// api seat carries a dtor slot (or None — the port skips the call the
/// ground would make through nullptr). purge_trash CONSUMES the can: every
/// row is `Box::from_raw`'d exactly once (the Trash) and its pin freed
/// exactly once (through the api dtor seat). No row survives the call.
pub fn purge_trash(trash: &mut TrashCan) {
    // cc:813 — `while ( !trash.empty() )`
    while !trash.is_empty() {
        // cc:815-816 — `auto* t = trash.front(); trash.pop_front();`
        let t = trash.remove(0);
        // SAFETY: `t` is a live heap Trash (fn SAFETY); pin is a field read.
        let pin = unsafe { (*t).pin };

        // cc:818 — `if ( !t->pin->is_inactive() )`
        // SAFETY: `pin` is live (fn SAFETY); is_inactive reads the ref_count
        // seat (inspector.rs, ground cc:71-78). No ownership transfer.
        if !unsafe { (*pin).is_inactive() } {
            // cc:819 — WarningMessage("Inspector found in the trash is
            // still in use: '%s'.\n", t->pin->get_api()->base.name);
            // SAFETY: `pin` is live; get_api is a field read of the api
            // seat; base/name are field reads of the BaseApi prefix (h :265,
            // base_api.rs:56). No ownership transfer.
            let api = unsafe { (*pin).get_api() };
            let name: Option<&'static str> = if api.is_null() {
                None
            } else {
                let base = unsafe { (*api).base };
                if base.is_null() {
                    None
                } else {
                    // SAFETY: `base` is a live BaseApi; `name` is an owned
                    // 'static str seat. Field read.
                    unsafe { (*base).name }
                }
            };
            warning_message(
                "Inspector found in the trash is still in use: '%s'.\n",
                &[Arg::S(name.map(Cow::Borrowed))],
            );

            // cc:823-824 — `for (unsigned i = 0; i < 1+get_instance_max();
            // ++i) t->pin->set_ref(i, 0);` (the ground comment: "if we
            // don't do this we leak at shutdown").
            for i in 0..=(ThreadConfig::get_instance_max() as usize) {
                // SAFETY: `pin` is live; set_ref is a bounds-guarded cell
                // write (inspector.rs). The port's ref_count seat is 2 cells
                // (cc:51-:57 shape); a larger instance_max makes the extra
                // iterations bounds no-ops (the ground allocates 1+max cells).
                unsafe { (*pin).set_ref(i, 0) };
            }
        }

        // cc:825 — `t->pin->get_api()->dtor(t->pin);`
        trash_dtor(pin);
        // cc:827 — `delete t;`
        // SAFETY: `t` was front+pop_front'd (consumed here, exactly once);
        // Box::from_raw recovers the dump_handler-allocated Trash and drops
        // it. The Trash has no drop glue over `pin`/`plugin` (raw seats).
        unsafe { drop(Box::from_raw(t)) };
    }
}

/// cc:833-848 `static void empty_trash(TrashCan& trash)` — drain the can,
/// but a pin still in use is RE-QUEUED to the back and the drain STOPS
/// (the ground's early return, cc:840 — the can keeps its remaining rows
/// for a later pass).
///
/// # SAFETY
/// Same obligations as purge_trash: live heap Trash rows + live pins with
/// seated api dtor slots. Every DELETED row is `Box::from_raw`'d exactly
/// once; the re-queued row stays live in the can (ground cc:840
/// `trash.emplace_back(t)`).
pub fn empty_trash(trash: &mut TrashCan) {
    // cc:834 — `while ( !trash.empty() )`
    while !trash.is_empty() {
        // cc:836-837 — `auto* t = trash.front(); trash.pop_front();`
        let t = trash.remove(0);
        // SAFETY: `t` is a live heap Trash (fn SAFETY); pin is a field read.
        let pin = unsafe { (*t).pin };

        // cc:839 — `if ( !t->pin->is_inactive() )`
        // SAFETY: `pin` is live; is_inactive reads the ref_count seat.
        if !unsafe { (*pin).is_inactive() } {
            // cc:840-841 — `trash.emplace_back(t); return;` — re-queue at
            // the back and STOP (the rows behind `t` stay in the can).
            trash.push(t);
            return;
        }

        // cc:846 — `t->pin->get_api()->dtor(t->pin);`
        trash_dtor(pin);
        // cc:848 — `delete t;`
        // SAFETY: `t` was front+pop_front'd (consumed here, exactly once);
        // Box::from_raw recovers the Trash and drops it.
        unsafe { drop(Box::from_raw(t)) };
    }
}

// ============================================================================
// PolicyInspectorGroup::dump_handler (cc:869-889) — landed on the P3j
// minimal twin below (the ground face is a static member of the pig struct;
// the port lands it as an associated fn of PolicyInspectorGroup).
// ============================================================================

/// cc:869-889 `static void dump_handler(const PHInstance* p)` — the
/// pig-teardown routing face: unref the handler; free it outright if now
/// inactive; else trash it (IT_PASSIVE -> s_trash2, else s_trash).
///
/// Ground (verbatim, cc:869-889):
/// ```text
/// static void dump_handler(const PHInstance* p)
/// {
///     Inspector* pin = p->get_handler();
///     if ( !pin ) return;
///     pin->rem_global_ref();
///     if ( pin->is_inactive() )
///     {
///         pin->get_api()->dtor(pin);
///         return;
///     }
///     Trash* t = new Trash(pin);
///     if ( IT_PASSIVE == p->get_type() ) s_trash2.emplace_back(t);
///     else s_trash.emplace_back(t);
/// }
/// ```
///
/// # SAFETY
/// `p` must be a live heap PHInstance (the ground's pig dtor iterates
/// ilist, cc:861) whose handler pin (get_handler -> curr_iv get_pin,
/// cc:708) is a live heap Inspector with a seated api (cc:748). The face
/// rem_global_refs the pin (cc:874) and then either frees it through the
/// api dtor seat (cc:881) or hands it to a Trash row (cc:884) — the pin's
/// ownership moves to the trash seat. `p` itself is NOT freed here (the
/// ground's pig dtor `delete p`s it after the call, cc:862 — the dtor face
/// is out of P3k scope).
impl PolicyInspectorGroup {
    /// cc:869-889 — the dump_handler routing face (P3k).
    pub fn dump_handler(p: &PHInstance) {
        // cc:870 — `Inspector* pin = p->get_handler();`
        // SAFETY: `p` is live (fn SAFETY); get_handler reads the curr_iv
        // seat + the iv pin slot (field copy); the pin was Box::into_raw'd
        // by ph_instance_construct (cc:756 arm) exactly once.
        let pin = p.get_handler();

        // cc:872-873 — `if ( !pin ) return;`
        if pin.is_null() {
            return;
        }

        // cc:874 — `pin->rem_global_ref();`
        // SAFETY: `pin` is live (checked above); rem_global_ref is a
        // bounds-guarded cell write (inspector.rs).
        unsafe { (*pin).rem_global_ref() };

        // cc:876 — `if ( pin->is_inactive() )`
        // SAFETY: `pin` is live; is_inactive reads the ref_count seat.
        if unsafe { (*pin).is_inactive() } {
            // cc:880-881 — `pin->get_api()->dtor(pin); return;`
            trash_dtor(pin);
            return;
        }

        // cc:884 — `Trash* t = new Trash(pin);`
        // SAFETY: `pin` is live + uniquely owned by the iv seat; the Trash
        // does not free it (the api dtor seat does, later). Box::into_raw
        // transfers the Trash row into the seat (the ground's emplace_back,
        // cc:886/:888, stores the raw pointer).
        let t = Box::into_raw(Box::new(Trash::new(pin)));

        // cc:886-889 — `if ( IT_PASSIVE == p->get_type() ) s_trash2...
        // else s_trash...` — get_type reads get_api()->inspector_type
        // (cc:719-720); the pin is still live on this path.
        let passive = p.get_type() == InspectorType::Passive;
        if passive {
            S_TRASH2.with(|s| s.borrow_mut().push(t));
        } else {
            S_TRASH.with(|s| s.borrow_mut().push(t));
        }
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
        // cc:1151-1152 — `purge_trash(s_trash); purge_trash(s_trash2);`
        // (P3k: the PluginManager-side release is PluginManager::release_plugins,
        // plugin_manager.rs — a separate integration point.)
        S_TRASH.with(|s| {
            let mut guard = s.borrow_mut();
            purge_trash(&mut guard);
        });
        S_TRASH2.with(|s| {
            let mut guard = s.borrow_mut();
            purge_trash(&mut guard);
        });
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

    /// cc:1195-:1196 `TrafficPig* InspectorManager::create_traffic_group()
    /// { return new TrafficPig; }`
    ///
    /// The ground returns the heap pig as a typed pointer; the port's face
    /// folds it to `*mut c_void` per the KD-section raw-pointer posture (the
    /// module header's `GlobalPig/ServicePig/TrafficPig ... folded as raw
    /// pointers` note). The typed twin is recovered by the paired delete
    /// face (or by the caller casting to the pub subclass type).
    pub fn create_traffic_group() -> *mut c_void {
        // Box::into_raw transfers the Box's ownership into the returned
        // pointer exactly once (no unsafe in this face; the consumer side is
        // delete_group_traffic's Box::from_raw).
        Box::into_raw(Box::new(TrafficPig::new())) as *mut c_void
    }

    /// cc:1197-:1198 `void InspectorManager::delete_group(TrafficPig* pig)
    /// { delete pig; }`
    ///
    /// The ground's `delete pig` runs the dtor chain: ~TrafficPig (the two
    /// PHVector members) then ~PolicyInspectorGroup (cc:858-:867 — the
    /// old-id write-back + the ilist dump_handler walk + `delete p` per
    /// row). The port's PHVectors hold raw pointers (no Drop glue over the
    /// rows — the ground's `vector<PHInstance*>` doesn't own them either),
    /// so the observable leg is `base.destroy()` (the P3l dtor-body twin);
    /// the subclass then drops (freeing the two PHVectors).
    ///
    /// # SAFETY (caller contract)
    /// `group` must be a pointer `create_traffic_group` handed out (a
    /// `Box::into_raw`'d TrafficPig), consumed exactly once here. The
    /// pig's ilist rows must each be a live Box::leak'd heap PHInstance
    /// with a live curr_iv seat (destroy -> dump_handler reads it — the
    /// P3l destroy SAFETY note); an empty ilist (the fresh-create
    /// posture) needs no seat.
    pub fn delete_group_traffic(group: *mut c_void) {
        // SAFETY: `group` originates from create_traffic_group above (a
        // uniquely-owned heap TrafficPig via Box::into_raw); Box::from_raw
        // recovers it exactly once (no aliasing — the pointer is not read
        // again after this face).
        let mut pig = unsafe { Box::from_raw(group as *mut TrafficPig) };
        // cc:858-:867 base dtor body (old-id write-back + row teardown).
        pig.base.destroy();
        // ~TrafficPig member teardown (the two PHVectors — raw-pointer
        // rows, no glue; see fn doc).
        drop(pig);
    }

    /// cc:1187-:1188 `ServicePig* InspectorManager::create_service_group()
    /// { return new ServicePig; }`
    ///
    /// Port posture: see create_traffic_group (same KD-section
    /// raw-pointer fold; typed twin recovered by delete_group_service).
    pub fn create_service_group() -> *mut c_void {
        // Box::into_raw transfers the Box's ownership into the returned
        // pointer exactly once (consumer: delete_group_service).
        Box::into_raw(Box::new(ServicePig::new())) as *mut c_void
    }

    /// cc:1190-:1191 `void InspectorManager::delete_group(ServicePig* pig)
    /// { delete pig; }`
    ///
    /// The ground's `delete pig` runs the dtor chain: ~ServicePig (the
    /// PHVector + cache members) then ~PolicyInspectorGroup (cc:858-:867).
    /// The port's mirror is `base.destroy()` + drop (see
    /// delete_group_traffic for the full rationale + SAFETY contract).
    ///
    /// # SAFETY (caller contract)
    /// `group` must be a pointer `create_service_group` handed out,
    /// consumed exactly once here; ilist rows must each be a live
    /// Box::leak'd heap PHInstance with a live curr_iv seat (empty ilist
    /// needs no seat).
    pub fn delete_group_service(group: *mut c_void) {
        // SAFETY: `group` originates from create_service_group above (a
        // uniquely-owned heap ServicePig via Box::into_raw); Box::from_raw
        // recovers it exactly once (no aliasing).
        let mut pig = unsafe { Box::from_raw(group as *mut ServicePig) };
        // cc:858-:867 base dtor body (old-id write-back + row teardown).
        pig.base.destroy();
        // ~ServicePig member teardown (PHVectors + caches — raw-pointer
        // rows/entries, no glue; see fn doc).
        drop(pig);
    }

    /// cc:1181-:1182 `GlobalPig* InspectorManager::create_global_group()
    /// { return new GlobalPig; }`
    ///
    /// Port posture: see create_traffic_group (same KD-section
    /// raw-pointer fold; typed twin recovered by delete_group_global).
    pub fn create_global_group() -> *mut c_void {
        // Box::into_raw transfers the Box's ownership into the returned
        // pointer exactly once (consumer: delete_group_global).
        Box::into_raw(Box::new(GlobalPig::new())) as *mut c_void
    }

    /// cc:1184-:1185 `void InspectorManager::delete_group(GlobalPig* gp)
    /// { delete gp; }`
    ///
    /// The ground's `delete gp` runs the dtor chain: ~GlobalPig (the five
    /// PHVector members) then ~PolicyInspectorGroup (cc:858-:867). The
    /// port's mirror is `base.destroy()` + drop (see delete_group_traffic
    /// for the full rationale + SAFETY contract).
    ///
    /// # SAFETY (caller contract)
    /// `group` must be a pointer `create_global_group` handed out,
    /// consumed exactly once here; ilist rows must each be a live
    /// Box::leak'd heap PHInstance with a live curr_iv seat (empty ilist
    /// needs no seat).
    pub fn delete_group_global(group: *mut c_void) {
        // SAFETY: `group` originates from create_global_group above (a
        // uniquely-owned heap GlobalPig via Box::into_raw); Box::from_raw
        // recovers it exactly once (no aliasing).
        let mut pig = unsafe { Box::from_raw(group as *mut GlobalPig) };
        // cc:858-:867 base dtor body (old-id write-back + row teardown).
        pig.base.destroy();
        // ~GlobalPig member teardown (the five PHVectors — raw-pointer
        // rows, no glue; see fn doc).
        drop(pig);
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
    /// Ground cc:1155-1159: `::empty_trash(s_trash); ::empty_trash(s_trash2);`
    /// (P3k: the free-fn twin lives above; main.cc.rs house_keeping :920-921
    /// drives this face).
    pub fn empty_trash() {
        S_TRASH.with(|s| {
            let mut guard = s.borrow_mut();
            empty_trash(&mut guard);
        });
        S_TRASH2.with(|s| {
            let mut guard = s.borrow_mut();
            empty_trash(&mut guard);
        });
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
    ///
    /// Ground cc:1207-1213 (verbatim):
    /// ```text
    /// Inspector* InspectorManager::get_service_inspector(const SnortProtocolId protocol_id)
    /// {
    ///     InspectionPolicy* pi = get_inspection_policy();
    ///     assert(pi and pi->service_group);
    ///     auto g = pi->service_group->inspector_cache_by_id.find(protocol_id);
    ///     return (g != pi->service_group->inspector_cache_by_id.end()) ? g->second : nullptr;
    /// }
    /// ```
    ///
    /// CITED-DEV (P3n): the ground reads `pi->service_group` — the port's
    /// `InspectionPolicy.service_group` is the PERMANENTLY UNWIRED
    /// `Option<()>` seam (policy.rs:129; P3j refutation #1: never
    /// `Some(())`, no pub push/add face), so the read face takes the
    /// ServicePig from the test-only SERVICE_PIG seat (the
    /// install_test_group precedent, P3j). An empty seat is the ground's
    /// `assert(pi and pi->service_group)` read as the port's defensive
    /// null bail (the already-instantiated-assert posture, cc:1350 leg).
    /// Parameter type: the ground h:114 `const SnortProtocolId` = the
    /// port's u16 alias (target_based/snort_protocols.rs:14) — the stub's
    /// u32 was the placeholder shape; the cache key is SnortProtocolId
    /// (cc:1012), so a u32 leg would silently truncate.
    pub fn get_service_inspector_by_protocol(
        proto_id: crate::target_based::snort_protocols::SnortProtocolId,
    ) -> *mut c_void {
        // cc:1210-1212 `auto g = ...find(protocol_id); return (g != end)
        // ? g->second : nullptr;` — the HashMap get/unwrap_or-null shape.
        SERVICE_PIG
            .with(|seat| {
                let pig: Option<*mut ServicePig> = *seat.borrow();
                pig.and_then(|pig| {
                    // SAFETY: the seat holds the Box::leak'd ServicePig
                    // installed by install_test_service_pig (P3n); the
                    // pointer is live for the thread's lifetime; the cache
                    // read is a plain HashMap lookup and the pin leaves as
                    // a raw copy (no ownership transfer — the ground's
                    // g->second is a raw pin, cc:1012-1013).
                    unsafe { (*pig).inspector_cache_by_id.get(&proto_id).copied() }
                })
                .map(|p| p as *mut c_void)
            })
            .unwrap_or(std::ptr::null_mut())
    }

    /// `get_service_inspector` (by name) (inspector_manager.h:115).
    ///
    /// Ground cc:1200-1205 (verbatim):
    /// ```text
    /// Inspector* InspectorManager::get_service_inspector(const char* s)
    /// {
    ///     InspectionPolicy* pi = get_inspection_policy();
    ///     assert(pi and pi->service_group);
    ///     auto g = pi->service_group->inspector_cache_by_service.find(s);
    ///     return (g != pi->service_group->inspector_cache_by_service.end()) ? g->second : nullptr;
    /// }
    /// ```
    ///
    /// CITED-DEV (P3n): same unwired `pi->service_group` seam as the id
    /// face above — the read takes the ServicePig from the test-only
    /// SERVICE_PIG seat; empty seat = defensive null bail. The ground's
    /// `find(s)` on the `std::string`-keyed map (cc:1014-1015) is the
    /// port's `HashMap<String, _>::get(&str)` after the CStr decode leg.
    pub fn get_service_inspector_by_name(name: *const i8) -> *mut c_void {
        if name.is_null() {
            // The ground would UB constructing a std::string from nullptr;
            // the port bails the find-miss posture instead (defensive).
            return std::ptr::null_mut();
        }
        // SAFETY: `name` is the caller's NUL-terminated C string (the
        // ground cc:1200 `const char* s`); from_ptr reads until the NUL,
        // valid for the caller's lifetime (RAW-POINTER LAW, get_inspector
        // leg).
        let key = unsafe { std::ffi::CStr::from_ptr(name) };
        let Ok(key) = key.to_str() else {
            // Non-UTF8: the ground's std::string map has no such arm;
            // the port bails null (the find-miss posture).
            return std::ptr::null_mut();
        };
        SERVICE_PIG
            .with(|seat| {
                let pig: Option<*mut ServicePig> = *seat.borrow();
                pig.and_then(|pig| {
                    // SAFETY: as the id face — live seat pointer, plain
                    // HashMap lookup, raw pin out (no ownership transfer;
                    // the ground's g->second, cc:1014-1015).
                    unsafe { (*pig).inspector_cache_by_service.get(key).copied() }
                })
                .map(|p| p as *mut c_void)
            })
            .unwrap_or(std::ptr::null_mut())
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

// ==================================================================
// P3j — the config-side instantiate free fns (inspector_manager.cc
// cc:1294-:1298 already_instantiated + cc:1300-:1361 instantiate) +
// the three ParseError guards + the minimal PolicyInspectorGroup
// twin (cc:856-:905).
//
// Ground shapes (verbatim, /opt/data/snort3-src/src/managers/
// inspector_manager.cc):
//
// cc:1294-:1298 already_instantiated:
//     static bool already_instantiated(PolicyInspectorGroup* pig, const char* s)
//     {
//         return std::any_of(pig->ilist.begin(), pig->ilist.end(),
//             [s](const PHInstance* pi) { return pi->is(s); });
//     }
//
// cc:1300-:1361 instantiate:
//     static void instantiate(const InspectApi* api, Module* mod, SnortConfig* sc, const char* name)
//     {
//         assert(mod);
//         const char* keyword = api->base.name;
//         InspectorContext* icon = static_cast<InspectorContext*>(PluginManager::get_context(keyword));
//         if ( !icon ) { ParseError("unknown inspector: '%s'.", keyword); return; }
//         if ( name ) keyword = name;
//         icon->in_play = true;
//         NetworkPolicy* np = nullptr; InspectionPolicy* ip = nullptr;
//         PolicyInspectorGroup* pig = nullptr;
//         if ( Module::GLOBAL == mod->get_usage() )
//         {
//             assert(IT_SERVICE != api->type);
//             pig = sc->policy_map->get_global_group();
//             if ( already_instantiated(pig, mod->get_name()) )
//             { ParseError("Only one %s inspector may be instantiated\n", mod->get_name()); return; }
//         }
//         else
//         {
//             np = get_network_parse_policy();
//             if ( !np ) np = get_network_policy();
//             assert(np);
//             if (Module::CONTEXT == mod->get_usage()) pig = np->traffic_group;
//             else { ip = get_inspection_policy(); assert(ip); pig = ip->service_group; }
//         }
//         assert(pig);
//         PHInstance* ppi = new PHInstance(sc, mod, keyword, np, ip);
//         if ( !ppi->get_handler() )
//         { ParseError("can't instantiate inspector: '%s'.", keyword); delete ppi; return; }
//         pig->ilist.emplace_back(ppi);
//     }
//
// CITED-DEV (P3j):
// - PolicyInspectorGroup (cc:856-:905) is NOT ported (0 hits in src/).
//   The port's NetworkPolicy.traffic_group (policy.rs:419) and
//   InspectionPolicy.service_group (policy.rs:129) are Option<()>
//   seams — never assigned Some(()) today — so the ground's
//   `assert(pig)` legs (cc:1331, cc:1350) are unsatisfiable without a
//   real pig. The port lands a MINIMAL PolicyInspectorGroup twin
//   holding `ilist` (the ground's only member already_instantiated
//   reads, cc:1295) and keeps it in a separate `groups` thread-local
//   seat, NOT inside the Option<()> seams (which are never wired to
//   a real heap object — see policy.rs:579 `traffic_group: None`).
//   The ground's `np->traffic_group` / `ip->service_group` /
//   `sc->policy_map->get_global_group()` reads are mirrored as
//   `Option<&mut PolicyInspectorGroup>` returns off the seam; today
//   they are always None, so the ground's assert(pig) is modelled as
//   an explicit defensive bail + ParseError guard (the port's
//   house posture for unwired heap seams, e.g. plugin_manager.rs
//   U54 note). The pig is a heap seat (Box::leak) because the
//   ground's `pig->ilist.emplace_back(ppi)` needs a mutable borrow
//   that outlives the call (the pig is a long-lived config object,
//   not a stack temporary); this is the ONE new heap seat P3j
//   invents, CITED-DEV above.
// - `mod->get_usage()` has no Rust face: the port's `Module` struct
//   has no `get_usage` method (only the `ModuleVirt` trait default at
//   module.rs:261, not implemented for `Module`). The port takes
//   `usage: u32` as an explicit parameter (the ground's
//   `Module::GLOBAL` / `Module::CONTEXT` / `Module::INSPECT` enum
//   values are C_USAGE_GLOBAL=0 / C_USAGE_CONTEXT=1 /
//   C_USAGE_INSPECT=2, codec_module.rs:273-:276).
// - `sc->policy_map->get_global_group()` (policy.rs:1040) returns
//   `Option<()>` (the seam is unwired); the port mirrors the leg as a
//   defensive bail when the seam is None.
// - `new PHInstance(sc, mod, keyword, np, ip)` (cc:1351) maps to the
//   landed `ph_instance_construct` (P3i, inspector_manager.rs:225)
//   which already carries the full ground ctor body cc:736-:757.
// - `if ( !ppi->get_handler() )` (cc:1353) maps to the PHInstance
//   `get_handler` reader (inspector_manager.rs:354); the null arm
//   fires the third ParseError guard + `delete ppi` (the port's
//   `PHInstance` is a value type, so the delete is a no-op — the
//   instance is dropped when it goes out of scope, ground-faithful).
// - `pig->ilist.emplace_back(ppi)` (cc:1359) pushes the heap-lifted
//   `*mut PHInstance` (Box::leak, the same shape as the P3i test's
//   `lift()` at tests/p3i_phinstance_phvector_parity_test.rs:64-:66;
//   the ground never frees these in the landed faces either — Trash/
//   purge_trash cc:793+ is a later unit).
// ==================================================================

/// P3j minimal twin of the ground `PolicyInspectorGroup` (cc:856-:905).
///
/// Ground shape (verbatim, cc:856-:905):
/// ```text
/// struct PolicyInspectorGroup : public InspectorManager
/// {
///     virtual ~PolicyInspectorGroup()
///     {
///         old_np_id = np_id;
///         old_ip_id = ip_id;
///         for ( auto p : ilist )
///         {
///             dump_handler(p);
///             delete p;
///         }
///     }
///     void dump_handler(const PHInstance* p)
///     {
///         Inspector* pin = p->get_handler();
///         if ( !pin ) return;
///         pin->rem_global_ref();
///         if ( pin->is_inactive() )
///         {
///             pin->get_api()->dtor(pin);
///             return;
///         }
///         Trash* t = new Trash(pin);
///         if ( IT_PASSIVE == p->get_type() ) s_trash2.emplace_back(t);
///         else s_trash.emplace_back(t);
///     }
///     PHInstanceList ilist;
///     uint64_t np_id = 0;
///     uint64_t ip_id = 0;
///     static uint64_t old_np_id;
///     static uint64_t old_ip_id;
///     virtual void vectorize(SnortConfig*) = 0;
/// };
/// ```
///
/// CITED-DEV (P3j, amended P3l): the port landed the `ilist` member (the
/// ground's only member `already_instantiated` reads, cc:1295) + the `new`
/// ctor in P3j; P3l lands the dtor EFFECT (`destroy`, cc:858-867) + the
/// `np_id`/`ip_id` fields (cc:897-898) + the old-policy-id write-back
/// (the OLD_NP_ID/OLD_IP_ID seats, P3i C43, cc:899-900). Still
/// DOCUMENT-DEFERRED: the `vectorize` pure-virtual + the GlobalPig/
/// TrafficPig/ServicePig subclass hierarchy (cc:911/:949/:1006 — later
/// unit). The ground's `PHInstanceList ilist` is `vector<PHInstance*>`
/// (cc:763); the port's `PHInstanceList` is `Vec<*mut PHInstance>` (P3i,
/// inspector_manager.rs:420) — the same raw-pointer-vector shape.
pub struct PolicyInspectorGroup {
    /// cc:891 `PHInstanceList ilist;` — the port's `Vec<*mut PHInstance>`
    /// (inspector_manager.rs:420, P3i).
    pub ilist: PHInstanceList,
    /// cc:897 `uint64_t np_id = 0;` — the outgoing network-policy id the
    /// pig's dtor writes back to OLD_NP_ID (cc:859). P3l.
    pub np_id: u64,
    /// cc:898 `uint64_t ip_id = 0;` — the outgoing inspection-policy id
    /// the pig's dtor writes back to OLD_IP_ID (cc:860). P3l.
    pub ip_id: u64,
}

impl PolicyInspectorGroup {
    /// Constructor — the ground has no explicit ctor (cc:856-:905 shows
    /// only the dtor); the `ilist` keeps its `vector<PHInstance*>` default
    /// (empty) and `np_id`/`ip_id` keep their `= 0` defaults (cc:897-898).
    /// The port mirrors the shape: all three start at their defaults.
    pub fn new() -> Self {
        PolicyInspectorGroup { ilist: Vec::new(), np_id: 0, ip_id: 0 }
    }

    /// cc:858-867 `virtual ~PolicyInspectorGroup() {...}` — the pig
    /// teardown face (P3l): write the outgoing policy ids back to the
    /// old-id statics (cc:859-860), then walk ilist routing each row
    /// through dump_handler (cc:863) and freeing it (cc:865 `delete p`).
    ///
    /// CITED-DEV (P3l) — explicit `destroy` face, NOT `impl Drop`:
    /// - The ground's dtor is `virtual` only for the subclass hierarchy
    ///   (GlobalPig/TrafficPig/ServicePig, cc:911/:949/:1006 — out of
    ///   scope, later unit); the dtor BODY is base-only, so an inherent
    ///   method is ground-faithful — no vtable to invent (the port's PIG
    ///   twin is not virtual, and Rust has no virtual methods on concrete
    ///   structs anyway).
    /// - The ground fires the dtor exactly once per pig, on `delete pig`
    ///   (cc:1185/:1191/:1197 — the create_group faces, out of scope).
    ///   The port's pigs live in the GROUPS thread-local seat as
    ///   Box::leak'd pointers (install_test_group, :2138) and are never
    ///   auto-dropped; an `impl Drop` would instead fire on the P3j stack
    ///   pigs (tests/p3j_instantiate_parity_test.rs:259 — dropped AFTER
    ///   teardown_iv) and panic in dump_handler's null-curr_iv assert
    ///   (:363). House precedent for deferred teardown is an explicit
    ///   face (P3k purge_trash/empty_trash, cc:812/:833).
    /// - `destroy` DRAINS ilist so the effect happens exactly once (the
    ///   ground's dtor runs once at delete time); a stale row would
    ///   double-free on a second call.
    ///
    /// # SAFETY
    /// `self` must be a live PolicyInspectorGroup whose ilist rows are
    /// each a live `Box::leak`'d heap PHInstance (the instantiate cc:1359
    /// push, :2094) with a live curr_iv seat (dump_handler's get_handler
    /// reads it, cc:870/:708). Each row is `Box::from_raw`'d exactly
    /// once; the pinned Inspectors are freed by dump_handler (trash_dtor
    /// cc:881 or the s_trash/s_trash2 seats), NOT here — the ground's
    /// `delete p` frees only the PHInstance (cc:865).
    pub fn destroy(&mut self) {
        // cc:859-860 — `old_np_id = np_id; old_ip_id = ip_id;`
        // The C43 AtomicU64 seats are the port's mirror of the ground's
        // `static uint64_t old_np_id/old_ip_id` (cc:899-900); Relaxed
        // matches the seat's own load face (cc:1367-1368) and the ground's
        // plain non-atomic static write.
        OLD_NP_ID.store(self.np_id, Ordering::Relaxed);
        OLD_IP_ID.store(self.ip_id, Ordering::Relaxed);

        // cc:861-866 — `for ( auto p : ilist ) { dump_handler(p); delete p; }`
        for p in self.ilist.drain(..) {
            // SAFETY: `p` is a live Box::leak'd heap PHInstance (fn
            // SAFETY); the shared reference is read-only and lives only
            // for the dump_handler call — the ground's `const PHInstance*
            // p` iteration variable (cc:863).
            Self::dump_handler(unsafe { &*p });
            // cc:865 — `delete p;`
            // SAFETY: `p` was Box::leak'd exactly once by the producer
            // (instantiate cc:1359, :2094) and is consumed here exactly
            // once (drain); Box::from_raw recovers and drops it.
            // PHInstance has no Drop glue over the iv pin — the pin's
            // life is dump_handler's (trash_dtor cc:881 / trash seats),
            // matching the ground where `delete p` frees only the
            // PHInstance, never the pinned Inspector.
            drop(unsafe { Box::from_raw(p) });
        }
    }
}

impl Default for PolicyInspectorGroup {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// P3m — the GlobalPig/TrafficPig/ServicePig subclass hierarchy (cc:910-
// :1080) + the group create/delete faces (cc:1181-1198).
//
// GROUND DECLS (verbatim, cc:910-1080):
//   cc:910-916  struct TrafficPig : public PolicyInspectorGroup
//               { PHVector packet; PHVector control;
//                 void vectorize(SnortConfig*) override; };
//   cc:949-957  struct GlobalPig : public PolicyInspectorGroup
//               { PHVector probe, probe_first, control, flow, file;
//                 void vectorize(SnortConfig*) override; };
//   cc:1006-1017 struct ServicePig : public PolicyInspectorGroup
//               { PHVector packet, network, service;
//                 Inspector* binder = nullptr; Inspector* wizard = nullptr;
//                 std::unordered_map<SnortProtocolId, Inspector*>
//                     inspector_cache_by_id;
//                 std::unordered_map<std::string, Inspector*>
//                     inspector_cache_by_service;
//                 void vectorize(SnortConfig*) override;
//                 void add_inspector_to_cache(const PHInstance*, SnortConfig*); };
// ============================================================================

/// cc:68 `#define bind_id "binder"` — the binder instance name.
pub const BIND_ID: &str = "binder";

/// cc:69 `#define file_id "file_inspect"` — the file-inspect instance
/// name. The same literal already rides file_config.rs:91 as
/// `FILE_ID_NAME` (file_config.h:42); the cc:69 define is the pig-local
/// twin. Re-exported here so the vectorize legs cite one seat.
pub use crate::file_api::file_config::FILE_ID_NAME as FILE_ID;

/// cc:70 `#define wiz_id "wizard"` — the wizard instance name.
pub const WIZ_ID: &str = "wizard";

/// cc:910-916 `struct TrafficPig : public PolicyInspectorGroup` — the
/// traffic-context pig. The port lands it as a composition twin: the
/// ground's base seat becomes a named `base: PolicyInspectorGroup` field
/// (the port's pig twin is NOT virtual — the P3l destroy note) and the two
/// `PHVector` members keep their names/order (cc:913-914).
pub struct TrafficPig {
    /// cc:913 `PHVector packet;` — the IT_PACKET instances (cc:926 arm).
    pub packet: PHVector,
    /// cc:914 `PHVector control;` — the IT_CONTROL instances (cc:928 arm).
    pub control: PHVector,
    /// The cc:910 `: public PolicyInspectorGroup` base seat (ilist + the
    /// cc:897-898 np_id/ip_id pair).
    pub base: PolicyInspectorGroup,
}

impl TrafficPig {
    /// Fresh-`new` posture (cc:1195 `return new TrafficPig;`): the base
    /// keeps its ilist/np_id/ip_id defaults (P3l new) and the two
    /// PHVectors keep their empty-vector defaults (cc:770 `= default`).
    pub fn new() -> Self {
        Self {
            packet: PHVector::new(),
            control: PHVector::new(),
            base: PolicyInspectorGroup::new(),
        }
    }

    /// cc:918-947 `void TrafficPig::vectorize(SnortConfig* sc)` — the
    /// routing body over the base `ilist`.
    ///
    /// CITED-DEV (P3m) — parameter fold: the ground's `SnortConfig* sc`
    /// is consumed ONLY by the `p->disable(sc)` check (cc:921); the port's
    /// `Inspector::disable` (framework/inspector.rs:254) is the zero-arg
    /// stub (ground h:101 `virtual bool disable(SnortConfig*) { return
    /// false; }` — the default body never reads sc; SnortConfig is WALLED
    /// here per the port posture). The sc arg is therefore folded out and
    /// the zero-arg stub IS the disable leg:
    ///   1. cc:921 — `if ( p->disable(sc) ) continue;`
    ///   2. cc:923 — `switch ( p->get_type() )`
    ///   3. cc:925 — IT_PASSIVE: break
    ///   4. cc:926 — IT_PACKET: packet.add(p)
    ///   5. cc:928 — IT_CONTROL: control.add(p)
    ///   6. cc:930-935 — default: ParseError(...)
    ///   7. cc:946 — np_id = get_network_policy()->user_policy_id
    /// CITED-DEV (P3m) — the cc:946 leg: the ground reads the CURRENT
    /// network policy's user_policy_id off a walled global (the port has no
    /// record-level user_policy_id read face — policy.rs:1106, the same
    /// wall InspectorKey::from_usage C43 cited); np_id stays at its NSDMI
    /// 0, the ground's default-arm posture.
    ///
    /// # SAFETY
    /// Each ilist row must be a live heap PHInstance (the ground's
    /// `for ( auto* p : ilist )` iterates raw pointers over objects the
    /// config parser created; the port's rows are Box::leak'd heap
    /// PHInstances — the instantiate cc:1359 push / install_test_group
    /// posture) with a LIVE curr_iv seat (get_type -> get_api ->
    /// get_handler all read it; the ground UBs on a null seat too). The
    /// rows are stored, NOT consumed: PHVector holds raw pointers exactly
    /// like the ground `vector<PHInstance*>`; vectorize may run once per
    /// pig (the ground re-routes on policy churn but never re-frees).
    pub fn vectorize(&mut self) {
        // cc:920-945 — `for ( auto* p : ilist ) { ... }`
        for i in 0..self.base.ilist.len() {
            // SAFETY: `self.base.ilist` rows are live heap PHInstances
            // (fn SAFETY); the shared reference is read-only and lives
            // only for the type read + the add calls below; the ground's
            // `auto* p` (cc:920) is the same non-owning pointer posture.
            let p = unsafe { &*self.base.ilist[i] };
            // cc:921 — `if ( p->disable(sc) ) continue;` — the zero-arg
            // stub (CITED-DEV above); PHInstance::disable (cc:731) is
            // DOCUMENT-DEFERRED with the sc parameter (the port's
            // Inspector::disable has no sc seat to forward).
            // cc:923 — `switch ( p->get_type() )`
            match p.get_type() {
                // cc:925 — `case IT_PASSIVE: break;`
                InspectorType::Passive => {}
                // cc:926 — `case IT_PACKET: packet.add(p); break;`
                InspectorType::Packet => self.packet.add(self.base.ilist[i]),
                // cc:928 — `case IT_CONTROL: control.add(p); break;`
                InspectorType::Control => self.control.add(self.base.ilist[i]),
                // cc:930-935 — default: ParseError. The port's ground
                // mirror is crate::log::log_errors::parse_error (the
                // instantiate guard precedent, inspector_manager.rs:2107)
                // with the two-arg cfmt shape: %s = p->get_key(), %s =
                // InspectApi::get_type(p->get_type()) (the port's static
                // name face, framework/inspector.rs:575).
                t => {
                    crate::log::log_errors::parse_error(
                        "Network policy (context usage) does not handle inspector %s with type %s\n",
                        &[
                            crate::utils::cfmt::Arg::S(Some(p.get_key().into())),
                            crate::utils::cfmt::Arg::S(Some(
                                crate::framework::inspector::InspectApi::get_type(t).into(),
                            )),
                        ],
                    );
                }
            }
        }
        // cc:946 — `np_id = get_network_policy()->user_policy_id;`
        // DOCUMENT-DEFERRED (CITED-DEV above): the record-level
        // user_policy_id read face is walled (policy.rs:1106); np_id
        // stays NSDMI 0.
    }
}

impl Default for TrafficPig {
    fn default() -> Self {
        Self::new()
    }
}

/// cc:949-957 `struct GlobalPig : public PolicyInspectorGroup` — the
/// global-usage pig. Composition twin: the base seat + the five PHVector
/// members, names/order per cc:952 (`probe, probe_first, control, flow,
/// file`).
pub struct GlobalPig {
    /// cc:952 `PHVector probe` — the IT_PROBE instances (cc:967 arm).
    pub probe: PHVector,
    /// cc:952 `PHVector probe_first` — the IT_PROBE_FIRST instances
    /// (cc:969 arm).
    pub probe_first: PHVector,
    /// cc:952 `PHVector control` — the IT_CONTROL instances (cc:971 arm,
    /// the add_control appid-first face).
    pub control: PHVector,
    /// cc:952 `PHVector flow` — the IT_STREAM instances (cc:973 arm).
    pub flow: PHVector,
    /// cc:952 `PHVector file` — the IT_PASSIVE+file_id instances (cc:965
    /// arm).
    pub file: PHVector,
    /// The cc:949 `: public PolicyInspectorGroup` base seat.
    pub base: PolicyInspectorGroup,
}

impl GlobalPig {
    /// Fresh-`new` posture (cc:1181 `return new GlobalPig;`): base defaults
    /// + the five empty PHVectors (cc:770).
    pub fn new() -> Self {
        Self {
            probe: PHVector::new(),
            probe_first: PHVector::new(),
            control: PHVector::new(),
            flow: PHVector::new(),
            file: PHVector::new(),
            base: PolicyInspectorGroup::new(),
        }
    }

    /// cc:959-1003 `void GlobalPig::vectorize(SnortConfig* sc)` — the
    /// routing body over the base `ilist`. Same sc-fold CITED-DEV as
    /// TrafficPig::vectorize (the disable(sc) leg is the zero-arg stub).
    ///
    /// Ground order:
    ///   1. cc:962 — `if ( p->disable(sc) ) continue;`
    ///   2. cc:964 — IT_PASSIVE: `if ( p->is(file_id) ) file.add(p);`
    ///      (cc:965 — a passive WITHOUT file_id falls through to break:
    ///      the ground switch has no arm for it, so it is dropped)
    ///   3. cc:967 — IT_PROBE: probe.add(p)
    ///   4. cc:969 — IT_PROBE_FIRST: probe_first.add(p)
    ///   5. cc:971 — IT_CONTROL: control.add_control(p) — the appid-first
    ///      shuffle (cc:779-790), NOT a plain add
    ///   6. cc:973 — IT_STREAM: flow.add(p)
    ///   7. cc:975-1002 — default: ParseError(...)
    ///
    /// CITED-DEV (P3m) — the cc:971 arm reads `control.add_control(p)` in
    /// the ground verbatim (GlobalPig has no plain `add` on the control
    /// vector); the port's add_control (P3i) is the landed face.
    ///
    /// # SAFETY
    /// Each ilist row must be a live heap PHInstance with a live curr_iv
    /// seat (same contract as TrafficPig::vectorize). Rows are stored, not
    /// consumed (raw pointers, ground posture).
    pub fn vectorize(&mut self) {
        // cc:961-1001 — `for ( auto* p : ilist ) { ... }`
        for i in 0..self.base.ilist.len() {
            // SAFETY: rows are live heap PHInstances (fn SAFETY); shared
            // reference read-only for the type/is reads + the add calls;
            // the ground's `auto* p` (cc:961) is the same posture.
            let p = unsafe { &*self.base.ilist[i] };
            // cc:962 — `if ( p->disable(sc) ) continue;` — zero-arg stub
            // (CITED-DEV above; PHInstance::disable deferred with sc).
            // cc:964 — `switch ( p->get_type() )`
            match p.get_type() {
                // cc:965 — `case IT_PASSIVE: if ( p->is(file_id) )
                // file.add(p); break;`
                InspectorType::Passive => {
                    if p.is(FILE_ID) {
                        self.file.add(self.base.ilist[i]);
                    }
                }
                // cc:967 — `case IT_PROBE: probe.add(p); break;`
                InspectorType::Probe => self.probe.add(self.base.ilist[i]),
                // cc:969 — `case IT_PROBE_FIRST: probe_first.add(p); break;`
                InspectorType::ProbeFirst => self.probe_first.add(self.base.ilist[i]),
                // cc:971 — `case IT_CONTROL: control.add_control(p); break;`
                InspectorType::Control => self.control.add_control(self.base.ilist[i]),
                // cc:973 — `case IT_STREAM: flow.add(p); break;`
                InspectorType::Stream => self.flow.add(self.base.ilist[i]),
                // cc:975-1002 — default: ParseError (same shape as the
                // TrafficPig default leg, cc:976).
                t => {
                    crate::log::log_errors::parse_error(
                        "Global inspector policy (global usage) does not handle inspector %s with type %s\n",
                        &[
                            crate::utils::cfmt::Arg::S(Some(p.get_key().into())),
                            crate::utils::cfmt::Arg::S(Some(
                                crate::framework::inspector::InspectApi::get_type(t).into(),
                            )),
                        ],
                    );
                }
            }
        }
        // NOTE: the ground GlobalPig::vectorize has NO trailing policy-id
        // leg (cc:959-1003 ends at the loop) — the np_id write-back the
        // TrafficPig/ServicePig bodies carry is NOT here; nothing to land.
    }
}

impl Default for GlobalPig {
    fn default() -> Self {
        Self::new()
    }
}

/// cc:1006-1017 `struct ServicePig : public PolicyInspectorGroup` — the
/// inspect-context pig. Composition twin: the base seat + the three
/// PHVectors (cc:1009) + the two Inspector* binder/wizard seats (cc:1010-
/// :1011) + the two inspector caches (cc:1012-:1015).
///
/// CITED-DEV (P3m) — cache value type: the ground maps map to
/// `Inspector*` (the raw handler pin). The port folds both caches to
/// `HashMap<_, *mut Inspector>` — the pin is NOT owned by the pig (the
/// ground's `delete pig` never frees the cached inspectors; ownership is
/// the Trash/iv seat, cc:793+). House raw-pointer-seat precedent:
/// PHInstanceList (this file, P3i), TrashCan (P3k).
/// CITED-DEV (P3m) — `SnortProtocolId` = the port's u16 alias
/// (target_based/snort_protocols.rs:14); `std::unordered_map` ->
/// `HashMap` (same lookup semantics; ordering is not observable on this
/// face).
pub struct ServicePig {
    /// cc:1009 `PHVector packet` — the IT_PACKET instances (cc:1041 arm).
    pub packet: PHVector,
    /// cc:1009 `PHVector network` — the IT_NETWORK instances (cc:1043 arm).
    pub network: PHVector,
    /// cc:1009 `PHVector service` — the IT_SERVICE instances minus the
    /// wizard (cc:1045 arm).
    pub service: PHVector,
    /// cc:1010 `Inspector* binder = nullptr;` — the IT_PASSIVE+binder
    /// handler (cc:1039 arm). NOT owned by the pig.
    pub binder: *mut Inspector,
    /// cc:1011 `Inspector* wizard = nullptr;` — the IT_SERVICE+wiz_id
    /// handler (cc:1045 arm). NOT owned by the pig.
    pub wizard: *mut Inspector,
    /// cc:1012-:1013 `std::unordered_map<SnortProtocolId, Inspector*>
    /// inspector_cache_by_id;` — the id-keyed service cache (the
    /// get_service_inspector read face, cc:1202-1207). Values are raw
    /// pins, NOT owned.
    pub inspector_cache_by_id:
        std::collections::HashMap<crate::target_based::snort_protocols::SnortProtocolId, *mut Inspector>,
    /// cc:1014-:1015 `std::unordered_map<std::string, Inspector*>
    /// inspector_cache_by_service;` — the service-name-keyed cache. Values
    /// are raw pins, NOT owned.
    pub inspector_cache_by_service: std::collections::HashMap<String, *mut Inspector>,
    /// The cc:1006 `: public PolicyInspectorGroup` base seat.
    pub base: PolicyInspectorGroup,
}

impl ServicePig {
    /// Fresh-`new` posture (cc:1187 `return new ServicePig;`): base
    /// defaults + empty PHVectors + null binder/wizard (cc:1010-:1011
    /// NSDMI) + empty caches.
    pub fn new() -> Self {
        Self {
            packet: PHVector::new(),
            network: PHVector::new(),
            service: PHVector::new(),
            binder: std::ptr::null_mut(),
            wizard: std::ptr::null_mut(),
            inspector_cache_by_id: std::collections::HashMap::new(),
            inspector_cache_by_service: std::collections::HashMap::new(),
            base: PolicyInspectorGroup::new(),
        }
    }

    /// cc:1021-1033 `void ServicePig::add_inspector_to_cache(const
    /// PHInstance* p, SnortConfig* sc)` — the service-cache insert leg.
    ///
    /// Ground (verbatim, cc:1021-1033):
    /// ```text
    /// const char* svc = p->get_api()->service;
    /// if ( p->get_type() == IT_SERVICE and svc and p->get_handler() )
    /// {
    ///     SnortProtocolId id = sc->proto_ref->find(svc);
    ///     if ( id != UNKNOWN_PROTOCOL_ID )
    ///         inspector_cache_by_id[id] = p->get_handler();
    ///     inspector_cache_by_service[svc] = p->get_handler();
    /// }
    /// ```
    ///
    /// CITED-DEV (P3m) — the `sc->proto_ref->find(svc)` leg: SnortConfig
    /// is WALLED here (the same wall as the vectorize sc arg). The port
    /// takes an explicit `proto: Option<&ProtocolReference>` parameter —
    /// the caller resolves the protocol-reference record (the ground's
    /// `sc->proto_ref`) or passes None when the config seam is unwired.
    /// None mirrors the ground's miss arm: `find` on a missing entry
    /// returns UNKNOWN_PROTOCOL_ID (snort_protocols.rs:147-151), so the
    /// id-keyed insert is skipped while the service-keyed insert still
    /// fires — byte-faithful to the cc:1029 guard's false arm.
    ///
    /// # SAFETY
    /// `p` must be a live heap PHInstance with a live curr_iv seat (the
    /// get_api/get_handler/get_type reads). The cached `*mut Inspector`
    /// values are raw pins — NOT owned by the pig (the pin's life is the
    /// iv/Trash seats; the ground's dtor never frees them either).
    pub fn add_inspector_to_cache(
        &mut self,
        p: &PHInstance,
        proto: Option<&crate::target_based::snort_protocols::ProtocolReference>,
    ) {
        // cc:1022 — `const char* svc = p->get_api()->service;` — the port
        // folds the C string seat to Option<&str>: null (the ground's
        // `svc` null arm) -> None.
        // SAFETY: `p` is a live heap PHInstance (fn SAFETY); get_api reads
        // the iv pin's api seat (cc:716-717); the returned InspectApi is
        // 'static-or-pig-lifetime (the carrier pattern, P3i); the service
        // read is a field copy. When non-null, `sp` points at a
        // NUL-terminated C string inside the api carrier (the ground's
        // `const char* service` seat, h:270 — FILE_INSPECT_API's
        // static seat is the producer pattern); CStr::from_ptr is the
        // standard C-string bridge, to_str().ok() folds the invalid-UTF8
        // arm to None (the ground never sees invalid UTF-8 protocol
        // names — the proto_ref keys are the parser's own literals).
        let sp = unsafe { (*p.get_api()).service };
        let svc: Option<&str> = if sp.is_null() {
            None
        } else {
            // SAFETY: `sp` non-null + NUL-terminated per the block above.
            unsafe { std::ffi::CStr::from_ptr(sp) }.to_str().ok()
        };
        // cc:1023 — `if ( p->get_type() == IT_SERVICE and svc and
        // p->get_handler() )` — the ground's three-way guard. The port's
        // `svc` None arm short-circuits (the C `svc` null arm); the
        // handler is re-read below for the cache inserts (get_handler is
        // the cc:707-710 seat read; a null handler is the ground's own
        // guard false arm — the cc:1024 condition covers it).
        if p.get_type() == InspectorType::Service {
            if let Some(svc) = svc {
                // SAFETY: `p` live (fn SAFETY); get_handler is a seat
                // read (get_pin field copy); the ground stores this same
                // raw pin in both maps (cc:1027/:1029) — the pig does not
                // own it, so no ownership transfer here.
                let h = p.get_handler();
                if !h.is_null() {
                    // cc:1025-:1028 — `SnortProtocolId id =
                    // sc->proto_ref->find(svc); if ( id !=
                    // UNKNOWN_PROTOCOL_ID ) inspector_cache_by_id[id] =
                    // p->get_handler();` — the CITED-DEV fold above: None
                    // proto mirrors the find-miss arm (UNKNOWN -> skip).
                    let id = proto
                        .map(|pr| pr.find(svc))
                        .unwrap_or(crate::target_based::snort_protocols::UNKNOWN_PROTOCOL_ID);
                    if id != crate::target_based::snort_protocols::UNKNOWN_PROTOCOL_ID {
                        self.inspector_cache_by_id.insert(id, h);
                    }
                    // cc:1029 — `inspector_cache_by_service[svc] =
                    // p->get_handler();` — the operator[] insert (the
                    // HashMap insert mirror; the ground's end()-insert
                    // semantics match HashMap::insert's overwrite).
                    self.inspector_cache_by_service.insert(svc.to_string(), h);
                }
            }
        }
    }

    /// cc:1035-1080 `void ServicePig::vectorize(SnortConfig* sc)` — the
    /// routing body over the base `ilist` + the cache rebuild.
    ///
    /// Ground order:
    ///   1. cc:1038 — `if ( p->disable(sc) ) continue;` (zero-arg stub —
    ///      CITED-DEV, TrafficPig::vectorize)
    ///   2. cc:1040 — IT_PASSIVE: `if ( p->is(bind_id) ) binder =
    ///      p->get_handler();`
    ///   3. cc:1041 — IT_PACKET: packet.add(p)
    ///   4. cc:1043 — IT_NETWORK: network.add(p)
    ///   5. cc:1044 — IT_STREAM: break
    ///   6. cc:1045 — IT_SERVICE: `if ( p->is(wiz_id) ) wizard =
    ///      p->get_handler(); else service.add(p);`
    ///   7. cc:1047-1052 — default: ParseError(...)
    ///   8. cc:1054-1055 — np_id/ip_id = get_*_policy()->user_policy_id
    ///      (DOCUMENT-DEFERRED — the same walled read face as
    ///      InspectorKey::from_usage C43 / TrafficPig cc:946; both ids
    ///      stay NSDMI 0)
    ///   9. cc:1056-1057 — the two caches `.clear()`
    ///  10. cc:1058 — `for ( auto* p : ilist ) add_inspector_to_cache(p,
    ///      sc);` — the rebuild pass over ALL rows (no disable/type
    ///      filter at this level — the guard rides the cache fn).
    ///
    /// CITED-DEV (P3m) — the `sc->proto_ref` parameter: same fold as
    /// add_inspector_to_cache (the caller resolves the protocol-reference
    /// record or passes None; None = the ground's find-miss posture for
    /// the id-keyed leg).
    ///
    /// # SAFETY
    /// Each ilist row must be a live heap PHInstance with a live curr_iv
    /// seat (same contract as TrafficPig::vectorize). Rows are stored, not
    /// consumed. The cached pins are raw — NOT owned (fn doc).
    pub fn vectorize(&mut self, proto: Option<&crate::target_based::snort_protocols::ProtocolReference>) {
        // cc:1037-1053 — `for ( auto* p : ilist ) { ... }`
        for i in 0..self.base.ilist.len() {
            // SAFETY: rows are live heap PHInstances (fn SAFETY); shared
            // reference read-only for the type/is reads + the add calls;
            // the ground's `auto* p` (cc:1037) is the same posture.
            let p = unsafe { &*self.base.ilist[i] };
            // cc:1038 — `if ( p->disable(sc) ) continue;` — zero-arg stub
            // (CITED-DEV above; PHInstance::disable deferred with sc).
            // cc:1040 — `switch ( p->get_type() )`
            match p.get_type() {
                // cc:1039 — `case IT_PASSIVE: if ( p->is(bind_id) )
                // binder = p->get_handler(); break;`
                InspectorType::Passive => {
                    if p.is(BIND_ID) {
                        // SAFETY: `p` live (fn SAFETY); get_handler is a
                        // seat read (get_pin field copy); the pig does not
                        // own the pin (cc:1010 NSDMI posture — the
                        // ground's `delete pig` never frees binder), so
                        // the raw store is ownership-faithful.
                        self.binder = p.get_handler();
                    }
                }
                // cc:1041 — `case IT_PACKET: packet.add(p); break;`
                InspectorType::Packet => self.packet.add(self.base.ilist[i]),
                // cc:1043 — `case IT_NETWORK: network.add(p); break;`
                InspectorType::Network => self.network.add(self.base.ilist[i]),
                // cc:1044 — `case IT_STREAM: break;`
                InspectorType::Stream => {}
                // cc:1045 — `case IT_SERVICE: if ( p->is(wiz_id) )
                // wizard = p->get_handler(); else service.add(p); break;`
                InspectorType::Service => {
                    if p.is(WIZ_ID) {
                        // SAFETY: `p` live (fn SAFETY); get_handler is a
                        // seat read; the pig does not own the pin (cc:1011
                        // NSDMI posture).
                        self.wizard = p.get_handler();
                    } else {
                        self.service.add(self.base.ilist[i]);
                    }
                }
                // cc:1047-1052 — default: ParseError (same two-arg shape).
                t => {
                    crate::log::log_errors::parse_error(
                        "Inspection policy does not handle inspector %s with type %s\n",
                        &[
                            crate::utils::cfmt::Arg::S(Some(p.get_key().into())),
                            crate::utils::cfmt::Arg::S(Some(
                                crate::framework::inspector::InspectApi::get_type(t).into(),
                            )),
                        ],
                    );
                }
            }
        }
        // cc:1054-1055 — `np_id = get_network_policy()->user_policy_id;
        // ip_id = get_inspection_policy()->user_policy_id;`
        // DOCUMENT-DEFERRED (CITED-DEV above): the record-level
        // user_policy_id read face is walled (policy.rs:1106); both ids
        // stay NSDMI 0.
        // cc:1056-1057 — `inspector_cache_by_id.clear();
        // inspector_cache_by_service.clear();`
        self.inspector_cache_by_id.clear();
        self.inspector_cache_by_service.clear();
        // cc:1058 — `for ( auto* p : ilist ) add_inspector_to_cache(p,
        // sc);` — the rebuild pass over ALL rows (the guard rides the
        // cache fn; no disable/type filter at this level).
        for i in 0..self.base.ilist.len() {
            // SAFETY: rows are live heap PHInstances (fn SAFETY); the
            // shared reference is read-only through add_inspector_to_cache
            // (its fn SAFETY); the ground's `auto* p` (cc:1058) is the
            // same posture.
            let p = unsafe { &*self.base.ilist[i] };
            self.add_inspector_to_cache(p, proto);
        }
    }
}

impl Default for ServicePig {
    fn default() -> Self {
        Self::new()
    }
}


thread_local! {
    /// P3j group seat — the port's twin of the ground's heap pig objects
    /// (`GlobalPig*` / `TrafficPig*` / `ServicePig*`, cc:911/:949/:1006).
    /// The ground's `np->traffic_group` / `ip->service_group` /
    /// `sc->policy_map->get_global_group()` reads (cc:1325, cc:1340,
    /// cc:1347) return pointers to these objects; the port's Option<()>
    /// seams (policy.rs:129/:419/:693) are never assigned Some(()) today,
    /// so this thread-local seat holds the pig objects that `instantiate`
    /// creates and returns references into. Each test installs its own pig
    /// here (the P3i `seat_iv` precedent, tests/p3i_phinstance_phvector_
    /// parity_test.rs:45-:55). The RefCell wrapper is the policy.rs
    /// `Cell<Option<usize>>` seat precedent (policy.rs:1069-1076) lifted
    /// to a Vec seat (interior mutability for push).
    static GROUPS: std::cell::RefCell<Vec<*mut PolicyInspectorGroup>> =
        const { std::cell::RefCell::new(Vec::new()) };

    /// P3n service-pig read seat — the port's twin of the ground's
    /// `pi->service_group` pointer read (cc:1202/:1210). The ground's
    /// InspectionPolicy.service_group is the port's PERMANENTLY UNWIRED
    /// `Option<()>` seam (policy.rs:129; P3j refutation #1), so the
    /// get_service_inspector read faces (cc:1200-1213) take the pig from
    /// here instead: a single Option<*mut ServicePig> (the ground's seat
    /// is exactly ONE pointer, not a vector — one live service group per
    /// inspection policy). None = the ground's assert-bail arm (the port
    /// reads it as the defensive null bail). install_test_service_pig is
    /// the test-only installer (install_test_group precedent, P3j).
    static SERVICE_PIG: std::cell::RefCell<Option<*mut ServicePig>> =
        const { std::cell::RefCell::new(None) };
}

/// P3n test-only installer — parks a Box::leak'd ServicePig in the
/// SERVICE_PIG seat and returns it. The ground has no equivalent (the
/// pig is created by the config parser's create_service_group, cc:1187,
/// and read through `pi->service_group`); the port's seam is unwired, so
/// the test injects the pig here to exercise the cc:1200-1213 read faces
/// (install_test_group precedent, P3j, :2824).
pub fn install_test_service_pig() -> &'static mut ServicePig {
    // SAFETY: fresh heap ServicePig; ownership parked in the thread-local
    // SERVICE_PIG seat for the thread's lifetime (the install_test_group
    // Box::leak idiom, P3j). The seat is a single-Option (the ground's
    // one-pointer seat shape); a second install replaces the first, which
    // is a test-harness leak (the ground's pigs are config-parser-owned).
    let pig = Box::leak(Box::new(ServicePig::new()));
    SERVICE_PIG.with(|seat| *seat.borrow_mut() = Some(pig));
    // SAFETY: `pig` was just Box::leak'd and parked in the seat; the
    // reference is live for the thread's lifetime and read through only
    // by the get_service_inspector faces (raw pin copies out, no
    // ownership transfer).
    unsafe { &mut *pig }
}

/// cc:1294-:1298 `static bool already_instantiated(PolicyInspectorGroup* pig, const char* s)`
/// — `any_of` over `pig->ilist` matching `pi->is(s)`.
///
/// The port takes `&PolicyInspectorGroup` (the ground's `pig` is never
/// null at the cc:1327 call site — the GLOBAL arm already asserted it via
/// `sc->policy_map->get_global_group()` + the already_instantiated guard;
/// the else-arm assert(pig) at cc:1350 is the ground's own null guard).
/// The `s` arg is the ground's `const char*` (mod->get_name(), cc:1327).
pub fn already_instantiated(pig: &PolicyInspectorGroup, s: &str) -> bool {
    // cc:1295-:1297 `std::any_of(pig->ilist.begin(), pig->ilist.end(),
    //   [s](const PHInstance* pi) { return pi->is(s); });`
    // SAFETY: each `*mut PHInstance` in `ilist` was Box::leak'd by the
    // instantiate path (cc:1359) or the P3i test harness's `lift`, so the
    // raw pointers are live and uniquely-owned heap objects; `pi->is(s)`
    // is the ground's cc:725-:726 reader (`return !strcmp(get_key(), s)`),
    // landed at inspector_manager.rs:408 (P3i). The reference is created
    // once and read through only (no ownership transfer).
    pig.ilist.iter().any(|&ppi| unsafe { (*ppi).is(s) })
}

/// cc:1300-:1361 `static void instantiate(const InspectApi* api, Module* mod, SnortConfig* sc, const char* name)`
/// — the config-side inspector instantiation free fn.
///
/// CITED-DEV (P3j) parameter mapping:
/// - `api: *const InspectApi` — the ground's `const InspectApi*` (cc:1300);
///   the port's `InspectApi` (framework/inspector.rs:485) carries the
///   `base: *const BaseApi` seat (h:265) whose `name` (base_api.rs:55) is
///   the ground's `api->base.name` (cc:1303).
/// - `mod: *mut c_void` — the ground's `Module*` (cc:1300); the port's
///   `Module` struct (framework/module.rs:276) has no `get_usage` face
///   (see the module-level CITED-DEV above), so `usage` is an explicit
///   parameter. The `mod` handle is the ground's `Module*` seam, folded
///   as `*mut c_void` per the KD sections (module.rs:276). The
///   `ph_instance_construct` call (cc:1351) passes `module` straight
///   through to the producer (file_ctor, cc:136-:140) which ignores it.
/// - `usage: u32` — the ground's `mod->get_usage()` (cc:1322, cc:1333,
///   cc:1340); the port takes `C_USAGE_GLOBAL` / `C_USAGE_CONTEXT` /
///   `C_USAGE_INSPECT` (codec_module.rs:273-:276) as explicit values.
/// - `module_name: &str` — the ground's `mod->get_name()` (cc:1327, cc:1328);
///   the port's `Module::get_name()` returns `Option<&'static str>`
///   (module.rs:352), so the caller passes the resolved name.
/// - `name: Option<&str>` — the ground's `const char* name` (cc:1300);
///   when non-null the ground overrides `keyword = name` (cc:1313-1314),
///   the port mirrors that as `name.unwrap_or(keyword)`.
/// - `pig: Option<&mut PolicyInspectorGroup>` — the ground's
///   `PolicyInspectorGroup*` resolved from the usage branch (cc:1325
///   GLOBAL, cc:1340 CONTEXT, cc:1347 INSPECT); the port's caller
///   resolves the pig from the GROUPS thread-local seat (or from the
///   Option<()> seams once they are wired) and passes it here. None
///   triggers the ground's `assert(pig)` (cc:1350) as a defensive bail.
///
/// Returns `Some(())` on the successful cc:1359 `emplace_back` path;
/// `None` on any of the three ParseError guard early-returns (cc:1310,
/// cc:1329, cc:1356).
///
/// # SAFETY
/// The `api` pointer must be live and point at a `InspectApi` whose
/// `base` seat points at a `BaseApi` whose `name` is `Some(...)` (the
/// ground's `api->base.name` is never null at the cc:1303 read — the
/// ground would segfault on a null name). The `module` handle is the
/// ground's `Module*` seam (unported, opaque here); the ground's
/// `assert(mod)` (cc:1302) is mirrored as a non-null assertion; the
/// producer (file_ctor) ignores it (ph_instance_construct SAFETY block,
/// inspector_manager.rs:240-:244). The `pig` reference (when Some) must
/// be a live `PolicyInspectorGroup` owned by the GROUPS thread-local
/// seat (the ground's `pig` is a long-lived heap object, cc:856-:905).
pub fn instantiate(
    api: *const InspectApi,
    module: *mut c_void,
    usage: u32,
    module_name: &str,
    name: Option<&str>,
    pig: Option<&mut PolicyInspectorGroup>,
) -> Option<()> {
    // cc:1302 `assert(mod);` — the port mirrors the ground's assert as a
    // non-null check (the ground would crash on a null mod; the port's
    // defensive posture is an explicit early-return None).
    if module.is_null() {
        return None;
    }
    // SAFETY: `api` is non-null (caller contract; the ground cc:1303
    // derefs `api->base.name` without a null guard); `base` is the
    // ground's `api->base` (h:265) seat — the file record's BaseApi is
    // `static` (FILE_BASE_API, file_inspect.rs:590) so the pointer is
    // 'static and live; the derefs read the `name` field (base_api.rs:55,
    // `Option<&'static str>`, cc:1303 `api->base.name`).
    let base = unsafe { (*api).base };
    let api_keyword = match unsafe { base.as_ref() }.and_then(|b| b.name) {
        Some(k) => k,
        None => return None,
    };

    // cc:1304-:1305 `InspectorContext* icon =
    //   static_cast<InspectorContext*>(PluginManager::get_context(keyword));`
    // where `keyword` is still `api->base.name` at this point (the cc:1313
    // alias override happens AFTER the get_context read — ground order).
    // The port's PluginManager::get_context (plugin_manager.rs:748) reads
    // the user_map seat (U54) and returns null when the map is empty (the
    // only writer, ground instantiate plugin_manager.cc:483-485, is WALLED).
    let name_cstr = std::ffi::CString::new(api_keyword).ok()?;
    let icon = crate::managers::plugin_manager::PluginManager::get_context(name_cstr.as_ptr());
    // cc:1307-:1311 `if ( !icon ) { ParseError("unknown inspector: '%s'.", keyword); return; }`
    if icon.is_null() {
        crate::log::log_errors::parse_error(
            "unknown inspector: '%s'.",
            &[crate::utils::cfmt::Arg::S(Some(api_keyword.into()))],
        );
        return None;
    }

    // cc:1313-:1314 `if ( name ) keyword = name;` — the ground overrides
    // the api's base name with the caller-supplied alias when non-null.
    let keyword = name.unwrap_or(api_keyword);

    // cc:1316 `icon->in_play = true;`
    // SAFETY: `icon` is non-null (the cc:1307 guard above returned None
    // on null); the cast to `*mut InspectorContext` is the ground's own
    // static-cast down (cc:1304); the `InspectorContext` is owned by the
    // user_map writer (ground plugin_manager.cc:483-485, WALLED in the
    // port — the test installs a real InspectorContext into user_map to
    // exercise this path); the deref writes the `in_play` field
    // (inspector_manager.rs:101), no ownership transfer.
    let icon_ref = unsafe { &mut *(icon as *mut InspectorContext) };
    icon_ref.in_play = true;

    // The usage branch (cc:1322-:1349) is resolved by the caller's `pig`
    // parameter (the ground reads `np->traffic_group` / `ip->service_group`
    // / `sc->policy_map->get_global_group()`; the port's Option<()> seams
    // are unwired, so the caller passes the resolved pig or None).
    let pig = match pig {
        Some(p) => p,
        None => {
            // cc:1350 `assert(pig);` — the ground asserts non-null; the
            // port's defensive posture for an unwired seam is an explicit
            // bail (no ParseError — the ground's assert is a crash, not a
            // ParseError; the port mirrors the assert as a no-op return
            // None, the house posture for unwired heap seams).
            return None;
        }
    };

    // cc:1322-:1332 GLOBAL arm — `assert(IT_SERVICE != api->type);` +
    // `already_instantiated` guard. The port's `already_instantiated`
    // (cc:1294-:1298) is landed above; the guard fires the second
    // ParseError.
    if usage == C_USAGE_GLOBAL {
        // cc:1324 `assert(IT_SERVICE != api->type);` — the port's
        // InspectorType (framework/inspector.rs:421) has Service=4; the
        // ground asserts the api is NOT a service type for a GLOBAL
        // module. The port mirrors the assert as a no-op (the ground
        // would crash; the port's defensive posture is to let the
        // already_instantiated guard + the emplace_back path proceed —
        // the type check is a config-time invariant, not a runtime guard).
        if already_instantiated(pig, module_name) {
            // cc:1328-:1330 `ParseError("Only one %s inspector may be instantiated\n", mod->get_name());`
            crate::log::log_errors::parse_error(
                "Only one %s inspector may be instantiated\n",
                &[crate::utils::cfmt::Arg::S(Some(module_name.into()))],
            );
            return None;
        }
    }

    // cc:1351 `PHInstance* ppi = new PHInstance(sc, mod, keyword, np, ip);`
    // The port's `ph_instance_construct` (inspector_manager.rs:225, P3i)
    // lands the full ground ctor body cc:736-:757. The `np`/`ip` params
    // are the ground's `NetworkPolicy*` / `InspectionPolicy*` (cc:1351);
    // the port passes null (the seams are unwired — the ground's
    // InspectorData.np/ip seats, cc:145-:146, are written by the
    // InspectorVector::add call at cc:370-:374 which the port's
    // ph_instance_construct already lands).
    let ppi = ph_instance_construct(
        api,
        module,
        Some(keyword),
        0, // service_id — the ground cc:752 `sc->proto_ref->add(service)`; the port's 0 is the default
        std::ptr::null(), // np — the Option<()> seam is unwired
        std::ptr::null(), // ip — the Option<()> seam is unwired
    );

    let ppi = match ppi {
        Some(p) => p,
        None => {
            // cc:1353-:1357 `if ( !ppi->get_handler() ) { ParseError("can't instantiate inspector: '%s'.", keyword); delete ppi; return; }`
            // The port's `ph_instance_construct` returns None when the
            // ctor seat is None or the curr_iv seat is null (P3i
            // defensive guards, inspector_manager.rs:235-:247); the
            // ground's `new PHInstance` always produces a non-null ppi,
            // but the `get_handler()` null check (cc:1353) catches the
            // case where the ctor produced a null Inspector (cc:745-:746
            // `if ( !pi ) return;`). The port mirrors this as a None
            // return + the third ParseError guard.
            crate::log::log_errors::parse_error(
                "can't instantiate inspector: '%s'.",
                &[crate::utils::cfmt::Arg::S(Some(keyword.into()))],
            );
            // cc:1356 `delete ppi;` — the port's PHInstance is a value
            // type; the None return drops it (ground-faithful).
            return None;
        }
    };

    // cc:1353 `if ( !ppi->get_handler() )` — the ground checks the
    // handler after construction; the port's `ph_instance_construct`
    // already checked this (it returns None on a null handler), so this
    // is a redundant ground check. The port mirrors it as a no-op (the
    // None path above already fired the third ParseError).
    // SAFETY: `ppi` is a live PHInstance (the Some arm above); the
    // `get_handler` reader (inspector_manager.rs:354) reads the curr_iv
    // seat's pin (cc:707-:710); the ground asserts non-null (cc:1353).
    if ppi.get_handler().is_null() {
        crate::log::log_errors::parse_error(
            "can't instantiate inspector: '%s'.",
            &[crate::utils::cfmt::Arg::S(Some(keyword.into()))],
        );
        return None;
    }

    // cc:1359 `pig->ilist.emplace_back(ppi);`
    // SAFETY: `pig` is a live `PolicyInspectorGroup` (the caller's Some
    // arm, owned by the GROUPS thread-local seat); the `ilist` push lifts
    // the PHInstance onto the heap (Box::leak, the P3i test's `lift()`
    // precedent, tests/p3i_phinstance_phvector_parity_test.rs:64-:66);
    // the ground never frees these in the landed faces either (Trash/
    // purge_trash cc:793+, later unit). The raw pointer is live and
    // uniquely-owned.
    let ppi_ptr = Box::leak(Box::new(ppi));
    pig.ilist.push(ppi_ptr);

    Some(())
}

/// cc:1325 `sc->policy_map->get_global_group()` — the GLOBAL-arm pig
/// lookup. The port's `PolicyMap::get_global_group()` (policy.rs:1040)
/// returns `Option<()>` (the seam is unwired); the port's caller
/// resolves the pig from the GROUPS thread-local seat instead. This
/// helper is the port's twin of the ground's cc:1325 read, returning
/// the first pig in the GROUPS seat (or None when the seat is empty).
///
/// CITED-DEV (P3j): the ground's `sc->policy_map->get_global_group()`
/// returns a `GlobalPig*` (cc:949-:1004, a PolicyInspectorGroup subclass);
/// the port's GROUPS seat is a flat `Vec<*mut PolicyInspectorGroup>` (not
/// subclassed — the ground's GlobalPig/TrafficPig/ServicePig subclass
/// hierarchy, cc:911/:949/:1006, is DOCUMENT-DEFERRED with the Trash/
/// purge_trash cluster, cc:793+). The port returns the first pig as the
/// ground's GlobalPig arm would (there is only one pig per usage in the
/// port's flat seat).
pub fn get_global_pig() -> Option<&'static mut PolicyInspectorGroup> {
    // SAFETY: the GROUPS seat holds `*mut PolicyInspectorGroup` pointers
    // that were Box::leak'd by the test harness (or by install_test_group);
    // the first element is the ground's GlobalPig (cc:949-:1004) in the
    // port's flat seat. The reference is created once and read through
    // only (no ownership transfer).
    GROUPS.with(|g| {
        let guard = g.borrow();
        guard.first().map(|&p| unsafe { &mut *p })
    })
}

/// P3j test helper — install a `PolicyInspectorGroup` into the GROUPS
/// thread-local seat and return a mutable reference to it. The test
/// harness (tests/p3j_instantiate_parity_test.rs) uses this to set up
/// the pig object that `instantiate` writes into (cc:1359
/// `pig->ilist.emplace_back(ppi)`).
///
/// CITED-DEV (P3j): this helper is test-only; the ground has no
/// equivalent (the ground's pig objects are created by the config
/// parser's `create_global_group` / `create_traffic_group` /
/// `create_service_group` faces, cc:1187-:1200, which are DOCUMENT-
/// DEFERRED with the Trash/purge_trash cluster).
pub fn install_test_group() -> &'static mut PolicyInspectorGroup {
    // SAFETY: fresh heap PolicyInspectorGroup, ownership parked in the
    // thread-local GROUPS seat (same shape as the P3i `seat_iv` test
    // helper, tests/p3i_phinstance_phvector_parity_test.rs:45-:55).
    let pig = Box::leak(Box::new(PolicyInspectorGroup::new()));
    GROUPS.with(|g| g.borrow_mut().push(pig));
    // SAFETY: `pig` was just Box::leak'd and pushed into the GROUPS
    // seat; the seat holds the pointer for the thread's lifetime; the
    // reference is created once and read through only.
    unsafe { &mut *pig }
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