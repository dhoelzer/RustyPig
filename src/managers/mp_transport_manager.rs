// mp_transport_manager — ported from managers/mp_transport_manager.h (50 L / 1653 B, md5 e13fd7029938c2e20be475e7f1ea060b)
//                                          + managers/mp_transport_manager.cc (94 L / 2629 B, md5 46b36583b133199a5d59ed95aa99a07f)
//
// FACES LANDED (row 944):
//   MPTransportManager class (h :35-:47 — the MP transport manager)
//     The C face has static methods get_transport(), get_interface(), thread_init(), thread_term(),
//     and term(). The Rust face is a placeholder struct with static method placeholders.
//
// DEVIATIONS (row 944):
//   - MPTransportApi (h :26; cc :31-:67) not landed — the C face uses MPTransportApi pointers with
//     pinit, pterm, tinit, tterm, ctor function pointers; the Rust face uses *mut c_void placeholders.
//   - MPTPlugInterface (cc :31-:67) not landed — the C face has a nested class MPTPlugInterface
//     with global_init, global_term, thread_init, thread_term, instantiate methods; the Rust face
//     is a placeholder.
//   - PluginManager::get_interface (cc :69, :75) not landed — the C face calls
//     PluginManager::get_interface to look up the transport; the Rust face is a placeholder.

use std::os::raw::c_void;
use crate::framework::mp_transport::{MPTransport, MPTransportApi};
use crate::managers::plug_interface::PlugInterface;

/// `MPTPlugInterface` (mp_transport_manager.cc:33-67).
///
/// The MPTPlugInterface class wraps MPTransportApi with the PlugInterface
/// lifecycle faces. Like U43's SoPlug, MPTransportApi carries REAL fn
/// pointers, so the lifecycle faces actually CALL the api functions —
/// faithful, no CITED-DEV on the call legs.
///
/// Ground:
/// ```text
/// class MPTPlugInterface : public PlugInterface
/// {
/// public:
///     MPTPlugInterface(const MPTransportApi* api) : api(api) { }
///
///     void global_init() override
///     {
///         if (api->pinit)
///             api->pinit();
///     }
///     // ... global_term same shape ...
///
///     void thread_init() override
///     {
///         if (api->tinit)
///             api->tinit(transport);
///     }
///     // ... thread_term same shape ...
///
///     void instantiate(Module* mod, SnortConfig*, const char*) override
///     {
///         transport = api->ctor(mod);
///     }
///
/// public:
///     MPTransport* transport = nullptr;
///     const MPTransportApi* api;
/// };
/// ```
pub struct MPTPlugInterface {
    /// Field 0: the embedded PlugInterface base (ground `: public PlugInterface`).
    /// NOTE: Rust field reordering may place this off byte offset 0; the thin-pin
    /// cast in PluginManager::set_instantiated resolves the offset (U42 law).
    pub plug: PlugInterface,
    /// cc:66 `MPTransport* transport = nullptr;`
    pub transport: *mut MPTransport,
    /// cc:67 `const MPTransportApi* api;`
    pub api: *const MPTransportApi,
}

impl MPTPlugInterface {
    /// cc:36 `MPTPlugInterface(const MPTransportApi* api) : api(api) { }`
    /// Ground also sets `transport = nullptr` (the field initializer at cc:66).
    pub fn new(api: *const MPTransportApi) -> Self {
        MPTPlugInterface { plug: PlugInterface::new(), transport: std::ptr::null_mut(), api }
    }

    /// cc:38-42 `global_init`: `if (api->pinit) api->pinit();`
    pub fn global_init(&mut self) {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        if let Some(f) = api.pinit {
            unsafe { f(); }
        }
    }

    /// cc:44-48 `global_term`: `if (api->pterm) api->pterm();`
    pub fn global_term(&mut self) {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        if let Some(f) = api.pterm {
            unsafe { f(); }
        }
    }

    /// cc:50-54 `thread_init`: `if (api->tinit) api->tinit(transport);`
    pub fn thread_init(&mut self) {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        if let Some(f) = api.tinit {
            unsafe { f(self.transport); }
        }
    }

    /// cc:56-60 `thread_term`: `if (api->tterm) api->tterm(transport);`
    pub fn thread_term(&mut self) {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        if let Some(f) = api.tterm {
            unsafe { f(self.transport); }
        }
    }

    /// cc:62-65 `instantiate`: `transport = api->ctor(mod);`
    /// CITED-DEV (U42 precedent): the ground calls api->ctor(mod) to construct
    /// the transport. The Rust ctor fn pointer has signature
    /// `Option<unsafe extern "C" fn(*mut c_void) -> *mut MPTransport>`, so we
    /// call it with the module pointer. If ctor is null, transport stays null.
    pub fn instantiate(&mut self, module: *mut c_void, _config: *mut c_void, _alias: *const i8) {
        if self.api.is_null() { return; }
        let api = unsafe { &*self.api };
        if let Some(f) = api.ctor {
            self.transport = unsafe { f(module) };
        }
    }
}

/// The MP transport manager (h :35-:47 `class MPTransportManager`)
/// cc :69-:93 — the implementation
/// The C face has static methods get_transport(), get_interface(), thread_init(), thread_term(),
/// and term(); the Rust face is a placeholder struct with static method placeholders.
pub struct MpTransportManager;

impl MpTransportManager {
    /// Get the transport for the given name (h :37; cc :74-:82)
    /// The C face calls PluginManager::get_interface to look up the transport;
    /// the Rust face is a placeholder returning null.
    pub fn get_transport(_name: &str) -> *mut c_void {
        // cc :75 — PluginManager::get_interface(name.c_str())
        // placeholder: the PluginManager is not yet fully ported
        std::ptr::null_mut()
    }

    /// Get the interface for the given API (h :38; cc :69-:71)
    ///
    /// ```text
    /// PlugInterface* MPTransportManager::get_interface(const MPTransportApi * api)
    /// { return new MPTPlugInterface(api); }
    /// ```
    ///
    /// U44: returns a non-null typed pin (MPTPlugInterface wrapping the MPTransportApi).
    /// Unlike U42, no ParseError guards — the ground has none here.
    pub fn get_interface(api: *mut c_void) -> *mut c_void {
        if api.is_null() {
            return std::ptr::null_mut();
        }
        let plug = MPTPlugInterface::new(api as *const MPTransportApi);
        Box::into_raw(Box::new(plug)) as *mut c_void
    }

    /// Initialize the thread (h :40; cc :84-:87)
    /// The C face calls PluginManager::thread_init; the Rust face is a placeholder.
    pub fn thread_init() {
        // cc :85 — PluginManager::thread_init()
        // placeholder: the PluginManager is not yet fully ported
    }

    /// Terminate the thread (h :41; cc :89-:92)
    /// The C face calls PluginManager::thread_term; the Rust face is a placeholder.
    pub fn thread_term() {
        // cc :90 — PluginManager::thread_term()
        // placeholder: the PluginManager is not yet fully ported
    }

    /// Terminate the manager (h :43; cc :94-:100)
    /// The C face calls PluginManager::term with a destructor lambda; the Rust face is a placeholder.
    pub fn term() {
        // cc :95 — PluginManager::term([](PlugInterface* pin, void*) { ... })
        // placeholder: the PluginManager is not yet fully ported
    }
}