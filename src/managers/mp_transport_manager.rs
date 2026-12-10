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
    /// The C face returns a new MPTPlugInterface; the Rust face is a placeholder returning null.
    pub fn get_interface(_api: *mut c_void) -> *mut c_void {
        // cc :70 — new MPTPlugInterface(api)
        // placeholder: the MPTPlugInterface is not yet ported
        std::ptr::null_mut()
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