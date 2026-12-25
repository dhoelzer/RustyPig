//! Port of snort3 src/network_inspectors/appid/tp_lib_handler.h +
//! tp_lib_handler.cc: the TPLibHandler singleton that loads/reloads the
//! third-party AppID .so (dlopen + dlsym factory-symbol binding).
//! Ground: tp_lib_handler.h 78 L (md5 7cdf62883cc1564cf55055ef7c80a5f5)
//! + tp_lib_handler.cc 188 L (md5 f1fec0ad25cda3df04e40bf64bd39757).
//!
//! Fold notes (house style — every implemented face cites its ground
//! line range):
//! * The 5 factory typedefs (h:32-36: TpAppIdCreateCtxt /
//!   TpAppIdCreateSession / TpMPInit / TpAppIdPfini / TpAppIdTfini)
//!   target the UNPORTED `ThirdPartyAppIdContext` / `ThirdPartyAppIdSession`
//!   classes (tp_appid_module_api.h:52-95 DOCUMENTED-DEFERRED,
//!   tp_appid_module_api.rs:15; ThirdPartyAppIdSession likewise unported).
//!   They ride as RAW function-pointer seats (Option<extern "C" fn(...)>)
//!   — the C38 TpAppidProfilerFunctions raw fn-seat precedent
//!   (tp_appid_module_api.rs:26-31), the so_rule.rs:22-27 /
//!   mp_transport.rs:130-135 fn-seat precedent. No typed fn pointer to an
//!   unported struct.
//! * The singleton seat `self` (h:65, cc:37 `TPLibHandler* self = nullptr`)
//!   lands as a raw-pointer static seat — the heap_interface.rs:99-112
//!   `static mut HEAP_INSTANCE` singleton-seat precedent. The ground is a
//!   plain process-wide static pointer (cc:37), NOT thread-local, so a
//!   thread_local! seat would fork the ground's single-instance semantics
//!   (the thread.rs:79-89 INSTANCE_ID thread_local! is the per-thread
//!   counter face, a different ground object).
//! * `get()` (h:42-48) lands with the ground's exact null-check-then-
//!   allocate semantics, returning the raw seat (the ground returns a
//!   `TPLibHandler*`).
//! * `load_callback` (cc:40-82) lands as far as the raw posture allows:
//!   dlerror() reset (cc:42), dlopen(path, RTLD_NOW|RTLD_LOCAL) (cc:43),
//!   null-check -> return false (cc:44-48), the funcBinding[] 5-pair
//!   table (cc:50-63) + the {nullptr,nullptr} sentinel (cc:62), the
//!   dlsym loop (cc:65-79), the failure leg dlclose + handle null (cc:75-
//!   77), return true (cc:81). The two APPID_LOG error legs (cc:46,
//!   cc:73-74) are DOCUMENTED-DEFERRED — the port's APPID_LOG trace
//!   wiring is not landed for this module (user_data_map.rs:19 precedent).
//! * RTLD_NOW: libc 0.2.191 exports NO `RTLD_NOW` for the linux-gnu
//!   target (measured: the only linux_like RTLD consts are RTLD_LOCAL=0 /
//!   RTLD_LAZY=1 at linux_like/mod.rs:1205-1206; RTLD_NOW exists in libc
//!   only for hurd/cygwin/solarish/bsd/nto/android/l4re/emscripten). The
//!   dlopen/dlsym/dlclose/dlerror externs themselves ARE libc's public
//!   API (libc-0.2.191 src/unix/mod.rs:1513-1517). RTLD_NOW rides a local
//!   const pinned to the measured glibc value 0x00002
//!   (/usr/include/x86_64-linux-gnu/bits/dlfcn.h:25) — a cited measured
//!   constant, NOT an invented one. RTLD_LOCAL rides libc itself
//!   (libc::RTLD_LOCAL = 0, linux_like/mod.rs:1205).
//! * `create_tp_appid_ctxt` (cc:84-133), `tp_mp_init` (cc:135-152),
//!   `tfini` (cc:154-165), `pfini` (cc:167-188) DOCUMENTED-DEFERRED —
//!   every leg constructs/destructs the unported ThirdPartyAppIdContext /
//!   ThirdPartyAppIdSession (and pfini touches AppIdContext::
//!   delete_tp_appid_ctxt, cc:179, also unported). The typed-call legs
//!   defer with these cites.

use std::ffi::CStr;
use std::mem::transmute;

use libc::{c_int, c_void};

/// Ground h:43 `RTLD_NOW | RTLD_LOCAL`. libc 0.2.191 has NO RTLD_NOW for
/// linux-gnu (measured — see module doc block); the value is pinned to the
/// measured glibc face: /usr/include/x86_64-linux-gnu/bits/dlfcn.h:25
/// `#define RTLD_NOW 0x00002`. RTLD_LOCAL=0 rides libc::RTLD_LOCAL
/// (linux_like/mod.rs:1205).
const RTLD_NOW: c_int = 0x2;

/// Ground h:32 `typedef ThirdPartyAppIdContext* (*TpAppIdCreateCtxt)
/// (ThirdPartyConfig&)`. The argument/reference types are unported, so
/// the seat rides raw: the ground passes `ThirdPartyConfig&` (a reference
/// = pointer), the seat takes `*mut c_void` for it and returns
/// `*mut c_void` for the unported `ThirdPartyAppIdContext*`.
type TpAppIdCreateCtxt = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// Ground h:33 `typedef ThirdPartyAppIdSession* (*TpAppIdCreateSession)
/// (ThirdPartyAppIdContext& ctxt)` — raw seat, same posture.
type TpAppIdCreateSession = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
/// Ground h:34 `typedef int (*TpMPInit)(ThirdPartyAppIdContext& ctxt)` —
/// raw seat.
type TpMpInit = unsafe extern "C" fn(*mut c_void) -> c_int;
/// Ground h:35 `typedef int (*TpAppIdPfini)()` — zero-arg, exact.
type TpAppIdPfini = unsafe extern "C" fn() -> c_int;
/// Ground h:36 `typedef int (*TpAppIdTfini)()` — zero-arg, exact.
type TpAppIdTfini = unsafe extern "C" fn() -> c_int;

/// Ground h:50-63 the funcBinding[] table selector: the ground's
/// `local_sym` is a `dummyFunc*` pointing at the member (cc:54); the seat
/// mirror is the enum selector over the same 5 member slots.
#[derive(Clone, Copy)]
struct FuncBinding {
    lib_sym: &'static CStr,
    slot: BindingSlot,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BindingSlot {
    CreateCtxt,
    CreateSession,
    MpInit,
    Pfini,
    Tfini,
}

/// Ground cc:50-63, in ground order (create_ctxt, create_session,
/// mp_init, pfini, tfini — cc:57-61). The cc:62 `{nullptr, nullptr}`
/// sentinel folds to the loop bound (the ground loop cc:67 runs while
/// `index->lib_sym` is non-null — the 5 pairs below are exactly the
/// non-sentinel rows).
const BINDINGS: &[FuncBinding] = &[
    FuncBinding { lib_sym: c"tp_appid_create_ctxt", slot: BindingSlot::CreateCtxt },
    FuncBinding { lib_sym: c"tp_appid_create_session", slot: BindingSlot::CreateSession },
    FuncBinding { lib_sym: c"tp_appid_mp_init", slot: BindingSlot::MpInit },
    FuncBinding { lib_sym: c"tp_appid_pfini", slot: BindingSlot::Pfini },
    FuncBinding { lib_sym: c"tp_appid_tfini", slot: BindingSlot::Tfini },
];

/// Port of the ground `class TPLibHandler` (h:39-74): the singleton that
/// loads the third-party .so and holds the 5 raw factory fn seats.
pub struct TpLibHandler {
    /// Ground h:66 `void* tp_so_handle = nullptr` — output of
    /// dlopen(thirdparty.so). Raw seat, default null.
    pub tp_so_handle: *mut c_void,
    /// Ground h:67 `TpAppIdCreateCtxt tp_appid_create_ctxt = nullptr` —
    /// raw fn seat (typedef target unported, see module doc block).
    pub tp_appid_create_ctxt: Option<TpAppIdCreateCtxt>,
    /// Ground h:68 `TpAppIdCreateSession tp_appid_create_session =
    /// nullptr` — raw fn seat.
    pub tp_appid_create_session: Option<TpAppIdCreateSession>,
    /// Ground h:69 `TpAppIdPfini tp_appid_pfini = nullptr` — raw fn seat.
    pub tp_appid_pfini: Option<TpAppIdPfini>,
    /// Ground h:70 `TpAppIdTfini tp_appid_tfini = nullptr` — raw fn seat.
    pub tp_appid_tfini: Option<TpAppIdTfini>,
    /// Ground h:71 `TpMPInit tp_appid_mp_init = nullptr` — raw fn seat.
    pub tp_appid_mp_init: Option<TpMpInit>,
}

impl Default for TpLibHandler {
    /// Ground h:66-71: every field NSDMI-defaults to nullptr/None.
    fn default() -> Self {
        Self {
            tp_so_handle: std::ptr::null_mut(),
            tp_appid_create_ctxt: None,
            tp_appid_create_session: None,
            tp_appid_pfini: None,
            tp_appid_tfini: None,
            tp_appid_mp_init: None,
        }
    }
}

impl TpLibHandler {
    /// Ground h:56-59 `TpAppIdCreateSession tpsession_factory() const
    /// { return tp_appid_create_session; }` — returns the raw seat as-is
    /// (None until load_callback binds it).
    pub fn tpsession_factory(&self) -> Option<TpAppIdCreateSession> {
        self.tp_appid_create_session
    }

    /// Ground cc:40-82 `bool TPLibHandler::load_callback(const char*
    /// const path)`. `path` is the NUL-terminated C string the ground
    /// passes (`config.tp_appid_path.c_str()`, cc:94).
    ///
    /// GROUND-PRIVATE test seam: the ground declares load_callback in
    /// the private block (h:73); it is widened to `pub` here so the twin
    /// test can exercise the dlopen failure leg (the house test-seam
    /// widening posture).
    ///
    /// DOCUMENTED-DEFERRED legs (cites):
    /// * cc:46 APPID_LOG(nullptr, TRACE_ERROR_LEVEL, "Failed to load 3rd
    ///   party AppID library: %s - %s\n", path, dlerror()) — the port's
    ///   APPID_LOG trace wiring is not landed for this module
    ///   (user_data_map.rs:19 precedent). The dlerror() string face is
    ///   reachable via the declared extern; the LOG leg defers.
    /// * cc:73-74 APPID_LOG(nullptr, TRACE_ERROR_LEVEL, "AppId: Failed to
    ///   resolve symbol: %s %s\n", ...) — same deferral.
    pub fn load_callback(&mut self, path: &CStr) -> bool {
        // cc:42 `dlerror();` — clear any prior error state.
        let _ = unsafe { libc::dlerror() };
        // cc:43 `self->tp_so_handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);`
        let handle = unsafe { libc::dlopen(path.as_ptr(), RTLD_NOW | libc::RTLD_LOCAL) };
        // cc:44-48 null-check -> APPID_LOG error (deferred) + return false.
        if handle.is_null() {
            return false;
        }
        self.tp_so_handle = handle;

        // cc:65-79 the dlsym loop over the funcBinding[] table (cc:50-63).
        // The ground writes each resolved symbol through the void** face
        // (`*(void**)index->local_sym = dlsym(...)`, cc:69); the seat
        // mirror transmutes the raw dlsym pointer into the matching raw
        // fn-pointer slot — the same function-object face, typed per the
        // ground typedef (h:32-36).
        for binding in BINDINGS {
            let sym = unsafe { libc::dlsym(self.tp_so_handle, binding.lib_sym.as_ptr()) };
            if sym.is_null() {
                // cc:73-74 APPID_LOG error leg DOCUMENTED-DEFERRED (see
                // the method doc block).
                // cc:75-77 dlclose + handle null + return false.
                unsafe {
                    libc::dlclose(self.tp_so_handle);
                }
                self.tp_so_handle = std::ptr::null_mut();
                return false;
            }
            match binding.slot {
                BindingSlot::CreateCtxt => {
                    self.tp_appid_create_ctxt =
                        Some(unsafe { transmute::<*mut c_void, TpAppIdCreateCtxt>(sym) });
                }
                BindingSlot::CreateSession => {
                    self.tp_appid_create_session =
                        Some(unsafe { transmute::<*mut c_void, TpAppIdCreateSession>(sym) });
                }
                BindingSlot::MpInit => {
                    self.tp_appid_mp_init =
                        Some(unsafe { transmute::<*mut c_void, TpMpInit>(sym) });
                }
                BindingSlot::Pfini => {
                    self.tp_appid_pfini =
                        Some(unsafe { transmute::<*mut c_void, TpAppIdPfini>(sym) });
                }
                BindingSlot::Tfini => {
                    self.tp_appid_tfini =
                        Some(unsafe { transmute::<*mut c_void, TpAppIdTfini>(sym) });
                }
            }
        }

        // cc:81 `return true;`
        true
    }
}

/// Ground h:65 `static TPLibHandler* self;` + cc:37 `TPLibHandler*
/// TPLibHandler::self = nullptr;` — the raw static singleton seat
/// (heap_interface.rs:99 precedent). The ground is an unsynchronized
/// plain static pointer; the seat keeps that posture (no thread_local!).
static mut SELF: *mut TpLibHandler = std::ptr::null_mut();

/// Ground h:42-48 `TPLibHandler::get()`:
/// `if (self) return self; else return (self = new TPLibHandler());`.
/// Process-wide singleton accessor — repeated calls return the SAME
/// instance (the identity test pins this). Returns a shared reference;
/// the raw `new` seat is Box::into_raw (the ground's `new`).
pub fn tp_lib_handler_get() -> &'static TpLibHandler {
    let ptr = unsafe {
        if SELF.is_null() {
            SELF = Box::into_raw(Box::new(TpLibHandler::default()));
        }
        SELF
    };
    unsafe { &*ptr }
}

// Ground h:76 `TPAppidProfilerFunctions get_tp_appid_profiler_functions
// (bool is_profiling_enabled)` — DOCUMENTED-DEFERRED: the function is
// declared in the ground header but not defined in tp_lib_handler.cc
// (measured grep-0); the profiler-functions struct face rides
// tp_appid_module_api.rs:26-31 and the producer defers with the
// unported config/odp legs.