//! Port map of snort3 src/mitigator/mitigator_context_processor.cc (90 L,
//! md5 8de0b805df1ae1bd82e97e3343b35603) + .h (51 L, md5 543dcf99b44b912c60566466d8554728).
//! Row 107 — opens the mitigator/ chapter. The dependency face
//! mitigator/mitigator_types.h (87 L, md5 301c95256002521be059719f5be0eaf1)
//! rides its struct faces below; the C names ride VERBATIM (misc9 :461).
//!
//! The three C static function-local seats ride ONCE-LOCK seats: the global
//! context is its OWN OnceLock (cc:29-:33 — global_context() takes NO lock in
//! C, cc:47-:50), and the module registry is a SECOND OnceLock<Mutex<...>>
//! (cc:35-:45 — the C mutex guards ONLY the map, never the global context).
//! The framework survivor-subscriptions REG seat is the precedent (the citation
//! never NAMES the landmine face — the o-tree p13 trio gate).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, atomic::{AtomicBool, AtomicU32, Ordering}};

/// mitigator_types.h:36-:40 — enum class MitigationAction : uint32_t.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum MitigationAction
{
    Undefined = 1 << 0,
    Ignore    = 1 << 1,
    Drop      = 1 << 2,
    Block     = 1 << 3,
    Abort     = 1 << 4,
}

/// mitigator_types.h:42-:46 — struct MitigationPolicy.
#[derive(Clone, Copy, Debug)]
pub struct MitigationPolicy
{
    pub action: MitigationAction,
    pub threshold: u32,
}

/// mitigator_types.h:65-:69 — struct MitigationGlobalContext (cc:29-:33 seat).
#[derive(Default)]
pub struct MitigationGlobalContext
{
    pub signals_handled: AtomicU32,
    pub enabled: AtomicBool,
}

/// mitigator_types.h:71-:77 — struct MitigationModuleContext. The manual
/// Clone impl (not #[derive(Clone)]) exists because AtomicU32 does not
/// implement Clone; the signals_handled counter is copied by VALUE at the
/// read face (C returns a pointer to the ORIGINAL — the clone deviation is
/// cited on get_module_context / take_module_context above).
pub struct MitigationModuleContext
{
    pub module: String,
    pub enabled: bool,
    pub abort_on_flags: u32,
    pub signals_handled: AtomicU32,
    pub policy: Option<Box<MitigationPolicy>>,
}

impl Clone for MitigationModuleContext
{
    fn clone(&self) -> Self
    {
        MitigationModuleContext {
            module: self.module.clone(),
            enabled: self.enabled,
            abort_on_flags: self.abort_on_flags,
            signals_handled: AtomicU32::new(self.signals_handled.load(Ordering::Relaxed)),
            policy: self.policy.clone(),
        }
    }
}

/// cc:29-:33 — s_global_ctx(): a plain static struct, NO mutex in C.
static GLOBAL_CTX: OnceLock<MitigationGlobalContext> = OnceLock::new();

fn global_ctx() -> &'static MitigationGlobalContext
{
    GLOBAL_CTX.get_or_init(MitigationGlobalContext::default)
}

/// cc:35-:39 + cc:41-:45 — s_module_ctxs() + s_modules_mutex(): the map and
/// its guard ride ONE OnceLock<Mutex<...>> seat.
static MODULE_CTXS: OnceLock<Mutex<HashMap<String, MitigationModuleContext>>> = OnceLock::new();

fn module_ctxs() -> &'static Mutex<HashMap<String, MitigationModuleContext>>
{
    MODULE_CTXS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// mitigator_context_processor.h:36-:49 — class MitigationContextProcessor
/// (all-static faces; the C class body is stateless).
pub struct MitigationContextProcessor;

impl MitigationContextProcessor
{
    /// cc:47-:50 — global_context(). C returns `MitigationGlobalContext*` with
    /// NO lock taken; the static seat outlives every caller, so the Rust face
    /// rides a `&'static` reference — faithful, no deviation.
    pub fn global_context() -> &'static MitigationGlobalContext
    {
        global_ctx()
    }

    /// cc:52-:58 — get_module_context(). C locks, finds, and returns
    /// `const MitigationModuleContext*` (the pointer outlives the lock because
    /// the map is static). DEVIATION (structurally forced): a borrowed reference
    /// into a Mutex-guarded heap map cannot escape the guard in safe Rust, so
    /// the face rides an OWNED CLONE. No landed caller mutates through the
    /// returned pointer (C:55-:57 returns `.get()`, never a transfer), so the
    /// clone is semantically equivalent for every observable use.
    pub fn get_module_context(module: &str) -> Option<MitigationModuleContext>
    {
        let guard = module_ctxs().lock().unwrap();
        guard.get(module).cloned()
    }

    /// cc:60-:66 — take_module_context(). C:60-:66 is BYTE-IDENTICAL to
    /// C:52-:58 except the return type (`MitigationModuleContext*` vs
    /// `const MitigationModuleContext*`); it does NOT remove or transfer the
    /// entry — the map keeps owning. Same clone deviation as get_module_context.
    pub fn take_module_context(module: &str) -> Option<MitigationModuleContext>
    {
        let guard = module_ctxs().lock().unwrap();
        guard.get(module).cloned()
    }

    /// cc:68-:75 — emplace_context(). C:74 uses `emplace` (no overwrite on a
    /// duplicate key); the Rust `entry().or_insert()` matches that semantics.
    pub fn emplace_context(module_name: String, enabled: bool)
    {
        let ctx = MitigationModuleContext {
            module: module_name.clone(),
            enabled,
            abort_on_flags: 0,
            signals_handled: AtomicU32::new(0),
            policy: None,
        };
        let mut guard = module_ctxs().lock().unwrap();
        guard.entry(module_name).or_insert(ctx);
    }

    /// cc:77-:88 — get_supported_modules(). C returns `vector<string_view>`
    /// (borrowed views into the map keys). DEVIATION (structurally forced):
    /// the views would borrow the Mutex-guarded map, so the face rides cloned
    /// owned Strings. The key SET is identical.
    pub fn get_supported_modules() -> Vec<String>
    {
        let guard = module_ctxs().lock().unwrap();
        guard.keys().cloned().collect()
    }
}
