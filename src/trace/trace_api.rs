//! `trace/trace_api.h` (249 L, md5 `0fb2f730fc21f8f230d2e9adf75c8ac2`)
//! + `trace/trace_api.cc` (523 L, md5 `630c893a7808236f9d273bb94cfdc41a`).
//!
//! Unit 25: the TraceApi runtime core. The four THREAD_LOCAL statics
//! (cc:44-47) + update_constraints (cc:49-61) + get_constraints_generation
//! (cc:208-211) + trace_enabled (h :59-75) + the log dispatch (cc:170-183)
//! land ground-faithful. The module-vtable faces (global_init cc:63-68,
//! reset cc:70-75, capture_outputs cc:77-83) ride as CITED-DEV seams: they
//! need a TYPED `TraceModule*` from `PluginManager::get_module("trace")`,
//! but Rust stores opaque `*mut c_void` module pointers with no
//! type-erased vtable to dispatch through (the same unsound-downcast wall
//! as ModuleVirt::get_rules — module_manager.rs:60-90). The packet-thread
//! faces (thread_init cc:85-112, thread_reinit cc:137-168, thread_term
//! cc:114-127) ride as seams too: the TraceLoggerPlug set_timestamp /
//! set_ntuple / set_thread_type / set_instance_id vtable faces are not
//! landed on the Rust TraceLoggerManager (it carries opaque pointers).
//!
//! DEVIATIONS (CITED-DEV):
//! - `filter` (cc:185-206) is NOT landed: it walks the full snort::Packet
//!   (p.pkth DAQ flags, p.flow, filtering_state) under the 22b
//!   cite-never-carry mirror law — the full Packet owner never lands, so
//!   the constraint-filter face rides its landed consumer (packet_tracer
//!   .rs:428 `constraints.packet_match(p.pkt)`), not a Packet walk here.
//! - The C `trace_vprintf` family (h :79-235, cc:218-283) is a printf-
//!   format macro/template surface with ZERO Rust callers; it rides as a
//!   documented DEFER (the Rust trace logging goes through the landed
//!   tracer/log engine, not C varargs).
//! - `clear_all_traces` (cc:129-135) rides the `set_trace` seam (no Module*
//!   options registry — same wall as TraceConfig::set_trace).

use std::cell::RefCell;

use crate::trace::trace::Trace;

thread_local! {
    /// cc:45 `static THREAD_LOCAL uint8_t g_constraints_generation = 0;`
    static G_CONSTRAINTS_GENERATION: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    /// cc:44 `static THREAD_LOCAL PacketConstraints* g_packet_constraints = nullptr;`
    /// — Rust rides the constraint as an owned Option (the ground raw ptr is
    /// only ever dereferenced or nulled, never aliased).
    static G_PACKET_CONSTRAINTS: RefCell<Option<crate::packet_io::packet_constraints::PacketConstraints>> =
        const { RefCell::new(None) };
    /// cc:46 `static THREAD_LOCAL std::vector<TraceLoggerPlug*>* g_trace_logger_plug = nullptr;`
    /// — the logger-plug vector; the plug vtable faces are not landed, so
    /// this stays an empty seat (the log dispatch iterates it as ground does).
    static G_TRACE_LOGGER_PLUG: RefCell<Vec<*mut std::ffi::c_void>> = const { RefCell::new(Vec::new()) };
    /// cc:47 `static THREAD_LOCAL bool g_trace_initialized = false;`
    static G_TRACE_INITIALIZED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// cc:49-61 `update_constraints(PacketConstraints* new_cs)`. Ground bumps the
/// generation when the pointer flips null<->non-null OR the pointed values
/// differ; Rust rides the owned Option (None = ground nullptr).
fn update_constraints(new_cs: Option<&crate::packet_io::packet_constraints::PacketConstraints>) {
    let cur = G_PACKET_CONSTRAINTS.with(|c| c.borrow().clone());
    let both_null = cur.is_none() && new_cs.is_none();
    if both_null {
        return; // cc:51-52
    }

    let different_constraints = cur.is_some()
        && new_cs.is_some()
        && !cur.as_ref().unwrap().eq_masked(new_cs.unwrap()); // cc:54-55 the == twin

    if cur.is_none() || new_cs.is_none() || different_constraints {
        G_CONSTRAINTS_GENERATION.with(|g| g.set(g.get().wrapping_add(1))); // cc:57-58
    }

    let new_cs_cloned = new_cs.cloned();
    G_PACKET_CONSTRAINTS.with(|c| *c.borrow_mut() = new_cs_cloned); // cc:60
}

/// h :52 `static uint8_t get_constraints_generation()`. cc:208-211.
pub fn get_constraints_generation() -> u8 {
    G_CONSTRAINTS_GENERATION.with(|g| g.get())
}

/// h :59-75 `trace_enabled(trace, trace_option_id, log_level, p)`. The
/// constraint-filter packet leg (h :70-74) rides the DEFER filter seam —
/// with no Packet walk landed, the generation-cache path degenerates to the
/// `trace->enabled` gate alone (the p==null face, h :67-68, is exact).
pub fn trace_enabled(trace: Option<&Trace>, trace_option_id: u8, log_level: u8) -> bool {
    match trace {
        None => false, // h :64 !trace
        Some(t) => t.enabled(trace_option_id, log_level), // h :64 trace->enabled(...)
    }
}

/// cc:170-183 `TraceApi::log`. Iterates the logger-plug vector and calls
/// each plug's log face. The plug vtable is not landed, so the iteration
/// runs ground's shape over the (empty) seat — no observable output until
/// the TraceLoggerPlug faces land.
pub fn log(_log_msg: &str, _name: &str, _log_level: u8, _trace_option: &str) {
    G_TRACE_LOGGER_PLUG.with(|plugs| {
        let plugs = plugs.borrow();
        for _plug in plugs.iter() {
            // cc:177-179 tracer_plugin->log(...) — DEFER: plug vtable not landed.
        }
    });
}

/// cc:129-135 `clear_all_traces()` — rides the `set_trace` seam (no Module*
/// options registry). Documented no-op.
fn clear_all_traces() {
    // DEFER: needs Module::set_trace through the registry.
}

/// cc:85-112 `thread_init(const TraceConfig*)` — SEAM (CITED-DEV): the
/// TraceLoggerPlug set_timestamp/set_ntuple/set_thread_type/set_instance_id
/// vtable faces are not landed. The constraint-update + setup_module_trace
/// legs ride (they need only the TraceConfig + the landed TLS core).
pub fn thread_init(trace_config: &crate::trace::trace_config::TraceConfig) {
    if G_TRACE_INITIALIZED.with(|f| f.get()) {
        return; // cc:87-88
    }
    G_TRACE_INITIALIZED.with(|f| f.set(true)); // cc:90

    // cc:92-108: logger-plug build — DEFER (plug vtable not landed).

    update_constraints(trace_config.constraints.as_deref()); // cc:110
    trace_config.setup_module_trace(); // cc:111
}

/// cc:137-168 `thread_reinit(const TraceConfig*)` — SEAM (CITED-DEV): same
/// plug-vtable wall. The is_configured gate + clear_all_traces early-return
/// and the constraint leg ride.
pub fn thread_reinit(trace_config: &crate::trace::trace_config::TraceConfig) {
    G_TRACE_LOGGER_PLUG.with(|plugs| plugs.borrow_mut().clear()); // cc:139-140

    if !trace_config.is_configured() {
        clear_all_traces(); // cc:142-146
        return;
    }

    // cc:147-165: logger-plug build — DEFER (plug vtable not landed).

    update_constraints(trace_config.constraints.as_deref()); // cc:166
    trace_config.setup_module_trace(); // cc:167
}

/// cc:114-127 `thread_term()` — SEAM (CITED-DEV): the main-thread
/// clear_all_traces leg rides the set_trace seam; the TLS reset rides.
pub fn thread_term() {
    G_PACKET_CONSTRAINTS.with(|c| *c.borrow_mut() = None); // cc:116
    G_TRACE_LOGGER_PLUG.with(|plugs| {
        let mut plugs = plugs.borrow_mut();
        plugs.clear(); // cc:117-122
    });
    G_TRACE_INITIALIZED.with(|f| f.set(false)); // cc:123

    // cc:125-126: main-thread clear_all_traces — DEFER (set_trace seam).
}

/// cc:63-68 `global_init()` — SEAM (CITED-DEV): needs a typed TraceModule*
/// from PluginManager::get_module("trace") (opaque *mut c_void, no vtable).
pub fn global_init() {
    // DEFER: needs the typed TraceModule downcast.
}

/// cc:70-75 `reset()` — SEAM (CITED-DEV): same typed-module wall.
pub fn reset() {
    // DEFER: needs the typed TraceModule downcast.
}

/// cc:77-83 `capture_outputs(SnortConfig*)` — SEAM (CITED-DEV): same
/// typed-module wall + the TraceLoggerManager::instantiate_default_loggers
/// raw-pointer face.
pub fn capture_outputs() {
    // DEFER: needs the typed TraceModule downcast.
}

// cc:185-206 `filter(const Packet&)` — NOT landed (22b cite-never-carry:
// the full snort::Packet owner never lands; the constraint-filter face
// rides its landed consumer packet_tracer.rs:428 `constraints.packet_match`).