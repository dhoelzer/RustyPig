//! `managers/event_manager.h` (75 L, md5 `e3f1dd80478e29b406ac46a484cdc341`).
//!
//! Factory for Loggers. OutputSet is a group of Loggers that can be attached to external data.
//! Also provides runtime logging.
//! Ground: `/opt/data/snort3-src/src/managers/event_manager.h`.
//!
//! Deviations:
//! - The C `EventManager` class — the Rust landing integrates this into this module.
//! - `Logger`, `LogApi`, `Module`, `SnortConfig`, `Packet`, `Event`, `OutputSet` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.
//! - The landed `instantiate`/`open_outputs`/`close_outputs` legs use an
//!   ENUM dispatch (`InstantiatedLogger`) instead of ground's polymorphic
//!   `Logger*`: the framework `Logger` trait is `Send`
//!   (framework/logger.rs:29) while every `TextLog` handle carries
//!   `Rc<RefCell<Vec<u8>>>` (text_log.rs:45 `StdoutSink`) — `Rc` is NOT
//!   `Send`, so `Box<dyn Logger>` cannot compile. The constructor seat for
//!   ground's `p->api->ctor(mod)` (event_manager.cc:150; the ctor/dtor
//!   pointers are deferred per framework/logger.rs:65-68) rides a
//!   name-keyed factory registry populated by `load_loggers()`.
//! - The `instantiate` face takes `(name: &str, output_flags: u32)` instead
//!   of ground's `(const char*, SnortConfig*)`: the port has no `SnortConfig`
//!   handle at the static call site, so the two fields ground reads
//!   (the output name + the OUTPUT_FLAG__ALERTS prefix rule, cc :163) ride
//!   directly. The `sc->output = name = p->api->base.name` re-store (cc :166)
//!   and the `ModuleManager::set_defaults` leg (cc :179 — DEFERRED at
//!   managers/module_manager.rs:203, needs `Module::verified_begin/end`) are
//!   SEATED (documented at the call).

use std::cell::RefCell;
use std::collections::HashMap;
use std::os::raw::c_void;

use crate::loggers::alert_fast::FastLogger;

/// `OUTPUT_TYPE_FLAG__NONE` (event_manager.h:31).
pub const OUTPUT_TYPE_FLAG__NONE: u32 = 0x0;

/// `OUTPUT_TYPE_FLAG__ALERT` (event_manager.h:32).
pub const OUTPUT_TYPE_FLAG__ALERT: u32 = 0x1;

/// `OUTPUT_TYPE_FLAG__LOG` (event_manager.h:33).
pub const OUTPUT_TYPE_FLAG__LOG: u32 = 0x2;

/// `Output` class (event_manager.cc:39-54).
/// Wraps LogApi and Logger handler.
/// U51: made `pub` so PluginManager's pin deleter can `Box::from_raw` it
/// (mirrors ground `delete pin` polymorphism, plugin_manager.cc:172).
pub struct Output {
    #[allow(dead_code)]
    api: *const c_void,      // const LogApi*
    #[allow(dead_code)]
    handler: *mut c_void,    // Logger*
}

impl Output {
    fn new(api: *const c_void) -> Self {
        Self { api, handler: std::ptr::null_mut() }
    }
}

/// `InstantiatedLogger` — the Rust seat for ground's polymorphic
/// `list<Logger*> outputs` (event_manager.cc:58-61). Enum dispatch per the
/// module-deviation note above (the `Logger: Send` bound vs `Rc`-carrying
/// `TextLog`). One variant per landed logger body; `open`/`close` ride the
/// ground cc :190-:200 faces.
pub enum InstantiatedLogger {
    /// loggers/alert_fast.cc:263-280 (class FastLogger : public Logger).
    Fast(FastLogger),
    /// Placeholder for logger families whose body has not landed yet.
    /// open()/close() are no-ops; the file-create contract is carried by
    /// the landed families only.
    Noop,
}

impl InstantiatedLogger {
    /// cc :190-:194 `open_outputs`: `for (auto p : s_loggers.outputs) p->open();`
    pub fn open(&mut self, ts: &crate::main::thread::ThreadState, conf: &crate::main::thread::NamingConfig) {
        match self {
            InstantiatedLogger::Fast(l) => l.open(ts, conf),
            InstantiatedLogger::Noop => {}
        }
    }

    /// cc :196-:200 `close_outputs`: `for (auto p : s_loggers.outputs) p->close();`
    pub fn close(&mut self) {
        match self {
            InstantiatedLogger::Fast(l) => l.close(),
            InstantiatedLogger::Noop => {}
        }
    }
}

/// `OutputSet` struct (event_manager.cc:58-61).
/// List of Logger pointers.
struct OutputSet {
    outputs: Vec<InstantiatedLogger>,  // ground: list<Logger*> (event_manager.cc:60)
}

impl OutputSet {
    fn new() -> Self {
        Self { outputs: Vec::new() }
    }
}

thread_local! {
    /// Static s_loggers (event_manager.cc:63).
    static S_LOGGERS: RefCell<OutputSet> = RefCell::new(OutputSet::new());
    
    /// Static alert_enabled (event_manager.cc:65).
    static ALERT_ENABLED: RefCell<bool> = RefCell::new(true);
    
    /// Static log_enabled (event_manager.cc:66).
    static LOG_ENABLED: RefCell<bool> = RefCell::new(true);

    /// The Rust seat for ground's `p->api->ctor(mod)` constructor face
    /// (event_manager.cc:150). The ctor/dtor function pointers are deferred
    /// (framework/logger.rs:65-68), so the landed constructors ride a
    /// name-keyed registry: name -> (OUTPUT_TYPE_FLAG__*, ctor seat).
    /// Populated by `loggers::load_loggers()` (loggers.cc:40-67).
    static LOGGER_FACTORIES: RefCell<HashMap<String, (u32, fn() -> Box<InstantiatedLogger>)>> =
        RefCell::new(HashMap::new());
}

/// Register a logger constructor (the Rust seat for ground's
/// `LogApi` ctor/dtor pointers — framework/logger.rs:65-68). Called by
/// `loggers::load_loggers()` once per landed logger body.
pub fn register_logger(name: &str, flags: u32, factory: fn() -> Box<InstantiatedLogger>) {
    LOGGER_FACTORIES.with(|m| {
        m.borrow_mut().insert(name.to_string(), (flags, factory));
    });
}

/// `EventManager` (event_manager.h:43-72).
/// Factory for Loggers.
pub struct EventManager {
    // Stub: C integration point.
}

impl EventManager {
    /// `get_interface` (event_manager.h:46).
    /// Ground: event_manager.cc:73-77
    /// Creates Output wrapper for LogApi.
    pub fn get_interface(api: *const c_void) -> *mut c_void {
        if api.is_null() {
            return std::ptr::null_mut();
        }
        let output = Box::new(Output::new(api));
        Box::into_raw(output) as *mut c_void
    }

    /// `release_plugins` (event_manager.h:47).
    /// Ground: event_manager.cc:79-82
    /// Clears the logger list.
    pub fn release_plugins() {
        S_LOGGERS.with(|loggers| {
            loggers.borrow_mut().outputs.clear();
        });
    }

    /// `instantiate` (event_manager.h:49).
    /// Ground: event_manager.cc:158-185 `EventManager::instantiate(const
    /// char* name, SnortConfig* sc)`.
    ///
    /// The command-line face: `s_loggers.outputs.clear()` ("override prior
    /// outputs — last cmdline option wins", cc :162), the OUTPUT_FLAG__ALERTS
    /// prefix rule (cc :163 — `OUTPUT_FLAG__ALERTS` is 0x0000_0400,
    /// snort_configp.rs:187, NOT the 0x0100 the task brief guessed; 0x0100
    /// is OUTPUT_FLAG__ALERT_IFACE), the `get_out(name, pfx)` lookup
    /// (exact name first, then `pfx`+name — cc :95-:107), then the
    /// enabled-gate + ctor leg (cc :136-:155).
    ///
    /// DEVIATIONS (documented): the `ParseError("unknown logger %s")` leg
    /// (cc :167-:170) is SEATED — no `LogEngine` reaches this static face,
    /// so the port returns silently; the `sc->output = name =
    /// p->api->base.name` re-store (cc :166) is SEATED (no `SnortConfig`
    /// handle here); `ModuleManager::set_defaults` (cc :179) is SEATED
    /// (managers/module_manager.rs:203 DEFERRED).
    pub fn instantiate(name: &str, output_flags: u32) {
        // cc :162 "// override prior outputs — last cmdline option wins"
        S_LOGGERS.with(|s| s.borrow_mut().outputs.clear());

        // cc :163 `const char* pfx = (sc->output_flags & OUTPUT_FLAG__ALERTS) ? "alert_" : "log_";`
        let pfx = if output_flags & crate::main::snort_configp::OUTPUT_FLAG__ALERTS != 0 {
            "alert_"
        } else {
            "log_"
        };

        // cc :164 `Output* p = get_out(name, pfx);` — the cc :95-:107 walk:
        // exact key first, then (only when the key does not already carry
        // the prefix) `pfx` + key.
        let mut key: Option<String> = None;
        if LOGGER_FACTORIES.with(|m| m.borrow().contains_key(name)) {
            key = Some(name.to_string());
        } else if !name.starts_with(pfx) {
            let alt = format!("{pfx}{name}");
            if LOGGER_FACTORIES.with(|m| m.borrow().contains_key(&alt)) {
                key = Some(alt);
            }
        }
        let Some(key) = key else {
            // cc :167-:170 ParseError("unknown logger %s", name) — SEATED
            // (no LogEngine at this face; the port returns silently).
            return;
        };

        let (flags, factory) = LOGGER_FACTORIES.with(|m| *m.borrow().get(&key).unwrap());

        // cc :140-:145 the enabled gate:
        //   bool enabled = false;
        //   if ((p->api->flags & OUTPUT_TYPE_FLAG__ALERT) && alert_enabled) enabled = true;
        //   if ((p->api->flags & OUTPUT_TYPE_FLAG__LOG) && log_enabled) enabled = true;
        //   if (!enabled) return;
        let alert_enabled = ALERT_ENABLED.with(|f| *f.borrow());
        let log_enabled = LOG_ENABLED.with(|f| *f.borrow());
        let enabled = (flags & OUTPUT_TYPE_FLAG__ALERT != 0 && alert_enabled)
            || (flags & OUTPUT_TYPE_FLAG__LOG != 0 && log_enabled);
        if !enabled {
            return;
        }

        // cc :150 `p->handler = p->api->ctor(mod);` — the ctor seat
        // (framework/logger.rs:65-68 defers the ctor/dtor pointers; the
        // factory registry IS the landed ctor face).
        let logger = factory();
        // cc :154 `s_loggers.outputs.emplace_back(p->handler);`
        S_LOGGERS.with(|s| s.borrow_mut().outputs.push(*logger));
    }

    /// `add_output` (event_manager.h:51).
    pub fn add_output(_output_set: *mut *mut c_void, _logger: *mut c_void) {
        // Stub: C integration point.
    }

    /// `copy_outputs` (event_manager.h:52).
    pub fn copy_outputs(_dst: *mut c_void, _src: *const c_void) {
        // Stub: C integration point.
    }

    /// `release_outputs` (event_manager.h:53).
    pub fn release_outputs(_output_set: *mut c_void) {
        // Stub: C integration point.
    }

    /// `open_outputs` (event_manager.h:55).
    /// Ground: event_manager.cc:190-194 — called from the analyzer thread
    /// init (analyzer.cc:686, between HighAvailabilityManager::thread_init
    /// and FileService::thread_init).
    pub fn open_outputs(ts: &crate::main::thread::ThreadState, conf: &crate::main::thread::NamingConfig) {
        S_LOGGERS.with(|s| {
            for l in s.borrow_mut().outputs.iter_mut() {
                l.open(ts, conf); // cc :192 `p->open();`
            }
        });
    }

    /// true iff a critical logger open recorded a pending Fatal::Quitting
    /// (log/text_log.rs open_log_file). The production bin checks this
    /// right after `open_outputs` — ground's FatalError is [[noreturn]] +
    /// _exit(1) (messages.cc:294-304), and a critical logger open failure
    /// (e.g. `-l <file>` resolving to <file>/alert_fast.txt, ENOTDIR) must
    /// terminate the process loudly, not run to completion silently.
    pub fn critical_log_open_fatal() -> bool {
        crate::log::text_log::critical_log_open_fatal()
    }

    /// `close_outputs` (event_manager.h:56).
    /// Ground: event_manager.cc:196-200.
    pub fn close_outputs() {
        S_LOGGERS.with(|s| {
            for l in s.borrow_mut().outputs.iter_mut() {
                l.close(); // cc :198 `p->close();`
            }
        });
    }

    /// `reload_outputs` (event_manager.h:57).
    pub fn reload_outputs() {
        // Stub: C integration point.
    }

    /// `call_alerters` (event_manager.h:59).
    pub fn call_alerters(
        _output_set: *const c_void,
        _packet: *mut c_void,
        _message: *const i8,
        _event: *const c_void,
    ) {
        // Stub: C integration point.
    }

    /// `call_loggers` (event_manager.h:60).
    pub fn call_loggers(
        _output_set: *const c_void,
        _packet: *mut c_void,
        _message: *const i8,
        _event: *mut c_void,
    ) {
        // Stub: C integration point.
    }

    /// `enable_alerts` (event_manager.h:62).
    /// Ground: event_manager.cc:230-232
    /// Sets the alert_enabled flag.
    pub fn enable_alerts(b: bool) {
        ALERT_ENABLED.with(|flag| {
            *flag.borrow_mut() = b;
        });
    }

    /// `enable_logs` (event_manager.h:63).
    /// Ground: event_manager.cc:234-236
    /// Sets the log_enabled flag.
    pub fn enable_logs(b: bool) {
        LOG_ENABLED.with(|flag| {
            *flag.borrow_mut() = b;
        });
    }
}

/// FIX (alert-fire defect): fire one matched proto/port-only rule through
/// every opened FastLogger in the thread-local `S_LOGGERS` set.
///
/// The ported detection ladder (`de_inspect`) can never alert — the search
/// engine is unported — so `spine_world.rs::dispatch_detection_inspect`
/// runs `detection::matcher::match_rules` and feeds each
/// (message, gid, sid, rev) here. The FastLogger body is reached through
/// `InstantiatedLogger::Fast` (event_manager.rs:66); `OutputSet` is
/// module-private, so this face lives in this module.
pub fn fire_alerts(
    msg: &str,
    gid: u32,
    sid: u32,
    rev: u32,
    pkt_data: Option<&[u8]>,
    pkt_len: u32,
) {
    S_LOGGERS.with(|set| {
        let mut set = set.borrow_mut();
        for out in set.outputs.iter_mut() {
            if let InstantiatedLogger::Fast(l) = out {
                fire_one_fast(l, msg, gid, sid, rev, pkt_data, pkt_len);
            }
        }
    });
}

/// Fire one alert through one FastLogger. The ported `FastLogger::alert`
/// (alert_fast.rs:231) forwards the message through the `out` callback and
/// emits `"\n"`; the ground's `[**] [gid:sid:rev] ` prefix is written inside
/// `FastLogger::log_data` (alert_fast.cc:350/:362), which is NOT ported — so
/// the caller formats the full ground-style line.
///
/// FIX (unit D2): `rev` now rides in from the matched rule instead of being
/// hardcoded to 0. Ground prints the rule's real revision —
/// alert_fast.cc:353-354 `TextLog_Print(fast_log, "[%u:%u:%u] ", gid, sid,
/// rev)` where rev comes from `event.get_sig_ids(gid, sid, rev)`
/// (event.cc:106-108), which reads `sig_info.rev` populated at parse time
/// (ips_rev.cc:82-85 rev_ctor -> IpsOption::set_rev). The port's parse-side
/// gap was that the `-R` aux leg registered only sid/gid/msg in opt_keywords,
/// so `rev` never reached sigInfo.rev; the aux leg now registers the full
/// meta list (parse_rule.rs, mirroring the builtin leg's
/// `["sid","gid","msg","rev","priority"]`).
fn fire_one_fast(
    l: &mut FastLogger,
    msg: &str,
    gid: u32,
    sid: u32,
    rev: u32,
    pkt_data: Option<&[u8]>,
    pkt_len: u32,
) {
    use crate::events::event::Event;

    // The rule tokenizer keeps the msg option's surrounding double-quotes
    // (ground parse_stream.cc case 0 appends the opening quote, case 3 the
    // closing one), so `msg:"TEST ALERT"` lands sigInfo.message as
    // `"\"TEST ALERT\""`. The alert-fire gate pins the needle as
    // `[gid:sid:rev] TEST ALERT` with NO quotes, so strip one matching
    // leading/trailing quote pair here at the format site — deliberately
    // kept local to the alert line, NOT pushed into the shared
    // tokenizer/parse/meta plumbing, so a rule author's msg is untouched
    // everywhere else. A message without surrounding quotes is left
    // untouched.
    let msg_shown = msg
        .strip_prefix('"')
        .and_then(|m| m.strip_suffix('"'))
        .unwrap_or(msg);
    // FIX (unit D2): the third field is the rule's real `rev`, not a
    // hardcoded 0. Ground: alert_fast.cc:353-354
    // `TextLog_Print(fast_log, "[%u:%u:%u] ", gid, sid, rev)`.
    let line = format!("[**] [{}:{}:{}] {}", gid, sid, rev, msg_shown);

    // The logger's own `fast_log` TextLog is the only output channel:
    // `alert`'s `out: &mut dyn FnMut(&str)` is the contract (alert_fast.rs
    // :231-256 — TextLog writes happen through it). FastLogger's fields are
    // all pub; the handle is TAKEN out first so the out-closure can capture
    // it without a double-borrow of `l`, then restored. `now`/`eng` are the
    // local seats `FastLogger::open` itself drops after init
    // (alert_fast.rs:191-214); write/flush only need them threaded through.
    let mut txt = l.fast_log.take();
    let mut now: crate::log::text_log::Clock = Box::new(|| 0);
    let mut eng = crate::log::messages::LogEngine::default();

    l.alert(pkt_data, pkt_len, Some(&line), &Event::new(), &mut |s| {
        if let Some(t) = txt.as_mut() {
            let _ = t.write(s, s.len() as i64, &mut now, &mut eng);
        }
    });
    if let Some(t) = txt.as_mut() {
        let _ = t.flush(&mut now, &mut eng);
    }
    l.fast_log = txt;
}