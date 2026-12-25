//! Extractor service substrate — ported from network_inspectors/extractor/
//! extractor_service.h:44-96 (the ExtractorService base class).
//!
//! GROUND PATTERN (extractor_service.h:44-96):
//!   class ExtractorService {
//!       virtual const snort::Connector::ID& internal_tinit() = 0;   // h:69
//!       virtual const snort::Connector::ID& get_log_id() = 0;       // h:70
//!       virtual void show_options(std::string&) const { }           // h:71
//!       std::vector<ExtractorEvent*> handlers;                      // h:85
//!       static ExtractorService* make_service(Extractor&, const ServiceConfig&); // h:46
//!   };
//!
//! The 10 per-protocol ExtractorService subclasses (Http/Ssh/Ftp/Ssl/Conn/
//! Dns/Quic/File/Builtin/IpsUser) are NOT ported here — they are units 12+.
//! This unit lands the TRAIT FACE + DISPATCH SEAT + FACTORY SKELETON only.

use crate::framework::connector::ConnectorId;

/// Ground: the ExtractorService virtual face (extractor_service.h:44-96).
///
/// Uniform `&mut self` receiver (the faithful superset of the C non-const
/// virtuals; house precedent: ModuleVirt at framework/module.rs:138).
/// Default methods mirror the ground's base-class defaults.
pub trait ExtractorServiceFace {
    /// Ground h:69: `virtual const snort::Connector::ID& internal_tinit() = 0;`
    ///
    /// PURE VIRTUAL in the ground. The port's default is a documented-deferred
    /// seat: the 10 per-protocol subclasses (units 12+) override this to
    /// return their protocol's Connector::ID. Until then the default returns
    /// the ground's null id (ConnectorId::NULL).
    fn internal_tinit(&mut self) -> ConnectorId {
        ConnectorId::NULL
    }

    /// Ground h:70: `virtual const snort::Connector::ID& get_log_id() = 0;`
    ///
    /// PURE VIRTUAL in the ground. Same documented-deferred seat as
    /// internal_tinit; the default returns ConnectorId::NULL.
    fn get_log_id(&mut self) -> ConnectorId {
        ConnectorId::NULL
    }

    /// Ground h:71: `virtual void show_options(std::string&) const { }`
    ///
    /// Default no-op (base-class behavior). The C `std::string&` out-param
    /// rides `&mut String`.
    fn show_options(&mut self, _out: &mut String) {}
}

/// Ground: `class ExtractorService` (extractor_service.h:44) — the service
/// base. DEVIATION: the ground is a polymorphic base with 10 subclasses; the
/// port represents the virtual face via the ExtractorServiceFace trait above
/// and this concrete struct as the dispatch seat holder. The ground's
/// `std::vector<ExtractorEvent*> handlers;` (h:85) rides a Vec of trait
/// objects (the per-protocol handler bodies are units 12+).
pub struct ExtractorService {
    /// Ground h:85: `std::vector<ExtractorEvent*> handlers;`
    /// The port rides Vec<Box<dyn ...>>; the 10 per-protocol handler bodies
    /// (units 12+) push into this seat. Empty until they land.
    pub handlers: Vec<Box<dyn ExtractorEventDispatch>>,

    /// Ground h:88: `const uint32_t tenant_id;`
    pub tenant_id: u32,

    /// Ground h:89: `std::vector<std::string> fields;`
    pub fields: Vec<String>,

    /// Ground h:90: `std::vector<std::string> events;`
    pub events: Vec<String>,

    /// Ground h:92: `const ServiceType type;`
    pub service_type: crate::network_inspectors::extractor::extractor_enums::ServiceType,
}

/// Ground: the ExtractorEvent handler dispatch face used by the service's
/// handler vector. This is the LEVEL-2 virtual surface (extractors.h:86/182)
/// the service dispatches through (extractor_service.cc:73-87:
/// `handler->tinit(logger, &service_id)` + `handler->get_field_names()`).
///
/// DEVIATION: the ground's ExtractorEvent is a concrete class in the port
/// (extractors.rs:385) with its own inherent get_field_names; this trait
/// gives the service's handler vector a uniform dispatch face. The 10
/// per-protocol handler bodies (units 12+) impl this trait.
pub trait ExtractorEventDispatch {
    /// Ground extractor_service.cc:83: `handler->get_field_names()`
    fn get_field_names(&mut self) -> Vec<&'static str>;
}

impl ExtractorService {
    /// Ground h:60-:63: the protected ctor `ExtractorService(uint32_t tenant,
    /// const std::vector<std::string>& fields, const std::vector<std::string>&
    /// events, const ServiceBlueprint& srv_bp, ServiceType, Extractor& ins)`.
    /// DEVIATION: the ServiceBlueprint + Extractor faces are not ported; the
    /// port ctor takes the landed faces (tenant, fields, events, service_type).
    pub fn new(
        tenant_id: u32,
        fields: Vec<String>,
        events: Vec<String>,
        service_type: crate::network_inspectors::extractor::extractor_enums::ServiceType,
    ) -> Self {
        Self {
            handlers: Vec::new(),
            tenant_id,
            fields,
            events,
            service_type,
        }
    }

    /// Ground h:64: `uint32_t get_tenant() const { return tenant_id; }`
    pub fn get_tenant(&self) -> u32 {
        self.tenant_id
    }

    /// Ground h:65: `const std::vector<std::string>& get_events() const`
    pub fn get_events(&self) -> &Vec<String> {
        &self.events
    }

    /// Ground h:66: `const std::vector<std::string>& get_fields() const`
    pub fn get_fields(&self) -> &Vec<String> {
        &self.fields
    }
}

/// Ground: `static ExtractorService* make_service(Extractor& ins, const
/// ServiceConfig& cfg)` (extractor_service.h:46; body extractor_service.cc:
/// 114-150). The ground is a C++ switch on ServiceType constructing the 10
/// per-protocol ExtractorService subclasses.
///
/// DEVIATION / SKELETON: the 10 subclass constructors are units 12+. This
/// unit lands the factory SHAPE: it validates on_events (ground cc:116-120,
/// the ErrorMessage + return nullptr leg) and returns None for every
/// protocol until the subclass units land. Each arm is a documented-deferred
/// cite-comment naming the ground subclass it will construct.
pub fn make_service(
    _ins: &(), // DEVIATION: the ground's Extractor& face is not ported; rides ()
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> Option<Box<ExtractorService>> {
    // Ground cc:116-120: if (cfg.on_events.empty()) { ErrorMessage(...); return nullptr; }
    if cfg.on_events.is_empty() {
        return None;
    }

    // Ground cc:124-150: switch (cfg.service) { case ServiceType::HTTP: srv = new
    // HttpExtractorService(...); break; ... }. Each arm constructs a per-protocol
    // ExtractorService subclass — units 12+. Documented-deferred seat.
    //
    // DEVIATION: the port's ServiceType is a STRUCT (extractor_enums.rs:35)
    // wrapping ServiceValue, not a C++ enum, so the ground's `switch` is a
    // match on cfg.service.value() (the ServiceValue discriminant). A3.6
    // lands the SSH arm; the other protocol arms remain units 12+ (documented
    // deferred seat).
    match cfg.service.value() {
        ServiceValue::Ssh => make_service_ssh_arm(cfg),
        ServiceValue::Conn => make_service_conn_arm(cfg),
        ServiceValue::File => make_service_file_arm(cfg),
        ServiceValue::Dns => make_service_dns_arm(cfg),
        ServiceValue::Http => make_service_http_arm(cfg),
        ServiceValue::Ssl => make_service_ssl_arm(cfg),
        ServiceValue::Quic => make_service_quic_arm(cfg),
        ServiceValue::Ftp => make_service_ftp_arm(cfg),
        _ => None,
    }
}
/// A3.3c-iii.a — the extractor SERVICE layer's blueprint + membership faces.
/// Ground `struct ServiceBlueprint` (extractor_service.h:38-42), verbatim:
/// ```cpp
/// struct ServiceBlueprint
/// {
///     std::vector<std::string> supported_events;
///     std::vector<std::string> supported_fields;
/// };
/// ```
/// DEVIATION: the ground's two vectors are `std::vector<std::string>`; the
/// port rides `&'static [&'static str]` because every ground blueprint and
/// the base's `common_fields` are STATIC literal tables. A `&'static` slice
/// is the house idiom for a static string table (see `ssh_get_field_names`,
/// extractor_ssh.rs) and avoids a per-service heap allocation the ground does
/// not make either (its blueprints are `const` statics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceBlueprint {
    /// Ground h:40 `std::vector<std::string> supported_events;`
    pub supported_events: &'static [&'static str],
    /// Ground h:41 `std::vector<std::string> supported_fields;`
    pub supported_fields: &'static [&'static str],
}

/// Ground cc:45-54 `std::vector<std::string> ExtractorService::common_fields`
/// — the BASE's 8-entry table, which `find_field` ORs against the blueprint's
/// own supported_fields (cc:215-217). Verbatim order and spelling from cc:47-54.
pub const COMMON_FIELDS: &[&str] = &[
    "ts",        // cc:47
    "uid",       // cc:48
    "id.orig_h", // cc:49
    "id.orig_p", // cc:50
    "id.resp_h", // cc:51
    "id.resp_p", // cc:52
    "pkt_num",   // cc:53
    "tenant_id", // cc:54
];

/// Ground cc:358-393 `const ServiceBlueprint SshExtractorService::blueprint`
/// — 2 supported events (cc:361-364) and 25 supported fields (cc:366-392).
/// Verbatim order and spelling; the client.* / server.* groups are in the
/// ground's exact sequence.
pub const SSH_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    // cc:360-364  // events
    supported_events: &["algorithm", "exchange"],
    // cc:365-392  // fields
    supported_fields: &[
        "version",                    // cc:367
        "direction",                  // cc:368
        "client.version",             // cc:369
        "client.kex_alg",             // cc:370
        "client.host_key_alg",        // cc:371
        "client.cipher_c2s_alg",      // cc:372
        "client.cipher_s2c_alg",      // cc:373
        "client.mac_c2s_alg",         // cc:374
        "client.mac_s2c_alg",         // cc:375
        "client.compression_c2s_alg", // cc:376
        "client.compression_s2c_alg", // cc:377
        "server.version",             // cc:378
        "server.kex_alg",             // cc:379
        "server.host_key_alg",        // cc:380
        "server.cipher_c2s_alg",      // cc:381
        "server.cipher_s2c_alg",      // cc:382
        "server.mac_c2s_alg",         // cc:383
        "server.mac_s2c_alg",         // cc:384
        "server.compression_c2s_alg", // cc:385
        "server.compression_s2c_alg", // cc:386
        "kex_alg",                    // cc:387
        "host_key_alg",               // cc:388
        "cipher_alg",                 // cc:389
        "mac_alg",                    // cc:390
        "compression_alg",            // cc:391
    ],
};

/// Ground cc:207-211 `bool ExtractorService::find_event(const
/// ServiceBlueprint&, const std::string& event)` — pure membership over the
/// blueprint's supported_events.
pub fn bp_find_event(sbp: &ServiceBlueprint, event: &str) -> bool {
    sbp.supported_events.contains(&event)
}

/// Ground cc:213-218 `bool ExtractorService::find_field(const
/// ServiceBlueprint&, const std::string& field)` — ORs the BASE's
/// `common_fields` against the blueprint's own supported_fields. The `or`
/// order is the ground's: common_fields FIRST (cc:215), then the blueprint
/// (cc:216-217).
pub fn bp_find_field(sbp: &ServiceBlueprint, field: &str) -> bool {
    COMMON_FIELDS.contains(&field) || sbp.supported_fields.contains(&field)
}
/// A3.3c-iii.b — the extractor SERVICE base's logger seat + tinit/tterm.
///
/// Ground `static THREAD_LOCAL ExtractorLogger* ExtractorService::logger`
/// (extractor_service.h:86), defined `= nullptr` at cc:57. The port cannot
/// ride a raw `*mut ExtractorLogger` in a static: `*mut T` is not `Sync`, so
/// a `static` would fail E0277. The house idiom for a thread-local mutable
/// seat is `thread_local!` + `RefCell` over a WIDE dyn pointer, exactly as
/// `SSH_LOG_ID` does for the ssh handler (extractor_ssh.rs:58-66).
///
/// DEVIATION: the ground's seat is the concrete `ExtractorLogger*`. The port
/// rides `*mut dyn ExtractorLoggerFace` (extractor_logger.rs:100-116) — the
/// TRAIT, not the struct — because (a) the house's own logger factories hand
/// out `*mut dyn ExtractorLoggerFace` from a leaked `Box` (`boxed_logger`,
/// extractor_logger.rs:395-403), so a dyn seat is what the runtime actually
/// produces, and (b) the twin's recording logger is a trait impl, not an
/// `ExtractorLogger`. A wide dyn seat also lets the ground's virtual
/// `add_header`/`add_footer` dispatch to the subclass override.
thread_local! {
    /// Ground h:86 `static THREAD_LOCAL ExtractorLogger* logger;` — cc:57
    /// initialises it to `nullptr`, which is `None` here.
    static SERVICE_LOGGER: std::cell::RefCell<Option<*mut dyn crate::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace>> =
        const { std::cell::RefCell::new(None) };

    /// Ground cc:79 `const Connector::ID& service_id = internal_tinit();` —
    /// the base keeps the returned id for the duration of `tinit` (passed to
    /// each handler and to `add_header`), and `tterm` re-reads it via
    /// `get_log_id()` (cc:93). So the port stores it here rather than
    /// re-deriving it, which is what the ground's virtual `get_log_id()` does
    /// per subclass (Http cc:351, Ssh cc:413, Ftp cc:463).
    static SERVICE_LOG_ID: std::cell::RefCell<Option<crate::framework::connector::ConnectorId>> =
        const { std::cell::RefCell::new(None) };
}

/// cc:73-77 `void ExtractorService::tinit(ExtractorLogger* new_logger) {
/// assert(new_logger); logger = new_logger; }` — the seat set.
///
/// DEVIATION: the ground `assert(new_logger)` on a raw pointer. A `None` wide
/// seat IS the null logger, and the port's `NullLogger` is a real type, so a
/// caller may legitimately hand a null seat. The ground's assert fires only
/// on a null pointer, which in the port is `None` and is therefore never
/// "set" — the seat simply keeps its prior value.
pub fn service_tinit_set_logger(logger: Option<*mut dyn crate::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace>) {
    SERVICE_LOGGER.with(|l| *l.borrow_mut() = logger);
}

/// The seat reader. `None` == the ground's `nullptr` (cc:57).
///
/// DEVIATION: this hands back the RAW wide seat rather than a `&mut dyn`.
/// The ground's `logger` is a raw pointer the base derefs at each use
/// (cc:84/93); a `&mut dyn` reborrow taken here would borrow the thread_local
/// for the lifetime of the return value and then fail E0505 when the caller
/// calls `service_logger()` again inside the same expression. The callers
/// below deref with `as_mut()` under a documented SAFETY note.
pub fn service_logger() -> Option<*mut dyn crate::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace> {
    SERVICE_LOGGER.with(|l| *l.borrow())
}

/// cc:79 `const Connector::ID& service_id = internal_tinit();` — the base
/// stores the subclass's id. The port takes it as a parameter because
/// `internal_tinit` is a trait method the ground resolves virtually per
/// subclass (h:69); the caller passes the subclass's own seat.
pub fn service_tinit_store_log_id(id: crate::framework::connector::ConnectorId) {
    SERVICE_LOG_ID.with(|c| *c.borrow_mut() = Some(id));
}

/// cc:93 `logger->add_footer(get_log_id())` reads the stored id; the port
/// supplies `ConnectorId::NULL` from an unseeded seat, matching the ssh
/// handler's documented rule (extractor_ssh.rs:68-71) — the ground derefs
/// `*log_id` unconditionally, and the port cannot form a `&ConnectorId` from
/// null.
pub fn service_log_id() -> crate::framework::connector::ConnectorId {
    SERVICE_LOG_ID
        .with(|c| c.borrow().clone())
        .unwrap_or(crate::framework::connector::ConnectorId::NULL)
}

/// cc:80-86 the `tinit` handler loop's header leg:
/// ```cpp
/// for (auto handler : handlers)
/// {
///     handler->tinit(logger, &service_id);              // WALL, below
///     logger->add_header(handler->get_field_names(), service_id);
/// }
/// ```
///
/// WALL (do NOT attempt): `handler->tinit(logger, &service_id)` has no port
/// target — the `ExtractorEventDispatch` trait has ONLY `get_field_names`
/// (extractor_service.rs:84-87). Adding `tinit`/`tterm` to that trait is a
/// separate unit because it changes a shared trait every implementor must
/// satisfy. This function ports the loop structure and the `add_header` leg.
///
/// `names_of` is the per-handler `get_field_names()` leg (cc:84), supplied by
/// the caller because the handlers are trait objects here rather than
/// `ExtractorEvent*`.
pub fn service_tinit_add_headers(
    all_names: &[Vec<&'static str>],
    service_id: crate::framework::connector::ConnectorId,
) {
    for names in all_names {
        // SAFETY-free: `service_logger()` hands back a reborrow of the seat,
        // and the trait method takes `&mut self`.
        if let Some(lg) = service_logger() {
            // SAFETY: `lg` came from `service_logger()`, which only ever
            // holds a `'static` wide seat the caller stored via
            // `service_tinit_set_logger` (the house leaks the Box, see
            // extractor_logger.rs:395-403, so it never dangles). No other
            // borrow of the seat is live across this call.
            if let Some(face) = unsafe { lg.as_mut() } {
                face.add_header(names, service_id.clone());
            }
        }
    }
}

/// cc:88-94 `void ExtractorService::tterm() { ...; logger->add_footer(get_log_id()); }`
/// — the footer leg. The `handler->tterm()` legs are the same WALL as above
/// (the trait has no `tterm`), so this ports the footer only.
pub fn service_tterm_add_footer() {
    let id = service_log_id();
    if let Some(lg) = service_logger() {
        // SAFETY: see `service_tinit_add_headers`.
        if let Some(face) = unsafe { lg.as_mut() } {
            face.add_footer(id);
        }
    }
}

/// cc:73-95 the full `tinit` SEQUENCE. This is the reusable shape every
/// subclass's `tinit` composes: set the logger, derive the service id, run
/// the handler legs, add the headers.
///
/// The ground's `tinit` has ONE body (cc:73) — the only per-subclass
/// variation is `internal_tinit()`, which the caller supplies here. That is
/// why this is a generic function rather than a trait impl.
pub fn service_tinit_seq<L, F>(
    new_logger: L,
    derive_service_id: impl FnOnce() -> crate::framework::connector::ConnectorId,
    handler_names: F,
) where
    L: FnOnce() -> Option<*mut dyn crate::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace>,
    F: Fn() -> Vec<Vec<&'static str>>,
{
    // cc:75-77
    service_tinit_set_logger(new_logger());
    // cc:79
    let service_id = derive_service_id();
    service_tinit_store_log_id(service_id.clone());
    // cc:80-86 (handler legs are the documented WALL; the header leg is real)
    let all: Vec<Vec<&'static str>> = handler_names();
    for names in &all {
        if let Some(lg) = service_logger() {
            // SAFETY: see `service_tinit_add_headers`.
            if let Some(face) = unsafe { lg.as_mut() } {
                face.add_header(names, service_id.clone());
            }
        }
    }
}

/// cc:93 the `tterm` footer, reading the stored id. Same WALL note: the
/// `handler->tterm()` legs are not expressible yet.
pub fn service_tterm_seq() {
    service_tterm_add_footer();
}
// ---------------------------------------------------------------------
// A3.3c-iii.c — the ssh SERVICE subclass (ground extractor_service.h
// :113-127, extractor_service.cc:395, :410-414).
//
// The ground's `SshExtractorService` adds THREE faces to the base: a
// `static THREAD_LOCAL snort::Connector::ID log_id` seat (h:125), the
// `internal_tinit()` override (cc:410-411) and the `get_log_id()` override
// (cc:413-414). This unit lands all three.
//
// The event->handler mapping (cc:397-409) is a DELIBERATE NOT-PORT: it calls
// `new SshExtractor(ins, tenant_id, get_fields(), detailed)`, and the port's
// `ExtractorSsh` is an empty stub (extractor_ssh.rs:3-5). That is the next
// unit, not this one.
// ---------------------------------------------------------------------

use crate::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
// ConnectorId is already imported at module scope (extractor_service.rs:17).
use std::cell::RefCell;

thread_local! {
    /// Ground h:125 `static THREAD_LOCAL snort::Connector::ID log_id;`
    ///
    /// The ground's seat is a raw-reference-returning static initialised to
    /// the empty `ID`; the port rides the house thread_local + RefCell idiom
    /// (`SSH_LOG_ID`, extractor_ssh.rs:58-66) because `ConnectorId` is a
    /// variant, not `Copy` (framework/connector.rs:33-37 — it derives
    /// `Clone`).
    static SSH_SERVICE_LOG_ID: RefCell<ConnectorId> =
        RefCell::new(ConnectorId::NULL);
}

/// cc:410-411 `const snort::Connector::ID& SshExtractorService::internal_tinit()`
/// `{ return log_id = logger->get_id(type.c_str()); }`
///
/// The ground's `logger` is the base's `THREAD_LOCAL ExtractorLogger*` seat
/// (extractor_service.h:86, cc:57). The port's service logger seat (iii.b)
/// holds `*mut dyn ExtractorLoggerFace`; unit A3.3c-iii.d put `get_id` on that
/// trait (default `ConnectorId::NULL`, the ground's `Connector::get_id` null
/// default, framework/connector.h:119; `ExtractorLogger` overrides with the
/// real `output_conn` delegation). So this face now reads the seat and calls
/// `get_id(type.c_str())` through it — the ground's `logger->get_id(type.c_str())`
/// leg, fully faithful.
///
/// A null seat (the ground's `assert(new_logger)` would trap there) yields
/// `ConnectorId::NULL` — the port's documented representable stand-in, same
/// rule as `service_log_id` (extractor_service.rs) and `ssh_log_id_value`
/// (extractor_ssh.rs:73-74).
pub fn ssh_service_internal_tinit() -> ConnectorId {
    let id = match service_logger() {
        Some(mut lg) => {
            // SAFETY: the seat is a live `*mut dyn ExtractorLoggerFace` the
            // thread_local owns; `get_id` takes `&self` (the ground's
            // non-virtual inline is a const read, extractor_logger.h:63-64).
            unsafe { (*lg).get_id(ssh_service_type().c_str()) }
        }
        None => ConnectorId::NULL,
    };
    SSH_SERVICE_LOG_ID.with(|l| {
        *l.borrow_mut() = id.clone();
        id
    })
}

/// cc:413-414 `const snort::Connector::ID& SshExtractorService::get_log_id()`
/// `{ return log_id; }`
///
/// An unseeded seat yields `ConnectorId::NULL` (framework/connector.rs:41) —
/// the port's documented rule for the ground's unconditional `*log_id`
/// deref, same as the ssh handler's `ssh_log_id_value`
/// (extractor_ssh.rs:73-74).
pub fn ssh_service_get_log_id() -> ConnectorId {
    SSH_SERVICE_LOG_ID.with(|l| l.borrow().clone())
}

/// The ssh service's `ServiceType` (ground h:120 ctor takes `ServiceType`,
/// and cc:397-400 forwards it to the base, which stores it as `type`). The
/// blueprint at cc:358-393 is the one iii.a landed as
/// `SSH_SERVICE_BLUEPRINT`.
///
/// DEVIATION: the ground's `make_service` switch (cc:~120-135) builds the
/// service from a `ServiceType` enum value. The port's `ServiceType` is a
/// STRUCT wrapping `ServiceValue` (extractor_enums.rs), so the ground's
/// `switch` cannot be a Rust `match`; this face names the ssh arm's value
/// directly instead.
pub fn ssh_service_type() -> ServiceType {
    ServiceType::from_value(ServiceValue::Ssh)
}

// ==========================================================================
// A3.3c-iv — the generic per-protocol service subclass log_id seat +
// internal_tinit / get_log_id (law #20: the ground's trio is BYTE-IDENTICAL
// across all 10 per-protocol service subclasses — census: cc:335/395/443/489/
// 532/585/626/674/719/759 seats, cc:348-351/410-414/460-463/502-505/545-548/
// 598-601/639-642/687-690/733-736/772-775 bodies, every `internal_tinit` is
// `{ return log_id = logger->get_id(type.c_str()); }` and every `get_log_id`
// is `{ return log_id; }`). The ssh subclass landed this shape verbatim as
// unit A3.3c-iii.e; this unit generalises it to the other nine services
// (Http, Ftp, Ssl, Conn, Dns, Quic, File, IpsUser, Builtin) with ONE generic
// face keyed by `ServiceValue` instead of nine copies.
//
// The ground's seat is a per-subclass `static THREAD_LOCAL snort::Connector::ID
// log_id;` (h:125 etc.); the port rides ONE thread_local `HashMap<ServiceValue,
// ConnectorId>` keyed by the service's `ServiceValue` — the same seat, one per
// service value, faithful to the ground's one-static-per-subclass. `ServiceValue`
// gains `Hash` (its `Clone, Copy, PartialEq, Eq, Debug` derives already give
// `Eq`; `Hash` keys the map) — a derive-only widening, no behaviour change.
//
// `connector_name` is the `type.c_str()` the ground's `logger->get_id(type.c_str())`
// passes; it equals `ServiceType::from_value(v).c_str()` (extractor_enums.rs),
// so the face derives it from the value and takes no redundant parameter.
// ==========================================================================
thread_local! {
    /// The generic per-service `log_id` seat (ground cc:335 etc.
    /// `THREAD_LOCAL Connector::ID <Svc>ExtractorService::log_id;`).
    static SERVICE_LOG_IDS: RefCell<std::collections::HashMap<ServiceValue, ConnectorId>> =
        RefCell::new(std::collections::HashMap::new());
}

/// The generic `internal_tinit` (ground cc:348 etc.
/// `const snort::Connector::ID& <Svc>ExtractorService::internal_tinit()
/// { return log_id = logger->get_id(type.c_str()); }`).
///
/// Reads the service logger seat (iii.b) and calls `get_id(type.c_str())`
/// through it — the ground's `logger->get_id(type.c_str())` leg (unit iii.d put
/// `get_id` on the `ExtractorLoggerFace` trait). A null seat (the ground's
/// `assert(new_logger)` would trap there) yields `ConnectorId::NULL` — the
/// port's documented representable stand-in (same rule as `ssh_service_internal_tinit`).
pub fn service_internal_tinit(v: ServiceValue) -> ConnectorId {
    let id = match service_logger() {
        Some(mut lg) => {
            // SAFETY: the seat is a live `*mut dyn ExtractorLoggerFace` the
            // thread_local owns; `get_id` takes `&self` (the ground's
            // non-virtual inline is a const read, extractor_logger.h:63-64).
            unsafe { (*lg).get_id(ServiceType::from_value(v).c_str()) }
        }
        None => ConnectorId::NULL,
    };
    SERVICE_LOG_IDS.with(|m| {
        m.borrow_mut().insert(v, id.clone());
        id
    })
}

/// The generic `get_log_id` (ground cc:351 etc.
/// `const snort::Connector::ID& <Svc>ExtractorService::get_log_id()
/// { return log_id; }`). An unseeded seat yields `ConnectorId::NULL`
/// (framework/connector.rs:41) — the port's documented rule for the ground's
/// unconditional `*log_id` deref.
pub fn service_get_log_id(v: ServiceValue) -> ConnectorId {
    SERVICE_LOG_IDS.with(|m| m.borrow().get(&v).cloned().unwrap_or(ConnectorId::NULL))
}

// ==========================================================================
// A3.3c-v — the extractor SERVICE base's add_events / add_fields /
// find_event / find_field / show faces (ground extractor_service.cc:96-113,
// :175-183, :185-205). These are the base's instance methods that filter
// caller-supplied events/fields against the service blueprint and render the
// service's show() string. They ride ONLY the fields the port's
// ExtractorService already carries (tenant_id, fields, events, service_type)
// plus the landed bp_find_event / bp_find_field / COMMON_FIELDS faces — no
// unported dependency.
//
// DEVIATION (documented): the ground's find_event/find_field instance methods
// close over the base's `sbp` member (h:91, a `const ServiceBlueprint&` the
// ctor stores). The port's ExtractorService does NOT carry an `sbp` field
// (the ctor deviation at extractor_service.rs:88-94 defers the ServiceBlueprint
// + Extractor faces), so these faces take the blueprint as an EXPLICIT
// parameter — the same representable stand-in the landed bp_find_event /
// bp_find_field free functions use. show_options is the ground's virtual hook
// (h:71 `virtual void show_options(std::string&) const { }`); the base default
// is empty, and only BuiltinExtractorService overrides it (cc:778-785) — the
// port rides a no-op default parameter (the house's documented stand-in for a
// virtual with no ported overriders).
// ==========================================================================

impl ExtractorService {
    /// Ground cc:96-101 `void ExtractorService::add_events(const
    /// std::vector<std::string>& vals)` — push each event that the blueprint
    /// accepts. The ground's find_event(val) closes over sbp; the port takes
    /// the blueprint explicitly (the documented deviation above).
    pub fn add_events(&mut self, vals: &[String], sbp: &ServiceBlueprint) {
        for val in vals {
            if bp_find_event(sbp, val) {
                self.events.push(val.clone());
            }
        }
    }

    /// Ground cc:105-112 `void ExtractorService::add_fields(const
    /// std::vector<std::string>& vals)` — push each field that the blueprint
    /// (OR the base's common_fields) accepts.
    pub fn add_fields(&mut self, vals: &[String], sbp: &ServiceBlueprint) {
        for val in vals {
            if bp_find_field(sbp, val) {
                self.fields.push(val.clone());
            }
        }
    }

    /// Ground cc:175-178 `bool ExtractorService::find_event(const
    /// std::string& event) const { return find_event(sbp, event); }` — the
    /// instance read over the blueprint (explicit param, documented deviation).
    pub fn find_event(&self, event: &str, sbp: &ServiceBlueprint) -> bool {
        bp_find_event(sbp, event)
    }

    /// Ground cc:180-183 `bool ExtractorService::find_field(const
    /// std::string& field) const { return find_field(sbp, field); }` — the
    /// instance read over the blueprint (explicit param, documented deviation).
    pub fn find_field(&self, field: &str, sbp: &ServiceBlueprint) -> bool {
        bp_find_field(sbp, field)
    }

    /// Ground cc:185-205 `void ExtractorService::show(std::string& str) const`
    /// — render the service's show() string. `show_options` is the ground's
    /// virtual hook (h:71, empty base default; only BuiltinExtractorService
    /// overrides it, cc:778-785); the port rides a no-op default, so the base
    /// show appends nothing for options — the documented stand-in.
    pub fn show(&self, str_out: &mut String) {
        str_out.push_str("{ service = ");
        str_out.push_str(self.service_type.c_str());
        str_out.push_str(", tenant_id = ");
        str_out.push_str(&self.tenant_id.to_string());
        str_out.push_str(", on_events =");
        for event in self.get_events() {
            str_out.push(' ');
            str_out.push_str(event);
        }
        str_out.push_str(", fields = ");
        for field in self.get_fields() {
            str_out.push_str(field);
            str_out.push(' ');
        }
        // show_options(str) — the base default is empty (h:71); the port's
        // documented stand-in for the virtual with no ported overriders.
        str_out.push_str(" }");
    }
}

// ==========================================================================
// A3.3c-vii — the extractor SERVICE base's validate_events / validate_fields
// faces (ground extractor_service.cc:220-236). Each walks the caller's
// vals and ParseError's every one the blueprint does NOT accept. They ride
// the landed bp_find_event / bp_find_field membership faces (extractor_
// service.rs:234/:243) and the landed free parse_error (log_errors.rs,
// A3.3c-vi) — no unported dependency.
//
// DEVIATION (documented): the ground's validate_events/validate_fields take
// `const ServiceBlueprint& sbp` as their first parameter (cc:220/:229) and
// call the INSTANCE find_event(sbp,val)/find_field(sbp,val). The port rides
// the free bp_find_event/bp_find_field faces (the same representable
// stand-in the landed add_events/add_fields use) and the free parse_error, so
// these are free functions over (sbp, vals) rather than ExtractorService
// methods — the ground's sbp-parameterised shape is preserved exactly.
// ==========================================================================

/// Ground cc:220-227 `void ExtractorService::validate_events(const
/// ServiceBlueprint& sbp, const std::vector<std::string>& vals)` — ParseError
/// every event the blueprint does not accept.
pub fn validate_events(sbp: &ServiceBlueprint, vals: &[String]) {
    for val in vals {
        if !bp_find_event(sbp, val) {
            crate::log::log_errors::parse_error(
                "unsupported '%s' event in protocols.on_events",
                &[crate::utils::cfmt::Arg::S(Some(val.as_str().into()))],
            );
        }
    }
}

/// Ground cc:229-236 `void ExtractorService::validate_fields(const
/// ServiceBlueprint& sbp, const std::vector<std::string>& vals)` — ParseError
/// every field the blueprint (OR the base's common_fields) does not accept.
pub fn validate_fields(sbp: &ServiceBlueprint, vals: &[String]) {
    for val in vals {
        if !bp_find_field(sbp, val) {
            crate::log::log_errors::parse_error(
                "unsupported '%s' field in protocols.fields\n",
                &[crate::utils::cfmt::Arg::S(Some(val.as_str().into()))],
            );
        }
    }
}

// ==========================================================================
// A3.3c-viii — the remaining NINE per-protocol ServiceBlueprint tables
// (ground extractor_service.cc: Http cc:305, Ftp cc:420, Ssl cc:470, Conn
// cc:512, Dns cc:555, Quic cc:608, File cc:649, IpsUser cc:697, Builtin
// cc:743). The ssh blueprint already landed in A3.3c-iii.a
// (SSH_SERVICE_BLUEPRINT, extractor_service.rs:198). These are STATIC string
// tables — the ground's `const ServiceBlueprint …::blueprint` bodies — so the
// port rides the house `&'static [&'static str]` idiom (the same stand-in
// SSH_SERVICE_BLUEPRINT uses), verbatim field/event order preserved. They
// unblock the validate() per-protocol dispatch (extractor_service.cc:238-303),
// which is a ServiceValue -> blueprint match.
// ==========================================================================

/// Ground cc:305 HttpExtractorService::blueprint — events {"eot"}, 19 fields.
pub const HTTP_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["eot"],
    supported_fields: &[
        "method", "host", "uri", "user_agent", "referrer", "origin", "version",
        "status_code", "status_msg", "trans_depth", "request_body_len",
        "response_body_len", "info_code", "info_msg", "proxied",
        "orig_filenames", "resp_filenames", "orig_mime_types", "resp_mime_types",
    ],
};

/// Ground cc:420 FtpExtractorService::blueprint — events {"request","response",
/// "eot"}, 10 fields.
pub const FTP_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["request", "response", "eot"],
    supported_fields: &[
        "command", "arg", "user", "reply_code", "reply_msg", "file_size",
        "data_channel.passive", "data_channel.orig_h", "data_channel.resp_h",
        "data_channel.resp_p",
    ],
};

/// Ground cc:470 SslExtractorService::blueprint — events {"tls_metadata_event"},
/// 8 fields.
pub const SSL_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["tls_metadata_event"],
    supported_fields: &[
        "version", "server_name", "curve", "cipher", "subject", "issuer",
        "validation_status", "module_identifier",
    ],
};

/// Ground cc:512 ConnExtractorService::blueprint — events {"eof"}, 9 fields.
pub const CONN_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["eof"],
    supported_fields: &[
        "proto", "service", "orig_pkts", "resp_pkts", "duration", "orig_bytes",
        "resp_bytes", "history", "conn_state",
    ],
};

/// Ground cc:555 DnsExtractorService::blueprint — events {"response"}, 19
/// fields.
pub const DNS_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["response"],
    supported_fields: &[
        "proto", "trans_id", "query", "qclass", "qclass_name", "qtype",
        "qtype_name", "rcode", "rcode_name", "AA", "TC", "RD", "RA", "Z",
        "answers", "TTLs", "rejected", "auth", "addl",
    ],
};

/// Ground cc:608 QuicExtractorService::blueprint — events {"handshake"}, 7
/// fields.
pub const QUIC_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["handshake"],
    supported_fields: &[
        "version", "client_initial_dcid", "client_scid", "server_name",
        "client_protocol", "server_scid", "history",
    ],
};

/// Ground cc:649 FileExtractorService::blueprint — events {"eof"}, 14 fields.
pub const FILE_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["eof"],
    supported_fields: &[
        "fuid", "source", "analyzers", "mime_type", "filename", "is_orig",
        "seen_bytes", "total_bytes", "duration", "timedout", "extracted",
        "extracted_cutoff", "extracted_size", "sha256",
    ],
};

/// Ground cc:697 IpsUserExtractorService::blueprint — events {"ips_logging",
/// "context_logging"}, 10 fields.
pub const IPS_USER_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["ips_logging", "context_logging"],
    supported_fields: &[
        "action", "ips_action", "ids_reason", "sid", "gid", "rev", "msg",
        "refs", "proto", "source",
    ],
};

/// Ground cc:743 BuiltinExtractorService::blueprint — events {"builtin"}, 5
/// fields.
pub const BUILTIN_SERVICE_BLUEPRINT: ServiceBlueprint = ServiceBlueprint {
    supported_events: &["builtin"],
    supported_fields: &["sid", "gid", "msg", "proto", "source"],
};

// ==========================================================================
// A3.3c-viii (cont.) — the extractor SERVICE base's validate() face (ground
// extractor_service.cc:238-303). It ParseError's an empty on_events, then
// dispatches on the service to validate_events/validate_fields against THAT
// service's blueprint. The ground's `switch (cfg.service)` is a C++ enum
// switch; the port's ServiceType is a STRUCT wrapping ServiceValue, so the
// dispatch is a Rust `match` on cfg.service.value() (the ServiceValue
// discriminant) — the same representable stand-in the make_service deviation
// documents. ANY/default ParseError "'%s' service is not supported".
// ==========================================================================

/// Ground cc:238-303 `void ExtractorService::validate(const ServiceConfig&
/// cfg)`.
pub fn validate(cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig) {
    use crate::network_inspectors::extractor::extractor_enums::ServiceValue;
    // cc:240-241: if (cfg.on_events.empty()) ParseError("%s service misses
    // on_events field", cfg.service.c_str());
    if cfg.on_events.is_empty() {
        crate::log::log_errors::parse_error(
            "%s service misses on_events field",
            &[crate::utils::cfmt::Arg::S(Some(cfg.service.c_str().to_string().into()))],
        );
    }
    // cc:243-302: switch (cfg.service) { case …: validate_events(…blueprint,
    // cfg.on_events); validate_fields(…blueprint, cfg.fields); break; … }.
    // IPS_BUILTIN / IPS_USER validate_fields FIRST then validate_events (the
    // ground's order, cc:288-289 / cc:295-296) — preserved.
    match cfg.service.value() {
        ServiceValue::Http => {
            validate_events(&HTTP_SERVICE_BLUEPRINT, &cfg.on_events);
            validate_fields(&HTTP_SERVICE_BLUEPRINT, &cfg.fields);
        }
        ServiceValue::Ssh => {
            validate_events(&SSH_SERVICE_BLUEPRINT, &cfg.on_events);
            validate_fields(&SSH_SERVICE_BLUEPRINT, &cfg.fields);
        }
        ServiceValue::Ftp => {
            validate_events(&FTP_SERVICE_BLUEPRINT, &cfg.on_events);
            validate_fields(&FTP_SERVICE_BLUEPRINT, &cfg.fields);
        }
        ServiceValue::Ssl => {
            validate_events(&SSL_SERVICE_BLUEPRINT, &cfg.on_events);
            validate_fields(&SSL_SERVICE_BLUEPRINT, &cfg.fields);
        }
        ServiceValue::Conn => {
            validate_events(&CONN_SERVICE_BLUEPRINT, &cfg.on_events);
            validate_fields(&CONN_SERVICE_BLUEPRINT, &cfg.fields);
        }
        ServiceValue::Dns => {
            validate_events(&DNS_SERVICE_BLUEPRINT, &cfg.on_events);
            validate_fields(&DNS_SERVICE_BLUEPRINT, &cfg.fields);
        }
        ServiceValue::Quic => {
            validate_events(&QUIC_SERVICE_BLUEPRINT, &cfg.on_events);
            validate_fields(&QUIC_SERVICE_BLUEPRINT, &cfg.fields);
        }
        ServiceValue::File => {
            validate_events(&FILE_SERVICE_BLUEPRINT, &cfg.on_events);
            validate_fields(&FILE_SERVICE_BLUEPRINT, &cfg.fields);
        }
        ServiceValue::IpsBuiltin => {
            // ground cc:288-289: validate_fields FIRST, then validate_events.
            validate_fields(&BUILTIN_SERVICE_BLUEPRINT, &cfg.fields);
            validate_events(&BUILTIN_SERVICE_BLUEPRINT, &cfg.on_events);
        }
        ServiceValue::IpsUser => {
            // ground cc:295-296: validate_fields FIRST, then validate_events.
            validate_fields(&IPS_USER_SERVICE_BLUEPRINT, &cfg.fields);
            validate_events(&IPS_USER_SERVICE_BLUEPRINT, &cfg.on_events);
        }
        // cc:299-302: case ANY / default: ParseError("'%s' service is not
        // supported", cfg.service.c_str());
        ServiceValue::Any | ServiceValue::Max => {
            crate::log::log_errors::parse_error(
                "'%s' service is not supported",
                &[crate::utils::cfmt::Arg::S(Some(cfg.service.c_str().to_string().into()))],
            );
        }
    }
}

// ============================================================================
// A3.6 — the make_service SSH arm + the SshExtractorService handler loop
// (ground extractor_service.cc:397-409 + the cc:130-132 SSH switch arm).
// Unblocked by A3.5 (the SshExtractor handler class is constructible).
//
// SHAPE: the ground's SshExtractorService is a subclass of ExtractorService
// whose ctor populates `handlers` with one `new SshExtractor(...)` per
// "exchange"/"algorithm" event (cc:401-408). The port has no subclass seat
// (ExtractorService is a concrete struct), so the port rides a free fn
// `make_ssh_service` that builds an ExtractorService and pushes boxed
// SshExtractors into its `handlers` vector — the house free-fn idiom for the
// per-protocol service arms.
//
// DEVIATIONS (all cited):
//   - The ground's `Extractor& ins` owner seat rides nothing (the A3.5 /
//     A3.3c-y owner-seat wall); SshExtractor::new already rides ().
//   - The ground pushes `ExtractorEvent*` into `handlers`; the port's
//     handlers seat is `Vec<Box<dyn ExtractorEventDispatch>>`, so SshExtractor
//     impls ExtractorEventDispatch (delegating get_field_names to its base).
//   - The ground's fd_num_fields/fd_buf_fields legs of get_field_names are a
//     documented wall (A3.5 block header) — the port's SshExtractor
//     get_field_names is the base's only.
// ============================================================================

// ExtractorService, ServiceValue, and ExtractorEventDispatch are defined/imported
// in THIS file (extractor_service.rs) — already in scope, no import.
use crate::network_inspectors::extractor::extractor_config::ServiceConfig;
use crate::network_inspectors::extractor::extractor_ssh::SshExtractor;

/// The SshExtractor's ExtractorEventDispatch impl (ground
/// extractor_ssh.cc:346-357 `SshExtractor::get_field_names`). The ground
/// appends the fd_num_fields + fd_buf_fields names on top of the base's; the
/// port's SshExtractor has no fd instance vectors (A3.5 wall), so the port
/// rides the base's get_field_names only.
impl ExtractorEventDispatch for SshExtractor {
    fn get_field_names(&mut self) -> Vec<&'static str> {
        // cc:348  vector<const char*> res = ExtractorEvent::get_field_names();
        self.base.get_field_names()
    }
}

/// Ground extractor_service.cc:397-409 the SshExtractorService ctor's
/// handler-population loop, as a free fn over the port's concrete
/// ExtractorService. For each event in `events`: "exchange" -> a
/// SshExtractor(detailed=false); "algorithm" -> a SshExtractor(detailed=true);
/// pushed into `handlers`.
pub fn make_ssh_service(
    cfg: &ServiceConfig,
) -> ExtractorService {
    // cc:398-399  : ExtractorService(tenant, srv_fields, srv_events, blueprint,
    //               s_type, ins)
    let mut svc = ExtractorService::new(
        cfg.tenant_id,
        cfg.fields.clone(),
        cfg.on_events.clone(),
        cfg.service,
    );

    // cc:401-408  for (const auto& event : get_events()) { if (!strcmp("exchange",
    // event.c_str())) handlers.push_back(new SshExtractor(ins, tenant_id,
    // get_fields(), false)); else if (!strcmp("algorithm", event.c_str()))
    // handlers.push_back(new SshExtractor(ins, tenant_id, get_fields(), true)); }
    // The ground iterates get_events() (a &Vec<String>) while pushing into
    // handlers; the port clones the events + fields first to avoid the
    // overlapping borrow (E0502). The clone is a faithful copy of the ground's
    // iteration (the ground's get_events() is const, no mutation of events).
    let events = svc.events.clone();
    let fields = svc.fields.clone();
    let tenant = svc.tenant_id;
    for event in &events {
        if event == "exchange" {
            let h = SshExtractor::new(tenant, &fields, false);
            svc.handlers.push(Box::new(h));
        } else if event == "algorithm" {
            let h = SshExtractor::new(tenant, &fields, true);
            svc.handlers.push(Box::new(h));
        }
    }

    svc
}

/// The make_service SSH arm dispatch (ground cc:130-132
/// `case ServiceType::SSH: srv = new SshExtractorService(...)`). Rides a
/// `match` on cfg.service.value() (the ServiceValue discriminant) — the
/// port's ServiceType is a struct wrapping ServiceValue, so the ground's
/// `switch` becomes a match on the discriminant.
pub fn make_service_ssh_arm(
    cfg: &ServiceConfig,
) -> Option<Box<ExtractorService>> {
    match cfg.service.value() {
        ServiceValue::Ssh => Some(Box::new(make_ssh_service(cfg))),
        // The other protocol arms (HTTP/FTP/...) are units 12+ (documented
        // deferred seat, extractor_service.rs:158-172).
        _ => None,
    }
}

use crate::network_inspectors::extractor::extractor_conn::ConnExtractor;

/// Ground extractor_service.cc:534-543 the ConnExtractorService ctor's
/// handler-population loop, as a free fn over the port's concrete
/// ExtractorService. For each event in `events`: "eof" -> a ConnExtractor
/// pushed into `handlers`. The events/fields are cloned first to avoid the
/// overlapping borrow (E0502; the ground's get_events() is const).
pub fn make_conn_service(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> crate::network_inspectors::extractor::extractor_service::ExtractorService {
    use crate::network_inspectors::extractor::extractor_service::ExtractorService;
    let mut svc = ExtractorService::new(
        cfg.tenant_id,
        cfg.fields.clone(),
        cfg.on_events.clone(),
        cfg.service,
    );
    // cc:538-542  for (const auto& event : get_events()) { if (!strcmp("eof",
    // event.c_str())) handlers.push_back(new ConnExtractor(ins, tenant_id,
    // get_fields())); }
    let events = svc.events.clone();
    let fields = svc.fields.clone();
    let tenant = svc.tenant_id;
    for event in &events {
        if event == "eof" {
            let h = ConnExtractor::new(tenant, &fields);
            svc.handlers.push(Box::new(h));
        }
    }
    svc
}

/// The make_service CONN arm dispatch (ground cc:141-143
/// `case ServiceType::CONN: srv = new ConnExtractorService(...)`).
pub fn make_service_conn_arm(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> Option<Box<crate::network_inspectors::extractor::extractor_service::ExtractorService>> {
    match cfg.service.value() {
        crate::network_inspectors::extractor::extractor_enums::ServiceValue::Conn =>
            Some(Box::new(make_conn_service(cfg))),
        _ => None,
    }
}

// ============================================================================
// A3.8 service arm — the make_service FILE arm (ground cc:144-146 +
// FileExtractorService ctor cc:~520). Appended to extractor_service.rs.
// ============================================================================

/// Ground FileExtractorService ctor's handler-population loop (the file service
/// pushes one FileExtractor per event; the ground's file service event set is
/// {"eof"}). As a free fn over the port's concrete ExtractorService. The
/// events/fields are cloned first to avoid the overlapping borrow (E0502).
pub fn make_file_service(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> crate::network_inspectors::extractor::extractor_service::ExtractorService {
    use crate::network_inspectors::extractor::extractor_file::FileExtractor;
    let mut svc = ExtractorService::new(
        cfg.tenant_id,
        cfg.fields.clone(),
        cfg.on_events.clone(),
        cfg.service,
    );
    let events = svc.events.clone();
    let fields = svc.fields.clone();
    let tenant = svc.tenant_id;
    for event in &events {
        if event == "eof" {
            let h = FileExtractor::new(tenant, &fields);
            svc.handlers.push(Box::new(h));
        }
    }
    svc
}

/// The make_service FILE arm dispatch (ground cc:144-146
/// `case ServiceType::FILE: srv = new FileExtractorService(...)`).
pub fn make_service_file_arm(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> Option<Box<crate::network_inspectors::extractor::extractor_service::ExtractorService>> {
    match cfg.service.value() {
        crate::network_inspectors::extractor::extractor_enums::ServiceValue::File =>
            Some(Box::new(make_file_service(cfg))),
        _ => None,
    }
}

// ============================================================================
// A3.9 service arm — the make_service DNS arm (ground cc:~147 +
// DnsResponseExtractorService ctor). Appended to extractor_service.rs.
// ============================================================================

/// Ground DnsResponseExtractorService ctor's handler-population loop (the dns
/// service pushes one DnsResponseExtractor per "response" event). As a free fn
/// over the port's concrete ExtractorService. The events/fields are cloned
/// first to avoid the overlapping borrow (E0502).
pub fn make_dns_service(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> crate::network_inspectors::extractor::extractor_service::ExtractorService {
    use crate::network_inspectors::extractor::extractor_dns::DnsResponseExtractor;
    let mut svc = ExtractorService::new(
        cfg.tenant_id,
        cfg.fields.clone(),
        cfg.on_events.clone(),
        cfg.service,
    );
    let events = svc.events.clone();
    let fields = svc.fields.clone();
    let tenant = svc.tenant_id;
    for event in &events {
        if event == "response" {
            let h = DnsResponseExtractor::new(tenant, &fields);
            svc.handlers.push(Box::new(h));
        }
    }
    svc
}

/// The make_service DNS arm dispatch (ground `case ServiceType::DNS:
/// srv = new DnsResponseExtractorService(...)`).
pub fn make_service_dns_arm(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> Option<Box<crate::network_inspectors::extractor::extractor_service::ExtractorService>> {
    match cfg.service.value() {
        crate::network_inspectors::extractor::extractor_enums::ServiceValue::Dns =>
            Some(Box::new(make_dns_service(cfg))),
        _ => None,
    }
}

// ============================================================================
// A3.10 service arm — the make_service HTTP arm (ground cc:140-141 +
// HttpExtractorService ctor cc:337-346). Appended to extractor_service.rs.
// ============================================================================

/// Ground HttpExtractorService ctor's handler-population loop (the http service
/// pushes one HttpExtractor per "eot" event). As a free fn over the port's
/// concrete ExtractorService. The events/fields are cloned first to avoid the
/// overlapping borrow (E0502).
pub fn make_http_service(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> crate::network_inspectors::extractor::extractor_service::ExtractorService {
    use crate::network_inspectors::extractor::extractor_http::HttpExtractor;
    let mut svc = ExtractorService::new(
        cfg.tenant_id,
        cfg.fields.clone(),
        cfg.on_events.clone(),
        cfg.service,
    );
    let events = svc.events.clone();
    let fields = svc.fields.clone();
    let tenant = svc.tenant_id;
    for event in &events {
        if event == "eot" {
            let h = HttpExtractor::new(tenant, &fields);
            svc.handlers.push(Box::new(h));
        }
    }
    svc
}

/// The make_service HTTP arm dispatch (ground cc:140-141
/// `case ServiceType::HTTP: srv = new HttpExtractorService(...)`).
pub fn make_service_http_arm(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> Option<Box<crate::network_inspectors::extractor::extractor_service::ExtractorService>> {
    match cfg.service.value() {
        crate::network_inspectors::extractor::extractor_enums::ServiceValue::Http =>
            Some(Box::new(make_http_service(cfg))),
        _ => None,
    }
}

// ============================================================================
// A3.11 service arm — the make_service SSL arm (ground cc:~148 +
// SslExtractorService ctor cc:491-500). Appended to extractor_service.rs.
// ============================================================================

/// Ground SslExtractorService ctor's handler-population loop (the ssl service
/// pushes one SslExtractor per "tls_metadata_event" event). As a free fn over
/// the port's concrete ExtractorService. The events/fields are cloned first to
/// avoid the overlapping borrow (E0502).
pub fn make_ssl_service(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> crate::network_inspectors::extractor::extractor_service::ExtractorService {
    use crate::network_inspectors::extractor::extractor_ssl::SslExtractor;
    let mut svc = ExtractorService::new(
        cfg.tenant_id,
        cfg.fields.clone(),
        cfg.on_events.clone(),
        cfg.service,
    );
    let events = svc.events.clone();
    let fields = svc.fields.clone();
    let tenant = svc.tenant_id;
    for event in &events {
        if event == "tls_metadata_event" {
            let h = SslExtractor::new(tenant, &fields);
            svc.handlers.push(Box::new(h));
        }
    }
    svc
}

/// The make_service SSL arm dispatch (ground `case ServiceType::SSL:
/// srv = new SslExtractorService(...)`).
pub fn make_service_ssl_arm(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> Option<Box<crate::network_inspectors::extractor::extractor_service::ExtractorService>> {
    match cfg.service.value() {
        crate::network_inspectors::extractor::extractor_enums::ServiceValue::Ssl =>
            Some(Box::new(make_ssl_service(cfg))),
        _ => None,
    }
}

// ============================================================================
// A3.12 service arm — the make_service QUIC arm (ground cc:~149 +
// QuicExtractorService ctor cc:513-522). Appended to extractor_service.rs.
// ============================================================================

/// Ground QuicExtractorService ctor's handler-population loop (the quic service
/// pushes one QuicExtractor per "handshake" event). As a free fn over the port's
/// concrete ExtractorService. The events/fields are cloned first to avoid the
/// overlapping borrow (E0502).
pub fn make_quic_service(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> crate::network_inspectors::extractor::extractor_service::ExtractorService {
    use crate::network_inspectors::extractor::extractor_quic::QuicExtractor;
    let mut svc = ExtractorService::new(
        cfg.tenant_id,
        cfg.fields.clone(),
        cfg.on_events.clone(),
        cfg.service,
    );
    let events = svc.events.clone();
    let fields = svc.fields.clone();
    let tenant = svc.tenant_id;
    for event in &events {
        if event == "handshake" {
            let h = QuicExtractor::new(tenant, &fields);
            svc.handlers.push(Box::new(h));
        }
    }
    svc
}

/// The make_service QUIC arm dispatch (ground `case ServiceType::QUIC:
/// srv = new QuicExtractorService(...)`).
pub fn make_service_quic_arm(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> Option<Box<crate::network_inspectors::extractor::extractor_service::ExtractorService>> {
    match cfg.service.value() {
        crate::network_inspectors::extractor::extractor_enums::ServiceValue::Quic =>
            Some(Box::new(make_quic_service(cfg))),
        _ => None,
    }
}

// ============================================================================
// A3.13 service arm — the make_service FTP arm (ground cc:134-136 +
// FtpExtractorService ctor cc:445-457). Appended to extractor_service.rs.
//
// NOTE: the ground FtpExtractorService ctor pushes THREE classes
// (FtpRequestExtractor per "request", FtpResponseExtractor per "response",
// FtpExtractor per "eot"). This unit ports the FtpExtractor leg ("eot"); the
// other two are future units.
// ============================================================================

/// Ground FtpExtractorService ctor's "eot" leg (the ftp service pushes one
/// FtpExtractor per "eot" event). As a free fn over the port's concrete
/// ExtractorService. The events/fields are cloned first to avoid the overlapping
/// borrow (E0502).
pub fn make_ftp_service(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> crate::network_inspectors::extractor::extractor_service::ExtractorService {
    use crate::network_inspectors::extractor::extractor_ftp::FtpExtractor;
    let mut svc = ExtractorService::new(
        cfg.tenant_id,
        cfg.fields.clone(),
        cfg.on_events.clone(),
        cfg.service,
    );
    let events = svc.events.clone();
    let fields = svc.fields.clone();
    let tenant = svc.tenant_id;
    for event in &events {
        if event == "eot" {
            let h = FtpExtractor::new(tenant, &fields);
            svc.handlers.push(Box::new(h));
        }
    }
    svc
}

/// The make_service FTP arm dispatch (ground `case ServiceType::FTP:
/// srv = new FtpExtractorService(...)`).
pub fn make_service_ftp_arm(
    cfg: &crate::network_inspectors::extractor::extractor_config::ServiceConfig,
) -> Option<Box<crate::network_inspectors::extractor::extractor_service::ExtractorService>> {
    match cfg.service.value() {
        crate::network_inspectors::extractor::extractor_enums::ServiceValue::Ftp =>
            Some(Box::new(make_ftp_service(cfg))),
        _ => None,
    }
}
