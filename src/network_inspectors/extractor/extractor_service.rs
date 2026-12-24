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
    // wrapping ServiceValue, not a C++ enum, so the ground's `switch` cannot
    // be a Rust `match` yet. Unit 12+ replaces this with a dispatch on
    // cfg.service.value() (the ServiceValue discriminant). For now every
    // protocol arm is deferred and the factory returns None.
    let _ = cfg.service.value(); // ground switch discriminant seat (units 12+)
    None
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
