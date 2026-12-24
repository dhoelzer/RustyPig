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