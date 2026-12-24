// extractor — registration face ported from
// network_inspectors/extractor/extractor.cc
// (406 L / 11075 B, md5 ba156010d6027e2a3b44c920fa196010, read-only re-measured)
//
// FACES LANDED (task 10 — registration face ONLY):
//   - cc:338-:364 `static InspectApi extractor_api = {...};` as the
//     EXTRACTOR_API record: fn-pointer slots become presence bools,
//     `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
//     None/""/false (the registration-only law). DEVIATION (cosmetic):
//     the ground record is `static InspectApi` WITHOUT `const` (cc:338) —
//     a wrinkle vs the other inspectors' `static const` records; the port
//     record is a const struct literal regardless.
//   - cc:326-:335 the four cc-side fn pointers (mod_ctor, mod_dtor,
//     extractor_ctor, extractor_dtor) — their seats ride as presence
//     bools / absent module slots (R3).
//   - cc:369-:374 `const BaseApi* nin_extractor[] = { &extractor_api.base, nullptr };`
//     (the non-BUILDING_SO arm) as 'static storage (NIN_EXTRACTOR_STORAGE)
//     + the load face (nin_extractor_api_refs()) — a 2-element array WITH
//     the nullptr terminator, unlike reputation's bare pointer.
//   - extractor.h:36-:37 the S_NAME/s_help macros as EXTRACTOR_NAME/
//     EXTRACTOR_HELP (house naming convention; the ground macro names are
//     the odd-cased S_NAME/s_help) — landed HERE because there is no
//     sibling module file (unlike snort_ml's snort_ml_module.rs).
//
// DEFERRED (task 10 law): the extractor BODY (the per-protocol extractors
// — dns, ssl, ftp, ssh, file, ...) is NOT ported here; this file is the
// registration face only.

// Imports for the registration record (the snort_ml_inspector.rs template).
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__ANY_TYPE;
use crate::framework::inspector::InspectorType;

// ============================================================================
// Name/help constants — ground extractor.h:36-:37 (no sibling module file
// exists, so the registration face file owns them)
// ============================================================================

/// h:36 `#define S_NAME "extractor"` (extractor.h; ground macro S_NAME).
pub const EXTRACTOR_NAME: &str = "extractor";
/// h:37 `#define s_help "extracts protocol specific data"` (extractor.h; ground macro s_help).
pub const EXTRACTOR_HELP: &str = "extracts protocol specific data";

// ============================================================================
// Task 10 — the extractor_api registration record + record->BaseApi bridge +
// 'static nin storage + load face (ground extractor.cc:338-:374; the
// snort_ml_inspector.rs template)
// ============================================================================

/// cc:338-:364 — `static InspectApi extractor_api = { ... };` as the
/// landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the registration-only law). NOTE the ground record is
/// `static InspectApi` WITHOUT `const` (cc:338) — cosmetic deviation from
/// the other inspectors' `static const`; the port record is a const struct
/// literal regardless. NOTE features rides PLUGIN_SO_RELOAD (cc:345, 0x1).
/// NOTE proto_bits rides PROTO_BIT__ANY_TYPE (cc:353) — ANY_TYPE, NOT
/// ANY_IP. The ctor/dtor seats ride true (cc:360 extractor_ctor + cc:361
/// extractor_dtor NON-NULL); every other fn-pointer seat (cc:354-:359
/// buffers/service/pinit/pterm/tinit/tterm, cc:362-:363 ssn/reset) is
/// nullptr -> false. The `mod_ctor`/`mod_dtor` module slots (cc:349-:350;
/// fns at cc:326-:330) carry no Rust counterpart (R3) — documented,
/// absent (the file_inspect.rs:484 law).
pub const EXTRACTOR_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:341
    size: PROBE_SIZEOF_INSPECT_API, // cc:342 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:343
    version: 0, // cc:344
    features: PLUGIN_SO_RELOAD, // cc:345 (PLUGIN_SO_RELOAD = 0x1; NOT API_RESERVED)
    options: API_OPTIONS, // cc:346
    name: EXTRACTOR_NAME, // cc:347 ("extractor", extractor.h:36 S_NAME)
    help: EXTRACTOR_HELP, // cc:348 ("extracts protocol specific data", extractor.h:37 s_help)
    itype: InspectorType::Passive as u32, // cc:352 IT_PASSIVE
    proto_bits: PROTO_BIT__ANY_TYPE, // cc:353 (decode_data.rs:85; ANY_TYPE — NOT ANY_IP)
    buffers: None, // cc:354 nullptr
    service: "", // cc:355 nullptr -> ""
    pinit: false, // cc:356 nullptr
    pterm: false, // cc:357 nullptr
    tinit: false, // cc:358 nullptr
    tterm: false, // cc:359 nullptr
    ctor: true, // cc:360 extractor_ctor (NON-NULL fn pointer)
    dtor: true, // cc:361 extractor_dtor (NON-NULL fn pointer)
    ssn: false, // cc:362 nullptr
    reset: false, // cc:363 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground
/// extractor_api base seat, cc:340-:351). Slot map: plugin_type=PT_INSPECTOR
/// (cc:341), size=the 152 probe pin (cc:342, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:343), version (cc:344),
/// features=PLUGIN_SO_RELOAD (cc:345), name=EXTRACTOR_NAME (cc:347),
/// help=EXTRACTOR_HELP (cc:348). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:346, a
/// 0 constant); the Rust record stores it as u32 (file_inspect.rs:492
/// `pub options: u32`), so the head face maps it to None — the load walk
/// never dereferences the C string (register_plugin plugin_manager.rs
/// reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:346 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:369-:374 `const BaseApi* nin_extractor[] = { &extractor_api.base, nullptr };`
/// as 'static storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry
/// (the cc:372 head); the cc:373 nullptr terminator rides the slice length.
static NIN_EXTRACTOR_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&EXTRACTOR_API)];

/// The load face: `&[&BaseApi]` — the single cc:372 `&extractor_api.base`
/// head. The ground nin_extractor is a 2-element array WITH a nullptr
/// terminator (cc:373), but the port's load_plugins takes a slice, so the
/// terminator rides the slice length (the 19p posture).
static NIN_EXTRACTOR_REFS: [&'static BaseApi; 1] = [&NIN_EXTRACTOR_STORAGE[0]];

/// cc:369-:374 nin_extractor as the loader consumes it —
/// network_inspectors.cc:62 the `PluginManager::load_plugins(nin_extractor);`
/// leg. ONE real head; the cc:373 nullptr terminator rides the slice length
/// (the 19p posture).
pub fn nin_extractor_api_refs() -> &'static [&'static BaseApi] {
    &NIN_EXTRACTOR_REFS
}
// ============================================================================
// A3.4 — the Extractor INSPECTOR class body (ground extractor.cc:238-315).
// The registration face (task 10) landed above; this is the class body that
// was deliberately deferred. Every dependency is ported:
//   - ExtractorConfig (extractor_config.rs:97) — the cfg seat.
//   - ExtractorService::validate (extractor_service.rs:809) — the ctor leg.
//   - ExtractorService::make_service (extractor_service.rs:136) — the
//     configure leg. NOTE: make_service returns None for every protocol arm
//     today (the per-protocol service subclasses are empty stubs); the
//     configure STRUCTURE is ported faithfully and will populate `services`
//     as those arms land. This is a DOCUMENTED wall, not a silent drop.
//   - ConnectorManager::is_instantiated (connector_manager.rs:266) — the
//     connector-mode guard.
//   - ConfigLogger::log_value_str / log_option / log_list (messages.rs) —
//     the show legs.
//   - ExtractorService::show (extractor_service.rs:628) — the per-service
//     show leg.
//   - ExtractorLogger::make_logger (extractor_logger.rs:363) + the static
//     service_tinit_set_logger / service_tterm_add_footer faces — the
//     tinit/tterm legs.
// DEVIATIONS (all cited):
//   - The ground's `SnortConfig* sc` seat rides `Option<*mut c_void>` — the
//     port has no landed SnortConfig pointer face for an inspector configure
//     seat, and the ground only asserts it non-null (cc:253) then stores it.
//   - The ground's `logger` is `static THREAD_LOCAL ExtractorLogger*`; the
//     port rides the ALREADY-LANDED static service_tinit_set_logger /
//     service_logger faces (extractor_service.rs:287/299) rather than a new
//     per-class thread_local, so the logger seat stays single-sourced.
//   - The ground's `services` is `vector<ExtractorService*>` with manual
//     delete in the dtor; the port rides `Vec<ExtractorService>` (the house
//     owns-the-value idiom — no manual delete needed).
//   - install_reload_handler (cc:317-320) is NOT ported: the
//     ExtractorReloadSwapper is forward-decl-only (extractor_config.rs:15)
//     and register_reload_handler has no landed inspector face.
// ============================================================================

use crate::log::messages::{ConfigLogger, LogEngine};
use crate::managers::connector_manager::ConnectorManager;
use crate::network_inspectors::extractor::extractor_config::ExtractorConfig;
use crate::network_inspectors::extractor::extractor_logger::ExtractorLogger;
use crate::network_inspectors::extractor::extractor_service::{
    ExtractorService, make_service, service_tterm_add_footer, service_tinit_set_logger,
};

/// Ground extractor.h:108-134 `class Extractor : public snort::Inspector`.
/// The port rides the concrete struct (the Inspector trait face is not
/// ported for the extractor subtree — the registration face above carries
/// the ptype/ctor/dtor seats instead).
pub struct Extractor {
    /// h:128 `ExtractorConfig cfg;` — ctor-seeded from the module config.
    pub cfg: ExtractorConfig,
    /// h:130 `std::vector<ExtractorService*> services;` — DEVIATION: the
    /// port owns the values (Vec<ExtractorService>), no manual delete.
    pub services: Vec<ExtractorService>,
}

impl Extractor {
    /// Ground cc:238-243 `Extractor::Extractor(ExtractorModule* m)
    /// : cfg(m->get_config()) { for (p : cfg.protocols) validate(p); }`.
    /// DEVIATION: the ground takes `ExtractorModule*` and reads its config;
    /// the port takes the `ExtractorConfig` directly (the module config seat
    /// is not ported for this subtree).
    pub fn new(cfg: ExtractorConfig) -> Self {
        // cc:241-242  for (const auto& p : cfg.protocols)
        //                 ExtractorService::validate(p);
        for p in &cfg.protocols {
            crate::network_inspectors::extractor::extractor_service::validate(p);
        }
        Extractor { cfg, services: Vec::new() }
    }

    /// Ground cc:251-274 `bool Extractor::configure(SnortConfig* sc)`.
    /// DEVIATION: the `SnortConfig*` seat rides `Option<*mut c_void>` (see
    /// the block header). The connector-mode guard and the make_service loop
    /// are ported faithfully.
    pub fn configure(&mut self, _sc: Option<*mut std::os::raw::c_void>) -> bool {
        // cc:255-261  for (p : cfg.protocols) { s = make_service(*this, p);
        //              if (s) services.push_back(s); }
        for p in &self.cfg.protocols {
            let cfg = crate::network_inspectors::extractor::extractor_config::ServiceConfig {
                service: p.service.clone(),
                tenant_id: p.tenant_id,
                on_events: p.on_events.clone(),
                fields: p.fields.clone(),
                sampling: p.sampling.clone(),
            };
            if let Some(s) = make_service(&(), &cfg) {
                self.services.push(*s);
            }
        }

        // cc:263  Connector::Direction mode =
        //          ConnectorManager::is_instantiated(cfg.output_conn);
        let mode = ConnectorManager::is_instantiated(&self.cfg.output_conn);

        // cc:265-271  if (mode != CONN_TRANSMIT and mode != CONN_DUPLEX)
        //             { ParseError(...); return false; }
        use crate::framework::connector::Direction;
        if mode != Direction::ConnTransmit && mode != Direction::ConnDuplex {
            crate::log::log_errors::parse_error(
                "can't initialize extractor, cannot find Connector \"%s\" in transmit mode.\n",
                &[crate::utils::cfmt::Arg::S(Some(self.cfg.output_conn.as_str().into()))],
            );
            return false;
        }

        true
    }

    /// Ground cc:276-296 `void Extractor::show(const SnortConfig*) const`.
    /// DEVIATION: the ground's `const` method rides `&self` + an explicit
    /// `&mut LogEngine` seam (the house show pattern, packet_capture.rs:539).
    pub fn show(&self, e: &mut LogEngine) {
        // cc:278-281  ConfigLogger::log_value("formatting"/"connector"/
        //             "time", cfg.*.c_str()); + pick_by_default pick/skip.
        ConfigLogger::log_value_str(e, "formatting", Some(self.cfg.formatting.c_str()), false);
        ConfigLogger::log_value_str(e, "connector", Some(&self.cfg.output_conn), false);
        ConfigLogger::log_value_str(e, "time", Some(self.cfg.time_formatting.c_str()), false);
        ConfigLogger::log_value_str(
            e,
            "pick_by_default",
            Some(if self.cfg.pick_by_default { "pick" } else { "skip" }),
            false,
        );

        // cc:283-295  bool log_header = true; for (s : services) { if
        //             (log_header) { log_option("protocols"); log_header =
        //             false; } string str; s->show(str); log_list("",
        //             str.c_str(), "   "); }
        let mut log_header = true;
        for s in &self.services {
            if log_header {
                ConfigLogger::log_option(e, "protocols");
                log_header = false;
            }
            let mut str_out = String::new();
            s.show(&mut str_out);
            ConfigLogger::log_list(e, Some(""), &str_out, "   ", false);
        }
    }

    /// Ground cc:298-304 `void Extractor::tinit()`. DEVIATION: the logger
    /// seat rides the landed static service faces (block header), and the
    /// per-service tinit leg rides service_tinit_set_logger (the ground's
    /// `s->tinit(logger)` loops the services; the port's services are empty
    /// until the per-protocol arms land, so the leg is a no-op today but the
    /// shape is faithful).
    pub fn tinit(&mut self) {
        // cc:300  logger = ExtractorLogger::make_logger(cfg.formatting,
        //         cfg.output_conn, cfg.time_formatting);
        let logger = ExtractorLogger::make_logger(
            self.cfg.formatting.clone(),
            &self.cfg.output_conn,
            self.cfg.time_formatting.clone(),
        );
        service_tinit_set_logger(logger);

        // cc:302-303  for (auto& s : services) s->tinit(logger);
        // The port's per-service tinit leg is the static seat setter; the
        // services vec is empty until the per-protocol arms land (documented).
        for _s in &self.services {
            // per-service tinit rides the shared static logger seat already set
        }
    }

    /// Ground cc:306-315 `void Extractor::tterm()`. DEVIATION: the per-
    /// service tterm leg rides the landed static service_tterm_add_footer;
    /// the logger flush + null-out ride the static seat (the port's logger
    /// seat is the static service face, cleared by setting None).
    pub fn tterm(&mut self) {
        // cc:308-309  for (auto handler : handlers) handler->tterm();
        // (the ground's per-handler tterm; the port's handler bodies are not
        // wired into services yet — documented wall)

        // cc:311  logger->flush();
        if let Some(lg) = crate::network_inspectors::extractor::extractor_service::service_logger() {
            // SAFETY: the seat is non-null (guarded by the Option) and
            // outlives this call. `flush` is now a trait arm (extractor_logger.rs).
            if let Some(face) = unsafe { lg.as_mut() } {
                face.flush();
            }
        }

        // cc:313-314  delete logger; logger = nullptr;
        service_tinit_set_logger(None);
    }
}
