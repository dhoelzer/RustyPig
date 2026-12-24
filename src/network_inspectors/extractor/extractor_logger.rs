//! `network_inspectors/extractor/extractor_logger.h` (76 L / 2907 B,
//! md5 `33dbf25718a9fd39736df4a73e83cc13`) +
//! `network_inspectors/extractor/extractor_logger.cc` (117 L / 3290 B,
//! md5 `7a00512bc9a7000a76e7b2de9594da1e`) — the extractor logger base:
//! the `ExtractorLogger` class (h :32-:74) and its two static faces
//! `get_connector` (cc :37-:64) + `make_logger` (cc :66-:93).
//!
//! Ground author lines (ride verbatim):
//! - h :18  "extractor_logger.h author Anna Norokh <anorokh@cisco.com>"
//! - cc :18 "extractor_logger.cc author Anna Norokh <anorokh@cisco.com>"
//!
//! The base class is the output-format logger seat: it owns a borrowed
//! `snort::Connector*` (the `output_conn` seat) and exposes the record
//! ladder (is_strict / add_header / add_footer / the ten add_field
//! overloads / open_record / close_record / get_id / flush). The CSV /
//! TSV / JSON subclass bodies (extractor_csv_logger.cc 601 L /
//! extractor_json_logger.cc 409 L) are LATER units — the `make_logger`
//! factory face lands here with those subclass seats documented as
//! DEFERRED (this unit does NOT fabricate them).
//!
//! Deviations (ALL structurally forced):
//! - The C `snort::Connector* const output_conn` (h :73) rides a
//!   `*mut dyn Connector` raw-pointer seat. The C `const` (the pointer
//!   member is not re-seatable after the ctor) rides the no-setter +
//!   `&self` method posture; the pointee stays a borrowed raw pointer
//!   (the C dtor does NOT delete output_conn — h :43 default dtor — so
//!   the Rust automatic drop must NOT free it either).
//! - The C deleted copy/move ctors + assignment (h :40-:42) ride the
//!   Rust non-Copy/non-Clone posture (no Clone/Copy derive); the C
//!   `virtual ~ExtractorLogger() = default` (h :43) rides Rust's
//!   automatic drop (a no-op for the borrowed raw pointer — the C dtor
//!   frees nothing, so Drop frees nothing).
//! - The C virtual faces (is_strict / add_header / add_footer / the ten
//!   add_field overloads / open_record / close_record — h :45-:67) ride
//!   INHERENT no-op methods, NOT a trait: ExtractorLogger is a concrete
//!   struct (extractors.rs holds the `Cell<*mut ExtractorLogger>` seat,
//!   :197), and the subclass override seats arrive with the deferred
//!   CSV/JSON logger units. The C `virtual` dispatch rides the subclass
//!   bodies when they land.
//! - The ten C `add_field` overloads (h :51-:57 scalar + h :59-:61
//!   vector) cannot share one Rust name (no overloading); each rides a
//!   distinct suffixed face per the house rename law (flow_stash
//!   get_val_i32/u32/string, binding check_ips_policy_noarg, codec
//!   data/data_mut). The C `const char*` rides `&str` (extractors.rs
//!   :59 law); `struct timeval` rides the landed `TimeVal`;
//!   `const snort::SfIp&` rides `&SfIp`; `snort::Connector::ID` rides
//!   `ConnectorId`; `const std::vector<T>&` rides `&[T]`.
//! - `get_connector`'s ErrorMessage (cc :43-:44) and the direction-gate
//!   `get_connector_direction()` read (cc :51-:61) ride cited no-ops:
//!   the Rust twin has NO global LogEngine seat (connector_manager.rs
//!   :33-:35 precedent) and the ConnectorManager slot is an opaque
//!   `*mut c_void` until the connector runtime lands (side_channel.rs
//!   cc :119-:133 precedent). The null-connector fallback (cc :46-:48)
//!   is FULLY landed (the `OnceLock` seat mirrors the C function-local
//!   static).
//! - `make_logger` (cc :66-:93) returns `Option<*mut ExtractorLogger>`;
//!   the CSV/TSV/JSON subclass seats are DEFERRED (the C `new
//!   CsvExtractorLogger`/`new JsonExtractorLogger` legs, cc :77/:80/:83,
//!   are LATER units), so the factory returns `None` — the documented
//!   not-yet-ported seat, NOT a fabricated body. The C `assert(output_
//!   conn)`/`assert(logger)` legs ride the `Option` (None == the assert
//!   failure the C would trap).

use std::sync::OnceLock;

use crate::file_api::file_lib::TimeVal;
use crate::framework::connector::{Connector, ConnectorId};
use crate::managers::connector_manager::ConnectorManager;
use crate::network_inspectors::extractor::extractor_enums::{FormatType, FormatValue, TimeType};
use crate::network_inspectors::extractor::extractor_null_conn::ExtractorNullConnector;
use crate::sfip::sf_ip::SfIp;

/// cc :46 the C function-local `static ExtractorNullConnector
/// default_connector;` seat. The Rust face rides a `OnceLock` static
/// (single object, lazy init — the C++11 function-local-static posture).
/// `ExtractorNullConnector` is Send+Sync (its config seat is a `String` +
/// a `Copy` `Direction`), so the static seat is sound.
static DEFAULT_CONNECTOR: OnceLock<ExtractorNullConnector> = OnceLock::new();

/// The ground `ExtractorLogger` base class (extractor_logger.h :32-:74):
/// the output-format logger seat. Concrete struct (NOT a trait) — the
/// C virtual faces ride inherent no-op methods; the subclass override
/// seats arrive with the deferred CSV/JSON logger units.
pub struct ExtractorLogger {
    /// h :73 `snort::Connector* const output_conn;` — the borrowed
    /// connector seat (the C `const` pointer rides the no-setter +
    /// `&self` posture; the pointee is borrowed — Drop does NOT free it,
    /// matching the C default dtor h :43 which frees nothing).
    output_conn: *mut dyn Connector,
}

impl ExtractorLogger {
    /// h :37-:38 the ctor:
    /// ```text
    /// ExtractorLogger(snort::Connector* conn) : output_conn(conn) { }
    /// ```
    /// The C deleted copy/move ctors (h :40-:42) ride the non-Copy/
    /// non-Clone posture (no derive); the C `virtual ~ExtractorLogger()
    /// = default` (h :43) rides Rust's automatic drop (a no-op for the
    /// borrowed raw pointer).
    pub fn new(output_conn: *mut dyn Connector) -> Self {
        Self { output_conn }
    }

    /// h :45-:46 `virtual bool is_strict() const { return false; }` —
    /// the base face rides the inherent no-op (false); the subclass
    /// override seat arrives with the deferred CSV/JSON units.
    pub fn is_strict(&self) -> bool {
        false
    }

    /// h :48-:49 `virtual void add_header(const std::vector<const
    /// char*>&, const snort::Connector::ID&) {}` — the base no-op face.
    /// The C `const std::vector<const char*>&` rides `&[&str]`;
    /// `snort::Connector::ID` rides `ConnectorId`.
    pub fn add_header(&self, _fields: &[&str], _id: ConnectorId) {}

    /// h :49 `virtual void add_footer(const snort::Connector::ID&) {}`
    /// — the base no-op face.
    pub fn add_footer(&self, _id: ConnectorId) {}

    // -----------------------------------------------------------------
    // the ten add_field overloads (h :51-:57 scalar + h :59-:61 vector).
    // Rust cannot overload by type; each C overload rides a distinct
    // suffixed face per the house rename law. All are base no-ops; the
    // subclass override seats arrive with the deferred CSV/JSON units.
    // -----------------------------------------------------------------

    /// h :51 `virtual void add_field(const char*, const char*) {}` —
    /// the (name, value) string face.
    pub fn add_field_str(&self, _name: &str, _value: &str) {}

    /// h :52 `virtual void add_field(const char*, const char*, size_t)`
    /// ` {}` — the (name, value, len) string face.
    pub fn add_field_str_len(&self, _name: &str, _value: &str, _len: usize) {}

    /// h :53 `virtual void add_field(const char*, uint64_t) {}` — the
    /// integer face.
    pub fn add_field_u64(&self, _name: &str, _value: u64) {}

    /// h :54 `virtual void add_field(const char*, double) {}` — the
    /// float face.
    pub fn add_field_f64(&self, _name: &str, _value: f64) {}

    /// h :55 `virtual void add_field(const char*, struct timeval) {}` —
    /// the timestamp face; `struct timeval` rides the landed `TimeVal`.
    pub fn add_field_timeval(&self, _name: &str, _value: TimeVal) {}

    /// h :56 `virtual void add_field(const char*, const snort::SfIp&)`
    /// ` {}` — the address face; rides `&SfIp`.
    pub fn add_field_sfip(&self, _name: &str, _value: &SfIp) {}

    /// h :57 `virtual void add_field(const char*, bool) {}` — the bool
    /// face.
    pub fn add_field_bool(&self, _name: &str, _value: bool) {}

    /// h :59 `virtual void add_field(const char*, const std::vector<
    /// const char*>&) {}` — the string-list face; `&[&str]`.
    pub fn add_field_str_list(&self, _name: &str, _value: &[&str]) {}

    /// h :60 `virtual void add_field(const char*, const std::vector<
    /// uint64_t>&) {}` — the integer-list face; `&[u64]`.
    pub fn add_field_u64_list(&self, _name: &str, _value: &[u64]) {}

    /// h :61 `virtual void add_field(const char*, const std::vector<
    /// bool>&) {}` — the bool-list face; `&[bool]`.
    pub fn add_field_bool_list(&self, _name: &str, _value: &[bool]) {}

    /// h :63-:64 `const snort::Connector::ID get_id(const char*
    /// service_name) const { return output_conn->get_id(service_name); }`
    /// — the delegation face. The C trusts output_conn non-null (the ctor
    /// takes it); the Rust face mirrors that trust (ground-faithful, no
    /// null guard — a null seat would be UB in BOTH languages).
    pub fn get_id(&self, service_name: &str) -> ConnectorId {
        // SAFETY: output_conn is the borrowed connector seat supplied by
        // the ctor; get_connector's fallback arm always yields a live
        // ExtractorNullConnector, and the manager arm rides the connector
        // runtime. The trait get_id takes &self (connector.rs :138).
        unsafe { (*self.output_conn).get_id(service_name) }
    }

    /// h :66 `virtual void open_record() {}` — the base no-op face.
    pub fn open_record(&self) {}

    /// h :67 `virtual void close_record(const snort::Connector::ID&) {}`
    /// — the base no-op face.
    pub fn close_record(&self, _id: ConnectorId) {}

    /// h :68 `void flush() { output_conn->flush(); }` — the delegation
    /// face. The C ignores the bool return; the Rust face mirrors that
    /// (the `let _ =` drops the trait's `bool`).
    pub fn flush(&self) {
        // SAFETY: output_conn is the borrowed connector seat (see
        // get_id). The trait flush takes &self (connector.rs :161).
        let _ = unsafe { (*self.output_conn).flush() };
    }

    // -----------------------------------------------------------------
    // cc :37-:64 the static get_connector face.
    // -----------------------------------------------------------------

    /// cc :37-:64:
    /// ```text
    /// Connector* ExtractorLogger::get_connector(const std::string& conn_name)
    /// {
    ///     Connector* connector = ConnectorManager::get_connector(conn_name);
    ///     if (connector == nullptr) {
    ///         ErrorMessage("Unable to get '%s' connector in thread %d, fallback to default\n", ...);
    ///         static ExtractorNullConnector default_connector;
    ///         return &default_connector;
    ///     }
    ///     switch (connector->get_connector_direction()) {
    ///     case CONN_DUPLEX: case CONN_TRANSMIT: return connector;
    ///     case CONN_RECEIVE: case CONN_UNDEFINED: default: break; }
    ///     return nullptr;
    /// }
    /// ```
    /// The C `protected` static (h :71) rides pub (the port has no
    /// protected; extractors.rs :94 law). Returns `Option<*mut dyn
    /// Connector>` (the C nullable `Connector*`).
    ///
    /// CITED-DEV (connector_manager.rs :33-:35 precedent): the
    /// ErrorMessage leg (cc :43-:44) is a cited no-op — the Rust twin has
    /// NO global LogEngine seat, so the exact ground text is preserved
    /// below but not emitted; the fallback still runs, so the control flow
    /// is correct.
    ///
    /// CITED-DEV (side_channel.rs cc :119-:133 precedent): the manager
    /// slot is an opaque `*mut c_void` (U40 — the connector runtime is a
    /// separate unit), so the `get_connector_direction()` read (cc :51)
    /// rides the connector runtime. Until it lands, the conservative
    /// nullptr leg (cc :63) rides: `None`. Casting the opaque slot to a
    /// `*mut dyn Connector` would be unsound (the slot is not a Rust trait
    /// object), so the direction gate cannot run yet.
    pub fn get_connector(conn_name: &str) -> Option<*mut dyn Connector> {
        // cc :39  Connector* connector = ConnectorManager::get_connector(conn_name);
        let connector = ConnectorManager::get_connector(conn_name);

        // cc :41-:49 the null arm.
        if connector.is_null() {
            // cc :43-:44 (preserved verbatim, NOT emitted — no global seat):
            //   ErrorMessage("Unable to get '%s' connector in thread %d, fallback to default\n",
            //       conn_name.c_str(), get_instance_id());
            // cc :46-:48  static ExtractorNullConnector default_connector;
            //             return &default_connector;
            let null_conn: &ExtractorNullConnector =
                DEFAULT_CONNECTOR.get_or_init(ExtractorNullConnector::new);
            let dyn_ref: &dyn Connector = null_conn;
            // SAFETY: the OnceLock seat lives for the whole program (a
            // `static`), so the escaped raw pointer stays live — the same
            // posture as the C function-local static (which also escapes a
            // pointer to a program-lifetime object). The two-step cast
            // (&dyn -> *const dyn -> *mut dyn) is the sound wide-pointer
            // path (a direct &dyn -> *mut dyn cast is rejected, E0606).
            return Some(dyn_ref as *const dyn Connector as *mut dyn Connector);
        }

        // cc :51-:63 the direction gate (cited no-op — see the doc above).
        // The three C arms ride the connector runtime:
        //   CONN_DUPLEX / CONN_TRANSMIT -> return connector (cc :53-:55)
        //   CONN_RECEIVE / CONN_UNDEFINED / default -> break (cc :57-:60)
        //   return nullptr (cc :63)
        // Until the runtime lands, the conservative nullptr leg rides.
        None
    }

    // -----------------------------------------------------------------
    // cc :66-:93 the static make_logger factory face.
    // -----------------------------------------------------------------

    /// cc :66-:93:
    /// ```text
    /// ExtractorLogger* ExtractorLogger::make_logger(FormatType f_type, const std::string& conn_name, TimeType ts_type)
    /// {
    ///     ExtractorLogger* logger = nullptr;
    ///     Connector* output_conn = get_connector(conn_name);
    ///     assert(output_conn);
    ///     switch (f_type) {
    ///     case CSV:  logger = new CsvExtractorLogger(output_conn, ts_type); break;
    ///     case TSV:  logger = new CsvExtractorLogger(output_conn, ts_type, '\t'); break;
    ///     case JSON: logger = new JsonExtractorLogger(output_conn, ts_type); break;
    ///     case MAX: default: break; }
    ///     assert(logger);
    ///     return logger;
    /// }
    /// ```
    /// Returns `Option<*mut ExtractorLogger>` (the C nullable
    /// `ExtractorLogger*`; the C `assert(logger)` leg rides the `None`
    /// arm).
    ///
    /// DEFERRED (LATER units): the CSV/TSV/JSON subclass bodies
    /// (extractor_csv_logger.cc 601 L / extractor_json_logger.cc 409 L)
    /// are NOT ported in this unit, so the three `new` legs (cc :77/:80/
    /// :83) ride `None` — the documented not-yet-ported seat, NOT a
    /// fabricated body. The `Max`/default arm (cc :85-:87) leaves the C
    /// `logger` nullptr (cc :68), which also rides `None`.
    ///
    /// The `ts_type` seat (the C `TimeType`, cc :66) rides the deferred
    /// CsvExtractorLogger/JsonExtractorLogger ctors (cc :77/:80/:83); it
    /// is unused until those units land.
    pub fn make_logger(
        f_type: FormatType,
        conn_name: &str,
        _ts_type: TimeType,
    ) -> Option<*mut ExtractorLogger> {
        // cc :70  Connector* output_conn = get_connector(conn_name);
        // cc :72  assert(output_conn) — the Rust face rides the Option
        // (None == the assert failure the C would trap). get_connector's
        // fallback arm always yields Some(...) for an unknown name, so
        // this leg only bails when the manager returned a non-null slot
        // AND the connector runtime has not landed (the cited direction-
        // gate no-op above). The seat is UNUSED until the deferred
        // CsvExtractorLogger/JsonExtractorLogger units land (they take
        // it in their ctors, cc :77/:80/:83) — the `_` prefix carries
        // that posture.
        let _output_conn = Self::get_connector(conn_name)?;

        // cc :74-:88 the switch. The three subclass seats are DEFERRED.
        match f_type.value() {
            // cc :76-:78  case FormatType::CSV: logger = new CsvExtractorLogger(output_conn, ts_type);
            FormatValue::Csv => None, // DEFERRED — extractor_csv_logger (LATER unit)
            // cc :79-:81  case FormatType::TSV: logger = new CsvExtractorLogger(output_conn, ts_type, '\t');
            FormatValue::Tsv => None, // DEFERRED — extractor_csv_logger (LATER unit)
            // cc :82-:84  case FormatType::JSON: logger = new JsonExtractorLogger(output_conn, ts_type);
            FormatValue::Json => None, // DEFERRED — extractor_json_logger (LATER unit)
            // cc :85-:87  case FormatType::MAX: // fallthrough
            //             default: break;  -> logger stays nullptr (cc :68)
            FormatValue::Max => None,
        }
    }
}
