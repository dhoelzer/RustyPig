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
//! overloads / open_record / close_record / get_id / flush).
//!
//! Unit 6 WIRED the factory: the `make_logger` CSV/TSV/JSON legs now
//! construct the landed subclasses (CsvExtractorLogger /
//! JsonExtractorLogger) and return the wide `Option<*mut dyn
//! ExtractorLoggerFace>` seat (the C-virtual-as-trait translation of
//! extractor_logger.h :43-:67 — the trait is named `ExtractorLoggerFace`
//! because a trait and struct may not share one module name, E0428; the
//! struct keeps the name `ExtractorLogger` for the forbidden
//! extractors.rs:197 seat). The `Max`/default arm rides the C nullptr leg
//! (cc :68) -> `None`.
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
//!   BOTH the inherent no-op methods above AND the unit-6 trait
//!   `ExtractorLoggerFace` (the C-virtual-as-trait translation), which the
//!   landed CSV/JSON subclasses implement and `make_logger` returns as the
//!   wide `*mut dyn ExtractorLoggerFace` seat. The struct keeps the name
//!   `ExtractorLogger` (a trait and a struct may not share one module
//!   name — E0428 — and the forbidden extractors.rs:197 seat
//!   `Cell<*mut ExtractorLogger>` imports that path); the `*Face` suffix
//!   is the house C-virtual-as-trait convention (packet_io/active.rs
//!   precedent). The base struct ALSO implements the trait (all C base
//!   no-op bodies), so the base remains a valid dyn seat.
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
//! - `make_logger` (cc :66-:93) returns `Option<*mut dyn
//!   ExtractorLoggerFace>`; unit 6 WIRED the CSV/TSV/JSON legs — they
//!   construct the real landed subclasses (CsvExtractorLogger /
//!   JsonExtractorLogger) and leak the box to a `&'static` wide seat (the
//!   C `new` heap posture; the C never frees it in this path). The
//!   `Max`/default arm rides the C nullptr leg (cc :68/:85-:87) -> `None`.
//!   The C `assert(output_conn)` leg rides the `None` arm (the
//!   get_connector fallback seat is Some for any name, so only the
//!   direction-gate conservative leg bails).

use std::sync::OnceLock;

use crate::file_api::file_lib::TimeVal;
use crate::framework::connector::{Connector, ConnectorId};
use crate::managers::connector_manager::ConnectorManager;
use crate::network_inspectors::extractor::extractor_csv_logger::CsvExtractorLogger;
use crate::network_inspectors::extractor::extractor_enums::{FormatType, FormatValue, TimeType};
use crate::network_inspectors::extractor::extractor_json_logger::JsonExtractorLogger;
use crate::network_inspectors::extractor::extractor_null_conn::ExtractorNullConnector;
use crate::sfip::sf_ip::SfIp;

/// The C-virtual-as-trait translation of extractor_logger.h:43-67: the
/// virtual dispatch seat that CsvExtractorLogger and JsonExtractorLogger
/// implement. DEVIATION (brief §5 name): the trait is named
/// `ExtractorLoggerFace`, NOT `ExtractorLogger` — Rust forbids a trait and
/// a struct sharing one name in a module (E0428, probe-verified), and the
/// struct keeps the name `ExtractorLogger` because the forbidden
/// extractors.rs:197 seat `Cell<*mut ExtractorLogger>` imports it by that
/// path. The `*Face` suffix is the house C-virtual-as-trait convention
/// (packet_io/active.rs ActiveActionFace/ActiveIoFace/... precedent).
/// `get_id` and `flush` are NOT in the trait (they delegate to
/// `output_conn`, which lives on the base struct / each subclass's own seat,
/// not on the dyn face; the C has them non-virtual / inline).
pub trait ExtractorLoggerFace {
    fn is_strict(&self) -> bool;
    fn add_header(&mut self, fields: &[&str], id: ConnectorId);
    fn add_footer(&mut self, id: ConnectorId);
    fn add_field_str(&mut self, name: &str, value: &str);
    fn add_field_str_len(&mut self, name: &str, value: &str, len: usize);
    fn add_field_u64(&mut self, name: &str, value: u64);
    fn add_field_f64(&mut self, name: &str, value: f64);
    fn add_field_timeval(&mut self, name: &str, value: TimeVal);
    fn add_field_sfip(&mut self, name: &str, value: &SfIp);
    fn add_field_bool(&mut self, name: &str, value: bool);
    fn add_field_str_list(&mut self, name: &str, value: &[&str]);
    fn add_field_u64_list(&mut self, name: &str, value: &[u64]);
    fn add_field_bool_list(&mut self, name: &str, value: &[bool]);
    fn open_record(&mut self);
    fn close_record(&mut self, id: ConnectorId);

    /// Ground extractor_logger.h:68 `void flush() { output_conn->flush(); }`
    /// — the C has it non-virtual/inline on the concrete base, but the port's
    /// dyn seat (`*mut dyn ExtractorLoggerFace`) needs it dispatchable for the
    /// `Extractor::tterm` teardown leg (extractor.cc:311). Defaulted no-op for
    /// impls without a connector seat; `ExtractorLogger` overrides with the
    /// real `output_conn->flush()` delegation.
    fn flush(&mut self) {}

    /// Ground extractor_logger.h:63-64 — a NON-virtual inline on the concrete
    /// base: `const snort::Connector::ID get_id(const char* service_name) const
    /// { return output_conn->get_id(service_name); }`. The ground's json/csv
    /// subclasses do NOT override it (they inherit the base inline), and the
    /// ground's test recorders have no such seat, so the port's trait DEFAULT
    /// is the ground's `Connector::get_id` default (framework/connector.h:119
    /// `virtual const ID get_id(const char*) const { return null; }`) — i.e.
    /// `ConnectorId::NULL`. `ExtractorLogger` overrides this with the real
    /// `output_conn` delegation (see its trait impl).
    fn get_id(&self, service_name: &str) -> ConnectorId {
        let _ = service_name;
        ConnectorId::NULL
    }
}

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
    /// Returns `Option<*mut dyn ExtractorLoggerFace>` (the C nullable
    /// `ExtractorLogger*`; the seat is now the WIDE dyn face of the
    /// `ExtractorLoggerFace` trait — the C-virtual-as-trait translation,
    /// unit 6 wires the landed CSV/JSON subclasses through it). The C
    /// `assert(output_conn)` leg rides the `None` arm; the C
    /// `assert(logger)` leg (cc :90) rides the `Max`/default `None` arm.
    ///
    /// The three subclass legs (cc :77/:80/:83) construct the REAL
    /// landed subclasses (CsvExtractorLogger / JsonExtractorLogger) and
    /// leak the box to a `&'static` wide seat via `boxed_logger` (the C
    /// `new` returns a heap pointer the caller owns; the C never frees it
    /// in this path — match that posture). The `Max`/default arm
    /// (cc :85-:87) leaves the C `logger` nullptr (cc :68), which rides
    /// `None`.
    ///
    /// The `ts_type` seat (the C `TimeType`, cc :66) rides the
    /// CsvExtractorLogger/JsonExtractorLogger ctors (cc :77/:80/:83).
    pub fn make_logger(
        f_type: FormatType,
        conn_name: &str,
        ts_type: TimeType,
    ) -> Option<*mut dyn ExtractorLoggerFace> {
        // cc :70  Connector* output_conn = get_connector(conn_name);
        // cc :72  assert(output_conn) — the Rust face rides the Option
        // (None == the assert failure the C would trap). get_connector's
        // fallback arm always yields Some(...) for an unknown name, so
        // this leg only bails when the manager returned a non-null slot
        // AND the connector runtime has not landed (the cited direction-
        // gate no-op above). The subclass ctors take the connector seat
        // directly (deviation (a): each subclass rides its OWN
        // output_conn seat — extractor_csv_logger.rs /
        // extractor_json_logger.rs struct comments).
        let conn = Self::get_connector(conn_name)?;

        // cc :74-:88 the switch. The three subclass legs construct the
        // REAL landed subclasses (unit 6 wiring).
        match f_type.value() {
            // cc :76-:78  case FormatType::CSV: logger = new CsvExtractorLogger(output_conn, ts_type);
            FormatValue::Csv => {
                let lg = CsvExtractorLogger::new(conn, ts_type, ',');
                Some(boxed_logger(lg))
            }
            // cc :79-:81  case FormatType::TSV: logger = new CsvExtractorLogger(output_conn, ts_type, '\t');
            FormatValue::Tsv => {
                let lg = CsvExtractorLogger::new(conn, ts_type, '\t');
                Some(boxed_logger(lg))
            }
            // cc :82-:84  case FormatType::JSON: logger = new JsonExtractorLogger(output_conn, ts_type);
            FormatValue::Json => {
                let lg = JsonExtractorLogger::new(conn, ts_type);
                Some(boxed_logger(lg))
            }
            // cc :85-:87  case FormatType::MAX: // fallthrough
            //             default: break;  -> logger stays nullptr (cc :68)
            FormatValue::Max => None,
        }
    }
}

/// cc :77/:80/:83 the C `new CsvExtractorLogger/JsonExtractorLogger` heap
/// allocation posture: leak the box to get a `&'static` wide dyn seat. The
/// C `new` returns a heap pointer that outlives the call and the caller
/// owns; the C never frees it in this path — match that posture.
fn boxed_logger<L: ExtractorLoggerFace + 'static>(lg: L) -> *mut dyn ExtractorLoggerFace {
    let mut b: Box<L> = Box::new(lg);
    // SAFETY: leak the box to a 'static wide seat mirroring the C `new`
    // heap allocation that make_logger returns and the caller owns. The
    // wide pointer is derived from the leaked Box (the sound idiom), NOT
    // from a local that is moved. Mirrors the cc :77/:80/:83
    // `new CsvExtractorLogger/JsonExtractorLogger` legs.
    Box::into_raw(b) as *mut dyn ExtractorLoggerFace
}

// ---------------------------------------------------------------------
// The base struct ALSO implements the trait face, with the C base
// virtual bodies (all no-op / false — extractor_logger.h :45-:67), so
// the base remains a valid dyn seat. The inherent no-op methods above
// stay (the base twin tests them); the trait faces delegate to them.
// The C receiver conflict is resolved by the trait using &mut self
// UNIFORMLY (the ground faces are non-const, h :45-:67); the base's
// inherent methods keep their &self posture (brief §4).
// ---------------------------------------------------------------------
impl ExtractorLoggerFace for ExtractorLogger {
    /// h :45-:46 `virtual bool is_strict() const { return false; }` —
    /// the base no-op (false); delegate to the inherent face. Trait
    /// `&self` == inherent `&self`, so the plain call resolves to the
    /// inherent (no recursion).
    fn is_strict(&self) -> bool {
        self.is_strict()
    }

    /// h :48-:49 the base no-op; delegate to the inherent face. The
    /// inherent takes `&self` while the trait face is `&mut self`; a plain
    /// `self.add_header(..)` would resolve back to the TRAIT method
    /// (infinite recursion — probe-verified on the subclass), so the call
    /// is fully qualified against the inherent with an immutable reborrow
    /// `&*self`, which only matches the inherent's `&self` receiver.
    fn add_header(&mut self, fields: &[&str], id: ConnectorId) {
        ExtractorLogger::add_header(&*self, fields, id)
    }

    /// h :49 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_footer(&mut self, id: ConnectorId) {
        ExtractorLogger::add_footer(&*self, id)
    }

    /// h :51 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_str(&mut self, name: &str, value: &str) {
        ExtractorLogger::add_field_str(&*self, name, value)
    }

    /// h :52 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_str_len(&mut self, name: &str, value: &str, len: usize) {
        ExtractorLogger::add_field_str_len(&*self, name, value, len)
    }

    /// h :53 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_u64(&mut self, name: &str, value: u64) {
        ExtractorLogger::add_field_u64(&*self, name, value)
    }

    /// h :54 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_f64(&mut self, name: &str, value: f64) {
        ExtractorLogger::add_field_f64(&*self, name, value)
    }

    /// h :55 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_timeval(&mut self, name: &str, value: TimeVal) {
        ExtractorLogger::add_field_timeval(&*self, name, value)
    }

    /// h :56 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_sfip(&mut self, name: &str, value: &SfIp) {
        ExtractorLogger::add_field_sfip(&*self, name, value)
    }

    /// h :57 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_bool(&mut self, name: &str, value: bool) {
        ExtractorLogger::add_field_bool(&*self, name, value)
    }

    /// h :59 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_str_list(&mut self, name: &str, value: &[&str]) {
        ExtractorLogger::add_field_str_list(&*self, name, value)
    }

    /// h :60 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_u64_list(&mut self, name: &str, value: &[u64]) {
        ExtractorLogger::add_field_u64_list(&*self, name, value)
    }

    /// h :61 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn add_field_bool_list(&mut self, name: &str, value: &[bool]) {
        ExtractorLogger::add_field_bool_list(&*self, name, value)
    }

    /// h :66 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn open_record(&mut self) {
        ExtractorLogger::open_record(&*self)
    }

    /// h :67 the base no-op; delegate to the inherent face (fully
    /// qualified against the `&self` inherent — see add_header).
    fn close_record(&mut self, id: ConnectorId) {
        ExtractorLogger::close_record(&*self, id)
    }

    /// h:68 `void flush() { output_conn->flush(); }` — delegate to the
    /// inherent `&self` face (same fully-qualified idiom as open_record).
    fn flush(&mut self) {
        ExtractorLogger::flush(&*self)
    }

    /// h :63-64 the NON-virtual inline `get_id` — delegate to the inherent
    /// face. Trait `&self` == inherent `&self`, so the plain call resolves to
    /// the inherent (no recursion). This is the arm the service subclasses'
    /// `internal_tinit` reaches through the dyn seat (iii.b/iii.c).
    fn get_id(&self, service_name: &str) -> ConnectorId {
        self.get_id(service_name)
    }
}
