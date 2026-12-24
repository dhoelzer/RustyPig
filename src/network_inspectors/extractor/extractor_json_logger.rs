// extractor_json_logger helpers - ported from network_inspectors/extractor/extractor_json_logger.{h,cc}
//
// Ground (READ-ONLY, re-measured at test time):
//   network_inspectors/extractor/extractor_json_logger.h   65 L / 2498 B / md5 aaedde3c59ebdd074cd917e65e02a2ae
//   network_inspectors/extractor/extractor_json_logger.cc 409 L / 10421 B / md5 53d450509e395f1d44705b885f4a785d
//
// Ground author lines (ride verbatim): "extractor_json_logger.h author Cisco"
// (h :18) / "extractor_json_logger.cc author Cisco" (.cc :18); copyright
// "(C) 2024-2026 Cisco and/or its affiliates. All rights reserved." (.cc :2).
//
// The ground `JsonExtractorLogger : public ExtractorLogger` (h :29-:63) is the
// JSON record-formatter: it builds a JSON object in the `out_buffer` string
// (h :50, protected) and transmits it through the output connector. The class
// is ported VERBATIM under the house rename law:
//   - C name overloads collapse to distinct suffixed Rust faces (the base
//     ExtractorLogger face names are mirrored: add_field_str / add_field_str_len
//     / add_field_u64 / add_field_f64 / add_field_timeval / add_field_sfip /
//     add_field_bool / add_field_str_list / add_field_u64_list /
//     add_field_bool_list).
//   - The C `const char*` VALUE faces ride `&[u8]` (the ground .cc includes are
//     byte-oriented: escape_json_append escapes byte-wise), and the C nullable
//     `const char*` rides `Option<&[u8]>` (the oracle's nullptr case, cc :368,
//     passes None).
//   - The C member-fn-pointer seat `void (JsonExtractorLogger::*add_ts)(const
//     char*, const struct timeval&)` (h :61) rides a plain Rust fn pointer
//     `fn(&mut JsonExtractorLogger, &str, TimeVal)` selected in the ctor by a
//     match on `TimeType::value()` (the ground ctor switch cc :50-:72). The
//     `this` the C member pointer binds implicitly is passed explicitly as the
//     first arg. DEVIATION (h): the CSV twin's dispatch dropped the field name
//     (the CSV ts faces ignore it); the JSON ts faces USE it (every ts face
//     calls write_key(f), cc :158-:211), so the Rust dispatch carries the name.
//
// DEVIATIONS (all cited):
//   (a) INHERITANCE -> OWN CONNECTOR SEAT. The C subclass inherits
//       `snort::Connector* const output_conn` (extractor_logger.h :73) from the
//       base. The landed Rust base (extractor_logger.rs :89) keeps `output_conn`
//       PRIVATE with NO accessor, and `ExtractorLogger::make_logger` returns
//       `Option<*mut ExtractorLogger>` — a concrete subclass CANNOT be upcast to
//       the base pointer, so wiring make_logger's JSON seat is structurally
//       impossible without breaking the landed gates
//       (tests/extractor_logger_parity_test.rs `make_logger_deferred_seats`
//       asserts the None arms and `landing_identity_pins` md5-pins
//       extractor_logger.rs). JsonExtractorLogger therefore rides its OWN
//       `output_conn` seat (the spec's documented "OR document it" branch);
//       make_logger's JSON arm stays DEFERRED.
//   (b) TIME CONFIG SEAT. The ground `ts_print` (utils/util.cc :140) reads
//       `SnortConfig::get_conf()` internally (a global). The port has NO global
//       config seat, so the ts faces ride an explicit `time_cfg: TimeCfg` field
//       (default = all-zero, matching the C default SnortConfig).
//   (c) ts_snort / ts_snort_yy MAPPING. Ground `ts_print(&v, ts, false)`
//       (cc :160) and `ts_print(&v, ts, true)` (cc :171); the C third arg is the
//       `yyyymmdd` flag (utils/util.h :122). The landed port splits the arms:
//       `ts_print` (output_include_year arm + yyyymmdd arm) and `ts_print_mmdd`
//       (no-year mm-dd arm). Hence ts_snort = `output_include_year ? ts_print :
//       ts_print_mmdd` and ts_snort_yy = `ts_print` always.
//   (d) SfIpString SEAT. The ground `snort::SfIpString buf; v.ntop(buf);`
//       (cc :134-:135) rides the landed `SfIp::ntop(&self, bool) ->
//       Option<String>` (sf_ip.rs :764). The C `buf[0] == '\0'` arm (cc
//       :137-:138) skips the WHOLE field (write_key is never reached) — unlike
//       the CSV twin, where the delimiter was already pushed — so the Rust
//       `None` arm returns BEFORE write_key.
//   (e) double FACE. The ground `std::snprintf(buf, sizeof(buf), "%.*f",
//       precision, v)` (cc :126) rides the landed `cfmt::cfmt` (the ONLY landed
//       SnortSnprintf mapping): `cfmt("%.*f", &[Arg::I(6), Arg::F(v)])`. The
//       `*` precision consumes `Arg::I(6)` FIRST, the value second.
//   (f) ConnectorMsg BORROW -> COPY. The ground `ConnectorMsg cmsg(..., false)`
//       (cc :86-:87) hands off a non-owning borrow. The landed
//       `ConnectorMsg::from_bytes` (connector.rs :70) COPIES the bytes and
//       `owns()` is always true (connector.rs :97); the non-owning hand-off has
//       no Rust equivalent (banked deviation).
//   (g) `const char*` keys ride `&str` and values ride `String::from_utf8_lossy`
//       / byte slices (the house mapping). The oracle keys/values are ASCII, so
//       the conversions are exact for the parity oracle.
//   (i) ORACLE IPv6 FORM. The ground oracle case "json field bad ip" (cc
//       :383-:399) expects the FULLY EXPANDED IPv6 form
//       "2001:0db8:85a3:0000:0000:8a2e:0370:7334", which the ground
//       snort_inet_ntop emits ONLY under the static `SfIp::test_features`
//       (sf_ip.cc :411 + the :437-:461 `%04x` arm); that static defaults false
//       (sf_ip.cc :39) and NO extractor unit test sets it. The port has no
//       global test_features seat and rides `ntop(false)` per the brief, so the
//       port emits the glibc-compressed form "2001:db8:85a3::8a2e:370:7334".
//       The twin pins the port's actual output and documents the delta.

use crate::file_api::file_lib::TimeVal;
use crate::framework::connector::{Connector, ConnectorId, ConnectorMsg};
use crate::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace;
use crate::helpers::json_stream::escape_json_append;
use crate::sfip::sf_ip::SfIp;
use crate::utils::cfmt::{cfmt, Arg};
use crate::utils::util::{ts_print, ts_print_mmdd, TimeCfg};

use crate::network_inspectors::extractor::extractor_enums::{TimeType, TimeValue};
use crate::network_inspectors::extractor::extractor_null_conn::ExtractorNullConnector;

/// C `std::strlen(v)` semantics on a byte slice: the length up to (not
/// including) the first NUL. The ground value faces pass `std::strlen(v)`
/// (cc :98 / :109) and `std::strlen(*it)` (cc :222 / :229), so an interior NUL
/// truncates the escaped run; the parity oracle inputs are NUL-free ASCII, so
/// this is exact for the oracle and faithful in general.
fn cstr_len(b: &[u8]) -> usize {
    b.iter().position(|&c| c == 0).unwrap_or(b.len())
}

/// The ground `JsonExtractorLogger` class (extractor_json_logger.h :29-:63).
pub struct JsonExtractorLogger {
    /// The output connector seat (deviation (a): the C inherits
    /// `snort::Connector* const output_conn` from ExtractorLogger, but the
    /// landed Rust base keeps it private with no accessor, so this class rides
    /// its own borrowed seat — the C `const` pointer rides the no-setter +
    /// `&self`-ish posture; Drop does NOT free it).
    output_conn: *mut dyn Connector,
    /// h :50 `std::string out_buffer;` (protected) — the JSON object buffer.
    out_buffer: String,
    /// h :62 `bool first_field_written = false;` — the key-separator latch
    /// (write_key cc :34-:39).
    first_field_written: bool,
    /// h :61 `void (JsonExtractorLogger::*add_ts)(const char*, const struct
    /// timeval&);` — the timestamp dispatch (deviation (h): a plain Rust fn
    /// pointer carrying the field name; the C member-pointer `this` is passed
    /// explicitly).
    add_ts: fn(&mut JsonExtractorLogger, &str, TimeVal),
    /// deviation (b): the explicit time-config seat the ground ts_print reads
    /// from the global SnortConfig.
    time_cfg: TimeCfg,
}

impl JsonExtractorLogger {
    /// h :32 ctor `JsonExtractorLogger(snort::Connector*, TimeType)` +
    /// cc :48-:73 the ctor body (the add_ts switch). No default arguments.
    pub fn new(output_conn: *mut dyn Connector, ts_type: TimeType) -> Self {
        // cc :50-:72 the switch. TimeType::MAX and the default arm both ride
        // ts_snort (cc :68-:71 fallthrough).
        Self::new_inner(output_conn, ts_type)
    }

    /// The ground's own unit-test fixture (extractor_json_logger.cc :283) does
    /// `JsonExtractorLogger(new ExtractorNullConnector, TimeType::MAX)` — the
    /// oracle transmits through a real (do-nothing) null connector. The C wide
    /// `snort::Connector*` has no Rust null-pointer face (`std::ptr::null_mut()`
    /// cannot resolve `*mut dyn Connector` because the wide pointee metadata is
    /// not `()`), so this no-connector seat is the sound Rust equivalent: a null
    /// wide pointer built by widening a null thin pointer (probe-verified:
    /// `*const T as *const dyn Trait as *mut dyn Trait` yields `is_null() ==
    /// true`), and close_record guards on it. This is the ground-faithful
    /// nullptr posture, not a new deviation (mirrors the CSV twin).
    pub fn new_no_conn(ts_type: TimeType) -> Self {
        // SAFETY: a null thin pointer widened to the wide seat — the result is
        // a null fat pointer (never dereferenced; close_record guards on
        // is_null()). Mirrors the C `nullptr` Connector* posture.
        let null_conn: *mut dyn Connector = {
            let thin: *const ExtractorNullConnector = std::ptr::null();
            thin as *const dyn Connector as *mut dyn Connector
        };
        Self::new_inner(null_conn, ts_type)
    }

    fn new_inner(output_conn: *mut dyn Connector, ts_type: TimeType) -> Self {
        // cc :50-:72 the switch on ts_type. TimeType::MAX and the default arm
        // both ride ts_snort (cc :68-:71 fallthrough).
        let add_ts = match ts_type.value() {
            TimeValue::Snort => Self::ts_snort,
            TimeValue::SnortYy => Self::ts_snort_yy,
            TimeValue::Unix => Self::ts_unix,
            TimeValue::UnixS => Self::ts_sec,
            TimeValue::UnixUs => Self::ts_usec,
            TimeValue::Max => Self::ts_snort,
        };
        Self {
            output_conn,
            out_buffer: String::new(),
            first_field_written: false,
            add_ts,
            time_cfg: TimeCfg::default(),
        }
    }

    /// h :53 `void write_key(const char*);` + cc :33-:46 the body: the
    /// first-field latch (`", "` separator after the first key), the opening
    /// quote, the (nullable) key, and the `": "` suffix. The C nullable
    /// `const char* key` rides `Option<&str>` (the `if (key)` arm, cc :40-:41).
    fn write_key(&mut self, key: Option<&str>) {
        // cc :34-:39  if (!first_field_written) first_field_written = true;
        //             else out_buffer += ", ";
        if !self.first_field_written {
            self.first_field_written = true;
        } else {
            self.out_buffer.push_str(", ");
        }

        // cc :41  out_buffer += '"';
        self.out_buffer.push('"');

        // cc :43-:44  if (key) out_buffer += key;
        if let Some(k) = key {
            self.out_buffer.push_str(k);
        }

        // cc :46  out_buffer += "\": ";
        self.out_buffer.push_str("\": ");
    }

    /// h :46 `void open_record() override;` + cc :75-:80 the body: clear the
    /// buffer, seed `"{ "`, reset the first-field latch.
    pub fn open_record(&mut self) {
        self.out_buffer.clear();
        self.out_buffer.push_str("{ ");
        self.first_field_written = false;
    }

    /// h :47 `void close_record(const snort::Connector::ID&) override;` +
    /// cc :82-:90 the body: append `" }"`, wrap the buffer in a ConnectorMsg
    /// (deviation (f): the C non-owning borrow rides the landed copying
    /// `ConnectorMsg::from_bytes`), and transmit.
    pub fn close_record(&mut self, id: ConnectorId) {
        // cc :84  out_buffer += " }";
        self.out_buffer.push_str(" }");

        // cc :86-:87  snort::ConnectorMsg cmsg(reinterpret_cast<const
        // uint8_t*>(out_buffer.c_str()), out_buffer.length(), false);
        let cmsg = ConnectorMsg::from_bytes(self.out_buffer.as_bytes(), 0);

        // cc :89  output_conn->transmit_message(cmsg, service_id);
        // SAFETY: output_conn is the borrowed connector seat (see deviation
        // (a)); the no-connector seat rides null and skips transmit.
        if !self.output_conn.is_null() {
            unsafe {
                (*self.output_conn).transmit_message(&cmsg, &id);
            }
        }
    }

    // -----------------------------------------------------------------
    // cc :92-:156 the seven scalar add_field faces + cc :213-:270 the three
    // vector faces. Each writes a `"key": ` pair via write_key, then the
    // value. The C first parameter (the field name, `const char*`) rides
    // `name`.
    // -----------------------------------------------------------------

    /// cc :92-:101 `add_field(const char* f, const char* v)` — early-return on
    /// null/empty (`if (!v or v[0] == '\0') return;`, cc :94-:95), then
    /// write_key + quoted `escape_json_append(out_buffer, v, strlen(v))`. The
    /// C nullable `const char* v` rides `Option<&[u8]>` (the oracle's nullptr
    /// case, cc :368, passes None).
    pub fn add_field_str(&mut self, name: &str, v: Option<&[u8]>) {
        let bytes = match v {
            None => return,
            Some(b) => b,
        };
        // cc :94-:95  if (!v or v[0] == '\0') return;
        if bytes.is_empty() || bytes[0] == 0 {
            return;
        }
        // cc :97-:98  write_key(f); out_buffer += '"';
        // escape_json_append(out_buffer, v, std::strlen(v)); out_buffer += '"';
        let end = cstr_len(bytes);
        self.write_key(Some(name));
        self.out_buffer.push('"');
        escape_json_append(&mut self.out_buffer, &bytes[..end]);
        self.out_buffer.push('"');
    }

    /// cc :103-:112 `add_field(const char* f, const char* v, size_t len)` —
    /// early-return on null/empty/zero-len (`if (!v or v[0] == '\0' or len ==
    /// 0) return;`, cc :105-:106), then write_key + quoted
    /// `escape_json_append(out_buffer, v, len)` (the EXPLICIT len, cc :109-:110
    /// — no strlen truncation here).
    pub fn add_field_str_len(&mut self, name: &str, v: Option<&[u8]>, len: usize) {
        let bytes = match v {
            None => return,
            Some(b) => b,
        };
        // cc :105-:106  if (!v or v[0] == '\0' or len == 0) return;
        if bytes.is_empty() || bytes[0] == 0 || len == 0 {
            return;
        }
        let end = len.min(bytes.len());
        self.write_key(Some(name));
        self.out_buffer.push('"');
        escape_json_append(&mut self.out_buffer, &bytes[..end]);
        self.out_buffer.push('"');
    }

    /// cc :114-:118 `add_field(const char* f, uint64_t v)` — write_key +
    /// `out_buffer += std::to_string(v)`.
    pub fn add_field_u64(&mut self, name: &str, v: u64) {
        self.write_key(Some(name));
        self.out_buffer.push_str(&v.to_string());
    }

    /// cc :120-:130 `add_field(const char* f, double v)` — precision 6,
    /// `std::snprintf(buf, sizeof(buf), "%.*f", (int)precision, v)` (deviation
    /// (e): rides cfmt).
    pub fn add_field_f64(&mut self, name: &str, v: f64) {
        // cc :122  const unsigned precision = 6;
        let buf = cfmt("%.*f", &[Arg::I(6), Arg::F(v)]);
        // cc :128-:129  write_key(f); out_buffer += buf;
        self.write_key(Some(name));
        self.out_buffer.push_str(&buf);
    }

    /// cc :132-:145 `add_field(const char* f, const snort::SfIp& v)` —
    /// `SfIpString buf; v.ntop(buf); if (buf[0] == '\0') return;` (deviation
    /// (d): rides `SfIp::ntop(false)` -> Option<String>; None/empty skips the
    /// WHOLE field, BEFORE write_key), else write_key + quoted buf.
    pub fn add_field_sfip(&mut self, name: &str, v: &SfIp) {
        // cc :134-:139  snort::SfIpString buf; v.ntop(buf);
        //               if (buf[0] == '\0') return;
        let s = match v.ntop(false) {
            None => return,
            Some(s) if s.is_empty() => return,
            Some(s) => s,
        };
        // cc :141-:144  write_key(f); out_buffer += '"'; out_buffer += buf;
        // out_buffer += '"';
        self.write_key(Some(name));
        self.out_buffer.push('"');
        self.out_buffer.push_str(&s);
        self.out_buffer.push('"');
    }

    /// cc :147-:151 `add_field(const char* f, bool v)` — write_key +
    /// `out_buffer += (v ? "true" : "false")`.
    pub fn add_field_bool(&mut self, name: &str, v: bool) {
        self.write_key(Some(name));
        self.out_buffer.push_str(if v { "true" } else { "false" });
    }

    /// cc :153-:156 `add_field(const char* f, struct timeval v)` —
    /// `(this->*add_ts)(f, v);` (deviation (h): the Rust dispatch carries the
    /// field name explicitly).
    pub fn add_field_timeval(&mut self, name: &str, v: TimeVal) {
        (self.add_ts)(self, name, v);
    }

    /// cc :213-:234 `add_field(const char* f, const std::vector<const
    /// char*>& v)` — early-return on empty, write_key + `"[ "`, the first item
    /// quoted+escaped, then `", \""` + quoted+escaped per remaining item, and
    /// `" ]"`. The C elements ride `&[&str]` (escaped byte-wise via
    /// escape_json_append); the `std::strlen(*it)` truncation rides cstr_len.
    pub fn add_field_str_list(&mut self, name: &str, v: &[&str]) {
        // cc :214-:215  if (v.empty()) return;
        if v.is_empty() {
            return;
        }
        // cc :217-:218  write_key(f); out_buffer += "[ ";
        self.write_key(Some(name));
        self.out_buffer.push_str("[ ");

        // cc :222-:224  out_buffer += '"';
        // escape_json_append(out_buffer, *it, std::strlen(*it)); out_buffer += '"';
        let first = v[0].as_bytes();
        let first_end = cstr_len(first);
        self.out_buffer.push('"');
        escape_json_append(&mut self.out_buffer, &first[..first_end]);
        self.out_buffer.push('"');

        // cc :226-:231  for (++it; it != v.cend(); ++it) { out_buffer += ", \"";
        // escape_json_append(...); out_buffer += '"'; }
        for item in &v[1..] {
            let b = item.as_bytes();
            let end = cstr_len(b);
            self.out_buffer.push_str(", \"");
            escape_json_append(&mut self.out_buffer, &b[..end]);
            self.out_buffer.push('"');
        }

        // cc :232  out_buffer += " ]";
        self.out_buffer.push_str(" ]");
    }

    /// cc :236-:254 `add_field(const char* f, const std::vector<uint64_t>& v)`
    /// — early-return on empty, write_key + `"[ "`, the first item as a decimal
    /// string, then `", "` + decimal per remaining item, and `" ]"`.
    pub fn add_field_u64_list(&mut self, name: &str, v: &[u64]) {
        // cc :237-:238  if (v.empty()) return;
        if v.is_empty() {
            return;
        }
        // cc :240-:242  write_key(f); out_buffer += "[ ";
        self.write_key(Some(name));
        self.out_buffer.push_str("[ ");

        // cc :244-:245  out_buffer += std::to_string(*it);
        self.out_buffer.push_str(&v[0].to_string());

        // cc :247-:251  for (++it; it != v.cend(); ++it) { out_buffer += ", ";
        // out_buffer += std::to_string(*it); }
        for item in &v[1..] {
            self.out_buffer.push_str(", ");
            self.out_buffer.push_str(&item.to_string());
        }

        // cc :252  out_buffer += " ]";
        self.out_buffer.push_str(" ]");
    }

    /// cc :256-:270 `add_field(const char* f, const std::vector<bool>& v)` —
    /// early-return on empty, write_key + `"[ "`, the first item as
    /// true/false, then `", true"` / `", false"` per remaining item (the
    /// separator is attached to the item, cc :266-:267), and `" ]"`.
    pub fn add_field_bool_list(&mut self, name: &str, v: &[bool]) {
        // cc :257-:258  if (v.empty()) return;
        if v.is_empty() {
            return;
        }
        // cc :260-:262  write_key(f); out_buffer += "[ ";
        self.write_key(Some(name));
        self.out_buffer.push_str("[ ");

        // cc :264-:265  out_buffer += (*it ? "true" : "false");
        self.out_buffer.push_str(if v[0] { "true" } else { "false" });

        // cc :266-:267  for (++it; it != v.cend(); ++it)
        //                   out_buffer += (*it ? ", true" : ", false");
        for &item in &v[1..] {
            self.out_buffer.push_str(if item { ", true" } else { ", false" });
        }

        // cc :268  out_buffer += " ]";
        self.out_buffer.push_str(" ]");
    }

    // -----------------------------------------------------------------
    // h :55-:59 the five ts_* dispatch faces. Each computes the timestamp
    // string, then write_key(name) + the value (quoted for the snort/snort_yy
    // arms, bare for the unix/sec/usec arms).
    // -----------------------------------------------------------------

    /// h :55 `void ts_snort(const char*, const struct timeval&);` +
    /// cc :158-:167 `ts_print(&v, ts, false)` (deviation (c):
    /// output_include_year ? ts_print : ts_print_mmdd), write_key + quoted.
    fn ts_snort(logger: &mut JsonExtractorLogger, name: &str, v: TimeVal) {
        let cfg = logger.time_cfg;
        let sec = v.tv_sec;
        let usec = v.tv_usec as u32;
        let ts = if cfg.output_include_year {
            ts_print(&cfg, sec, usec)
        } else {
            ts_print_mmdd(&cfg, sec, usec)
        };
        // cc :162-:166  write_key(f); out_buffer += '"'; out_buffer += ts;
        // out_buffer += '"';
        logger.write_key(Some(name));
        logger.out_buffer.push('"');
        logger.out_buffer.push_str(&ts);
        logger.out_buffer.push('"');
    }

    /// h :56 `void ts_snort_yy(const char*, const struct timeval&);` +
    /// cc :169-:178 `ts_print(&v, ts, true)` (deviation (c): ts_print always),
    /// write_key + quoted.
    fn ts_snort_yy(logger: &mut JsonExtractorLogger, name: &str, v: TimeVal) {
        let cfg = logger.time_cfg;
        let ts = ts_print(&cfg, v.tv_sec, v.tv_usec as u32);
        logger.write_key(Some(name));
        logger.out_buffer.push('"');
        logger.out_buffer.push_str(&ts);
        logger.out_buffer.push('"');
    }

    /// h :57 `void ts_unix(const char*, const struct timeval&);` +
    /// cc :180-:194: `double sec = (double)v.tv_sec; double usec =
    /// (double)v.tv_usec; double val = sec + usec / 1000000.0;` then
    /// `std::snprintf(buf, sizeof(buf), "%.*f", precision, val)` (precision 6,
    /// cc :187-:191; deviation (e): rides cfmt). write_key + BARE value (no
    /// quotes — cc :193).
    fn ts_unix(logger: &mut JsonExtractorLogger, name: &str, v: TimeVal) {
        // cc :182-:185  the double arithmetic (the JSON face differs from the
        // CSV twin's integer `{sec}.{usec:06}` form — the ground uses double +
        // %.6f here).
        let sec = v.tv_sec as f64;
        let usec = v.tv_usec as f64;
        let val = sec + usec / 1_000_000.0;

        // cc :187-:191  const unsigned precision = 6;
        // std::snprintf(buf, sizeof(buf), "%.*f", precision, val);
        let buf = cfmt("%.*f", &[Arg::I(6), Arg::F(val)]);

        // cc :193-:194  write_key(f); out_buffer += buf;
        logger.write_key(Some(name));
        logger.out_buffer.push_str(&buf);
    }

    /// h :58 `void ts_sec(const char*, const struct timeval&);` +
    /// cc :196-:202: `uint64_t sec = (uint64_t)v.tv_sec;` write_key +
    /// `std::to_string(sec)` (BARE).
    fn ts_sec(logger: &mut JsonExtractorLogger, name: &str, v: TimeVal) {
        let sec = v.tv_sec as u64;
        logger.write_key(Some(name));
        logger.out_buffer.push_str(&sec.to_string());
    }

    /// h :59 `void ts_usec(const char*, const struct timeval&);` +
    /// cc :204-:211: `uint64_t sec/usec`; write_key + `std::to_string(sec *
    /// 1000000 + usec)` (BARE).
    fn ts_usec(logger: &mut JsonExtractorLogger, name: &str, v: TimeVal) {
        let sec = v.tv_sec as u64;
        let usec = v.tv_usec as u64;
        logger.write_key(Some(name));
        logger.out_buffer.push_str(&(sec * 1_000_000 + usec).to_string());
    }

    /// Record-buffer accessor for the twin (the ground `out_buffer` is
    /// protected — the oracle reads it inside the class; the Rust twin needs a
    /// pub face). Mirrors the CSV twin's `get_record`.
    pub fn get_record(&self) -> &str {
        &self.out_buffer
    }
}

// ---------------------------------------------------------------------
// unit 6: the C-virtual-as-trait seat (extractor_logger.rs
// `ExtractorLoggerFace` — the translation of extractor_logger.h :43-:67).
// Every face delegates to the SAME-NAMED inherent method above where one
// exists (the inherent method wins method resolution, so no recursion);
// faces with NO inherent counterpart are cited no-ops (the C base
// virtual). The trait uses &mut self UNIFORMLY (the ground faces are
// non-const, h :45-:67); the inherent faces keep their landed posture
// (brief §4: do NOT change any inherent signature).
// ---------------------------------------------------------------------
impl ExtractorLoggerFace for JsonExtractorLogger {
    /// NO inherent `is_strict` exists (the ground JSON does NOT override —
    /// it inherits the base false, extractor_logger.h :45-:46). The trait
    /// face returns false directly (brief §7: "OR let the trait impl
    /// return false directly").
    fn is_strict(&self) -> bool {
        false
    }

    /// NO-OP: the ground JSON has NO `add_header` override — only the base
    /// no-op (extractor_logger.h :48-:49). There is no inherent method to
    /// delegate to, so the trait face is a cited no-op.
    fn add_header(&mut self, _fields: &[&str], _id: ConnectorId) {}

    /// NO-OP: the ground JSON has NO `add_footer` override — only the base
    /// no-op (extractor_logger.h :49). Cited no-op.
    fn add_footer(&mut self, _id: ConnectorId) {}

    /// cc :92-:101 — delegate to the inherent face. The inherent value
    /// param rides `Option<&[u8]>` (deviation: the ground .cc is
    /// byte-oriented and the oracle's nullptr case passes None); the trait
    /// `&str` is non-null, so the adapter wraps it `Some(bytes)` — the
    /// ground non-null path, exact.
    fn add_field_str(&mut self, name: &str, value: &str) {
        self.add_field_str(name, Some(value.as_bytes()))
    }

    /// cc :103-:112 — delegate to the inherent face (same Option adapter
    /// as add_field_str).
    fn add_field_str_len(&mut self, name: &str, value: &str, len: usize) {
        self.add_field_str_len(name, Some(value.as_bytes()), len)
    }

    /// cc :114-:118 — delegate to the inherent face.
    fn add_field_u64(&mut self, name: &str, value: u64) {
        self.add_field_u64(name, value)
    }

    /// cc :120-:130 — delegate to the inherent face.
    fn add_field_f64(&mut self, name: &str, value: f64) {
        self.add_field_f64(name, value)
    }

    /// cc :153-:156 — delegate to the inherent face.
    fn add_field_timeval(&mut self, name: &str, value: TimeVal) {
        self.add_field_timeval(name, value)
    }

    /// cc :132-:145 — delegate to the inherent face.
    fn add_field_sfip(&mut self, name: &str, value: &SfIp) {
        self.add_field_sfip(name, value)
    }

    /// cc :147-:151 — delegate to the inherent face.
    fn add_field_bool(&mut self, name: &str, value: bool) {
        self.add_field_bool(name, value)
    }

    /// cc :213-:234 — delegate to the inherent face.
    fn add_field_str_list(&mut self, name: &str, value: &[&str]) {
        self.add_field_str_list(name, value)
    }

    /// cc :236-:254 — delegate to the inherent face.
    fn add_field_u64_list(&mut self, name: &str, value: &[u64]) {
        self.add_field_u64_list(name, value)
    }

    /// cc :256-:270 — delegate to the inherent face.
    fn add_field_bool_list(&mut self, name: &str, value: &[bool]) {
        self.add_field_bool_list(name, value)
    }

    /// h :46 + cc :75-:80 — delegate to the inherent face.
    fn open_record(&mut self) {
        self.open_record()
    }

    /// h :47 + cc :82-:90 — delegate to the inherent face (both ride
    /// &mut self already — the JSON close_record transmits from out_buffer).
    fn close_record(&mut self, id: ConnectorId) {
        self.close_record(id)
    }
}
