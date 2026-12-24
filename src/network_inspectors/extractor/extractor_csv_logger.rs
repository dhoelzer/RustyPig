// extractor_csv_logger helpers - ported from network_inspectors/extractor/extractor_csv_logger.{h,cc}
//
// Ground (READ-ONLY, re-measured at test time):
//   network_inspectors/extractor/extractor_csv_logger.h   63 L / 2588 B / md5 fb3b13616fddf12d1f358dfe62fc1169
//   network_inspectors/extractor/extractor_csv_logger.cc 601 L / 16008 B / md5 7d5837456c1f15336cfd53cc7be95937
//
// The ground `CsvExtractorLogger : public ExtractorLogger` (h :25-:62) is the
// FULL record-formatter: it builds a CSV/TSV record in the `record` string
// buffer (h :58) and transmits it through the output connector. The class is
// ported VERBATIM under the house rename law:
//   - C name overloads collapse to distinct suffixed Rust faces (the base
//     ExtractorLogger face names are mirrored: add_field_str / add_field_str_len
//     / add_field_u64 / add_field_f64 / add_field_timeval / add_field_sfip /
//     add_field_bool / add_field_str_list / add_field_u64_list /
//     add_field_bool_list).
//   - The C `const char delimiter` (h :59) rides a Rust `char`; the escape
//     logic is byte-oriented, so the delimiter is converted `as u8` at every
//     byte-comparison / isprint / isblank site.
//   - The C member-fn-pointer seat `void (CsvExtractorLogger::*add_ts)(const
//     struct timeval&)` (h :60) rides a plain Rust fn pointer
//     `fn(&mut CsvExtractorLogger, TimeVal)` selected in the ctor by a match on
//     `TimeType::value()` (the ground ctor switch cc :39-:63). The `this` the C
//     member pointer binds implicitly is passed explicitly as the first arg.
//
// DEVIATIONS (all cited):
//   (a) INHERITANCE -> OWN CONNECTOR SEAT. The C subclass inherits
//       `snort::Connector* const output_conn` (extractor_logger.h :73) from the
//       base. The landed Rust base (extractor_logger.rs :89) keeps `output_conn`
//       PRIVATE with NO accessor, and `ExtractorLogger::make_logger` returns
//       `Option<*mut ExtractorLogger>` — a concrete subclass CANNOT be upcast to
//       the base pointer, so wiring make_logger's CSV/TSV seats is structurally
//       impossible without breaking the landed gates
//       (tests/extractor_logger_parity_test.rs `make_logger_deferred_seats`
//       asserts CSV/TSV `.is_none()` at :428/:435 and `landing_identity_pins`
//       md5-pins extractor_logger.rs at :464-:467). CsvExtractorLogger therefore
//       rides its OWN `output_conn` seat (the spec's documented "OR document it"
//       branch); make_logger's CSV/TSV arms stay DEFERRED.
//   (b) TIME CONFIG SEAT. The ground `ts_print` (utils/util.cc :140) reads
//       `SnortConfig::get_conf()` internally (a global). The port has NO global
//       config seat, so the ts faces ride an explicit `time_cfg: TimeCfg` field
//       (default = all-zero, matching the C default SnortConfig) — the
//       22b/17i injection-deviation posture.
//   (c) ts_snort / ts_snort_yy MAPPING. Ground `ts_print(&v, ts, false)`
//       (cc :257) and `ts_print(&v, ts, true)` (cc :265); the C third arg is the
//       `yyyymmdd` flag (utils/util.h :122). The landed port splits the arms:
//       `ts_print` (output_include_year arm + yyyymmdd arm) and `ts_print_mmdd`
//       (no-year mm-dd arm). Hence ts_snort = `output_include_year ? ts_print :
//       ts_print_mmdd` and ts_snort_yy = `ts_print` always. The ground `!lt`
//       `"%lu"` arm (util.cc :166) has no port equivalent (gmtime_r never fails
//       in the port's civil_from_days path).
//   (d) SfIpString SEAT. The ground `snort::SfIpString buf; v.ntop(buf);`
//       (cc :133-:135) rides the landed `SfIp::ntop(&self, bool) ->
//       Option<String>` (sf_ip.rs :764); a short/unknown buffer empties the C
//       buffer, which the Rust `None` arm reproduces by appending nothing.
//   (e) double FACE. The ground `SnortSnprintf(buf, sizeof, "%.*f", precision,
//       v)` (cc :123) rides the landed `cfmt::cfmt` (the ONLY landed
//       SnortSnprintf mapping): `cfmt("%.*f", &[Arg::I(6), Arg::F(v)])`. The
//       `*` precision consumes `Arg::I(6)` FIRST, the value second (cfmt.rs
//       :216-:228 parse loop); `fmt_f` uses `v.abs()` and the arm attaches the
//       sign, so negatives render correctly.
//   (f) ConnectorMsg BORROW -> COPY. The ground `ConnectorMsg(data, size,
//       false)` (cc :78 / :94) hands off a non-owning borrow. The landed
//       `ConnectorMsg::from_bytes` (connector.rs :70) COPIES the bytes and
//       `owns()` is always true (connector.rs :97); the non-owning hand-off has
//       no Rust equivalent (banked deviation).
//   (g) `const char*` -> String rides `String::from_utf8_lossy` (the house
//       mapping, 8 in-src precedents). The oracle inputs are ASCII, so the
//       lossy conversion is exact for the parity oracle.

use crate::file_api::file_lib::TimeVal;
use crate::framework::connector::{Connector, ConnectorId, ConnectorMsg};
use crate::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace;
use crate::sfip::sf_ip::SfIp;
use crate::utils::cfmt::{cfmt, Arg};
use crate::utils::util::{ts_print, ts_print_mmdd, TimeCfg};

use crate::network_inspectors::extractor::extractor_enums::{TimeType, TimeValue};
use crate::network_inspectors::extractor::extractor_null_conn::ExtractorNullConnector;

/// C-locale isprint: printable 0x20..0x7E (the house c_isprint posture,
/// file_log.rs :515-:523 row-17z law — duplicated private, not promoted).
fn c_isprint(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

/// C-locale isblank: space (0x20) and tab (0x09) only (measured sp=1 tab=1
/// a=0 nl=0). No port face exists; chapter-local private.
fn c_isblank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// ground cc :146-:192 `static void escape_csv_style(string& record, const
/// char* v, size_t len, char delimiter)`. File-static free fn in C; chapter-
/// local private free fn here. The C `assert(v); assert(len);` (cc :148-:149)
/// are unreachable (add_escaped guards first). The C `record.reserve(record.
/// length() + len * escape_resize_factor)` (cc :155) needs a Rust float cast.
fn escape_csv_style(record: &mut String, v: &[u8], delimiter: u8) {
    // C: constexpr float escape_resize_factor = 1.2;
    record.reserve(record.len() + ((v.len() as f32) * 1.2) as usize);

    // C: std::vector<ptrdiff_t> quote_positions;
    let mut quote_positions: Vec<usize> = Vec::new();
    let mut to_quote = false;
    let len = v.len();

    // C: while (p < end) { ... } — p == v is first, p == end - 1 is last.
    for (idx, &byte) in v.iter().enumerate() {
        if byte == b'"' {
            to_quote = true;
            quote_positions.push(idx);
        }
        let is_first = idx == 0;
        let is_last = idx + 1 == len;
        to_quote = to_quote
            || byte == delimiter
            || !c_isprint(byte)
            || (c_isblank(byte) && (is_first || is_last));
    }

    if !to_quote {
        // C: record.append(v, len);
        record.push_str(&String::from_utf8_lossy(v));
        return;
    }

    record.push('"');

    // C: ptrdiff_t curr_pos = 0; for (ptrdiff_t quote_pos : quote_positions)
    // { assert(quote_pos >= curr_pos); record.append(v + curr_pos, quote_pos -
    // curr_pos); record.push_back('"'); curr_pos = quote_pos; }
    let mut curr_pos = 0usize;
    for &quote_pos in &quote_positions {
        record.push_str(&String::from_utf8_lossy(&v[curr_pos..quote_pos]));
        record.push('"');
        curr_pos = quote_pos;
    }

    record.push_str(&String::from_utf8_lossy(&v[curr_pos..]));
    record.push('"');
}

/// ground cc :194-:230 `static void escape_tsv_style(string& record, const
/// char* v, size_t len, char delimiter)`. The C `const char* p = v - 1;`
/// one-before-buffer pointer (cc :199) has no Rust slice equivalent; the scan
/// iterates from index 0 instead (banked deviation). The C `assert(delimiter
/// == '\t');` (cc :228) is a TSV-only invariant, dropped here.
fn escape_tsv_style(record: &mut String, v: &[u8], delimiter: u8) {
    // C: bool clean = true; while (++p < end and clean) clean = !(*p ==
    // delimiter or *p == '\r' or *p == '\n' or *p == '\\');
    let mut clean = true;
    for &byte in v {
        if byte == delimiter || byte == b'\r' || byte == b'\n' || byte == b'\\' {
            clean = false;
            break;
        }
    }

    if clean {
        // C: record.append(v, len);
        record.push_str(&String::from_utf8_lossy(v));
        return;
    }

    // C: while (++p < end) { if (*p == '\t') record.append("\\t"); ... }
    for &byte in v {
        match byte {
            b'\t' => record.push_str("\\t"),
            b'\r' => record.push_str("\\r"),
            b'\n' => record.push_str("\\n"),
            b'\\' => record.push_str("\\\\"),
            _ => record.push(byte as char),
        }
    }
}

/// The ground `CsvExtractorLogger` class (extractor_csv_logger.h :25-:62).
pub struct CsvExtractorLogger {
    /// The output connector seat (deviation (a): the C inherits
    /// `snort::Connector* const output_conn` from ExtractorLogger, but the
    /// landed Rust base keeps it private with no accessor, so this class rides
    /// its own borrowed seat — the C `const` pointer rides the no-setter +
    /// `&self`-ish posture; Drop does NOT free it).
    output_conn: *mut dyn Connector,
    /// h :58 `std::string record;` — the record buffer.
    record: String,
    /// h :59 `const char delimiter;` — the field separator (',' for CSV,
    /// '\t' for TSV).
    delimiter: char,
    /// h :60 `void (CsvExtractorLogger::*add_ts)(const struct timeval&);` —
    /// the timestamp dispatch (deviation: a plain Rust fn pointer; the C
    /// member-pointer `this` is passed explicitly).
    add_ts: fn(&mut CsvExtractorLogger, TimeVal),
    /// deviation (b): the explicit time-config seat the ground ts_print reads
    /// from the global SnortConfig.
    time_cfg: TimeCfg,
}

impl CsvExtractorLogger {
    /// h :28 ctor `CsvExtractorLogger(snort::Connector*, TimeType, char
    /// delimiter = ',')` + cc :39-:63 the ctor body (the add_ts switch). The
    /// C default argument `char delimiter = ','` rides the explicit-delimiter
    /// `new` (the house C-default-arg posture, extractor_logger.rs :88 /
    /// log_stats.rs :54): callers pass ',' for the CSV seat and '\t' for TSV.
    pub fn new(output_conn: *mut dyn Connector, ts_type: TimeType, delimiter: char) -> Self {
        // cc :41-:63 the switch. TimeType::MAX and the default arm both ride
        // ts_snort (cc :59-:62 fallthrough).
        Self::new_inner(output_conn, ts_type, delimiter)
    }

    /// The ground's own unit-test helper (extractor_csv_logger.cc :369) does
    /// `CsvExtractorLogger(nullptr, TimeType::MAX, separator)` — a logger with
    /// NO connector for pure record-building. The C wide `snort::Connector*`
    /// has no Rust null-pointer face (`std::ptr::null_mut()` cannot resolve
    /// `*mut dyn Connector` because the wide pointee metadata is not `()`), so
    /// this no-connector seat is the sound Rust equivalent: a null wide
    /// pointer built by widening a null thin pointer (probe-verified:
    /// `*const T as *const dyn Trait as *mut dyn Trait` yields `is_null() ==
    /// true`), and the two transmit paths (add_header / close_record) guard
    /// on it. This is the ground-faithful nullptr posture, not a new
    /// deviation.
    pub fn new_no_conn(ts_type: TimeType, delimiter: char) -> Self {
        // SAFETY: a null thin pointer widened to the wide seat — the result is
        // a null fat pointer (never dereferenced; the transmit paths guard on
        // is_null()). Mirrors the C `nullptr` Connector* the ground helper uses.
        let null_conn: *mut dyn Connector = {
            let thin: *const ExtractorNullConnector = std::ptr::null();
            thin as *const dyn Connector as *mut dyn Connector
        };
        Self::new_inner(null_conn, ts_type, delimiter)
    }

    fn new_inner(output_conn: *mut dyn Connector, ts_type: TimeType, delimiter: char) -> Self {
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
            record: String::new(),
            delimiter,
            add_ts,
            time_cfg: TimeCfg::default(),
        }
    }

    /// h :30-:31 `virtual bool is_strict() const override { return true; }` —
    /// the subclass override rides the inherent face (the base rides false).
    pub fn is_strict(&self) -> bool {
        true
    }

    /// h :33 `void add_header(const std::vector<const char*>&, const
    /// snort::Connector::ID&) override;` + cc :66-:80 the body: the first
    /// field is prefixed '#', subsequent fields with the delimiter. The C
    /// `const snort::Connector::ID` rides `ConnectorId` (connector.h :114
    /// `using ID = std::variant<const char*, int>;`).
    pub fn add_header(&self, field_names: &[&str], id: ConnectorId) {
        let mut header = String::new();
        let mut d = '#';
        for n in field_names {
            header.push(d);
            header.push_str(n);
            d = self.delimiter;
        }
        // cc :78-:79  ConnectorMsg cmsg((const uint8_t*)header.c_str(),
        // header.size(), false); output_conn->transmit_message(cmsg, service_id);
        // (deviation (f): from_bytes copies; the C owns=false borrow has no
        // Rust equivalent).
        let cmsg = ConnectorMsg::from_bytes(header.as_bytes(), 0);
        // SAFETY: output_conn is the borrowed connector seat supplied by the
        // ctor; the trait transmit_message takes &self (connector.rs :143).
        // The no-connector seat (new_no_conn) rides null and skips transmit —
        // the ground's own helper never transmits either.
        if !self.output_conn.is_null() {
            unsafe {
                (*self.output_conn).transmit_message(&cmsg, &id);
            }
        }
    }

    /// h :46 `void open_record() override;` + cc :82-:85 `record.clear();`.
    pub fn open_record(&mut self) {
        self.record.clear();
    }

    /// h :47 `void close_record(const snort::Connector::ID&) override;` +
    /// cc :87-:97 the body: skip the leading delimiter (`record.data() + 1`,
    /// `record.size() - 1`) and transmit.
    pub fn close_record(&self, id: ConnectorId) {
        // cc :89-:90  if (record.empty()) return;
        if self.record.is_empty() {
            return;
        }
        // cc :92-:96  auto data = (const uint8_t*)record.data() + 1; auto size
        // = record.size() - 1; ConnectorMsg cmsg(data, size, false);
        // output_conn->transmit_message(cmsg, service_id);
        let bytes = self.record.as_bytes();
        let cmsg = ConnectorMsg::from_bytes(&bytes[1..], 0);
        // SAFETY: output_conn is the borrowed connector seat (see add_header);
        // the no-connector seat rides null and skips transmit.
        if !self.output_conn.is_null() {
            unsafe {
                (*self.output_conn).transmit_message(&cmsg, &id);
            }
        }
    }

    // -----------------------------------------------------------------
    // cc :99-:144 the seven scalar add_field faces (+ cc :248-:252 the
    // timeval face). Each pushes the delimiter, then the escaped / formatted
    // value. The C first parameter (the field name, `const char*`) is IGNORED
    // by every body, so it rides `_name`.
    // -----------------------------------------------------------------

    /// cc :99-:103 `add_field(const char*, const char* v)` — push delimiter,
    /// `add_escaped(v, strlen(v))`.
    pub fn add_field_str(&mut self, _name: &str, v: &str) {
        self.record.push(self.delimiter);
        self.add_escaped(Some(v.as_bytes()), v.len());
    }

    /// cc :105-:109 `add_field(const char*, const char* v, size_t len)`.
    pub fn add_field_str_len(&mut self, _name: &str, v: &str, len: usize) {
        self.record.push(self.delimiter);
        self.add_escaped(Some(v.as_bytes()), len);
    }

    /// cc :111-:115 `add_field(const char*, uint64_t v)` — push delimiter,
    /// `record.append(to_string(v))`.
    pub fn add_field_u64(&mut self, _name: &str, v: u64) {
        self.record.push(self.delimiter);
        self.record.push_str(&v.to_string());
    }

    /// cc :117-:127 `add_field(const char*, double v)` — precision 6,
    /// `SnortSnprintf(buf, sizeof, "%.*f", precision, v)` (deviation (e):
    /// rides cfmt).
    pub fn add_field_f64(&mut self, _name: &str, v: f64) {
        self.record.push(self.delimiter);
        let buf = cfmt("%.*f", &[Arg::I(6), Arg::F(v)]);
        self.record.push_str(&buf);
    }

    /// cc :129-:137 `add_field(const char*, const snort::SfIp& v)` — push
    /// delimiter, `SfIpString buf; v.ntop(buf); record.append(buf);`
    /// (deviation (d): rides `SfIp::ntop` -> Option<String>; None appends
    /// nothing).
    pub fn add_field_sfip(&mut self, _name: &str, v: &SfIp) {
        self.record.push(self.delimiter);
        self.record.push_str(&v.ntop(false).unwrap_or_default());
    }

    /// cc :139-:144 `add_field(const char*, bool v)` — push delimiter,
    /// `record.append(v ? "true" : "false")`.
    pub fn add_field_bool(&mut self, _name: &str, v: bool) {
        self.record.push(self.delimiter);
        self.record.push_str(if v { "true" } else { "false" });
    }

    /// cc :248-:252 `add_field(const char*, struct timeval v)` — push
    /// delimiter, `(this->*add_ts)(v)`. The C `struct timeval` rides the
    /// landed `TimeVal`.
    pub fn add_field_timeval(&mut self, _name: &str, v: TimeVal) {
        self.record.push(self.delimiter);
        (self.add_ts)(self, v);
    }

    /// cc :298-:318 `add_field(const char*, const std::vector<const char*>&
    /// v)` — push delimiter; empty -> `if (!isprint(delimiter)) append("-")`;
    /// else add_escaped each element separated by add_array_separator. The C
    /// `v[i] && v[i][0]` null/empty guard rides `!v[i].is_empty()` (Rust
    /// `&str` is non-null, so the null leg is structural).
    pub fn add_field_str_list(&mut self, _name: &str, v: &[&str]) {
        self.record.push(self.delimiter);
        if v.is_empty() {
            if !c_isprint(self.delimiter as u8) {
                self.record.push('-');
            }
            return;
        }
        if !v[0].is_empty() {
            self.add_escaped(Some(v[0].as_bytes()), v[0].len());
        }
        for i in 1..v.len() {
            self.add_array_separator();
            if !v[i].is_empty() {
                self.add_escaped(Some(v[i].as_bytes()), v[i].len());
            }
        }
    }

    /// cc :320-:337 `add_field(const char*, const std::vector<uint64_t>& v)`.
    pub fn add_field_u64_list(&mut self, _name: &str, v: &[u64]) {
        self.record.push(self.delimiter);
        if v.is_empty() {
            if !c_isprint(self.delimiter as u8) {
                self.record.push('-');
            }
            return;
        }
        self.record.push_str(&v[0].to_string());
        for i in 1..v.len() {
            self.add_array_separator();
            self.record.push_str(&v[i].to_string());
        }
    }

    /// cc :339-:356 `add_field(const char*, const std::vector<bool>& v)`.
    pub fn add_field_bool_list(&mut self, _name: &str, v: &[bool]) {
        self.record.push(self.delimiter);
        if v.is_empty() {
            if !c_isprint(self.delimiter as u8) {
                self.record.push('-');
            }
            return;
        }
        self.record.push_str(if v[0] { "true" } else { "false" });
        for i in 1..v.len() {
            self.add_array_separator();
            self.record.push_str(if v[i] { "true" } else { "false" });
        }
    }

    // -----------------------------------------------------------------
    // h :50-:56 the protected helper faces (cc :232-:296).
    // -----------------------------------------------------------------

    /// h :50 `void add_array_separator();` + cc :293-:296
    /// `record.push_back(' ');`.
    pub fn add_array_separator(&mut self) {
        self.record.push(' ');
    }

    /// h :51 `void add_escaped(const char*, size_t);` + cc :232-:246 the body:
    /// `visible = isprint(delimiter)`; null/zero-len -> `if (!visible)
    /// append("-")`; else escape_csv_style (visible) or escape_tsv_style. The
    /// C nullable `const char* v` rides `Option<&[u8]>` (the oracle's nullptr
    /// case passes None).
    pub fn add_escaped(&mut self, v: Option<&[u8]>, len: usize) {
        let visible = c_isprint(self.delimiter as u8);
        match v {
            None => {
                // cc :236-:241  if (!v || len == 0) { if (!visible)
                // record.append("-"); return; }
                if !visible {
                    self.record.push('-');
                }
            }
            Some(bytes) => {
                if len == 0 {
                    if !visible {
                        self.record.push('-');
                    }
                } else {
                    let end = len.min(bytes.len());
                    if visible {
                        escape_csv_style(&mut self.record, &bytes[..end], self.delimiter as u8);
                    } else {
                        escape_tsv_style(&mut self.record, &bytes[..end], self.delimiter as u8);
                    }
                }
            }
        }
    }

    /// h :52 `void ts_snort(const struct timeval&);` + cc :254-:260
    /// `ts_print(&v, ts, false)` (deviation (c): output_include_year ?
    /// ts_print : ts_print_mmdd).
    fn ts_snort(logger: &mut CsvExtractorLogger, v: TimeVal) {
        let cfg = logger.time_cfg;
        let sec = v.tv_sec;
        let usec = v.tv_usec as u32;
        let ts = if cfg.output_include_year {
            ts_print(&cfg, sec, usec)
        } else {
            ts_print_mmdd(&cfg, sec, usec)
        };
        logger.record.push_str(&ts);
    }

    /// h :53 `void ts_snort_yy(const struct timeval&);` + cc :262-:268
    /// `ts_print(&v, ts, true)` (deviation (c): ts_print always).
    fn ts_snort_yy(logger: &mut CsvExtractorLogger, v: TimeVal) {
        let cfg = logger.time_cfg;
        logger.record.push_str(&ts_print(&cfg, v.tv_sec, v.tv_usec as u32));
    }

    /// h :54 `void ts_unix(const struct timeval&);` + cc :270-:276
    /// `SnortSnprintf(ts, sizeof, "%" PRIu64 ".%06d", tv_sec, tv_usec)`.
    fn ts_unix(logger: &mut CsvExtractorLogger, v: TimeVal) {
        let sec = v.tv_sec as u64;
        let usec = v.tv_usec as u32;
        logger.record.push_str(&format!("{sec}.{usec:06}"));
    }

    /// h :55 `void ts_sec(const struct timeval&);` + cc :278-:283
    /// `record.append(to_string((uint64_t)tv_sec))`.
    fn ts_sec(logger: &mut CsvExtractorLogger, v: TimeVal) {
        let sec = v.tv_sec as u64;
        logger.record.push_str(&sec.to_string());
    }

    /// h :56 `void ts_usec(const struct timeval&);` + cc :285-:291
    /// `record.append(to_string(sec * 1000000 + usec))`.
    fn ts_usec(logger: &mut CsvExtractorLogger, v: TimeVal) {
        let sec = v.tv_sec as u64;
        let usec = v.tv_usec as u64;
        logger.record.push_str(&(sec * 1_000_000 + usec).to_string());
    }

    /// Record-buffer accessor for the twin (the ground `record` is private;
    /// the oracle reads it inside the class — the Rust twin needs a pub face).
    pub fn get_record(&self) -> &str {
        &self.record
    }
}

// ---------------------------------------------------------------------
// unit 6: the C-virtual-as-trait seat (extractor_logger.rs
// `ExtractorLoggerFace` — the translation of extractor_logger.h :43-:67).
// Every face delegates to the SAME-NAMED inherent method above (the
// inherent method wins method resolution, so no recursion). The trait
// uses &mut self UNIFORMLY (the ground faces are non-const, h :45-:67);
// the inherent faces keep their landed posture (&self for add_header /
// close_record — brief §4: do NOT change any inherent signature).
// ---------------------------------------------------------------------
impl ExtractorLoggerFace for CsvExtractorLogger {
    /// h :30-:31 `virtual bool is_strict() const override { return true; }`
    /// — delegate to the inherent override (true). Trait `&self` == inherent
    /// `&self`, so the plain call resolves to the inherent (no recursion).
    fn is_strict(&self) -> bool {
        self.is_strict()
    }

    /// h :33 override + cc :66-:80 body — delegate to the inherent face.
    /// The inherent takes `&self` while the trait face is `&mut self`; a
    /// plain `self.add_header(..)` would resolve back to the TRAIT method
    /// (infinite recursion — probe-verified), so the call is fully
    /// qualified against the inherent with an immutable reborrow `&*self`,
    /// which only matches the inherent's `&self` receiver.
    fn add_header(&mut self, fields: &[&str], id: ConnectorId) {
        CsvExtractorLogger::add_header(&*self, fields, id)
    }

    /// NO-OP (brief §7): the ground CSV has NO `add_footer` override —
    /// only the base no-op (extractor_logger.h :49). There is no inherent
    /// method to delegate to, so the trait face is a cited no-op (do NOT
    /// fabricate a body).
    fn add_footer(&mut self, _id: ConnectorId) {}

    /// cc :99-:103 — delegate to the inherent face (trait `&mut self` ==
    /// inherent `&mut self`; plain call resolves to the inherent).
    fn add_field_str(&mut self, name: &str, value: &str) {
        self.add_field_str(name, value)
    }

    /// cc :105-:109 — delegate to the inherent face.
    fn add_field_str_len(&mut self, name: &str, value: &str, len: usize) {
        self.add_field_str_len(name, value, len)
    }

    /// cc :111-:115 — delegate to the inherent face.
    fn add_field_u64(&mut self, name: &str, value: u64) {
        self.add_field_u64(name, value)
    }

    /// cc :117-:127 — delegate to the inherent face.
    fn add_field_f64(&mut self, name: &str, value: f64) {
        self.add_field_f64(name, value)
    }

    /// cc :248-:252 — delegate to the inherent face.
    fn add_field_timeval(&mut self, name: &str, value: TimeVal) {
        self.add_field_timeval(name, value)
    }

    /// cc :129-:137 — delegate to the inherent face.
    fn add_field_sfip(&mut self, name: &str, value: &SfIp) {
        self.add_field_sfip(name, value)
    }

    /// cc :139-:144 — delegate to the inherent face.
    fn add_field_bool(&mut self, name: &str, value: bool) {
        self.add_field_bool(name, value)
    }

    /// cc :298-:318 — delegate to the inherent face.
    fn add_field_str_list(&mut self, name: &str, value: &[&str]) {
        self.add_field_str_list(name, value)
    }

    /// cc :320-:337 — delegate to the inherent face.
    fn add_field_u64_list(&mut self, name: &str, value: &[u64]) {
        self.add_field_u64_list(name, value)
    }

    /// cc :339-:356 — delegate to the inherent face.
    fn add_field_bool_list(&mut self, name: &str, value: &[bool]) {
        self.add_field_bool_list(name, value)
    }

    /// h :46 + cc :82-:85 — delegate to the inherent face (trait `&mut
    /// self` == inherent `&mut self`; plain call resolves to the inherent).
    fn open_record(&mut self) {
        self.open_record()
    }

    /// h :47 + cc :87-:97 — delegate to the inherent face. The inherent
    /// takes `&self` while the trait face is `&mut self`; a plain
    /// `self.close_record(..)` resolves back to the TRAIT method (infinite
    /// recursion — probe-verified), so the call is fully qualified against
    /// the inherent with an immutable reborrow `&*self`, which only matches
    /// the inherent's `&self` receiver.
    fn close_record(&mut self, id: ConnectorId) {
        CsvExtractorLogger::close_record(&*self, id)
    }
}
