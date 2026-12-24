//! Extractor-logger-base twin — extractor body unit 3 (the logger base +
//! the null connector) for network_inspectors/extractor.
//!
//! Ground (READ-ONLY, re-measured at test time):
//!   network_inspectors/extractor/extractor_logger.h
//!     76 L / 2907 B / md5 33dbf25718a9fd39736df4a73e83cc13
//!   network_inspectors/extractor/extractor_logger.cc
//!     117 L / 3290 B / md5 7a00512bc9a7000a76e7b2de9594da1e
//!   network_inspectors/extractor/extractor_null_conn.h
//!     47 L / 1748 B / md5 9f39419919d367d02f64fce98c217568
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/extractor_enums_parity_test.rs (the house-md5 law: no md5
//! crate, the twins carry their own helper).
//!
//! Landing identity pins (post-write measurement, 2026-12-22):
//!   src/network_inspectors/extractor/extractor_logger.rs
//!     331 L / 17489 B / md5 f0021010461c077b97147e49f8dc3cc5
//!   src/network_inspectors/extractor/extractor_null_conn.rs
//!     120 L / 5692 B / md5 908bd83de2d2d575ca8170f03ca33889

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

const GROUND_H_REL: &str = "src/network_inspectors/extractor/extractor_logger.h";
const GROUND_CC_REL: &str = "src/network_inspectors/extractor/extractor_logger.cc";
const GROUND_NULL_REL: &str = "src/network_inspectors/extractor/extractor_null_conn.h";
const GROUND_H_MD5: &str = "33dbf25718a9fd39736df4a73e83cc13";
const GROUND_CC_MD5: &str = "7a00512bc9a7000a76e7b2de9594da1e";
const GROUND_NULL_MD5: &str = "9f39419919d367d02f64fce98c217568";

const LANDING_LOGGER_REL: &str =
    "src/network_inspectors/extractor/extractor_logger.rs";
const LANDING_NULL_REL: &str =
    "src/network_inspectors/extractor/extractor_null_conn.rs";
const LANDING_LOGGER_MD5: &str = "ef2c10dc106d792b8614c9efe5643ee3";
const LANDING_NULL_MD5: &str = "908bd83de2d2d575ca8170f03ca33889";

// ---------------------------------------------------------------------
// (a) ground identity pins — reparse the three ground files
// ---------------------------------------------------------------------

#[test]
fn ground_identity_logger_h() {
    let gb = ground_base();
    let base = Path::new(&gb);
    let b = read(&base.join(GROUND_H_REL));
    // re-measured 2026-12-22: 76 L / 2907 B / md5 33dbf25718a9fd39736df4a73e83cc13
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 76);
    assert_eq!(b.len(), 2907);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_H_MD5, "ground extractor_logger.h md5");
    let s = String::from_utf8_lossy(&b);
    // the class + factory face (h :32, h :35)
    assert!(s.contains("class ExtractorLogger"), "h:32 class face");
    assert!(
        s.contains("static ExtractorLogger* make_logger(FormatType, const std::string&, TimeType);"),
        "h:35 factory face"
    );
    // the ctor + the deleted copy/move + the virtual dtor (h :37-:43)
    assert!(
        s.contains("ExtractorLogger(snort::Connector* conn) : output_conn(conn)"),
        "h:37 ctor seat"
    );
    assert!(s.contains("ExtractorLogger(const ExtractorLogger&) = delete;"), "h:40 copy ctor");
    assert!(s.contains("ExtractorLogger& operator=(const ExtractorLogger&) = delete;"), "h:41 copy assign");
    assert!(s.contains("ExtractorLogger(ExtractorLogger&&) = delete;"), "h:42 move ctor");
    assert!(s.contains("virtual ~ExtractorLogger() = default;"), "h:43 virtual dtor");
    // the base faces (h :45-:68)
    assert!(s.contains("virtual bool is_strict() const"), "h:45 is_strict");
    assert!(s.contains("virtual void add_header(const std::vector<const char*>&, const snort::Connector::ID&) {}"), "h:48 add_header");
    assert!(s.contains("virtual void add_footer(const snort::Connector::ID&) {}"), "h:49 add_footer");
    // the SEVEN scalar add_field overloads (h :51-:57)
    assert!(s.contains("virtual void add_field(const char*, const char*) {}"), "h:51");
    assert!(s.contains("virtual void add_field(const char*, const char*, size_t) {}"), "h:52");
    assert!(s.contains("virtual void add_field(const char*, uint64_t) {}"), "h:53");
    assert!(s.contains("virtual void add_field(const char*, double) {}"), "h:54");
    assert!(s.contains("virtual void add_field(const char*, struct timeval) {}"), "h:55");
    assert!(s.contains("virtual void add_field(const char*, const snort::SfIp&) {}"), "h:56");
    assert!(s.contains("virtual void add_field(const char*, bool) {}"), "h:57");
    // the THREE vector add_field overloads (h :59-:61)
    assert!(s.contains("virtual void add_field(const char*, const std::vector<const char*>&) {}"), "h:59");
    assert!(s.contains("virtual void add_field(const char*, const std::vector<uint64_t>&) {}"), "h:60");
    assert!(s.contains("virtual void add_field(const char*, const std::vector<bool>&) {}"), "h:61");
    // the delegation faces + the record ladder (h :63-:68)
    assert!(
        s.contains("const snort::Connector::ID get_id(const char* service_name) const\n    { return output_conn->get_id(service_name); }"),
        "h:63-:64 get_id delegation"
    );
    assert!(s.contains("virtual void open_record() {}"), "h:66 open_record");
    assert!(s.contains("virtual void close_record(const snort::Connector::ID&) {}"), "h:67 close_record");
    assert!(s.contains("void flush() { output_conn->flush(); }"), "h:68 flush delegation");
    // the protected seat (h :70-:73)
    assert!(s.contains("protected:"), "h:70 protected");
    assert!(
        s.contains("static snort::Connector* get_connector(const std::string& conn_name);"),
        "h:71 get_connector"
    );
    assert!(s.contains("snort::Connector* const output_conn;"), "h:73 output_conn seat");
}

#[test]
fn ground_identity_logger_cc() {
    let gb = ground_base();
    let base = Path::new(&gb);
    let b = read(&base.join(GROUND_CC_REL));
    // re-measured 2026-12-22: 117 L / 3290 B / md5 7a00512bc9a7000a76e7b2de9594da1e
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 117);
    assert_eq!(b.len(), 3290);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_CC_MD5, "ground extractor_logger.cc md5");
    let s = String::from_utf8_lossy(&b);
    // get_connector (cc :37-:64): the manager call + the null fallback + the direction gate
    assert!(
        s.contains("Connector* ExtractorLogger::get_connector(const std::string& conn_name)"),
        "cc:37 get_connector face"
    );
    assert!(
        s.contains("Connector* connector = ConnectorManager::get_connector(conn_name);"),
        "cc:39 manager call"
    );
    assert!(s.contains("ErrorMessage(\"Unable to get '%s' connector in thread %d, fallback to default\\n\","), "cc:43-:44 ErrorMessage");
    assert!(
        s.contains("static ExtractorNullConnector default_connector;"),
        "cc:46 null fallback static"
    );
    assert!(s.contains("case Connector::CONN_DUPLEX:"), "cc:53 duplex arm");
    assert!(s.contains("case Connector::CONN_TRANSMIT:"), "cc:54 transmit arm");
    assert!(s.contains("case Connector::CONN_RECEIVE:"), "cc:57 receive arm");
    assert!(s.contains("case Connector::CONN_UNDEFINED:"), "cc:58 undefined arm");
    assert!(s.contains("return nullptr;"), "cc:63 nullptr leg");
    // make_logger (cc :66-:93): the switch + the three subclass legs
    assert!(
        s.contains("ExtractorLogger* ExtractorLogger::make_logger(FormatType f_type, const std::string& conn_name, TimeType ts_type)"),
        "cc:66 make_logger face"
    );
    assert!(s.contains("assert(output_conn);"), "cc:72 assert");
    assert!(s.contains("case FormatType::CSV:"), "cc:76 CSV arm");
    assert!(
        s.contains("logger = new CsvExtractorLogger(output_conn, ts_type);"),
        "cc:77 CSV leg"
    );
    assert!(s.contains("case FormatType::TSV:"), "cc:79 TSV arm");
    assert!(
        s.contains("logger = new CsvExtractorLogger(output_conn, ts_type, '\\t');"),
        "cc:80 TSV leg"
    );
    assert!(s.contains("case FormatType::JSON:"), "cc:82 JSON arm");
    assert!(
        s.contains("logger = new JsonExtractorLogger(output_conn, ts_type);"),
        "cc:83 JSON leg"
    );
    assert!(s.contains("case FormatType::MAX:"), "cc:85 MAX arm");
    assert!(s.contains("assert(logger);"), "cc:90 logger assert");
}

#[test]
fn ground_identity_null_conn_h() {
    let gb = ground_base();
    let base = Path::new(&gb);
    let b = read(&base.join(GROUND_NULL_REL));
    // re-measured 2026-12-22: 47 L / 1748 B / md5 9f39419919d367d02f64fce98c217568
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 47);
    assert_eq!(b.len(), 1748);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_NULL_MD5, "ground extractor_null_conn.h md5");
    let s = String::from_utf8_lossy(&b);
    // the class (h :25) + the ctor config assignments (h :30-:31)
    assert!(
        s.contains("class ExtractorNullConnector : public snort::Connector"),
        "h:25 class face"
    );
    assert!(s.contains("conf.connector_name = \"null\";"), "h:30 name assignment");
    assert!(
        s.contains("conf.direction = snort::Connector::CONN_DUPLEX;"),
        "h:31 direction assignment"
    );
    // the four override faces (h :34-:41)
    assert!(
        s.contains("bool transmit_message(const snort::ConnectorMsg&, const ID& = null) override"),
        "h:34 lvalue transmit"
    );
    assert!(
        s.contains("bool transmit_message(const snort::ConnectorMsg&&, const ID& = null) override"),
        "h:37 rvalue transmit"
    );
    assert!(s.contains("snort::ConnectorMsg receive_message(bool) override"), "h:40 receive");
    assert!(s.contains("{ return snort::ConnectorMsg(); }"), "h:41 empty-msg return");
    // the private config seat (h :44)
    assert!(s.contains("snort::ConnectorConfig conf;"), "h:44 config seat");
}

// ---------------------------------------------------------------------
// (b) ExtractorNullConnector trait behavior
// ---------------------------------------------------------------------

#[test]
fn null_connector_trait_behavior() {
    use snort3::framework::connector::{Connector, ConnectorId, ConnectorMsg, Direction};
    use snort3::network_inspectors::extractor::extractor_null_conn::ExtractorNullConnector;

    let nc = ExtractorNullConnector::new();
    // transmit_message (h :34-:35/:37-:38) -> true, both id arms
    let msg = ConnectorMsg::new();
    assert!(nc.transmit_message(&msg, &ConnectorId::NULL));
    assert!(nc.transmit_message(&msg, &ConnectorId::Named("svc")));
    // receive_message (h :40-:41) -> the empty message (Some, zero-length)
    let got = nc.receive_message(false).expect("C face never fails");
    assert_eq!(got.get_length(), 0);
    assert_eq!(got.get_content_length(), 0);
    assert!(got.get_data().is_empty());
    assert!(nc.receive_message(true).is_some());
    // direction (h :31) -> CONN_DUPLEX
    assert_eq!(nc.get_connector_direction(), Direction::ConnDuplex);
    // name (h :30) -> "null"
    assert_eq!(nc.get_connector_name(), "null");
    // inherited base defaults (connector.h :119-:137, none overridden):
    // get_id -> the null sentinel
    assert_eq!(nc.get_id("any_service"), ConnectorId::NULL);
    assert_eq!(nc.get_id(""), ConnectorId::NULL);
    // flush -> true
    assert!(nc.flush());
    // allocate_connector_message -> the zeroed buffer wrap
    let alloc = nc.allocate_connector_message(4);
    assert_eq!(alloc.get_length(), 4);
    assert!(alloc.owns());
    // reinit -> no-op (does not panic)
    nc.reinit();
    // Default rides new (the C default-ctor posture)
    let d = ExtractorNullConnector::default();
    assert_eq!(d.get_connector_name(), "null");
}

// ---------------------------------------------------------------------
// (c) ExtractorLogger base faces: is_strict false + every no-op + the
//     get_id/flush delegations
// ---------------------------------------------------------------------

#[test]
fn logger_base_faces() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::framework::connector::{Connector, ConnectorId, ConnectorMsg, Direction};
    use snort3::network_inspectors::extractor::extractor_logger::ExtractorLogger;
    use snort3::network_inspectors::extractor::extractor_null_conn::ExtractorNullConnector;
    use snort3::sfip::sf_ip::SfIp;

    let nc = ExtractorNullConnector::new();
    let conn: *mut dyn Connector =
        &nc as &dyn Connector as *const dyn Connector as *mut dyn Connector;
    let lg = ExtractorLogger::new(conn);

    // h :45-:46 is_strict -> false (the base face)
    assert!(!lg.is_strict());

    // the record ladder no-ops (h :48-:49, :66-:67) — call every face,
    // assert no panic; the C bodies are empty, so the Rust faces must be
    // equally inert (no observable side effect)
    let id = ConnectorId::Named("svc");
    lg.add_header(&["field1", "field2"], id.clone());
    lg.add_header(&[], id.clone());
    lg.add_footer(id.clone());
    lg.open_record();
    lg.close_record(id.clone());

    // the SEVEN scalar add_field overloads (h :51-:57) — all no-ops
    lg.add_field_str("name", "value");
    lg.add_field_str_len("name", "value", 5);
    lg.add_field_u64("count", 42);
    lg.add_field_f64("ratio", 1.5);
    lg.add_field_timeval("ts", TimeVal { tv_sec: 100, tv_usec: 200 });
    lg.add_field_sfip("addr", &SfIp::default());
    lg.add_field_bool("flag", true);
    lg.add_field_bool("flag", false);

    // the THREE vector add_field overloads (h :59-:61) — all no-ops
    lg.add_field_str_list("names", &["a", "b", "c"]);
    lg.add_field_str_list("names", &[]);
    lg.add_field_u64_list("nums", &[1, 2, 3]);
    lg.add_field_bool_list("flags", &[true, false]);

    // h :63-:64 get_id DELEGATES to the connector -> the null connector's
    // inherited default (ConnectorId::NULL)
    assert_eq!(lg.get_id("http"), ConnectorId::NULL);
    assert_eq!(lg.get_id("dns"), ConnectorId::NULL);

    // h :68 flush DELEGATES to the connector -> the null connector's
    // inherited default (true); the C ignores the return, the Rust face
    // mirrors that (no observable output)
    lg.flush();

    // the delegation is real: a transmit through the same seat succeeds
    // (proves output_conn points at the null connector, not a dangling seat)
    assert!(nc.transmit_message(&ConnectorMsg::new(), &ConnectorId::NULL));
    // direction/name of the seated connector are the null connector's
    assert_eq!(unsafe { (*conn).get_connector_direction() }, Direction::ConnDuplex);
    assert_eq!(unsafe { (*conn).get_connector_name() }, "null");
}

// ---------------------------------------------------------------------
// (d) get_connector: the null-connector fallback (cc :41-:49)
// ---------------------------------------------------------------------

#[test]
fn get_connector_null_fallback() {
    use snort3::framework::connector::Direction;
    use snort3::network_inspectors::extractor::extractor_logger::ExtractorLogger;

    // the manager has no seat for an arbitrary name (no connector
    // runtime is registered in the test harness) -> the cc :46-:48
    // fallback: the ExtractorNullConnector static.
    let p = ExtractorLogger::get_connector("no_such_connector_xyz").expect("fallback always yields a seat");
    assert!(!p.is_null());
    // the fallback seat IS the null connector: name "null", direction DUPLEX
    assert_eq!(unsafe { (*p).get_connector_name() }, "null");
    assert_eq!(unsafe { (*p).get_connector_direction() }, Direction::ConnDuplex);
    // the cc :46 function-local-static identity: repeated calls yield the
    // SAME object (addr_eq — wide pointers, the C static is one object)
    let q = ExtractorLogger::get_connector("no_such_connector_xyz").expect("fallback always yields a seat");
    assert!(std::ptr::addr_eq(p, q), "cc:46 static identity");
    // a second arbitrary name rides the SAME static seat
    let r = ExtractorLogger::get_connector("another_missing_name").expect("fallback");
    assert!(std::ptr::addr_eq(p, r), "cc:46 static identity across names");
}

// ---------------------------------------------------------------------
// (e) make_logger: unit 6 WIRED — the CSV/TSV/JSON seats construct the
//     real landed subclasses and yield a Some wide dyn seat; Max rides
//     the C nullptr leg
// ---------------------------------------------------------------------

#[test]
fn make_logger_wired_seats() {
    use snort3::network_inspectors::extractor::extractor_enums::{
        FormatType, FormatValue, TimeType,
    };
    use snort3::network_inspectors::extractor::extractor_logger::{
        ExtractorLogger, ExtractorLoggerFace,
    };

    let ts = TimeType::new();
    // cc :76-:78 CSV -> new CsvExtractorLogger (unit 6 WIRED)
    assert!(ExtractorLogger::make_logger(
        FormatType::from_value(FormatValue::Csv),
        "null",
        ts
    )
    .is_some());
    // cc :79-:81 TSV -> new CsvExtractorLogger(..., '\t') (unit 6 WIRED)
    assert!(ExtractorLogger::make_logger(
        FormatType::from_value(FormatValue::Tsv),
        "null",
        ts
    )
    .is_some());
    // cc :82-:84 JSON -> new JsonExtractorLogger (unit 6 WIRED)
    assert!(ExtractorLogger::make_logger(
        FormatType::from_value(FormatValue::Json),
        "null",
        ts
    )
    .is_some());
    // cc :85-:87 MAX -> the C logger stays nullptr (cc :68) -> None
    assert!(ExtractorLogger::make_logger(
        FormatType::from_value(FormatValue::Max),
        "null",
        ts
    )
    .is_none());
    // the default FormatType rides the NSDMI CSV (extractor_enums h :121)
    // -> the CSV leg -> Some (unit 6 WIRED)
    assert!(ExtractorLogger::make_logger(FormatType::new(), "null", ts).is_some());

    // Behavioral check (brief §8): drive a wired seat through the WIDE
    // dyn pointer — open_record + one add_field_str + close_record must
    // not panic. The "null" connector seat is ExtractorNullConnector
    // (extractor_null_conn.rs), whose transmit_message is a no-op true.
    let seat = ExtractorLogger::make_logger(
        FormatType::from_value(FormatValue::Csv),
        "null",
        ts,
    )
    .expect("CSV leg is wired");
    // SAFETY: the seat came from make_logger, which leaks the boxed
    // subclass to a 'static wide pointer (the C `new` posture); the
    // deref here reads through the wide vtable face of the leaked
    // object, mirroring the C virtual calls on the returned pointer.
    let lgr: &mut dyn ExtractorLoggerFace = unsafe { &mut *seat };
    lgr.open_record();
    lgr.add_field_str("field", "value");
    lgr.close_record(snort3::framework::connector::ConnectorId::NULL);
}

// ---------------------------------------------------------------------
// (f) landing identity pins — extractor_logger.rs, extractor_null_conn.rs
// ---------------------------------------------------------------------

#[test]
fn landing_identity_pins() {
    let base = Path::new("/opt/data/snort3-rust");

    // extractor_logger.rs — 546 L / 28389 B / md5 ef2c10dc106d792b8614c9efe5643ee3
    // (re-pinned 2026-12-24 by orchestrator: unit A3.4 added the defaulted
    //  `flush` trait arm + the ExtractorLogger override for the Extractor::tterm
    //  teardown leg; the pre-A3.4 identity 532 L / 27696 B /
    //  32c18bb784c46f2a1c2377c6e536ad04 is stale. The iii.d re-pin is
    //  superseded.)
    let b = read(&base.join(LANDING_LOGGER_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 546);
    assert_eq!(b.len(), 28389);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), LANDING_LOGGER_MD5, "landing extractor_logger.rs md5");

    // extractor_null_conn.rs — 120 L / 5692 B / md5 908bd83de2d2d575ca8170f03ca33889
    let b = read(&base.join(LANDING_NULL_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 120);
    assert_eq!(b.len(), 5692);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), LANDING_NULL_MD5, "landing extractor_null_conn.rs md5");
}
