//! Row 461 twin — network_inspectors/extractor/extractor_csv_logger.{h,cc}
//! (h 63 L / 2588 B / md5 fb3b13616fddf12d1f358dfe62fc1169;
//!  cc 601 L / 16008 B / md5 7d5837456c1f15336cfd53cc7be95937) parity:
//! the ground identity + the landing identity + THE GROUND'S OWN 24-case
//! escape-table UNIT_TEST oracle (cc :358-:601, ported verbatim as the
//! parity oracle) + the add_header '#'-prefix face + open/close_record +
//! the ts_* dispatch faces + the documented make_logger deferred posture
//! (deviation (a): wiring is structurally impossible — the landed base
//! keeps output_conn private with no accessor and make_logger returns
//! `Option<*mut ExtractorLogger>`, which a concrete subclass cannot be
//! upcast to; the landed extractor_logger_parity_test gates
//! `make_logger_deferred_seats` (:428/:435) and `landing_identity_pins`
//! (:464-:467) pin the None arms + the base md5, so the CSV/TSV seats
//! stay DEFERRED per the spec's documented "OR document it" branch).
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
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

use std::fs;
use std::path::Path;

const GROUND_H_REL: &str = "network_inspectors/extractor/extractor_csv_logger.h";
const GROUND_CC_REL: &str = "network_inspectors/extractor/extractor_csv_logger.cc";
const LANDING_REL: &str = "src/network_inspectors/extractor/extractor_csv_logger.rs";
const GROUND_H_MD5: &str = "fb3b13616fddf12d1f358dfe62fc1169";
const GROUND_CC_MD5: &str = "7d5837456c1f15336cfd53cc7be95937";
const LANDING_MD5: &str = "ad1b65a301aefa290e236492bb7b78d9";

#[test]
fn ground_identity_h() {
    let b = read(&Path::new(ground_lit_1()).join(GROUND_H_REL));
    // ground re-measured 2026-12-24:
    //   63 L / 2588 B / md5 fb3b13616fddf12d1f358dfe62fc1169 (nl-terminated)
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 63);
    assert_eq!(b.len(), 2588);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_H_MD5, "ground extractor_csv_logger.h md5");
    let s = String::from_utf8_lossy(&b);
    assert!(
        s.contains("class CsvExtractorLogger : public ExtractorLogger"),
        "class declaration h :25"
    );
    assert!(s.contains("std::string record;"), "record seat h :58");
    assert!(s.contains("const char delimiter;"), "delimiter seat h :59");
    assert!(
        s.contains("void (CsvExtractorLogger::*add_ts)(const struct timeval&);"),
        "add_ts member-fn-pointer seat h :60"
    );
    // h :28 the ctor with the C default argument
    assert!(
        s.contains("CsvExtractorLogger(snort::Connector*, TimeType, char delimiter = ','),")
            || s.contains("char delimiter = ','"),
        "ctor default-argument delimiter h :28"
    );
    // h :30-:31 the is_strict override
    assert!(s.contains("is_strict"), "is_strict face h :30");
}

#[test]
fn ground_identity_cc() {
    let b = read(&Path::new(ground_lit_1()).join(GROUND_CC_REL));
    // ground re-measured 2026-12-24:
    //   601 L / 16008 B / md5 7d5837456c1f15336cfd53cc7be95937 (nl-terminated)
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 601);
    assert_eq!(b.len(), 16008);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_CC_MD5, "ground extractor_csv_logger.cc md5");
    let s = String::from_utf8_lossy(&b);
    // the embedded UNIT_TEST oracle: exactly 24 TEST_CASE_METHOD blocks
    assert_eq!(
        s.matches("TEST_CASE_METHOD(CsvExtractorLoggerTest").count(),
        24,
        "the ground's own 24-case escape oracle"
    );
    assert!(s.contains("#ifdef UNIT_TEST"), "UNIT_TEST guard cc :358");
    assert!(s.contains("escape_csv_style"), "csv escape face cc :146");
    assert!(s.contains("escape_tsv_style"), "tsv escape face cc :194");
    assert!(s.contains("add_array_separator"), "array separator cc :293");
    assert!(s.contains("ts_snort_yy"), "yy timestamp face cc :262");
}

#[test]
fn landing_identity() {
    let b = read(&Path::new("/opt/data/snort3-rust").join(LANDING_REL));
    // landing measured 2026-12-24 post salvage (new_no_conn seat added):
    //   519 L / 23612 B / md5 ad1b65a301aefa290e236492bb7b78d9
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 519);
    assert_eq!(b.len(), 23612);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), LANDING_MD5, "landing extractor_csv_logger.rs md5");
}

// ---------------------------------------------------------------------------
// The capture connector: records every transmitted message (the ground
// fixture passes nullptr and never transmits; the add_header/close_record
// faces need a recording seat). Modelled on the landed
// extractor_null_conn.rs :78-:113 impl-Connector template (override ONLY
// transmit_message / receive_message / get_connector_direction /
// get_connector_name; the rest ride the landed trait defaults).
// ---------------------------------------------------------------------------
use snort3::framework::connector::{Connector, ConnectorId, ConnectorMsg, Direction};
use snort3::network_inspectors::extractor::extractor_csv_logger::CsvExtractorLogger;
use snort3::network_inspectors::extractor::extractor_enums::{
    FormatType, FormatValue, TimeType, TimeValue,
};

struct CaptureConnector {
    sent: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl CaptureConnector {
    fn new() -> Self {
        Self {
            sent: std::sync::Mutex::new(Vec::new()),
        }
    }
    fn sent(&self) -> Vec<Vec<u8>> {
        self.sent.lock().unwrap().clone()
    }
}

impl Connector for CaptureConnector {
    fn transmit_message(&self, msg: &ConnectorMsg, _id: &ConnectorId) -> bool {
        self.sent.lock().unwrap().push(msg.get_content().to_vec());
        true
    }
    fn receive_message(&self, _block: bool) -> Option<ConnectorMsg> {
        Some(ConnectorMsg::new())
    }
    fn get_connector_direction(&self) -> Direction {
        Direction::ConnDuplex
    }
    fn get_connector_name(&self) -> &str {
        "capture"
    }
}

/// The oracle seat: the ground fixture ctor is
/// `CsvExtractorLogger(nullptr, TimeType::MAX, separator)` (cc :367) —
/// the escape oracle NEVER transmits, so the null connector is exact.
fn oracle_logger(sep: char) -> CsvExtractorLogger {
    CsvExtractorLogger::new_no_conn(TimeType::from_value(TimeValue::Max), sep)
}

/// A logger riding the capture connector. The connector is heap-allocated
/// (Box::leak) so the wide `*mut dyn Connector` seat points at a stable
/// address for the whole test — returning the connector by value would move
/// it and leave the seat dangling (the original-stack-slot escape bug).
/// The leak is bounded by the test process lifetime, matching the ground's
/// program-lifetime null-connector static posture.
fn capture_logger(sep: char) -> (&'static CaptureConnector, CsvExtractorLogger) {
    let cap: &'static mut CaptureConnector = Box::leak(Box::new(CaptureConnector::new()));
    let dyn_ref: &dyn Connector = cap;
    let ptr = dyn_ref as *const dyn Connector as *mut dyn Connector;
    let logger = CsvExtractorLogger::new(ptr, TimeType::from_value(TimeValue::Max), sep);
    (cap, logger)
}

// ---------------------------------------------------------------------------
// THE ESCAPE TABLE — the ground's own UNIT_TEST cases (cc :434-:599),
// ported verbatim. The ground helper (cc :369-:374) does
// `record.clear(); add_escaped(input, i_len); CHECK(record == expected);`.
// ---------------------------------------------------------------------------

/// cc :369-:374 the string check face.
fn check_escaped(sep: char, input: Option<&str>, len: usize, expected: &str) {
    let mut l = oracle_logger(sep);
    l.open_record(); // cc :370 record.clear()
    match input {
        // the C nullable `const char*` rides Option<&[u8]>
        Some(s) => l.add_escaped(Some(s.as_bytes()), len),
        None => l.add_escaped(None, len),
    }
    assert_eq!(l.get_record(), expected);
}

/// cc :376-:398 the vector check faces: `add_field(nullptr, v); auto data =
/// record.substr(1); CHECK(data == expected);` — substr(1) skips the
/// leading delimiter.
fn check_vec_bool(sep: char, v: &[bool], expected: &str) {
    let mut l = oracle_logger(sep);
    l.open_record();
    l.add_field_bool_list("", v);
    assert_eq!(&l.get_record()[1..], expected);
}

fn check_vec_u64(sep: char, v: &[u64], expected: &str) {
    let mut l = oracle_logger(sep);
    l.open_record();
    l.add_field_u64_list("", v);
    assert_eq!(&l.get_record()[1..], expected);
}

fn check_vec_str(sep: char, v: &[&str], expected: &str) {
    let mut l = oracle_logger(sep);
    l.open_record();
    l.add_field_str_list("", v);
    assert_eq!(&l.get_record()[1..], expected);
}

/// ground cc :434-:438 "escape: nullptr"
#[test]
fn escape_nullptr() {
    check_escaped(',', None, 1, "");
    check_escaped('\t', None, 1, "-");
}

/// ground cc :440-:445 "escape: zero len"
#[test]
fn escape_zero_len() {
    check_escaped(',', Some(""), 0, "");
    check_escaped('\t', Some(""), 0, "-");
}

/// ground cc :447-:452 "escape: no special chars"
#[test]
fn escape_no_special_chars() {
    let input = "simple_text";
    check_escaped(',', Some(input), input.len(), "simple_text");
    check_escaped('\t', Some(input), input.len(), "simple_text");
}

/// ground cc :454-:459 "escape: comma"
#[test]
fn escape_comma() {
    let input = "text,with,commas";
    check_escaped(',', Some(input), input.len(), "\"text,with,commas\"");
    check_escaped('\t', Some(input), input.len(), "text,with,commas");
}

/// ground cc :461-:466 "escape: tab"
#[test]
fn escape_tab() {
    let input = "text\t with\t tabs";
    check_escaped(',', Some(input), input.len(), "\"text\t with\t tabs\"");
    check_escaped('\t', Some(input), input.len(), "text\\t with\\t tabs");
}

/// ground cc :468-:473 "escape: newline"
#[test]
fn escape_newline() {
    let input = "text\n with\n newlines";
    check_escaped(',', Some(input), input.len(), "\"text\n with\n newlines\"");
    check_escaped('\t', Some(input), input.len(), "text\\n with\\n newlines");
}

/// ground cc :475-:480 "escape: CR"
#[test]
fn escape_cr() {
    let input = "text\r with\r returns";
    check_escaped(',', Some(input), input.len(), "\"text\r with\r returns\"");
    check_escaped('\t', Some(input), input.len(), "text\\r with\\r returns");
}

/// ground cc :482-:487 "escape: whitespaces"
#[test]
fn escape_whitespaces() {
    let input = "text with ws";
    check_escaped(',', Some(input), input.len(), "text with ws");
    check_escaped('\t', Some(input), input.len(), "text with ws");
}

/// ground cc :489-:494 "escape: whitespace at the beginning"
#[test]
fn escape_whitespace_at_beginning() {
    let input = " start_with_ws";
    check_escaped(',', Some(input), input.len(), "\" start_with_ws\"");
    check_escaped('\t', Some(input), input.len(), " start_with_ws");
}

/// ground cc :496-:501 "escape: whitespace at the end"
#[test]
fn escape_whitespace_at_end() {
    let input = "end_with_ws ";
    check_escaped(',', Some(input), input.len(), "\"end_with_ws \"");
    check_escaped('\t', Some(input), input.len(), "end_with_ws ");
}

/// ground cc :503-:508 "escape: quotes"
#[test]
fn escape_quotes() {
    let input = "text\"with\"quotes";
    check_escaped(',', Some(input), input.len(), "\"text\"\"with\"\"quotes\"");
    check_escaped('\t', Some(input), input.len(), "text\"with\"quotes");
}

/// ground cc :510-:515 "escape: mixed"
#[test]
fn escape_mixed() {
    let input = "text,with\n mixed\"chars\r";
    check_escaped(
        ',',
        Some(input),
        input.len(),
        "\"text,with\n mixed\"\"chars\r\"",
    );
    check_escaped(
        '\t',
        Some(input),
        input.len(),
        "text,with\\n mixed\"chars\\r",
    );
}

/// ground cc :517-:522 "escape: single quote"
#[test]
fn escape_single_quote() {
    let input = "\"";
    check_escaped(',', Some(input), input.len(), "\"\"\"\"");
    check_escaped('\t', Some(input), input.len(), "\"");
}

/// ground cc :524-:529 "escape: single comma"
#[test]
fn escape_single_comma() {
    let input = ",";
    check_escaped(',', Some(input), input.len(), "\",\"");
    check_escaped('\t', Some(input), input.len(), ",");
}

/// ground cc :531-:536 "escape: single tab"
#[test]
fn escape_single_tab() {
    let input = "\t";
    check_escaped(',', Some(input), input.len(), "\"\t\"");
    check_escaped('\t', Some(input), input.len(), "\\t");
}

/// ground cc :538-:543 "escape: single newline"
#[test]
fn escape_single_newline() {
    let input = "\n";
    check_escaped(',', Some(input), input.len(), "\"\n\"");
    check_escaped('\t', Some(input), input.len(), "\\n");
}

/// ground cc :545-:550 "escape: single CR"
#[test]
fn escape_single_cr() {
    let input = "\r";
    check_escaped(',', Some(input), input.len(), "\"\r\"");
    check_escaped('\t', Some(input), input.len(), "\\r");
}

/// ground cc :552-:557 "escape: single whitespace"
#[test]
fn escape_single_whitespace() {
    let input = " ";
    check_escaped(',', Some(input), input.len(), "\" \"");
    check_escaped('\t', Some(input), input.len(), " ");
}

/// ground cc :559-:564 "csv/tsv vector bool: empty"
#[test]
fn vec_bool_empty() {
    check_vec_bool(',', &[], "");
    check_vec_bool('\t', &[], "-");
}

/// ground cc :566-:571 "csv/tsv vector bool: 3 items"
#[test]
fn vec_bool_3_items() {
    check_vec_bool(',', &[true, false, true], "true false true");
    check_vec_bool('\t', &[true, false, true], "true false true");
}

/// ground cc :573-:578 "csv/tsv vector uint64_t: empty"
#[test]
fn vec_u64_empty() {
    check_vec_u64(',', &[], "");
    check_vec_u64('\t', &[], "-");
}

/// ground cc :580-:585 "csv/tsv vector uint64_t: 3 items"
#[test]
fn vec_u64_3_items() {
    check_vec_u64(',', &[1, 2, 3], "1 2 3");
    check_vec_u64('\t', &[1, 2, 3], "1 2 3");
}

/// ground cc :587-:592 "csv/tsv vector str: empty"
#[test]
fn vec_str_empty() {
    check_vec_str(',', &[], "");
    check_vec_str('\t', &[], "-");
}

/// ground cc :594-:599 "csv/tsv vector str: 3 items"
#[test]
fn vec_str_3_items() {
    check_vec_str(',', &["exe", "pdf", "txt"], "exe pdf txt");
    check_vec_str('\t', &["exe", "pdf", "txt"], "exe pdf txt");
}

// ---------------------------------------------------------------------------
// add_header (cc :66-:80): the first field is prefixed '#', subsequent
// fields with the delimiter; the record is transmitted as a ConnectorMsg.
// ---------------------------------------------------------------------------

/// ground cc :66-:80 — header = "#alpha,beta,gamma" for the CSV seat.
#[test]
fn add_header_csv_hash_prefix() {
    let (cap, l) = capture_logger(',');
    let mut l = l;
    l.add_header(&["alpha", "beta", "gamma"], ConnectorId::NULL);
    let sent = cap.sent();
    assert_eq!(sent.len(), 1, "exactly one transmit");
    assert_eq!(sent[0], b"#alpha,beta,gamma");
}

/// the TSV seat: '#'-prefixed first field, tab-delimited after.
#[test]
fn add_header_tsv() {
    let (cap, l) = capture_logger('\t');
    let mut l = l;
    l.add_header(&["a", "b"], ConnectorId::Named("svc"));
    let sent = cap.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0], b"#a\tb");
}

// ---------------------------------------------------------------------------
// open_record (cc :82-:85) / close_record (cc :87-:97).
// ---------------------------------------------------------------------------

/// open_record clears the buffer.
#[test]
fn open_record_clears() {
    let (_, mut l) = capture_logger(',');
    l.add_field_str("f", "abc");
    assert_eq!(l.get_record(), ",abc");
    l.open_record();
    assert_eq!(l.get_record(), "");
}

/// close_record on an EMPTY record transmits nothing (cc :89-:90).
#[test]
fn close_record_empty_no_transmit() {
    let (cap, mut l) = capture_logger(',');
    // rebuild through the capture seat to inspect transmissions
    let (cap2, mut l3) = capture_logger(',');
    l3.close_record(ConnectorId::NULL);
    assert!(cap2.sent().is_empty(), "empty record -> no transmit");
    let _ = (&l, cap);
}

/// close_record skips the leading delimiter and transmits the rest
/// (cc :92-:96: data = record.data() + 1, size = record.size() - 1).
#[test]
fn close_record_skips_leading_delimiter() {
    let (cap, mut l) = capture_logger(',');
    l.add_field_str("f", "x");
    assert_eq!(l.get_record(), ",x");
    l.close_record(ConnectorId::NULL);
    let sent = cap.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0], b"x", "leading delimiter skipped");
}

// ---------------------------------------------------------------------------
// is_strict (h :30-:31) + the scalar add_field faces + the ts_* dispatch.
// ---------------------------------------------------------------------------

/// h :30-:31 `virtual bool is_strict() const override { return true; }`.
#[test]
fn is_strict_true() {
    let (_, l) = capture_logger(',');
    assert!(l.is_strict());
}

/// cc :111-:115 add_field(uint64_t): delimiter + to_string.
#[test]
fn add_field_u64_face() {
    let (_, mut l) = capture_logger(',');
    l.add_field_u64("n", 42);
    assert_eq!(l.get_record(), ",42");
}

/// cc :139-:144 add_field(bool): delimiter + "true"/"false".
#[test]
fn add_field_bool_face() {
    let (_, mut l) = capture_logger(',');
    l.add_field_bool("b", true);
    l.add_field_bool("b", false);
    assert_eq!(l.get_record(), ",true,false");
}

/// cc :117-:127 add_field(double): precision 6 via cfmt "%.*f".
#[test]
fn add_field_f64_face() {
    let (_, mut l) = capture_logger(',');
    l.add_field_f64("d", 1.5);
    assert_eq!(l.get_record(), ",1.500000");
    let (_, mut l2) = capture_logger(',');
    l2.add_field_f64("d", -1.5);
    assert_eq!(l2.get_record(), ",-1.500000", "sign attached (cfmt fmt_f)");
}

/// cc :129-:137 add_field(SfIp): delimiter + ntop.
#[test]
fn add_field_sfip_face() {
    use snort3::sfip::sf_ip::SfIp;
    use snort3::sfip::sf_returns::{AF_INET, SfIpRet};
    let mut ip = SfIp::default();
    assert_eq!(ip.pton(AF_INET, "1.2.3.4"), SfIpRet::Success);
    let (_, mut l) = capture_logger(',');
    l.add_field_sfip("ip", &ip);
    assert_eq!(l.get_record(), ",1.2.3.4");
}

/// cc :99-:109 add_field(const char*) / (const char*, size_t).
#[test]
fn add_field_str_faces() {
    let (_, mut l) = capture_logger(',');
    l.add_field_str("s", "abc");
    assert_eq!(l.get_record(), ",abc");
    let (_, mut l2) = capture_logger(',');
    l2.add_field_str_len("s", "abcd", 2);
    assert_eq!(l2.get_record(), ",ab", "len-limited face");
}

/// cc :293-:296 add_array_separator: ' '. The ground sequence here is
/// add_field(1) -> "," + "1", add_array_separator -> " ", add_field(2) ->
/// "," + "2", i.e. ",1 ,2" — each add_field pushes the delimiter (the ground
/// vector faces cc :298-:363 do the same). The standalone ",1 2" shape only
/// arises through the vector add_field faces (which push ONE delimiter then
/// the items), pinned by the vector_list tests below.
#[test]
fn add_array_separator_face() {
    let (_, mut l) = capture_logger(',');
    l.add_field_u64("n", 1);
    l.add_array_separator();
    l.add_field_u64("n", 2);
    assert_eq!(l.get_record(), ",1 ,2");
}

/// cc :248-:252 + cc :270-:276 add_field(timeval) with the UNIX dispatch:
/// "%" PRIu64 ".%06d" -> "1794746096.000789" (the landed util.rs anchor
/// epoch 2026-11-15 12:34:56.000789, util.rs :288).
#[test]
fn add_field_timeval_unix_face() {
    use snort3::file_api::file_lib::TimeVal;
    let l = CsvExtractorLogger::new_no_conn(TimeType::from_value(TimeValue::Unix), ',');
    let mut l = l;
    l.add_field_timeval("t", TimeVal {
        tv_sec: 1794746096,
        tv_usec: 789,
    });
    assert_eq!(l.get_record(), ",1794746096.000789");
}

/// deviation (c) pin: ts_snort (default TimeCfg, output_include_year
/// false) rides ts_print_mmdd -> "11/15-12:34:56.000789" (util.rs :296);
/// ts_snort_yy rides ts_print (yyyymmdd arm) -> "2026-11-15
/// 12:34:56.000789" (util.rs :292).
#[test]
fn ts_dispatch_faces() {
    use snort3::file_api::file_lib::TimeVal;
    let tv = TimeVal {
        tv_sec: 1794746096,
        tv_usec: 789,
    };
    let mut l = CsvExtractorLogger::new_no_conn(TimeType::from_value(TimeValue::Snort), ',');
    l.add_field_timeval("t", tv);
    assert_eq!(l.get_record(), ",11/15-12:34:56.000789", "ts_snort -> mmdd");
    let mut l2 = CsvExtractorLogger::new_no_conn(TimeType::from_value(TimeValue::SnortYy), ',');
    l2.add_field_timeval("t", tv);
    assert_eq!(
        l2.get_record(),
        ",2026-11-15 12:34:56.000789",
        "ts_snort_yy -> ts_print"
    );
    let mut l3 = CsvExtractorLogger::new_no_conn(TimeType::from_value(TimeValue::UnixS), ',');
    l3.add_field_timeval("t", tv);
    assert_eq!(l3.get_record(), ",1794746096", "ts_sec");
    let mut l4 = CsvExtractorLogger::new_no_conn(TimeType::from_value(TimeValue::UnixUs), ',');
    l4.add_field_timeval("t", tv);
    assert_eq!(l4.get_record(), ",1794746096000789", "ts_usec");
}

// ---------------------------------------------------------------------------
// make_logger posture (deviation (a)): the CSV/TSV seats stay DEFERRED —
// wiring is structurally impossible (private output_conn, no upcast to
// *mut ExtractorLogger) and the landed extractor_logger_parity_test pins
// the None arms (make_logger_deferred_seats :428/:435) + the base md5
// (landing_identity_pins :464-:467). This test pins the documented
// posture so a future accidental wiring turn is caught HERE too.
// ---------------------------------------------------------------------------
#[test]
fn make_logger_csv_tsv_stay_deferred() {
    use snort3::network_inspectors::extractor::extractor_logger::ExtractorLogger;
    let ts = TimeType::new();
    assert!(
        ExtractorLogger::make_logger(FormatType::new(), "null", ts).is_none(),
        "CSV seat stays DEFERRED (deviation (a))"
    );
    assert!(
        ExtractorLogger::make_logger(FormatType::from_value(FormatValue::Tsv), "null", ts)
            .is_none(),
        "TSV seat stays DEFERRED (deviation (a))"
    );
    assert!(
        ExtractorLogger::make_logger(FormatType::from_value(FormatValue::Json), "null", ts)
            .is_none(),
        "JSON seat stays DEFERRED (later unit)"
    );
}
