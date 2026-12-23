//! Row 57 parity twin — ground src/ips_options/ips_hash.cc (641 L, md5
//! 08e37da57dc8087fbbc199034369f7a1) ported to src/ips_options/ips_hash.rs.
//! THIS is the hash rule-option family — md5, sha256, sha512 — ONE shared
//! HashModule / HashOption pair parametrized by (HashPsIdx, HashFunc, size),
//! carried as THREE IpsApi records off the cc:490-:504 three-name export
//! table `ips_hash[] = { &md5_api.base, &sha256_api.base, &sha512_api.base,
//! nullptr }`.
//!
//! The row's headline pins:
//! - the DIGEST wrappers (r12): the cc:64 HashFunc seat landed as the
//!   hand-rolled helpers (helpers/md5.rs, helpers/sha256.rs, sha512.rs — the
//!   hashes.cc OpenSSL EVP shapes md5/sha256/sha512), pinned against the
//!   authoritative empty-string vectors.
//! - the hash() mix chain (r05): cc:98-:117 — the negated/relative/size mix,
//!   the base-option-hash add, the mix_str over the hash bytes, the
//!   length/offset/offset_var adds, the second mix + finalize, return c.
//! - the operator== six-field compare (r06): cc:119-:137 — the base gate +
//!   hash/length/offset/offset_var/negated/relative.
//! - the match() legs (r08-r10): cc:143-:192 — the offset-var ladder
//!   (cc:148-:155), the zero-delta relative leg (cc:159-:165), the length
//!   guard (cc:170-:176: negated → 0, positive → -1), the digest compare
//!   (cc:178-:181), the hit advance (cc:183-:189).
//! - the eval() -1 leg (r11): cc:194-:216 — found == -1 → found = 0 →
//!   NO_MATCH; else the negation XOR.
//! - the module faces (r13-r15): begin take-then-fresh (cc:309-:314), end
//!   length-required (cc:316-:325), set binds (cc:327-:342), get_data take
//!   (cc:302-:307).
//! - the ground unit-test mirror (r16): cc:506-:641 — including the
//!   cc:569-:583 SECTION label swap (the "negated is different" section sets
//!   relative; the "relative is different" section sets negated — the ground
//!   quirk; the config legs are pinned both ways).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin (the ips_vba_data :22-:24 posture).

use snort3::detection::extract;
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{CursorActionType, EvalStatus};
use snort3::framework::module::ModuleVirt;
use snort3::framework::value::Value;
use snort3::ips_options::ips_hash::{
    md5_hash, sha256_hash, sha512_hash, parse_hash, parse_offset, HashMatchData, HashModule,
    HashOption, HashPsIdx, HASH_S_HELP, HASH_S_PARAMS, MD5_HASH_SIZE, MAX_HASH_SIZE,
    MD5_OPT, SHA256_HASH_SIZE, SHA256_OPT, SHA512_HASH_SIZE, SHA512_OPT,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground face unreadable")
}

/// build a cursor over the buffer (the set face; the twin harness seam).
fn cur(data: &[u8]) -> Cursor {
    let mut c = Cursor::default();
    Cursor::set(&mut c, "payload", data, false);
    c
}

/// a HashMatchData seat over a raw digest (the hex string the rule carries).
fn seat(hex: &str, length: u32, offset: u32) -> HashMatchData {
    let mut hmd = HashMatchData::new();
    hmd.hash = hex.as_bytes().to_vec();
    hmd.length = length;
    hmd.offset = offset;
    hmd
}

// ---- the ground body provenance (content pins) ----

#[test]
fn r01_ground_body_provenance() {
    let h = ground("ips_options/ips_hash.cc");

    // the HashPsIdx enum + the profiler seat (cc:38-:43)
    assert!(h.contains("enum HashPsIdx"));
    assert!(h.contains("HPI_MD5"));
    assert!(h.contains("HPI_SHA256"));
    assert!(h.contains("HPI_SHA512"));
    assert!(h.contains("HPI_MAX"));
    assert!(h.contains("std::array<ProfileStats, HPI_MAX> hash_ps;"));

    // the HashMatchData config seat (cc:45-:62)
    assert!(h.contains("struct HashMatchData"));
    assert!(h.contains("std::string hash;"));
    assert!(h.contains("unsigned length;"));
    assert!(h.contains("unsigned offset;"));
    assert!(h.contains("int offset_var;"));
    assert!(h.contains("bool relative;"));
    assert!(h.contains("bool negated;"));
    assert!(h.contains("offset_var = IPS_OPTIONS_NO_VAR;"));

    // the HashFunc typedef (cc:64)
    assert!(h.contains("typedef void (* HashFunc)"));

    // the HashOption class (cc:66-:92): the ctor seats + the assert
    assert!(h.contains("class HashOption : public IpsOption"));
    assert!(h.contains("assert(n <= MAX_HASH_SIZE);"));
    assert!(h.contains("CursorActionType get_cursor_type() const override"));
    assert!(h.contains("return CAT_ADJUST;"));

    // the eval -1 leg comment (cc:202-:205)
    assert!(h.contains("On error, mark as not found."));

    // the parse helpers (cc:222-:249)
    assert!(h.contains("static void parse_hash"));
    assert!(h.contains("Invalid hash"));
    assert!(h.contains("static void parse_offset"));
    assert!(h.contains("missing argument to 'offset' option"));
    assert!(h.contains("INVALID_VAR_ERR_STR"));

    // the s_params table (cc:255-:270)
    assert!(h.contains("{ \"~hash\", Parameter::PT_STRING"));
    assert!(h.contains("{ \"length\", Parameter::PT_INT, \"1:65535\""));
    assert!(h.contains("{ \"offset\", Parameter::PT_STRING"));
    assert!(h.contains("{ \"relative\", Parameter::PT_IMPLIED"));
    assert!(h.contains("{ nullptr, Parameter::PT_MAX"));

    // the help (cc:272-:273)
    assert!(h.contains("payload rule option for hash matching"));

    // the HashModule class (cc:275-:342)
    assert!(h.contains("class HashModule : public Module"));
    assert!(h.contains("%s requires length parameter"));

    // the THREE module blocks + the export table (cc:358-:504)
    assert!(h.contains("md5_api"));
    assert!(h.contains("sha256_api"));
    assert!(h.contains("sha512_api"));
    assert!(h.contains("&md5_api.base,"));
    assert!(h.contains("&sha256_api.base,"));
    assert!(h.contains("&sha512_api.base,"));

    // the ground unit-test block (cc:506-:641)
    assert!(h.contains("TEST_CASE(\"HashOption test\""));
}

#[test]
fn r02_landed_name_help_identity() {
    // cc:272-:273 s_help + the three IPS_OPT names (cc:363, cc:403, cc:447)
    assert_eq!(HASH_S_HELP, "payload rule option for hash matching");
    assert_eq!(MD5_OPT, "md5");
    assert_eq!(SHA256_OPT, "sha256");
    assert_eq!(SHA512_OPT, "sha512");
}

#[test]
fn r03_landed_s_params() {
    // cc:255-:270: ~hash PT_STRING + length PT_INT "1:65535" + offset
    // PT_STRING + relative PT_IMPLIED "false" + PT_MAX sentinel
    assert_eq!(HASH_S_PARAMS.len(), 5);
    assert_eq!(HASH_S_PARAMS[0].name, Some("~hash"));
    assert_eq!(HASH_S_PARAMS[1].name, Some("length"));
    assert_eq!(HASH_S_PARAMS[1].deflt, Some("1:65535"));
    assert_eq!(HASH_S_PARAMS[2].name, Some("offset"));
    assert_eq!(HASH_S_PARAMS[3].name, Some("relative"));
    assert_eq!(HASH_S_PARAMS[3].deflt, Some("false"));
    assert_eq!(HASH_S_PARAMS[4].name, None); // the PT_MAX sentinel
}

#[test]
fn r04_hash_sizes() {
    // hashes.h :27-:30 — the digest sizes
    assert_eq!(MD5_HASH_SIZE, 16);
    assert_eq!(SHA256_HASH_SIZE, 32);
    assert_eq!(SHA512_HASH_SIZE, 64);
    assert_eq!(MAX_HASH_SIZE, 64);
}

#[test]
fn r05_hash_chain() {
    // cc:98-:117 — the mix chain. The hash is a pure function of the six
    // config fields + the base name; two configs differing in ANY field
    // hash differently (the cc:101-:105 legs), and equal configs hash equal.
    let a = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, seat("00", 1, 0), md5_hash, MD5_HASH_SIZE);
    let b = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, seat("00", 1, 0), md5_hash, MD5_HASH_SIZE);
    assert_eq!(a.hash(), b.hash()); // equal configs → equal hashes

    // the length leg (cc:103)
    let c = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, seat("00", 2, 0), md5_hash, MD5_HASH_SIZE);
    assert_ne!(a.hash(), c.hash());

    // the offset leg (cc:104)
    let d = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, seat("00", 1, 3), md5_hash, MD5_HASH_SIZE);
    assert_ne!(a.hash(), d.hash());

    // the offset_var leg (cc:105)
    let mut e_seat = seat("00", 1, 0);
    e_seat.offset_var = 1;
    let e = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, e_seat, md5_hash, MD5_HASH_SIZE);
    assert_ne!(a.hash(), e.hash());

    // the negated leg (cc:99 a=config->negated)
    let mut f_seat = seat("00", 1, 0);
    f_seat.negated = true;
    let f = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, f_seat, md5_hash, MD5_HASH_SIZE);
    assert_ne!(a.hash(), f.hash());

    // the relative leg (cc:99 b=config->relative)
    let mut g_seat = seat("00", 1, 0);
    g_seat.relative = true;
    let g = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, g_seat, md5_hash, MD5_HASH_SIZE);
    assert_ne!(a.hash(), g.hash());

    // the hash-bytes leg (cc:102 mix_str over config->hash)
    let h2 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, seat("01", 1, 0), md5_hash, MD5_HASH_SIZE);
    assert_ne!(a.hash(), h2.hash());

    // the size leg (cc:99 c=size) — md5 vs sha256 seat size
    let i = HashOption::new(SHA256_OPT, HashPsIdx::HpiSha256, seat("00", 1, 0), sha256_hash, SHA256_HASH_SIZE);
    assert_ne!(a.hash(), i.hash());
}

#[test]
fn r06_option_eq_six_fields() {
    // cc:119-:137 — the base gate + the six-field equality.
    let base = seat("00", 1, 0);
    let a = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, base.clone(), md5_hash, MD5_HASH_SIZE);
    let b = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, base.clone(), md5_hash, MD5_HASH_SIZE);
    assert!(a.option_eq(&b));

    // the hash leg differs
    let mut s2 = base.clone();
    s2.hash = vec![0x01];
    let b2 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s2, md5_hash, MD5_HASH_SIZE);
    assert!(!a.option_eq(&b2));

    // the length leg differs
    let mut s3 = base.clone();
    s3.length = 2;
    let b3 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s3, md5_hash, MD5_HASH_SIZE);
    assert!(!a.option_eq(&b3));

    // the offset leg differs
    let mut s4 = base.clone();
    s4.offset = 3;
    let b4 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s4, md5_hash, MD5_HASH_SIZE);
    assert!(!a.option_eq(&b4));

    // the offset_var leg differs
    let mut s5 = base.clone();
    s5.offset_var = 1;
    let b5 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s5, md5_hash, MD5_HASH_SIZE);
    assert!(!a.option_eq(&b5));

    // the negated leg differs
    let mut s6 = base.clone();
    s6.negated = true;
    let b6 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s6, md5_hash, MD5_HASH_SIZE);
    assert!(!a.option_eq(&b6));

    // the relative leg differs
    let mut s7 = base.clone();
    s7.relative = true;
    let b7 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s7, md5_hash, MD5_HASH_SIZE);
    assert!(!a.option_eq(&b7));

    // the base-name gate (cc:121-:122) — a different name never equals
    let b8 = HashOption::new(SHA256_OPT, HashPsIdx::HpiSha256, base.clone(), sha256_hash, SHA256_HASH_SIZE);
    assert!(!a.option_eq(&b8));
}

#[test]
fn r07_cursor_type_and_relative() {
    // cc:78-:82 — CAT_ADJUST + the is_relative seat
    let a = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, seat("00", 1, 0), md5_hash, MD5_HASH_SIZE);
    assert_eq!(a.get_cursor_type(), CursorActionType::CatAdjust);
    assert!(!a.is_relative());

    let mut s = seat("00", 1, 0);
    s.relative = true;
    let b = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s, md5_hash, MD5_HASH_SIZE);
    assert!(b.is_relative());
}

#[test]
fn r08_match_literal_offset() {
    // cc:143-:192 — the literal-offset leg (offset_var == NO_VAR). The
    // buffer carries 4 zero bytes; the digest of 1 zero byte over the whole
    // buffer (offset 0, length 4) is the md5 of "\x00\x00\x00\x00".
    let data = [0u8; 4];
    // cc:180 hashes `config->length` INPUT bytes; the seat carries the raw
    // md5 digest of those 4 bytes; length = 4 (the input count). The cc:181
    // memcmp carries `size` (the 16-byte digest width).
    let digest = {
        let mut ctx = snort3::helpers::md5::Md5Ctx::new();
        ctx.update(&data);
        ctx.finalize()
    };
    let mut s = seat("", 4, 0);
    s.hash = digest.to_vec();
    let opt = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s, md5_hash, MD5_HASH_SIZE);

    let mut c = cur(&data);
    assert_eq!(opt.match_cursor(&mut c), 1); // the hit leg
    assert_eq!(c.get_pos(), 4); // cc:185 the advance: pos + length

    // the miss leg: a wrong digest
    let mut s2 = seat("", 4, 0);
    s2.hash = vec![0xff; 16];
    let opt2 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s2, md5_hash, MD5_HASH_SIZE);
    let mut c2 = cur(&data);
    assert_eq!(opt2.match_cursor(&mut c2), 0); // cc:191
    assert_eq!(c2.get_pos(), 0); // no advance on a miss
}

#[test]
fn r09_match_offset_var_ladder() {
    // cc:148-:155 — the offset-var ladder: a live extract var (index 0)
    // overrides the literal offset. The var carries 2; the buffer is 4 zero
    // bytes; the digest of 1 zero byte from offset 2 matches.
    extract::clear_ips_options_vars();
    extract::add_var_name_to_list("hashvar");
    extract::set_var_value_by_index(2, 0);

    let data = [0u8; 4];
    let digest = {
        let mut ctx = snort3::helpers::md5::Md5Ctx::new();
        ctx.update(&[0u8; 1]);
        ctx.finalize()
    };
    let mut s = seat("", 1, 99); // the literal offset 99 is overridden
    s.offset_var = 0; // a live var index
    s.hash = digest.to_vec();
    let opt = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s, md5_hash, MD5_HASH_SIZE);

    let mut c = cur(&data);
    assert_eq!(opt.match_cursor(&mut c), 1);
    assert_eq!(c.get_pos(), 3); // 2 (var) + 1 (length)

    extract::clear_ips_options_vars();
}

#[test]
fn r10_match_length_guard_and_relative() {
    // cc:170-:176 — the length guard: a length past the buffer end is the
    // out-of-bounds leg — negated → 0, positive → -1.
    let data = [0u8; 2];
    let s = seat("", 10, 0); // length 10 > buffer size 2
    let opt = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s, md5_hash, MD5_HASH_SIZE);
    let mut c = cur(&data);
    assert_eq!(opt.match_cursor(&mut c), -1); // cc:173 the positive leg

    // the negated leg
    let mut s2 = seat("", 10, 0);
    s2.negated = true;
    let opt2 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s2, md5_hash, MD5_HASH_SIZE);
    let mut c2 = cur(&data);
    assert_eq!(opt2.match_cursor(&mut c2), 0); // cc:173 the negated leg

    // cc:159-:165 — the zero-delta relative leg: relative reads the cursor
    // pos. The cursor sits at pos 2 of a 4-byte buffer; the digest of 1 zero
    // byte from pos 2 matches.
    let data3 = [0u8; 4];
    let digest3 = {
        let mut ctx = snort3::helpers::md5::Md5Ctx::new();
        ctx.update(&[0u8; 1]);
        ctx.finalize()
    };
    let mut s3 = seat("", 1, 0);
    s3.relative = true;
    s3.hash = digest3.to_vec();
    let opt3 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s3, md5_hash, MD5_HASH_SIZE);
    let mut c3 = cur(&data3);
    Cursor::set_pos(&mut c3, 2); // the cursor sits at 2 (delta 0)
    assert_eq!(opt3.match_cursor(&mut c3), 1); // pos = get_pos() = 2, + length 1
    assert_eq!(c3.get_pos(), 3);
}

#[test]
fn r11_eval_minus_one_leg() {
    // cc:194-:216 — the -1 leg: a match error (length past the buffer) reads
    // NO_MATCH (the cc:202-:205 comment). The negation XOR leg: a HIT on a
    // negated config reads NO_MATCH.
    let data = [0u8; 2];

    // the -1 leg → NO_MATCH
    let s = seat("", 10, 0);
    let opt = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s, md5_hash, MD5_HASH_SIZE);
    let mut c = cur(&data);
    assert_eq!(opt.eval(&mut c), EvalStatus::NoMatch);

    // the hit + negation XOR leg → NO_MATCH (found 1 ^ negated 1 = 0)
    let digest2 = {
        let mut ctx = snort3::helpers::md5::Md5Ctx::new();
        ctx.update(&data);
        ctx.finalize()
    };
    let mut s2 = seat("", 2, 0);
    s2.negated = true;
    s2.hash = digest2.to_vec();
    let opt2 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s2, md5_hash, MD5_HASH_SIZE);
    let mut c2 = cur(&data);
    assert_eq!(opt2.eval(&mut c2), EvalStatus::NoMatch); // 1 ^ 1 = 0

    // the plain hit → MATCH (found 1 ^ negated 0 = 1)
    let mut s3 = seat("", 2, 0);
    s3.hash = digest2.to_vec();
    let opt3 = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s3, md5_hash, MD5_HASH_SIZE);
    let mut c3 = cur(&data);
    assert_eq!(opt3.eval(&mut c3), EvalStatus::Match);
}

#[test]
fn r12_digest_wrappers() {
    // cc:64 HashFunc + the hashes.cc EVP shapes — the hand-rolled helpers
    // pinned against the authoritative empty-string vectors.
    let mut d = [0u8; MD5_HASH_SIZE];
    md5_hash(b"", &mut d);
    assert_eq!(d[..], snort3::helpers::md5::Md5Ctx::new().finalize());
    // md5("") = d41d8cd98f00b204e9800998ecf8427e
    assert_eq!(d[0], 0xd4);
    assert_eq!(d[1], 0x1d);

    let mut d2 = [0u8; SHA256_HASH_SIZE];
    sha256_hash(b"", &mut d2);
    // sha256("") = e3b0c44298fc1c149afbf4c8996fb924...
    assert_eq!(d2[0], 0xe3);
    assert_eq!(d2[1], 0xb0);

    let mut d3 = [0u8; SHA512_HASH_SIZE];
    sha512_hash(b"", &mut d3);
    // sha512("") = cf83e1357eefb8bdf1542850d66d8007...
    assert_eq!(d3[0], 0xcf);
    assert_eq!(d3[1], 0x83);
}

#[test]
fn r13_module_begin_end_get_data() {
    // cc:309-:314 begin take-then-fresh; cc:316-:325 end length-required;
    // cc:302-:307 get_data take.
    let mut m = HashModule::new(MD5_OPT, HashPsIdx::HpiMd5);

    // begin lands a fresh seat (cc:312-:313)
    assert!(HashModule::begin(&mut m, "md5", 0));
    let seat0 = m.get_data();
    assert!(seat0.is_some());
    let s = seat0.unwrap();
    assert_eq!(s.length, 0); // cc:58 the ctor default
    assert_eq!(s.offset, 0);
    assert_eq!(s.offset_var, extract::IPS_OPTIONS_NO_VAR as i32); // cc:59
    assert!(!s.relative);
    assert!(!s.negated);

    // end gates on length (cc:319) — length 0 → false
    assert!(HashModule::begin(&mut m, "md5", 0));
    assert!(!HashModule::end(&mut m, "md5")); // cc:319 `if ( !hmd->length )`

    // a length-carrying seat passes end (cc:324)
    assert!(HashModule::begin(&mut m, "md5", 0));
    let param_len = &HASH_S_PARAMS[1];
    let mut v = Value::from_u64(16);
    v.set_param(param_len);
    assert!(HashModule::set(&mut m, "md5", &mut v));
    assert!(HashModule::end(&mut m, "md5"));

    // get_data drains the seat (cc:304-:305)
    let drained = m.get_data();
    assert!(drained.is_some());
    assert_eq!(drained.unwrap().length, 16);
}

#[test]
fn r14_module_set_binds() {
    // cc:327-:342 — the ~hash/offset/relative/length binds.
    let mut m = HashModule::new(MD5_OPT, HashPsIdx::HpiMd5);
    assert!(HashModule::begin(&mut m, "md5", 0));

    // ~hash (cc:329) — the parse_byte_code leg: |"00ff"| → negate=false,
    // hash=[0x00,0xff]
    let param_hash = &HASH_S_PARAMS[0];
    let mut v = Value::from_str("\"|00ff|\"");
    v.set_param(param_hash);
    assert!(HashModule::set(&mut m, "md5", &mut v));

    // offset (cc:331) — the literal leg
    let param_off = &HASH_S_PARAMS[2];
    let mut v2 = Value::from_str("4");
    v2.set_param(param_off);
    assert!(HashModule::set(&mut m, "md5", &mut v2));

    // relative (cc:333)
    let param_rel = &HASH_S_PARAMS[3];
    let mut v3 = Value::from_str("");
    v3.set_param(param_rel);
    assert!(HashModule::set(&mut m, "md5", &mut v3));

    // length (cc:335)
    let param_len = &HASH_S_PARAMS[1];
    let mut v4 = Value::from_u64(16);
    v4.set_param(param_len);
    assert!(HashModule::set(&mut m, "md5", &mut v4));

    let s = m.get_data().unwrap();
    assert_eq!(s.hash, vec![0x00, 0xff]); // the parse_byte_code out leg
    assert!(!s.negated); // the parse_byte_code negate leg (no '!')
    assert_eq!(s.offset, 4); // the literal offset leg
    assert_eq!(s.offset_var, extract::IPS_OPTIONS_NO_VAR as i32); // cc:236
    assert!(s.relative); // cc:333
    assert_eq!(s.length, 16); // cc:335
}

#[test]
fn r15_parse_helpers() {
    // cc:222-:226 parse_hash + cc:229-:249 parse_offset.
    // parse_hash: the negated leg (!) + the hash bytes
    let mut hmd = HashMatchData::new();
    assert!(parse_hash(&mut hmd, b"!\"|00ff|\""));
    assert!(hmd.negated);
    assert_eq!(hmd.hash, vec![0x00, 0xff]);

    // parse_hash: a bad rule fails (the "Invalid hash" seat)
    let mut hmd2 = HashMatchData::new();
    assert!(!parse_hash(&mut hmd2, b"zz"));

    // parse_offset: the literal leg
    let mut hmd3 = HashMatchData::new();
    assert!(parse_offset(&mut hmd3, b"8"));
    assert_eq!(hmd3.offset, 8);
    assert_eq!(hmd3.offset_var, extract::IPS_OPTIONS_NO_VAR as i32);

    // parse_offset: the nullptr guard (the empty seat)
    let mut hmd4 = HashMatchData::new();
    assert!(!parse_offset(&mut hmd4, b""));

    // parse_offset: the var leg — a known var lands its index
    extract::clear_ips_options_vars();
    let vi = extract::add_var_name_to_list("hashoffset");
    let mut hmd5 = HashMatchData::new();
    assert!(parse_offset(&mut hmd5, b"hashoffset"));
    assert_eq!(hmd5.offset_var, vi as i32);

    // parse_offset: the var leg — an unknown var fails (the INVALID_VAR_ERR_STR seat)
    let mut hmd6 = HashMatchData::new();
    assert!(!parse_offset(&mut hmd6, b"nosuchvar"));
    extract::clear_ips_options_vars();
}

#[test]
fn r16_ground_unit_test_mirror() {
    // cc:506-:641 — the ground unit-test mirror, including the cc:569-:583
    // SECTION label swap (the "negated is different" section sets relative;
    // the "relative is different" section sets negated — the ground quirk).
    // The config legs are pinned both ways regardless of the labels.

    // the not-equal-as-IpsOptions leg (cc:518-:530): different names
    let a = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, seat("00", 1, 0), md5_hash, MD5_HASH_SIZE);
    let b = HashOption::new(SHA512_OPT, HashPsIdx::HpiSha512, seat("00", 1, 0), sha512_hash, SHA512_HASH_SIZE);
    assert!(!a.base().option_eq(b.base()));

    // the equal-as-HashOptions leg (cc:532-:540)
    let c = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, seat("00", 1, 0), md5_hash, MD5_HASH_SIZE);
    assert!(a.option_eq(&c));

    // the hash/length/offset/offset_var legs (cc:542-:567) — pinned in r06.

    // the cc:569-:575 "negated is different" SECTION (the ground sets
    // relative=true — the label swap quirk): the relative leg differs.
    let mut s_rel = seat("00", 1, 0);
    s_rel.relative = true;
    let d = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s_rel, md5_hash, MD5_HASH_SIZE);
    assert!(!a.option_eq(&d)); // relative differs (the ground's actual leg)

    // the cc:577-:583 "relative is different" SECTION (the ground sets
    // negated=true — the label swap quirk): the negated leg differs.
    let mut s_neg = seat("00", 1, 0);
    s_neg.negated = true;
    let e = HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, s_neg, md5_hash, MD5_HASH_SIZE);
    assert!(!a.option_eq(&e)); // negated differs (the ground's actual leg)

    // the match sections (cc:586-:625): offset_var=0 → 0; set_delta(1) → 0;
    // length=10 > data: negated → 0, not negated → -1 — pinned in r09/r10.

    // the eval leg (cc:627-:638): match error → NO_MATCH — pinned in r11.
}

#[test]
fn r17_export_table_and_module_usage() {
    // cc:490-:504 the three-name export table + the cc:294-:295 DETECT usage.
    let names = snort3::ips_options::ips_hash::hash_export_names();
    assert_eq!(names, [MD5_OPT, SHA256_OPT, SHA512_OPT]);
    assert_eq!(names.len(), 3);

    // the DETECT usage face (cc:294-:295)
    let m = HashModule::new(MD5_OPT, HashPsIdx::HpiMd5);
    assert_eq!(m.get_usage(), snort3::codecs::codec_module::C_USAGE_DETECT);

    // the profile seat (cc:289-:290) rides TRUE (the non-null pointer)
    assert!(m.get_profile());
}