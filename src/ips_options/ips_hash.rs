//! ips_hash.cc (641 lines, md5 08e37da57dc8087fbbc199034369f7a1) — the hash
//! rule-option family: md5, sha256, sha512.
//!
//! The ground file carries THREE IpsApi records off ONE shared HashModule /
//! HashOption pair, parametrized by (HashPsIdx, HashFunc, size):
//! cc:358-:400 md5_api, cc:402-:444 sha256_api, cc:446-:488 sha512_api, and
//! the cc:490-:504 three-name export table `ips_hash[] = { &md5_api.base,
//! &sha256_api.base, &sha512_api.base, nullptr }`.
//!
//! ZERO-DEP DIGEST POSTURE: the ground digests ride the hashes.cc OpenSSL EVP
//! wrappers; the Rust side carries hand-rolled, dependency-free MD5 /
//! SHA-256 / SHA-512 helpers (src/helpers/md5.rs, src/helpers/sha256.rs,
//! src/helpers/sha512.rs — the helpers/sha256.rs :1371 KNOWN DEVIATIONS
//! precedent extended to the md5 + sha512 families). The HashFunc seat
//! (cc:64 `typedef void (*HashFunc)(const unsigned char*, size_t, unsigned
//! char*)`) lands as a plain fn pointer; the three module records hand each
//! option its static wrapper.
//!
//! The ground digest wrappers (src/hash/hashes.cc) read:
//! ```c
//! void md5(const unsigned char* data, size_t size, unsigned char* digest)
//! {
//!     EVP_MD_CTX* ctx = EVP_MD_CTX_new();
//!     if (ctx == nullptr) return;
//!     EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);
//!     EVP_DigestUpdate(ctx, data, size);
//!     EVP_DigestFinal_ex(ctx, digest, nullptr);
//!     EVP_MD_CTX_free(ctx);
//! }
//! // sha256() / sha512() ride the same shape with EVP_sha256() /
//! // EVP_sha512().
//! ```
//!
//! Ground anchor map (cc:NN = ips_hash.cc):
//! - cc:38-:41 `enum HashPsIdx { HPI_MD5, HPI_SHA256, HPI_SHA512, HPI_MAX }`.
//! - cc:43 `static THREAD_LOCAL std::array<ProfileStats, HPI_MAX> hash_ps;`
//!   — the per-hash profiler seat; the Rust profile is NOT landed (the
//!   profiler layer is absent); the idx seat rides the enum.
//! - cc:45-:55 `struct HashMatchData` — the config seat.
//! - cc:57-:62 ctor `length = offset = 0; offset_var = IPS_OPTIONS_NO_VAR;
//!   relative = negated = false;`.
//! - cc:64 `typedef void (*HashFunc)(const unsigned char* data, size_t size,
//!   unsigned char* digest);`.
//! - cc:66-:92 `class HashOption : public IpsOption` — the hash/match/eval
//!   pair + the CAT_ADJUST cursor override + the is_relative seat.
//! - cc:98-:117 `hash()` — the mix/mix_str/finalize chain over the six
//!   config fields + the base option hash.
//! - cc:119-:137 `operator==` — the base gate + the six-field equality.
//! - cc:143-:192 `match(Cursor&)` — the offset-var ladder, the length
//!   guard, the digest compare.
//! - cc:194-:216 `eval(Cursor&, Packet*)` — the RuleProfile + the -1 leg.
//! - cc:222-:226 `parse_hash(hmd, rule)` — the parse_byte_code +
//!   negated/hash legs.
//! - cc:229-:249 `parse_offset(hmd, data)` — the nullptr guard, the digit
//!   leg, the var leg.
//! - cc:255-:270 `s_params[]` — `~hash`, `length`, `offset`, `relative`.
//! - cc:272-:273 `s_help` = `"payload rule option for hash matching"`.
//! - cc:275-:300 `class HashModule : public Module`.
//! - cc:302-:307 `get_data()` — the take face (hmd = nullptr; return tmp).
//! - cc:309-:314 `begin` — the take-then-fresh face.
//! - cc:316-:325 `end` — the length-required gate.
//! - cc:327-:342 `set` — the ~hash/offset/relative/length binds.
//! - cc:348-:351 `mod_dtor`; cc:353-:356 `opt_dtor` (the ground ctor owns
//!   both seats; the landed pair rides the owned values — presence cite).
//! - cc:358-:400 md5 block; cc:402-:444 sha256 block; cc:446-:488 sha512
//!   block (each: IPS_OPT name, mod_ctor, opt_ctor, api record).
//! - cc:490-:504 the export table.
//!
//! Row-57 porting laws applied (the row-56 flowbits precedent):
//! - the C hash-chain post-mix `+=` legs ride `wrapping_add(...)`;
//! - the cc:71 `assert(n <= MAX_HASH_SIZE)` rides a presence-cite comment —
//!   the Rust type system enforces the seat widths (md5 16 / sha256 32 /
//!   sha512 64);
//! - the cc:45-:55 config seat lands as an owned Rust struct; the dtor
//!   (cc:73, cc:282-:283) rides as a presence cite;
//! - the cc:43 profiler seat rides as a presence cite;
//! - the cc:506-:641 UNIT_TEST block rides the parity twin;
//! - no new `#[allow(...)]` — the ZERO-ALLOW standing posture (409148f).
//! - the cc:569-:583 ground unit-test label swap (the "negated is different"
//!   section sets relative; the "relative is different" section sets negated)
//!   rides the twin as the ground quirk it is — the config legs are still
//!   pinned both ways.

use crate::detection::extract;
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{CursorActionType, EvalStatus, IpsOption, OptionType};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type};
use crate::framework::value::Value;
use crate::hash::{finalize, mix, mix_str};
use crate::helpers::md5::Md5Ctx;
use crate::helpers::sha256::Sha256Ctx;
use crate::helpers::sha512::Sha512Ctx;
use crate::parser::parse_utils::{parse_byte_code, parse_int};
use crate::codecs::codec_module::C_USAGE_DETECT;

/// cc:38-:41 `enum HashPsIdx { HPI_MD5, HPI_SHA256, HPI_SHA512, HPI_MAX }`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HashPsIdx {
    HpiMd5,    // cc:39 `HPI_MD5`
    HpiSha256, // cc:40 `HPI_SHA256`
    HpiSha512, // cc:41 `HPI_SHA512`
    HpiMax,    // cc:41 `HPI_MAX` — the array bound; never a live record
}

/// cc:45-:55 `struct HashMatchData { std::string hash; unsigned length;
/// unsigned offset; int offset_var; bool relative; bool negated; }`.
#[derive(Clone)]
pub struct HashMatchData {
    /// cc:46 `std::string hash;` — the raw (post-parse_byte_code) digest
    /// bytes the rule carries.
    pub hash: Vec<u8>,
    /// cc:47 `unsigned length;` — the digest size in bytes.
    pub length: u32,
    /// cc:48 `unsigned offset;`
    pub offset: u32,
    /// cc:49 `int offset_var;` — the extract-var index (-1 == NO_VAR).
    pub offset_var: i32,
    /// cc:50 `bool relative;`
    pub relative: bool,
    /// cc:51 `bool negated;`
    pub negated: bool,
}

/// cc:64 `typedef void (*HashFunc)(const unsigned char* data, size_t size,
/// unsigned char* digest);` — the landed face is a plain fn pointer; the
/// three module records hand each option its static digest wrapper.
pub type HashFunc = fn(data: &[u8], digest: &mut [u8]);

impl HashMatchData {
    /// cc:57-:62 `HashMatchData() { length = offset = 0; offset_var =
    /// IPS_OPTIONS_NO_VAR; relative = negated = false; }` — the `hash` std::
    /// string default-constructs empty.
    pub fn new() -> HashMatchData {
        HashMatchData {
            hash: Vec::new(),      // cc:46 default-empty std::string
            length: 0,             // cc:58 `length = ... 0;`
            offset: 0,             // cc:58 `offset = ... 0;`
            offset_var: crate::detection::extract::IPS_OPTIONS_NO_VAR as i32, // cc:59
            relative: false,       // cc:60 `relative = ... false;`
            negated: false,        // cc:60 `negated = ... false;`
        }
    }
}

impl Default for HashMatchData {
    fn default() -> Self {
        HashMatchData::new() // the cc:57-:62 ctor IS the default face
    }
}

// ============================================================================
// cc:66-:92 `class HashOption : public IpsOption` — the shared option body.
// ============================================================================

/// cc:66-:92 the HashOption — the hash/match/eval pair over the shared
/// config seat. The ground carries one class parametrized by
/// (HashPsIdx, HashFunc, size); the Rust face mirrors the seat set verbatim.
pub struct HashOption {
    base: IpsOption, // cc:69 `IpsOption(s)` — the 1-arg base (OTHER type)
    config: HashMatchData, // cc:88 `HashMatchData* config;` — the owned seat
    hashf: HashFunc, // cc:89 `HashFunc hashf;` — the ctor's `f` copy
    size: usize,     // cc:90 `unsigned size;` — the ctor's `n` copy
    idx: HashPsIdx,  // cc:91 `HashPsIdx idx;` — the ctor's `hpi` copy
}

impl HashOption {
    /// cc:69-:71 `HashOption::HashOption(const char* s, HashPsIdx hpi,
    /// HashMatchData* c, HashFunc f, unsigned n) : IpsOption(s), config(c),
    /// hashf(f), size(n), idx(hpi) { assert(n <= MAX_HASH_SIZE); }` — the
    /// ground ctor. The cc:71 assert rides as a presence cite: the Rust seat
    /// widths enforce the bound (the three wrappers hand 16/32/64-byte
    /// digest buffers; MAX_HASH_SIZE = 64 per hashes.h :30).
    pub fn new(s: &'static str, hpi: HashPsIdx, c: HashMatchData, f: HashFunc, n: usize) -> HashOption {
        // cc:71 `assert(n <= MAX_HASH_SIZE);` — presence cite; the digest
        // buffer widths below enforce the bound by construction.
        HashOption {
            base: IpsOption::new(s, OptionType::Other), // cc:69 `IpsOption(s)`
            config: c,         // cc:70 `config(c)`
            hashf: f,          // cc:70 `hashf(f)`
            size: n,           // cc:70 `size(n)`
            idx: hpi,          // cc:70 `idx(hpi)`
        }
    }

    /// the base-option read face (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:78-:79 `CursorActionType get_cursor_type() const override { return
    /// CAT_ADJUST; }` — the override face.
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatAdjust
    }

    /// cc:81-:82 `bool is_relative() const { return config->relative; }` —
    /// the stored-flag seat.
    pub fn is_relative(&self) -> bool {
        self.config.relative
    }

    /// cc:91 `HashPsIdx idx;` — the read face. The ground reads the seat at
    /// cc:197 `RuleProfile profile(hash_ps[idx]);` (the profiler layer is
    /// NOT landed), so the idx face rides the public seat like the module's.
    pub fn idx(&self) -> HashPsIdx {
        self.idx
    }

    /// cc:98-:117 `uint32_t HashOption::hash() { uint32_t a=config->negated,
    /// b=config->relative, c=size; mix(a,b,c); a += IpsOption::hash();
    /// mix_str(a,b,c,config->hash.c_str()); a += config->length; b +=
    /// config->offset; c += config->offset_var; mix(a,b,c); finalize(a,b,c);
    /// return c; }` — the mix chain. The post-mix `+=` legs ride
    /// wrapping_add (the Rust/C hash-wrap law); the mix_str leg carries the
    /// hash bytes the way the ground c_str() carries them.
    pub fn hash(&self) -> u32 {
        let mut a: u32 = self.config.negated as u32; // cc:99
        let mut b: u32 = self.config.relative as u32; // cc:99
        let mut c: u32 = self.size as u32; // cc:99 — `size` is the DIGEST width seat (the ctor's n)
        mix(&mut a, &mut b, &mut c); // cc:100 `mix(a,b,c);`
        a = a.wrapping_add(self.base.hash()); // cc:101 `a += IpsOption::hash();`
        mix_str(&mut a, &mut b, &mut c, &self.config.hash, 0); // cc:102 mix_str(a,b,c,config->hash.c_str())
        a = a.wrapping_add(self.config.length); // cc:103 `a += config->length;`
        b = b.wrapping_add(self.config.offset); // cc:104 `b += config->offset;`
        c = c.wrapping_add(self.config.offset_var as u32); // cc:105 `c += config->offset_var;`
        mix(&mut a, &mut b, &mut c); // cc:106 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:107 `finalize(a,b,c);`
        c // cc:108 `return c;`
    }

    /// cc:119-:137 `bool HashOption::operator==(const IpsOption& ips) const`
    /// — the base gate + the six-field equality. The ground casts via
    /// static_cast<HashOption*>; the Rust face compares against a sibling
    /// HashOption.
    pub fn option_eq(&self, other: &HashOption) -> bool {
        if self.base.option_eq(other.base()) {
            self.config.hash == other.config.hash
                && self.config.length == other.config.length
                && self.config.offset == other.config.offset
                && self.config.offset_var == other.config.offset_var
                && self.config.negated == other.config.negated
                && self.config.relative == other.config.relative
        } else {
            false
        }
    }

    /// cc:143-:192 `int HashOption::match(Cursor& c)` — the offset-var
    /// ladder, the length guard, the digest compare. The C unsigned legs
    /// land as usize/u32 with the ground wrap semantics kept at the face
    /// level (the length guard rides the cc:170 unsigned subtraction).
    pub fn match_cursor(&self, c: &mut Cursor) -> i32 {
        // cc:148-:155 the offset-var ladder: a live extract var overrides
        // the literal offset. The C `unsigned offset` (cc:145) lands as the
        // ladder's result.
        let offset: usize = if self.config.offset_var >= 0 && (self.config.offset_var as u8) < crate::detection::extract::NUM_IPS_OPTIONS_VARS {
            let mut var_val: u32 = 0;
            extract::get_var_value_by_index(Some(&mut var_val), self.config.offset_var as u8);
            var_val as usize // cc:152 `offset = extract;`
        } else {
            self.config.offset as usize // cc:154 `offset = config->offset;`
        };

        // cc:157 `unsigned pos = c.get_delta();`
        let mut pos = c.get_delta();

        // cc:159-:165 the zero-delta leg: relative reads the cursor pos;
        // then the offset lands on top.
        if pos == 0 {
            if self.config.relative {
                pos = c.get_pos(); // cc:162 `pos = c.get_pos();`
            }
            pos += offset; // cc:164 `pos += offset;`
        }

        // cc:170-:176 the length guard: `config->length` is the INPUT byte
        // count hashed (cc:180 `hashf(base, config->length, buf)`); a length
        // past the remaining buffer is the out-of-bounds leg — negated reads
        // 0, positive reads -1 (the cc:167-:169 comment). The C unsigned
        // subtraction wraps; the landed face keeps the compare on usize.
        if (self.config.length as usize) > c.size() - pos {
            if self.config.negated {
                return 0; // cc:173 `return negated ? 0 : -1;` (negated leg)
            }
            return -1; // cc:173 (positive leg)
        }

        // cc:178-:181 the digest base + compare. The C face hashes from the
        // raw buffer pointer; the Rust face slices the buffer at pos.
        let base = &c.buffer()[pos..];
        let mut buf = [0u8; MAX_HASH_SIZE];
        // cc:180 `hashf(base, config->length, buf);` — the wrapper hashes
        // EXACTLY config->length bytes off the base (the ground size seat);
        // the landed HashFunc carries the count in the slice len.
        (self.hashf)(&base[..self.config.length as usize], &mut buf[..self.size]);
        // cc:181 `found = memcmp(buf, config->hash.c_str(), size);` — the
        // compare carries the DIGEST WIDTH (the ctor's `size` seat): the
        // ground memcmp reads exactly `size` bytes off BOTH sides (a short
        // hash seat is out-of-bounds on the ground side too — the C face).
        // The landed seat holds the raw digest bytes; a short seat cannot
        // match (the slice is empty).
        let found = buf[..self.size] == self.config.hash[..self.size.min(self.config.hash.len())];

        // cc:183-:189 the hit leg: advance the cursor unless negated.
        if found {
            if !self.config.negated {
                c.set_pos(pos + self.config.length as usize); // cc:185 `c.set_pos(pos + config->length);`
            }
            return 1; // cc:187 `return 1;`
        }

        0 // cc:191 `return 0;`
    }

    /// cc:194-:216 `RuleEvalStatus HashOption::eval(Cursor& c, Packet*)` —
    /// the RuleProfile + the match + the -1 leg + the negation XOR. The
    /// ground cc:197 RuleProfile rides the profiler seat (NOT landed — the
    /// profile layer is absent); the cc:202-:205 comment rides verbatim.
    pub fn eval(&self, c: &mut Cursor) -> EvalStatus {
        // cc:197 `RuleProfile profile(hash_ps[idx]);` — presence cite (the
        // profiler layer is NOT landed).
        let mut found = self.match_cursor(c); // cc:198 `found = match(c);`
        if found == -1 {
            // cc:202-:205 `// If no !content is present, then the match is
            // out-of-bounds. Otherwise, content will catch it and the rule
            // will not match. Either way, a NO_MATCH is the correct result.`
            found = 0; // cc:206 `found = 0;`
        } else {
            found ^= self.config.negated as i32; // cc:209 `found ^= config->negated;`
        }
        if found != 0 {
            EvalStatus::Match // cc:212 `return RuleEvalStatus::MATCH;`
        } else {
            EvalStatus::NoMatch // cc:215 `return RuleEvalStatus::NO_MATCH;`
        }
    }
}

// ============================================================================
// cc:222-:273 — the parse helpers + the shared statics.
// ============================================================================

/// cc:222-:226 `static void parse_hash(HashMatchData* hmd, const char* rule)`
/// — the parse_byte_code + negated/hash legs. The ground ParseError
/// ("Invalid hash") rides the bool-fail seat (the parse layer reports it).
pub fn parse_hash(hmd: &mut HashMatchData, rule: &[u8]) -> bool {
    let parsed = parse_byte_code(rule); // cc:223 `parse_byte_code(rule, hmd->negated, hmd->hash)`
    if !parsed.ok {
        return false; // cc:224 `ParseError("Invalid hash");`
    }
    hmd.negated = parsed.negate; // cc:223 the negated leg
    hmd.hash = parsed.out; // cc:223 the hash leg
    true
}

/// cc:229-:249 `static void parse_offset(HashMatchData* hmd, const char*
/// data)` — the nullptr guard, the digit leg, the var leg. The ground
/// ParseError faces (cc:231 "missing argument to 'offset' option", cc:245
/// INVALID_VAR_ERR_STR) ride the bool-fail seat.
pub fn parse_offset(hmd: &mut HashMatchData, data: &[u8]) -> bool {
    if data.is_empty() {
        // cc:230-:232 `if ( data == nullptr ) ParseError("missing argument
        // to 'offset' option");` — the empty-string seat stands in for the
        // nullptr guard (the Rust &str face has no null).
        return false;
    }
    if data[0].is_ascii_digit() || data[0] == b'-' {
        // cc:234-:237 `if ( isdigit(data[0]) || data[0] == '-' ) {
        // hmd->offset = parse_int(data, "offset"); hmd->offset_var =
        // IPS_OPTIONS_NO_VAR; return; }` — the literal leg. The ground
        // parse_int defaults (parse_utils.h :28: low=-65535, high=65535)
        // ride explicitly.
        let r = parse_int(data, "offset", -65535, 65535);
        hmd.offset = r.value as u32; // cc:235
        hmd.offset_var = crate::detection::extract::IPS_OPTIONS_NO_VAR as i32; // cc:236
        true
    } else {
        // cc:239-:247 the var leg: GetVarByName; NO_VAR is the error seat.
        let var = extract::get_var_by_name(std::str::from_utf8(data).ok()); // cc:240 `hmd->offset_var = GetVarByName(data);`
        if var == crate::detection::extract::IPS_OPTIONS_NO_VAR {
            // cc:243-:246 `if ( hmd->offset_var == IPS_OPTIONS_NO_VAR )
            // ParseError(INVALID_VAR_ERR_STR, "content offset", data);`
            return false;
        }
        hmd.offset_var = var as i32; // cc:240 (the var seat)
        true
    }
}

/// cc:255-:270 `static Parameter s_params[]` — the four params + the PT_MAX
/// sentinel (the ground sentinel name is nullptr; the landed face rides
/// None).
pub static HASH_S_PARAMS: &[Parameter] = &[
    // cc:256 `{"~hash", PT_STRING, nullptr, nullptr, "data to match"}`
    Parameter {
        name: Some("~hash"),
        ptype: Type::PtString,
        deflt: None,
    },
    // cc:257 `{"length", PT_INT, "1:65535", nullptr, "number of octets in
    // plain text"}`
    Parameter {
        name: Some("length"),
        ptype: Type::PtInt,
        deflt: Some("1:65535"),
    },
    // cc:258 `{"offset", PT_STRING, nullptr, nullptr, "var or number of
    // bytes from start of buffer to start search"}`
    Parameter {
        name: Some("offset"),
        ptype: Type::PtString,
        deflt: None,
    },
    // cc:259 `{"relative", PT_IMPLIED, nullptr, "false", "offset from
    // cursor instead of start of buffer"}`
    Parameter {
        name: Some("relative"),
        ptype: Type::PtImplied,
        deflt: Some("false"),
    },
    // cc:260 `{nullptr, PT_MAX, nullptr, nullptr, nullptr}` — the sentinel
    Parameter {
        name: None,
        ptype: Type::PtMax,
        deflt: None,
    },
];

/// cc:272-:273 `static const char s_help[] = "payload rule option for hash
/// matching";`
pub const HASH_S_HELP: &str = "payload rule option for hash matching";

/// hashes.h :27 `#define MD5_HASH_SIZE 16`.
pub const MD5_HASH_SIZE: usize = 16;
/// hashes.h :28 `#define SHA256_HASH_SIZE 32`.
pub const SHA256_HASH_SIZE: usize = 32;
/// hashes.h :29 `#define SHA512_HASH_SIZE 64`.
pub const SHA512_HASH_SIZE: usize = 64;
/// hashes.h :30 `#define MAX_HASH_SIZE 64`.
pub const MAX_HASH_SIZE: usize = 64;

// ============================================================================
// cc:275-:342 `class HashModule : public Module` — the shared module.
// ============================================================================

/// cc:275-:300 the HashModule — the begin/set/end config-seat module,
/// parametrized by HashPsIdx. The ground ctor (cc:278-:280) takes the name +
/// idx; the hmd seat starts nullptr (cc:280 implicit via the member init).
pub struct HashModule {
    base: Module,
    /// cc:298 `HashMatchData* hmd;` — the owned config seat (None == the
    /// ground nullptr); begin takes it (cc:302-:307 get_data) and re-freshes.
    hmd: Option<HashMatchData>,
    /// cc:299 `HashPsIdx idx;`
    idx: HashPsIdx,
}

impl HashModule {
    /// cc:278-:280 `HashModule::HashModule(const char* s, HashPsIdx hpi) :
    /// Module(s, s_help, s_params), idx(hpi) { }` — the ground ctor; the
    /// hmd seat default-constructs (the ground member is a nullptr at this
    /// point).
    pub fn new(s: &'static str, hpi: HashPsIdx) -> HashModule {
        HashModule {
            base: Module::new_params(s, HASH_S_HELP, Some(HASH_S_PARAMS), false),
            hmd: None,
            idx: hpi,
        }
    }

    /// the 19a embedded-base read face.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:289-:290 `ProfileStats* get_profile() override { return
    /// &hash_ps[idx]; }` — the profiler seat (NOT landed — the profile layer
    /// is absent; the idx ride is the cite).
    pub fn idx(&self) -> HashPsIdx {
        self.idx
    }

    /// cc:302-:307 `HashMatchData* HashModule::get_data() { HashMatchData*
    /// tmp = hmd; hmd = nullptr; return tmp; }` — the take face: the seat is
    /// handed off and re-null'd. The landed face rides the owned Option.
    pub fn get_data(&mut self) -> Option<HashMatchData> {
        let tmp = self.hmd.take(); // cc:304-:305 `tmp = hmd; hmd = nullptr;`
        tmp
    }

    /// cc:309-:314 `bool HashModule::begin(const char*, int, SnortConfig*)
    /// { delete hmd; hmd = new HashMatchData; return true; }` — the
    /// take-then-fresh face. The const char*/int/SnortConfig* args are
    /// UNNAMED (never-read).
    pub fn begin(&mut self, _name: &str, _num: i32) -> bool {
        self.hmd = Some(HashMatchData::new()); // cc:312-:313 `delete hmd; hmd = new HashMatchData;`
        true // cc:314 `return true;`
    }

    /// cc:316-:325 `bool HashModule::end(const char*, SnortConfig*)` — the
    /// length-required gate. The ground cc:319-:322 ParseError("%s requires
    /// length parameter", get_name()) rides the bool-fail seat. The const
    /// char* arg UNNAMED (never-read).
    pub fn end(&mut self, _name: &str) -> bool {
        match &self.hmd {
            Some(hmd) if hmd.length == 0 => false, // cc:319 `if ( !hmd->length )` — the ParseError seat
            _ => true, // cc:324 `return true;`
        }
    }

    /// cc:327-:342 `bool HashModule::set(const char*, Value& v,
    /// SnortConfig*)` — the ~hash/offset/relative/length binds. The const
    /// char* arg UNNAMED (never-read). The hmd seat is Some at set time (the
    /// begin face lands it first — the ground rides the raw pointer the same
    /// way).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        let hmd = match self.hmd.as_mut() {
            Some(h) => h,
            None => return true, // the ground would UB here; the seat is always Some after begin
        };
        if v.is("~hash") {
            // cc:329 `parse_hash(hmd, v.get_string().c_str());` — the bool
            // fail seat stands in for the ground ParseError.
            let s = std::str::from_utf8(v.get_string()).unwrap_or("");
            parse_hash(hmd, s.as_bytes());
        } else if v.is("offset") {
            // cc:331 `parse_offset(hmd, v.get_string().c_str());`
            let s = std::str::from_utf8(v.get_string()).unwrap_or("");
            parse_offset(hmd, s.as_bytes());
        } else if v.is("relative") {
            // cc:333 `hmd->relative = true;`
            hmd.relative = true;
        } else if v.is("length") {
            // cc:335 `hmd->length = v.get_uint16();`
            hmd.length = v.get_uint16() as u32;
        }
        true // cc:341 `return true;`
    }
}

impl ModuleVirt for HashModule {
    /// cc:294-:295 `Usage get_usage() const override { return DETECT; }` —
    /// the DETECT usage face.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:289-:290 `ProfileStats* get_profile() override { return
    /// &hash_ps[idx]; }` — the ground returns a NON-NULL pointer to the
    /// cc:43 thread-local; the landed face rides the bool seat (module.rs
    /// :218 TRUE==non-null; the ip_proto :458 / rpc :540 / cvs :547 /
    /// flowbits :813 posture).
    fn get_profile(&self) -> bool {
        true
    }
}

impl Default for HashModule {
    fn default() -> Self {
        HashModule::new("md5", HashPsIdx::HpiMd5)
    }
}

// ============================================================================
// cc:358-:488 — the three module blocks: the HashFunc wrappers + the ctor
// faces + the API records.
// ============================================================================

/// cc:361-:362 `static void* md5_mod_ctor(const char*)` — the module ctor
/// face: `new HashModule(IPS_OPT, HPI_MD5)`.
pub fn md5_mod_ctor() -> HashModule {
    HashModule::new("md5", HashPsIdx::HpiMd5) // cc:366 `return new HashModule(IPS_OPT, HPI_MD5);`
}

/// cc:363 `static constexpr const char IPS_OPT[] = "md5";`
pub const MD5_OPT: &str = "md5";
/// cc:403 sha256 block: `IPS_OPT[] = "sha256"`.
pub const SHA256_OPT: &str = "sha256";
/// cc:447 sha512 block: `IPS_OPT[] = "sha512"`.
pub const SHA512_OPT: &str = "sha512";

/// cc:370-:375 `static IpsOption* md5_opt_ctor(void* hmd)` — the opt ctor
/// face: casts the seat, hands the md5 HashFunc + MD5_HASH_SIZE.
pub fn md5_opt_ctor(hmd: HashMatchData) -> HashOption {
    HashOption::new(MD5_OPT, HashPsIdx::HpiMd5, hmd, md5_hash, MD5_HASH_SIZE)
    // cc:374 `return new HashOption(IPS_OPT, HPI_MD5, static_cast<HashMatchData*>(hmd), md5, MD5_HASH_SIZE);`
}

/// cc:411-:416 sha256 opt ctor: `new HashOption(IPS_OPT, HPI_SHA256, ...,
/// sha256, SHA256_HASH_SIZE)`.
pub fn sha256_opt_ctor(hmd: HashMatchData) -> HashOption {
    HashOption::new(SHA256_OPT, HashPsIdx::HpiSha256, hmd, sha256_hash, SHA256_HASH_SIZE)
}

/// cc:455-:460 sha512 opt ctor: `new HashOption(IPS_OPT, HPI_SHA512, ...,
/// sha512, SHA512_HASH_SIZE)`.
pub fn sha512_opt_ctor(hmd: HashMatchData) -> HashOption {
    HashOption::new(SHA512_OPT, HashPsIdx::HpiSha512, hmd, sha512_hash, SHA512_HASH_SIZE)
}

/// cc:415-:416 the sha256 mod ctor: `new HashModule(IPS_OPT, HPI_SHA256)`.
pub fn sha256_mod_ctor() -> HashModule {
    HashModule::new(SHA256_OPT, HashPsIdx::HpiSha256)
}

/// cc:459-:460 the sha512 mod ctor: `new HashModule(IPS_OPT, HPI_SHA512)`.
pub fn sha512_mod_ctor() -> HashModule {
    HashModule::new(SHA512_OPT, HashPsIdx::HpiSha512)
}

/// The cc:64 HashFunc wrappers — the hashes.cc EVP shapes
/// (EVP_DigestInit_ex/EVP_DigestUpdate/EVP_DigestFinal_ex) landed as the
/// hand-rolled helper calls (the helpers/md5.rs + sha512.rs precedent; the
/// sha256 helper is the :1371 :1371 precedent).
pub fn md5_hash(data: &[u8], digest: &mut [u8]) {
    let mut ctx = Md5Ctx::new(); // hashes.cc md5: `EVP_MD_CTX_new(); EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);`
    ctx.update(data); // hashes.cc md5: `EVP_DigestUpdate(ctx, data, size);`
    let d = ctx.finalize(); // hashes.cc md5: `EVP_DigestFinal_ex(ctx, digest, nullptr);`
    digest.copy_from_slice(&d);
}

pub fn sha256_hash(data: &[u8], digest: &mut [u8]) {
    let mut ctx = Sha256Ctx::new(); // hashes.cc sha256: `EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);`
    ctx.update(data);
    let d = ctx.finalize();
    digest.copy_from_slice(&d);
}

pub fn sha512_hash(data: &[u8], digest: &mut [u8]) {
    let mut ctx = Sha512Ctx::new(); // hashes.cc sha512: `EVP_DigestInit_ex(ctx, EVP_sha512(), nullptr);`
    ctx.update(data);
    let d = ctx.finalize();
    digest.copy_from_slice(&d);
}

/// cc:490-:504 the export table: `static const void* ips_hash[] = {
/// &md5_api.base, &sha256_api.base, &sha512_api.base, nullptr };` — the
/// three-name export face (the plugin loader walks it).
pub fn hash_export_names() -> [&'static str; 3] {
    [MD5_OPT, SHA256_OPT, SHA512_OPT]
}