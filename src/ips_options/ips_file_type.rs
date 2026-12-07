//! Port of snort3 src/ips_options/ips_file_type.cc (283 L, md5
//! f813566a2ca7b8b77ecc150fe09886df) — the FORTY-THIRD body of the
//! ips_options fleet campaign. file_type is the FILE-TYPE detection body: its
//! config seat is a `FileTypeBitSet` (file_api.h:119 `typedef std::bitset<
//! FILE_ID_MAX>`, FILE_ID_MAX=1024 file_api.h:118) and its hash rides
//! `mix_str(types.to_string().c_str())` (cc:66) — THE ONLY landed body whose
//! hash mixes the STRING form of a BITSET seat. THE ONLY landed body overriding
//! `get_pdu_section` (cc:50-:51 returns `section_to_flag(PS_BODY)` — rows
//! 19a-42 rode the base PS_NONE default). THE ONLY landed body whose set()
//! rides the `parse_type_and_version` TYPENAME,VER1,VER2 comma cascade
//! (cc:183-:223) feeding `get_magic_rule_ids_from_type`. THE ONLY landed body
//! whose eval walks the file-flow context ladder (cc:83-:101) — the
//! FileFlows/FileContext walk is NOT landed in a detectable form (rides as the
//! presence seat; the bit-test seat cc:98-:99 stays a cite). Option class
//! FileTypeOption (cc:40), module class FileTypeModule (cc:119). No ground
//! header artifact (ips_file_type.h does NOT exist).
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::file_api::file_identifier::FILE_ID_MAX;
use crate::file_api::file_lib::FileConfigLite;
use crate::framework::codec::PLUGIN_SO_RELOAD;
use crate::framework::cursor::Cursor;
use crate::framework::ips_option::{
    IpsApiRecord, IpsApiTable, IpsOption, OptionType, PT_IPS_OPTION, RuleOptType, EvalStatus,
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::pdu_section::{section_to_flag, PduSection, SectionFlags};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix_str};
use crate::utils::bits::FixedBitSet;

// ============================================================================
// cc:36 `#define s_name "file_type"`
// ============================================================================

/// cc:36 `#define s_name "file_type"`.
pub const FILE_TYPE_S_NAME: &str = "file_type";

// ============================================================================
// cc:116-:117 `#define s_help "rule option to check file type"`
// ============================================================================

/// cc:116-:117 `#define s_help "rule option to check file type"`.
pub const FILE_TYPE_S_HELP: &str = "rule option to check file type";

// ============================================================================
// cc:108-:114 `static const Parameter s_params[]` — the bare "~" PT_STRING row
// (cc:110-:111) + the PT_MAX sentinel (cc:113).
// ============================================================================

pub static FILE_TYPE_S_PARAMS: [Parameter; 2] = [
    // cc:110-:111 `{ "~", Parameter::PT_STRING, nullptr, nullptr,
    //        "list of file type IDs to match" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:113 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ============================================================================
// The FileTypeBitSet seat: file_api.h:119 `typedef std::bitset<FILE_ID_MAX>
// FileTypeBitSet` with FILE_ID_MAX=1024 (file_api.h:118). The config seat rides
// the landed FixedBitSet<1024> (utils/bits.rs) — the std::bitset<1024> subset —
// which carries reset/test/size/set. NOTE the landed face has NO built-in
// to_string / operator== / operator|=: the hash's `types.to_string()` rides the
// MSB-first render below (twin pins it); the cc:76 `types ==` rides the derived
// PartialEq; the cc:201/:210/:219 `types |= ids_set` rides the per-bit set loop.
// ============================================================================

/// The FileTypeBitSet config seat (file_api.h:119 std::bitset<FILE_ID_MAX>,
/// FILE_ID_MAX=1024 file_api.h:118). Rides the landed FixedBitSet<1024>
/// (utils/bits.rs).
pub type FileTypeBitSet = FixedBitSet<FILE_ID_MAX>;

// ============================================================================
// cc:40-:54 `class FileTypeOption : public IpsOption` — the file-type option.
// The ground overrides hash (cc:63) + operator== (cc:71) + eval (cc:79) +
// get_pdu_section (cc:50-:51). NOTE the cc:53 member is PUBLIC (`FileTypeBitSet
// types;` under the public: block cc:42).
// ============================================================================

#[derive(Clone)]
pub struct FileTypeOption {
    base: IpsOption,          // cc:60 `IpsOption(s_name)`
    pub types: FileTypeBitSet, // cc:53 `FileTypeBitSet types;` — cc:60 `types(t)`
}

impl FileTypeOption {
    /// cc:60-:61 `FileTypeOption::FileTypeOption(const FileTypeBitSet& t) :
    /// IpsOption(s_name), types(t) { }` — the 1-arg base uses the
    /// RULE_OPTION_TYPE_OTHER default (ips_option.h :158). The bitset rides the
    /// cc:60 copy.
    pub fn new(t: FileTypeBitSet) -> FileTypeOption {
        FileTypeOption {
            base: IpsOption::new(FILE_TYPE_S_NAME, OptionType::Other),
            types: t, // cc:60 `types(t)`
        }
    }

    /// the base-option seat (the 19q-25 base() posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:53 the public bitset seat read face.
    pub fn get_types(&self) -> &FileTypeBitSet {
        &self.types
    }

    /// cc:63-:69 `uint32_t FileTypeOption::hash() const { uint32_t a =
    /// IpsOption::hash(), b = 0, c = 0; mix_str(a, b, c, types.to_string().c_str());
    /// finalize(a, b, c); return c; }` — the ground mixes the STRING form of the
    /// bitset seat via mix_str. NOTE the SEAT SHAPE — `a = IpsOption::hash(),
    /// b = 0, c = 0` (cc:65) then `mix_str(a,b,c,types.to_string().c_str())`
    /// (cc:66). The bitset string form rides the MSB-first render below
    /// (std::bitset<N>::to_string renders index N-1 first; the landed
    /// FixedBitSet<1024> render is the twin's pin).
    pub fn hash(&self) -> u32 {
        let mut a = self.base.hash(); // cc:65 `a = IpsOption::hash()`
        let mut b = 0u32;             // cc:65 `b = 0`
        let mut c = 0u32;             // cc:65 `c = 0`
        let s = self.types_to_string();
        // cc:66 `mix_str(a, b, c, types.to_string().c_str());` — the landed
        // mix_str rides (s, n) (hash_key_operations.rs :182); n=0 == s.len().
        mix_str(&mut a, &mut b, &mut c, s.as_bytes(), 0);
        finalize(&mut a, &mut b, &mut c); // cc:67 `finalize(a,b,c);`
        c                                 // cc:68 `return c;`
    }

    /// the bitset string seat (cc:66 `types.to_string()`): the landed
    /// FixedBitSet render, MSB-first (std::bitset<N>::to_string renders index
    /// N-1 first — the twin pins the render).
    pub fn types_to_string(&self) -> String {
        let mut s = String::with_capacity(self.types.size());
        for i in (0..self.types.size()).rev() {
            s.push(if self.types.test(i) { '1' } else { '0' });
        }
        s
    }

    /// cc:71-:77 `bool FileTypeOption::operator==(const IpsOption& ips) const
    /// { if ( !IpsOption::operator==(ips) ) return false; return types ==
    /// (static_cast<const FileTypeOption&>(ips)).types; }` — the ground
    /// requires the IpsOption base name equality AND the bitset equality. NOTE
    /// the DIRECT-RETURN shape (cc:76) — NOT the separate-if + compound condition
    /// of the ipopts/ber_data/so bodies.
    pub fn option_eq(&self, other: &IpsOption, other_types: &FileTypeBitSet) -> bool {
        if !self.base.option_eq(other) {
            // cc:73-:74 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        self.types == *other_types // cc:76 `return types == (...).types;`
    }

    /// cc:50-:51 `section_flags get_pdu_section(bool) const override { return
    /// section_to_flag(PS_BODY); }` — THE ONLY landed body overriding
    /// get_pdu_section. The ground ignores the bool arg; the landed face rides
    /// the landed PduSection::PsBody -> section_to_flag face (pdu_section.rs
    /// :12/:23).
    pub fn get_pdu_section(&self, _to_server: bool) -> SectionFlags {
        section_to_flag(PduSection::PsBody) // cc:51 `return section_to_flag(PS_BODY);`
    }

    /// cc:79-:102 `IpsOption::EvalStatus FileTypeOption::eval(Cursor&, Packet*
    /// pkt)` — the file-type eval. The Cursor& arg is UNNAMED (never-read); the
    /// Packet* rides the landed Packet face. cc:81 `RuleProfile profile(...)` —
    /// profiler seat NOT landed (no RuleProfile Rust type; cc:38 thread-local
    /// has no owner), rides as a no-op cite. The cc:83-:101 file-flow walk
    /// (`pkt->flow` null gate cc:83-:84; `FileFlows::get_file_flows` cc:86-:89
    /// null gate; `get_current_file_context` cc:91-:94 null gate;
    /// `file->get_file_type()` cc:96; the `current_type < types.size() and
    /// types[current_type]` bit test cc:98-:99) is NOT landed in a detectable
    /// form — the FileFlows/FileContext ladder requires the FileEnvLite/
    /// FileCounts environment (file_flows.rs :388/:1471) which the detectable
    /// eval face does not carry. The eval rides the presence seat (the verdict
    /// is the caller's): the non-null file-flow path defaults NO_MATCH (cc:101).
    pub fn eval(&self, _c: &mut Cursor, _pkt: Option<u32>) -> EvalStatus {
        // cc:83-:101 the file-flow walk is NOT landed (the FileFlows/
        // FileContext ladder needs the FileEnvLite/FileCounts env, which the
        // detectable eval face does not carry). The bit-test seat (cc:98
        // `current_type < types.size() and types[current_type]`) is the
        // presence cite; the verdict rides the caller. The null-file default
        // is NO_MATCH (cc:101).
        EvalStatus::NoMatch // cc:101 the un-landed file-flow default NO_MATCH
    }
}

// ============================================================================
// cc:108-:114 s_params (above) + cc:119-:138 `class FileTypeModule : public
// Module` — the embedded-base face (the 19a posture). The cc:134 member is the
// set() write seat (default = empty bitset).
// ============================================================================

pub struct FileTypeModule {
    base: Module,
    /// cc:134 `FileTypeBitSet types;` — the set() write seat (default empty).
    pub types: FileTypeBitSet,
}

impl FileTypeModule {
    /// cc:122 `FileTypeModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground no-arg module ctor. The cc:134 member rides its default (empty
    /// bitset).
    pub fn new() -> FileTypeModule {
        FileTypeModule {
            base: Module::new_params(
                FILE_TYPE_S_NAME,
                FILE_TYPE_S_HELP,
                Some(&FILE_TYPE_S_PARAMS),
                false,
            ),
            types: FileTypeBitSet::default(), // cc:134 default-empty bitset
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:134 the set() write seat read face.
    pub fn get_types(&self) -> &FileTypeBitSet {
        &self.types
    }

    /// cc:134 the set() write seat MUTABLE face (the twin's begin/set pins).
    pub fn get_types_mut(&mut self) -> &mut FileTypeBitSet {
        &mut self.types
    }

    /// cc:140-:145 `bool FileTypeModule::begin(const char*, int, SnortConfig*)
    /// { types.reset(); return true; }` — the ground RESETS the bitset on each
    /// rule begin. The landed face rides the FixedBitSet::reset (utils/bits.rs).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.types.reset(); // cc:142 `types.reset();`
        true                // cc:144 `return true;`
    }

    /// cc:147-:168 `bool FileTypeModule::set(const char*, Value& v, SnortConfig*
    /// sc)` — the SINGLE-param write riding the token loop (cc:150
    /// `v.set_first_token()`; cc:153 `while ( v.get_next_token(tok) )`; the
    /// quote-strip cc:155-:162; the empty-token skip cc:158-:159; the
    /// `parse_type_and_version` call cc:164-:165). NOTE the cc:149
    /// `assert(v.is("~"))` — the ground ASSERTS the param name; the landed face
    /// rides the param seat as a presence cite (the un-assert posture). The
    /// token loop rides the LANDED Value token faces (value.rs :587
    /// set_first_token / :590 get_next_token — the verbatim token-stream subset).
    pub fn set(&mut self, _name: &str, v: &mut Value, sc: &FileConfigLite) -> bool {
        // cc:149 `assert(v.is("~"));` — the assert face is a presence cite
        // (the un-assert posture; the param name rides the param seat).
        v.set_first_token(); // cc:150 `v.set_first_token();`
        let mut tok = String::new();
        while v.get_next_token(&mut tok) {
            // cc:153 `while ( v.get_next_token(tok) )`
            if tok.starts_with('"') {
                tok.remove(0); // cc:155-:156 `if ( tok[0] == '"' ) tok.erase(0, 1);`
            }
            if tok.is_empty() {
                continue; // cc:158-:159 `if (tok.length() == 0) continue;`
            }
            if tok.ends_with('"') {
                tok.pop(); // cc:161-:162 `if ( tok[tok.length()-1] == '"' ) tok.erase(...);`
            }
            if !self.parse_type_and_version(&mut tok, sc) {
                // cc:164-:165 `if (!parse_type_and_version(tok, sc)) return false;`
                return false;
            }
        }
        true // cc:167 `return true;`
    }

    /// cc:183-:223 `bool FileTypeModule::parse_type_and_version(std::string&
    /// token, SnortConfig* sc)` — the comma cascade. cc:185 istringstream over
    /// the token; cc:190-:191 `getline(stream, type_name, ',')` (the type name,
    /// FIRST comma-separated field); cc:193-:203 the no-version arm (getline
    /// version fails -> `get_magic_rule_ids_from_type(type_name, "", ids_set,
    /// sc)` cc:196 + the `ids_set.none()` gate cc:198-:199 + `types |= ids_set`
    /// cc:201); cc:205-:210 the single-version arm; cc:212-:220 the multi-version
    /// loop (`while getline(stream, version, ',')`). The ground `ids_set` is a
    /// `FileTypeBitSet` (file_type.cc:188); the landed
    /// get_magic_rule_ids_from_type face takes `&mut [u64; FILE_ID_MAX / 64]`
    /// (file_lib.rs :904-:909) — the ids_set rides that probed word form, then
    /// the set bits are OR-ed into the bitset seat.
    pub fn parse_type_and_version(&mut self, token: &mut str, sc: &FileConfigLite) -> bool {
        let mut fields = token.split(',');
        let type_name = match fields.next() {
            // cc:190-:191 `if (!std::getline(stream, type_name, ',')) return false;`
            Some(t) => t.to_string(),
            None => return false,
        };
        match fields.next() {
            // cc:193-:203 the no-version arm: getline(version, ',') FAILS ->
            // match all versions of this type.
            None => {
                let mut ids = [0u64; FILE_ID_MAX / 64];
                // cc:196 `get_magic_rule_ids_from_type(type_name, "", ids_set, sc);`
                sc.get_magic_rule_ids_from_type(&type_name, "", &mut ids);
                if ids.iter().all(|&w| w == 0) {
                    // cc:198-:199 `if (ids_set.none()) return false;`
                    return false;
                }
                self.or_ids_into_types(&ids); // cc:201 `types |= ids_set;`
                true                          // cc:202 `return true;`
            }
            Some(version) => {
                // cc:205-:210 the single-version arm.
                let mut ids = [0u64; FILE_ID_MAX / 64];
                // cc:205 `get_magic_rule_ids_from_type(type_name, version, ids_set, sc);`
                sc.get_magic_rule_ids_from_type(&type_name, version, &mut ids);
                if ids.iter().all(|&w| w == 0) {
                    // cc:207-:208 `if (ids_set.none()) return false;`
                    return false;
                }
                self.or_ids_into_types(&ids); // cc:210 `types |= ids_set;`
                // cc:212-:220 the multi-version loop.
                for version in fields {
                    let mut ids2 = [0u64; FILE_ID_MAX / 64];
                    // cc:214 `get_magic_rule_ids_from_type(type_name, version, ids_set, sc);`
                    sc.get_magic_rule_ids_from_type(&type_name, version, &mut ids2);
                    if ids2.iter().all(|&w| w == 0) {
                        // cc:216-:217 `if (ids_set.none()) return false;`
                        return false;
                    }
                    self.or_ids_into_types(&ids2); // cc:219 `types |= ids_set;`
                }
                true // cc:222 `return true;`
            }
        }
    }

    /// the `types |= ids_set` write (cc:201/:210/:219): OR the magic-id words
    /// into the bitset seat. The landed face rides the FixedBitSet::set per
    /// set bit (the std::bitset operator|= shape; the landed face has no
    /// built-in operator|). The bit index rides the std::bitset LSB-first
    /// layout within each 64-bit word (the get_magic_rule_ids_from_type fill
    /// is the landed `[u64;16]` face; the twin pins the shape).
    fn or_ids_into_types(&mut self, ids: &[u64; FILE_ID_MAX / 64]) {
        for (w_idx, &word) in ids.iter().enumerate() {
            let base = w_idx * 64;
            for b in 0..64 {
                if (word >> b) & 1 != 0 {
                    self.types.set(base + b);
                }
            }
        }
    }
}

impl Default for FileTypeModule {
    fn default() -> Self {
        FileTypeModule::new()
    }
}

impl ModuleVirt for FileTypeModule {
    /// cc:130-:131 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:127-:128 `ProfileStats* get_profile() const override { return
    /// &fileTypePerfStats; }` — the ground returns a NON-NULL pointer to the
    /// cc:38 thread-local. ProfileStats has NO landed Rust owner (the profiler
    /// layer is data-free, 18a posture; the cc:38 thread-local is NEVER forked),
    /// so the pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
    /// as TRUE (the js_data :139 posture).
    fn get_profile(&self) -> bool {
        true
    }
    // cc:124-:125 `bool begin(...)` / `bool set(...)` override do NOT ride
    // the ModuleVirt trait face: the ground set() MUTATES the cc:134 member,
    // and the landed ModuleVirt::set is a &self face that CANNOT carry a
    // mutable write (sfdaq_module.rs :204 law; the cd_mpls.rs :266 precedent).
    // Both write seats ride the INHERENT faces above — the trait defaults are
    // never reached by the file_type write path.
}

// ============================================================================
// cc:229-:232 `static Module* mod_ctor()` — the no-arg module ctor.
// ============================================================================

/// cc:229-:232 `static Module* mod_ctor() { return new FileTypeModule; }`.
pub fn mod_ctor() -> FileTypeModule {
    FileTypeModule::new() // cc:231 `return new FileTypeModule;`
}

/// cc:234-:237 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: FileTypeModule) {}

/// cc:239-:243 `static IpsOption* file_type_ctor(Module* m, IpsInfo&)` — the
/// option ctor. The ground cc:241 `FileTypeModule* mod = ...;` then cc:242
/// `return new FileTypeOption(mod->types);` — the ctor copies the module's
/// bitset seat. The ground has NO null gate — the ctor ALWAYS produces an
/// option. The landed face mirrors this (no Option, no gate).
pub fn file_type_ctor(m: &FileTypeModule) -> FileTypeOption {
    FileTypeOption::new(m.types.clone()) // cc:242 `return new FileTypeOption(mod->types);`
}

/// cc:245-:248 `static void file_type_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn file_type_dtor(_opt: FileTypeOption) {}

// ============================================================================
// cc:250-:273 `static const IpsApi file_type_api` — the record over the 19p seam.
// ============================================================================

/// cc:250-:273 the file_type_api record — the FORTY-THIRD IpsApiRecord instance.
/// The cc:257 `PLUGIN_SO_RELOAD` seat (the 19q-42 row-39/40/42 posture). opt_type
/// DETECTION (cc:264), max_per_rule 0 + protos 0 (cc:265 `0, 0,` — NOTE the
/// row-42 ipopts was `-1, 0,`; file_type is `0, 0,`), dtor TRUE (cc:271).
pub static FILE_TYPE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                           // cc:253 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,                    // cc:254 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,                    // cc:255 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                                     // cc:256 `0,`
    features: PLUGIN_SO_RELOAD,                     // cc:257 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0,                                     // cc:258 `API_OPTIONS,` = 0 (codec.rs :433)
    name: FILE_TYPE_S_NAME,                         // cc:259 `s_name,` = "file_type"
    help: FILE_TYPE_S_HELP,                         // cc:260 `s_help,`
    mod_ctor: true,                                 // cc:261 `mod_ctor,`
    mod_dtor: true,                                 // cc:262 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:264 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0,                                // cc:265 `0,` — NOTE the row-42 ipopts was -1
    protos: 0,                                      // cc:265 `0,` — PROTO_BIT__NONE
    pinit: false,                                   // cc:266-:269 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                                     // cc:270 `file_type_ctor,`
    dtor: true,                                     // cc:271 `file_type_dtor,`
    verify: false,                                  // cc:272 `nullptr`
};

/// cc:275-:283 the `ips_file_type[]` export — the 19p IpsApiTable face (the slice
/// length carries the ground's single entry + nullptr).
pub const FILE_TYPE_API_TABLE: IpsApiTable = &[&FILE_TYPE_API];