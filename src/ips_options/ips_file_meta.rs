//! ips_options ips_file_meta — the ground ips_options/ips_file_meta.cc ported
//! row by row. The ground cc:21-:27 include band (the `#ifdef HAVE_CONFIG_H` /
//! config.h / `#endif` triple at cc:21-:23 and the file_flows.h / ips_option.h /
//! module.h includes at cc:25-:27) carries across as a deviation: the Rust tree
//! has no config.h and no SO build face, so the `#ifdef HAVE_CONFIG_H` block
//! does not ride (the 19q-21c posture). The `using namespace snort;` (cc:29) is
//! implicit — the Rust names resolve through the crate paths.

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IpsApiRecord, IpsApiTable, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

/// cc:37-:44 the FileMetaData struct — the file-meta data aggregate the
/// FileMetaModule carries. The ground shape is
/// ```text
/// struct FileMetaData            // cc:37
/// {
///     uint32_t file_id = 0;      // cc:39
///     std::string file_type;     // cc:40
///     std::string category;      // cc:41
///     std::string version;       // cc:42
///     std::vector<std::string> groups;  // cc:43
/// };
/// ```
/// The port carries it as a `pub` struct with the same five seats: file_id
/// stays u32 (cc:39 `uint32_t`), the three std::string seats ride String, and
/// groups rides `Vec<String>` (cc:43). The `= 0` default on file_id (cc:39)
/// rides `Default` (file_id: 0) — the ground C++ default-member-init posture.
/// The Default IS derivable (every seat's default matches the derive), so it
/// rides `#[derive(Default)]` (the clippy derivable_impls posture — the manual
/// impl would be flagged; the 21b FileDataOption derive precedent).
#[derive(Default)]
pub struct FileMetaData {
    pub file_id: u32,        // cc:39 `uint32_t file_id = 0;`
    pub file_type: String,   // cc:40 `std::string file_type;`
    pub category: String,    // cc:41 `std::string category;`
    pub version: String,     // cc:42 `std::string version;`
    pub groups: Vec<String>, // cc:43 `std::vector<std::string> groups;`
}

/// cc:50-:68 the s_params[] table — the file_meta rule-option parameter list.
/// The ground shape is
/// ```text
/// static const Parameter s_params[] =   // cc:50
/// {
///     { "type",     Parameter::PT_STRING, nullptr, nullptr, "file type to set" },        // cc:52-:53
///     { "id",       Parameter::PT_INT,    "1:1023", nullptr, "file type id" },           // cc:55-:56
///     { "category", Parameter::PT_STRING, nullptr, nullptr, "file type category" },      // cc:58-:59
///     { "group",    Parameter::PT_STRING, nullptr, nullptr,                              // cc:61-:62
///       "comma separated list of groups associated with file type" },
///     { "version",  Parameter::PT_STRING, nullptr, nullptr, "file type version" },       // cc:64-:65
///     { nullptr,    Parameter::PT_MAX,    nullptr, nullptr, nullptr }                    // cc:67
/// };
/// ```
/// The port's Parameter carries name/ptype/deflt only (framework/parameter.rs
/// :36-:43) — NO range slot, so the `"1:1023"` range on the id param (cc:55)
/// DEFERS (the 19y classtype range+help deviation posture); the PT_INT seat
/// itself rides `PtType::PtInt`. The five real params plus the PT_MAX sentinel
/// give a `[Parameter; 6]` table — the LARGEST parameter table of the
/// ips_options campaign (the 20d detection_filter carries four).
pub static FILE_META_S_PARAMS: [Parameter; 6] = [
    Parameter { name: Some("type"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("id"), ptype: PtType::PtInt, deflt: None },
    Parameter { name: Some("category"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("group"), ptype: PtType::PtString, deflt: None },
    Parameter { name: Some("version"), ptype: PtType::PtString, deflt: None },
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },
];

/// cc:70-:71 the s_help macro — `"rule option to set file metadata (file type
/// and id)"`. The ground is a multi-line `#define s_help \` continuation (the
/// 21b multi-line-#define law: the macro NAME line at cc:70 and the string line
/// at cc:71 are asserted separately in the twin).
pub const FILE_META_S_HELP: &str = "rule option to set file metadata (file type and id)";

/// cc:31 the s_name macro — `"file_meta"`.
pub const FILE_META_S_NAME: &str = "file_meta";

/// cc:73-:88 the FileMetaModule — the module the ground carries as
/// ```text
/// class FileMetaModule : public Module                        // cc:73
/// {
/// public:
///     FileMetaModule() : Module(s_name, s_help, s_params) { } // cc:76  3-ARG
///     bool begin(const char*, int, SnortConfig*) override;    // cc:77
///     bool set(const char*, Value&, SnortConfig*) override;   // cc:78
///     bool end(const char*, int, SnortConfig*) override;      // cc:79
///     Usage get_usage() const override { return DETECT; }     // cc:81-:84
/// public:
///     FileMetaData fmc;                                       // cc:87
/// };
/// ```
/// The ctor is the 3-arg `Module(s_name, s_help, s_params)` (cc:76) ⇒ the port
/// rides `Module::new_params` (framework/module.rs :318-:326), NOT the 2-arg
/// `Module::new`. get_usage() returns DETECT (cc:81-:84) — the SAME value as
/// every DETECTION body; the META classification lives in the record's
/// OPT_TYPE_META seat (cc:169), NOT here (the two seats must not be conflated).
pub struct FileMetaModule {
    pub base: Module,
    pub fmc: FileMetaData, // cc:87 `FileMetaData fmc;`
}

impl FileMetaModule {
    pub fn new() -> FileMetaModule {
        FileMetaModule {
            base: Module::new_params(
                FILE_META_S_NAME,
                FILE_META_S_HELP,
                Some(&FILE_META_S_PARAMS),
                false,
            ),
            fmc: FileMetaData::default(),
        }
    }

    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:90-:94 `bool FileMetaModule::begin(const char*, int, SnortConfig*)` —
    /// clears the groups vector at rule start: `fmc.groups.clear();` (cc:92)
    /// then `return true;` (cc:93). The ground MUTATES fmc.groups, so this
    /// rides an INHERENT `(&mut self)` face (the ModuleVirt `begin` at
    /// framework/module.rs :141 is a `&self` default that cannot carry the
    /// write — the ModuleVirt mutable-write law, the 19y/21a posture).
    pub fn begin(&mut self) -> bool {
        self.fmc.groups.clear(); // cc:92 `fmc.groups.clear();`
        true                     // cc:93 `return true;`
    }

    /// cc:96-:125 `bool FileMetaModule::set(const char*, Value& v, SnortConfig*)`
    /// — the five-arm ladder. The ground shape is
    /// ```text
    /// bool FileMetaModule::set(const char*, Value& v, SnortConfig*)  // cc:96
    /// {
    ///     if (v.is("type"))     { fmc.file_type = v.get_string(); }  // cc:98-:101
    ///     else if (v.is("id"))  { fmc.file_id   = v.get_uint32(); }  // cc:102-:105
    ///     else if (v.is("category")) { fmc.category = v.get_string(); } // cc:106-:109
    ///     else if (v.is("group"))     {                               // cc:110-:118
    ///         std::istringstream stream(v.get_string());             // cc:112
    ///         std::string tmpstr;
    ///         while (std::getline(stream, tmpstr, ','))
    ///             fmc.groups.emplace_back(tmpstr);                   // cc:116
    ///     }
    ///     else if (v.is("version")) fmc.version = v.get_string();    // cc:119-:120
    ///     else return false;                                         // cc:121-:122
    ///     return true;                                               // cc:124
    /// }
    /// ```
    /// The set() MUTATES all five fmc members, so it rides an INHERENT
    /// `(&mut self)` face (the ModuleVirt mutable-write law). The group arm
    /// (cc:110-:118) splits v.get_string() on ','. The ground uses
    /// istringstream + `std::getline(stream, tmpstr, ',')` (cc:112-:114), an
    /// UNBOUNDED MULTI-token split, so the port rides `String::split(',')`
    /// (the 20e `split_once` is first-comma-only). The trailing
    /// `else return false` (cc:121-:122) is the unknown-key reject — the 20e
    /// false-return posture, NOT a new ordinal (the 20e ips_reference.rs
    /// already carries the first false-returning set()).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("type") {
            self.fmc.file_type = String::from_utf8_lossy(v.get_string()).into_owned();
        } else if v.is("id") {
            self.fmc.file_id = v.get_uint32();
        } else if v.is("category") {
            self.fmc.category = String::from_utf8_lossy(v.get_string()).into_owned();
        } else if v.is("group") {
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            self.fmc.groups = s.split(',').map(|g| g.to_string()).collect();
        } else if v.is("version") {
            self.fmc.version = String::from_utf8_lossy(v.get_string()).into_owned();
        } else {
            return false; // cc:122 `return false;`
        }
        true // cc:124 `return true;`
    }

    /// cc:127-:131 `bool FileMetaModule::end(const char*, int, SnortConfig* sc)`
    /// — calls `set_rule_id_from_type(sc, fmc.file_id, fmc.file_type,
    /// fmc.category, fmc.version, fmc.groups)` (cc:129) then `return true;`
    /// (cc:130). The ground passes `sc` (SnortConfig*); the port's landed sink
    /// is `set_rule_id_from_type(env: &FileEnvLite, id: u64, …)`
    /// (file_api/file_config.rs :186-:215), so the port passes the FileEnvLite
    /// env (the seam for sc) and widens fmc.file_id (u32) to u64 at the call.
    /// The end() face is a FRESH inherent face — ModuleVirt carries NO `end`
    /// face that can carry the write (the module.rs :146 `end` is a `&self`
    /// default; the ModuleVirt mutable-write law). The conf-null path is a
    /// silent no-op (file_config.rs get_file_config() None leg).
    pub fn end(&mut self, env: &crate::file_api::file_lib::FileEnvLite) -> bool {
        crate::file_api::file_config::set_rule_id_from_type(
            env,
            self.fmc.file_id as u64, // cc:129 `fmc.file_id` (uint32_t) widens to u64
            self.fmc.file_type.clone(),
            self.fmc.category.clone(),
            self.fmc.version.clone(),
            self.fmc.groups.clone(),
        );
        true // cc:130 `return true;`
    }
}

impl Default for FileMetaModule {
    fn default() -> Self {
        FileMetaModule::new()
    }
}

impl ModuleVirt for FileMetaModule {
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT // cc:81-:84 `return DETECT;`
    }
}

/// cc:137-:140 `static Module* mod_ctor() { return new FileMetaModule; }` —
/// the module factory. The Rust face returns the owned module (the 19q-21c
/// posture: no raw new/delete).
pub fn mod_ctor() -> FileMetaModule {
    FileMetaModule::new()
}

/// cc:142-:145 `static void mod_dtor(Module* m) { delete m; }` — the Rust
/// module is owned; the dtor is a no-op.
pub fn mod_dtor(_m: FileMetaModule) {}

/// cc:148-:153 `static IpsOption* file_meta_ctor(Module* p, IpsInfo& info)` —
/// the option-instantiator ctor. The ground shape is
/// ```text
/// static IpsOption* file_meta_ctor(Module* p, IpsInfo& info)  // cc:148
/// {
///     const FileMetaModule* m = static_cast<FileMetaModule*>(p); // cc:150
///     IpsOption::set_file_id(info, m->fmc.file_id);              // cc:151
///     return nullptr;                                            // cc:152
/// }
/// ```
/// The ground returns nullptr (cc:152 — the file_meta is a META option; it
/// carries NO IpsOption; the file-id is written straight into sigInfo.file_id
/// at cc:151 and the option itself is discarded). The Rust face carries the
/// set_file_id write and returns () — the nullptr return rides the unit face
/// (the 19q-21c posture: no raw IpsOption allocation). The set_file_id static
/// (cc:151) is the row-22 instantiator write (framework/ips_option.rs, the
/// set_gid/rev/sid/target/message/priority family; ground uint64_t ⇒ u64).
pub fn file_meta_ctor(m: &FileMetaModule, info: &IpsInfo) {
    crate::framework::ips_option::IpsOption::set_file_id(info, m.fmc.file_id as u64);
}

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:162 the only feature bit the
/// file_meta record sets (0x1 per the 18c codec posture; the 19q-21b
/// per-file declaration precedent, ips_rem.rs :140 / ips_gid.rs / ips_rev.rs /
/// ips_sid.rs / ips_msg.rs / ips_classtype.rs :196 / ips_file_data.rs :87).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:155-:179 the file_meta_api record — the IpsApiRecord instance. The
/// record slots match the 19r-21b records EXACTLY (max_per_rule 1, cc:170
/// `1, PROTO_BIT__NONE,` — one file_meta per rule; ctor=true with the
/// set_file_id write body, file_meta_ctor at cc:176). opt_type rides
/// RuleOptType::OptTypeMeta (the ground OPT_TYPE_META=*** arm at cc:169) — THE
/// META SEAT; note get_usage() returns DETECT (cc:81-:84), a DIFFERENT seat
/// (the two must not be conflated).
pub static FILE_META_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                    // cc:158 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,             // cc:159 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,             // cc:160 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                              // cc:161 `0,`
    features: PLUGIN_SO_RELOAD,              // cc:162 `PLUGIN_SO_RELOAD,`
    options: 0,                              // cc:163 `API_OPTIONS,` = 0 (codec.rs :433)
    name: FILE_META_S_NAME,                  // cc:164 `s_name,`
    help: FILE_META_S_HELP,                  // cc:165 `s_help,`
    mod_ctor: true,                          // cc:166 `mod_ctor,`
    mod_dtor: true,                          // cc:167 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:169 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                         // cc:170 `1,` — one file_meta per rule
    protos: PROTO_BIT__NONE,                 // cc:171 `PROTO_BIT__NONE,` = 0
    pinit: false,                            // cc:172-:175 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                              // cc:176 `file_meta_ctor,` (the set_file_id write face)
    dtor: false,                             // cc:177-:178 two nullptrs
    verify: false,
};

/// cc:181-:189 the export table — the BUILDING_SO arm (cc:181-:182
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm (cc:183-:184
/// `const BaseApi* ips_file_meta[]`) BOTH fold to the same ground-shape face:
/// the 19p IpsApiTable deviation — the trailing nullptr terminator (cc:188)
/// rides the slice length (the 18c CodecTable posture, codec.rs :470; the
/// PluginManager walk is not in this row). The ground row is
/// `&file_meta_api.base` (cc:187, the BaseApi head); the Rust face carries the
/// whole record (the seam flattened the head, 19p). Declared in the
/// codec-instance shape (cd_default.rs :96).
pub const IPS_FILE_META_API_TABLE: IpsApiTable = &[&FILE_META_API];