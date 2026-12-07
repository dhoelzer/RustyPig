//! Row 55 — `ips_options/ips_cvs.cc` (537 L, md5
//! `7334a6f1e9ef41f862510b56399a89da`, NO ground header).
//!
//! THE FIRST body of the fleet that reads the RAW packet byte slice
//! (`p->data` cc:147) + the `p->dsize` bound WITHOUT the RPC
//! is_valid/is_match two-body split — the CVS eval rides ONE body that
//! delegates the whole line walk to a static `CvsDecode`. The eval reads
//! TCP data (`has_tcp_data` cc:144) and walks the payload a line at a time
//! looking for a malformed CVS Entry command.
//!
//! THE ONLY body of the fleet whose config seat is an ENUM-only struct
//! (`CvsRuleOption { CvsTypes type }` cc:73-:76, default `CVS_INVALID_ENTRY`
//! cc:75); the `~` is PT_IMPLIED (`invalid-entry` cc:373-:374) so set() is a
//! no-op — the module data is set purely by the PT_IMPLIED default. The
//! operator== (cc:125-:139) is a base-name gate + the ENUM-equality (cc:134).
//! The hash (cc:113-:123) is the SINGLE-mix posture: a = config.type,
//! b = IpsOption::hash(), c = 0, then mix + finalize, return c (the rpc
//! row-47 TWO-mix posture differs).
//!
//! DEVIATIONS (row 55):
//! * the cc:144 `p->has_tcp_data()` + cc:147 `p->data`/`p->dsize` packet
//!   runtime faces are NOT landed (the Packet OWNER NEVER lands before row 20 —
//!   the cited face law); the eval rides the row-scoped CvsEvalReadFace (the
//!   rpc :109 RpcReadFace precedent — data/dsize/has_tcp_data seats).
//! * the cc:50 `static THREAD_LOCAL ProfileStats cvsPerfStats;` has NO landed
//!   owner (the profiler layer is data-free, 18a posture; the thread-local is
//!   NEVER forked); get_profile (cc:387-:388) returns the NON-NULL pointer to
//!   the thread-local, so it rides the landed bool seat (module.rs :218
//!   TRUE==non-null) as TRUE (the ip_proto :458 / rpc :540 posture).
//! * the cc:37-:39 `#ifdef HAVE_CONFIG_H` + cc:447 `#ifdef BUILDING_SO` dialect
//!   gates carry as deviations (the export table rides the #else arm shape
//!   cc:450-:455, the 19p IpsApiTable face).
//! * the cc:458-:536 `#ifdef UNIT_TEST` block (the catch test cases) rides the
//!   row twin, the test-carrying convention (the ips_vba_data :22-:24 posture).
//! * the cc:408 `delete m;` / cc:419 `delete p;` delete faces ride the
//!   presence slots (the record's mod_dtor/dtor = true); the landed faces are
//!   no-ops over the owned types.

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::framework::codec::PLUGIN_SO_RELOAD;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, OptionType, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::hash::{finalize, mix};

// ============================================================================
// cc:52 `#define s_name "cvs"`
// cc:54 `#define CVS_CONFIG_DELIMITERS  " \t\n"` — UNUSED in the body (rides a
//   cite only; the cc:373 s_params has NO PT_STRING seat).
// cc:56 `#define CVS_COMMAND_DELIMITER  '\n'`
// cc:57 `#define CVS_COMMAND_SEPARATOR  ' '`
// cc:59 `#define CVS_NO_ALERT  0`
// cc:60 `#define CVS_ALERT     1`
// cc:62 `#define CVS_ENTRY_STR  "Entry"`
// cc:63 `#define CVS_ENTRY_VALID   0`
// cc:64 `#define CVS_ENTRY_INVALID 1`
// ============================================================================

/// cc:52 `#define s_name "cvs"`.
pub const CVS_S_NAME: &str = "cvs";

/// cc:56 `CVS_COMMAND_DELIMITER '\n'`.
pub const CVS_COMMAND_DELIMITER: u8 = b'\n';
/// cc:57 `CVS_COMMAND_SEPARATOR ' '`.
pub const CVS_COMMAND_SEPARATOR: u8 = b' ';
/// cc:59 `CVS_NO_ALERT 0`.
pub const CVS_NO_ALERT: i32 = 0;
/// cc:60 `CVS_ALERT 1`.
pub const CVS_ALERT: i32 = 1;
/// cc:62 `CVS_ENTRY_STR "Entry"`.
pub const CVS_ENTRY_STR: &str = "Entry";
/// cc:63 `CVS_ENTRY_VALID 0`.
pub const CVS_ENTRY_VALID: i32 = 0;
/// cc:64 `CVS_ENTRY_INVALID 1`.
pub const CVS_ENTRY_INVALID: i32 = 1;

// ============================================================================
// cc:66-:71 `typedef enum _CvsTypes { CVS_INVALID_ENTRY = 1, CVS_END_OF_ENUM }
// CvsTypes;` — the vulnerability-type discriminator.
// cc:73-:76 `struct CvsRuleOption { CvsTypes type = CVS_INVALID_ENTRY; };`
// ============================================================================

/// cc:66-:71 the CvsTypes enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CvsTypes {
    /// cc:69 `CVS_INVALID_ENTRY = 1,`
    CvsInvalidEntry = 1,
    /// cc:70 `CVS_END_OF_ENUM` (= 2)
    CvsEndOfEnum = 2,
}

/// cc:73-:76 the `CvsRuleOption` config seat — the ENUM-only struct. The
/// ground default-initializes `type = CVS_INVALID_ENTRY` (cc:75).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CvsRuleOption {
    /// cc:75 `CvsTypes type = CVS_INVALID_ENTRY;`
    pub r#type: CvsTypes,
}

impl Default for CvsRuleOption {
    /// cc:75 `CvsTypes type = CVS_INVALID_ENTRY;` — the default seat.
    fn default() -> CvsRuleOption {
        CvsRuleOption {
            r#type: CvsTypes::CvsInvalidEntry,
        }
    }
}

// ============================================================================
// cc:79-:85 `typedef struct _CvsCommand { const uint8_t* cmd_str; int
// cmd_str_len; const uint8_t* cmd_arg; int cmd_arg_len; } CvsCommand;` — the
// line-split command struct. The ground carries POINTERS into the packet; the
// landed face rides OFFSETS into the byte slice (the owned-type law — a
// borrowed packet slice cannot outlive the decode, so the command rides spans
// of the data).
// ============================================================================

/// cc:79-:85 the CvsCommand line-split seat, landed over offsets (the pointer
/// law — the ground pointers into the packet ride byte-range offsets).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CvsCommand {
    /// cc:81 `const uint8_t* cmd_str;` — the command-string start offset.
    pub cmd_str: Option<usize>,
    /// cc:82 `int cmd_str_len;`
    pub cmd_str_len: i32,
    /// cc:83 `const uint8_t* cmd_arg;` — the command-argument start offset.
    pub cmd_arg: Option<usize>,
    /// cc:84 `int cmd_arg_len;`
    pub cmd_arg_len: i32,
}

// ============================================================================
// cc:94-:107 `class CvsOption : public IpsOption`
// ============================================================================

/// cc:94-:107 the CvsOption — the payload-detection option over the config
/// seat. THE ONLY option of the fleet whose eval reads the raw byte slice via
/// a single CvsDecode call.
pub struct CvsOption {
    /// cc:97 `IpsOption(s_name)` — the base option (name=cvs, type=OTHER the
    /// 1-arg IpsOption default, ips_option.h :158).
    base: IpsOption,
    /// cc:97 `config(c)` + cc:73 `CvsRuleOption config;` — the copied config
    /// seat the eval reads.
    config: CvsRuleOption,
}

impl CvsOption {
    /// cc:97-:98 `CvsOption(const CvsRuleOption& c) : IpsOption(s_name),
    /// config(c) { }` — the ground ctor over the config seat.
    pub fn new(c: CvsRuleOption) -> CvsOption {
        CvsOption {
            base: IpsOption::new(CVS_S_NAME, OptionType::Other),
            config: c,
        }
    }

    /// the base IpsOption face accessor (the row-45 ip_proto posture).
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// cc:113-:123 `uint32_t CvsOption::hash() const` — the SINGLE-mix posture:
    /// a = config.type, b = IpsOption::hash(), c = 0, then `mix(a,b,c);
    /// finalize(a,b,c);` returning c (cc:119-:122). The rpc row-47 TWO-mix
    /// posture differs; the file_type row-51 mix_str posture differs.
    pub fn hash(&self) -> u32 {
        let mut a = self.config.r#type as u32; // cc:115 `uint32_t a = config.type;`
        let mut b = self.base.hash(); // cc:116 `uint32_t b = IpsOption::hash();`
        let mut c = 0u32; // cc:117 `uint32_t c = 0;`
        mix(&mut a, &mut b, &mut c); // cc:119 `mix(a,b,c);`
        finalize(&mut a, &mut b, &mut c); // cc:120 `finalize(a,b,c);`
        c // cc:122 `return c;`
    }

    /// cc:125-:139 `bool CvsOption::operator==(const IpsOption& ips) const` —
    /// the base-name gate (cc:127) then the ENUM-equality (cc:134). The ground
    /// takes `const CvsRuleOption* left/right` then compares `left->type ==
    /// right->type` (cc:134); the landed face rides the CvsRuleOption seats.
    pub fn option_eq(&self, ips: &IpsOption, rhs_config: &CvsRuleOption) -> bool {
        if !self.base.option_eq(ips) {
            // cc:127-:128 `if ( !IpsOption::operator==(ips) ) return false;`
            return false;
        }
        // cc:134-:137 `if (left->type == right->type) return true; return false;`
        self.config.r#type == rhs_config.r#type
    }

    /// cc:141-:152 `IpsOption::EvalStatus CvsOption::eval(Cursor&, Packet* p)`
    /// — THE FIRST body of the fleet that reads the RAW packet bytes via a
    /// single static decode (CvsDecode cc:147). The cc:144 `!p->has_tcp_data()`
    /// gate + the cc:147 `p->data`/`p->dsize` ride the cited CvsEvalReadFace
    /// (the Packet type is NOT ported, KNOWN DEVIATIONS :642). The Cursor& arg
    /// is UNNAMED (never-read — the ground cc:141 rides the Packet*, NOT the
    /// cursor).
    pub fn eval(&self, _c: &mut Cursor, p: &CvsEvalReadFace) -> EvalStatus {
        if !p.has_tcp_data {
            // cc:144-:145 `if ( !p->has_tcp_data() ) return NO_MATCH;`
            return EvalStatus::NoMatch;
        }
        // cc:147 `int ret = CvsDecode(p->data, p->dsize, &config);`
        let ret = cvs_decode(&p.data, &self.config);
        if ret == CVS_ALERT {
            // cc:149-:150 `if (ret == CVS_ALERT) return MATCH;`
            return EvalStatus::Match;
        }
        EvalStatus::NoMatch // cc:152 `return NO_MATCH;`
    }
}

// ============================================================================
// cc:109-:111 `class CvsOption` public eval decl — the CvsEvalReadFace. The
// Packet/TcpHeader owners are NOT landed, so the cc:144 has_tcp_data gate and
// the cc:147 data/dsize seats ride this row-scoped READ face (the rpc :109
// RpcReadFace precedent).
// ============================================================================

/// The row-scoped packet READ face the cc:141-:152 eval touches. has_tcp_data
/// carries the cc:144 `p->has_tcp_data()` gate (packet.h :245 `(proto_bits &
/// PROTO_BIT__TCP) and data and dsize`); data/dsize carry the cc:147 raw-packet
/// byte slice + size bound (the rpc :110-:113 seats).
pub struct CvsEvalReadFace {
    /// cc:147 `p->data` — the raw packet byte slice.
    pub data: Vec<u8>,
    /// cc:147 `p->dsize` — the payload size bound (the ground casts to
    /// uint16_t for the CvsDecode data_len param).
    pub dsize: u32,
    /// cc:144 `p->has_tcp_data()` — the TCP-data gate.
    pub has_tcp_data: bool,
}

// ============================================================================
// cc:159-:206 `static int CvsDecode(const uint8_t* data, uint16_t data_len,
// const CvsRuleOption* cvs_rule_option)` — the line-at-a-time walker. The
// ground walks `line` to `end`, splitting a line at a time via CvsGetEOL,
// pulling the command via CvsGetCommand, then comparing the command against
// CVS_ENTRY_STR and validating the Entry argument. The landed face rides the
// byte slice + offsets (the pointer law).
// ============================================================================

/// cc:159-:206 the CvsDecode walker — returns CVS_ALERT (1) on a malformed
/// Entry, CVS_NO_ALERT (0) otherwise. The ground `data_len` is uint16_t (cc:
/// 159); the landed face rides the slice length (the dsize cast is the cc:147
/// caller's).
pub fn cvs_decode(data: &[u8], cvs_rule_option: &CvsRuleOption) -> i32 {
    // cc:161 `const uint8_t* line, * end;` — the walk bound is the slice.
    let end = data.len();
    // cc:162 `const uint8_t* eol = nullptr, * eolm = nullptr;` — the EOL pair
    // ride as offsets (the pointer law); None == nullptr.
    let mut eol: Option<usize> = None;
    let mut eolm: Option<usize> = None;
    // cc:164 `CvsCommand command;`
    let mut command = CvsCommand::default();

    // cc:166 `line = data;` — the walk starts at offset 0.
    let mut line: usize = 0;

    // cc:168-:203 `while (line < end) { ... }`
    while line < end {
        // cc:170 `CvsGetEOL(line, end, &eol, &eolm);`
        cvs_get_eol(data, line, end, &mut eol, &mut eolm);

        // cc:173 `CvsGetCommand(line, eolm, &command);` — the eolm is the
        // line end (None would mean end, but CvsGetEOL always sets eolm).
        let line_end = eolm.unwrap_or(end);
        cvs_get_command(data, line, line_end, &mut command);

        // cc:178-:180 `if (command.cmd_str == nullptr) return CVS_NO_ALERT;`
        //   — "shouldn't happen as long as line < end, but ..." (cc:177).
        if command.cmd_str.is_none() {
            return CVS_NO_ALERT;
        }

        // cc:182-:201 `switch (cvs_rule_option->type)` — the ONLY case is
        // CVS_INVALID_ENTRY; default breaks.
        if cvs_rule_option.r#type == CvsTypes::CvsInvalidEntry {
            // cc:184 `if (CvsCmdCompare(CVS_ENTRY_STR, command.cmd_str,
            // command.cmd_str_len) == 0)` — the cmd_str span.
            let cs = command.cmd_str.unwrap();
            let cse = cs + command.cmd_str_len as usize;
            let cmd_slice = &data[cs..cse];
            if cvs_cmd_compare(CVS_ENTRY_STR, cmd_slice) == 0 {
                // cc:186-:187 `const int ret = CvsValidateEntry(
                // command.cmd_arg, command.cmd_arg + command.cmd_arg_len);`
                let ret = match command.cmd_arg {
                    Some(ca) => {
                        let cae = ca + command.cmd_arg_len as usize;
                        cvs_validate_entry(&data[ca..cae])
                    }
                    None => cvs_validate_entry(&[]),
                };

                // cc:189-:192 `if ((ret == CVS_ENTRY_INVALID)&&(eol < end))
                // { return CVS_ALERT; }`
                if ret == CVS_ENTRY_INVALID && eol.is_some_and(|e| e < end) {
                    return CVS_ALERT;
                }
            }
        }
        // cc:198-:200 `default: break;` — the non-invalid-entry types fall
        // through (the single-match posture; the ground switch has ONE case).

        // cc:203 `line = eol;` — advance to the next line (eol is always set
        // by CvsGetEOL; None would mean the walk is done).
        match eol {
            Some(e) => line = e,
            None => break,
        }
    }

    CVS_NO_ALERT // cc:205 `return CVS_NO_ALERT;`
}

// ============================================================================
// cc:222-:232 `static int CvsCmdCompare(const char* cmd, const uint8_t*
// pkt_cmd, int pkt_cmd_len)` — the length+memcmp equality. The first arg is
// null-terminated; the second is length-bounded. @return 0 if equal, 1 if not.
// ============================================================================

/// cc:222-:232 the CvsCmdCompare — 0 if equal, 1 if not (cc:212-:220 doc).
/// The landed face rides the two byte slices (the ground's strlen(cmd) is the
/// slice length; the memcmp is the slice equality).
pub fn cvs_cmd_compare(cmd: &str, pkt_cmd: &[u8]) -> i32 {
    // cc:224-:227 `if (((size_t)pkt_cmd_len == strlen(cmd)) &&
    // (memcmp(pkt_cmd, cmd, pkt_cmd_len) == 0)) return 0;`
    if cmd.as_bytes() == pkt_cmd {
        return 0;
    }
    1 // cc:231 `return 1;`
}

// ============================================================================
// cc:252-:285 `static void CvsGetCommand(const uint8_t* line, const uint8_t*
// end, CvsCommand* cmd)` — splits the line into command + argument at the
// first CVS_COMMAND_SEPARATOR (' '). The doc (cc:235-:251) describes the
// in-place '\0' replacement; the landed face rides OFFSETS (the owned-type
// law — the ground mutates the packet byte in place, which the owned slice
// cannot). If there is no space, the entire line is the command and the
// argument is null.
// ============================================================================

/// cc:252-:285 the CvsGetCommand line-split — rides offsets into `data`.
/// The cc:257-:258 `if (cmd == nullptr) return;` + cc:260-:267 null-line arm
/// are structurally absent (the owned-type law — the &mut CvsCommand is never
/// null, and the caller always passes a real line); the cc:502-:515 twin-only
/// null-line face pins the CvsCommand::default() zero seat instead.
pub fn cvs_get_command(data: &[u8], line: usize, end: usize, cmd: &mut CvsCommand) {
    // cc:270 `cmd->cmd_str = line;`
    cmd.cmd_str = Some(line);

    // cc:272 `cmd_end = (const uint8_t*)memchr(line, CVS_COMMAND_SEPARATOR,
    // end - line);`
    let cmd_end = data[line..end]
        .iter()
        .position(|&b| b == CVS_COMMAND_SEPARATOR)
        .map(|p| line + p);

    match cmd_end {
        // cc:273-:278 `if (cmd_end != nullptr) { cmd->cmd_str_len = cmd_end -
        // line; cmd->cmd_arg = cmd_end + 1; cmd->cmd_arg_len = end - cmd_end -
        // 1; }`
        Some(ce) => {
            cmd.cmd_str_len = (ce - line) as i32;
            cmd.cmd_arg = Some(ce + 1);
            cmd.cmd_arg_len = (end - ce - 1) as i32;
        }
        // cc:280-:284 `else { cmd->cmd_str_len = end - line; cmd->cmd_arg =
        // nullptr; cmd->cmd_arg_len = 0; }`
        None => {
            cmd.cmd_str_len = (end - line) as i32;
            cmd.cmd_arg = None;
            cmd.cmd_arg_len = 0;
        }
    }
}

// ============================================================================
// cc:304-:343 `static int CvsValidateEntry(const uint8_t* entry_arg, const
// uint8_t* end_arg)` — the Entry well-formedness walk. The doc (cc:287-:303)
// describes the `/file/version///` shape: exactly 5 slashes, with the 3rd
// slash followed by '/' or '+' (the heap-overflow-on-Is-Modified guard).
// @return CVS_ENTRY_VALID if valid, CVS_ENTRY_INVALID if invalid. The landed
// face rides the Entry slice (the null-arg gate is the empty-slice arm).
// ============================================================================

/// cc:304-:343 the CvsValidateEntry walk — returns CVS_ENTRY_VALID/INVALID.
pub fn cvs_validate_entry(entry_arg: &[u8]) -> i32 {
    // cc:306-:311 `if ((entry_arg == nullptr) || (end_arg == nullptr)) return
    // CVS_ENTRY_VALID;` — the null-input gate rides the empty-slice arm (the
    // owned-type law; the cc:522 twin pins the null->valid face).
    if entry_arg.is_empty() {
        return CVS_ENTRY_VALID;
    }

    // cc:313 `int slashes = 0;`
    let mut slashes: i32 = 0;
    // cc:315 `while (entry_arg < end_arg)` — the landed walk is the slice.
    let mut i: usize = 0;
    while i < entry_arg.len() {
        // cc:319-:327 `if (slashes == 3) { if ((*entry_arg != '/')&&(*entry_arg
        // != '+')) return CVS_ENTRY_INVALID; }` — the 3rd-slash guard.
        if slashes == 3 && entry_arg[i] != b'/' && entry_arg[i] != b'+' {
            return CVS_ENTRY_INVALID;
        }
        // cc:328-:336 `if (*entry_arg != '/') { entry_arg = memchr(entry_arg,
        // '/', end_arg - entry_arg); if (entry_arg == nullptr) break; }
        // slashes++; entry_arg++;`
        if entry_arg[i] != b'/' {
            match entry_arg[i..].iter().position(|&b| b == b'/') {
                Some(p) => i += p,
                None => break,
            }
        }
        slashes += 1;
        i += 1;
    }

    // cc:338-:341 `if (slashes != 5) return CVS_ENTRY_INVALID;`
    if slashes != 5 {
        return CVS_ENTRY_INVALID;
    }
    CVS_ENTRY_VALID // cc:343 `return CVS_ENTRY_VALID;`
}

// ============================================================================
// cc:352-:365 `static void CvsGetEOL(const uint8_t* ptr, const uint8_t* end,
// const uint8_t** eol, const uint8_t** eolm)` — sets the end-of-line MARKER
// (eolm) to the '\n' and the end-of-line POINTER (eol) to after it; if no
// '\n', both ride `end`. The landed face rides offsets (the pointer law); the
// ground out-params ride &mut offset slots.
// ============================================================================

/// cc:352-:365 the CvsGetEOL — sets eolm (the '\n' marker offset) + eol (the
/// offset after it), or both `end` if no '\n'.
pub fn cvs_get_eol(
    data: &[u8],
    ptr: usize,
    end: usize,
    eol: &mut Option<usize>,
    eolm: &mut Option<usize>,
) {
    // cc:355 `*eolm = (const uint8_t*)memchr(ptr, CVS_COMMAND_DELIMITER, end -
    // ptr);`
    let found = data[ptr..end]
        .iter()
        .position(|&b| b == CVS_COMMAND_DELIMITER)
        .map(|p| ptr + p);

    match found {
        // cc:356-:361 `if (*eolm == nullptr) { *eolm = end; *eol = end; }`
        None => {
            *eolm = Some(end);
            *eol = Some(end);
        }
        // cc:362-:365 `else { *eol = *eolm + 1; }`
        Some(m) => {
            *eolm = Some(m);
            *eol = Some(m + 1);
        }
    }
}

// ============================================================================
// cc:371-:377 `static const Parameter s_params[]` — the invalid-entry PT_IMPLIED
// over the PT_MAX sentinel. The help slot rides a cite (the landed Parameter
// carries NO help seat — the row-46 ipopts/ip_proto posture).
// ============================================================================

/// cc:371-:377 the s_params face — invalid-entry PT_IMPLIED + PT_MAX sentinel.
pub static CVS_S_PARAMS: &[Parameter] = &[
    // cc:373-:375 `{ "invalid-entry", Parameter::PT_IMPLIED, nullptr, nullptr,
    // "looks for an invalid Entry string" }` — the PT_IMPLIED arm (parameter.rs
    // :28 PtImplied), NO default, help rides a cite.
    Parameter {
        name: Some("invalid-entry"),
        ptype: PtType::PtImplied,
        deflt: None,
    },
    // cc:376 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`.
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:379-:380 `#define s_help "payload rule option for detecting specific
/// attacks"`.
pub const CVS_S_HELP: &str = "payload rule option for detecting specific attacks";

// ============================================================================
// cc:382-:395 `class CvsModule : public Module`
// ============================================================================

/// cc:382-:395 the CvsModule — the config-seat module. THE ONLY module of the
/// fleet with NO set()/begin() override (the invalid-entry is PT_IMPLIED, so
/// the data seat is set purely by the PT_IMPLIED default).
pub struct CvsModule {
    base: Module,
    /// cc:394 `CvsRuleOption data;` — the module data seat the cvs_ctor copies.
    pub data: CvsRuleOption,
}

impl CvsModule {
    /// cc:384 `CvsModule() : Module(s_name, s_help, s_params) { }` — the ground
    /// ctor over the three statics; cc:394 `data` default-constructs to the
    /// CvsRuleOption Default (type = CVS_INVALID_ENTRY, cc:75).
    pub fn new() -> CvsModule {
        CvsModule {
            base: Module::new_params(CVS_S_NAME, CVS_S_HELP, Some(CVS_S_PARAMS), false),
            data: CvsRuleOption::default(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }
}

impl Default for CvsModule {
    fn default() -> Self {
        CvsModule::new()
    }
}

impl ModuleVirt for CvsModule {
    /// cc:390-:392 `Usage get_usage() const override { return DETECT; }` — the
    /// DETECT usage face.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:387-:388 `ProfileStats* get_profile() const override { return
    /// &cvsPerfStats; }` — the ground returns a NON-NULL pointer to the cc:50
    /// thread-local. ProfileStats has NO landed Rust owner (the profiler layer
    /// is data-free, 18a posture; the thread-local is NEVER forked), so the
    /// pointer face rides the landed bool seat (module.rs :218 TRUE==non-null)
    /// as TRUE (the ip_proto :458 / rpc :540 posture).
    fn get_profile(&self) -> bool {
        true
    }
}

// ============================================================================
// cc:401-:420 `static Module* mod_ctor()` / `mod_dtor()` / `cvs_ctor()` /
// `cvs_dtor()` — the ctor/dtor faces.
// ============================================================================

/// cc:401-:404 `static Module* mod_ctor() { return new CvsModule; }` — the
/// module ctor; rides the owned CvsModule (the delete face is the cc:403
/// presence slot).
pub fn mod_ctor() -> CvsModule {
    CvsModule::new() // cc:403 `return new CvsModule;`
}

/// cc:406-:409 `static void mod_dtor(Module* m) { delete m; }` — the delete
/// face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: CvsModule) {}

/// cc:411-:415 `static IpsOption* cvs_ctor(Module* p, IpsInfo&)` — the option
/// ctor. The ground cc:413 `const CvsModule* m = ...;` then cc:414 `return new
/// CvsOption(m->data);` — the ctor copies the module's struct seat. The ground
/// has NO null gate — the ctor ALWAYS produces an option. The IpsInfo& arg is
/// UNNAMED (never-read — the ground cc:411 rides it only for the signature).
pub fn cvs_ctor(m: &CvsModule, _info: &IpsInfo) -> CvsOption {
    CvsOption::new(m.data) // cc:414 `return new CvsOption(m->data);`
}

/// cc:417-:420 `static void cvs_dtor(IpsOption* p) { delete p; }` — the delete
/// face; rides the record's dtor=true presence slot.
pub fn cvs_dtor(_opt: CvsOption) {}

// ============================================================================
// cc:422-:445 `static const IpsApi cvs_api` — the record over the 19p seam.
// opt_type DETECTION (cc:436 `OPT_TYPE_DETECTION,`), max_per_rule/protos
// `0, 0,` (cc:437 — the ZERO seat, unlike the rpc -1; PROTO_BIT__NONE=0),
// PLUGIN_SO_RELOAD + API_OPTIONS (cc:431-:432), ctor+dtor TRUE (cc:442-:443).
// ============================================================================

/// cc:422-:445 the cvs_api record — the FIFTY-EIGHTH IpsApiRecord instance.
pub static CVS_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION, // cc:425 `PT_IPS_OPTION,` = 3
    size: IPSAPI_SIZEOF_IPS_API, // cc:426 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION, // cc:427 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0, // cc:428 `0,`
    features: PLUGIN_SO_RELOAD, // cc:429 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0, // cc:430 `API_OPTIONS,` = 0 (codec.rs :433)
    name: CVS_S_NAME, // cc:431 `s_name,` = "cvs"
    help: CVS_S_HELP, // cc:432 `s_help,`
    mod_ctor: true, // cc:433 `mod_ctor,`
    mod_dtor: true, // cc:434 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:436 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0, // cc:437 `0,` — the ZERO seat (unlike the rpc -1)
    protos: 0, // cc:437 `0,` — PROTO_BIT__NONE=0 (rtn_checks.rs :24)
    pinit: false, // cc:438-:441 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true, // cc:442 `cvs_ctor,`
    dtor: true, // cc:443 `cvs_dtor,`
    verify: false, // cc:444 `nullptr`
};

/// cc:447-:455 the `ips_cvs[]` export — the 19p IpsApiTable face (the slice
/// length carries the ground's single entry + nullptr). The cc:447 `#ifdef
/// BUILDING_SO` arm rides the #else shape cc:450-:455 (the dialect-gate
/// deviation).
pub const CVS_API_TABLE: IpsApiTable = &[&CVS_API];