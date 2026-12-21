//! reputation_module — ported from network_inspectors/reputation/reputation_module.h
//! (92 L / 2,841 B, md5 4b385d0a4a2de6edad121da347c22cf5, re-measured read-only)
//! + network_inspectors/reputation/reputation_module.cc (185 L / 5,869 B, md5 87fdd8cabb9491cecf337a6b333d09c0).
//!
//! FACES LANDED (row 501):
//!   - REPUTATION_NAME / REPUTATION_HELP consts (h:32-33)
//!   - the six REPUTATION_EVENT_* defines (h:35-40)
//!   - ReputationModule class (h:66-89) with ctor/dtor/set/begin/end/get_gid/
//!     get_rules/get_commands/get_pegs/get_counts/get_profile/get_data
//!   - s_params table (cc:54-81) — eight params + sentinel
//!   - reputation_rules table (cc:83-94) — six rules + sentinel
//!
//! DEVIATIONS (row 501):
//!   (a) The ground ctor (cc:100-103) sets conf = nullptr; the Rust twin owns a
//!       ReputationConfig value (no null pointer seat). begin() (cc:164-170)
//!       delete-then-new becomes a fresh Default.
//!   (b) end() (cc:172-182) emits ParseWarning(WARN_CONF, ...) when priority ==
//!       TRUSTED && allow_action == DO_NOT_BLOCK; the Rust twin records the
//!       condition in end_warned and applies the same conf->priority =
//!       TRUSTED_DO_NOT_BLOCK mutation (the snort_ml end_warned precedent).
//!   (c) get_counts() (cc:120-121) returns a PegCount* into the THREAD_LOCAL
//!       reputationstats; the Rust twin returns the process-global zero-value
//!       seat snapshot (the capture_module.rs:476-483 precedent).
//!   (d) get_profile() (cc:123-124) returns &reputation_perf_stats (a THREAD_LOCAL
//!       ProfileStats, h:47); the Rust twin returns a freshly constructed null
//!       seat (the capture_module.rs:457-462 precedent — ProfileStats holds raw
//!       ptrs, is not Clone/Copy, and the profiler layer is unported).
//!   (e) get_data() (cc:155-162) returns the conf ptr; the Rust twin returns a
//!       COPY (no lifetime seat). The ground FIXIT-M comment (cc:158-160) is
//!       recorded but not acted on.
//!   (f) ReputationReloadSwapper (h:53-64, cc:184-185) NOT landed — the reload
//!       swapper face rides the deferred inspector (ReloadSwapper has no landed
//!       seat).
//!   (g) total_duplicates / total_invalids (h:48-49 extern unsigned long) NOT
//!       landed — the deferred parser owns them.

use crate::codecs::codec_module::RuleMap;
use crate::framework::counts::PegInfo;
use crate::framework::module::{Command, Module};
use crate::framework::parameter::{Parameter, Type};
use crate::framework::value::Value;
use crate::network_inspectors::reputation::reputation_commands::REPUTATION_CMDS;
use crate::network_inspectors::reputation::reputation_common::{GID_REPUTATION, REPUTATION_PEGS};
use crate::network_inspectors::reputation::reputation_config::{
    AllowAction, IPdecision, NestedIP, ReputationConfig, ReputationStats, REPUTATION_STATS,
};
use crate::profiler::profiler_defs::ProfileStats;

/// h:32 `#define REPUTATION_NAME "reputation"`
pub const REPUTATION_NAME: &str = "reputation";
/// h:33 `#define REPUTATION_HELP "reputation inspection"`
pub const REPUTATION_HELP: &str = "reputation inspection";

/// h:35 `#define REPUTATION_EVENT_BLOCKLIST_SRC 1`
pub const REPUTATION_EVENT_BLOCKLIST_SRC: u32 = 1;
/// h:36 `#define REPUTATION_EVENT_ALLOWLIST_SRC 2`
pub const REPUTATION_EVENT_ALLOWLIST_SRC: u32 = 2;
/// h:37 `#define REPUTATION_EVENT_MONITOR_SRC 3`
pub const REPUTATION_EVENT_MONITOR_SRC: u32 = 3;
/// h:38 `#define REPUTATION_EVENT_BLOCKLIST_DST 4`
pub const REPUTATION_EVENT_BLOCKLIST_DST: u32 = 4;
/// h:39 `#define REPUTATION_EVENT_ALLOWLIST_DST 5`
pub const REPUTATION_EVENT_ALLOWLIST_DST: u32 = 5;
/// h:40 `#define REPUTATION_EVENT_MONITOR_DST 6`
pub const REPUTATION_EVENT_MONITOR_DST: u32 = 6;

/// cc:54-81 `static const Parameter s_params[]` — eight params + sentinel.
pub static REPUTATION_PARAMS: [Parameter; 9] = [
    // cc:56-57 { "blocklist", PT_STRING, nullptr, nullptr, "blocklist file name with IP lists" }
    Parameter {
        name: Some("blocklist"),
        ptype: Type::PtString,
        deflt: None,
    },
    // cc:59-60 { "list_dir", PT_STRING, nullptr, nullptr, "directory for IP lists and manifest file" }
    Parameter {
        name: Some("list_dir"),
        ptype: Type::PtString,
        deflt: None,
    },
    // cc:62-63 { "memcap", PT_INT, "1:4095", "500", "maximum total MB of memory allocated" }
    Parameter {
        name: Some("memcap"),
        ptype: Type::PtInt,
        deflt: Some("500"),
    },
    // cc:65-66 { "nested_ip", PT_ENUM, "inner|outer|all", "inner", "IP to use when there is IP encapsulation" }
    Parameter {
        name: Some("nested_ip"),
        ptype: Type::PtEnum,
        deflt: Some("inner"),
    },
    // cc:68-69 { "priority", PT_ENUM, "blocklist|allowlist", "allowlist", "defines priority when there is a decision conflict during run-time" }
    Parameter {
        name: Some("priority"),
        ptype: Type::PtEnum,
        deflt: Some("allowlist"),
    },
    // cc:71-72 { "scan_local", PT_BOOL, nullptr, "false", "inspect local address defined in RFC 1918" }
    Parameter {
        name: Some("scan_local"),
        ptype: Type::PtBool,
        deflt: Some("false"),
    },
    // cc:74-75 { "allow", PT_ENUM, "do_not_block|trust", "do_not_block", "specify the meaning of allowlist" }
    Parameter {
        name: Some("allow"),
        ptype: Type::PtEnum,
        deflt: Some("do_not_block"),
    },
    // cc:77-78 { "allowlist", PT_STRING, nullptr, nullptr, "allowlist file name with IP lists" }
    Parameter {
        name: Some("allowlist"),
        ptype: Type::PtString,
        deflt: None,
    },
    // cc:80 { nullptr, PT_MAX, nullptr, nullptr, nullptr }
    Parameter {
        name: None,
        ptype: Type::PtMax,
        deflt: None,
    },
];

/// cc:83-94 `static const RuleMap reputation_rules[]` — six rules + sentinel.
/// The event strings ride the cc:39-52 defines.
pub static REPUTATION_RULES: [RuleMap; 7] = [
    // cc:85 { REPUTATION_EVENT_BLOCKLIST_SRC, "packets blocked based on source" }
    RuleMap {
        sid: REPUTATION_EVENT_BLOCKLIST_SRC,
        msg: Some("packets blocked based on source"),
    },
    // cc:86 { REPUTATION_EVENT_ALLOWLIST_SRC, "packets trusted based on source" }
    RuleMap {
        sid: REPUTATION_EVENT_ALLOWLIST_SRC,
        msg: Some("packets trusted based on source"),
    },
    // cc:87 { REPUTATION_EVENT_MONITOR_SRC, "packets monitored based on source" }
    RuleMap {
        sid: REPUTATION_EVENT_MONITOR_SRC,
        msg: Some("packets monitored based on source"),
    },
    // cc:88 { REPUTATION_EVENT_BLOCKLIST_DST, "packets blocked based on destination" }
    RuleMap {
        sid: REPUTATION_EVENT_BLOCKLIST_DST,
        msg: Some("packets blocked based on destination"),
    },
    // cc:89 { REPUTATION_EVENT_ALLOWLIST_DST, "packets trusted based on destination" }
    RuleMap {
        sid: REPUTATION_EVENT_ALLOWLIST_DST,
        msg: Some("packets trusted based on destination"),
    },
    // cc:90 { REPUTATION_EVENT_MONITOR_DST, "packets monitored based on destination" }
    RuleMap {
        sid: REPUTATION_EVENT_MONITOR_DST,
        msg: Some("packets monitored based on destination"),
    },
    // cc:93 { 0, nullptr }
    RuleMap { sid: 0, msg: None },
];

/// The `ReputationModule` class (h:66-89). The ground ctor (cc:100-103) is
/// `Module(REPUTATION_NAME, REPUTATION_HELP, s_params)` and sets conf = nullptr.
pub struct ReputationModule {
    /// The embedded Module base (h:66 `: public snort::Module`).
    pub base: Module,
    /// DEVIATION (row 501 (a)): the ground conf is a ReputationConfig* (nullptr
    /// at ctor, new'd in begin); the Rust twin owns a value.
    pub conf: ReputationConfig,
    /// DEVIATION (row 501 (b)): end() records the priority/allow_action warning
    /// condition (the ground ParseWarning leg, cc:174-179).
    pub end_warned: bool,
}

impl ReputationModule {
    /// cc:100-103 ctor `Module(REPUTATION_NAME, REPUTATION_HELP, s_params)` +
    /// `conf = nullptr` (DEVIATION (a): the Rust twin owns a Default value).
    pub fn new() -> Self {
        ReputationModule {
            base: Module::new_params(REPUTATION_NAME, REPUTATION_HELP, Some(&REPUTATION_PARAMS), false),
            conf: ReputationConfig::default(),
            end_warned: false,
        }
    }

    /// cc:126-153 `set()` — the eight param branches. DEVIATION (row 501): the
    /// ground writes conf->field (a ptr); the Rust twin writes the owned value.
    pub fn set(&mut self, v: &Value) -> bool {
        if v.is("blocklist") {
            // cc:128-129 conf->blocklist_path = v.get_string();
            self.conf.blocklist_path = String::from_utf8_lossy(v.get_string()).into_owned();
        } else if v.is("list_dir") {
            // cc:131-132 conf->list_dir = v.get_string();
            self.conf.list_dir = String::from_utf8_lossy(v.get_string()).into_owned();
        } else if v.is("memcap") {
            // cc:134-135 conf->memcap = v.get_uint32();
            self.conf.memcap = v.get_uint32();
        } else if v.is("nested_ip") {
            // cc:137-138 conf->nested_ip = (NestedIP)v.get_uint8();
            self.conf.nested_ip = match v.get_uint8() {
                1 => NestedIP::Outer,
                2 => NestedIP::All,
                _ => NestedIP::Inner,
            };
        } else if v.is("priority") {
            // cc:140-141 conf->priority = (IPdecision)(v.get_uint8() + 1);
            // The ground enum range is "blocklist|allowlist" (cc:68): blocklist=0
            // -> TRUSTED(2), allowlist=1 -> TRUSTED_DO_NOT_BLOCK? No — the ground
            // adds 1 to the PT_ENUM index, so blocklist(0)->1=BLOCKED,
            // allowlist(1)->2=TRUSTED. The cc:141 +1 offset is verbatim.
            self.conf.priority = match v.get_uint8() + 1 {
                2 => IPdecision::Trusted,
                3 => IPdecision::Monitored,
                _ => IPdecision::Blocked, // 1
            };
        } else if v.is("scan_local") {
            // cc:143-144 conf->scanlocal = v.get_bool();
            self.conf.scanlocal = v.get_bool();
        } else if v.is("allow") {
            // cc:146-147 conf->allow_action = (AllowAction)v.get_uint8();
            self.conf.allow_action = match v.get_uint8() {
                1 => AllowAction::Trust,
                _ => AllowAction::DoNotBlock,
            };
        } else if v.is("allowlist") {
            // cc:149-150 conf->allowlist_path = v.get_string();
            self.conf.allowlist_path = String::from_utf8_lossy(v.get_string()).into_owned();
        }
        true // cc:152 `return true;`
    }

    /// cc:164-170 `begin()` — DEVIATION (row 501 (a)): the ground delete-then-
    /// new's conf; the Rust twin resets to a fresh Default.
    pub fn begin(&mut self) -> bool {
        self.conf = ReputationConfig::default(); // cc:166-168
        true // cc:169 `return true;`
    }

    /// cc:172-182 `end()` — DEVIATION (row 501 (b)): the ground emits
    /// ParseWarning(WARN_CONF, "Keyword \"allowlist\" for \"priority\" is not
    /// applied when allow action is do_not_block.\n") when priority == TRUSTED
    /// && allow_action == DO_NOT_BLOCK, then sets conf->priority =
    /// TRUSTED_DO_NOT_BLOCK. The Rust twin records the condition and applies
    /// the same mutation (no WARN_CONF channel in the Rust log seat).
    pub fn end(&mut self) -> bool {
        if self.conf.priority == IPdecision::Trusted && self.conf.allow_action == AllowAction::DoNotBlock {
            self.end_warned = true; // cc:176-177 the warning condition
            self.conf.priority = IPdecision::TrustedDoNotBlock; // cc:178
        }
        true // cc:181 `return true;`
    }

    /// h:76-77 `get_gid() const { return GID_REPUTATION; }` — rides the
    /// reputation_common.rs:7 seat (the ground reputation_common.h:23).
    pub fn get_gid(&self) -> u32 {
        GID_REPUTATION as u32
    }

    /// cc:111-112 `get_rules() const { return reputation_rules; }`.
    pub fn get_rules(&self) -> &'static [RuleMap] {
        &REPUTATION_RULES
    }

    /// cc:114-115 `get_commands() const { return reputation_cmds; }` — rides
    /// the REPUTATION_CMDS table (reputation_commands.rs).
    pub fn get_commands(&self) -> &'static [Command] {
        &REPUTATION_CMDS
    }

    /// cc:117-118 `get_pegs() const { return reputation_peg_names; }` — rides
    /// the REPUTATION_PEGS table (reputation_common.rs).
    pub fn get_pegs(&self) -> &'static [PegInfo] {
        &REPUTATION_PEGS
    }

    /// cc:120-121 `get_counts() const { return reinterpret_cast<PegCount*>
    /// (&reputationstats); }` — DEVIATION (row 501 (c)): the ground reads the
    /// THREAD_LOCAL stats; the Rust twin returns the process-global zero-value
    /// seat snapshot (the capture_module.rs:476-483 precedent).
    pub fn get_counts(&self) -> ReputationStats {
        REPUTATION_STATS
    }

    /// cc:123-124 `get_profile() const { return &reputation_perf_stats; }` —
    /// DEVIATION (row 501 (d)): the ground returns a ptr into the THREAD_LOCAL
    /// ProfileStats; the Rust twin returns a freshly constructed null seat (the
    /// capture_module.rs:457-462 precedent — ProfileStats holds raw ptrs, is not
    /// Clone/Copy, and the profiler layer is unported).
    pub fn get_profile(&self) -> ProfileStats {
        ProfileStats {
            time: std::ptr::null_mut(),
            memory: std::ptr::null_mut(),
        }
    }

    /// cc:155-162 `get_data()` — returns the conf ptr. DEVIATION (row 501 (e)):
    /// the Rust twin returns a COPY (no lifetime seat). The ground FIXIT-M
    /// comment (cc:158-160) is recorded but not acted on.
    pub fn get_data(&self) -> ReputationConfig {
        self.conf.clone()
    }
}

impl Default for ReputationModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ground_identity_cc_h_sc() {
        // The ground files are the cited identity (re-measured read-only).
        assert_eq!(REPUTATION_NAME, "reputation"); // h:32
        assert_eq!(REPUTATION_HELP, "reputation inspection"); // h:33
        assert_eq!(GID_REPUTATION, 136); // reputation_common.h:23
    }

    #[test]
    fn event_defines_match_ground() {
        // h:35-40: the six REPUTATION_EVENT_* defines.
        assert_eq!(REPUTATION_EVENT_BLOCKLIST_SRC, 1);
        assert_eq!(REPUTATION_EVENT_ALLOWLIST_SRC, 2);
        assert_eq!(REPUTATION_EVENT_MONITOR_SRC, 3);
        assert_eq!(REPUTATION_EVENT_BLOCKLIST_DST, 4);
        assert_eq!(REPUTATION_EVENT_ALLOWLIST_DST, 5);
        assert_eq!(REPUTATION_EVENT_MONITOR_DST, 6);
    }

    #[test]
    fn param_table_matches_ground() {
        // cc:54-81: eight params + sentinel.
        assert_eq!(REPUTATION_PARAMS.len(), 9);
        assert_eq!(REPUTATION_PARAMS[0].name, Some("blocklist"));
        assert_eq!(REPUTATION_PARAMS[0].ptype, Type::PtString);
        assert_eq!(REPUTATION_PARAMS[1].name, Some("list_dir"));
        assert_eq!(REPUTATION_PARAMS[2].name, Some("memcap"));
        assert_eq!(REPUTATION_PARAMS[2].ptype, Type::PtInt);
        assert_eq!(REPUTATION_PARAMS[3].name, Some("nested_ip"));
        assert_eq!(REPUTATION_PARAMS[3].ptype, Type::PtEnum);
        assert_eq!(REPUTATION_PARAMS[4].name, Some("priority"));
        assert_eq!(REPUTATION_PARAMS[5].name, Some("scan_local"));
        assert_eq!(REPUTATION_PARAMS[5].ptype, Type::PtBool);
        assert_eq!(REPUTATION_PARAMS[6].name, Some("allow"));
        assert_eq!(REPUTATION_PARAMS[7].name, Some("allowlist"));
        assert!(REPUTATION_PARAMS[8].name.is_none()); // cc:80 sentinel
        assert_eq!(REPUTATION_PARAMS[8].ptype, Type::PtMax);
    }

    #[test]
    fn rule_table_matches_ground() {
        // cc:83-94: six rules + sentinel.
        assert_eq!(REPUTATION_RULES.len(), 7);
        assert_eq!(REPUTATION_RULES[0].sid, REPUTATION_EVENT_BLOCKLIST_SRC);
        assert_eq!(
            REPUTATION_RULES[0].msg,
            Some("packets blocked based on source")
        );
        assert_eq!(REPUTATION_RULES[5].sid, REPUTATION_EVENT_MONITOR_DST);
        assert_eq!(REPUTATION_RULES[6].sid, 0); // cc:93 sentinel
        assert!(REPUTATION_RULES[6].msg.is_none());
    }

    #[test]
    fn peg_table_matches_ground() {
        // reputation_inspect.cc:49-63: ten SUM faces + END sentinel.
        assert_eq!(REPUTATION_PEGS.len(), 11);
        assert_eq!(REPUTATION_PEGS[0].name, "packets");
        assert_eq!(REPUTATION_PEGS[9].name, "aux_ip_do_not_block");
        assert_eq!(REPUTATION_PEGS[10].peg_type, crate::framework::counts::CountType::End);
    }

    #[test]
    fn command_table_matches_ground() {
        // reputation_commands.cc:89-93: one reload command + sentinel.
        assert_eq!(REPUTATION_CMDS.len(), 2);
        assert_eq!(REPUTATION_CMDS[0].name, Some("reload"));
        assert_eq!(REPUTATION_CMDS[0].help, Some("reload reputation data"));
        assert!(REPUTATION_CMDS[0].params.is_none());
        assert!(REPUTATION_CMDS[1].name.is_none()); // cc:92 sentinel
    }

    #[test]
    fn config_defaults_match_ground() {
        // reputation_config.h:79-89.
        let c = ReputationConfig::default();
        assert_eq!(c.memcap, 500); // h:81
        assert!(!c.scanlocal); // h:82
        assert_eq!(c.priority, IPdecision::Trusted); // h:83
        assert_eq!(c.nested_ip, NestedIP::Inner); // h:84
        assert_eq!(c.allow_action, AllowAction::DoNotBlock); // h:85
        assert!(c.blocklist_path.is_empty()); // h:86
        assert!(c.allowlist_path.is_empty()); // h:87
        assert!(c.list_dir.is_empty()); // h:88
    }

    #[test]
    fn set_branches() {
        // cc:126-153: the eight param branches. Each Value must be bound to its
        // param so v.is() resolves (the snort_ml set_branches precedent).
        let mut m = ReputationModule::new();

        let mut v_bl = Value::from_str("/etc/blocklist");
        v_bl.set_param(&REPUTATION_PARAMS[0]);
        assert!(m.set(&v_bl));
        assert_eq!(m.conf.blocklist_path, "/etc/blocklist");

        let mut v_mc = Value::from_i64(1024);
        v_mc.set_param(&REPUTATION_PARAMS[2]);
        assert!(m.set(&v_mc));
        assert_eq!(m.conf.memcap, 1024);

        let mut v_ni = Value::from_i64(2);
        v_ni.set_param(&REPUTATION_PARAMS[3]);
        assert!(m.set(&v_ni));
        assert_eq!(m.conf.nested_ip, NestedIP::All);

        let mut v_sl = Value::from_bool(true);
        v_sl.set_param(&REPUTATION_PARAMS[5]);
        assert!(m.set(&v_sl));
        assert!(m.conf.scanlocal);

        let mut v_al = Value::from_i64(1);
        v_al.set_param(&REPUTATION_PARAMS[6]);
        assert!(m.set(&v_al));
        assert_eq!(m.conf.allow_action, AllowAction::Trust);
    }

    #[test]
    fn end_warning_when_trusted_and_do_not_block() {
        // cc:172-182: the priority/allow_action warning + mutation.
        let mut m = ReputationModule::new();
        // defaults: priority=TRUSTED, allow_action=DO_NOT_BLOCK -> warning fires
        assert!(m.end());
        assert!(m.end_warned);
        assert_eq!(m.conf.priority, IPdecision::TrustedDoNotBlock);
    }

    #[test]
    fn end_no_warning_when_allow_action_is_trust() {
        // cc:174: the guard requires allow_action == DO_NOT_BLOCK.
        let mut m = ReputationModule::new();
        m.conf.allow_action = AllowAction::Trust;
        assert!(m.end());
        assert!(!m.end_warned);
        assert_eq!(m.conf.priority, IPdecision::Trusted);
    }

    #[test]
    fn begin_resets_conf() {
        // cc:164-170: begin() resets conf.
        let mut m = ReputationModule::new();
        m.conf.memcap = 9999;
        assert!(m.begin());
        assert_eq!(m.conf.memcap, 500); // back to the h:81 default
    }

    #[test]
    fn get_gid_rides_common_seat() {
        // h:76-77 + reputation_common.h:23.
        let m = ReputationModule::new();
        assert_eq!(m.get_gid(), 136);
    }
}