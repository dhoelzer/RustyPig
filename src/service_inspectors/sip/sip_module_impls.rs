// Phase 3 unit 17 — sip_module pure-config subset.
//
// Additive landing of the config mass of ground
// service_inspectors/sip/sip_module.h (101 L / 3,385 B /
// md5 981f52aef4a7812a309c8bf4b00066f7) and
// service_inspectors/sip/sip_module.cc (310 L / 11,813 B /
// md5 ee1f5d0b1ab5b5ce59616dd1c4ff4fec), plus the SIP_PROTO_CONF struct
// from service_inspectors/sip/sip_config.h (132 L / 4,332 B /
// md5 0751daadf7897b73730d08140464acb0).
//
// Faces landed (pure-config subset):
//   - GID_SIP = 140                    sip_module.h :29
//   - SIP_EVENT_* ids 2..27            sip_module.h :32-:57
//   - SIP_NAME / SIP_HELP              sip_module.h :59-:60
//   - 26 SIP_EVENT_*_STR messages      sip_module.cc :34-:59 (the *_STR block)
//   - default_methods                  sip_module.cc :61
//   - SIP_PARAMS (s_params[])          sip_module.cc :63-:117 (17 rows + PT_MAX)
//   - SIP_RULES (sip_rules[])          sip_module.cc :119-:149 (26 rows + term)
//   - SIP_PEGS (sip_pegs[])            sip_module.cc :153-:198 (35 rows + END)
//   - SipProtoConf                     sip_config.h :96-:118 (SIP_PROTO_CONF)
//   - sip_module_set                   sip_module.cc :223-:278
//   - sip_module_begin / _end          sip_module.cc :288-:297, :299-:309
//   - sip_module_get_data              sip_module.cc :281-:286 (take-and-null)
//
// DEFERRED (no Rust seat) — documented in wiki Deviations:
//   - sip_stats thread_local (sip_module.cc :151) + sipPerfStats (sip_module.h :67):
//     no Rust ProfileStats/SipStats thread_local seat for this module.
//   - get_counts reinterpret_cast<PegCount*>(&sip_stats) (cc :217-:218):
//     layout-alias face, unported (unit-12 posture).
//   - SIP_ParseMethods / SIPMethodlist token walk in end() (cc :299-:309):
//     the method-list parse needs the sip_config.h SIPMethodlist seat,
//     which is a linked-list type with no Rust counterpart yet; end()
//     lands the conf-existence posture only.
//   - Module vtable faces get_rules/get_pegs/get_counts/get_profile as
//     overrides (cc :211-:221) — landed here as free-table accessors.

use crate::codecs::codec_module::RuleMap;
use crate::framework::counts::{CountType, PegInfo};
use crate::framework::parameter::{Parameter, Type};
use crate::framework::value::Value;

/// ground: sip_module.h :29 `#define GID_SIP 140`.
pub const GID_SIP: u32 = 140;

/// ground: sip_module.h :59 `#define SIP_NAME "sip"`.
pub const SIP_NAME: &str = "sip";
/// ground: sip_module.h :60 `#define SIP_HELP "sip inspection"`.
pub const SIP_HELP: &str = "sip inspection";

// ---------------------------------------------------------------------------
// SIP_EVENT_* ids (sip_module.h :32-:57). Note: id 1 is deprecated
// (SIP_EVENT_MAX_SESSIONS, sip_module.h :31, commented out) — the ladder starts at 2.
// ---------------------------------------------------------------------------
pub const SIP_EVENT_EMPTY_REQUEST_URI: u32 = 2;
pub const SIP_EVENT_BAD_URI: u32 = 3;
pub const SIP_EVENT_EMPTY_CALL_ID: u32 = 4;
pub const SIP_EVENT_BAD_CALL_ID: u32 = 5;
pub const SIP_EVENT_BAD_CSEQ_NUM: u32 = 6;
pub const SIP_EVENT_BAD_CSEQ_NAME: u32 = 7;
pub const SIP_EVENT_EMPTY_FROM: u32 = 8;
pub const SIP_EVENT_BAD_FROM: u32 = 9;
pub const SIP_EVENT_EMPTY_TO: u32 = 10;
pub const SIP_EVENT_BAD_TO: u32 = 11;
pub const SIP_EVENT_EMPTY_VIA: u32 = 12;
pub const SIP_EVENT_BAD_VIA: u32 = 13;
pub const SIP_EVENT_EMPTY_CONTACT: u32 = 14;
pub const SIP_EVENT_BAD_CONTACT: u32 = 15;
pub const SIP_EVENT_BAD_CONTENT_LEN: u32 = 16;
pub const SIP_EVENT_MULTI_MSGS: u32 = 17;
pub const SIP_EVENT_MISMATCH_CONTENT_LEN: u32 = 18;
pub const SIP_EVENT_INVALID_CSEQ_NAME: u32 = 19;
pub const SIP_EVENT_AUTH_INVITE_REPLAY_ATTACK: u32 = 20;
pub const SIP_EVENT_AUTH_INVITE_DIFF_SESSION: u32 = 21;
pub const SIP_EVENT_BAD_STATUS_CODE: u32 = 22;
pub const SIP_EVENT_EMPTY_CONTENT_TYPE: u32 = 23;
pub const SIP_EVENT_INVALID_VERSION: u32 = 24;
pub const SIP_EVENT_MISMATCH_METHOD: u32 = 25;
pub const SIP_EVENT_UNKOWN_METHOD: u32 = 26;
pub const SIP_EVENT_MAX_DIALOGS_IN_A_SESSION: u32 = 27;

// ---------------------------------------------------------------------------
// SIP_EVENT_*_STR rule messages (sip_module.cc :34-:59).
// ---------------------------------------------------------------------------
pub const SIP_EVENT_EMPTY_REQUEST_URI_STR: &str = "empty request URI";
pub const SIP_EVENT_BAD_URI_STR: &str = "URI is too long";
pub const SIP_EVENT_EMPTY_CALL_ID_STR: &str = "empty call-Id";
pub const SIP_EVENT_BAD_CALL_ID_STR: &str = "Call-Id is too long";
pub const SIP_EVENT_BAD_CSEQ_NUM_STR: &str = "CSeq number is too large or negative";
pub const SIP_EVENT_BAD_CSEQ_NAME_STR: &str = "request name in CSeq is too long";
pub const SIP_EVENT_EMPTY_FROM_STR: &str = "empty From header";
pub const SIP_EVENT_BAD_FROM_STR: &str = "From header is too long";
pub const SIP_EVENT_EMPTY_TO_STR: &str = "empty To header";
pub const SIP_EVENT_BAD_TO_STR: &str = "To header is too long";
pub const SIP_EVENT_EMPTY_VIA_STR: &str = "empty Via header";
pub const SIP_EVENT_BAD_VIA_STR: &str = "Via header is too long";
pub const SIP_EVENT_EMPTY_CONTACT_STR: &str = "empty Contact";
pub const SIP_EVENT_BAD_CONTACT_STR: &str = "contact is too long";
pub const SIP_EVENT_BAD_CONTENT_LEN_STR: &str = "content length is too large or negative";
pub const SIP_EVENT_MULTI_MSGS_STR: &str = "multiple SIP messages in a packet";
pub const SIP_EVENT_MISMATCH_CONTENT_LEN_STR: &str = "content length mismatch";
pub const SIP_EVENT_INVALID_CSEQ_NAME_STR: &str = "request name is invalid";
pub const SIP_EVENT_AUTH_INVITE_REPLAY_ATTACK_STR: &str = "Invite replay attack";
pub const SIP_EVENT_AUTH_INVITE_DIFF_SESSION_STR: &str = "illegal session information modification";
pub const SIP_EVENT_BAD_STATUS_CODE_STR: &str = "response status code is not a 3 digit number";
pub const SIP_EVENT_EMPTY_CONTENT_TYPE_STR: &str = "empty Content-type header";
pub const SIP_EVENT_INVALID_VERSION_STR: &str = "SIP version is invalid";
pub const SIP_EVENT_MISMATCH_METHOD_STR: &str = "mismatch in METHOD of request and the CSEQ header";
pub const SIP_EVENT_UNKOWN_METHOD_STR: &str = "method is unknown";
pub const SIP_EVENT_MAX_DIALOGS_IN_A_SESSION_STR: &str = "maximum dialogs within a session reached";

/// ground: sip_module.cc :61 `#define default_methods "invite cancel ..."`.
pub const DEFAULT_METHODS: &str =
    "invite cancel ack bye register options refer subscribe update join info message notify prack publish replace";

/// ground: sip_config.h :96-:118 `struct SIP_PROTO_CONF { ... }`.
// NOTE: member cites below are sc:NNN (sip_config.h), not h:NNN.
#[derive(Debug, Clone, Default)]
pub struct SipProtoConf {
    /// sc :98 maxNumDialogsInSession
    pub max_num_dialogs_in_session: u32,
    /// sc :99 methodsConfig
    pub methods_config: u32,
    /// sc :101 maxUriLen
    pub max_uri_len: u16,
    /// sc :102 maxCallIdLen
    pub max_call_id_len: u16,
    /// sc :103 maxRequestNameLen
    pub max_request_name_len: u16,
    /// sc :104 maxFromLen
    pub max_from_len: u16,
    /// sc :105 maxToLen
    pub max_to_len: u16,
    /// sc :106 maxViaLen
    pub max_via_len: u16,
    /// sc :107 maxContactLen
    pub max_contact_len: u16,
    /// sc :108 maxContentLen
    pub max_content_len: u16,
    /// sc :109 maxMediaDataPerSession
    pub max_media_data_per_session: u32,
    /// sc :110 maxUndersizedMsgs
    pub max_undersized_msgs: u32,
    /// sc :111 sip_timeout
    pub sip_timeout: u64,
    /// sc :112 sip_media_timeout
    pub sip_media_timeout: u64,
    /// sc :113 sip_invite_timeout
    pub sip_invite_timeout: u64,
    /// sc :114 sip_disconnect_timeout
    pub sip_disconnect_timeout: u64,
    /// sc :115 ignoreChannel
    pub ignore_channel: bool,
}

/// ground: sip_module.cc :63-:117 `static const Parameter s_params[]` —
/// 17 rows + PT_MAX terminator. (Rust Parameter is range-less: the
/// "0:65535"/"1:max32"/"0:" range strings are unrepresentable — same
/// precedent as norm_module_impls.rs / arp_spoof_impls.rs.)
pub static SIP_PARAMS: [Parameter; 18] = [
    // cc :65-:66 { "ignore_call_channel", PT_BOOL, nullptr, "false", ... }
    Parameter { name: Some("ignore_call_channel"), ptype: Type::PtBool, deflt: Some("false") },
    // cc :68-:69 { "max_call_id_len", PT_INT, "0:65535", "256", ... }
    Parameter { name: Some("max_call_id_len"), ptype: Type::PtInt, deflt: Some("256") },
    // cc :71-:72 { "max_contact_len", PT_INT, "0:65535", "256", ... }
    Parameter { name: Some("max_contact_len"), ptype: Type::PtInt, deflt: Some("256") },
    // cc :74-:75 { "max_content_len", PT_INT, "0:65535", "1024", ... }
    Parameter { name: Some("max_content_len"), ptype: Type::PtInt, deflt: Some("1024") },
    // cc :77-:78 { "max_dialogs", PT_INT, "1:max32", "4", ... }
    Parameter { name: Some("max_dialogs"), ptype: Type::PtInt, deflt: Some("4") },
    // cc :80-:81 { "max_from_len", PT_INT, "0:65535", "256", ... }
    Parameter { name: Some("max_from_len"), ptype: Type::PtInt, deflt: Some("256") },
    // cc :83-:84 { "max_media_data", PT_INT, "1:65535", "128", ... }
    Parameter { name: Some("max_media_data"), ptype: Type::PtInt, deflt: Some("128") },
    // cc :86-:87 { "max_request_name_len", PT_INT, "0:65535", "20", ... }
    Parameter { name: Some("max_request_name_len"), ptype: Type::PtInt, deflt: Some("20") },
    // cc :89-:90 { "max_to_len", PT_INT, "0:65535", "256", ... }
    Parameter { name: Some("max_to_len"), ptype: Type::PtInt, deflt: Some("256") },
    // cc :92-:93 { "max_undersized_msgs", PT_INT, "0:max32", "32", ... }
    Parameter { name: Some("max_undersized_msgs"), ptype: Type::PtInt, deflt: Some("32") },
    // cc :95-:96 { "max_uri_len", PT_INT, "0:65535", "256", ... }
    Parameter { name: Some("max_uri_len"), ptype: Type::PtInt, deflt: Some("256") },
    // cc :98-:99 { "max_via_len", PT_INT, "0:65535", "1024", ... }
    Parameter { name: Some("max_via_len"), ptype: Type::PtInt, deflt: Some("1024") },
    // cc :101-:102 { "methods", PT_STRING, nullptr, default_methods, ... }
    Parameter { name: Some("methods"), ptype: Type::PtString, deflt: Some(DEFAULT_METHODS) },
    // cc :104-:105 { "sip_timeout", PT_INT, "0:", "0", ... }
    Parameter { name: Some("sip_timeout"), ptype: Type::PtInt, deflt: Some("0") },
    // cc :107-:108 { "sip_media_timeout", PT_INT, "0:", "0", ... }
    Parameter { name: Some("sip_media_timeout"), ptype: Type::PtInt, deflt: Some("0") },
    // cc :110-:111 { "sip_invite_timeout", PT_INT, "0:", "0", ... }
    Parameter { name: Some("sip_invite_timeout"), ptype: Type::PtInt, deflt: Some("0") },
    // cc :113-:114 { "sip_disconnect_timeout", PT_INT, "0:", "0", ... }
    Parameter { name: Some("sip_disconnect_timeout"), ptype: Type::PtInt, deflt: Some("0") },
    // cc :116 terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// ground: sip_module.cc :119-:149 `static const RuleMap sip_rules[]` —
/// 26 rows + `{ 0, nullptr }` terminator.
pub static SIP_RULES: [RuleMap; 27] = [
    // cc :121-:146, in ground order
    RuleMap { sid: SIP_EVENT_EMPTY_REQUEST_URI, msg: Some(SIP_EVENT_EMPTY_REQUEST_URI_STR) },
    RuleMap { sid: SIP_EVENT_BAD_URI, msg: Some(SIP_EVENT_BAD_URI_STR) },
    RuleMap { sid: SIP_EVENT_EMPTY_CALL_ID, msg: Some(SIP_EVENT_EMPTY_CALL_ID_STR) },
    RuleMap { sid: SIP_EVENT_BAD_CALL_ID, msg: Some(SIP_EVENT_BAD_CALL_ID_STR) },
    RuleMap { sid: SIP_EVENT_BAD_CSEQ_NUM, msg: Some(SIP_EVENT_BAD_CSEQ_NUM_STR) },
    RuleMap { sid: SIP_EVENT_BAD_CSEQ_NAME, msg: Some(SIP_EVENT_BAD_CSEQ_NAME_STR) },
    RuleMap { sid: SIP_EVENT_EMPTY_FROM, msg: Some(SIP_EVENT_EMPTY_FROM_STR) },
    RuleMap { sid: SIP_EVENT_BAD_FROM, msg: Some(SIP_EVENT_BAD_FROM_STR) },
    RuleMap { sid: SIP_EVENT_EMPTY_TO, msg: Some(SIP_EVENT_EMPTY_TO_STR) },
    RuleMap { sid: SIP_EVENT_BAD_TO, msg: Some(SIP_EVENT_BAD_TO_STR) },
    RuleMap { sid: SIP_EVENT_EMPTY_VIA, msg: Some(SIP_EVENT_EMPTY_VIA_STR) },
    RuleMap { sid: SIP_EVENT_BAD_VIA, msg: Some(SIP_EVENT_BAD_VIA_STR) },
    RuleMap { sid: SIP_EVENT_EMPTY_CONTACT, msg: Some(SIP_EVENT_EMPTY_CONTACT_STR) },
    RuleMap { sid: SIP_EVENT_BAD_CONTACT, msg: Some(SIP_EVENT_BAD_CONTACT_STR) },
    RuleMap { sid: SIP_EVENT_BAD_CONTENT_LEN, msg: Some(SIP_EVENT_BAD_CONTENT_LEN_STR) },
    RuleMap { sid: SIP_EVENT_MULTI_MSGS, msg: Some(SIP_EVENT_MULTI_MSGS_STR) },
    RuleMap { sid: SIP_EVENT_MISMATCH_CONTENT_LEN, msg: Some(SIP_EVENT_MISMATCH_CONTENT_LEN_STR) },
    RuleMap { sid: SIP_EVENT_INVALID_CSEQ_NAME, msg: Some(SIP_EVENT_INVALID_CSEQ_NAME_STR) },
    RuleMap { sid: SIP_EVENT_AUTH_INVITE_REPLAY_ATTACK, msg: Some(SIP_EVENT_AUTH_INVITE_REPLAY_ATTACK_STR) },
    RuleMap { sid: SIP_EVENT_AUTH_INVITE_DIFF_SESSION, msg: Some(SIP_EVENT_AUTH_INVITE_DIFF_SESSION_STR) },
    RuleMap { sid: SIP_EVENT_BAD_STATUS_CODE, msg: Some(SIP_EVENT_BAD_STATUS_CODE_STR) },
    RuleMap { sid: SIP_EVENT_EMPTY_CONTENT_TYPE, msg: Some(SIP_EVENT_EMPTY_CONTENT_TYPE_STR) },
    RuleMap { sid: SIP_EVENT_INVALID_VERSION, msg: Some(SIP_EVENT_INVALID_VERSION_STR) },
    RuleMap { sid: SIP_EVENT_MISMATCH_METHOD, msg: Some(SIP_EVENT_MISMATCH_METHOD_STR) },
    RuleMap { sid: SIP_EVENT_UNKOWN_METHOD, msg: Some(SIP_EVENT_UNKOWN_METHOD_STR) },
    RuleMap { sid: SIP_EVENT_MAX_DIALOGS_IN_A_SESSION, msg: Some(SIP_EVENT_MAX_DIALOGS_IN_A_SESSION_STR) },
    // cc :148 terminator
    RuleMap { sid: 0, msg: None },
];

/// ground: sip_module.cc :153-:198 `static const PegInfo sip_pegs[]` —
/// 38 rows + `{ CountType::END, nullptr, nullptr }` terminator.
pub static SIP_PEGS: [PegInfo; 39] = [
    // cc :155-:160
    PegInfo { peg_type: CountType::Sum, name: "packets", help: "total packets" },
    PegInfo { peg_type: CountType::Sum, name: "sessions", help: "total sessions" },
    PegInfo { peg_type: CountType::Now, name: "concurrent_sessions", help: "total concurrent SIP sessions" },
    PegInfo { peg_type: CountType::Max, name: "max_concurrent_sessions", help: "maximum concurrent SIP sessions" },
    PegInfo { peg_type: CountType::Sum, name: "aborted_sessions", help: "total session aborted" },
    PegInfo { peg_type: CountType::Sum, name: "events", help: "events generated" },
    PegInfo { peg_type: CountType::Sum, name: "dialogs", help: "total dialogs" },
    PegInfo { peg_type: CountType::Sum, name: "ignored_channels", help: "total channels ignored" },
    PegInfo { peg_type: CountType::Sum, name: "ignored_sessions", help: "total sessions ignored" },
    PegInfo { peg_type: CountType::Sum, name: "media_session_cap_hits", help: "media sessions evicted due to cap" },
    PegInfo { peg_type: CountType::Sum, name: "media_data_cap_hits", help: "m= lines dropped due to cap" },
    PegInfo { peg_type: CountType::Sum, name: "total_requests", help: "total requests" },
    // cc :168-:184 the 16 per-method pegs, in ground order
    PegInfo { peg_type: CountType::Sum, name: "invite", help: "invite" },
    PegInfo { peg_type: CountType::Sum, name: "cancel", help: "cancel" },
    PegInfo { peg_type: CountType::Sum, name: "ack", help: "ack" },
    PegInfo { peg_type: CountType::Sum, name: "bye", help: "bye" },
    PegInfo { peg_type: CountType::Sum, name: "register", help: "register" },
    PegInfo { peg_type: CountType::Sum, name: "options", help: "options" },
    PegInfo { peg_type: CountType::Sum, name: "refer", help: "refer" },
    PegInfo { peg_type: CountType::Sum, name: "subscribe", help: "subscribe" },
    PegInfo { peg_type: CountType::Sum, name: "update", help: "update" },
    PegInfo { peg_type: CountType::Sum, name: "join", help: "join" },
    PegInfo { peg_type: CountType::Sum, name: "info", help: "info" },
    PegInfo { peg_type: CountType::Sum, name: "message", help: "message" },
    PegInfo { peg_type: CountType::Sum, name: "notify", help: "notify" },
    PegInfo { peg_type: CountType::Sum, name: "prack", help: "prack" },
    PegInfo { peg_type: CountType::Sum, name: "publish", help: "publish" },
    PegInfo { peg_type: CountType::Sum, name: "replace", help: "replace" },
    PegInfo { peg_type: CountType::Sum, name: "total_responses", help: "total responses" },
    // cc :186-:194 the nine status-code-class pegs
    PegInfo { peg_type: CountType::Sum, name: "code_1xx", help: "1xx" },
    PegInfo { peg_type: CountType::Sum, name: "code_2xx", help: "2xx" },
    PegInfo { peg_type: CountType::Sum, name: "code_3xx", help: "3xx" },
    PegInfo { peg_type: CountType::Sum, name: "code_4xx", help: "4xx" },
    PegInfo { peg_type: CountType::Sum, name: "code_5xx", help: "5xx" },
    PegInfo { peg_type: CountType::Sum, name: "code_6xx", help: "6xx" },
    PegInfo { peg_type: CountType::Sum, name: "code_7xx", help: "7xx" },
    PegInfo { peg_type: CountType::Sum, name: "code_8xx", help: "8xx" },
    PegInfo { peg_type: CountType::Sum, name: "code_9xx", help: "9xx" },
    // cc :196 terminator
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// ground: sip_module.cc :223-:278 `bool SipModule::set(...)` — the
/// v.is(name) ladder onto SipProtoConf. The four timeout rows divide by
/// 1000 (ms -> s, cc :266-:276). `reset_currentUseDefineMethod()` (cc
/// :225) is DEFERRED (SIPMethodlist seat). Always returns true (cc :278).
pub fn sip_module_set(conf: &mut SipProtoConf, sip_methods: &mut Option<String>, v: &Value) -> bool {
    if v.is("ignore_call_channel") {
        conf.ignore_channel = v.get_bool();
    } else if v.is("max_call_id_len") {
        conf.max_call_id_len = v.get_uint16();
    } else if v.is("max_contact_len") {
        conf.max_contact_len = v.get_uint16();
    } else if v.is("max_content_len") {
        conf.max_content_len = v.get_uint16();
    } else if v.is("max_dialogs") {
        conf.max_num_dialogs_in_session = v.get_uint32();
    } else if v.is("max_from_len") {
        conf.max_from_len = v.get_uint16();
    } else if v.is("max_media_data") {
        conf.max_media_data_per_session = v.get_uint32();
    } else if v.is("max_request_name_len") {
        conf.max_request_name_len = v.get_uint16();
    } else if v.is("max_to_len") {
        conf.max_to_len = v.get_uint16();
    } else if v.is("max_undersized_msgs") {
        conf.max_undersized_msgs = v.get_uint32();
    } else if v.is("max_uri_len") {
        conf.max_uri_len = v.get_uint16();
    } else if v.is("max_via_len") {
        conf.max_via_len = v.get_uint16();
    } else if v.is("methods") {
        *sip_methods = Some(String::from_utf8_lossy(v.get_string()).into_owned());
    } else if v.is("sip_timeout") {
        conf.sip_timeout = v.get_uint64() / 1000;
    } else if v.is("sip_invite_timeout") {
        conf.sip_invite_timeout = v.get_uint64() / 1000;
    } else if v.is("sip_media_timeout") {
        conf.sip_media_timeout = v.get_uint64() / 1000;
    } else if v.is("sip_disconnect_timeout") {
        conf.sip_disconnect_timeout = v.get_uint64() / 1000;
    }
    true
}

/// ground: sip_module.cc :281-:286 `SIP_PROTO_CONF* SipModule::get_data()`
/// — take-and-null (conf handed out, field reset to None).
pub fn sip_module_get_data(conf: &mut Option<SipProtoConf>) -> Option<SipProtoConf> {
    conf.take()
}

/// ground: sip_module.cc :288-:297 `bool SipModule::begin(...)` — assert
/// !conf (cc :290); allocate conf; methodsConfig/methods reset. Rust:
/// the assert becomes a debug_assert (the C crash posture); the fresh
/// SipProtoConf::default() carries methods_config=0 / no method list.
pub fn sip_module_begin(conf: &mut Option<SipProtoConf>) -> bool {
    debug_assert!(conf.is_none(), "SipModule::begin: conf must be null (cc :290)");
    *conf = Some(SipProtoConf::default());
    true
}

/// ground: sip_module.cc :299-:309 `bool SipModule::end(...)` — the
/// sip_methods token walk through SIP_ParseMethods is DEFERRED (no
/// SIPMethodlist seat); the conf-existence + return-true posture lands.
pub fn sip_module_end(conf: &Option<SipProtoConf>, _sip_methods: &Option<String>) -> bool {
    debug_assert!(conf.is_some(), "SipModule::end: conf must exist (cc :299-:309 deref)");
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_sizes() {
        assert_eq!(SIP_PARAMS.len(), 18);
        assert_eq!(SIP_RULES.len(), 27);
        assert_eq!(SIP_PEGS.len(), 39);
        // terminators
        assert!(SIP_PARAMS[17].name.is_none());
        assert_eq!(SIP_PARAMS[17].ptype, Type::PtMax);
        assert_eq!(SIP_RULES[26].sid, 0);
        assert!(SIP_RULES[26].msg.is_none());
        assert_eq!(SIP_PEGS[38].peg_type, CountType::End);
    }

    #[test]
    fn event_ids_are_2_through_27() {
        assert_eq!(SIP_EVENT_EMPTY_REQUEST_URI, 2);
        assert_eq!(SIP_EVENT_MAX_DIALOGS_IN_A_SESSION, 27);
        // rule table sid ladder mirrors the ids
        for (i, r) in SIP_RULES.iter().take(26).enumerate() {
            assert_eq!(r.sid, 2 + i as u32, "rule row {i}");
        }
    }

    #[test]
    fn set_timeout_division() {
        let mut conf = SipProtoConf::default();
        let mut methods: Option<String> = None;
        // bind "sip_timeout"; Value::from_u64(5000) -> 5000/1000 = 5
        let p = Box::leak(Box::new(Parameter { name: Some("sip_timeout"), ptype: Type::PtInt, deflt: None }));
        let mut v = Value::from_u64(5000);
        v.set_param(p);
        assert!(sip_module_set(&mut conf, &mut methods, &v));
        assert_eq!(conf.sip_timeout, 5);
    }

    #[test]
    fn begin_get_data_take_and_null() {
        let mut conf: Option<SipProtoConf> = None;
        assert!(sip_module_begin(&mut conf));
        assert!(conf.is_some());
        let handed = sip_module_get_data(&mut conf);
        assert!(handed.is_some());
        assert!(conf.is_none(), "get_data takes and nulls (cc :281-:286)");
    }

    #[test]
    fn methods_param_default_matches_macro() {
        let m = SIP_PARAMS.iter().find(|p| p.name == Some("methods")).unwrap();
        assert_eq!(m.ptype, Type::PtString);
        assert_eq!(m.deflt, Some(DEFAULT_METHODS));
        assert_eq!(DEFAULT_METHODS.split_whitespace().count(), 16);
    }
}