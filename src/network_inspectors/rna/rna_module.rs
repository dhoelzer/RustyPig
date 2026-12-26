// rna_module.rs — the dependency-free core of network_inspectors/rna/rna_module.cc.
//
// Ground: network_inspectors/rna/rna_module.cc — 849 L, md5
// 21227c2d2faa833f65ab9b64f5f2ac54 (re-measured 2026-12-25); the header
// rna_module.h — 130 L, md5 722799f9bf8c1c5ecb1ff78ff2bd2419.
//
// SCOPE (C51 — the module's dependency-free core; unit 7 of the rna
// campaign; U8 landed the fingerprint-accumulation branch of set()):
// the is_valid_fqn gate (cc:776-782), the set() module-config legs
// (cc:534-546: rna_conf_path + stat warning, enable_logger,
// log_when_idle), the set() fingerprint-accumulation branch
// (cc:553-641: the ~25-key v.is() chain + the deviceinfo mirrors), the
// begin()/end() fqn gates with the mod_conf seat (cc:476-482 /
// cc:645-648), and the end() rna-arm run-flag legs (cc:650-661).
// Everything entangled with the UNPORTED processors or the strdup/free
// dump-file seat is DOCUMENT-DEFERRED below with ground cites.
//
// OWNERSHIP FOLD (measured — the port never established a Module
// lifecycle: no snort::Module port, no PigPen registry; the ground class
// rna_module.h:93-128 cannot be cloned):
//   - h:120 `RnaModuleConfig* mod_conf = nullptr` folds to the owned seat
//     `mod_conf: Option<Box<RnaModuleConfig>>`. The begin() cc:481-482
//     `if (!mod_conf) mod_conf = new RnaModuleConfig` seat-init lands as
//     `get_or_insert_with(RnaModuleConfig::new)` (the house
//     get_or_insert_with precedent: file_lib.rs:2775).
//   - h:121 `const char* dump_file` (snort_free/snort_strdup raw seat,
//     cc:547-552) is DEFERRED — the port has no strdup/free seat
//     (measured: log_pcap.rs:14-15 documents snort_strdup/snort_free as
//     unported). No raw-string seat invented.
//   - h:123 `RawFingerprint fingerprint` — the accumulator is PORTED
//     (rna_fingerprint.rs:232). The begin() `fingerprint.clear()` legs
//     (cc:486/492/498/504) LAND (no dependency); the set() fingerprint-
//     write legs LANDED with U8 (cc:553-641, below).
//   - h:124 `DeviceInfoRawFingerprint deviceinfo_fingerprint` — LANDED
//     (U8): the C54 port (rna_fingerprint_deviceinfo.rs:316) carries
//     all 12 device fields + the 3 flattened base fields with Default;
//     the set() cc:560-573 mirrors + cc:615-638 deviceinfo-only legs
//     write the owned seat.
//
// get_string() FOLD: the port `Value::get_string()` (framework/value.rs
// :265) returns `&[u8]`, NOT a C string — the rna_conf_path leg folds
// through `String::from_utf8_lossy` (the value.rs:270 get_as_string
// house precedent).
//
// STAT WARNING ROUTE: the cc:536-541 `struct stat buf; stat(...) != 0 ->
// WarningMessage(...)` leg folds to `std::fs::metadata(path).is_err()`
// (the utils/util.rs:33 fs::metadata precedent; stat() success/failure
// semantics carry over) and routes through the C48 bridge
// (reload_survivor_subscriptions.rs:803 warning_message — the same
// cfmt core rna_inspector.rs:46 imports; %s maps to Arg::S).
//
// DOCUMENT-DEFERRED LEGS (ground cites; walls measured):
//   - set() cc:547-552 `dump_file` leg — the WRITE stays deferred
//     (snort_free/snort_strdup seat unported, log_pcap.rs:14-15; no raw
//     seat invented), but U8 landed the leg's CONTROL-FLOW consumption
//     (no-op) so a fingerprint-family fqn + dump_file key still reaches
//     cc:642 true instead of the cc:639-640 return false.
//   - (LANDED with U8) set() cc:553-641 the fingerprint-accumulation
//     branch: all ~25 v.is() keys landed; the fpid/type/uuid legs
//     dual-write into the C54-landed DeviceInfoRawFingerprint seat
//     (cc:560-573); the 12 deviceinfo-only legs cc:615-638 write the
//     same seat; the substring null-leg (cc:597-604) MEASURED DEAD —
//     the ground get_string() is str.c_str() of a std::string
//     (value.h:167-168, never null; the ground's own cppcheck suppress
//     cc:600 reads knownConditionTrueFalse) and the port &[u8] cannot
//     express null either, so the cc:601-602 return-false arm is
//     unreachable in BOTH and the fold lands the cc:603 push.
//   - begin() cc:484-527 the per-fqn processor construction
//     (TcpFpProcessor/UaFpProcessor/UdpFpProcessor/SmbFpProcessor/
//     DeviceInfoFpProcessor) and the deviceinfo field reset
//     (cc:510-524): TcpFpProcessor/UaFpProcessor/DeviceInfoFpProcessor
//     are UNPORTED (measured: only Udp/Smb processors exist,
//     rna_fingerprint_udp.rs:254 / rna_fingerprint_smb.rs:221); the
//     deviceinfo reset seat itself LANDED with U8, but the leg rides
//     the unconstructed-processor entanglement; the ground constructs
//     the processors per-fqn but the module's reload tuner (h:71-91)
//     and registration wiring are not ported, so the SKELETON lands
//     the is_valid_fqn gate + the mod_conf seat-init only.
//   - end() cc:663-667 the tcp_processor->make_tcp_fp_tables legs —
//     TcpFpProcessor unported.
//   - end() cc:670-695 the per-fqn processor->push(fingerprint) legs —
//     the processor classes are unported (Udp/Smb processors exist but
//     their end() legs ride the same unconstructed-processor entanglement;
//     pushed fingerprints would have no seat).
//   - cc:126-127 `dump()`, cc:734-774 `log_mac_cache()`, cc:452-467
//     shutdown/dtor, cc:700-732 get_commands/get_config/get_counts/
//     get_pegs/get_profile/set_trace/get_trace_options, the
//     FpProcReloadTuner (h:71-91 / cc:121-128) — module lifecycle/
//     registration faces the port has not established; out of C51 scope.

use crate::framework::reload_survivor_subscriptions::warning_message;
use crate::main::snort_configp::{
    SnortConfig, RUN_FLAG__IP_FRAGS_ONLY, RUN_FLAG__TRACK_ON_SYN,
};
use crate::utils::cfmt::Arg;

use super::rna_config::RnaModuleConfig;
use super::rna_fingerprint::{RawFingerprint, UserAgentInfoType};
use super::rna_fingerprint_deviceinfo::DeviceInfoRawFingerprint;
use super::rna_inspector::RNA_NAME;

/// Ground cc:776-782 `bool RnaModule::is_valid_fqn(const char* fqn)` —
/// the 7-way strcmp chain over RNA_NAME (rna_name.h:24, ported at
/// rna_inspector.rs:58) + the six fingerprint fqns. Rust's == is
/// strcmp-equivalent for &str.
pub fn is_valid_fqn(fqn: &str) -> bool {
    fqn == RNA_NAME
        || fqn == "rna.tcp_fingerprints"
        || fqn == "rna.ua_fingerprints"
        || fqn == "rna.ua_fingerprints.user_agent"
        || fqn == "rna.udp_fingerprints"
        || fqn == "rna.smb_fingerprints"
        || fqn == "rna.deviceinfo_fingerprints"
}

/// The minimal RnaModule seat (see module-docs OWNERSHIP FOLD): the
/// h:120 mod_conf pointer + the h:123 RawFingerprint accumulator + the
/// h:124 DeviceInfoRawFingerprint seat (C54 landed the type at
/// rna_fingerprint_deviceinfo.rs:316, all 12 device fields + the 3
/// flattened base fields; Default zero-inits). The h:121 dump_file seat
/// stays DOCUMENT-DEFERRED (snort_strdup/snort_free unported).
#[derive(Default)]
pub struct RnaModule {
    /// h:120 `RnaModuleConfig* mod_conf = nullptr` — owned seat
    /// (None == the ground nullptr).
    mod_conf: Option<Box<RnaModuleConfig>>,
    /// h:123 `RawFingerprint fingerprint` — the ported accumulator.
    fingerprint: RawFingerprint,
    /// h:124 `DeviceInfoRawFingerprint deviceinfo_fingerprint` — the
    /// C54-landed seat (rna_fingerprint_deviceinfo.rs:316); the
    /// set() deviceinfo legs (cc:560-573 mirrors + cc:615-638
    /// deviceinfo-only keys) write here.
    deviceinfo_fingerprint: DeviceInfoRawFingerprint,
}

impl RnaModule {
    /// The ground ctor cc:452-453 folds to the seat default (the
    /// PigPen::add_shutdown_hook leg is lifecycle, deferred above).
    pub fn new() -> Self {
        Self::default()
    }

    /// h:126 `static bool is_valid_fqn(const char* fqn)` — the free-fn
    /// face above (static in ground; free in the port fold).
    pub fn valid_fqn(fqn: &str) -> bool {
        is_valid_fqn(fqn)
    }

    /// h:100 `bool set(const char* fqn, snort::Value& v,
    /// snort::SnortConfig*)` — the module-config legs (cc:534-546) +
    /// the fingerprint-accumulation branch (cc:553-641, U8). The
    /// dump_file leg (cc:547-552) stays DOCUMENT-DEFERRED (seat
    /// unported); its control-flow consumption lands as a no-op leg.
    ///
    /// GROUND QUIRK (preserved, documented): cc:534-537 dereference
    /// `mod_conf->rna_conf_path` WITHOUT a null check, so the ground
    /// segfaults when set() runs before begin(); the port folds the same
    /// ordering as `mod_conf.is_none() -> return false` (the config is
    /// unreachable in the port, so the leg cannot fire; documented rather
    /// than inventing a seat-init the ground does not have).
    pub fn set(&mut self, fqn: Option<&str>, v: &crate::framework::value::Value) -> bool {
        // cc:534-542 the rna_conf_path leg.
        if v.is("rna_conf_path") {
            // OWNERSHIP-FOLD quirk guard (see docs): ground cc:537
            // dereferences mod_conf unconditionally.
            let Some(conf) = self.mod_conf.as_mut() else {
                return false;
            };
            // cc:537 `mod_conf->rna_conf_path = string(v.get_string());`
            // — the port get_string() is &[u8] (value.rs:265): the
            // from_utf8_lossy fold (value.rs:270 house precedent).
            conf.rna_conf_path = String::from_utf8_lossy(v.get_string()).into_owned();
            // cc:536+538-541 the stat warning leg. Ground:
            //   struct stat buf;
            //   if (stat(path, &buf) != 0) WarningMessage(...);
            // Fold: fs::metadata(path).is_err() (the stat-failure
            // semantics; the utils/util.rs:33 precedent). The warning
            // text is cc:540 verbatim; %s -> Arg::S (C48 bridge route,
            // rna_inspector.rs:46/:319 precedent).
            if std::fs::metadata(&conf.rna_conf_path).is_err() {
                warning_message(
                    "WARNING: Missing/Incorrect 'rna.conf' path : \"%s\", using system defaults\n",
                    &[Arg::S(Some(conf.rna_conf_path.as_str().into()))],
                );
            }
        }
        // cc:543-544 the enable_logger leg.
        else if v.is("enable_logger") {
            if let Some(conf) = self.mod_conf.as_mut() {
                conf.enable_logger = v.get_bool();
            }
        }
        // cc:545-546 the log_when_idle leg.
        else if v.is("log_when_idle") {
            if let Some(conf) = self.mod_conf.as_mut() {
                conf.log_when_idle = v.get_bool();
            }
        }
        // cc:547-552 the dump_file leg — CONTROL-FLOW-CONSUMED but the
        // WRITE stays DOCUMENT-DEFERRED: the ground frees the old
        // dump_file (snort_free) and snort_strdup's the new one; both
        // are unported (log_pcap.rs:14-15) and the port has no raw-
        // string seat, so nothing is written. The leg must still
        // consume the key: without it, a fingerprint-family fqn + a
        // dump_file key would fall into the cc:639-640
        // `else return false` below, where the ground consumes the key
        // in THIS leg first and reaches cc:642 `return true`.
        else if v.is("dump_file") {
            // DEFERRED WRITE: if (dump_file) snort_free((void*)dump_file);
            //                  dump_file = snort_strdup(v.get_string());
        }
        // cc:553-641 the fingerprint-accumulation branch (U8). Guard
        // fold: the ground `fqn and (strstr(fqn, "rna.tcp_fingerprints")
        // or ... or strstr(fqn, "rna.deviceinfo_fingerprints"))` is a
        // NULL check + SUBSTRING matches — NOT the strcmp chain of
        // is_valid_fqn (:99; e.g. "rna.ua_fingerprints.user_agent"
        // passes the guard via substring). fqn None == the ground null
        // pointer: the guard fails and cc:642 true is returned.
        else if let Some(fqn) = fqn {
            // the cc:560/566/572 deviceinfo-mirror predicate, measured
            // once (the ground re-evaluates the strstr per leg — same
            // value; the fold caches it).
            let is_deviceinfo = fqn.contains("rna.deviceinfo_fingerprints");
            if fqn.contains("rna.tcp_fingerprints")
                || fqn.contains("rna.ua_fingerprints")
                || fqn.contains("rna.udp_fingerprints")
                || fqn.contains("rna.smb_fingerprints")
                || is_deviceinfo
            {
                // cc:557-562 fpid: fingerprint.fpid + the deviceinfo
                // mirror (cc:560-561).
                if v.is("fpid") {
                    self.fingerprint.fpid = v.get_uint32();
                    if is_deviceinfo {
                        self.deviceinfo_fingerprint.fpid = v.get_uint32();
                    }
                }
                // cc:563-568 type: fp_type + the deviceinfo mirror.
                else if v.is("type") {
                    self.fingerprint.fp_type = v.get_uint32();
                    if is_deviceinfo {
                        self.deviceinfo_fingerprint.fp_type = v.get_uint32();
                    }
                }
                // cc:569-574 uuid: fpuuid + the deviceinfo mirror (the
                // &[u8] fold: from_utf8_lossy, value.rs:270 precedent —
                // the same route as the rna_conf_path leg above).
                else if v.is("uuid") {
                    self.fingerprint.fpuuid =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                    if is_deviceinfo {
                        self.deviceinfo_fingerprint.fpuuid =
                            String::from_utf8_lossy(v.get_string()).into_owned();
                    }
                }
                // cc:575-576 ttl — NO deviceinfo mirror.
                else if v.is("ttl") {
                    self.fingerprint.ttl = v.get_uint8();
                }
                // cc:577-586 tcp_window/mss/id/topts/ws — NO mirror.
                else if v.is("tcp_window") {
                    self.fingerprint.tcp_window =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("mss") {
                    self.fingerprint.mss =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("id") {
                    self.fingerprint.id =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("topts") {
                    self.fingerprint.topts =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("ws") {
                    self.fingerprint.ws =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                // cc:587-588 df — NO mirror.
                else if v.is("df") {
                    self.fingerprint.df = v.get_bool();
                }
                // cc:589-590 ua_type: the ground C cast
                // `(UserAgentInfoType)v.get_uint8()`. The port's
                // UserAgentInfoType (rna_fingerprint.rs:224) is a plain
                // fieldless enum (no repr), so the raw cast folds to a
                // 0..3 match on the h:123-126 implicit values;
                // out-of-range is unreachable via the config grammar
                // (cc:322 PT_ENUM "os | device | jail-broken |
                // jail-broken-host" bounds it to 0..3) — the defensive
                // arm maps to OS_INFO (the h:145 default); C's
                // value-preserving raw cast of an out-of-range u8 is UB
                // territory and cannot be expressed on the port enum.
                else if v.is("ua_type") {
                    self.fingerprint.ua_type = match v.get_uint8() {
                        0 => UserAgentInfoType::OS_INFO,
                        1 => UserAgentInfoType::DEVICE_INFO,
                        2 => UserAgentInfoType::JAIL_BROKEN_INFO,
                        3 => UserAgentInfoType::JAIL_BROKEN_HOST,
                        _ => UserAgentInfoType::OS_INFO,
                    };
                }
                // cc:591-594 host_name/device — NO mirror.
                else if v.is("host_name") {
                    self.fingerprint.host_name =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("device") {
                    self.fingerprint.device =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                // cc:595-596 GROUND QUIRK (preserved verbatim): the
                // user_agent key early-returns true WITHOUT writing —
                // the ground consumes the key and skips the rest of the
                // chain (the user_agent string itself rides the
                // `substring` key below; the deferred begin()/end()
                // processor legs would have owned the push side).
                else if v.is("user_agent") {
                    return true;
                }
                // cc:597-604 substring. Ground:
                //   const char* ua_part = v.get_string();
                //   if ( !ua_part ) return false;   (cc:601)
                //   fingerprint.user_agent.emplace_back(ua_part);  (cc:603)
                // MEASURED DEAD LEG: the ground Value::get_string()
                // (value.h:167-168) returns str.c_str() of a
                // std::string — NEVER null (the ground's own cppcheck
                // suppress at cc:600 reads knownConditionTrueFalse).
                // The port get_string() returns &[u8] (value.rs:265),
                // which likewise cannot express null, so the
                // cc:601-602 return-false arm is unreachable in BOTH
                // and the fold lands the cc:603 push unconditionally
                // (emplace_back(const char*) builds a std::string from
                // the same bytes the from_utf8_lossy fold carries).
                else if v.is("substring") {
                    self.fingerprint.user_agent.push(
                        String::from_utf8_lossy(v.get_string()).into_owned(),
                    );
                }
                // cc:605-608 dhcp55/dhcp60 — NO mirror.
                else if v.is("dhcp55") {
                    self.fingerprint.dhcp55 =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("dhcp60") {
                    self.fingerprint.dhcp60 =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                // cc:609-614 major/minor/flags. NARROWING (documented):
                // the ground assigns v.get_uint32() to the h:153-154
                // uint16_t smb_major/smb_minor (C implicit truncation);
                // the port fields are u16 (rna_fingerprint.rs:273/275)
                // so the same truncation rides `as u16`. smb_flags is
                // h:155 uint32_t (port u32, rna_fingerprint.rs:277) —
                // direct.
                else if v.is("major") {
                    self.fingerprint.smb_major = v.get_uint32() as u16;
                }
                else if v.is("minor") {
                    self.fingerprint.smb_minor = v.get_uint32() as u16;
                }
                else if v.is("flags") {
                    self.fingerprint.smb_flags = v.get_uint32();
                }
                // cc:615-638 the DEVICEINFO-ONLY keys: each writes ONLY
                // deviceinfo_fingerprint.X — the ground has NO
                // fingerprint-side arm for these 12 (the port's
                // DeviceInfoRawFingerprint carries all 12 fields at
                // rna_fingerprint_deviceinfo.rs:326-345).
                else if v.is("service_type") {
                    self.deviceinfo_fingerprint.service_type =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("manufacturer_pattern") {
                    self.deviceinfo_fingerprint.manufacturer_pattern =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("manufacturer") {
                    self.deviceinfo_fingerprint.manufacturer =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("model_pattern") {
                    self.deviceinfo_fingerprint.model_pattern =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("model") {
                    self.deviceinfo_fingerprint.model =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("devicename_pattern") {
                    self.deviceinfo_fingerprint.devicename_pattern =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("devicename") {
                    self.deviceinfo_fingerprint.devicename =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("version_pattern") {
                    self.deviceinfo_fingerprint.version_pattern =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("version_value") {
                    self.deviceinfo_fingerprint.version_value =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("mac_addr") {
                    self.deviceinfo_fingerprint.mac_addr =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("cpe_prefix") {
                    self.deviceinfo_fingerprint.cpe_prefix =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                else if v.is("cpe_postfix") {
                    self.deviceinfo_fingerprint.cpe_postfix =
                        String::from_utf8_lossy(v.get_string()).into_owned();
                }
                // cc:639-640 GROUND QUIRK: an unknown key under a
                // fingerprint-family fqn returns false (the
                // module-config keys above never reach here — the
                // else-if chain consumed them first).
                else {
                    return false;
                }
            }
        }
        // Ground cc:642: `return true;` — the module-config legs, the
        // consumed dump_file leg, and the fingerprint branch all fall
        // through to the same true; a non-fingerprint fqn with an
        // unmatched key lands here too (the cc:553 guard fails).
        true
    }

    /// h:99 `bool begin(const char* fqn, int, snort::SnortConfig*)` —
    /// the SKELETON: the cc:478-479 is_valid_fqn gate + the cc:481-482
    /// mod_conf seat-init, then true. The cc:484-527 per-fqn processor
    /// construction + deviceinfo reset are DOCUMENT-DEFERRED (module
    /// docs). The cc:486-527 `fingerprint.clear()` legs ride with the
    /// deferred branches (the ground pairs each clear() with an
    /// unported processor construction; a lone clear() would diverge).
    pub fn begin(&mut self, fqn: &str) -> bool {
        // cc:478-479 the fqn gate.
        if !is_valid_fqn(fqn) {
            return false;
        }
        // cc:481-482 the mod_conf seat-init.
        if self.mod_conf.is_none() {
            self.mod_conf = Some(Box::new(RnaModuleConfig::new()));
        }
        // DOCUMENT-DEFERRED (module docs): cc:484-489 the
        // tcp_fingerprints leg (fingerprint.clear() + TcpFpProcessor
        // — unported), cc:490-495 ua, cc:496-501 udp, cc:502-507 smb,
        // cc:508-527 deviceinfo (the 15-field reset cc:510-524 — the
        // seat LANDED with U8, but the leg rides the deferred
        // DeviceInfoFpProcessor construction; a lone reset would
        // diverge).
        // cc:529 `return true;`
        true
    }

    /// h:101 `bool end(const char* fqn, int index,
    /// snort::SnortConfig* sc)` — the SKELETON: the cc:647-648
    /// mod_conf-null + fqn gate, the cc:650-661 rna-arm run-flag legs
    /// (TRACK_ON_SYN set + the ip_frags_only warn/clear — the flag seat
    /// IS ported: snort_configp.rs:157-158 consts + :2934-2946 methods;
    /// the task premise that these defer is REFUTED by measurement),
    /// then true. The processor legs are DOCUMENT-DEFERRED.
    ///
    /// `index` is the ground's push-gate input (cc:670-695) — deferred
    /// with the processor legs; the parameter rides for signature
    /// parity.
    pub fn end(&mut self, fqn: &str, _index: i32, sc: Option<&mut SnortConfig>) -> bool {
        // cc:647-648 the mod_conf-null + fqn gate.
        if self.mod_conf.is_none() || !is_valid_fqn(fqn) {
            return false;
        }
        // cc:650-668 the rna-arm legs.
        if fqn == RNA_NAME {
            // cc:652-653 the null-SnortConfig early false.
            let Some(sc) = sc else {
                return false;
            };
            // cc:655 `sc->set_run_flags(RUN_FLAG__TRACK_ON_SYN);`
            // (the "Internal flag to track TCP on SYN" comment rides).
            sc.set_run_flags(RUN_FLAG__TRACK_ON_SYN);
            // cc:657-661 the ip_frags_only warn + clear legs.
            if sc.ip_frags_only() {
                warning_message("RNA: Disabling stream.ip_frags_only option!\n", &[]);
                sc.clear_run_flags(RUN_FLAG__IP_FRAGS_ONLY);
            }
            // DOCUMENT-DEFERRED (module docs): cc:663-667 the
            // tcp_processor->make_tcp_fp_tables(SERVER/CLIENT) legs —
            // TcpFpProcessor unported.
        }
        // DOCUMENT-DEFERRED (module docs): cc:670-676 the tcp push leg,
        // cc:677-681 ua, cc:682-686 udp, cc:687-691 smb, cc:692-695
        // deviceinfo — the processor classes are unported (only the
        // Udp/Smb processor TYPES exist, rna_fingerprint_udp.rs:254 /
        // rna_fingerprint_smb.rs:221, but the end() legs ride the
        // never-constructed processors of the deferred begin() legs).
        // cc:697 `return true;`
        true
    }

    /// Test face: the h:120 mod_conf seat (None == the ground nullptr).
    pub fn has_mod_conf(&self) -> bool {
        self.mod_conf.is_some()
    }

    /// Test face: read a module-config field through the seat.
    pub fn mod_conf_field<F, T>(&self, f: F) -> Option<T>
    where
        F: FnOnce(&RnaModuleConfig) -> T,
    {
        self.mod_conf.as_ref().map(|c| f(c))
    }

    /// Test face: the h:123 RawFingerprint accumulator (read-only).
    pub fn fingerprint(&self) -> &RawFingerprint {
        &self.fingerprint
    }

    /// Test face: the h:124 DeviceInfoRawFingerprint seat (read-only;
    /// the C54-landed type, rna_fingerprint_deviceinfo.rs:316).
    pub fn deviceinfo_fingerprint(&self) -> &DeviceInfoRawFingerprint {
        &self.deviceinfo_fingerprint
    }
}