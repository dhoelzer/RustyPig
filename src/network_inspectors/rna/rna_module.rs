// rna_module.rs — the dependency-free core of network_inspectors/rna/rna_module.cc.
//
// Ground: network_inspectors/rna/rna_module.cc — 849 L, md5
// 21227c2d2faa833f65ab9b64f5f2ac54 (re-measured 2026-12-25); the header
// rna_module.h — 130 L, md5 722799f9bf8c1c5ecb1ff78ff2bd2419.
//
// SCOPE (C51 — the module's dependency-free core; unit 7 of the rna
// campaign): the is_valid_fqn gate (cc:776-782), the set() module-config
// legs (cc:534-546: rna_conf_path + stat warning, enable_logger,
// log_when_idle), the begin()/end() fqn gates with the mod_conf seat
// (cc:476-482 / cc:645-648), and the end() rna-arm run-flag legs
// (cc:650-661). Everything entangled with the UNPORTED processors, the
// deviceinfo fingerprint or the strdup/free dump-file seat is
// DOCUMENT-DEFERRED below with ground cites.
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
//     write legs defer (below).
//   - h:124 `DeviceInfoRawFingerprint deviceinfo_fingerprint` is DEFERRED
//     — the ground class lives in rna_fingerprint_deviceinfo.h and the
//     port file (rna_fingerprint_deviceinfo.rs) is an 11-L stub; the
//     deviceinfo field set the set()/begin() deviceinfo legs touch
//     (service_type/manufacturer/model/devicename/version/mac_addr/
//     cpe_prefix/cpe_postfix + fpid/fp_type/fpuuid) has no Rust seat.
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
//   - set() cc:547-552 `dump_file` leg — snort_free/snort_strdup seat
//     unported (see OWNERSHIP FOLD above).
//   - set() cc:553-641 the fingerprint-accumulation branch (~25 v.is()
//     keys): the `fingerprint.*` writes ride the PORTED RawFingerprint
//     but are deferred as ONE branch because (a) the fpid/type/uuid legs
//     dual-write into the unported DeviceInfoRawFingerprint (cc:560-573),
//     (b) the 10 deviceinfo-only legs cc:615-638 need the unported
//     DeviceInfoRawFingerprint seat, and (c) the substring null-leg
//     (cc:597-604) returns false on a C null `v.get_string()` — the port
//     get_string() returns &[u8] and CANNOT express null, so the leg has
//     no faithful fold yet.
//   - begin() cc:484-527 the per-fqn processor construction
//     (TcpFpProcessor/UaFpProcessor/UdpFpProcessor/SmbFpProcessor/
//     DeviceInfoFpProcessor) and the deviceinfo field reset
//     (cc:510-524): TcpFpProcessor/UaFpProcessor/DeviceInfoFpProcessor
//     are UNPORTED (measured: only Udp/Smb processors exist,
//     rna_fingerprint_udp.rs:254 / rna_fingerprint_smb.rs:221) and the
//     deviceinfo reset needs the unported seat; the ground constructs the
//     processors per-fqn but the module's reload tuner (h:71-91) and
//     registration wiring are not ported, so the SKELETON lands the
//     is_valid_fqn gate + the mod_conf seat-init only.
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
use super::rna_fingerprint::RawFingerprint;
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
/// h:120 mod_conf pointer + the h:123 RawFingerprint accumulator. The
/// h:121 dump_file and h:124 deviceinfo_fingerprint seats are
/// DOCUMENT-DEFERRED (unported walls).
#[derive(Default)]
pub struct RnaModule {
    /// h:120 `RnaModuleConfig* mod_conf = nullptr` — owned seat
    /// (None == the ground nullptr).
    mod_conf: Option<Box<RnaModuleConfig>>,
    /// h:123 `RawFingerprint fingerprint` — the ported accumulator.
    fingerprint: RawFingerprint,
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
    /// snort::SnortConfig*)` — the MODULE-CONFIG legs only (cc:534-546);
    /// the dump_file + fingerprint branches are DOCUMENT-DEFERRED
    /// (module docs).
    ///
    /// GROUND QUIRK (preserved, documented): cc:534-537 dereference
    /// `mod_conf->rna_conf_path` WITHOUT a null check, so the ground
    /// segfaults when set() runs before begin(); the port folds the same
    /// ordering as `mod_conf.is_none() -> return false` (the config is
    /// unreachable in the port, so the leg cannot fire; documented rather
    /// than inventing a seat-init the ground does not have).
    pub fn set(&mut self, _fqn: Option<&str>, v: &crate::framework::value::Value) -> bool {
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
        // DOCUMENT-DEFERRED (module docs):
        //   cc:547-552 the dump_file leg (snort_free/snort_strdup seat
        //   unported); cc:553-641 the fingerprint-accumulation branch
        //   (DeviceInfoRawFingerprint unported; the substring null-leg
        //   has no &[u8] fold).
        // Ground cc:642: `return true;` — the unmatched-key fall-through
        // lands the same true (the deferred fingerprint branch's cc:640
        // `return false` rides with the branch).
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
        // cc:508-527 deviceinfo (the 15-field reset cc:510-524 +
        // DeviceInfoFpProcessor — unported seat).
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
}