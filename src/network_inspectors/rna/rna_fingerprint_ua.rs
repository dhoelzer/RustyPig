//! rna_fingerprint_ua — the UA/jail-broken fingerprint face (C53 data face
//! + the U9g MPSE/match legs over the U9e SearchTool).
//!
//! Ground (verified md5/line identity, twin-pinned):
//! * network_inspectors/rna/rna_fingerprint_ua.h   89 L /
//!   md5 0482ec1228182422d5dd972a4482c869
//! * network_inspectors/rna/rna_fingerprint_ua.cc 215 L /
//!   md5 66d040e72b0fec2e23505b86379cc82b
//!
//! LANDED (the data face):
//! * [`UaFingerprint`] (h:34-44) — own fields user_agent/host_name/device
//!   (h:37-39) + part_num/total_parts (h:40-41, NSDMI 0) + the three
//!   flattened `FpFingerprint` base fields the UA face touches
//!   (fpid/fp_type/fpuuid).
//! * [`UaFingerprint::eq`] — hand-impl PartialEq mirroring the ground
//!   `operator==` (cc:46-49), which compares ONLY fpid, part_num,
//!   total_parts.
//! * [`UaFpProcessor`] (h:46-82) — the four vectors (h:73-76), the four
//!   push_* emplace legs (h:60-70), [`UaFpProcessor::has_pattern`]
//!   (h:51-52 — NOW the real seat check, see the U9g legs below), and the
//!   [`UaFpProcessor::push`] dispatch (cc:59-102).
//! * The thread-local processor seat (cc:34-44):
//!   [`get_ua_fp_processor`] / [`set_ua_fp_processor`].
//! * Flat fp_type consts [`FP_TYPE_MOBILE`] = 9 / [`FP_TYPE_USERAGENT`]
//!   = 13 (rna_fingerprint.h:55/:59) — C55 update: the base `FpType` enum
//!   is now ported (rna_fingerprint.rs) as the single canonical home; these
//!   face consts DELEGATE (`FpType::MOBILE as u32` / `FpType::USERAGENT as
//!   u32`) and keep their face homes so the C53 twin imports stay stable.
//!
//! LANDED (the U9g MPSE/match legs, over the real U9e SearchTool):
//! * The four `SearchTool*` seats (h:78-81) as owned `Option<SearchTool>`
//!   (the U9f deviceinfo fold, rna_fingerprint_deviceinfo.rs:392-397): the
//!   ground dtor cc:51-57 `delete os_mpse; ...` rides `Drop` — each owned
//!   `SearchTool` drops through its own `Drop` (search_tool.rs:577-589, the
//!   `AC_FULL_API.dtor` leg) — NO explicit `Drop` impl on the processor.
//! * [`UaFpProcessor::make_mpse`] — cc:104-147 (h:54): the four
//!   `!seat and !fps.empty()` rebuild guards (the INVERSE polarity of the
//!   deviceinfo cc:97 ground bug — see the make_mpse doc).
//! * [`match_ua_part`] — cc:149-158: the MpseMatch find_all callback
//!   (id -> `*const UaFingerprint`, data -> `Vec<*const UaFingerprint>`
//!   out-vector, dedup via the h:34-44 PartialEq, return 0).
//! * [`compare_parts`] — cc:160-166: the `(fpid, part_num)` sort key
//!   (the ground `struct CompareParts::operator()`).
//! * [`search_ua_fp`] — cc:168-198: the find_all + sort + part_num walk.
//! * [`UaFpProcessor::match_mpse`] — cc:200-215 (h:56): the four-seat
//!   match walk; the out-params fold per the U3/U4 return-tuple precedent
//!   (see the OUT-PARAM-FOLD note below).
//! * [`UaFpProcessor::has_pattern`] (h:51-52) — NOW the REAL seat check
//!   (`os_mpse.is_some()`), replacing the DOCUMENT-DEFERRED `false`.
//!
//! FLATTEN (the CITED-DEV decision, C48/C49/C52 precedent):
//!   ground h:34 `class SO_PUBLIC UaFingerprint : public FpFingerprint`.
//!   (rna_fingerprint.h:40-79) was NOT ported at this face's landing
//!   (CITED-DEV) — C55 has since ported it (rna_fingerprint.rs
//!   `FpFingerprint` + `FpType`); the flatten stays as-is (the face's
//!   choice, the face's unit). The UA face touches exactly THREE base
//!   fields: fpid (cc:66/79), fp_type (cc:68/86/92/97), fpuuid (cc:67/80).
//!   `ttl` is NEVER touched by this face (MEASURED: zero `ttl` references
//!   in the whole .cc) and is NOT carried.
//!
//! operator==-EQ-FOLD (the MEASURED ground quirk — CONFIRMED, not refuted):
//!   cc:46-49 `return fpid == y.fpid and part_num == y.part_num and
//!   total_parts == y.total_parts;` — user_agent/host_name/device/fp_type/
//!   fpuuid are NEVER compared. Two UaFingerprints differing ONLY in
//!   user_agent are `==` in the ground; the port mirrors this EXACTLY
//!   (hand-impl PartialEq over the 3 compared fields).
//!
//! OUT-PARAM FOLD (LANDED, the U3/U4 return-tuple precedent, the U9f
//! deviceinfo fold — see rna_fingerprint_deviceinfo.rs:130-160): the
//! ground `match_mpse` out-params `const UaFingerprint*&` / `const
//! char*&` point INTO the processor's vectors (cc:204 `search_ua_fp`
//! returns `&fp` from `os_fps`) and the ground caller
//! (rna_app_discovery.cc:452-455) keeps `device_info` past the call
//! scope. The Rust fold returns an owned `(Option<UaFingerprint>,
//! Option<String>, bool)` TUPLE (the U3/U4 precedent,
//! host_tracker.rs:1833-:1848 `get_vlan_details` / `copy_data` — "Rust
//! has no out-param idiom"); the pointers never escape the call, so the
//! owned fold is faithful (the strings are cloned out of the live
//! vectors before the return).
//!
//! DOCUMENT-DEFERRED LEGS (ground cites; NOT landed):
//! * `MAX_USER_AGENT_DEVICES 16` — h:29 `#define`: MEASURED: NOT used in
//!   this face (ground usage: rna_app_discovery.cc:458 only —
//!   `device_info, MAX_USER_AGENT_DEVICES)`; the UA face never references
//!   it). Deferred with this cite.
//!
//! The `~UaFpProcessor` dtor (cc:51-57, h:49) is LANDED as the owned-field
//! `Drop` ride (see the UaFpProcessor doc) — no separate leg.

use std::os::raw::{c_int, c_void};

use crate::network_inspectors::rna::rna_fingerprint::{FpType, RawFingerprint, UserAgentInfoType};
use crate::search_engines::search_tool::SearchTool;

/// Ground `FpFingerprint::FpType::FP_TYPE_MOBILE` (rna_fingerprint.h:55,
/// `FP_TYPE_MOBILE = 9;`) — used by the UA push dispatch at
/// rna_fingerprint_ua.cc:68 (JAIL_BROKEN_HOST), :92 (DEVICE_INFO) and
/// :97 (else/jail-broken). C55 update: the base now carries the full
/// [`FpType`] enum (rna_fingerprint.rs) as the SINGLE canonical home; this
/// const keeps its face home (the C53 twin imports it BY NAME) but
/// DELEGATES value-for-value — the initializer IS the enum discriminant.
pub const FP_TYPE_MOBILE: u32 = FpType::MOBILE as u32;

/// Ground `FpFingerprint::FpType::FP_TYPE_USERAGENT`
/// (rna_fingerprint.h:59, `FP_TYPE_USERAGENT = 13;`) — used by the UA
/// push dispatch at rna_fingerprint_ua.cc:86 (OS_INFO). Same C55
/// delegation as [`FP_TYPE_MOBILE`]: the [`FpType`] enum is the single
/// source of truth; this face home is an alias-only const.
pub const FP_TYPE_USERAGENT: u32 = FpType::USERAGENT as u32;

/// Ground `class SO_PUBLIC UaFingerprint : public FpFingerprint`
/// (rna_fingerprint_ua.h:34-44).
///
/// The three `FpFingerprint` base fields the UA face touches ride
/// FLATTENED (CITED-DEV — see the module FLATTEN note); the base's `ttl`
/// is never touched by this face and is NOT carried. Then the five own
/// fields (h:37-41, NSDMI defaults: strings "", part_num/total_parts 0).
#[derive(Debug, Clone, Default)]
pub struct UaFingerprint {
    /// Flattened base `uint32_t fpid = 0;` (rna_fingerprint.h:65) —
    /// written at cc:66/79, compared at cc:48.
    pub fpid: u32,
    /// Flattened base `uint32_t fp_type = 0;` (rna_fingerprint.h:66) —
    /// written at cc:68/86/92/97; NEVER compared (cc:46-49).
    pub fp_type: u32,
    /// Flattened base `std::string fpuuid;` (rna_fingerprint.h:67) —
    /// written at cc:67/80; NEVER compared.
    pub fpuuid: String,
    /// h:37 `std::string user_agent;` — written at cc:81; NEVER compared.
    pub user_agent: String,
    /// h:38 `std::string host_name;` — written at cc:69; NEVER compared.
    pub host_name: String,
    /// h:39 `std::string device;` — written at cc:91; NEVER compared.
    pub device: String,
    /// h:40 `uint32_t part_num = 0;` — written at cc:70/82; compared at
    /// cc:48.
    pub part_num: u32,
    /// h:41 `uint32_t total_parts = 0;` — written at cc:71/83; compared
    /// at cc:48.
    pub total_parts: u32,
}

impl UaFingerprint {
    /// Ground h:34 default ctor (no user-declared ctor; every field rides
    /// its NSDMI default).
    pub fn new() -> Self {
        Self::default()
    }
}

/// Ground `operator==` (cc:46-49): `return fpid == y.fpid and
/// part_num == y.part_num and total_parts == y.total_parts;` — the THREE
/// measured fields only. The ground quirk (user_agent/host_name/device/
/// fp_type/fpuuid NEVER compared) is mirrored EXACTLY: fingerprints
/// differing only in user_agent are `==` here, exactly as in the ground.
/// (The ground's match_ua_part cc:154-155 consumes this compare.)
impl PartialEq for UaFingerprint {
    fn eq(&self, other: &Self) -> bool {
        self.fpid == other.fpid
            && self.part_num == other.part_num
            && self.total_parts == other.total_parts
    }
}

/// Ground `class SO_PUBLIC UaFpProcessor` (rna_fingerprint_ua.h:46-82) —
/// the data face + the U9g MPSE/match legs. The four `SearchTool*` seats
/// (h:78-81) are owned `Option<SearchTool>` (the U9f deviceinfo fold,
/// rna_fingerprint_deviceinfo.rs:392-397): null (`None`) until
/// [`UaFpProcessor::make_mpse`] builds them; the ground dtor cc:51-57
/// `delete os_mpse; delete device_mpse; delete jb_mpse; delete
/// jb_host_mpse;` rides the owned-field `Drop` (each `SearchTool` drops
/// through its own `Drop`, search_tool.rs:577-589 — the `AC_FULL_API.dtor`
/// leg = the ground `delete mpsegrp;` → `delete normal_mpse`), so NO
/// explicit `Drop` impl is needed here.
#[derive(Default)]
pub struct UaFpProcessor {
    /// h:73 `std::vector<UaFingerprint> os_fps;` — the OS/user-agent set.
    os_fps: Vec<UaFingerprint>,
    /// h:74 `std::vector<UaFingerprint> device_fps;` — the device set.
    device_fps: Vec<UaFingerprint>,
    /// h:75 `std::vector<UaFingerprint> jb_fps;` — the jail-broken set.
    jb_fps: Vec<UaFingerprint>,
    /// h:76 `std::vector<UaFingerprint> jb_host_fps;` — the jail-broken
    /// host set.
    jb_host_fps: Vec<UaFingerprint>,
    /// h:78 `snort::SearchTool* os_mpse = nullptr;` — owned by value
    /// (the U9f fold). Null until [`UaFpProcessor::make_mpse`] builds it;
    /// drops through `SearchTool::drop` (the ground cc:53 `delete
    /// os_mpse;` leg).
    os_mpse: Option<SearchTool>,
    /// h:79 `snort::SearchTool* device_mpse = nullptr;` — owned by value;
    /// the ground cc:54 `delete device_mpse;` leg.
    device_mpse: Option<SearchTool>,
    /// h:80 `snort::SearchTool* jb_mpse = nullptr;` — owned by value;
    /// the ground cc:55 `delete jb_mpse;` leg.
    jb_mpse: Option<SearchTool>,
    /// h:81 `snort::SearchTool* jb_host_mpse = nullptr;` — owned by value;
    /// the ground cc:56 `delete jb_host_mpse;` leg.
    jb_host_mpse: Option<SearchTool>,
}

impl UaFpProcessor {
    /// Ground h:51-52 (inline) `bool has_pattern() { return os_mpse !=
    /// nullptr; }` — NOW the REAL seat check: the U9g `make_mpse` leg
    /// builds `os_mpse`, so the ground's null check reads as `is_some()`
    /// (was the hardcoded `false` while the MPSE legs were
    /// DOCUMENT-DEFERRED — the U9f deviceinfo fold,
    /// rna_fingerprint_deviceinfo.rs:467-474).
    pub fn has_pattern(&self) -> bool {
        self.os_mpse.is_some()
    }

    /// Ground cc:59-102 `void UaFpProcessor::push(const RawFingerprint&
    /// rfp)` — the dispatch, ported EXACTLY:
    /// * cc:61-73 JAIL_BROKEN_HOST leg: empty host_name -> return
    ///   (cc:63-64); else build uafp {fpid, fpuuid, fp_type=
    ///   FP_TYPE_MOBILE, host_name, part_num=0, total_parts=1} and
    ///   push_jb_host (cc:65-72).
    /// * cc:74-101 else leg: for each user_agent string (cc:76-100)
    ///   build uafp {fpid, fpuuid, user_agent[i], part_num=i,
    ///   total_parts=user_agent.size()}; then OS_INFO -> fp_type=
    ///   FP_TYPE_USERAGENT + push_agent (cc:84-88); DEVICE_INFO ->
    ///   device=rfp.device + fp_type=FP_TYPE_MOBILE + push_device
    ///   (cc:89-94); else (JAIL_BROKEN_INFO) -> fp_type=FP_TYPE_MOBILE +
    ///   push_jb (cc:95-99).
    /// No WarningMessage anywhere in the ground face (MEASURED: cc:59-102
    /// carries none) — no warning leg here either.
    pub fn push(&mut self, rfp: &RawFingerprint) {
        if rfp.ua_type == UserAgentInfoType::JAIL_BROKEN_HOST {
            // cc:63-64: empty host_name -> no push.
            if rfp.host_name.is_empty() {
                return;
            }
            let mut uafp = UaFingerprint::new();
            uafp.fpid = rfp.fpid; // cc:66
            uafp.fpuuid = rfp.fpuuid.clone(); // cc:67
            uafp.fp_type = FP_TYPE_MOBILE; // cc:68
            uafp.host_name = rfp.host_name.clone(); // cc:69
            uafp.part_num = 0; // cc:70
            uafp.total_parts = 1; // cc:71
            self.push_jb_host(uafp); // cc:72
        } else {
            // cc:76 `for (size_t i = 0; i < rfp.user_agent.size(); ++i)`
            // — the ground's size_t index lands as u32 (the port's
            // part_num/total_parts are u32 per h:40-41).
            for (i, ua) in rfp.user_agent.iter().enumerate() {
                let mut uafp = UaFingerprint::new();
                uafp.fpid = rfp.fpid; // cc:79
                uafp.fpuuid = rfp.fpuuid.clone(); // cc:80
                uafp.user_agent = ua.clone(); // cc:81
                uafp.part_num = i as u32; // cc:82
                uafp.total_parts = rfp.user_agent.len() as u32; // cc:83
                if rfp.ua_type == UserAgentInfoType::OS_INFO {
                    uafp.fp_type = FP_TYPE_USERAGENT; // cc:86
                    self.push_agent(uafp); // cc:87
                } else if rfp.ua_type == UserAgentInfoType::DEVICE_INFO {
                    uafp.device = rfp.device.clone(); // cc:91
                    uafp.fp_type = FP_TYPE_MOBILE; // cc:92
                    self.push_device(uafp); // cc:93
                } else {
                    uafp.fp_type = FP_TYPE_MOBILE; // cc:97
                    self.push_jb(uafp); // cc:98
                }
            }
        }
    }

    /// Ground h:60-61 (inline) `void push_agent(const UaFingerprint&
    /// uafp) { os_fps.emplace_back(uafp); }` — append to os_fps. The
    /// ground takes a const ref and emplaces a COPY; the Rust fold takes
    /// the fingerprint by value (move in) — the append semantics are
    /// identical (C49 push_dhcp_fp precedent, rna_fingerprint_udp.rs:
    /// :276-282).
    pub fn push_agent(&mut self, uafp: UaFingerprint) {
        self.os_fps.push(uafp);
    }

    /// Ground h:63-64 (inline) `void push_device(const UaFingerprint&
    /// uafp) { device_fps.emplace_back(uafp); }` — append to device_fps.
    pub fn push_device(&mut self, uafp: UaFingerprint) {
        self.device_fps.push(uafp);
    }

    /// Ground h:66-67 (inline) `void push_jb(const UaFingerprint& uafp)
    /// { jb_fps.emplace_back(uafp); }` — append to jb_fps.
    pub fn push_jb(&mut self, uafp: UaFingerprint) {
        self.jb_fps.push(uafp);
    }

    /// Ground h:69-70 (inline) `void push_jb_host(const UaFingerprint&
    /// uafp) { jb_host_fps.emplace_back(uafp); }` — append to
    /// jb_host_fps.
    pub fn push_jb_host(&mut self, uafp: UaFingerprint) {
        self.jb_host_fps.push(uafp);
    }

    /// Read face for os_fps (h:73; ground-private, but the twin needs the
    /// vector to assert the push dispatch — accessor per the C52
    /// `get_tcp_fps` precedent, rna_fingerprint_tcp.rs).
    pub fn get_os_fps(&self) -> &[UaFingerprint] {
        &self.os_fps
    }

    /// Read face for device_fps (h:74; accessor per C52 get_tcp_fps).
    pub fn get_device_fps(&self) -> &[UaFingerprint] {
        &self.device_fps
    }

    /// Read face for jb_fps (h:75; accessor per C52 get_tcp_fps).
    pub fn get_jb_fps(&self) -> &[UaFingerprint] {
        &self.jb_fps
    }

    /// Read face for jb_host_fps (h:76; accessor per C52 get_tcp_fps).
    pub fn get_jb_host_fps(&self) -> &[UaFingerprint] {
        &self.jb_host_fps
    }

    /// Ground cc:104-147 `void UaFpProcessor::make_mpse(bool priority)`
    /// (h:54). Builds the four `SearchTool` pattern sets
    /// (os_mpse/device_mpse/jb_mpse/jb_host_mpse) from the four vectors.
    ///
    /// GUARD POLARITY (the brief :27-29, MEASURED against ground): the
    /// four guards are `!seat and !fps.empty()` — the seat is rebuilt IFF
    /// it is null AND the set is non-empty. This is the INVERSE polarity
    /// of the deviceinfo cc:97 ground bug (`service_type_mpse or
    /// service_type_fps.empty()` early-return). Ported VERBATIM — do NOT
    /// "fix" either (brief :69-70).
    ///
    /// HOUSE FOLD (the ground zero-arg `new SearchTool` reads
    /// `SnortConfig::get_conf()` internally — search_tool.cc:36-52; the
    /// port threads the config EXPLICITLY per the U9f deviceinfo fold,
    /// rna_fingerprint_deviceinfo.rs:491-506): `fp = null` +
    /// `offload_limit = 99999` (the verified ground default,
    /// snort_configp.rs:595) + `multi_match = true` (the ground `SearchTool`
    /// default ctor arg, search_tool.h:41 `SearchTool(bool multi_match =
    /// true, ...)`) + `override_method = None`. With `fp = null` +
    /// `override = None`, `SearchTool::new` resolves method to `"ac_full"`
    /// (the mpse_batch.rs:287-290 guard never derefs `fp`). The engine seat
    /// requires the ac_full plugin registered + `acf_init()`; the twin rides
    /// that bootstrap (ensure_ua_engine, tests/search_tool_parity_test.rs:236-251).
    ///
    /// The ground `add` char* overload (cc:120/128/136/144) defaults
    /// `no_case = true, literal = true` (search_tool.h:45-49); the Rust
    /// `add` face takes them EXPLICITLY, so both ride `true`. The pattern id
    /// (`&fp` / `&fp` for the host seat) folds to the fingerprint's
    /// `*const UaFingerprint` `*mut c_void` seat (the match_ua_part cast-back).
    pub fn make_mpse(&mut self, priority: bool) {
        // cc:106-114: if (priority) { delete os_mpse; delete device_mpse;
        // delete jb_mpse; delete jb_host_mpse; os_mpse = device_mpse =
        // jb_mpse = jb_host_mpse = nullptr; } — Rust folds the four deletes
        // + the quadruple-assign to None (the owned SearchTools drop).
        if priority {
            self.os_mpse = None;
            self.device_mpse = None;
            self.jb_mpse = None;
            self.jb_host_mpse = None;
        }

        // cc:116-122: if ( !os_mpse and !os_fps.empty() ) { os_mpse = new
        // SearchTool; for (auto& fp : os_fps) os_mpse->add(fp.user_agent.
        // c_str(), fp.user_agent.size(), &fp); os_mpse->prep(); }
        if self.os_mpse.is_none() && !self.os_fps.is_empty() {
            let mut st = SearchTool::new(std::ptr::null_mut(), 99999, true, None);
            // SAFETY: the engine heap-copies the pattern bytes and stores
            // ONLY the opaque `udata` pointer (the deviceinfo id-fold cite,
            // rna_fingerprint_deviceinfo.rs:539-549). The id `&fp` points
            // into `self.os_fps`; the processor (thread-local seat, cc:34)
            // outlives every find_all call, so the cast-back in
            // match_ua_part is type-sound. `as *mut c_void` is a SAFE
            // coercion; the cast-BACK is the unsafe leg (cited there).
            for fp in &self.os_fps {
                let id = fp as *const UaFingerprint as *mut c_void;
                let pat = fp.user_agent.as_ptr();
                let len = fp.user_agent.len() as u32;
                st.add(pat, len, id, true, true);
            }
            st.prep();
            self.os_mpse = Some(st);
        }

        // cc:124-130: device_mpse over device_fps (keys on fp.user_agent).
        if self.device_mpse.is_none() && !self.device_fps.is_empty() {
            let mut st = SearchTool::new(std::ptr::null_mut(), 99999, true, None);
            for fp in &self.device_fps {
                let id = fp as *const UaFingerprint as *mut c_void;
                let pat = fp.user_agent.as_ptr();
                let len = fp.user_agent.len() as u32;
                st.add(pat, len, id, true, true);
            }
            st.prep();
            self.device_mpse = Some(st);
        }

        // cc:132-138: jb_mpse over jb_fps (keys on fp.user_agent).
        if self.jb_mpse.is_none() && !self.jb_fps.is_empty() {
            let mut st = SearchTool::new(std::ptr::null_mut(), 99999, true, None);
            for fp in &self.jb_fps {
                let id = fp as *const UaFingerprint as *mut c_void;
                let pat = fp.user_agent.as_ptr();
                let len = fp.user_agent.len() as u32;
                st.add(pat, len, id, true, true);
            }
            st.prep();
            self.jb_mpse = Some(st);
        }

        // cc:140-146: jb_host_mpse over jb_host_fps — keys on fp.host_name
        // (cc:144) INSTEAD of fp.user_agent (the ONLY key difference).
        if self.jb_host_mpse.is_none() && !self.jb_host_fps.is_empty() {
            let mut st = SearchTool::new(std::ptr::null_mut(), 99999, true, None);
            for fp in &self.jb_host_fps {
                let id = fp as *const UaFingerprint as *mut c_void;
                let pat = fp.host_name.as_ptr();
                let len = fp.host_name.len() as u32;
                st.add(pat, len, id, true, true);
            }
            st.prep();
            self.jb_host_mpse = Some(st);
        }
    }

    /// Ground cc:200-215 `void UaFpProcessor::match_mpse(const char* host,
    /// const char* uagent, const UaFingerprint*& osfp, const char*&
    /// device_info, bool& jail_broken)` (h:56). The four-seat match walk:
    /// os_mpse → device_mpse → jb_mpse (+ jb_host_mpse gate).
    ///
    /// GROUND (cc:200-215, verbatim):
    /// ```c
    /// unsigned len = strlen(uagent);
    /// osfp = search_ua_fp(os_mpse, uagent, len);
    /// if ( !osfp ) return;
    /// auto devicefp = search_ua_fp(device_mpse, uagent, len);
    /// if ( devicefp ) device_info = devicefp->device.c_str();
    /// const auto* jbfp = search_ua_fp(jb_mpse, uagent, len);
    /// if ( jbfp and search_ua_fp(jb_host_mpse, host, strlen(host)) )
    ///     jail_broken = true;
    /// ```
    ///
    /// OUT-PARAM FOLD (the brief :75-77, U3/U4 return-tuple precedent,
    /// host_tracker.rs:1833-:1848): the ground out-params `const
    /// UaFingerprint*&` / `const char*&` point INTO the processor's vectors
    /// (search_ua_fp returns `&fp` from os_fps/device_fps) and the ground
    /// caller (rna_app_discovery.cc:452-455) reads them past the call. The
    /// Rust fold returns an OWNED tuple `(Option<UaFingerprint>,
    /// Option<String>, bool)` — the pointers never escape the call, so the
    /// owned fold is faithful: the osfp is cloned out of os_fps, the
    /// device string is cloned out of device_fps, jail_broken is the bool.
    /// The `&str` inputs (`host`, `uagent`) fold the ground `const char*`.
    pub fn match_mpse(
        &mut self,
        host: &str,
        uagent: &str,
    ) -> (Option<UaFingerprint>, Option<String>, bool) {
        // cc:203-204: unsigned len = strlen(uagent); osfp = search_ua_fp
        //   (os_mpse, uagent, len);  — the owned fold returns the clone.
        let len = uagent.len() as u32;
        let osfp = search_ua_fp(self.os_mpse.as_mut(), uagent, len);
        // cc:205-206: if ( !osfp ) return;  — the owned None == the ground
        // null osfp; device_info/jail_broken stay at their defaults.
        let osfp = match osfp {
            Some(fp) => fp,
            None => return (None, None, false),
        };

        // cc:208-210: auto devicefp = search_ua_fp(device_mpse, uagent,
        //   len); if ( devicefp ) device_info = devicefp->device.c_str();
        let mut device_info: Option<String> = None;
        let devicefp = search_ua_fp(self.device_mpse.as_mut(), uagent, len);
        if let Some(dev) = devicefp {
            // cc:210: device_info = devicefp->device.c_str(); — owned clone.
            device_info = Some(dev.device.clone());
        }

        // cc:212-214: const auto* jbfp = search_ua_fp(jb_mpse, uagent, len);
        //   if ( jbfp and search_ua_fp(jb_host_mpse, host, strlen(host)) )
        //       jail_broken = true;
        let mut jail_broken = false;
        let jbfp = search_ua_fp(self.jb_mpse.as_mut(), uagent, len);
        if jbfp.is_some() {
            let host_len = host.len() as u32;
            if search_ua_fp(self.jb_host_mpse.as_mut(), host, host_len).is_some() {
                jail_broken = true;
            }
        }

        (Some(osfp), device_info, jail_broken)
    }
}

/// Ground cc:149-158 `static int match_ua_part(void* id, void*, int,
/// void* data, void*)` — the `SearchTool::find_all` callback that
/// [`search_ua_fp`] registers. The ground `static` member folds to a free
/// `pub unsafe extern "C" fn` (it reads no `self`), per the U9f
/// `collect_rows` fold (rna_fingerprint_deviceinfo.rs:727-747).
///
/// GROUND (cc:149-158, verbatim):
/// ```c
/// auto cur_fp = (UaFingerprint*) id;
/// auto matched_parts = (vector<UaFingerprint*>*)data;
/// if (std::none_of(matched_parts->cbegin(), matched_parts->cend(),
///     [cur_fp](const UaFingerprint* fp){ return *fp == *cur_fp; }))
///     matched_parts->emplace_back(cur_fp);
/// return 0;
/// ```
///
/// ARG FOLD (search_common.rs:100-101 `MpseMatch`): arg0 = `id` (the
/// `*const UaFingerprint` that [`UaFpProcessor::make_mpse`] registered via
/// `add`), arg3 = `data` (the `matched_parts` out-vector from
/// [`search_ua_fp`], cast to `*mut c_void`).
///
/// DEDUP FOLD: `std::none_of(..., *fp == *cur_fp)` → `!matched_parts.iter().
/// any(|fp| **fp == *cur_fp)` — the compare is the h:34-44 operator== (the
/// landed [`UaFingerprint::eq`], cc:46-49: fpid/part_num/total_parts ONLY),
/// so two fingerprints differing only in user_agent DEDUP to one entry —
/// the ground quirk mirrored EXACTLY.
///
/// RETURN: `0` (cc:157). The engine's search_all KEEPS walking while the
/// callback returns 0 (a positive return stops the multi-match walk; the
/// collect_rows return-leg cite, rna_fingerprint_deviceinfo.rs:711-714), so
/// `match_ua_part` MUST return 0 to collect ALL parts — the ground behavior.
///
/// SAFETY: arg0 (`id`) is the `&fp` fingerprint pointer that `make_mpse`
/// registered via `add` (the id-fold SAFETY there: the engine heap-copies
/// pattern bytes and stores ONLY this opaque pointer). The fingerprint lives
/// in the processor's fps vector (os_fps/device_fps/jb_fps/jb_host_fps);
/// the processor (thread-local seat, cc:34) outlives every `find_all` call,
/// so the cast-back to `*const UaFingerprint` is type-sound and the pointer
/// is live for the whole callback. Arg3 (`data`) is the `matched_parts`
/// out-vector that `search_ua_fp` cast to `*mut c_void`; the cast-back to
/// `*mut Vec<*const UaFingerprint>` is type-sound (the same allocation
/// `search_ua_fp` passed).
pub unsafe extern "C" fn match_ua_part(
    id: *mut c_void,
    _tree: *mut c_void,
    _index: c_int,
    data: *mut c_void,
    _neg_list: *mut c_void,
) -> c_int {
    // SAFETY: both casts are the cited cast-backs above (live, type-sound).
    unsafe {
        // cc:151-152: cur_fp = (UaFingerprint*) id; matched_parts =
        //   (vector<UaFingerprint*>*)data;
        let cur_fp = &*(id as *const UaFingerprint);
        let matched_parts = &mut *(data as *mut Vec<*const UaFingerprint>);
        // cc:154-155: if (std::none_of(matched_parts->cbegin(),
        //   matched_parts->cend(), [cur_fp](const UaFingerprint* fp){
        //   return *fp == *cur_fp; }))
        let dup = matched_parts
            .iter()
            .any(|fp| **fp == *cur_fp);
        // cc:156: matched_parts->emplace_back(cur_fp);
        if !dup {
            matched_parts.push(cur_fp as *const UaFingerprint);
        }
        // cc:157: return 0; (keep walking — collect ALL parts).
        0
    }
}

/// Ground cc:160-166 `struct CompareParts { bool operator()(const
/// UaFingerprint* p1, const UaFingerprint* p2) const { return (p1->fpid <
/// p2->fpid) or (p1->fpid == p2->fpid and p1->part_num < p2->part_num); } }`
/// — the `(fpid, part_num)` sort key. The ground struct folds to a free fn
/// (it reads no `self`); [`search_ua_fp`] feeds it to `sort_by`. The key is
/// the lexicographic `(fpid, part_num)` order — a strict weak ordering
/// (Rust `sort_by` accepts it; the ground `std::sort` is unstable but the
/// total key makes stability moot).
pub fn compare_parts(p1: &UaFingerprint, p2: &UaFingerprint) -> bool {
    // cc:164: (p1->fpid < p2->fpid) or (p1->fpid == p2->fpid and
    //   p1->part_num < p2->part_num);
    (p1.fpid < p2.fpid) || (p1.fpid == p2.fpid && p1.part_num < p2.part_num)
}

/// Ground cc:168-198 `static inline UaFingerprint* search_ua_fp(SearchTool*
/// mpse, const char* start, unsigned len)` — the find_all + sort + part_num
/// walk. The ground `static inline` folds to a free `pub fn` (it reads no
/// `self`).
///
/// GROUND (cc:168-198, verbatim):
/// ```c
/// if ( !mpse ) return nullptr;
/// vector<UaFingerprint*> matched_parts;
/// mpse->find_all(start, len, match_ua_part, false, (void*)&matched_parts);
/// if ( matched_parts.empty() ) return nullptr;
/// sort(matched_parts.begin(), matched_parts.end(), CompareParts());
/// UaFingerprint* matched_fp = nullptr;
/// uint32_t cur_fpid = 0, part_num = 0;
/// for (auto& fp : matched_parts) {
///     if ( cur_fpid != fp->fpid ) { cur_fpid = fp->fpid; part_num = 0; }
///     if ( part_num == fp->part_num ) {
///         if ( ++part_num == fp->total_parts and
///             ( !matched_fp or matched_fp->user_agent.size() < fp->user_agent.size() ) )
///                 matched_fp = fp;
///     }
/// }
/// return matched_fp;
/// ```
///
/// POINTER-VECTOR FOLD (the brief :71-74, MEASURED): the ground
/// `vector<UaFingerprint*>` holds POINTERS into the processor's fps vectors
/// (via the `match_ua_part` id cast-back). The Rust fold keeps the
/// `Vec<*const UaFingerprint>` out-vector 1-to-1 (the U9f `collect_rows`
/// fold, rna_fingerprint_deviceinfo.rs:706-709), but the RETURN is an owned
/// `Option<UaFingerprint>` CLONE (the out-param fold cite on `match_mpse`):
/// the ground pointer points into `self.os_fps`/`device_fps`/`jb_fps`, which
/// the owned tuple must not alias (the caller keeps the result past the
/// `&mut self` borrow). The clone is taken from the live vector before the
/// return, so the selected fingerprint is value-identical to the ground's
/// `*matched_fp`. The sort key ([`compare_parts`]) and the part_num walk are
/// line-faithful (cc:180-197).
///
/// The `start`/`len` pair folds the ground `(const char*, unsigned len)`:
/// `start` is the search string, `len` its byte length (the ground reads
/// `strlen` at the call sites cc:203/:213; the Rust `&str` carries it but
/// the explicit `len` param keeps the ground's two-arg shape 1-to-1).
pub fn search_ua_fp(
    mpse: Option<&mut SearchTool>,
    start: &str,
    len: u32,
) -> Option<UaFingerprint> {
    // cc:170-171: if ( !mpse ) return nullptr;
    let st = match mpse {
        Some(s) => s,
        None => return None,
    };

    // cc:173: vector<UaFingerprint*> matched_parts;
    let mut matched_parts: Vec<*const UaFingerprint> = Vec::new();

    // cc:174: mpse->find_all(start, len, match_ua_part, false,
    //   (void*)&matched_parts);
    //
    // SAFETY: `matched_parts` is a live local; its address is cast to the
    // `user_data` (arg3) `*mut c_void` seat for the callback; `match_ua_part`
    // casts it back to `*mut Vec<*const UaFingerprint>` and pushes id
    // pointers (the cast-back SAFETY cited there). The `start` string is
    // live for the call; `len` is its byte length.
    let user_data = &mut matched_parts as *mut Vec<*const UaFingerprint> as *mut c_void;
    st.find_all(start.as_ptr(), len, match_ua_part, false, user_data);

    // cc:175-176: if ( matched_parts.empty() ) return nullptr;
    if matched_parts.is_empty() {
        return None;
    }

    // cc:178: sort(matched_parts.begin(), matched_parts.end(), CompareParts());
    // SAFETY: every pointer in matched_parts points at a live fingerprint in
    // the processor's fps vector (the make_mpse id-fold SAFETY); deref for
    // the sort key is type-sound.
    //
    // SORT FOLD: the ground `std::sort` takes the `CompareParts` bool
    // strict-less predicate; Rust `sort_by` takes an `Ordering`, so the
    // ground's `operator()(p1, p2)` (the less direction) drives `Less`, and
    // the reverse call drives `Greater` — the total `(fpid, part_num)` order
    // is preserved EXACTLY (the ground key is total, so the unstable ground
    // sort and the stable Rust sort agree on the final order).
    unsafe {
        matched_parts.sort_by(|a, b| {
            if compare_parts(&**a, &**b) {
                std::cmp::Ordering::Less
            } else if compare_parts(&**b, &**a) {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });
    }

    // cc:180-181: UaFingerprint* matched_fp = nullptr; uint32_t cur_fpid =
    //   0, part_num = 0;
    let mut matched_fp: Option<UaFingerprint> = None;
    let mut cur_fpid: u32 = 0;
    let mut part_num: u32 = 0;

    // cc:182: for (auto& fp : matched_parts)
    // SAFETY: the pointers are live (the sort SAFETY above); deref each for
    // the walk. The owned clone is taken from the live fingerprint before
    // the return (the pointer-vector fold cite).
    unsafe {
        for fp in &matched_parts {
            let fp = &**fp;
            // cc:184-188: if ( cur_fpid != fp->fpid ) { cur_fpid =
            //   fp->fpid; part_num = 0; }
            if cur_fpid != fp.fpid {
                cur_fpid = fp.fpid;
                part_num = 0;
            }
            // cc:190: if ( part_num == fp->part_num )
            if part_num == fp.part_num {
                // cc:192: if ( ++part_num == fp->total_parts and ... )
                // — PRE-increment: bump THEN compare.
                part_num += 1;
                // cc:193: ( !matched_fp or matched_fp->user_agent.size() <
                //   fp->user_agent.size() )
                let longer = match &matched_fp {
                    None => true,
                    Some(m) => m.user_agent.len() < fp.user_agent.len(),
                };
                // cc:192-194: ++part_num == fp->total_parts and longer ->
                //   matched_fp = fp;
                if part_num == fp.total_parts && longer {
                    matched_fp = Some(fp.clone());
                }
            }
        }
    }

    // cc:197: return matched_fp;
    matched_fp
}

// cc:34 `static THREAD_LOCAL UaFpProcessor* ua_fp_processor = nullptr;`
// — the PER-THREAD processor seat. `THREAD_LOCAL` == `thread_local`
// (main/snort_types.h:70-71). The thread-local pointer shape rides the
// C48 precedent (rna_fingerprint_smb.rs) / C49 (rna_fingerprint_udp.rs)
// / C52 (rna_fingerprint_tcp.rs) (`thread_local! { Cell<*mut T> }`).
// (`//` not `///`: a doc comment cannot attach to the `thread_local!`
// macro expansion.)
thread_local! {
    static UA_FP_PROCESSOR: std::cell::Cell<*mut UaFpProcessor> =
        const { std::cell::Cell::new(std::ptr::null_mut()) };
}

/// Ground h:86 `snort::UaFpProcessor* get_ua_fp_processor();` / cc:36-39
/// `UaFpProcessor* get_ua_fp_processor() { return ua_fp_processor; }` —
/// the per-thread seat read (raw pointer, matching the house `*mut` seat
/// precedent; the seat holds the pointer, the caller borrows).
pub fn get_ua_fp_processor() -> *mut UaFpProcessor {
    UA_FP_PROCESSOR.with(|c| c.get())
}

/// Ground h:87 `SO_PUBLIC void set_ua_fp_processor(snort::UaFpProcessor*);`
/// / cc:41-44 `void set_ua_fp_processor(UaFpProcessor* processor) {
/// ua_fp_processor = processor; }` — the per-thread seat write.
pub fn set_ua_fp_processor(processor: *mut UaFpProcessor) {
    UA_FP_PROCESSOR.with(|c| c.set(processor));
}