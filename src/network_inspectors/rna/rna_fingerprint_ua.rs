//! rna_fingerprint_ua — the UA/jail-broken fingerprint DATA FACE (C53).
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
//!   (h:51-52, DEFERRED-FALSE see below), and the
//!   [`UaFpProcessor::push`] dispatch (cc:59-102).
//! * The thread-local processor seat (cc:34-44):
//!   [`get_ua_fp_processor`] / [`set_ua_fp_processor`].
//! * Flat fp_type consts [`FP_TYPE_MOBILE`] = 9 / [`FP_TYPE_USERAGENT`]
//!   = 13 (rna_fingerprint.h:55/:59) — C55 update: the base `FpType` enum
//!   is now ported (rna_fingerprint.rs) as the single canonical home; these
//!   face consts DELEGATE (`FpType::MOBILE as u32` / `FpType::USERAGENT as
//!   u32`) and keep their face homes so the C53 twin imports stay stable.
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
//! DOCUMENT-DEFERRED LEGS (ground cites; NOT landed):
//! * `~UaFpProcessor` — cc:51-57 (h:49): deletes the four `SearchTool*`
//!   pointers (h:78-81). Rust has no destructor to write; the four
//!   SearchTool* fields ride deferred with the MPSE legs below.
//! * `make_mpse(bool priority)` — cc:104-147 (h:54): builds the four
//!   SearchTool pattern sets (os_mpse/device_mpse/jb_mpse/jb_host_mpse)
//!   from the vectors. NOTE: `SearchTool` IS ported
//!   (src/search_engines/search_tool.rs) but the MPSE legs are a separate
//!   pattern-building unit; deferred with cites.
//! * `match_mpse(const char*, const char*, const UaFingerprint*&, const
//!   char*&, bool&)` — cc:200-215 (h:56) + the static helpers
//!   `match_ua_part` (cc:149-158), `CompareParts` (cc:160-166),
//!   `search_ua_fp` (cc:168-198): the pattern-match legs. Deferred with
//!   make_mpse (they consume the SearchTool sets).
//! * `has_pattern()` — h:51-52 `return os_mpse != nullptr;` — with the
//!   MPSE legs deferred the four `SearchTool*` fields are not ported, so
//!   the predicate is landed as `false` with this cite (the ground can
//!   only return true after make_mpse has run).
//! * `MAX_USER_AGENT_DEVICES 16` — h:29 `#define`: MEASURED: NOT used in
//!   the landed data face (ground usage: rna_app_discovery.cc:458 only —
//!   `device_info, MAX_USER_AGENT_DEVICES)`; the UA face never references
//!   it). Deferred with this cite.

use crate::network_inspectors::rna::rna_fingerprint::{FpType, RawFingerprint, UserAgentInfoType};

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
/// the DATA FACE only. The four `SearchTool*` members (h:78-81) ride
/// DOCUMENT-DEFERRED with the make_mpse/match_mpse legs (see the module
/// note); the destructor (cc:51-57) has no Rust counterpart.
#[derive(Debug, Default)]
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
}

impl UaFpProcessor {
    /// Ground h:51-52 (inline) `bool has_pattern() { return os_mpse !=
    /// nullptr; }` — DOCUMENT-DEFERRED-FALSE: the four `SearchTool*`
    /// fields (h:78-81) are not ported (the MPSE legs — make_mpse
    /// cc:104-147 / match_mpse cc:200-215 — are a separate pattern-
    /// building unit), and the ground can only return true AFTER
    /// make_mpse has allocated os_mpse. Landed as `false` with the cite.
    pub fn has_pattern(&self) -> bool {
        false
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