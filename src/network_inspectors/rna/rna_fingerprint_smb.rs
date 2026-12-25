//! Flat, cite-heavy literal port of the `rna_fingerprint_smb` data face.
//!
//! GROUND (verified md5 + line counts before writing):
//!   network_inspectors/rna/rna_fingerprint_smb.h   93 L  md5 f8fc87035573cb6e102e31b1cb1aa4c2
//!   network_inspectors/rna/rna_fingerprint_smb.cc 124 L  md5 54c880f31b04cdfcc36ee3ebf526bd83
//!
//! LANDED FACES:
//! * [`SmbFingerprint`]  — ground h:40-52 / cc:53-77. Two ctors, the 7-field
//!   `operator==`, and the smb triple. The ground inherits `FpFingerprint`
//!   (rna_fingerprint.h:40-79) which carries `fpid/fp_type/fpuuid/ttl`; that
//!   base WAS unported at this face's landing (CITED-DEV) — C55 has since
//!   ported it (rna_fingerprint.rs `FpFingerprint` + `FpType`); the flatten
//!   stays as-is (the face's choice, the face's unit), so the four base fields
//!   ride as FLATTENED fields on this struct (ground cc:58-61 copies them
//!   from the RawFingerprint ctor; cc:70-73 compares them in operator==).
//! * [`SmbFpProcessor`]  — ground h:54-86 / cc:79-91. `push` (emplace-or-warn,
//!   cc:79-85) + `find` (const-ptr-or-null, cc:87-91) over the ground's
//!   `SmbFpContainer`.
//! * [`get_smb_fp_processor`] / [`set_smb_fp_processor`] — ground cc:40-48
//!   over the cc:38 seat.
//!
//! CONTAINER SUBSTITUTION (the load-bearing decision):
//!   ground h:77 `typedef std::unordered_set<SmbFingerprint, SmbFpHash,
//!   SmbEqTo> SmbFpContainer;`. The set's equality is [`SmbEqTo`] (h:69-75)
//!   which compares ONLY `(smb_major, smb_minor, flags)` — it is NOT the
//!   7-field `operator==` (cc:68-77). The hash [`SmbFpHash`] (h:58-67) likewise
//!   folds ONLY those three fields. A Rust `HashSet<SmbFingerprint>` would
//!   dedup on the type's `PartialEq`; since this type's `PartialEq` mirrors the
//!   7-field `operator==` (per the port law), the ground's 3-field dedup is
//!   preserved by keying the container on a private 3-field dedup view
//!   ([`SmbDedupKey`] = SmbEqTo shape) and storing the FULL fingerprint as the
//!   value, so `find` returns `&SmbFingerprint` (cc:87-91) exactly as the
//!   ground's `const SmbFingerprint*` does. The container is a `HashMap`
//!   (set-of-key + stored-value) because `find` must hand back the whole
//!   fingerprint, not just the key.
//!
//! HASH SHAPE: ground [`SmbFpHash`] (h:60-66) is
//!   `hm(smb_major) ^ (hm(smb_minor) << 1) ^ (hf(flags) << 2)` with
//!   `std::hash<unsigned>` per field. libstdc++'s integer `std::hash` is NOT
//!   reproducible in Rust, so [`smb_fp_hash_combine`] preserves the COMBINE
//!   SHAPE (three field folds XOR-ed with `<<1` / `<<2`) via a deterministic
//!   per-field fold ([`fold_u32`]). Absolute bucket indices differ from the C++
//!   build (documented deviation); the 3-field dedup SEMANTICS are what the
//!   twin pins.
//!
//! WarningMessage leg (cc:83): the ground `push` warns on a duplicate via the
//!   global `WarningMessage` (messages.h:58). The port routes it through the
//!   LANDED global bridge `framework::reload_survivor_subscriptions::
//!   warning_message` (the same cfmt core, utils/cfmt.rs:159, that
//!   LogEngine::warning_message drives, log/messages.rs:390). The bridge's
//!   production sink is provider-queued (default drops text) — the emitted-text
//!   capture rides that provider, NOT invented here. `push` keeps the ground's
//!   const-ref signature (no engine param threaded).
//!
//! Singleton seat (cc:38): `static THREAD_LOCAL SmbFpProcessor*
//!   smb_fp_processor = nullptr;`. `THREAD_LOCAL` expands to `thread_local`
//!   (main/snort_types.h:71), so the ground seat is PER-THREAD, not
//!   process-wide. (NOTE: the porting brief called this a file-static; the
//!   MEASURED cc:38 marks it THREAD_LOCAL — the twin follows the ground.) The
//!   thread-local pointer shape rides the inspector_manager.rs:123-126 `CURR_IV`
//!   precedent (`thread_local! { Cell<*mut T> }`).

use std::collections::HashMap;
use std::hash::{Hash, Hasher};

use super::rna_fingerprint::RawFingerprint;
use crate::framework::reload_survivor_subscriptions::warning_message;
use crate::utils::cfmt::Arg;

/// Ground `class SmbFingerprint : public FpFingerprint` (h:40-52).
///
/// Field layout: the four `FpFingerprint` base fields (rna_fingerprint.h:65-68
/// `fpid/fp_type/fpuuid/ttl`) ride FLATTENED (CITED-DEV — the base is the
/// rna_fingerprint.rs:330 DOCUMENTED-DEFERRED seat), then the three smb fields
/// (h:47-49). `unsigned` (h:47-48) is u32 on this platform; the RawFingerprint
/// ctor widens its u16 smb_major/smb_minor (rna_fingerprint.h:153-154).
#[derive(Debug, Clone)]
pub struct SmbFingerprint {
    /// base rna_fingerprint.h:65 `uint32_t fpid = 0;`
    pub fpid: u32,
    /// base rna_fingerprint.h:66 `uint32_t fp_type = 0;`
    pub fp_type: u32,
    /// base rna_fingerprint.h:67 `std::string fpuuid;` -> ""
    pub fpuuid: String,
    /// base rna_fingerprint.h:68 `uint8_t ttl = 0;`
    pub ttl: u8,
    /// h:47 `unsigned smb_major = 0;`
    pub smb_major: u32,
    /// h:48 `unsigned smb_minor = 0;`
    pub smb_minor: u32,
    /// h:49 `uint32_t flags = 0;`
    pub flags: u32,
}

impl Default for SmbFingerprint {
    /// The ground NSDMI defaults (h:47-49 smb triple = 0; the FpFingerprint
    /// base NSDMI rna_fingerprint.h:65-68 = 0/""/0). Equivalent to the 3-arg
    /// ctor at `(0, 0, 0)` (cc:53-54).
    fn default() -> Self {
        Self::new(0, 0, 0)
    }
}

impl SmbFingerprint {
    /// cc:53-54 `SmbFingerprint::SmbFingerprint(unsigned maj, unsigned min,
    /// uint32_t f) : smb_major(maj), smb_minor(min), flags(f) { }` — the base
    /// `FpFingerprint` fields ride their NSDMI defaults (fpid=0, fp_type=0,
    /// fpuuid="", ttl=0; rna_fingerprint.h:65-68).
    pub fn new(maj: u32, min: u32, f: u32) -> Self {
        Self {
            fpid: 0,
            fp_type: 0,
            fpuuid: String::new(),
            ttl: 0,
            smb_major: maj,
            smb_minor: min,
            flags: f,
        }
    }

    /// cc:56-66 `SmbFingerprint::SmbFingerprint(const RawFingerprint& rfp)` —
    /// copies the four base fields (cc:58-61) and the smb triple (cc:63-65;
    /// `rfp.smb_major/smb_minor` are u16, widened to `unsigned`).
    pub fn from_raw(rfp: &RawFingerprint) -> Self {
        Self {
            fpid: rfp.fpid,
            fp_type: rfp.fp_type,
            fpuuid: rfp.fpuuid.clone(),
            ttl: rfp.ttl,
            smb_major: rfp.smb_major as u32,
            smb_minor: rfp.smb_minor as u16 as u32,
            flags: rfp.smb_flags,
        }
    }
}

/// Ground `bool SmbFingerprint::operator==(const SmbFingerprint& y) const`
/// (cc:68-77) — ALL SEVEN fields. NOTE: this is DISTINCT from the container's
/// `SmbEqTo` (h:69-75), which compares only the smb triple; see the module's
/// CONTAINER SUBSTITUTION note.
impl PartialEq for SmbFingerprint {
    fn eq(&self, y: &Self) -> bool {
        (self.fpid == y.fpid)
            && (self.fp_type == y.fp_type)
            && (self.fpuuid == y.fpuuid)
            && (self.ttl == y.ttl)
            && (self.smb_major == y.smb_major)
            && (self.smb_minor == y.smb_minor)
            && (self.flags == y.flags)
    }
}

/// Per-field fold standing in for libstdc++'s `std::hash<unsigned>`
/// (unreproducible in Rust; see the module HASH SHAPE note). Deterministic,
/// spreads bits so the XOR-shift combine below is not degenerate.
pub fn fold_u32(v: u32) -> usize {
    let mut h = v as usize;
    h ^= h >> 16;
    h = h.wrapping_mul(0x7FEB352D);
    h ^= h >> 15;
    h = h.wrapping_mul(0x846CA68B);
    h ^= h >> 16;
    h
}

/// The ground `SmbFpHash` combine (h:64)
/// `hm(smb_major) ^ (hm(smb_minor) << 1) ^ (hf(flags) << 2)`, made testable.
/// `hm`/`hf` are both `std::hash<unsigned>` (h:62-63) so one fold covers all
/// three; the `<<1` / `<<2` shift structure is the ground's.
pub fn smb_fp_hash_combine(smb_major: u32, smb_minor: u32, flags: u32) -> usize {
    let hm_major = fold_u32(smb_major);
    let hm_minor = fold_u32(smb_minor);
    let hf_flags = fold_u32(flags);
    hm_major ^ (hm_minor << 1) ^ (hf_flags << 2)
}

/// The ground container's dedup key: `SmbEqTo` (h:69-75) compares ONLY
/// `(smb_major, smb_minor, flags)`. This private view carries the 3-field
/// 3-field `Hash` + `Eq` the `HashMap` needs, so emplace/find reproduce the ground's
/// 3-field dedup while the stored VALUE is the full [`SmbFingerprint`].
#[derive(Debug, Clone)]
struct SmbDedupKey {
    smb_major: u32,
    smb_minor: u32,
    flags: u32,
}

impl SmbDedupKey {
    fn from_fingerprint(fp: &SmbFingerprint) -> Self {
        Self {
            smb_major: fp.smb_major,
            smb_minor: fp.smb_minor,
            flags: fp.flags,
        }
    }
}

/// h:71-74 `SmbEqTo::operator()` — the smb triple only.
impl PartialEq for SmbDedupKey {
    fn eq(&self, other: &Self) -> bool {
        self.smb_major == other.smb_major
            && self.smb_minor == other.smb_minor
            && self.flags == other.flags
    }
}

impl Eq for SmbDedupKey {}

/// h:58-67 `SmbFpHash` — the XOR-shift combine over the smb triple.
impl Hash for SmbDedupKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_usize(smb_fp_hash_combine(self.smb_major, self.smb_minor, self.flags));
    }
}

/// Ground `class SmbFpProcessor` (h:54-86). Holds the ground `SmbFpContainer`
/// (h:77/85) as a `HashMap<SmbDedupKey, SmbFingerprint>` — see the module
/// CONTAINER SUBSTITUTION note for why a bare `HashSet<SmbFingerprint>` will
/// not do (the ground dedups on the 3-field `SmbEqTo`, not the 7-field
/// `operator==`, yet `find` must return the whole fingerprint).
#[derive(Debug, Default)]
pub struct SmbFpProcessor {
    /// cc:85 `SmbFpContainer smb_fps;`
    smb_fps: HashMap<SmbDedupKey, SmbFingerprint>,
}

impl SmbFpProcessor {
    /// cc:79-85 `bool SmbFpProcessor::push(const SmbFingerprint& sfp)` —
    /// `auto result = smb_fps.emplace(sfp); if (!result.second) WarningMessage
    /// ("...id: %d\n", sfp.fpid); return result.second;`. Returns `true` when
    /// the fingerprint is newly inserted, `false` on a 3-field duplicate.
    /// NOTE: the ground `emplace` does NOT displace the stored element on a
    /// duplicate key (the first-inserted entry stays); `HashMap::insert`
    /// WOULD replace it, so the entry API is used to keep that law.
    pub fn push(&mut self, sfp: &SmbFingerprint) -> bool {
        let key = SmbDedupKey::from_fingerprint(sfp);
        let inserted = match self.smb_fps.entry(key) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(sfp.clone());
                true
            }
        };
        if !inserted {
            // cc:83 WarningMessage("SmbFpProcessor: ignoring previously seen
            // fingerprint id: %d\n", sfp.fpid); — the landed global bridge
            // (provider-queued sink; see module docs).
            warning_message(
                "SmbFpProcessor: ignoring previously seen fingerprint id: %d\n",
                &[Arg::I(sfp.fpid as i64)],
            );
        }
        inserted
    }

    /// cc:87-91 `const SmbFingerprint* SmbFpProcessor::find(const
    /// SmbFingerprint& key) const` — `const auto& it = smb_fps.find(key);
    /// return it != smb_fps.end() ? &(*it) : nullptr;`. The house fold for the
    /// const-pointer-or-null is `Option<&SmbFingerprint>` (None == nullptr).
    pub fn find(&self, key: &SmbFingerprint) -> Option<&SmbFingerprint> {
        let dk = SmbDedupKey::from_fingerprint(key);
        self.smb_fps.get(&dk)
    }
}

// cc:38 `static THREAD_LOCAL SmbFpProcessor* smb_fp_processor = nullptr;` —
// the PER-THREAD processor seat. `THREAD_LOCAL` == `thread_local`
// (main/snort_types.h:71). The thread-local pointer shape rides the
// inspector_manager.rs:123-126 `CURR_IV` precedent. (`//` not `///`: a doc
// comment cannot attach to the `thread_local!` macro expansion.)
thread_local! {
    static SMB_FP_PROCESSOR: std::cell::Cell<*mut SmbFpProcessor> =
        const { std::cell::Cell::new(std::ptr::null_mut()) };
}

/// cc:40-43 `SmbFpProcessor* get_smb_fp_processor() { return
/// smb_fp_processor; }` — the per-thread seat read (raw pointer, matching the
/// house `*mut` seat precedent; the seat holds the pointer, the caller borrows).
pub fn get_smb_fp_processor() -> *mut SmbFpProcessor {
    SMB_FP_PROCESSOR.with(|c| c.get())
}

/// cc:45-48 `void set_smb_fp_processor(SmbFpProcessor* processor) {
/// smb_fp_processor = processor; }` — the per-thread seat write.
pub fn set_smb_fp_processor(processor: *mut SmbFpProcessor) {
    SMB_FP_PROCESSOR.with(|c| c.set(processor));
}
