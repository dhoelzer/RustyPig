//! Flat, cite-heavy literal port of the `rna_fingerprint_udp` data face (C49).
//!
//! GROUND (verified md5 + line counts before writing):
//!   network_inspectors/rna/rna_fingerprint_udp.h   66 L  md5 775437f68d4f6ad5a373ee3d2b0c7265
//!   network_inspectors/rna/rna_fingerprint_udp.cc 151 L  md5 8256d34c5c3082eeabc8fbcdf1d8cba8
//!
//! LANDED FACES:
//! * [`DHCPFingerprint`]  — ground h:31-38 / cc:59-68. Default ctor + the
//!   RawFingerprint ctor (whitespace-split dhcp55 parse + dhcp60 copy). The
//!   ground inherits `FpFingerprint` (rna_fingerprint.h:40-79) which carries
//!   `fpid/fp_type/fpuuid/ttl`; that base WAS unported at this face's landing
//!   (CITED-DEV flattening debt) — C55 has since ported it (rna_fingerprint.rs
//!   `FpFingerprint` + `FpType`); the flatten stays as-is (the face's choice,
//!   the face's unit), and the THREE base fields the ground ctor copies
//!   ride as FLATTENED fields (rna_fingerprint_udp.cc:61-63) —
//!   exactly as C48 did for SmbFingerprint. The fourth base field (`ttl`) is
//!   NOT carried: cc:61-63 never reads or writes it for this subclass, and
//!   the C48 `SmbFingerprint` precedent flattens only the ctor-visible base
//!   fields as well — see the FLATTEN note below.
//! * [`FpDHCPKey`]        — ground h:40-46, the raw-pointer key struct,
//!   folded to borrowed slices (see the FpDHCPKey-FOLD note).
//! * [`UdpFpProcessor`]   — ground h:48-60 / cc:70-79 (push), h:54-57
//!   (inline push_dhcp_fp), cc:91-112 (match_dhcp_fingerprint) over the
//!   cc:81-89 static match_dhcp_options helper.
//! * [`get_udp_fp_processor`] / [`set_udp_fp_processor`] — ground h:64-65 /
//!   cc:41-49 over the cc:39 seat.
//!
//! FLATTEN (the CITED-DEV decision):
//!   ground h:31 `class SO_PUBLIC DHCPFingerprint : public FpFingerprint`.
//!   The base's four fields (rna_fingerprint.h:65-68 `fpid/fp_type/fpuuid/
//!   ttl`) are NOT ported with the base. cc:61-63 (`fpid = rfp.fpid;
//!   fpuuid = rfp.fpuuid; fp_type = rfp.fp_type;`) touches exactly three of
//!   them, so this port carries those three as own fields on the struct and
//!   drops `ttl` (untouched by this subclass — the ground's NSDMI ttl=0 is
//!   unobservable here; the flattened field set mirrors what cc:61-63 and
//!   the match path at cc:96-109 actually read: fp_type, dhcp55, dhcp60).
//!
//! FpDHCPKey-FOLD (the load-bearing decision):
//!   ground h:40-46 is a raw-pointer struct: `unsigned dhcp55_len; unsigned
//!   dhcp60_len; const uint8_t* dhcp55; const uint8_t* dhcp60;`. The port
//!   folds each pointer+length pair into one borrowed slice reference —
//!   `Option<&'a [u8]>` where `None` == the ground's null pointer — so the
//!   lengths ride INSIDE the reference (`slice.len()`) and no raw pointer,
//!   no unsafe, and no UB surface is invented. The fold preserves every
//!   ground leg:
//!   - cc:93 `key.dhcp55_len == 0` -> `dhcp55` is None or empty
//!     (`is_key_55_empty`).
//!   - cc:93 `key.dhcp55_len > DHCP_OP55_MAX_SIZE` -> `slice.len() > cap`
//!     (`is_key_55_too_long`).
//!   - cc:101 `if (key.dhcp60 and ...)` -> `key.dhcp60` is `Some(_)` (the
//!     ground tests the raw pointer for truthiness; a non-null pointer with
//!     dhcp60_len == 0 stays Some and enters the branch — folded by
//!     `Some(&[])`, the caller supplies the bytes; the ground's caller
//!     cc:131-132 pairs a non-null pointer with a nonzero length).
//!   - cc:103 `fp.dhcp60.size() == key.dhcp60_len` ->
//!     `fp.dhcp60.as_bytes().len() == key.dhcp60.len()`.
//!   - cc:104 `!fp.dhcp60.compare((const char*)(key.dhcp60))` — std::string
//!     `compare(const char*)` compares ONLY the first `size()` bytes of the
//!     fp string (no NUL leg), so the C string's trailing NUL is NOT part of
//!     the comparison; the fold uses byte equality on the fp's own length
//!     (`dhcp60_bytes_eq_cstr_prefix`). A C string that carries an embedded
//!     NUL before its declared length would diverge (out of scope: the
//!     ground caller passes clean literals).
//!   - cc:107-108 `else if (fp.dhcp60.empty()) return &fp;` — the branch
//!     ordering (cc:101 `key.dhcp60 && !fp.dhcp60.empty()` -> strict
//!     compare; otherwise (key lacks dhcp60 OR fp empty) the cc:107 else-if
//!     `fp.dhcp60.empty()` -> match). Net: key-set + fp-non-empty -> strict
//!     compare only; fp-empty -> match regardless of the key's dhcp60.
//!     Preserved verbatim by [`match_dhcp_fingerprint`].
//!
//! match_dhcp_options-FOLD:
//!   ground cc:81-89 `static bool match_dhcp_options(const vector<FpElement>&
//!   options, const uint8_t* key_options)` walks `op.d.value != *key_options++`
//!   — byte-by-byte, UNBOUNDED (no length parameter; the ground relies on the
//!   options count matching the key's byte count). The port rides the walk as
//!   `for (op in options) { if op.value != *key_iter -> false }` over an
//!   iterator of the key bytes — the iterator shape is the faithful fold of
//!   the pointer post-increment; on overrun (more options than key bytes) the
//!   iterator yields None and the leg returns false (the ground's OOB read is
//!   UB; the port returns false — a SAFE, documented divergence, unreachable
//!   for well-formed callers because cc:98 gates `fp.dhcp55.size() ==
//!   key.dhcp55_len` before the walk).
//!
//! SINGLETON SEAT:
//!   cc:39 `static THREAD_LOCAL UdpFpProcessor* udp_fp_processor = nullptr;`
//!   — `THREAD_LOCAL` expands to `thread_local` (main/snort_types.h:70-71),
//!   so the ground seat is PER-THREAD, not process-wide. The thread-local
//!   pointer shape rides the C48/C47 precedent
//!   (`thread_local! { Cell<*mut T> }`, rna_fingerprint_smb.rs:270-286;
//!   inspector_manager CURR_IV). `get`/`set_udp_fp_processor` land on the
//!   seat with the ground's raw-pointer signature (`*mut`, cc:46-49/h:64-65).
//!
//! parse_fp_element (cc:51-57):
//!   `istringstream in(data); while (in >> tok) fpe.emplace_back(tok);` —
//!   whitespace-split via C++ stream extraction (the C++ `>>` operator skips
//!   leading whitespace per `std::ws` and splits on every whitespace byte).
//!   The Rust fold rides `str::split_whitespace` (Rust's set: space, \t, \n,
//!   \r, \f, \v — the C isspace set, matching the ground's stream semantics
//!   for ASCII input) + [`crate::network_inspectors::rna::rna_fingerprint::
//!   FpElement::from_str`] (the port of the ground `FpElement(const
//!   std::string&)` ctor, rna_fingerprint.cc:36-40).
//!
//! Const faces:
//! * [`FP_TYPE_DHCP`] = 4 — ground `FpFingerprint::FpType::FP_TYPE_DHCP`
//!   (rna_fingerprint.h:50). C55 update: the port's rna_fingerprint.rs now
//!   carries the full `FpType` enum as the single canonical home; this
//!   const keeps its face home (the C49 twin imports it BY NAME) but
//!   DELEGATES (`FpType::DHCP as u32`) — one source of truth.
//! * DHCP_OP55_MAX_SIZE — REUSED, not re-landed: the port already carries
//!   `pub const DHCP_OP55_MAX_SIZE: usize = 64` at
//!   `crate::pub_sub::dhcp_events` (src/pub_sub/dhcp_events.rs:14, ground
//!   dhcp_events.h:26). Ground cc:34 includes pub_sub/dhcp_events.h for
//!   exactly this macro; the port consumes the landed const.

use crate::network_inspectors::rna::rna_fingerprint::{FpElement, FpType, RawFingerprint};
use crate::pub_sub::dhcp_events::DHCP_OP55_MAX_SIZE;

/// Ground `FpFingerprint::FpType::FP_TYPE_DHCP` (rna_fingerprint.h:50,
/// `FP_TYPE_DHCP = 4;`) — the fp_type gate at rna_fingerprint_udp.cc:72 and
/// the fptype constant at cc:95. C55 update: the base now carries the full
/// [`FpType`] enum (rna_fingerprint.rs) as the SINGLE canonical home; this
/// const keeps its face home (the C49 twin imports it BY NAME) but DELEGATES
/// value-for-value — the initializer IS the enum discriminant, so there is
/// exactly one source of truth.
pub const FP_TYPE_DHCP: u32 = FpType::DHCP as u32;

/// Ground `class SO_PUBLIC DHCPFingerprint : public FpFingerprint` (h:31-38).
///
/// The three `FpFingerprint` base fields the ground ctor copies
/// (cc:61-63 `fpid/fpuuid/fp_type`) ride FLATTENED (CITED-DEV — see the
/// module FLATTEN note); the base's `ttl` is untouched by this subclass and
/// is NOT carried. Then the two own fields (h:36-37).
#[derive(Debug, Clone, Default)]
pub struct DHCPFingerprint {
    /// base rna_fingerprint.h:65 `uint32_t fpid = 0;` (cc:61)
    pub fpid: u32,
    /// base rna_fingerprint.h:67 `std::string fpuuid;` -> "" (cc:62)
    pub fpuuid: String,
    /// base rna_fingerprint.h:66 `uint32_t fp_type = 0;` (cc:63)
    pub fp_type: u32,
    /// h:36 `std::vector<FpElement> dhcp55;` -> []
    pub dhcp55: Vec<FpElement>,
    /// h:37 `std::string dhcp60;` -> ""
    pub dhcp60: String,
}

impl DHCPFingerprint {
    /// Ground h:34 `DHCPFingerprint() = default;` — every field rides its
    /// NSDMI default (base NSDMI rna_fingerprint.h:65-68: fpid=0, fp_type=0,
    /// fpuuid=""; h:36-37: dhcp55=[], dhcp60=""). `Default` derive covers
    /// exactly this (all fields' natural defaults == the NSDMI defaults).
    pub fn new() -> Self {
        Self::default()
    }

    /// Ground cc:59-68 `DHCPFingerprint::DHCPFingerprint(const
    /// RawFingerprint& rfp)` — copies fpid/fpuuid/fp_type (cc:61-63), then
    /// `if (!rfp.dhcp55.empty()) parse_fp_element(rfp.dhcp55, dhcp55);`
    /// (cc:64-65) and `if (!rfp.dhcp60.empty()) dhcp60 = rfp.dhcp60;`
    /// (cc:66-67).
    pub fn from_raw(rfp: &RawFingerprint) -> Self {
        let mut me = Self::new();
        me.fpid = rfp.fpid;
        me.fpuuid = rfp.fpuuid.clone();
        me.fp_type = rfp.fp_type;
        if !rfp.dhcp55.is_empty() {
            parse_fp_element(&rfp.dhcp55, &mut me.dhcp55);
        }
        if !rfp.dhcp60.is_empty() {
            me.dhcp60 = rfp.dhcp60.clone();
        }
        me
    }
}

/// Ground cc:51-57 `static void parse_fp_element(const string& data,
/// vector<FpElement>& fpe)` — `istringstream in(data); string tok; while (in
/// >> tok) fpe.emplace_back(tok);`. Whitespace-split (C++ stream extraction
/// skips leading ws then splits on ws; `split_whitespace` is the same fold
/// for ASCII — see module parse_fp_element-FOLD note) + the ported
/// `FpElement(const std::string&)` ctor (rna_fingerprint.cc:36-40 ->
/// `FpElement::from_str`, rna_fingerprint.rs:95).
fn parse_fp_element(data: &str, fpe: &mut Vec<FpElement>) {
    for tok in data.split_whitespace() {
        fpe.push(FpElement::from_str(tok));
    }
}

/// Ground cc:81-89 `static bool match_dhcp_options(const vector<FpElement>&
/// options, const uint8_t* key_options)` — `for (const auto& op : options) {
/// if (op.d.value != *key_options++) return false; } return true;`. The key
/// walk rides a byte slice (the fold of the pointer post-increment; the
/// ground's unbounded walk is UB on overrun, the port's bounds-checked leg
/// returns false — a SAFE documented divergence, unreachable for
/// well-formed callers because cc:98 gates `fp.dhcp55.size() ==
/// key.dhcp55_len` before the walk). Module-level `pub` for the twin per the
/// C48 fold_u32/smb_fp_hash_combine testability precedent.
pub fn match_dhcp_options(options: &[FpElement], key_options: &[u8]) -> bool {
    for (i, op) in options.iter().enumerate() {
        // ground cc:85 `op.d.value != *key_options++` — the uint8_t key
        // byte promotes to int against the int value; the fold promotes the
        // key byte UP (`kb as i32`), NOT the value down (a `value as u8`
        // truncation would wrongly equate value 256 with key byte 0).
        match key_options.get(i) {
            Some(&kb) if op.value == kb as i32 => {}
            _ => return false,
        }
    }
    true
}

/// Ground `struct FpDHCPKey` (h:40-46) — the raw-pointer key, folded to
/// borrowed slices (see module FpDHCPKey-FOLD note). Ground fields:
/// `unsigned dhcp55_len; unsigned dhcp60_len; const uint8_t* dhcp55; const
/// uint8_t* dhcp60;`.
///
/// Fold: each `ptr + len` pair rides ONE `Option<&'a [u8]>`; `None` == the
/// ground's null pointer; the length rides inside the reference. `dhcp60`
/// `Some(&[])` mirrors the ground's non-null-pointer-with-zero-length
/// caller shape (cc:101 truthiness is on the POINTER, not the length).
#[derive(Debug, Clone, Copy)]
pub struct FpDHCPKey<'a> {
    /// h:42 `unsigned dhcp55_len;` + h:44 `const uint8_t* dhcp55;`
    pub dhcp55: Option<&'a [u8]>,
    /// h:43 `unsigned dhcp60_len;` + h:45 `const uint8_t* dhcp60;`
    pub dhcp60: Option<&'a [u8]>,
}

impl<'a> FpDHCPKey<'a> {
    /// Ground cc:93 leg 1: `key.dhcp55_len == 0` — a null pointer (None) or
    /// an empty slice both carry length 0.
    fn dhcp55_len_is_zero(&self) -> bool {
        match self.dhcp55 {
            None => true,
            Some(s) => s.is_empty(),
        }
    }

    /// Ground cc:93 leg 2: `key.dhcp55_len > DHCP_OP55_MAX_SIZE`.
    fn dhcp55_len_too_long(&self) -> bool {
        match self.dhcp55 {
            None => false,
            Some(s) => s.len() > DHCP_OP55_MAX_SIZE,
        }
    }

    /// Ground cc:93 combined guard: `key.dhcp55_len == 0 ||
    /// key.dhcp55_len > DHCP_OP55_MAX_SIZE` -> return nullptr (None here).
    fn dhcp55_rejected(&self) -> bool {
        self.dhcp55_len_is_zero() || self.dhcp55_len_too_long()
    }
}

/// Ground `class SO_PUBLIC UdpFpProcessor` (h:48-60) over the private
/// h:59 `std::vector<DHCPFingerprint> dhcp_fps;`.
#[derive(Debug, Default)]
pub struct UdpFpProcessor {
    /// h:59 `std::vector<DHCPFingerprint> dhcp_fps;`
    dhcp_fps: Vec<DHCPFingerprint>,
}

impl UdpFpProcessor {
    /// Ground cc:70-79 `void UdpFpProcessor::push(const RawFingerprint&
    /// rfp)` — `if (rfp.fp_type == FpFingerprint::FpType::FP_TYPE_DHCP) {
    /// DHCPFingerprint dhcp_fp(rfp); if (dhcp_fp.dhcp55.size() >
    /// DHCP_OP55_MAX_SIZE) return; push_dhcp_fp(dhcp_fp); }`. The fp_type
    /// gate (cc:72) and the op55 cap (cc:75) are both preserved; a
    /// non-DHCP rfp is dropped without side effect (ground: no else leg).
    pub fn push(&mut self, rfp: &RawFingerprint) {
        if rfp.fp_type == FP_TYPE_DHCP {
            let dhcp_fp = DHCPFingerprint::from_raw(rfp);
            if dhcp_fp.dhcp55.len() > DHCP_OP55_MAX_SIZE {
                return;
            }
            self.push_dhcp_fp(dhcp_fp);
        }
    }

    /// Ground h:54-57 (inline) `void push_dhcp_fp(DHCPFingerprint&
    /// dhcp_fp) { dhcp_fps.emplace_back(dhcp_fp); }` — append. The ground
    /// takes a non-const ref and emplaces a COPY; the Rust fold takes the
    /// fingerprint by value (move in) — the append semantics are identical.
    pub fn push_dhcp_fp(&mut self, dhcp_fp: DHCPFingerprint) {
        self.dhcp_fps.push(dhcp_fp);
    }

    /// Ground cc:91-112 `const DHCPFingerprint*
    /// UdpFpProcessor::match_dhcp_fingerprint(const FpDHCPKey& key) const`
    /// — the house fold for const-pointer-or-null is
    /// `Option<&DHCPFingerprint>` (None == nullptr, the C48 `find`
    /// precedent, rna_fingerprint_smb.rs:255-262). Leg order mirrors the
    /// ground verbatim:
    /// 1. cc:93-94: reject zero/oversized dhcp55_len -> None.
    /// 2. cc:95: fptype = FP_TYPE_DHCP.
    /// 3. cc:96-109: first fp with `fptype == fp.fp_type &&
    ///    fp.dhcp55.size() == key.dhcp55_len && match_dhcp_options(...)`;
    ///    then the cc:101/107 dhcp60 branch: key.dhcp60 set AND fp.dhcp60
    ///    non-empty -> strict length+bytes compare only; otherwise
    ///    (key.dhcp60 null OR fp.dhcp60 empty) the cc:107 else-if
    ///    `fp.dhcp60.empty()` -> match.
    /// 4. cc:111: return nullptr -> None.
    pub fn match_dhcp_fingerprint(&self, key: &FpDHCPKey) -> Option<&DHCPFingerprint> {
        // cc:93-94
        if key.dhcp55_rejected() {
            return None;
        }
        // cc:95
        let fptype = FP_TYPE_DHCP;
        let key55 = key.dhcp55.unwrap_or_default();
        for fp in &self.dhcp_fps {
            // cc:98-99
            let len_ok = fp.dhcp55.len() == key55.len();
            if fptype == fp.fp_type && len_ok && match_dhcp_options(&fp.dhcp55, key55) {
                // cc:101-108
                match (key.dhcp60, fp.dhcp60.is_empty()) {
                    // key.dhcp60 && !fp.dhcp60.empty() -> strict compare
                    (Some(k60), false) => {
                        if fp.dhcp60.as_bytes().len() == k60.len()
                            && dhcp60_bytes_eq_cstr_prefix(&fp.dhcp60, k60)
                        {
                            return Some(fp);
                        }
                    }
                    // cc:101 `if (key.dhcp60 and !fp.dhcp60.empty())` is
                    // FALSE here (fp empty) -> cc:107 `else if
                    // (fp.dhcp60.empty())` -> return &fp. This covers BOTH
                    // key shapes: key.dhcp60 set + fp empty, and key.dhcp60
                    // null + fp empty.
                    (Some(_), true) | (None, true) => {
                        return Some(fp);
                    }
                    // key.dhcp60 set + fp.dhcp60 non-empty handled above;
                    // key.dhcp60 null + fp.dhcp60 non-empty -> no return here.
                    (None, false) => {}
                }
            }
        }
        None
    }
}

/// Ground cc:103-104 byte-compare leg: `fp.dhcp60.size() == key.dhcp60_len
/// and !fp.dhcp60.compare((const char*)(key.dhcp60))`. std::string
/// `compare(const char*)` compares ONLY the fp string's own `size()` bytes
/// (no NUL leg — the C string's trailing NUL is not part of it), so the fold
/// is byte equality over `k60.len()` == `fp.dhcp60` length. The caller has
/// already matched the lengths (cc:103); this leg compares the bytes. A C
/// string with an embedded NUL before its declared length would diverge
/// (out of scope — the ground caller passes clean literals, cc:131/146).
fn dhcp60_bytes_eq_cstr_prefix(fp_dhcp60: &str, k60: &[u8]) -> bool {
    fp_dhcp60.as_bytes() == k60
}

// cc:39 `static THREAD_LOCAL UdpFpProcessor* udp_fp_processor = nullptr;` —
// the PER-THREAD processor seat. `THREAD_LOCAL` == `thread_local`
// (main/snort_types.h:70-71). The thread-local pointer shape rides the C48
// precedent (rna_fingerprint_smb.rs:270-273, the inspector_manager CURR_IV
// lineage). (`//` not `///`: a doc comment cannot attach to the
// `thread_local!` macro expansion.)
thread_local! {
    static UDP_FP_PROCESSOR: std::cell::Cell<*mut UdpFpProcessor> =
        const { std::cell::Cell::new(std::ptr::null_mut()) };
}

/// Ground h:64 `snort::UdpFpProcessor* get_udp_fp_processor();` / cc:46-49
/// `UdpFpProcessor* get_udp_fp_processor() { return udp_fp_processor; }` —
/// the per-thread seat read (raw pointer, matching the house `*mut` seat
/// precedent, rna_fingerprint_smb.rs:275-280; the seat holds the pointer,
/// the caller borrows).
pub fn get_udp_fp_processor() -> *mut UdpFpProcessor {
    UDP_FP_PROCESSOR.with(|c| c.get())
}

/// Ground h:65 `SO_PUBLIC void set_udp_fp_processor(snort::UdpFpProcessor*);`
/// / cc:41-44 `void set_udp_fp_processor(UdpFpProcessor* processor) {
/// udp_fp_processor = processor; }` — the per-thread seat write.
pub fn set_udp_fp_processor(processor: *mut UdpFpProcessor) {
    UDP_FP_PROCESSOR.with(|c| c.set(processor));
}