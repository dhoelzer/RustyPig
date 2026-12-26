//! Flat, cite-heavy literal port of the `rna_fingerprint_deviceinfo` face:
//! the C54 DATA face + the U9f MPSE/match legs (make_mpse/collect_rows/
//! get_rows/match_row_fields).
//!
//! GROUND (verified md5 + line counts before writing, 2026-12-25):
//!   network_inspectors/rna/rna_fingerprint_deviceinfo.h   138 L
//!     md5 38bb09e8cd0a695ee7d71485a2298f23
//!   network_inspectors/rna/rna_fingerprint_deviceinfo.cc  578 L
//!     md5 0e8b1641833bafb72808a929e59ff6d8
//!
//! LANDED FACES (the C54 data face + the U9f MPSE/match legs; the remaining
//! Packet/RnaTracker legs DOCUMENT-DEFER in the DEFERRED-LEGS block at the
//! bottom of this header):
//! * [`DeviceInfoFieldType`] + the four masks + the [`DEVICEINFO_FIELD_TO_MASK`]
//!   table — h:39-58.
//! * [`DeviceInfoRowFingerprint`] — h:60-75 over the flattened `FpFingerprint`
//!   base fields, with [`DeviceInfoRowFingerprint::set_field`] (cc:62-70),
//!   [`DeviceInfoRowFingerprint::set_mac`] (cc:72-82) and the inline
//!   [`DeviceInfoRowFingerprint::has_field`] (h:74).
//! * [`DeviceInfoProtoFingerprint`] — h:77-82 (pure data).
//! * [`DeviceInfoRawFingerprint`] — h:84-99 (pure data, the 12-field device
//!   face + the flattened base fpid/fp_type/fpuuid).
//! * [`DeviceInfoFpProcessor`] — h:101-115 over the private h:113
//!   `std::unordered_map<std::string, DeviceInfoProtoFingerprint>
//!   service_type_fps;` + the h:114 `snort::SearchTool* service_type_mpse`
//!   seat: [`DeviceInfoFpProcessor::push`] (cc:124-143), the U9f
//!   [`DeviceInfoFpProcessor::make_mpse`] (cc:89-104), the U9f
//!   [`DeviceInfoFpProcessor::get_rows`] (cc:115-122), the inline
//!   [`DeviceInfoFpProcessor::has_pattern`] (h:110 — now the REAL seat check)
//!   and the [`DeviceInfoFpProcessor::service_type_fps`] accessor (the
//!   twin/future-leg seam — the ground keeps the member private and exposes
//!   NO accessor). The ground dtor cc:84-87 folds to the Rust `Drop` impl.
//! * [`collect_rows`] — cc:106-113, the `MpseMatch` find_all callback (U9f).
//! * [`match_row_fields`] — cc:170-197, the kv-pair pattern match (U9f).
//! * [`get_deviceinfo_fp_processor`] / [`set_deviceinfo_fp_processor`] —
//!   h:135-136 / cc:50-53 / cc:55-58 over the cc:48 THREAD_LOCAL seat.
//!
//! FLATTEN (the CITED-DEV decision, C48/C49/C52/C53 precedent):
//!   ground h:60 `class SO_PUBLIC DeviceInfoRowFingerprint : public
//!   FpFingerprint` and h:84 `class SO_PUBLIC DeviceInfoRawFingerprint :
//!   public FpFingerprint`. The base (rna_fingerprint.h:40-79) was NOT
//!   ported at this face's landing (CITED-DEV) — C55 has since ported it
//!   (rna_fingerprint.rs `FpFingerprint` + `FpType`); the flatten stays
//!   as-is (the face's choice, the face's unit).
//!   THIS face touches THREE base fields on each subclass — `fpid`,
//!   `fp_type`, `fpuuid` (the push ctor cc:130-132 copies all three from the
//!   raw fingerprint; the deferred log leg cc:385-387 reads them) — so those
//!   three ride as flattened fields on both structs. `ttl` (base
//!   rna_fingerprint.h:68) is NEVER touched by this face (no ctor copy, no
//!   compare, no clear here) — it is NOT carried, unlike the C52 TCP flatten
//!   (rna_fingerprint_tcp.rs:26-38) which carried ttl because that subclass
//!   touched all four base fields.
//!
//! MASK-TABLE / ENUM-FOLD (h:39-58):
//!   ground `enum DeviceInfoFieldType : uint8_t` (h:39-46) with the four
//!   field enumerators + `DEVICEINFO_FIELD_MAX = 4` (the count sentinel, used
//!   ONLY as array size / loop bound, never as a field index — measured: every
//!   `set_field`/`has_field` call site cc:133-136 / cc:431-432 / cc:571-574
//!   passes one of the four real fields). The port rides a `#[repr(u8)]`
//!   fieldless enum with the SAME discriminants (incl. `Max = 4` to preserve
//!   the ground enum surface) + the four `pub const` masks + the
//!   `[u8; DEVICEINFO_FIELD_MAX]` mask table, exactly mirroring h:48-58.
//!
//! set_mac getline-FOLD + stoul-FOLD (cc:72-82 — the load-bearing leg):
//!   ground `std::istringstream ss(mac); std::string tmp; int i = 0; while
//!   (std::getline(ss, tmp, ':') && i < 3) mac_addr[i++] =
//!   static_cast<uint8_t>(std::stoul(tmp, nullptr, 16)); mac_addr_set = true;`
//!   The `getline(':')` leg folds to `str::split(':')`; the `while (getline
//!   && i < 3)` leg folds to a `for` over the tokens with a top-of-loop
//!   `if i >= 3 { break; }` — this MATCHES the ground's stop-at-3 semantics
//!   and the `i < 3` cap: a 4th colon-separated token is read by getline then
//!   DISCARDED (the `i < 3` guard fails before the body), i.e. IGNORED, NOT an
//!   error (MEASURED against ground UNIT_TEST cc:529-551 "get_rows_mac_address"
//!   which feeds "A4:83:E7" -> [0xA4,0x83,0xE7]). The `stoul(tmp, nullptr, 16)`
//!   leg folds to `u32::from_str_radix(tmp, 16)` then `as u8` (the ground's
//!   `static_cast<uint8_t>` truncation). DOCUMENTED DIVERGENCES (both
//!   unreachable for the real fingerprint domain — MACs are clean
//!   `HH:HH:HH` colon-hex): (1) `stoul` parses the LEADING hex digits and
//!   ignores trailing junk / skips leading ws / accepts a `0x` prefix, while
//!   `from_str_radix` requires the WHOLE token to be base-16; (2) `stoul`
//!   THROWS `std::invalid_argument`/`out_of_range` on an unparseable token
//!   (uncaught -> the ground terminates), while the port folds a parse failure
//!   to 0 via `unwrap_or_default` (the house no-panic law). Neither divergence
//!   is observable for well-formed MAC input.
//!
//! push operator[]-FOLD (cc:124-143 — INSERT-OR-GET, NOT emplace-keep-first):
//!   cc:126 `DeviceInfoProtoFingerprint& proto_fp =
//!   service_type_fps[raw_fp.service_type];` — `std::unordered_map::operator[]`
//!   VALUE-INITIALIZES (default-constructs) the mapped value when the key is
//!   ABSENT, then returns a reference to the (possibly fresh) entry. This is
//!   the OPPOSITE of the C48/C52 `emplace` keep-first law (rna_fingerprint_tcp.rs
//!   :91-104) — here the entry is INSERT-OR-GET keyed by service_type and the
//!   SAME `proto_fp` reference is reused across repeated pushes of one
//!   service_type (so `rows` GROWS, cc:142 `push_back`). The port rides
//!   `HashMap::entry(key).or_default()` — `or_default` value-initializes via
//!   `Default::default()` exactly as operator[] does — then mutates the entry.
//!
//! SEAT (C48/C49/C52/C53 precedent, rna_fingerprint_tcp.rs:401-427):
//!   cc:48 `static THREAD_LOCAL DeviceInfoFpProcessor* deviceinfo_fp_processor
//!   = nullptr;` — `THREAD_LOCAL` expands to `thread_local`
//!   (main/snort_types.h:70-71), so the ground seat is PER-THREAD. The
//!   thread-local pointer shape rides `thread_local! { Cell<*mut T> }` +
//!   get/set fns with the ground's raw-pointer signature (`*mut`; the seat
//!   holds the pointer, the caller borrows) — the C48/C49/C52/C53 house fold.
//!
//! NO-WARNING (MEASURED): the ground rna_fingerprint_deviceinfo.cc carries
//!   ZERO `WarningMessage`/warning legs (grep measured 0 hits), unlike the
//!   C48/C52 faces — so push/set_field/set_mac emit NO warning and this face
//!   does NOT route through the C48 warning-message bridge (the C52 TCP
//!   warning-seat face, rna_fingerprint_tcp.rs:96-104/371-377).
//!
//! LANDED-LEGS (U9f; ground cites, MEASURED — the MPSE/match legs landed over
//! the real U9e SearchTool):
//! * `~DeviceInfoFpProcessor()` — cc:84-87 (h:104): `delete
//!   service_type_mpse;`. FOLDED to the Rust `Drop` impl: the seat is owned by
//!   value (`Option<SearchTool>`), so Rust `Drop` runs the delete leg. The
//!   ground `delete mpsegrp;` → `delete normal_mpse` leg folds to `SearchTool`'s
//!   own `Drop` (search_tool.rs:564-589: `AC_FULL_API.dtor(seat)` then nulls
//!   `mpsegrp.normal_mpse`, so `MpseGroup::Drop` mpse_batch.rs:408 sees null —
//!   no double-free).
//! * `make_mpse(bool priority)` — cc:89-104 (h:106): builds the
//!   `SearchTool` over `service_type_fps`. The GROUND BUG at cc:97
//!   (`if (service_type_mpse or service_type_fps.empty()) return;`) is ported
//!   VERBATIM: after the priority delete the seat is null, so the `service_type_
//!   mpse` arm NEVER fires on the priority path; on the non-priority path it
//!   returns early when the seat EXISTS or fps is empty. Observable via the
//!   ground TEST_CASE `get_rows_no_patterns_loaded` (cc:491-501). The ground
//!   zero-arg `new SearchTool` (cc:100) reads `SnortConfig::get_conf()`
//!   internally (search_tool.cc:36-52); the port threads the config EXPLICITLY
//!   (the extractor_json_logger.rs:47 "NO global config seat" precedent + the
//!   search_tool.rs:17-25 thread-seat precedent) — see the make_mpse body.
//! * `collect_rows(...)` — cc:106-113: the SearchTool find_all callback. The
//!   ground signature is the 5-arg `MpseMatch`-shaped callback
//!   `(void* id, void*, int, void* data, void*)` (search_common.rs:94-101);
//!   `id` folds to arg0 (`udata` from `add`), `data` to arg3 (`context` from
//!   `find_all`). Ground pushes `&row` POINTERS into `proto_fp->rows`; the Rust
//!   fold is 1-to-1 — the out-vector is `Vec<*const DeviceInfoRowFingerprint>`
//!   (the raw-pointer face of the ground `vector<const DeviceInfoRowFingerprint*>`,
//!   h:108), so NO divergence is needed (brief :77 "prefer the faithful fold").
//! * `get_rows(...)` — cc:115-122 (h:108): the SearchTool find_all walk.
//! * `match_row_fields(...)` — cc:170-197: the kv-pair pattern match (pure, no
//!   Packet/logger dependency — lands this unit; the ground `static` folds to
//!   a `pub fn`).
//! * `get_client_rna_tracker` / `get_server_rna_tracker` — cc:199-202 /
//!   cc:204-207; `get_deviceinfo_ip` — cc:209-213; `log_device_name_change` —
//!   cc:215-229: the Packet/RNAFlow/RnaTracker legs. Deferred (Packet/RNAFlow/
//!   RnaTracker unported).
//! * `RnaDeviceDiscovery::process(...)` — cc:231-406 (h:129-133) + the
//!   cc:119-127 `struct MatchedRowInfo`: the discovery entry point. Deferred
//!   (rides get_rows + the Packet legs).
//! * The cc:408-578 `#ifdef UNIT_TEST` catch2 block: not production — its
//!   expectations re-derive in tests/rna_fingerprint_deviceinfo_parity_test.rs.

use crate::search_engines::search_tool::SearchTool;
use std::collections::HashMap;
use std::os::raw::{c_int, c_void};

/// Ground h:48 `const uint8_t DEVICEINFO_MASK_MANUFACTURER = 0x01;`.
pub const DEVICEINFO_MASK_MANUFACTURER: u8 = 0x01;
/// Ground h:49 `const uint8_t DEVICEINFO_MASK_MODEL = 0x02;`.
pub const DEVICEINFO_MASK_MODEL: u8 = 0x02;
/// Ground h:50 `const uint8_t DEVICEINFO_MASK_DEVICENAME = 0x04;`.
pub const DEVICEINFO_MASK_DEVICENAME: u8 = 0x04;
/// Ground h:51 `const uint8_t DEVICEINFO_MASK_VERSION = 0x08;`.
pub const DEVICEINFO_MASK_VERSION: u8 = 0x08;

/// Ground h:45 `DEVICEINFO_FIELD_MAX = 4` — the count sentinel (array size /
/// loop bound; never a field index — see the ENUM-FOLD note above).
pub const DEVICEINFO_FIELD_MAX: usize = 4;

/// Ground h:39-46 `enum DeviceInfoFieldType : uint8_t` — the four field
/// enumerators + the `Max = 4` count sentinel. `#[repr(u8)]` gives the C-enum
/// u8 backing (the task's "enum(u8)"); casts ride `as u8` / `as usize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeviceInfoFieldType {
    /// Ground h:41 `DEVICEINFO_FIELD_MANUFACTURER = 0`.
    Manufacturer = 0,
    /// Ground h:42 `DEVICEINFO_FIELD_MODEL = 1`.
    Model = 1,
    /// Ground h:43 `DEVICEINFO_FIELD_DEVICENAME = 2`.
    DeviceName = 2,
    /// Ground h:44 `DEVICEINFO_FIELD_VERSION = 3`.
    Version = 3,
    /// Ground h:45 `DEVICEINFO_FIELD_MAX = 4` — the count sentinel (NOT a
    /// valid field index; set_field/has_field bounds-check it away).
    Max = 4,
}

/// Ground h:53-58 `const uint8_t DEVICEINFO_FIELD_TO_MASK[DEVICEINFO_FIELD_MAX]
/// = { DEVICEINFO_MASK_MANUFACTURER, DEVICEINFO_MASK_MODEL,
/// DEVICEINFO_MASK_DEVICENAME, DEVICEINFO_MASK_VERSION };` — the field->mask
/// table (index == the enum discriminant).
pub const DEVICEINFO_FIELD_TO_MASK: [u8; DEVICEINFO_FIELD_MAX] = [
    DEVICEINFO_MASK_MANUFACTURER,
    DEVICEINFO_MASK_MODEL,
    DEVICEINFO_MASK_DEVICENAME,
    DEVICEINFO_MASK_VERSION,
];

/// Ground h:60-75 `class SO_PUBLIC DeviceInfoRowFingerprint : public
/// FpFingerprint`. The three `FpFingerprint` base fields ride FLATTENED
/// (CITED-DEV at landing — see the module FLATTEN note; the base is now
/// ported at rna_fingerprint.rs `FpFingerprint`, C55); `ttl` is NEVER
/// touched here and NOT carried. Then the own fields h:63-70.
#[derive(Debug, Clone)]
pub struct DeviceInfoRowFingerprint {
    /// base rna_fingerprint.h:65 `uint32_t fpid = 0;` (push ctor cc:130).
    pub fpid: u32,
    /// base rna_fingerprint.h:66 `uint32_t fp_type = 0;` (push ctor cc:132).
    pub fp_type: u32,
    /// base rna_fingerprint.h:67 `std::string fpuuid;` -> "" (push ctor cc:131).
    pub fpuuid: String,
    /// h:63 `uint8_t field_mask = 0;`
    pub field_mask: u8,
    /// h:64 `std::string patterns[DEVICEINFO_FIELD_MAX];` -> ["","","",""].
    pub patterns: [String; DEVICEINFO_FIELD_MAX],
    /// h:65 `std::string values[DEVICEINFO_FIELD_MAX];` -> ["","","",""].
    pub values: [String; DEVICEINFO_FIELD_MAX],
    /// h:66 `std::string cpe_prefix;` -> "".
    pub cpe_prefix: String,
    /// h:67 `std::string cpe_version;` -> "".
    pub cpe_version: String,
    /// h:68 `std::string cpe_postfix;` -> "".
    pub cpe_postfix: String,
    /// h:69 `uint8_t mac_addr[3] = {0};` -> [0,0,0].
    pub mac_addr: [u8; 3],
    /// h:70 `bool mac_addr_set = false;`
    pub mac_addr_set: bool,
}

impl Default for DeviceInfoRowFingerprint {
    /// Ground NSDMI defaults (h:63-70) + the flattened base NSDMI
    /// (rna_fingerprint.h:65-67: fpid=0, fp_type=0, fpuuid=""). `ttl` is NOT
    /// carried (the FLATTEN note). Arrays of `String` have no std `Default`,
    /// so this is a hand impl rather than `#[derive(Default)]`.
    fn default() -> Self {
        Self {
            fpid: 0,
            fp_type: 0,
            fpuuid: String::new(),
            field_mask: 0,
            patterns: [String::new(), String::new(), String::new(), String::new()],
            values: [String::new(), String::new(), String::new(), String::new()],
            cpe_prefix: String::new(),
            cpe_version: String::new(),
            cpe_postfix: String::new(),
            mac_addr: [0, 0, 0],
            mac_addr_set: false,
        }
    }
}

impl DeviceInfoRowFingerprint {
    /// Ground h:60 default ctor (implicit; value-init via the NSDMI above).
    pub fn new() -> Self {
        Self::default()
    }

    /// Ground cc:62-70 `void DeviceInfoRowFingerprint::set_field(DeviceInfoFieldType
    /// type, const std::string& pattern, const std::string& value)` —
    /// `if (pattern.empty()) return; patterns[type] = pattern; values[type] =
    /// value; field_mask |= DEVICEINFO_FIELD_TO_MASK[type];`. The empty-pattern
    /// gate is mirrored verbatim. The array writes / mask OR are bounds-checked
    /// via `.get_mut` / `.get` so the `Max = 4` sentinel (out of range for the
    /// 4-slot arrays — the ground's index would be UB) no-ops instead of
    /// panicking; this is unreachable for the four real field types (the
    /// ENUM-FOLD note: MAX is never passed to set_field in the ground).
    pub fn set_field(&mut self, field_type: DeviceInfoFieldType, pattern: &str, value: &str) {
        // cc:65-66: the empty-pattern gate.
        if pattern.is_empty() {
            return;
        }
        let idx = field_type as usize;
        // cc:67: patterns[type] = pattern;
        if let Some(slot) = self.patterns.get_mut(idx) {
            *slot = pattern.to_string();
        }
        // cc:68: values[type] = value;
        if let Some(slot) = self.values.get_mut(idx) {
            *slot = value.to_string();
        }
        // cc:69: field_mask |= DEVICEINFO_FIELD_TO_MASK[type];
        if let Some(&mask) = DEVICEINFO_FIELD_TO_MASK.get(idx) {
            self.field_mask |= mask;
        }
    }

    /// Ground cc:72-82 `void DeviceInfoRowFingerprint::set_mac(const
    /// std::string& mac)` — the getline/stoul fold (see the module
    /// set_mac getline-FOLD + stoul-FOLD note). `if (mac.empty()) return;`
    /// (cc:74-75) then `while (getline(ss, tmp, ':') && i < 3) mac_addr[i++] =
    /// static_cast<uint8_t>(stoul(tmp, nullptr, 16));` (cc:76-80) then
    /// `mac_addr_set = true;` (cc:81 — OUTSIDE the loop, so a non-empty mac
    /// ALWAYS sets the flag even when fewer than 3 tokens are present).
    pub fn set_mac(&mut self, mac: &str) {
        // cc:74-75: the empty-mac gate.
        if mac.is_empty() {
            return;
        }
        // cc:76-80: getline(':') -> split(':'); the `i < 3` cap stops at the
        // 3rd token (a 4th token is ignored, NOT an error). stoul base-16 ->
        // u32::from_str_radix(.,16) as u8 (the static_cast<uint8_t> truncation;
        // a parse failure folds to 0 per the no-panic law — the DIVERGENCES note).
        let mut i = 0usize;
        for token in mac.split(':') {
            if i >= 3 {
                break;
            }
            self.mac_addr[i] = u32::from_str_radix(token, 16).unwrap_or_default() as u8;
            i += 1;
        }
        // cc:81: mac_addr_set = true; (unconditional for a non-empty mac).
        self.mac_addr_set = true;
    }

    /// Ground h:74 (inline) `bool has_field(DeviceInfoFieldType type) const {
    /// return (field_mask & DEVICEINFO_FIELD_TO_MASK[type]) != 0; }`. The
    /// `Max = 4` sentinel (out of range for the mask table — the ground's
    /// index would be UB) folds to false via `.get`; unreachable for the four
    /// real field types (the ENUM-FOLD note).
    pub fn has_field(&self, field_type: DeviceInfoFieldType) -> bool {
        DEVICEINFO_FIELD_TO_MASK
            .get(field_type as usize)
            .is_some_and(|&mask| (self.field_mask & mask) != 0)
    }
}

/// Ground h:77-82 `class SO_PUBLIC DeviceInfoProtoFingerprint` — pure data
/// (no base class, no methods).
#[derive(Debug, Clone, Default)]
pub struct DeviceInfoProtoFingerprint {
    /// h:80 `std::string service_type;` -> "".
    pub service_type: String,
    /// h:81 `std::vector<DeviceInfoRowFingerprint> rows;` -> [].
    pub rows: Vec<DeviceInfoRowFingerprint>,
}

/// Ground h:84-99 `class SO_PUBLIC DeviceInfoRawFingerprint : public
/// FpFingerprint` — the 12-field device face + the three flattened base
/// fields (CITED-DEV — see the module FLATTEN note; `ttl` NOT carried). This
/// is the seat the rna_module set() deviceinfo legs will need later.
#[derive(Debug, Clone, Default)]
pub struct DeviceInfoRawFingerprint {
    /// base rna_fingerprint.h:65 `uint32_t fpid = 0;` (push ctor cc:130).
    pub fpid: u32,
    /// base rna_fingerprint.h:66 `uint32_t fp_type = 0;` (push ctor cc:132).
    pub fp_type: u32,
    /// base rna_fingerprint.h:67 `std::string fpuuid;` -> "" (push ctor cc:131).
    pub fpuuid: String,
    /// h:87 `std::string service_type;` -> "".
    pub service_type: String,
    /// h:88 `std::string manufacturer_pattern;` -> "".
    pub manufacturer_pattern: String,
    /// h:89 `std::string manufacturer;` -> "".
    pub manufacturer: String,
    /// h:90 `std::string model_pattern;` -> "".
    pub model_pattern: String,
    /// h:91 `std::string model;` -> "".
    pub model: String,
    /// h:92 `std::string devicename_pattern;` -> "".
    pub devicename_pattern: String,
    /// h:93 `std::string devicename;` -> "".
    pub devicename: String,
    /// h:94 `std::string version_pattern;` -> "".
    pub version_pattern: String,
    /// h:95 `std::string version_value;` -> "".
    pub version_value: String,
    /// h:96 `std::string mac_addr;` -> "".
    pub mac_addr: String,
    /// h:97 `std::string cpe_prefix;` -> "".
    pub cpe_prefix: String,
    /// h:98 `std::string cpe_postfix;` -> "".
    pub cpe_postfix: String,
}

/// Ground h:101-115 `class SO_PUBLIC DeviceInfoFpProcessor` over the private
/// h:113 `std::unordered_map<std::string, DeviceInfoProtoFingerprint>
/// service_type_fps;` + the h:114 `snort::SearchTool* service_type_mpse`
/// seat. The U9f MPSE legs ([`DeviceInfoFpProcessor::make_mpse`] cc:89-104,
/// [`DeviceInfoFpProcessor::get_rows`] cc:115-122, [`collect_rows`] cc:106-113)
/// land over the real U9e `SearchTool` (src/search_engines/search_tool.rs).
/// The ground dtor cc:84-87 folds to the Rust `Drop` impl (the seat is owned
/// by value; Rust `Drop` runs the delete leg).
#[derive(Default)]
pub struct DeviceInfoFpProcessor {
    /// h:113 `std::unordered_map<std::string, DeviceInfoProtoFingerprint>
    /// service_type_fps;` — HashMap keyed by service_type (the CONTAINER note;
    /// C48 SmbFpProcessor / C52 TcpFpProcessor precedent). INSERT-OR-GET via
    /// operator[] (the push operator[]-FOLD note).
    service_type_fps: HashMap<String, DeviceInfoProtoFingerprint>,
    /// h:114 `snort::SearchTool* service_type_mpse = nullptr;` — owned by
    /// value. Null until [`DeviceInfoFpProcessor::make_mpse`] builds it; the
    /// Rust `Drop` impl runs the ground cc:84-87 `delete service_type_mpse;`
    /// leg (Rust `Drop` on `SearchTool` calls `AC_FULL_API.dtor` + nulls the
    /// engine seat — the ground `delete mpsegrp;` → `delete normal_mpse` leg).
    service_type_mpse: Option<SearchTool>,
}

impl DeviceInfoFpProcessor {
    /// Ground h:101 default ctor (implicit; the NSDMI leaves service_type_fps
    /// empty and service_type_mpse null).
    pub fn new() -> Self {
        Self::default()
    }

    /// Ground cc:124-143 `void DeviceInfoFpProcessor::push(const
    /// DeviceInfoRawFingerprint& raw_fp)` — the INSERT-OR-GET build (see the
    /// module push operator[]-FOLD note). cc:126 `service_type_fps[raw_fp.
    /// service_type]` (operator[] value-inits on absence) -> `entry(key).
    /// or_default()`; cc:127 service_type copy; cc:129-132 the row's three
    /// flattened base fields; cc:133-136 the four set_field legs; cc:137-139
    /// the cpe legs (cpe_version == version_value, cc:138); cc:140 set_mac;
    /// cc:142 `rows.push_back(std::move(row))`. NO warning leg (the
    /// NO-WARNING note).
    pub fn push(&mut self, raw_fp: &DeviceInfoRawFingerprint) {
        // cc:126: operator[] INSERT-OR-GET keyed by service_type (value-init on
        // absence == Default::default() via or_default).
        let proto_fp = self
            .service_type_fps
            .entry(raw_fp.service_type.clone())
            .or_default();
        // cc:127: proto_fp.service_type = raw_fp.service_type;
        proto_fp.service_type = raw_fp.service_type.clone();

        // cc:129-132: build the row's three flattened base fields.
        let mut row = DeviceInfoRowFingerprint::new();
        row.fpid = raw_fp.fpid;
        row.fpuuid = raw_fp.fpuuid.clone();
        row.fp_type = raw_fp.fp_type;

        // cc:133-136: the four set_field legs (empty-pattern no-ops ride the
        // ported set_field gate, cc:65-66).
        row.set_field(
            DeviceInfoFieldType::Manufacturer,
            &raw_fp.manufacturer_pattern,
            &raw_fp.manufacturer,
        );
        row.set_field(
            DeviceInfoFieldType::Model,
            &raw_fp.model_pattern,
            &raw_fp.model,
        );
        row.set_field(
            DeviceInfoFieldType::DeviceName,
            &raw_fp.devicename_pattern,
            &raw_fp.devicename,
        );
        row.set_field(
            DeviceInfoFieldType::Version,
            &raw_fp.version_pattern,
            &raw_fp.version_value,
        );

        // cc:137-139: the cpe legs (cpe_version == version_value, cc:138).
        row.cpe_prefix = raw_fp.cpe_prefix.clone();
        row.cpe_version = raw_fp.version_value.clone();
        row.cpe_postfix = raw_fp.cpe_postfix.clone();

        // cc:140: set_mac (the getline/stoul fold).
        row.set_mac(&raw_fp.mac_addr);

        // cc:142: proto_fp.rows.push_back(std::move(row)).
        proto_fp.rows.push(row);
    }

    /// Ground h:110 (inline) `bool has_pattern() const { return
    /// service_type_mpse != nullptr; }`. Now the REAL seat check — the U9f
    /// `make_mpse` leg builds `service_type_mpse`, so the ground's null check
    /// reads as `is_some()` here (was the hardcoded `false` while the leg was
    /// DOCUMENT-DEFERRED).
    pub fn has_pattern(&self) -> bool {
        self.service_type_mpse.is_some()
    }

    /// Ground cc:89-104 `void DeviceInfoFpProcessor::make_mpse(bool priority)`
    /// (h:106). Builds the `SearchTool` over `service_type_fps`.
    ///
    /// GROUND BUG — ported VERBATIM (cc:97):
    /// ```c
    /// if (service_type_mpse or service_type_fps.empty())
    ///     return;
    /// ```
    /// After the priority delete (cc:91-95) the seat is null, so the
    /// `service_type_mpse` arm NEVER fires on the priority path; on the
    /// non-priority path it returns early when the seat EXISTS or fps is empty.
    /// Observable via the ground TEST_CASE `get_rows_no_patterns_loaded`
    /// (cc:491-501): empty fps → early return → null seat → `has_pattern()`
    /// false → `get_rows` empty.
    ///
    /// HOUSE FOLD (the ground zero-arg `new SearchTool`, cc:100, reads
    /// `SnortConfig::get_conf()` internally — search_tool.cc:36-52; the port
    /// has NO global config seat reachable from the rna module, the
    /// extractor_json_logger.rs:47 precedent + the search_tool.rs:17-25
    /// thread-seat precedent): `make_mpse` threads `fp = null` +
    /// `offload_limit = 99999` (the verified ground default, snort_configp.rs
    /// :406/:595, h:239 "disabled") + `override_method = None`. With
    /// `fp = null` + `override = None`, `SearchTool::new` resolves method to
    /// `"ac_full"` and passes `Some("ac_full")` to `create_normal_mpse_type`,
    /// which NEVER dereferences `fp` (the `ty.is_none() && !fp.is_null()` guard
    /// at mpse_batch.rs:287-290). The engine seat still requires the ac_full
    /// plugin registered (`PluginManager::load_plugins(se_ac_full())`) +
    /// explicit `acf_init()`; without it `get_search_api("ac_full")` returns
    /// null → null seat → `add`/`prep`/`find_all` no-op (release) or the ctor
    /// `debug_assert!` fires (debug). The twin rides that bootstrap
    /// (tests/search_tool_parity_test.rs:236-251 `ensure_engine`).
    ///
    /// The ground `add` char* overload (cc:102) defaults `no_case = true,
    /// literal = true` (search_tool.h:45-49); the Rust `add` face takes them
    /// EXPLICITLY, so both ride `true`. The pattern id (cc:102 `&kv.second`)
    /// folds to the proto's `*mut c_void` seat (the collect_rows id fold).
    pub fn make_mpse(&mut self, priority: bool) {
        // cc:91-95: if (priority) { delete service_type_mpse; service_type_mpse
        // = nullptr; } — Rust folds to None (the owned SearchTool drops).
        if priority {
            self.service_type_mpse = None;
        }

        // cc:97-98: GROUND BUG — `if (service_type_mpse or
        // service_type_fps.empty()) return;`. Ported VERBATIM (the
        // ground-bug early-return; do NOT "fix" the dead `service_type_mpse`
        // arm — it is the ground reality).
        if self.service_type_mpse.is_some() || self.service_type_fps.is_empty() {
            return;
        }

        // cc:100: service_type_mpse = new SearchTool; — the ground zero-arg
        // ctor reads SnortConfig::get_conf() internally; the port threads the
        // config EXPLICITLY (the HOUSE FOLD note above).
        let mut st = SearchTool::new(std::ptr::null_mut(), 99999, true, None);

        // cc:101-102: for (kv : service_type_fps)
        //   service_type_mpse->add(kv.second.service_type.c_str(),
        //                          kv.second.service_type.size(), &kv.second);
        // The ground `add` char* overload defaults no_case=true, literal=true
        // (search_tool.h:45-49). The id `&kv.second` folds to the proto's
        // `*mut c_void` seat.
        //
        // SAFETY: the engine heap-copies the pattern bytes (acsmx2.rs:1179-1188
        // `ConvertCaseEx` + `copy_nonoverlapping`; the ground acsmx2.cc:799-807
        // `AC_MALLOC` + `ConvertCaseEx` + `memcpy`) and stores ONLY the opaque
        // `udata` pointer (`(*plist).udata = user`, acsmx2.rs:1195; the ground
        // acsmx2.cc:812 `plist->udata = user`). The engine NEVER dereferences
        // the id during search — `collect_rows` casts it back to the proto.
        // The proto seat lives in `self.service_type_fps` (the HashMap value);
        // the processor (thread-local seat, cc:48) outlives every `find_all`
        // call, so the cast-back is type-sound. `as *mut c_void` is a SAFE
        // coercion (rna_flow.rs:402 precedent); the cast-BACK is the unsafe leg
        // (cited at collect_rows).
        for (key, proto_fp) in &self.service_type_fps {
            let id = proto_fp as *const DeviceInfoProtoFingerprint as *mut c_void;
            let pat = key.as_bytes().as_ptr();
            let len = key.len() as u32;
            st.add(pat, len, id, true, true);
        }

        // cc:103: service_type_mpse->prep();
        st.prep();

        self.service_type_mpse = Some(st);
    }

    /// Ground cc:115-122 `void DeviceInfoFpProcessor::get_rows(const char*
    /// service, std::vector<const DeviceInfoRowFingerprint*>& rows)` (h:108).
    /// The SearchTool find_all walk: clear `rows`, return if the seat is null,
    /// else `find_all(service, strlen(service), collect_rows, false, &rows)`.
    ///
    /// FOLD (1-to-1, brief :75-78): the ground out-param is
    /// `std::vector<const DeviceInfoRowFingerprint*>&` (h:108) and `collect_rows`
    /// pushes `&row` POINTERS into it (cc:110-112). Rust folds that to
    /// `Vec<*const DeviceInfoRowFingerprint>` — the raw-pointer face of the
    /// ground `vector<const T*>` — so the fold is 1-to-1 and NO divergence is
    /// needed (brief :77 "prefer the fold that keeps match_row_fields faithful").
    ///
    /// `&mut self` (NOT `&self`): the ground `get_rows` is NON-const (h:108) and
    /// `SearchTool::find_all` is `&mut self`, so the mutable receiver is the
    /// faithful shape — no reborrow/unsafe needed.
    pub fn get_rows(&mut self, service: &str, rows: &mut Vec<*const DeviceInfoRowFingerprint>) {
        rows.clear();
        // cc:119-120: if (!service_type_mpse) return;
        if self.service_type_mpse.is_none() {
            return;
        }
        // cc:121: service_type_mpse->find_all(service, strlen(service),
        //                  collect_rows, false, &rows);
        //
        // SAFETY: `self.service_type_mpse` is Some (checked above) and the
        // `Some` arm holds the owned `SearchTool`; `find_all` takes `&mut self`
        // on it (a disjoint field borrow from the `rows` out-param — no aliasing).
        // The `rows` vector is cast to the `user_data` (arg3) `*mut c_void` seat
        // for the callback; `collect_rows` casts it back to
        // `*mut Vec<*const DeviceInfoRowFingerprint>` and pushes row pointers.
        // The raw-pointer casts are the house `*mut c_void` seat idiom (the
        // rna_flow.rs:402 `self as *mut RNAFlow as *mut c_void` safe coercion;
        // the cast-BACK inside collect_rows is the unsafe leg, cited there).
        if let Some(st) = self.service_type_mpse.as_mut() {
            let user_data = rows as *mut Vec<*const DeviceInfoRowFingerprint> as *mut c_void;
            st.find_all(
                service.as_ptr(),
                service.len() as u32,
                collect_rows,
                false,
                user_data,
            );
        }
    }

    /// Ground cc:170-197 `static uint8_t
    /// DeviceInfoFpProcessor::match_row_fields(const DeviceInfoRowFingerprint&
    /// row, const std::vector<std::pair<std::string, std::string>>& kv_pairs,
    /// uint8_t* extracted_values)`. The kv-pair pattern match — PURE (no
    /// Packet/logger/config dependency), so it LANDS this unit.
    ///
    /// GROUND (cc:170-197, verbatim):
    /// ```c
    /// uint8_t matched_mask = 0;
    /// for (auto& kv : kv_pairs) {
    ///     std::string kv_string = kv.first + "=" + kv.second;
    ///     for (int t = 0; t < DEVICEINFO_FIELD_MAX; t++) {
    ///         if (row->patterns[t].empty()) continue;
    ///         if (kv_string.find(row->patterns[t]) != std::string::npos) {
    ///             matched_mask |= DEVICEINFO_FIELD_TO_MASK[t];
    ///             extracted_values[t] = row->values[t].empty() ? kv.second : row->values[t];
    ///         }
    ///     }
    /// }
    /// return matched_mask == row->field_mask;
    /// ```
    ///
    /// HOUSE FOLDS: the ground `static` member folds to a `pub fn` (it reads no
    /// `self`). The ground `kv_string.find(pattern) != npos` is a SUBSTRING
    /// search — `str::contains` (the Rust face of `std::string::find`). The
    /// ground `extracted_values[t]` is a `uint8_t*` out-array; the port face
    /// rides `&mut [String; DEVICEINFO_FIELD_MAX]` (the string values the
    /// deferred log leg cc:280+ reads), so the empty-check fold is
    /// `row.values[t].is_empty()` (the C54 `values: [String; 4]` default `""`).
    /// The `kv.first + "=" + kv.second` concat rides `format!`/`+`.
    pub fn match_row_fields(
        row: &DeviceInfoRowFingerprint,
        kv_pairs: &[(String, String)],
        extracted_values: &mut [String; DEVICEINFO_FIELD_MAX],
    ) -> bool {
        let mut matched_mask: u8 = 0;
        for (first, second) in kv_pairs {
            // cc:173: std::string kv_string = kv.first + "=" + kv.second;
            let kv_string = format!("{first}={second}");
            // cc:174: for (int t = 0; t < DEVICEINFO_FIELD_MAX; t++)
            for t in 0..DEVICEINFO_FIELD_MAX {
                // cc:175: if (row->patterns[t].empty()) continue;
                if row.patterns[t].is_empty() {
                    continue;
                }
                // cc:176: if (kv_string.find(row->patterns[t]) != std::string::npos)
                if kv_string.contains(row.patterns[t].as_str()) {
                    // cc:177: matched_mask |= DEVICEINFO_FIELD_TO_MASK[t];
                    matched_mask |= DEVICEINFO_FIELD_TO_MASK[t];
                    // cc:178: extracted_values[t] = row->values[t].empty() ?
                    //          kv.second : row->values[t];
                    extracted_values[t] = if row.values[t].is_empty() {
                        second.clone()
                    } else {
                        row.values[t].clone()
                    };
                }
            }
        }
        // cc:196: return matched_mask == row->field_mask;
        matched_mask == row.field_mask
    }

    /// Twin/future-leg accessor (CITED-DEV extension): the ground keeps
    /// `service_type_fps` PRIVATE (h:113) and exposes NO accessor, but the
    /// twin + the future make_mpse/get_rows legs need a borrow face over the
    /// container (the C52 `get_tcp_fps` accessor seam, rna_fingerprint_tcp.rs
    /// :390-398, where the ground DID have an inline accessor). Returns the
    /// container borrow (`&HashMap<String, DeviceInfoProtoFingerprint>`, the
    /// port face of the ground `std::unordered_map`).
    pub fn service_type_fps(&self) -> &HashMap<String, DeviceInfoProtoFingerprint> {
        &self.service_type_fps
    }
}

/// Ground cc:106-113 `static int collect_rows(void* id, void*, int, void* data,
/// void*)` — the `SearchTool::find_all` callback that `get_rows` (cc:121)
/// registers. The ground `static` member folds to a free `pub unsafe extern
/// "C" fn` (it reads no `self`).
///
/// GROUND (cc:106-113, verbatim):
/// ```c
/// static int collect_rows(void* id, void*, int, void* data, void*) {
///     DeviceInfoProtoFingerprint* proto_fp = static_cast<DeviceInfoProtoFingerprint*>(id);
///     auto* rows = static_cast<std::vector<const DeviceInfoRowFingerprint*>*>(data);
///     for (const auto& row : proto_fp->rows)
///         rows->push_back(&row);
///     return 0;
/// }
/// ```
///
/// ARG FOLD (search_common.rs:94-101 `MpseMatch`): the engine dispatches
/// `match_fn(udata, rule_option_tree, index, context, neg_list)` (acsmx2.rs
/// :1589-1595); arg0 = `udata` (the `id` from `add`, i.e. `&kv.second` — the
/// proto), arg3 = `context` (the `user_data` from `find_all`, i.e. the `rows`
/// out-vector). The ground signature `(void* id, void*, int, void* data, void*)`
/// matches that arity 1-to-1.
///
/// ROW-POINTER FOLD (1-to-1, brief :75-78): the ground pushes `&row` POINTERS
/// into the out-vector; the Rust out-vector is `Vec<*const
/// DeviceInfoRowFingerprint>` (the raw-pointer face of the ground
/// `vector<const DeviceInfoRowFingerprint*>`, h:108), so the fold is 1-to-1.
///
/// RETURN: `0` (cc:112). The engine's search_all KEEPS walking while the
/// callback returns 0 (a positive return stops the multi-match walk; acsmx2.rs
/// :1595-1599), so `collect_rows` MUST return 0 to collect ALL rows — the
/// ground behavior.
///
/// SAFETY: arg0 (`id`) is the `&kv.second` proto pointer that `make_mpse`
/// registered via `add` (the id fold there, citing the engine heap-copies
/// pattern bytes and stores ONLY this opaque pointer, acsmx2.rs:1179-1195). The
/// proto lives in `self.service_type_fps` (the HashMap value); the processor
/// (thread-local seat, cc:48) outlives every `find_all` call, so the cast-back
/// to `*mut DeviceInfoProtoFingerprint` is type-sound and the pointer is live
/// for the whole callback. Arg3 (`data`) is the `rows` out-vector that
/// `get_rows` cast to `*mut c_void`; the cast-back to `*mut
/// Vec<*const DeviceInfoRowFingerprint>` is type-sound (the same allocation
/// `get_rows` passed). The engine never mutates `proto_fp->rows` during the
/// walk, so the `&row` borrows pushed out are valid for the caller's lifetime.
pub unsafe extern "C" fn collect_rows(
    id: *mut c_void,
    _tree: *mut c_void,
    _index: c_int,
    data: *mut c_void,
    _neg_list: *mut c_void,
) -> c_int {
    // SAFETY: both casts are the cited cast-backs above (live, type-sound).
    unsafe {
        // cc:107-108: proto_fp = static_cast<DeviceInfoProtoFingerprint*>(id);
        //             rows = static_cast<vector<const DeviceInfoRowFingerprint*>*>(data);
        let proto_fp = &*(id as *const DeviceInfoProtoFingerprint);
        let rows = &mut *(data as *mut Vec<*const DeviceInfoRowFingerprint>);
        // cc:110-111: for (const auto& row : proto_fp->rows) rows->push_back(&row);
        for row in &proto_fp.rows {
            rows.push(std::ptr::from_ref(row));
        }
        // cc:112: return 0; (keep walking — collect ALL rows).
        0
    }
}

// cc:48 `static THREAD_LOCAL DeviceInfoFpProcessor* deviceinfo_fp_processor =
// nullptr;` — the PER-THREAD processor seat. `THREAD_LOCAL` == `thread_local`
// (main/snort_types.h:70-71). The thread-local pointer shape rides the C48
// precedent (rna_fingerprint_smb.rs:270-273) / C49 (rna_fingerprint_udp.rs
// :357-360) / C52 (rna_fingerprint_tcp.rs:408-411) (`thread_local! { Cell<
// *mut T> }`). (`//` not `///`: a doc comment cannot attach to the
// `thread_local!` macro expansion.)
thread_local! {
    static DEVICEINFO_FP_PROCESSOR: std::cell::Cell<*mut DeviceInfoFpProcessor> =
        const { std::cell::Cell::new(std::ptr::null_mut()) };
}

/// Ground h:135 `snort::DeviceInfoFpProcessor* get_deviceinfo_fp_processor();`
/// / cc:50-53 `DeviceInfoFpProcessor* get_deviceinfo_fp_processor() { return
/// deviceinfo_fp_processor; }` — the per-thread seat read (raw pointer,
/// matching the house `*mut` seat precedent, rna_fingerprint_tcp.rs:418-420;
/// the seat holds the pointer, the caller borrows).
pub fn get_deviceinfo_fp_processor() -> *mut DeviceInfoFpProcessor {
    DEVICEINFO_FP_PROCESSOR.with(|c| c.get())
}

/// Ground h:136 `SO_PUBLIC void set_deviceinfo_fp_processor(snort::
/// DeviceInfoFpProcessor*);` / cc:55-58 `void set_deviceinfo_fp_processor(
/// DeviceInfoFpProcessor* processor) { deviceinfo_fp_processor = processor; }`
/// — the per-thread seat write.
pub fn set_deviceinfo_fp_processor(processor: *mut DeviceInfoFpProcessor) {
    DEVICEINFO_FP_PROCESSOR.with(|c| c.set(processor));
}