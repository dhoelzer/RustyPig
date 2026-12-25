//! Flat, cite-heavy literal port of the `rna_fingerprint_deviceinfo` DATA
//! FACE (C54).
//!
//! GROUND (verified md5 + line counts before writing, 2026-12-25):
//!   network_inspectors/rna/rna_fingerprint_deviceinfo.h   138 L
//!     md5 38bb09e8cd0a695ee7d71485a2298f23
//!   network_inspectors/rna/rna_fingerprint_deviceinfo.cc  578 L
//!     md5 0e8b1641833bafb72808a929e59ff6d8
//!
//! LANDED FACES (the data face; the MPSE/match/Packet legs DOCUMENT-DEFER
//! in the DEFERRED-LEGS block at the bottom of this header):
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
//!   service_type_fps;`: [`DeviceInfoFpProcessor::push`] (cc:124-143), the
//!   inline [`DeviceInfoFpProcessor::has_pattern`] (h:110) and the
//!   [`DeviceInfoFpProcessor::service_type_fps`] accessor (the twin/future-leg
//!   seam — the ground keeps the member private and exposes NO accessor).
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
//! DEFERRED-LEGS (ground cites, MEASURED; NOT landed — the MPSE/match/Packet
//! legs):
//! * `~DeviceInfoFpProcessor()` — cc:84-87 (h:104): `delete
//!   service_type_mpse;`. Deferred with the MPSE leg (no Rust dtor surface).
//! * `make_mpse(bool priority)` — cc:89-104 (h:106): builds the
//!   `snort::SearchTool* service_type_mpse` (h:114) over service_type_fps.
//!   SearchTool IS ported (src/search_engines/search_tool.rs) but this is a
//!   SEPARATE pattern unit. Deferred.
//! * `collect_rows(...)` — cc:106-113: the SearchTool find_all callback.
//!   Deferred with make_mpse/get_rows.
//! * `get_rows(...)` — cc:115-122 (h:108): the SearchTool find_all walk.
//!   Deferred (rides make_mpse's service_type_mpse).
//! * `match_row_fields(...)` — cc:170-197: the kv-pair pattern match. Deferred
//!   (the match leg).
//! * `get_client_rna_tracker` / `get_server_rna_tracker` — cc:199-202 /
//!   cc:204-207; `get_deviceinfo_ip` — cc:209-213; `log_device_name_change` —
//!   cc:215-229: the Packet/RNAFlow/RnaTracker legs. Deferred (Packet/RNAFlow/
//!   RnaTracker unported).
//! * `RnaDeviceDiscovery::process(...)` — cc:231-406 (h:129-133) + the
//!   cc:119-127 `struct MatchedRowInfo`: the discovery entry point. Deferred
//!   (rides get_rows + the Packet legs).
//! * The cc:408-578 `#ifdef UNIT_TEST` catch2 block: not production — its
//!   expectations re-derive in tests/rna_fingerprint_deviceinfo_parity_test.rs.

use std::collections::HashMap;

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
/// service_type_fps;`. The h:114 `snort::SearchTool* service_type_mpse`
/// member rides the DOCUMENT-DEFERRED make_mpse leg (see the DEFERRED-LEGS
/// block), so it is NOT landed — [`DeviceInfoFpProcessor::has_pattern`]
/// returns false to mirror the ground's null check until the MPSE leg lands.
#[derive(Debug, Default)]
pub struct DeviceInfoFpProcessor {
    /// h:113 `std::unordered_map<std::string, DeviceInfoProtoFingerprint>
    /// service_type_fps;` — HashMap keyed by service_type (the CONTAINER note;
    /// C48 SmbFpProcessor / C52 TcpFpProcessor precedent). INSERT-OR-GET via
    /// operator[] (the push operator[]-FOLD note).
    service_type_fps: HashMap<String, DeviceInfoProtoFingerprint>,
}

impl DeviceInfoFpProcessor {
    /// Ground h:101 default ctor (implicit; the NSDMI leaves service_type_fps
    /// empty and service_type_mpse null — the latter not landed).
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
    /// service_type_mpse != nullptr; }`. The `service_type_mpse` member rides
    /// the DOCUMENT-DEFERRED make_mpse leg (h:114; DEFERRED-LEGS block), so
    /// until that leg lands the ground's null check reads as `false` here.
    pub fn has_pattern(&self) -> bool {
        false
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