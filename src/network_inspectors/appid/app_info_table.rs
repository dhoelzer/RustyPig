//! Port of snort3 src/network_inspectors/appid/app_info_table.{h,cc}:
//! the AppId -> name/flags/priority lookup tables behind the appid seat.
//! Ground: network_inspectors/appid/app_info_table.h 205 L / 7822 B /
//! md5 126513f69cdda37c08e50570a475320c
//! Ground: network_inspectors/appid/app_info_table.cc 1070 L / 43447 B /
//! md5 1b5e2a4b71ac939b2e47c8f36d9fb3d1
//!
//! DEFERRED to the OdpContext unit (stubs at the bottom of this file):
//! init_appid_info_table's appMapping.data loader (cc:857-1061),
//! load_odp_config (cc:286-834), dump_app_info_table (cc:225-236),
//! dump_appid_configurations (cc:836-848) and
//! add_appid_protocol_reference (cc:850-855) — they need the
//! AppIdConfig / SnortConfig / OdpContext seats, which land later.
//!
//! Storage fold: ground shares raw entry pointers across five maps
//! (h:196-202). This port owns the entries by value in one canonical
//! map and folds the service/client/payload/name maps into AppId
//! indexes; get_app_info_entry consults the tables exactly like ground
//! cc:162-187 (static id mapping first, custom-table fallback).

use std::collections::HashMap;

use crate::log::unified2::MAX_EVENT_APPNAME_LEN;
use crate::network_inspectors::appid::application_ids::{AppId, ApplicationIds};
use crate::target_based::snort_protocols::{SnortProtocolId, UNKNOWN_PROTOCOL_ID};

/// `APP_ID_NONE` (application_ids.h:42) — AppId not searched.
pub const APP_ID_NONE: AppId = ApplicationIds::NONE as AppId;

/// `APP_PRIORITY_DEFAULT` (h:37).
pub const APP_PRIORITY_DEFAULT: u8 = 2;
/// `SF_APPID_MAX` (h:38).
pub const SF_APPID_MAX: AppId = 300000;
/// `SF_APPID_BUILTIN_MAX` (h:39).
pub const SF_APPID_BUILTIN_MAX: AppId = 225000;
/// `SF_APPID_CSD_MIN` (h:40).
pub const SF_APPID_CSD_MIN: AppId = 1000000;
/// `SF_APPID_DYNAMIC_MIN` (h:41).
pub const SF_APPID_DYNAMIC_MIN: AppId = 2000000;

/// `APP_MAPPING_FILE` (cc:59).
pub const APP_MAPPING_FILE: &str = "appMapping.data";

/// Fold of the ground `enum AppInfoFlags` (h:51-69): 14 bit values
/// (1<<0)..(1<<13) with APPINFO_FLAG_END kept last. The C enum feeds
/// integer bit masks (AppInfoFlagsType = uint16_t through the
/// AppInfoMinUint fold, h:92-97), so the values ride as associated u16
/// constants on a namespace struct rather than a Rust enum — flag
/// combinations are the norm, and the entry stores the raw mask.
pub struct AppInfoFlags;

impl AppInfoFlags {
    /// `APPINFO_FLAG_SERVICE_ADDITIONAL` = (1<<0) (h:53).
    pub const SERVICE_ADDITIONAL: u16 = 1 << 0;
    /// `APPINFO_FLAG_SERVICE_UDP_REVERSED` = (1<<1) (h:54).
    pub const SERVICE_UDP_REVERSED: u16 = 1 << 1;
    /// `APPINFO_FLAG_CLIENT_ADDITIONAL` = (1<<2) (h:55).
    pub const CLIENT_ADDITIONAL: u16 = 1 << 2;
    /// `APPINFO_FLAG_CLIENT_USER` = (1<<3) (h:56).
    pub const CLIENT_USER: u16 = 1 << 3;
    /// `APPINFO_FLAG_ACTIVE` = (1<<4) (h:57).
    pub const ACTIVE: u16 = 1 << 4;
    /// `APPINFO_FLAG_SSL_INSPECT` = (1<<5) (h:58).
    pub const SSL_INSPECT: u16 = 1 << 5;
    /// `APPINFO_FLAG_REFERRED` = (1<<6) (h:59).
    pub const REFERRED: u16 = 1 << 6;
    /// `APPINFO_FLAG_DEFER` = (1<<7) (h:60).
    pub const DEFER: u16 = 1 << 7;
    /// `APPINFO_FLAG_IGNORE` = (1<<8) (h:62).
    pub const IGNORE: u16 = 1 << 8;
    /// `APPINFO_FLAG_PERSISTENT` = (1<<9) (h:63).
    pub const PERSISTENT: u16 = 1 << 9;
    /// `APPINFO_FLAG_TP_CLIENT` = (1<<10) (h:64).
    pub const TP_CLIENT: u16 = 1 << 10;
    /// `APPINFO_FLAG_DEFER_PAYLOAD` = (1<<11) (h:65).
    pub const DEFER_PAYLOAD: u16 = 1 << 11;
    /// `APPINFO_FLAG_CLIENT_DETECTOR_CALLBACK` = (1<<12) (h:66).
    pub const CLIENT_DETECTOR_CALLBACK: u16 = 1 << 12;
    /// `APPINFO_FLAG_SERVICE_DETECTOR_CALLBACK` = (1<<13) (h:67).
    pub const SERVICE_DETECTOR_CALLBACK: u16 = 1 << 13;
    /// `APPINFO_FLAG_END` — keep last, new flags go above in ascending
    /// bit order (h:68); auto-increments past (1<<13) to 8193.
    pub const END: u16 = (1 << 13) + 1;
    /// `APPINFO_FLAGS_MASK` (h:84) via `appinfo_bits_mask` (h:81-82):
    /// all bits up to and including the highest flag.
    pub const MASK: u16 = ((Self::END - 1) << 1) - 1;
}

/// Fold of the ground `enum AppInfoAttributes` (h:71-78): ATTR_EMPTY=0
/// plus three bit flags with ATTR_END kept last. AppInfoAttrsType =
/// uint8_t through the AppInfoMinUint fold (h:98).
pub struct AppInfoAttributes;

impl AppInfoAttributes {
    /// `ATTR_EMPTY` = 0 (h:73).
    pub const EMPTY: u8 = 0;
    /// `ATTR_APPEVASIVEVPN` = (1<<0) (h:74).
    pub const APPEVASIVEVPN: u8 = 1 << 0;
    /// `ATTR_APPMULTIHOPPROXY` = (1<<1) (h:75).
    pub const APPMULTIHOPPROXY: u8 = 1 << 1;
    /// `ATTR_APPENCRYPTEDDNS` = (1<<2) (h:76).
    pub const APPENCRYPTEDDNS: u8 = 1 << 2;
    /// `ATTR_END` — keep last, new attributes go above in ascending bit
    /// order (h:77); auto-increments past (1<<2) to 5.
    pub const END: u8 = (1 << 2) + 1;
    /// `APPINFO_ATTRS_MASK` (h:85) via `appinfo_bits_mask` (h:81-82).
    pub const MASK: u8 = ((Self::END - 1) << 1) - 1;
}

// Ground h:87-90 static_assert faces, folded to const asserts.
const _: () = assert!(
    ((AppInfoFlags::END - 1) & (AppInfoFlags::END - 2)) == 0,
    "last AppInfoFlags value must be a single bit"
);
const _: () = assert!(
    ((AppInfoAttributes::END - 1) & (AppInfoAttributes::END - 2)) == 0,
    "last AppInfoAttributes value must be a single bit"
);

/// Ground h:123 typedef: `std::unordered_map<AppId, AppInfoTableEntry*>`.
/// Rust fold: entries owned by value (no raw pointers; the ground
/// destructor at cc:88-94 folds into String drop).
pub type AppInfoTable = HashMap<AppId, AppInfoTableEntry>;

/// Ground h:124 typedef: `std::unordered_map<std::string, AppInfoTableEntry*>`.
/// Rust fold: the name index maps the lowercased key to the entry's AppId.
pub type AppInfoNameTable = HashMap<String, AppId>;

/// Port of the ground `AppInfoTableEntry` (h:101-121, ctors cc:75-86).
/// The ground `client_detector`/`service_detector` pointers (h:113-114)
/// fold away — the detector seats land later — and the nullable
/// `char*` name fields fold to owned Strings (both ctors always set
/// them).
#[derive(Debug)]
pub struct AppInfoTableEntry {
    /// `AppId appId` (h:109).
    pub app_id: AppId,
    /// `uint32_t serviceId` (h:110).
    pub service_id: u32,
    /// `uint32_t clientId` (h:111).
    pub client_id: u32,
    /// `uint32_t payloadId` (h:112).
    pub payload_id: u32,
    /// `char* app_name` (h:115).
    pub app_name: String,
    /// `char* app_name_key` (h:116) — the lowercased name key.
    pub app_name_key: String,
    /// `AppInfoFlagsType flags = 0` (h:117).
    pub flags: u16,
    /// `SnortProtocolId snort_protocol_id = UNKNOWN_PROTOCOL_ID`
    /// (h:118); the seat lives in target_based/snort_protocols.
    pub snort_protocol_id: SnortProtocolId,
    /// `AppInfoPriorityType priority = APP_PRIORITY_DEFAULT` (h:119).
    pub priority: u8,
    /// `AppInfoAttrsType attributes = ATTR_EMPTY` (h:120).
    pub attributes: u8,
}

impl AppInfoTableEntry {
    /// Ground ctor 1 (h:104, cc:75-79): serviceId/clientId/payloadId
    /// all fold to `id`, attributes default to ATTR_EMPTY.
    pub fn new(id: AppId, name: &str, attr: u8) -> Self {
        Self::with_ids(id, name, id as AppId, id as AppId, id as AppId, attr)
    }

    /// Ground ctor 2 (h:105-106, cc:81-86): explicit service/client/
    /// payload ids. Ground takes `AppId sid, cid, pid` and assigns them
    /// to the uint32 fields; the cast mirrors that fold.
    pub fn with_ids(id: AppId, name: &str, sid: AppId, cid: AppId, pid: AppId, attr: u8) -> Self {
        Self {
            app_id: id,
            service_id: sid as u32,
            client_id: cid as u32,
            payload_id: pid as u32,
            app_name: name.to_string(),
            app_name_key: AppInfoManager::strdup_to_lower(name),
            flags: 0,
            snort_protocol_id: UNKNOWN_PROTOCOL_ID,
            priority: APP_PRIORITY_DEFAULT,
            attributes: attr,
        }
    }
}

/// Port of the ground `AppInfoManager` (h:126-203 + the cc impls).
pub struct AppInfoManager {
    /// Canonical entry store (ground h:196), keyed by the mapped AppId.
    app_info_table: AppInfoTable,
    /// Mapped service id -> entry AppId (ground h:197 stores entry
    /// pointers; the fold keeps the AppId and resolves through the
    /// canonical map).
    app_info_service_table: HashMap<AppId, AppId>,
    /// Mapped client id -> entry AppId (ground h:198, same fold).
    app_info_client_table: HashMap<AppId, AppId>,
    /// Mapped payload id -> entry AppId (ground h:199, same fold).
    app_info_payload_table: HashMap<AppId, AppId>,
    /// Lowercased app name key -> entry AppId (ground h:200).
    app_info_name_table: AppInfoNameTable,
    /// Custom id allocator, starts at SF_APPID_DYNAMIC_MIN (ground h:201).
    next_custom_appid: AppId,
    /// Dynamically added entries keyed by their own AppId (ground h:202).
    custom_app_info_table: HashMap<AppId, AppInfoTableEntry>,
}

impl Default for AppInfoManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AppInfoManager {
    pub fn new() -> Self {
        Self {
            app_info_table: HashMap::new(),
            app_info_service_table: HashMap::new(),
            app_info_client_table: HashMap::new(),
            app_info_payload_table: HashMap::new(),
            app_info_name_table: HashMap::new(),
            next_custom_appid: SF_APPID_DYNAMIC_MIN,
            custom_app_info_table: HashMap::new(),
        }
    }

    /// Ground cc:134-142: fold a wire id onto its builtin table slot.
    fn get_static_app_info_entry(appid: AppId) -> AppId {
        if appid > 0 && appid < SF_APPID_BUILTIN_MAX {
            return appid;
        }
        if appid >= SF_APPID_CSD_MIN
            && appid < (SF_APPID_CSD_MIN + (SF_APPID_MAX - SF_APPID_BUILTIN_MAX))
        {
            return SF_APPID_BUILTIN_MAX + appid - SF_APPID_CSD_MIN;
        }
        0
    }

    /// Ground cc:162-182 (the private two-arg overload): static-map the
    /// id, probe `lookup_table`, fall back to the custom table.
    fn get_entry_from_table<'a>(
        &'a self,
        app_id: AppId,
        lookup_table: &'a HashMap<AppId, AppInfoTableEntry>,
    ) -> Option<&'a AppInfoTableEntry> {
        let tmp = Self::get_static_app_info_entry(app_id);
        if tmp != 0 {
            lookup_table.get(&tmp)
        } else {
            self.custom_app_info_table.get(&app_id)
        }
    }

    /// Mutable twin of `get_entry_from_table` for the flag/priority
    /// setters (ground mutates through the shared entry pointers).
    fn get_entry_mut(&mut self, app_id: AppId) -> Option<&mut AppInfoTableEntry> {
        let tmp = Self::get_static_app_info_entry(app_id);
        if tmp != 0 {
            self.app_info_table.get_mut(&tmp)
        } else {
            self.custom_app_info_table.get_mut(&app_id)
        }
    }

    /// Ground cc:144-155: duplicate + lowercase. C `tolower` is
    /// locale-driven but the table content is ASCII; the fold is
    /// `to_ascii_lowercase`.
    pub fn strdup_to_lower(source: &str) -> String {
        source.to_ascii_lowercase()
    }

    /// Ground cc:157-160.
    pub fn configured(&self) -> bool {
        !self.app_info_table.is_empty()
    }

    /// Ground cc:184-187: the public single-arg lookup over the
    /// canonical table.
    pub fn get_app_info_entry(&self, app_id: AppId) -> Option<&AppInfoTableEntry> {
        self.get_entry_from_table(app_id, &self.app_info_table)
    }

    /// Ground cc:162-182 folded onto the id-index tables; backs
    /// get_appid_by_service_id / client / payload (cc:238-254).
    fn get_appid_via_index(&self, id: AppId, index: &HashMap<AppId, AppId>) -> AppId {
        let tmp = Self::get_static_app_info_entry(id);
        if tmp != 0 {
            index.get(&tmp).copied().unwrap_or(APP_ID_NONE)
        } else {
            self.custom_app_info_table
                .get(&id)
                .map(|entry| entry.app_id)
                .unwrap_or(APP_ID_NONE)
        }
    }

    /// Ground cc:238-242.
    pub fn get_appid_by_service_id(&self, id: u32) -> AppId {
        self.get_appid_via_index(id as AppId, &self.app_info_service_table)
    }

    /// Ground cc:244-248.
    pub fn get_appid_by_client_id(&self, id: u32) -> AppId {
        self.get_appid_via_index(id as AppId, &self.app_info_client_table)
    }

    /// Ground cc:250-254.
    pub fn get_appid_by_payload_id(&self, id: u32) -> AppId {
        self.get_appid_via_index(id as AppId, &self.app_info_payload_table)
    }

    /// Ground cc:96-102.
    fn is_existing_entry(&self, entry: &AppInfoTableEntry) -> bool {
        self.app_info_name_table.contains_key(&entry.app_name_key)
    }

    /// Ground cc:104-116: lowercased-key probe; the search-name free
    /// (cc:114) folds into String drop.
    fn find_app_info_by_name(&self, app_name: &str) -> Option<AppId> {
        let search_name = Self::strdup_to_lower(app_name);
        self.app_info_name_table.get(&search_name).copied()
    }

    /// Ground cc:118-132: insert the (already lowercased) key unless a
    /// duplicate exists. The duplicate warning (cc:127-128) rides the
    /// deferred log wiring, so only the bool face is kept.
    fn add_entry_to_app_info_name_table(
        &mut self,
        app_name: &str,
        entry: &AppInfoTableEntry,
    ) -> bool {
        if !self.is_existing_entry(entry) {
            self.app_info_name_table
                .insert(app_name.to_string(), entry.app_id);
            true
        } else {
            false
        }
    }

    /// Ground cc:189-210: get-or-create a custom entry for a user app
    /// name. Rust fold: ground's null-name check has no Rust face; the
    /// length cap is MAX_EVENT_APPNAME_LEN (unified2.h:48, cc:191). The
    /// return rides the entry reference instead of a raw pointer.
    pub fn add_dynamic_app_entry(&mut self, app_name: &str) -> Option<&AppInfoTableEntry> {
        if app_name.len() >= MAX_EVENT_APPNAME_LEN {
            return None;
        }

        if let Some(id) = self.find_app_info_by_name(app_name) {
            return self.get_app_info_entry(id);
        }

        let id = self.next_custom_appid;
        self.next_custom_appid += 1;
        let entry = AppInfoTableEntry::new(id, app_name, AppInfoAttributes::EMPTY);
        let key = entry.app_name_key.clone();
        // Ground cc:200-207: custom table first, then the name table;
        // the name add can only fail on a duplicate key, which the
        // find above already excluded (cc:197-198).
        self.custom_app_info_table.insert(id, entry);
        self.app_info_name_table.insert(key, id);
        self.get_app_info_entry(id)
    }

    /// Ground cc:212-223: clears the canonical, custom and name tables.
    /// Ground leaves the service/client/payload indexes stale here; the
    /// Rust fold keeps the same shape (the index values are plain
    /// AppIds, so no dangling-pointer face exists).
    pub fn cleanup_appid_info_table(&mut self) {
        self.app_info_table.clear();
        self.custom_app_info_table.clear();
        self.app_info_name_table.clear();
    }

    /// Ground cc:256-260.
    pub fn get_app_name(&self, app_id: AppId) -> Option<&str> {
        self.get_app_info_entry(app_id)
            .map(|entry| entry.app_name.as_str())
    }

    /// Ground cc:262-266 — the key lookup later units ride.
    pub fn get_app_name_key(&self, app_id: AppId) -> Option<&str> {
        self.get_app_info_entry(app_id)
            .map(|entry| entry.app_name_key.as_str())
    }

    /// Ground cc:268-272: APP_ID_NONE (0) when unknown.
    pub fn get_appid_by_name(&self, app_name: &str) -> AppId {
        match self.find_app_info_by_name(app_name) {
            Some(id) => id,
            None => APP_ID_NONE,
        }
    }

    /// Ground cc:274-284. The missing-entry ParseWarning (cc:283) rides
    /// the deferred log wiring; the APP_ID_NONE guard is kept.
    pub fn set_app_info_active(&mut self, app_id: AppId) {
        if app_id == APP_ID_NONE {
            return;
        }
        if let Some(entry) = self.get_entry_mut(app_id) {
            entry.flags |= AppInfoFlags::ACTIVE;
        }
    }

    /// Ground h:141-147.
    pub fn set_app_info_flags(&mut self, app_id: AppId, flags: u16) {
        if let Some(entry) = self.get_entry_mut(app_id) {
            entry.flags |= flags;
        }
    }

    /// Ground h:150-156.
    pub fn clear_app_info_flags(&mut self, app_id: AppId, flags: u16) {
        if let Some(entry) = self.get_entry_mut(app_id) {
            entry.flags &= !flags;
        }
    }

    /// Ground h:158-163.
    pub fn get_app_info_flags(&self, app_id: AppId, flags: u16) -> u16 {
        self.get_app_info_entry(app_id)
            .map_or(0, |entry| entry.flags & flags)
    }

    /// Ground h:165-171 — note the ground `|=` fold (not `=`).
    pub fn set_app_info_priority(&mut self, app_id: AppId, priority: u8) {
        if let Some(entry) = self.get_entry_mut(app_id) {
            entry.priority |= priority;
        }
    }

    /// Ground h:173-178.
    pub fn get_priority(&self, app_id: AppId) -> u8 {
        self.get_app_info_entry(app_id)
            .map_or(0, |entry| entry.priority)
    }

    /// Ground cc:1063-1070.
    pub fn get_attribute_bits(&self, id: AppId) -> u8 {
        self.get_app_info_entry(id)
            .map_or(0, |entry| entry.attributes)
    }

    /// Test-only helper (NOT a ground face): inserts a fully built
    /// entry the way the ground ODP loader would (cc:1009-1046) —
    /// reject AppId 0 / duplicate slots / duplicate names, then index
    /// the entry under each mapped key. Returns false when the entry
    /// was rejected (ground `continue`s past it).
    pub fn insert_entry_for_test(&mut self, entry: AppInfoTableEntry) -> bool {
        let mapped_app = Self::get_static_app_info_entry(entry.app_id);
        if mapped_app == 0 || self.app_info_table.contains_key(&mapped_app) {
            return false;
        }
        if !self.add_entry_to_app_info_name_table(&entry.app_name_key, &entry) {
            return false;
        }
        let mapped_svc = Self::get_static_app_info_entry(entry.service_id as AppId);
        let mapped_cli = Self::get_static_app_info_entry(entry.client_id as AppId);
        let mapped_pld = Self::get_static_app_info_entry(entry.payload_id as AppId);
        if mapped_svc != 0 {
            self.app_info_service_table.insert(mapped_svc, entry.app_id);
        }
        if mapped_cli != 0 {
            self.app_info_client_table.insert(mapped_cli, entry.app_id);
        }
        if mapped_pld != 0 {
            self.app_info_payload_table.insert(mapped_pld, entry.app_id);
        }
        self.app_info_table.insert(mapped_app, entry);
        true
    }

    // ------------------------------------------------------------------
    // DEFERRED to the OdpContext unit — documented stubs. The ground
    // faces below need AppIdConfig / SnortConfig / OdpContext seats
    // that land later; they ride no-ops / defaults for now.
    // ------------------------------------------------------------------

    /// Ground h:180 / cc:857-1061. DEFERRED to the OdpContext unit:
    /// the appMapping.data loader needs AppIdConfig, SnortConfig and
    /// OdpContext. The stub leaves the table empty (ground also returns
    /// early without app_detector_dir, cc:860-863).
    pub fn init_appid_info_table(&mut self) {
        // DEFERRED to the OdpContext unit.
    }

    /// Ground h:189 / cc:286-834. DEFERRED to the OdpContext unit.
    /// (Ground keeps this private; the stub is pub so the deferred
    /// loader can drop straight in.)
    pub fn load_odp_config(&mut self, _path: &str) {
        // DEFERRED to the OdpContext unit.
    }

    /// Ground h:182 / cc:225-236. DEFERRED to the OdpContext unit
    /// (rides the APPID_LOG trace wiring).
    pub fn dump_app_info_table(&self) {
        // DEFERRED to the OdpContext unit.
    }

    /// Ground h:183-184 / cc:850-855. DEFERRED to the OdpContext unit:
    /// the ground face adds the protocol through SnortConfig's
    /// proto_ref, so the stub returns the UNKNOWN_PROTOCOL_ID default.
    pub fn add_appid_protocol_reference(_protocol: &str) -> SnortProtocolId {
        // DEFERRED to the OdpContext unit.
        UNKNOWN_PROTOCOL_ID
    }

    /// Ground h:185 / cc:836-848. DEFERRED to the OdpContext unit
    /// (rides the APPID_LOG trace wiring).
    pub fn dump_appid_configurations(_file_path: &str) {
        // DEFERRED to the OdpContext unit.
    }
}