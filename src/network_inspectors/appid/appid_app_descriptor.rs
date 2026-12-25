// appid_app_descriptor helpers - ported from network_inspectors/appid/appid_app_descriptor.h

// Ground appid_app_descriptor.h:42 `#define MAX_APPID_SUBTYPES_ENTRIES 30`.
/// Ground h:42 `MAX_APPID_SUBTYPES_ENTRIES 30`.
pub const MAX_APPID_SUBTYPES_ENTRIES: usize = 30;

// Ground appid_app_descriptor.h:44-48 `struct AppIdServiceSubtype`.
/// Ground h:45 `std::string service;`.
/// Ground h:46 `std::string vendor;`.
/// Ground h:47 `std::string version;`.
#[derive(Clone, Debug, Default)]
pub struct AppIdServiceSubtype {
    pub service: String,
    pub vendor: String,
    pub version: String,
}

// Ground appid_app_descriptor.h:50-54 `struct AppIdServiceSubtypeListNode`.
/// Ground h:53 `AppIdServiceSubtype data;`.
/// Ground h:54 `AppIdServiceSubtypeListNode* next = nullptr;`.
#[derive(Clone, Debug)]
pub struct AppIdServiceSubtypeListNode {
    pub data: AppIdServiceSubtype,
    pub next: Option<Box<AppIdServiceSubtypeListNode>>,
}

impl Default for AppIdServiceSubtypeListNode {
    fn default() -> Self {
        Self {
            data: AppIdServiceSubtype::default(),
            next: None,
        }
    }
}

// Ground appid_app_descriptor.h:56+ `class AppIdServiceSubtypeList`.
/// Port as a Vec-backed list instead of linked list.
#[derive(Clone, Debug, Default)]
pub struct AppIdServiceSubtypeList {
    pub subtypes: Vec<AppIdServiceSubtype>,
}

impl AppIdServiceSubtypeList {
    /// Ground h:87 `AppIdServiceSubtype& append()`.
    pub fn append(&mut self) -> &mut AppIdServiceSubtype {
        self.subtypes.push(AppIdServiceSubtype::default());
        let len = self.subtypes.len();
        // len is always >= 1 after push; index is safe.
        &mut self.subtypes[len - 1]
    }

    /// Ground h:89 `void clear()`.
    pub fn clear(&mut self) {
        self.subtypes.clear();
    }

    /// Ground h:91 `size_t size() const`.
    pub fn size(&self) -> usize {
        self.subtypes.len()
    }
}

// Ground appid_app_descriptor.h:100+ `class ApplicationDescriptor` — DOCUMENTED-DEFERRED (needs Packet, AppIdEvents).
// Ground h:240 `virtual ~ApplicationDescriptor()`, h:241 `void reset()`, h:242 `bool is_reset()` — DOCUMENTED-DEFERRED.
// Ground h:297 `void set_id(AppId, OdpContext&)`, h:299 `void reset()` — DOCUMENTED-DEFERRED.

/// Stub struct kept for mod.rs compatibility.
pub struct AppIdAppDescriptor;

impl AppIdAppDescriptor {
    pub fn new() -> Self { Self }
}

