// BaseApi - ported from framework/base_api.h (50 L)
// Original: 50 lines @ fe29cbe7403a

/// PlugType enum - ground: base_api.h:44-56
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PlugType {
    PtCodec = 0,
    PtInspector = 1,
    PtIpsAction = 2,
    PtIpsOption = 3,
    PtSearchEngine = 4,
    PtSoRule = 5,
    PtLogger = 6,
    PtConnector = 7,
    PtPolicySelector = 8,
    PtMpTransport = 9,
    PtTrace = 10,
    PtMax = 11,
}

/// Plugin features flags - ground: base_api.h:38-39
pub const PLUGIN_DEFAULT: u64 = 0x0;
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// Base API version - ground: base_api.h:34
pub const BASE_API_VERSION: u32 = 29;

/// BaseApi - ground: struct BaseApi (base_api.h:74-87)
///
/// BaseApi is the struct at the front of every plugin api and provides the
/// data necessary for common management of plugins.
#[derive(Debug, Clone)]
#[repr(C)]
pub struct BaseApi {
    /// Plugin type - ground: PlugType type (base_api.h:75)
    pub plugin_type: PlugType,
    
    /// Size of plugin API - ground: uint32_t size (base_api.h:76)
    pub size: u32,
    
    /// API version - ground: uint32_t api_version (base_api.h:77)
    /// Format: (BASE_API_VERSION << 16) | plugin-api-version
    pub api_version: u32,
    
    /// Version of plugin - ground: uint32_t version (base_api.h:78)
    pub version: u32,
    
    /// Features flags - ground: uint64_t features (base_api.h:79)
    pub features: u64,
    
    /// API options string - ground: const char* options (base_api.h:80)
    pub options: Option<&'static str>,
    
    /// Plugin name - ground: const char* name (base_api.h:81)
    pub name: Option<&'static str>,
    
    /// Help text - ground: const char* help (base_api.h:82)
    pub help: Option<&'static str>,
    
    // TODO: Add mod_ctor and mod_dtor function pointers
    // These are C function pointers that would need unsafe Rust code
}

impl BaseApi {
    /// Create a new BaseApi with default values
    pub fn new(plugin_type: PlugType) -> Self {
        BaseApi {
            plugin_type,
            size: 0,
            api_version: BASE_API_VERSION << 16,
            version: 0,
            features: PLUGIN_DEFAULT,
            options: None,
            name: None,
            help: None,
        }
    }
}
