// appid_module helpers - ported from network_inspectors/appid/appid_module.h

/// Ground appid_module.h:88 `class AppIdModule : public snort::Module`.
///
/// The port's Module base is at framework/module.rs:276; AppIdModule does NOT inherit it.
/// begin/set/end/get_commands/get_pegs DOCUMENTED-DEFERRED (need SnortConfig/Command/PegInfo).
pub struct AppIdModule {
    /// Ground h:114 `snort::SnortConfig* cfg = nullptr;` — DOCUMENTED-DEFERRED (SnortConfig not ported as a face).
    /// Ground h:115 `AppIdConfig appid_config;` — DOCUMENTED-DEFERRED (needs AppIdConfig construction).
    /// Ground h:116 `std::vector<HostAttribute*> ha_attrs;` — DOCUMENTED-DEFERRED (HostAttribute not ported).
    /// Ground h:117 `std::vector<AppIdServiceState> appid_states;` — DOCUMENTED-DEFERRED (ServiceState not ported).
    /// Ground h:118 `bool appid_shadow_traffic_status = false;` — portable.
    pub appid_shadow_traffic_status: bool,
    /// Ground h:119 `bool log_eve_process_client_mappings = false;` — portable.
    pub log_eve_process_client_mappings: bool,
    /// Ground h:120 `bool log_alpn_service_mappings = false;` — portable.
    pub log_alpn_service_mappings: bool,
    /// Ground h:121 `bool log_memory_and_pattern_count = false;` — portable.
    pub log_memory_and_pattern_count: bool,
    /// Ground h:122 `bool first_decrypted_packet_debug = false;` — portable.
    pub first_decrypted_packet_debug: bool,
}

impl AppIdModule {
    /// Ground cc:68 `AppIdModule::AppIdModule()`.
    pub fn new() -> Self {
        Self {
            appid_shadow_traffic_status: false,
            log_eve_process_client_mappings: false,
            log_alpn_service_mappings: false,
            log_memory_and_pattern_count: false,
            first_decrypted_packet_debug: false,
        }
    }

    /// Ground h:126 `void set_appid_shadow_traffic_status(bool b)` — from appid_config.h:345, folded here.
    pub fn set_appid_shadow_traffic_status(&mut self, b: bool) {
        self.appid_shadow_traffic_status = b;
    }

    /// Ground h:127 `bool get_appid_shadow_traffic_status() const`.
    pub fn get_appid_shadow_traffic_status(&self) -> bool {
        self.appid_shadow_traffic_status
    }
}
