//! Port of snort3 src/network_inspectors/appid/appid_config.{h,cc}:
//! the AppIdConfig settings seat plus the OdpContext (ODP runtime) seat.
//! Ground: network_inspectors/appid/appid_config.h 457 L / 14089 B /
//! md5 d3f655f8affbea00c162fca3ecc53eb2
//! Ground: network_inspectors/appid/appid_config.cc 416 L / 17799 B /
//! md5 1831bf70752d60adedbf241f55f37c37
//!
//! Fold notes (house style — every implemented face cites its ground
//! line range):
//! * `const char* app_detector_dir` (h:128) folds to `Option<String>`
//!   (None == the ground nullptr).
//! * `std::string` fields fold to owned `String`.
//! * `snort_proto_ids[PROTO_INDEX_MAX] = {}` (h:138) folds to a fixed
//!   array of `SnortProtocolId` (u16), zero-initialised.
//! * The ground `static uint32_t OdpContext::next_version` (h:344,
//!   defined cc:59) folds to a per-thread counter; the ctor keeps the
//!   ground `version = next_version++` fold (cc:264).
//! * Detector / matcher / discovery / profiler / user-data seats are
//!   DEFERRED (marked inline); only the version + AppInfoManager faces
//!   land here.

use crate::network_inspectors::appid::app_info_table::AppInfoManager;
use crate::target_based::snort_protocols::{SnortProtocolId, UNKNOWN_PROTOCOL_ID};

/// `PROTO_INDEX_MAX` (h:84-99, `enum SnortProtoIdIndex`): the count of
/// protocol-index slots (PROTO_INDEX_UNSYNCHRONIZED .. PROTO_INDEX_CIP,
/// then PROTO_INDEX_MAX).
pub const PROTO_INDEX_MAX: usize = 11;

/// Port of the ground `AppIdConfig` (h:107-140). The field set matches
/// the non-REG_TEST members (h:125-138); the `#ifdef REG_TEST` block
/// (h:115-124) is out of scope for this seat.
pub struct AppIdConfig {
    /// `bool log_stats = false` (h:125).
    pub log_stats: bool,
    /// `uint32_t app_stats_period = 300` (h:126).
    pub app_stats_period: u32,
    /// `uint32_t app_stats_rollover_size = 0` (h:127).
    pub app_stats_rollover_size: u32,
    /// `const char* app_detector_dir = nullptr` (h:128), folded to
    /// `Option<String>` (None == nullptr).
    pub app_detector_dir: Option<String>,
    /// `std::string tp_appid_path = ""` (h:129).
    pub tp_appid_path: String,
    /// `std::string tp_appid_config = ""` (h:130).
    pub tp_appid_config: String,
    /// `bool tp_appid_stats_enable = false` (h:131).
    pub tp_appid_stats_enable: bool,
    /// `bool tp_appid_config_dump = false` (h:132).
    pub tp_appid_config_dump: bool,
    /// `size_t memcap = 0` (h:133), folded to `usize`.
    pub memcap: usize,
    /// `bool list_odp_detectors = false` (h:134).
    pub list_odp_detectors: bool,
    /// `bool log_all_sessions = false` (h:135).
    pub log_all_sessions: bool,
    /// `bool enable_rna_filter = false` (h:136).
    pub enable_rna_filter: bool,
    /// `std::string rna_conf_path = ""` (h:137).
    pub rna_conf_path: String,
    /// `SnortProtocolId snort_proto_ids[PROTO_INDEX_MAX] = {}` (h:138):
    /// PROTO_INDEX_MAX zero-initialised protocol-id slots.
    pub snort_proto_ids: [SnortProtocolId; PROTO_INDEX_MAX],
}

impl AppIdConfig {
    /// Ground ctor `AppIdConfig() = default` (h:110): every member sits
    /// at its in-class default.
    pub fn new() -> Self {
        Self {
            log_stats: false,
            app_stats_period: 300,
            app_stats_rollover_size: 0,
            app_detector_dir: None,
            tp_appid_path: String::new(),
            tp_appid_config: String::new(),
            tp_appid_stats_enable: false,
            tp_appid_config_dump: false,
            memcap: 0,
            list_odp_detectors: false,
            log_all_sessions: false,
            enable_rna_filter: false,
            rna_conf_path: String::new(),
            snort_proto_ids: [UNKNOWN_PROTOCOL_ID; PROTO_INDEX_MAX],
        }
    }

    // DEFERRED to a later unit: map_app_names_to_snort_ids (h:113,
    //   cc:69-83) — needs the SnortConfig proto_ref seat.
    // DEFERRED to a later unit: show (h:139, cc:85-103) — rides the
    //   ConfigLogger wiring.
}

impl Default for AppIdConfig {
    fn default() -> Self {
        Self::new()
    }
}

thread_local! {
    /// Fold of the ground `static uint32_t OdpContext::next_version`
    /// (h:344, defined cc:59). Per-thread so the parity twin observes a
    /// deterministic 0,1,2,... sequence; the ctor keeps the ground
    /// `version = next_version++` fold (cc:264).
    static NEXT_VERSION: std::cell::Cell<u32> = std::cell::Cell::new(0);
}

/// Port of the ground `OdpContext` (h:142-346). Holds the ODP runtime
/// knobs (the 20 bools h:145-164 and the 13 numerics h:165-177), the
/// version stamp (h:343) and the AppInfoManager seat (h:320).
pub struct OdpContext {
    // ---- bool knobs (h:145-164) ----
    /// `bool dns_host_reporting = true` (h:145).
    pub dns_host_reporting: bool,
    /// `bool referred_appId_disabled = false` (h:146).
    pub referred_appId_disabled: bool,
    /// `bool mdns_user_reporting = true` (h:147).
    pub mdns_user_reporting: bool,
    /// `bool detector_deviceinfo = true` (h:148).
    pub detector_deviceinfo: bool,
    /// `bool chp_userid_disabled = false` (h:149).
    pub chp_userid_disabled: bool,
    /// `bool is_host_port_app_cache_runtime = false` (h:150).
    pub is_host_port_app_cache_runtime: bool,
    /// `bool check_host_port_app_cache = false` (h:151).
    pub check_host_port_app_cache: bool,
    /// `bool check_host_cache_unknown_ssl = false` (h:152).
    pub check_host_cache_unknown_ssl: bool,
    /// `bool ftp_userid_disabled = false` (h:153).
    pub ftp_userid_disabled: bool,
    /// `bool chp_body_collection_disabled = false` (h:154).
    pub chp_body_collection_disabled: bool,
    /// `bool need_reinspection = false` (h:155).
    pub need_reinspection: bool,
    /// `bool tp_allow_probes = false` (h:156).
    pub tp_allow_probes: bool,
    /// `bool allow_port_wildcard_host_cache = false` (h:157).
    pub allow_port_wildcard_host_cache: bool,
    /// `bool allow_port_wildcard_firstpkt_cache = false` (h:158).
    pub allow_port_wildcard_firstpkt_cache: bool,
    /// `bool recheck_for_portservice_appid = false` (h:159).
    pub recheck_for_portservice_appid: bool,
    /// `bool eve_http_client = true` (h:160).
    pub eve_http_client: bool,
    /// `bool appid_cpu_profiler = true` (h:161).
    pub appid_cpu_profiler: bool,
    /// `bool inspect_ooo_flows = true` (h:162).
    pub inspect_ooo_flows: bool,
    /// `bool kerberos_check_failed_login = false` (h:163).
    pub kerberos_check_failed_login: bool,
    /// `bool tp_memory_allocation_stats = false` (h:164).
    pub tp_memory_allocation_stats: bool,

    // ---- port/protocol service maps (h:339-341) ----
    /// `std::array<AppId, APP_ID_PORT_ARRAY_SIZE> tcp_port_only = {}` (h:339).
    /// Ground uses a fixed 65536-entry array; port uses Vec for memory
    /// efficiency (same index semantics, lazy allocation).
    pub tcp_port_only: Vec<i32>,
    /// `std::array<AppId, APP_ID_PORT_ARRAY_SIZE> udp_port_only = {}` (h:340).
    pub udp_port_only: Vec<i32>,
    /// `std::array<AppId, 256> ip_protocol = {}` (h:341).
    pub ip_protocol: Vec<i32>,

    // ---- numeric knobs (h:165-177) ----
    /// `uint8_t brute_force_inprocess_threshold` (h:165) =
    /// `DEFAULT_BRUTE_FORCE_INPROCESS_STATE_THRESHOLD` = 5 (h:68).
    pub brute_force_inprocess_threshold: u8,
    /// `uint16_t max_packet_before_service_fail` (h:166) =
    /// `DEFAULT_MAX_PKTS_BEFORE_SERVICE_FAIL` = 5 (h:61).
    pub max_packet_before_service_fail: u16,
    /// `uint16_t max_packet_before_server_only` (h:167) =
    /// `DEFAULT_MAX_PKTS_BEFORE_SERVER_ONLY` = 10 (h:77).
    pub max_packet_before_server_only: u16,
    /// `uint16_t max_packet_service_fail_ignore_bytes` (h:168) =
    /// `DEFAULT_MAX_PKT_BEFORE_SERVICE_FAIL_IGNORE_BYTES` = 10 (h:62).
    pub max_packet_service_fail_ignore_bytes: u16,
    /// `uint16_t max_midstream_packet_before_service_fail` (h:169) =
    /// `DEFAULT_MIDSTREAM_PKTS_BEFORE_SERVICE_FAIL` = 4 (h:73).
    pub max_midstream_packet_before_service_fail: u16,
    /// `uint16_t max_http_streams_per_flow` (h:170) =
    /// `DEFAULT_MAX_HTTP_STREAMS_PER_FLOW` = 100 (h:80).
    pub max_http_streams_per_flow: u16,
    /// `uint32_t chp_body_collection_max = 0` (h:171).
    pub chp_body_collection_max: u32,
    /// `uint32_t rtmp_max_packets = 15` (h:172).
    pub rtmp_max_packets: u32,
    /// `uint32_t max_tp_flow_depth = 5` (h:173).
    pub max_tp_flow_depth: u32,
    /// `uint32_t failed_state_expiration_secs` (h:174) =
    /// `DEFAULT_FAILED_STATE_EXPIRATION_SECS` = 7200 (h:64).
    pub failed_state_expiration_secs: u32,
    /// `uint32_t host_port_app_cache_lookup_interval = 10` (h:175).
    pub host_port_app_cache_lookup_interval: u32,
    /// `uint32_t host_port_app_cache_lookup_range = 100000` (h:176).
    pub host_port_app_cache_lookup_range: u32,
    /// `uint64_t max_bytes_before_service_fail` (h:177) =
    /// `DEFAULT_MAX_BYTES_BEFORE_SERVICE_FAIL` = 4096 (h:60).
    pub max_bytes_before_service_fail: u64,

    // ---- members / seats ----
    /// `AppInfoManager app_info_mgr` (h:320), the appid info-table seat.
    pub app_info_mgr: AppInfoManager,
    /// `uint32_t version = 0` (h:343); set from the shared counter in
    /// the ctor (cc:264).
    pub version: u32,

    // DEFERRED to a later unit: app_cpu_profiler_mgr (h:321),
    //   client_disco_mgr (h:322), host_port_cache (h:323),
    //   first_pkt_cache (h:324), length_cache (h:325), the pattern
    //   matcher members (h:326-336), user_data_map (h:337), the
    //   tcp/udp/ip protocol service arrays (h:339-341) and
    //   appid_shadow_traffic_status (h:345) — all need seats that land
    //   later.
}

impl OdpContext {
    /// Ground ctor `OdpContext(const AppIdConfig&, SnortConfig*)`
    /// (h:179, cc:259-265), folded to `new(config)`. The ground ctor
    /// calls `app_info_mgr.init_appid_info_table(config, sc, *this)`
    /// (cc:261) and allocates the client/service pattern detectors
    /// (cc:262-263); those faces are DEFERRED (detector/config seats
    /// unported), so the manager is default-initialised instead. The
    /// `version = next_version++` fold (cc:264) is kept exactly.
    pub fn new(config: &AppIdConfig) -> Self {
        let _ = config; // init_appid_info_table(config, ...) is DEFERRED.
        let app_info_mgr = AppInfoManager::new();
        // Ground cc:264: version = next_version++ (shared counter,
        // h:344 / cc:59). Read-then-increment on the per-thread counter.
        let version = NEXT_VERSION.with(|c| {
            let v = c.get();
            c.set(v.wrapping_add(1));
            v
        });
        Self {
            dns_host_reporting: true,
            referred_appId_disabled: false,
            mdns_user_reporting: true,
            detector_deviceinfo: true,
            chp_userid_disabled: false,
            is_host_port_app_cache_runtime: false,
            check_host_port_app_cache: false,
            check_host_cache_unknown_ssl: false,
            ftp_userid_disabled: false,
            chp_body_collection_disabled: false,
            need_reinspection: false,
            tp_allow_probes: false,
            allow_port_wildcard_host_cache: false,
            allow_port_wildcard_firstpkt_cache: false,
            recheck_for_portservice_appid: false,
            eve_http_client: true,
            appid_cpu_profiler: true,
            inspect_ooo_flows: true,
            kerberos_check_failed_login: false,
            tp_memory_allocation_stats: false,
            tcp_port_only: vec![0; 65536],
            udp_port_only: vec![0; 65536],
            ip_protocol: vec![0; 256],
            brute_force_inprocess_threshold: 5,
            max_packet_before_service_fail: 5,
            max_packet_before_server_only: 10,
            max_packet_service_fail_ignore_bytes: 10,
            max_midstream_packet_before_service_fail: 4,
            max_http_streams_per_flow: 100,
            chp_body_collection_max: 0,
            rtmp_max_packets: 15,
            max_tp_flow_depth: 5,
            failed_state_expiration_secs: 7200,
            host_port_app_cache_lookup_interval: 10,
            host_port_app_cache_lookup_range: 100000,
            max_bytes_before_service_fail: 4096,
            app_info_mgr,
            version,
        }
    }

    /// Ground `uint32_t get_version() const { return version; }`
    /// (h:186-189).
    pub fn get_version(&self) -> u32 {
        self.version
    }

    /// Ground `AppInfoManager& get_app_info_mgr() { return
    /// app_info_mgr; }` (h:191-194).
    pub fn get_app_info_mgr(&self) -> &AppInfoManager {
        &self.app_info_mgr
    }

    /// Ground `void add_port_service_id(IpProtocol proto, uint16_t port,
    /// AppId appid)` (cc:372-381): writes tcp_port_only[port] or
    /// udp_port_only[port] per proto; invalid proto logs (port folds to
    /// a no-op since APPID_LOG is unported).
    pub fn add_port_service_id(&mut self, proto: u8, port: u16, appid: i32) {
        if proto == crate::framework::codec::ip_protocol::TCP {
            self.tcp_port_only[port as usize] = appid;
        } else if proto == crate::framework::codec::ip_protocol::UDP {
            self.udp_port_only[port as usize] = appid;
        }
        // invalid proto: ground logs via APPID_LOG (unported) — no-op
    }

    /// Ground `void add_protocol_service_id(IpProtocol proto, AppId
    /// appid)` (cc:383-386): writes ip_protocol[proto].
    pub fn add_protocol_service_id(&mut self, proto: u8, appid: i32) {
        self.ip_protocol[proto as usize] = appid;
    }

    /// Ground `AppId get_port_service_id(IpProtocol proto, uint16_t
    /// port)` (cc:388-397): reads tcp_port_only[port] or
    /// udp_port_only[port].
    pub fn get_port_service_id(&self, proto: u8, port: u16) -> i32 {
        if proto == crate::framework::codec::ip_protocol::TCP {
            self.tcp_port_only[port as usize]
        } else {
            self.udp_port_only[port as usize]
        }
    }

    /// Ground `AppId get_protocol_service_id(IpProtocol proto)`
    /// (cc:399-402): reads ip_protocol[proto].
    pub fn get_protocol_service_id(&self, proto: u8) -> i32 {
        self.ip_protocol[proto as usize]
    }

    // DEFERRED to a later unit: initialize(AppIdInspector&) (h:180,
    //   cc:267-284) — needs the detector / matcher seats.
    // DEFERRED to a later unit: reload() (h:181, cc:286-303) — needs
    //   the detector / matcher seats.
    // DEFERRED to a later unit: dump_appid_config() (h:182, cc:213-247)
    //   — rides the APPID_LOG trace wiring.
    // DEFERRED to a later unit: is_appid_cpu_profiler_enabled /
    //   is_appid_cpu_profiler_running (h:183-184, cc:249-257) — the
    //   profiler seat is unported.
    // DEFERRED to a later unit: get_client_disco_mgr /
    //   get_service_disco_mgr (h:196-204) — ClientDiscovery /
    //   ServiceDiscovery seats unported.
    // DEFERRED to a later unit: host_port_cache_* / host_first_pkt_* /
    //   length_cache_* (h:206-238) — cache seats unported.
    // DEFERRED to a later unit: get_cip/dns/http/eve_ca/sip/host/ssh/
    //   alpn_matchers (h:240-288) — matcher seats unported.
    // DEFERRED to a later unit: get_client_pattern_detector /
    //   get_service_pattern_detector (h:275-283) — detector seats
    //   unported.
    // DEFERRED to a later unit: get_appid_cpu_profiler_mgr (h:290-293),
    //   get_user_data_map (h:295-298), set/get_appid_shadow_traffic_status
    //   (h:300-308), get_pattern_count (h:310), add/get port/protocol
    //   service id + set_client_and_service_detectors (h:311-317) and
    //   the sip detector getters (h:316-317) — all need later seats.
}

impl Default for OdpContext {
    fn default() -> Self {
        Self::new(&AppIdConfig::new())
    }
}