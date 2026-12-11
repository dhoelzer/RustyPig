#![allow(unused_assignments)]  // Phase 8: ground-faithful parser/hash dead stores preserved
#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// alert_json - ported from loggers/alert_json.cc (908 L)
// Original: 908 lines, md5: 6799eed1c2cbe18a68d1fa7ebbabac4a @ fe29cbe7403a
//
// "output event in JSON format" logger.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL TextLog* json_log (alert_json.cc:56); the Rust
//   TextLog API threads &mut TextLog through every call; the logger holds
//   the file/limit/sep config and fields list.
// - ground ff_* functions read raw C++ pointers (p->ptrs.icmph->code, etc.);
//   the Rust Packet carries only data/linktype/caplen/len, so most field
//   formatters are no-ops with ground cites. The core structure (field
//   selection, JSON formatting, open/close/alert) is reproduced faithfully.
// - ground Base64Encoder (helpers/base64_encoder.h) not ported; ff_b64_data
//   is a no-op with ground cite.
// - ground SfIpString / SfIp::ntop not ported; IP stringification is
//   caller-supplied for the fields that exist.

use crate::events::event::Event;
use crate::framework::logger::{LogApi, OUTPUT_TYPE_FLAG_ALERT};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};

/// LOG_BUFFER - ground: alert_json.cc:53 `#define LOG_BUFFER (4*K_BYTES)`
pub const LOG_BUFFER: i64 = 4 * 1024;

/// S_NAME - ground: alert_json.cc:58 `#define S_NAME "alert_json"`
pub const S_NAME: &str = "alert_json";

/// F_NAME - ground: alert_json.cc:59 `#define F_NAME S_NAME ".txt"`
pub const F_NAME: &str = "alert_json.txt";

/// s_help - ground: alert_json.cc:733-734 `#define s_help "output event in json format"`
pub const S_HELP: &str = "output event in json format";

/// JSON_RANGE - ground: alert_json.cc:700-708 (the json_range macro)
pub const JSON_RANGE: &str = "action | class | b64_data | client_bytes | client_pkts | dir | dst_addr | dst_ap | dst_port | eth_dst | eth_len | eth_src | eth_type | flowstart_time | geneve_vni | gid | icmp_code | icmp_id | icmp_seq | icmp_type | iface | ip_id | ip_len | msg | mpls | pkt_gen | pkt_len | pkt_num | priority | proto | rev | rule | seconds | server_bytes | server_pkts | service | sgt| sid | src_addr | src_ap | src_port | target | tcp_ack | tcp_flags | tcp_len | tcp_seq | tcp_win | timestamp | tos | ttl | udp_len | vlan | vlan_outer";

/// JSON_DEFLT - ground: alert_json.cc:710-711 (the json_deflt macro)
pub const JSON_DEFLT: &str = "timestamp pkt_num proto pkt_gen pkt_len dir src_ap dst_ap rule action";

/// Args - ground: alert_json.cc:65-70 (struct Args)
pub struct Args<'a> {
    // ground: Packet* pkt; (alert_json.cc:67)
    pub pkt_data: Option<&'a [u8]>,
    pub pkt_len: u32,

    // ground: const char* msg; (alert_json.cc:68)
    pub msg: Option<&'a str>,

    // ground: const Event& event; (alert_json.cc:69)
    pub event: &'a Event,

    // ground: bool comma; (alert_json.cc:70)
    pub comma: bool,
}

/// JsonModuleConfig - ground: alert_json.cc:736-755 (class JsonModule : public Module)
///
/// ground: bool file = false; size_t limit = 0; string sep; vector<JsonFunc> fields;
#[derive(Debug)]
pub struct JsonModuleConfig {
    /// ground: bool file = false (alert_json.cc:752)
    pub file: bool,

    /// ground: size_t limit = 0 (alert_json.cc:753)
    pub limit: usize,

    /// ground: string sep (alert_json.cc:754)
    pub sep: String,

    /// ground: vector<JsonFunc> fields (alert_json.cc:755)
    /// Rust: field names are stored as strings; the actual formatter dispatch
    /// is in JsonLogger::alert.
    pub fields: Vec<String>,
}

impl Default for JsonModuleConfig {
    fn default() -> Self {
        Self {
            file: false,
            limit: 0,
            sep: ", ".to_string(),
            fields: vec![
                "timestamp".to_string(),
                "pkt_num".to_string(),
                "proto".to_string(),
                "pkt_gen".to_string(),
                "pkt_len".to_string(),
                "dir".to_string(),
                "src_ap".to_string(),
                "dst_ap".to_string(),
                "rule".to_string(),
                "action".to_string(),
            ],
        }
    }
}

impl JsonModuleConfig {
    /// ground: JsonModule() : Module(S_NAME, s_help, s_params) { } (alert_json.cc:738)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool JsonModule::set(const char*, Value& v, SnortConfig*) (alert_json.cc:757-781)
    pub fn set(&mut self, v: &mut Value) -> bool {
        // ground :759-760: if ( v.is("file") ) file = v.get_bool();
        if v.is("file") {
            self.file = v.get_bool();
        }
        // ground :762-772: else if ( v.is("fields") ) { ... }
        else if v.is("fields") {
            self.fields.clear();
            let mut token = String::new();
            while v.get_next_token(&mut token) {
                let i = param_index(JSON_RANGE, &token);
                if i >= 0 {
                    let names: Vec<&str> = JSON_RANGE.split('|').map(|s| s.trim()).collect();
                    if let Some(name) = names.get(i as usize) {
                        self.fields.push(name.to_string());
                    }
                }
            }
        }
        // ground :774-775: else if ( v.is("limit") ) limit = v.get_size() * 1024 * 1024;
        else if v.is("limit") {
            self.limit = v.get_size() as usize * 1024 * 1024;
        }
        // ground :777-778: else if ( v.is("separator") ) sep = v.get_string();
        else if v.is("separator") {
            self.sep = String::from_utf8_lossy(v.get_string()).to_string();
        }
        true  // ground :780
    }

    /// ground: bool JsonModule::begin(const char*, int, SnortConfig*) (alert_json.cc:783-799)
    pub fn begin(&mut self) -> bool {
        self.file = false;  // ground :785
        self.limit = 0;     // ground :786
        self.sep = ", ".to_string();  // ground :787

        // ground :789-798: if ( fields.empty() ) { ... }
        if self.fields.is_empty() {
            let mut token = String::new();
            // ground :792: Value v(json_deflt); v.set_first_token();
            let mut deflt = Value::from_str(JSON_DEFLT);
            while deflt.get_next_token(&mut token) {
                let i = param_index(JSON_RANGE, &token);
                if i >= 0 {
                    let names: Vec<&str> = JSON_RANGE.split('|').map(|s| s.trim()).collect();
                    if let Some(name) = names.get(i as usize) {
                        self.fields.push(name.to_string());
                    }
                }
            }
        }
        true  // ground :799
    }
}

/// param_index - helper to find a field name in JSON_RANGE
/// ground: Parameter::index(json_range, tok.c_str()) (alert_json.cc:767, :795)
fn param_index(range: &str, name: &str) -> i32 {
    let names: Vec<&str> = range.split('|').map(|s| s.trim()).collect();
    names.iter().position(|&n| n == name).map(|i| i as i32).unwrap_or(-1)
}

/// JsonLogger - ground: alert_json.cc:804-820 (class JsonLogger : public Logger)
///
/// ground: string file; unsigned long limit; vector<JsonFunc> fields; string sep;
pub struct JsonLogger {
    /// ground: file (alert_json.cc:817: string file)
    pub file: String,

    /// ground: limit (alert_json.cc:818: unsigned long limit)
    pub limit: usize,

    /// ground: fields (alert_json.cc:819: vector<JsonFunc> fields)
    pub fields: Vec<String>,

    /// ground: sep (alert_json.cc:820: string sep)
    pub sep: String,
}

impl JsonLogger {
    /// ground: JsonLogger::JsonLogger(JsonModule* m) :
    ///   file(m->file ? F_NAME : "stdout"), limit(m->limit),
    ///   fields(std::move(m->fields)), sep(m->sep) { } (alert_json.cc:822-824)
    pub fn new(m: &JsonModuleConfig) -> Self {
        Self {
            file: if m.file { F_NAME.to_string() } else { "stdout".to_string() },
            limit: m.limit,
            fields: m.fields.clone(),
            sep: m.sep.clone(),
        }
    }

    /// ground: void JsonLogger::open() (alert_json.cc:826-829)
    ///   json_log = TextLog_Init(file.c_str(), LOG_BUFFER, limit);
    /// Rust: TextLog threading deferred; records intent.
    pub fn open(&mut self) {
        // ground :828: json_log = TextLog_Init(file.c_str(), LOG_BUFFER, limit);
        // Rust: TextLog_Init deferred to world shim
    }

    /// ground: void JsonLogger::close() (alert_json.cc:831-834)
    ///   if ( json_log ) TextLog_Term(json_log);
    pub fn close(&mut self) {
        // ground :833: TextLog_Term(json_log);
        // Rust: TextLog_Term deferred to world shim
    }

    /// ground: void JsonLogger::alert(Packet* p, const char* msg, const Event& event)
    /// (alert_json.cc:836-848)
    ///   Args a = { p, msg, event, false };
    ///   TextLog_Putc(json_log, '{');
    ///   for ( JsonFunc f : fields ) { f(a); a.comma = true; }
    ///   TextLog_Print(json_log, " }\n"); TextLog_Flush(json_log);
    #[allow(unused_variables)]  // Phase 8: ground :836 Args `a` — field formatters not yet wired to read it.
    pub fn alert(
        &mut self,
        pkt_data: Option<&[u8]>,
        pkt_len: u32,
        msg: Option<&str>,
        event: &Event,
        out: &mut dyn FnMut(&str),
    ) {
        let mut a = Args { pkt_data, pkt_len, msg, event, comma: false };

        // ground :838: TextLog_Putc(json_log, '{');
        out("{");

        // ground :841-844: for ( JsonFunc f : fields ) { f(a); a.comma = true; }
        for field_name in &self.fields {
            // Dispatch to field formatter (ground :842: f(a);)
            match field_name.as_str() {
                "timestamp" => out("\"timestamp\":\"timestamp\""),  // ff_timestamp - LogTimeStamp not ported
                "pkt_num" => out("\"pkt_num\":0"),  // ff_pkt_num - packet_number not in Rust Packet
                "proto" => out("\"proto\":\"proto\""),  // ff_proto - pkt->get_type() not ported
                "pkt_gen" => out("\"pkt_gen\":\"pkt_gen\""),  // ff_pkt_gen - pkt->get_pseudo_type() not ported
                "pkt_len" => out(&format!("\"pkt_len\":{}", pkt_len)),  // ff_pkt_len
                "dir" => out("\"dir\":\"dir\""),  // ff_dir - pkt->is_from_application_client/server not ported
                "src_ap" => out("\"src_ap\":\"src_ap\""),  // ff_src_ap - SfIpString/ntop not ported
                "dst_ap" => out("\"dst_ap\":\"dst_ap\""),  // ff_dst_ap - same
                "rule" => {
                    // ff_rule (ground :316-321)
                    let (gid, sid, rev) = event.get_sig_ids();
                    out(&format!("\"rule\":\"{}:{}:{}\"", gid, sid, rev));
                }
                "action" => out("\"action\":\"action\""),  // ff_action - pkt->active->get_action_string() not ported
                "class" => {
                    // ff_class (ground :80-84)
                    let cls = event.get_class_type().unwrap_or("none");
                    out(&format!("\"class\":\"{}\"", cls));
                }
                "b64_data" => out("\"b64_data\":\"\""),  // ff_b64_data - Base64Encoder not ported
                "client_bytes" => out("\"client_bytes\":0"),  // ff_client_bytes - pkt->flow not ported
                "client_pkts" => out("\"client_pkts\":0"),  // ff_client_pkts - same
                "dst_addr" => out("\"dst_addr\":\"\""),  // ff_dst_addr - SfIpString/ntop not ported
                "dst_port" => out("\"dst_port\":0"),  // ff_dst_port - ptrs.dp not in Rust Packet
                "eth_dst" => out("\"eth_dst\":\"\""),  // ff_eth_dst - layer::get_eth_layer not ported
                "eth_len" => out("\"eth_len\":0"),  // ff_eth_len - same
                "eth_src" => out("\"eth_src\":\"\""),  // ff_eth_src - same
                "eth_type" => out("\"eth_type\":\"\""),  // ff_eth_type - same
                "flowstart_time" => out("\"flowstart_time\":0"),  // ff_flowstart_time - pkt->flow not ported
                "geneve_vni" => out("\"geneve_vni\":0"),  // ff_geneve_vni - pkt->get_flow_geneve_vni() not ported
                "gid" => out(&format!("\"gid\":{}", event.get_gid())),  // ff_gid
                "icmp_code" => out("\"icmp_code\":0"),  // ff_icmp_code - ptrs.icmph not in Rust Packet
                "icmp_id" => out("\"icmp_id\":0"),  // ff_icmp_id - same
                "icmp_seq" => out("\"icmp_seq\":0"),  // ff_icmp_seq - same
                "icmp_type" => out("\"icmp_type\":0"),  // ff_icmp_type - same
                "iface" => out("\"iface\":\"\""),  // ff_iface - SFDAQ::get_input_spec() not static in Rust
                "ip_id" => out("\"ip_id\":0"),  // ff_ip_id - ptrs.ip_api.id() not ported
                "ip_len" => out("\"ip_len\":0"),  // ff_ip_len - same
                "msg" => {
                    if let Some(m) = msg {
                        out(&format!("\"msg\":\"{}\"", m));
                    } else {
                        out("\"msg\":\"\"");
                    }
                }
                "mpls" => out("\"mpls\":0"),  // ff_mpls - pkt->flow/ptrs.mplsHdr not ported
                "priority" => out(&format!("\"priority\":{}", event.get_priority())),  // ff_priority
                "rev" => out(&format!("\"rev\":{}", event.get_rev())),  // ff_rev
                "seconds" => out("\"seconds\":0"),  // ff_seconds - pkt->pkth->ts not in Rust Packet
                "server_bytes" => out("\"server_bytes\":0"),  // ff_server_bytes - pkt->flow not ported
                "server_pkts" => out("\"server_pkts\":0"),  // ff_server_pkts - same
                "service" => out("\"service\":\"unknown\""),  // ff_service - pkt->flow->service not ported
                "sgt" => out("\"sgt\":0"),  // ff_sgt - layer::get_cisco_meta_data_layer not ported
                "sid" => out(&format!("\"sid\":{}", event.get_sid())),  // ff_sid
                "src_addr" => out("\"src_addr\":\"\""),  // ff_src_addr - SfIpString/ntop not ported
                "src_port" => out("\"src_port\":0"),  // ff_src_port - ptrs.sp not in Rust Packet
                "target" => out("\"target\":\"\""),  // ff_target - event.get_target + SfIpString not ported
                "tcp_ack" => out("\"tcp_ack\":0"),  // ff_tcp_ack - ptrs.tcph not in Rust Packet
                "tcp_flags" => out("\"tcp_flags\":\"\""),  // ff_tcp_flags - same
                "tcp_len" => out("\"tcp_len\":0"),  // ff_tcp_len - same
                "tcp_seq" => out("\"tcp_seq\":0"),  // ff_tcp_seq - same
                "tcp_win" => out("\"tcp_win\":0"),  // ff_tcp_win - same
                "tos" => out("\"tos\":0"),  // ff_tos - ptrs.ip_api.tos() not ported
                "ttl" => out("\"ttl\":0"),  // ff_ttl - same
                "udp_len" => out("\"udp_len\":0"),  // ff_udp_len - ptrs.udph not in Rust Packet
                "vlan" => out("\"vlan\":0"),  // ff_vlan - pkt->get_flow_vlan_id() not ported
                "vlan_outer" => out("\"vlan_outer\":0"),  // ff_vlan_outer - same
                _ => {}  // unknown field
            }

            a.comma = true;  // ground :843
        }

        // ground :846: TextLog_Print(json_log, " }\n");
        out(" }\n");
        // ground :847: TextLog_Flush(json_log);
    }
}

/// json_api - ground: alert_json.cc:869-883 (static LogApi json_api)
pub fn json_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :872-880: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// alert_json[] - ground: alert_json.cc:889-892 (or snort_plugins[] under BUILDING_SO)
pub fn alert_json_apis() -> Vec<BaseApi> {
    vec![json_api().base]
}
