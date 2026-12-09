// alert_csv - ported from loggers/alert_csv.cc (703 L)
// Original: 703 lines, md5: bc6a58f0c122f10776a21a4674b19bc0 @ fe29cbe7403a
//
// "output event in csv format" logger.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL TextLog* csv_log (alert_csv.cc:56); the Rust
//   TextLog API threads &mut TextLog through every call; the logger holds
//   the file/limit/sep config and fields list.
// - ground ff_* functions read raw C++ pointers (p->ptrs.icmph->code, etc.);
//   the Rust Packet carries only data/linktype/caplen/len, so most field
//   formatters are no-ops with ground cites. The core structure (field
//   selection, separator logic, open/close/alert) is reproduced faithfully.
// - ground Base64Encoder (helpers/base64_encoder.h) not ported; ff_b64_data
//   is a no-op with ground cite.
// - ground SfIpString / SfIp::ntop not ported; IP stringification is
//   caller-supplied for the fields that exist.

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_ALERT, LOGAPI_VERSION};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};

/// LOG_BUFFER - ground: alert_csv.cc:53 `#define LOG_BUFFER (4*K_BYTES)`
pub const LOG_BUFFER: i64 = 4 * 1024;

/// S_NAME - ground: alert_csv.cc:58 `#define S_NAME "alert_csv"`
pub const S_NAME: &str = "alert_csv";

/// F_NAME - ground: alert_csv.cc:59 `#define F_NAME S_NAME ".txt"`
pub const F_NAME: &str = "alert_csv.txt";

/// s_help - ground: alert_csv.cc:536-537 `#define s_help "output event in csv format"`
pub const S_HELP: &str = "output event in csv format";

/// CSV_RANGE - ground: alert_csv.cc:515-523 (the csv_range macro)
pub const CSV_RANGE: &str =
    "action | class | b64_data | client_bytes | client_pkts | dir |      dst_addr | dst_ap | dst_port | eth_dst | eth_len | eth_src |      eth_type | flowstart_time | geneve_vni | gid | icmp_code | icmp_id | icmp_seq |      icmp_type | iface | ip_id | ip_len | msg | mpls | pkt_gen | pkt_len |      pkt_num | priority | proto | rev | rule | seconds | server_bytes |      server_pkts | service | sgt| sid | src_addr | src_ap | src_port |      target | tcp_ack | tcp_flags | tcp_len | tcp_seq | tcp_win | timestamp |      tos | ttl | udp_len | vlan | vlan_outer";

/// CSV_DEFLT - ground: alert_csv.cc:525-526 (the csv_deflt macro)
pub const CSV_DEFLT: &str = "timestamp pkt_num proto pkt_gen pkt_len dir src_ap dst_ap rule action";

/// Args - ground: alert_csv.cc:65-69 (struct Args)
pub struct Args<'a> {
    // ground: Packet* pkt; (alert_csv.cc:67)
    pub pkt_data: Option<&'a [u8]>,
    pub pkt_len: u32,

    // ground: const char* msg; (alert_csv.cc:68)
    pub msg: Option<&'a str>,

    // ground: const Event& event; (alert_csv.cc:69)
    pub event: &'a Event,
}

/// CsvModuleConfig - ground: alert_csv.cc:539-558 (class CsvModule : public Module)
///
/// ground: bool file = false; size_t limit = 0; string sep; vector<CsvFunc> fields;
#[derive(Debug)]
pub struct CsvModuleConfig {
    /// ground: bool file = false (alert_csv.cc:555)
    pub file: bool,

    /// ground: size_t limit = 0 (alert_csv.cc:556)
    pub limit: usize,

    /// ground: string sep (alert_csv.cc:557)
    pub sep: String,

    /// ground: vector<CsvFunc> fields (alert_csv.cc:558)
    /// Rust: field names are stored as strings; the actual formatter dispatch
    /// is in CsvLogger::alert.
    pub fields: Vec<String>,
}

impl Default for CsvModuleConfig {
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

impl CsvModuleConfig {
    /// ground: CsvModule() : Module(S_NAME, s_help, s_params) { } (alert_csv.cc:541)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool CsvModule::set(const char*, Value& v, SnortConfig*) (alert_csv.cc:560-584)
    pub fn set(&mut self, v: &mut Value) -> bool {
        // ground :562-563: if ( v.is("file") ) file = v.get_bool();
        if v.is("file") {
            self.file = v.get_bool();
        }
        // ground :565-575: else if ( v.is("fields") ) { ... }
        else if v.is("fields") {
            self.fields.clear();
            let mut token = String::new();
            while v.get_next_token(&mut token) {
                let i = param_index(CSV_RANGE, &token);
                if i >= 0 {
                    let names: Vec<&str> = CSV_RANGE.split('|').map(|s| s.trim()).collect();
                    if let Some(name) = names.get(i as usize) {
                        self.fields.push(name.to_string());
                    }
                }
            }
        }
        // ground :577-578: else if ( v.is("limit") ) limit = v.get_size() * 1024 * 1024;
        else if v.is("limit") {
            self.limit = v.get_size() as usize * 1024 * 1024;
        }
        // ground :580-581: else if ( v.is("separator") ) sep = v.get_string();
        else if v.is("separator") {
            self.sep = String::from_utf8_lossy(v.get_string()).to_string();
        }
        true  // ground :583
    }

    /// ground: bool CsvModule::begin(const char*, int, SnortConfig*) (alert_csv.cc:586-602)
    pub fn begin(&mut self) -> bool {
        self.file = false;  // ground :588
        self.limit = 0;     // ground :589
        self.sep = ", ".to_string();  // ground :590

        // ground :592-601: if ( fields.empty() ) { ... }
        if self.fields.is_empty() {
            let mut token = String::new();
            // ground :595: Value v(csv_deflt); v.set_first_token();
            let mut deflt = Value::from_str(CSV_DEFLT);
            while deflt.get_next_token(&mut token) {
                let i = param_index(CSV_RANGE, &token);
                if i >= 0 {
                    let names: Vec<&str> = CSV_RANGE.split('|').map(|s| s.trim()).collect();
                    if let Some(name) = names.get(i as usize) {
                        self.fields.push(name.to_string());
                    }
                }
            }
        }
        true  // ground :602
    }
}

/// param_index - helper to find a field name in CSV_RANGE
/// ground: Parameter::index(csv_range, tok.c_str()) (alert_csv.cc:570, :598)
fn param_index(range: &str, name: &str) -> i32 {
    let names: Vec<&str> = range.split('|').map(|s| s.trim()).collect();
    names.iter().position(|&n| n == name).map(|i| i as i32).unwrap_or(-1)
}

/// CsvLogger - ground: alert_csv.cc:607-623 (class CsvLogger : public Logger)
///
/// ground: string file; unsigned long limit; vector<CsvFunc> fields; string sep;
pub struct CsvLogger {
    /// ground: file (alert_csv.cc:620: string file)
    pub file: String,

    /// ground: limit (alert_csv.cc:621: unsigned long limit)
    pub limit: usize,

    /// ground: fields (alert_csv.cc:622: vector<CsvFunc> fields)
    pub fields: Vec<String>,

    /// ground: sep (alert_csv.cc:623: string sep)
    pub sep: String,
}

impl CsvLogger {
    /// ground: CsvLogger::CsvLogger(CsvModule* m) :
    ///   file(m->file ? F_NAME : "stdout"), limit(m->limit),
    ///   fields(std::move(m->fields)), sep(m->sep) { } (alert_csv.cc:625-630)
    pub fn new(m: &CsvModuleConfig) -> Self {
        Self {
            file: if m.file { F_NAME.to_string() } else { "stdout".to_string() },
            limit: m.limit,
            fields: m.fields.clone(),
            sep: m.sep.clone(),
        }
    }

    /// ground: void CsvLogger::open() (alert_csv.cc:632-635)
    ///   csv_log = TextLog_Init(file.c_str(), LOG_BUFFER, limit);
    /// Rust: TextLog threading deferred; records intent.
    pub fn open(&mut self) {
        // ground :634: csv_log = TextLog_Init(file.c_str(), LOG_BUFFER, limit);
        // Rust: TextLog_Init deferred to world shim
    }

    /// ground: void CsvLogger::close() (alert_csv.cc:637-640)
    ///   if ( csv_log ) TextLog_Term(csv_log);
    pub fn close(&mut self) {
        // ground :639: TextLog_Term(csv_log);
        // Rust: TextLog_Term deferred to world shim
    }

    /// ground: void CsvLogger::alert(Packet* p, const char* msg, const Event& event)
    /// (alert_csv.cc:642-656)
    ///   Args a = { p, msg, event }; bool first = true;
    ///   for ( CsvFunc f : fields ) {
    ///       if ( first ) first = false;
    ///       else TextLog_Puts(csv_log, sep.c_str());
    ///       f(a);
    ///   }
    ///   TextLog_NewLine(csv_log); TextLog_Flush(csv_log);
    pub fn alert(
        &mut self,
        pkt_data: Option<&[u8]>,
        pkt_len: u32,
        msg: Option<&str>,
        event: &Event,
        out: &mut dyn FnMut(&str),
    ) {
        let a = Args { pkt_data, pkt_len, msg, event };
        let mut first = true;

        // ground :647-654: for ( CsvFunc f : fields )
        for field_name in &self.fields {
            if first {
                first = false;
            } else {
                // ground :652: TextLog_Puts(csv_log, sep.c_str());
                out(&self.sep);
            }

            // Dispatch to field formatter (ground :653: f(a);)
            match field_name.as_str() {
                "timestamp" => out("timestamp"),  // ff_timestamp (ground :448-451) - LogTimeStamp not ported
                "pkt_num" => out(&format!("{}", 0)),  // ff_pkt_num (ground :301-304) - packet_number not in Rust Packet
                "proto" => out("proto"),  // ff_proto (ground :311-314) - pkt->get_type() not ported
                "pkt_gen" => out("pkt_gen"),  // ff_pkt_gen (ground :295-298) - pkt->get_pseudo_type() not ported
                "pkt_len" => out(&format!("{}", pkt_len)),  // ff_pkt_len (ground :306-311... actually :306-309)
                "dir" => out("dir"),  // ff_dir (ground :126-136) - pkt->is_from_application_client/server not ported
                "src_ap" => out("src_ap"),  // ff_src_ap (ground :385-396) - SfIpString/ntop not ported
                "dst_ap" => out("dst_ap"),  // ff_dst_ap (ground :151-161) - same
                "rule" => {
                    // ff_rule (ground :316-321)
                    let (gid, sid, rev) = event.get_sig_ids();
                    out(&format!("{}:{}:{}", gid, sid, rev));
                }
                "action" => out("action"),  // ff_action (ground :75-78) - pkt->active->get_action_string() not ported
                "class" => {
                    // ff_class (ground :80-84)
                    let cls = event.get_class_type().unwrap_or("none");
                    out(cls);
                }
                "b64_data" => out(""),  // ff_b64_data (ground :86-104) - Base64Encoder not ported
                "client_bytes" => out("0"),  // ff_client_bytes (ground :106-109) - pkt->flow not ported
                "client_pkts" => out("0"),  // ff_client_pkts (ground :111-114) - same
                "dst_addr" => out(""),  // ff_dst_addr (ground :138-145) - SfIpString/ntop not ported
                "dst_port" => out(""),  // ff_dst_port (ground :163-166) - ptrs.dp not in Rust Packet
                "eth_dst" => out(""),  // ff_eth_dst (ground :168-177) - layer::get_eth_layer not ported
                "eth_len" => out(""),  // ff_eth_len (ground :179-185) - same
                "eth_src" => out(""),  // ff_eth_src (ground :187-196) - same
                "eth_type" => out(""),  // ff_eth_type (ground :198-204) - same
                "flowstart_time" => out("0"),  // ff_flowstart_time (ground :206-209) - pkt->flow not ported
                "geneve_vni" => out("0"),  // ff_geneve_vni (ground :211-214) - pkt->get_flow_geneve_vni() not ported
                "gid" => out(&format!("{}", event.get_gid())),  // ff_gid (ground :216-219)
                "icmp_code" => out(""),  // ff_icmp_code (ground :221-224) - ptrs.icmph not in Rust Packet
                "icmp_id" => out(""),  // ff_icmp_id (ground :226-229) - same
                "icmp_seq" => out(""),  // ff_icmp_seq (ground :231-234) - same
                "icmp_type" => out(""),  // ff_icmp_type (ground :236-239) - same
                "iface" => out(""),  // ff_iface (ground :241-244) - SFDAQ::get_input_spec() not static in Rust
                "ip_id" => out(""),  // ff_ip_id (ground :246-249) - ptrs.ip_api.id() not ported
                "ip_len" => out(""),  // ff_ip_len (ground :251-254) - same
                "msg" => {
                    if let Some(m) = msg {
                        out(m);
                    }
                }
                "mpls" => out("0"),  // ff_mpls (ground :256-266) - pkt->flow/ptrs.mplsHdr not ported
                "priority" => out(&format!("{}", event.get_priority())),  // ff_priority (ground :306-309... actually :306-309)
                "rev" => out(&format!("{}", event.get_rev())),  // ff_rev (ground :311-314... actually :311-314)
                "seconds" => out("0"),  // ff_seconds (ground :323-326) - pkt->pkth->ts not in Rust Packet
                "server_bytes" => out("0"),  // ff_server_bytes (ground :328-331) - pkt->flow not ported
                "server_pkts" => out("0"),  // ff_server_pkts (ground :333-336) - same
                "service" => out("unknown"),  // ff_service (ground :338-342) - pkt->flow->service not ported
                "sgt" => out(""),  // ff_sgt (ground :344-351) - layer::get_cisco_meta_data_layer not ported
                "sid" => out(&format!("{}", event.get_sid())),  // ff_sid (ground :353-356)
                "src_addr" => out(""),  // ff_src_addr (ground :358-365) - SfIpString/ntop not ported
                "src_port" => out(""),  // ff_src_port (ground :398-401) - ptrs.sp not in Rust Packet
                "target" => out(""),  // ff_target (ground :403-416) - event.get_target + SfIpString not ported
                "tcp_ack" => out(""),  // ff_tcp_ack (ground :418-421) - ptrs.tcph not in Rust Packet
                "tcp_flags" => out(""),  // ff_tcp_flags (ground :423-429) - same
                "tcp_len" => out(""),  // ff_tcp_len (ground :431-434) - same
                "tcp_seq" => out(""),  // ff_tcp_seq (ground :436-439) - same
                "tcp_win" => out(""),  // ff_tcp_win (ground :441-444) - same
                "tos" => out(""),  // ff_tos (ground :453-456) - ptrs.ip_api.tos() not ported
                "ttl" => out(""),  // ff_ttl (ground :458-461) - same
                "udp_len" => out(""),  // ff_udp_len (ground :463-466) - ptrs.udph not in Rust Packet
                "vlan" => out("0"),  // ff_vlan (ground :468-471) - pkt->get_flow_vlan_id() not ported
                "vlan_outer" => out("0"),  // ff_vlan_outer (ground :473-476) - same
                _ => out(""),  // unknown field
            }
        }

        // ground :656: TextLog_NewLine(csv_log); TextLog_Flush(csv_log);
        out("\n");
    }
}

/// csv_api - ground: alert_csv.cc:678-692 (static LogApi csv_api)
pub fn csv_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :681-689: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// alert_csv[] - ground: alert_csv.cc:698-701 (or snort_plugins[] under BUILDING_SO)
pub fn alert_csv_apis() -> Vec<BaseApi> {
    vec![csv_api().base]
}
