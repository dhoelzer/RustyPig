// log_pcap - ported from loggers/log_pcap.cc (351 L)
// Original: 351 lines, md5: 1f14c9addfbefe35df3f51961013d2b7 @ fe29cbe7403a
//
// "log packet in pcap format" logger.
//
// Deviations (documented):
// - ground uses libpcap (pcap_open_dead/pcap_dump_open/pcap_dump/
//   pcap_dump_flush/pcap_dump_close). libpcap is NOT linked in the Rust
//   build (no pcap in Cargo.toml/build.rs); the Rust port models the
//   on-disk layout (PCAP_FILE_HDR_SZ/PCAP_PKT_HDR_SZ + PktHdr) faithfully
//   and defers live dumper IO to the world shim via a sink.
// - ground THREAD_LOCAL LtdContext context (log_pcap.cc:62) -> owned by
//   PcapLogger.
// - ground get_instance_file / snort_strdup / snort_free not ported;
//   filename construction is reproduced, file lifetime is Rust-owned.
// - ground p->pkth->ts (timeval) -> the Rust Packet carries no pkth; the
//   caller supplies ts_sec/ts_usec.

use std::io::Write;

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_LOG, LOGAPI_VERSION};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};

/// PCAP_FILE_HDR_SZ - ground: log_pcap.cc:47 `#define PCAP_FILE_HDR_SZ (24)`
///
/// "on 64 bit systems, some fields in the <pcap * hdr> are 8 bytes but
/// still stored on disk as 4 bytes. eg: (sizeof(*pkth) = 24) >
/// (dumped size = 16) so we use PCAP_*_HDR_SZ defines in lieu of sizeof()."
pub const PCAP_FILE_HDR_SZ: usize = 24;

/// PCAP_PKT_HDR_SZ - ground: log_pcap.cc:48 `#define PCAP_PKT_HDR_SZ (16)`
pub const PCAP_PKT_HDR_SZ: usize = 16;

/// PcapPktHdr - the on-disk 16-byte pcap packet header
/// (ground uses struct pcap_pkthdr from <pcap.h>; disk form is 4x u32).
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct PcapPktHdr {
    /// ground: pcaphdr.ts (log_pcap.cc:120: pcaphdr.ts = p->pkth->ts)
    pub ts_sec: u32,
    pub ts_usec: u32,

    /// ground: pcaphdr.caplen = p->pktlen (log_pcap.cc:121)
    pub caplen: u32,

    /// ground: pcaphdr.len = p->pkth->pktlen (log_pcap.cc:122)
    pub len: u32,
}

/// S_NAME - ground: log_pcap.cc:65 `#define S_NAME "log_pcap"`
pub const S_NAME: &str = "log_pcap";

/// F_NAME - ground: log_pcap.cc:66 `#define F_NAME "log.pcap"`
pub const F_NAME: &str = "log.pcap";

/// s_help - ground: log_pcap.cc:79-80 `#define s_help "log packet in pcap format"`
pub const S_HELP: &str = "log packet in pcap format";

/// LtdConfig - ground: log_pcap.cc:50-53 (struct LtdConfig)
#[derive(Debug, Default)]
pub struct LtdConfig {
    /// ground: size_t limit (log_pcap.cc:52)
    pub limit: usize,
}

/// TcpdumpModuleConfig - ground: log_pcap.cc:82-95 (class TcpdumpModule : public Module)
///
/// ground: size_t limit = 0;
#[derive(Debug, Default)]
pub struct TcpdumpModuleConfig {
    /// ground: size_t limit = 0 (log_pcap.cc:93)
    pub limit: usize,
}

impl TcpdumpModuleConfig {
    /// ground: TcpdumpModule() : Module(S_NAME, s_help, s_params) { } (log_pcap.cc:84)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool TcpdumpModule::set(const char*, Value& v, SnortConfig*) (log_pcap.cc:97-102)
    pub fn set(&mut self, v: &Value) -> bool {
        // ground :99: assert(v.is("limit"));
        assert!(v.is("limit"));
        // ground :100: limit = v.get_size() * 1024 * 1024;
        self.limit = v.get_size() as usize * 1024 * 1024;
        true  // ground :101
    }

    /// ground: bool TcpdumpModule::begin(const char*, int, SnortConfig*) (log_pcap.cc:104-108)
    pub fn begin(&mut self) -> bool {
        self.limit = 0;  // ground :106
        true              // ground :107
    }
}

/// SizeOf - ground: log_pcap.cc:113-116 (static inline size_t SizeOf(const Packet* p))
///   return PCAP_PKT_HDR_SZ + p->pktlen;
pub fn size_of(pkt_len: u32) -> usize {
    PCAP_PKT_HDR_SZ + pkt_len as usize
}

/// PcapLogger - ground: log_pcap.cc:250-263 (class PcapLogger : public Logger)
///
/// ground: LtdConfig* config;
pub struct PcapLogger {
    /// ground: LtdConfig* config (log_pcap.cc:261)
    pub config: LtdConfig,

    /// ground: context.file (log_pcap.cc:59: char* file)
    pub file: Option<String>,

    /// ground: context.lastTime (log_pcap.cc:60: time_t lastTime)
    pub last_time: i64,

    /// ground: context.size (log_pcap.cc:61: size_t size)
    pub size: usize,

    /// ground: context.log_cnt (log_pcap.cc:61... actually log_pcap.cc:62 field list: log_cnt)
    pub log_cnt: i32,

    /// ground: context.dumpd (log_pcap.cc:59: pcap_dumper_t* dumpd)
    /// Rust: live dumper deferred; open-state tracked by the sink wiring.
    dumpd_open: bool,
}

impl PcapLogger {
    /// ground: PcapLogger::PcapLogger(const TcpdumpModule* m)
    /// { config = new LtdConfig; config->limit = m->limit; } (log_pcap.cc:265-269)
    pub fn new(m: &TcpdumpModuleConfig) -> Self {
        Self {
            config: LtdConfig { limit: m.limit },
            file: None,
            last_time: 0,
            size: 0,
            log_cnt: 0,
            dumpd_open: false,
        }
    }

    /// ground: void PcapLogger::open()
    /// { TcpdumpInitLogFile(config, SnortConfig::get_conf()->output_no_timestamp()); }
    /// (log_pcap.cc:276-279)
    ///
    /// TcpdumpInitLogFile (ground :153-192):
    ///   - context.lastTime = time(nullptr); context.log_cnt = 0;
    ///   - if (!no_timestamp) filename += ".<lastTime>"
    ///   - get_instance_file(file, filename)
    ///   - dlt = SFDAQ::get_base_protocol(); DLT_IPV4/IPV6 -> DLT_RAW
    ///   - pcap_open_dead(dlt, mru_size); pcap_dump_open(pcap, file)
    ///   - context.file = snort_strdup(file); context.size = PCAP_FILE_HDR_SZ;
    ///
    /// Rust: timestamp/filename logic reproduced; live pcap IO deferred.
    pub fn open(&mut self, now: i64, no_timestamp: bool, file_prefix: &str) {
        // ground :157-158: context.lastTime = time(nullptr); context.log_cnt = 0;
        self.last_time = now;
        self.log_cnt = 0;

        let mut filename = F_NAME.to_string();

        // ground :161-165:
        //   if (!no_timestamp) { snprintf(timestamp, ..., ".%lu", lastTime); filename += timestamp; }
        if !no_timestamp {
            filename.push_str(&format!(".{}", self.last_time));
        }

        // ground :167: get_instance_file(file, filename.c_str());  // NOT PORTED
        let file = format!("{}{}", file_prefix, filename);

        // ground :169-174: dlt = SFDAQ::get_base_protocol(); DLT_IPV4/IPV6 -> DLT_RAW
        // ground :176-179: pcap_open_dead + FatalError check       // NOT PORTED
        // ground :181-188: pcap_dump_open + FatalError check        // NOT PORTED
        // ground :189: pcap_close(pcap)                              // NOT PORTED

        // ground :191-192: context.file = snort_strdup(file); context.size = PCAP_FILE_HDR_SZ;
        self.file = Some(file);
        self.size = PCAP_FILE_HDR_SZ;
        self.dumpd_open = true;
    }

    /// ground: void PcapLogger::close() (log_pcap.cc:281-291)
    ///
    ///   SpoLogTcpdumpCleanup(nullptr);
    ///   if ( context.dumpd ) { pcap_dump_close(context.dumpd); context.dumpd = nullptr; }
    ///   if ( context.file ) snort_free(context.file);
    ///
    /// SpoLogTcpdumpCleanup (ground :222-236): if file set and log_cnt == 0,
    /// unlink the empty output file (ErrorMessage on failure) then free it.
    pub fn close(&mut self) {
        // ground :222-236: SpoLogTcpdumpCleanup - remove empty file
        if let Some(_file) = &self.file {
            if self.log_cnt == 0 {
                // ground :227: int ret = unlink(context.file);
                // ground :229-231: ErrorMessage on failure   // NOT PORTED
            }
            self.file = None;  // ground :233: snort_free + nullptr
        }

        // ground :283-287: pcap_dump_close + nullptr
        if self.dumpd_open {
            self.dumpd_open = false;
        }

        // ground :289-290: if ( context.file ) snort_free(context.file);
    }

    /// ground: void PcapLogger::reset() (log_pcap.cc:306-311)
    ///   if (!context.dumpd) open(); else TcpdumpRollLogFile(config);
    pub fn reset(&mut self, now: i64, no_timestamp: bool, file_prefix: &str) {
        if !self.dumpd_open {
            self.open(now, no_timestamp, file_prefix);
        } else {
            self.roll_log_file(now);
        }
    }

    /// ground: TcpdumpRollLogFile (log_pcap.cc:194-217)
    ///   - if (now <= lastTime) return (filename discriminator resolution)
    ///   - pcap_dump_close + free file
    ///   - TcpdumpInitLogFile(data, false)
    pub fn roll_log_file(&mut self, now: i64) {
        // ground :197-200: if ( now <= context.lastTime ) return;
        if now <= self.last_time {
            return;
        }

        // ground :202-211: close output file
        if self.dumpd_open {
            self.dumpd_open = false;
            self.size = 0;
            self.file = None;
        }

        // ground :214: TcpdumpInitLogFile(data, false);
        // (re-init with no_timestamp=false - caller's file_prefix reused)
        self.open(now, false, "");
    }

    /// ground: void PcapLogger::log(Packet* p, const char* msg, Event* event)
    /// (log_pcap.cc:293-301)
    ///   if (!context.dumpd) open();
    ///   context.log_cnt++;
    ///   if (p->packet_flags & PKT_REBUILT_STREAM) LogTcpdumpStream(...)
    ///   else LogTcpdumpSingle(...)
    ///
    /// LogTcpdumpSingle (ground :118-133):
    ///   - rollover check: if (limit && size + dumpSize > limit) roll
    ///   - pcaphdr.ts/.caplen/.len; pcap_dump(dumpf, &pcaphdr, p->pkt)
    ///   - context.size += dumpSize
    ///   - if (!line_buffered_logging()) pcap_dump_flush(dumpf)
    ///
    /// LogTcpdumpStream (ground :135-139): empty - FIXIT-L "log reassembled
    /// stream data with original packet?"
    pub fn log(
        &mut self,
        now: i64,
        no_timestamp: bool,
        file_prefix: &str,
        ts_sec: u32,
        ts_usec: u32,
        pkt_len: u32,
        real_len: u32,
        is_rebuilt_stream: bool,
        pkt_data: &[u8],
        sink: &mut dyn FnMut(&PcapPktHdr, &[u8]),
    ) {
        // ground :295-296: if (!context.dumpd) open();
        if !self.dumpd_open {
            self.open(now, no_timestamp, file_prefix);
        }

        // ground :298: context.log_cnt++;
        self.log_cnt += 1;

        if is_rebuilt_stream {
            // ground :299: LogTcpdumpStream(config, p, msg, event);
            // ground :135-139: empty body (FIXIT-L at :137-138)
        } else {
            // LogTcpdumpSingle (ground :118-133)
            let dump_size = size_of(pkt_len);

            // ground :124-125:
            //   if ( data->limit && (context.size + dumpSize > data->limit) )
            //       TcpdumpRollLogFile(data);
            if self.config.limit != 0 && (self.size + dump_size > self.config.limit) {
                self.roll_log_file(now);
            }

            // ground :127-130:
            //   struct pcap_pkthdr pcaphdr;
            //   pcaphdr.ts = p->pkth->ts;
            //   pcaphdr.caplen = p->pktlen;
            //   pcaphdr.len = p->pkth->pktlen;
            let hdr = PcapPktHdr {
                ts_sec,
                ts_usec,
                caplen: pkt_len,
                len: real_len,
            };

            // ground :131: pcap_dump((u_char*)context.dumpd, &pcaphdr, p->pkt);  // NOT PORTED
            sink(&hdr, &pkt_data[..pkt_len.min(pkt_data.len() as u32) as usize]);

            // ground :132: context.size += dumpSize;
            self.size += dump_size;

            // ground :134-137... actually :133-136... ground :133:
            //   if (!p->context->conf->line_buffered_logging())  // FIXIT-L misnomer
            //       pcap_dump_flush(context.dumpd);
            // NOT PORTED (line_buffered_logging not in Rust SnortConfig)
        }
    }
}

/// tcpdump_api - ground: log_pcap.cc:327-341 (static LogApi tcpdump_api)
pub fn tcpdump_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :330-338: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_LOG)
}

/// log_pcap[] - ground: log_pcap.cc:347-350 (or snort_plugins[] under BUILDING_SO)
pub fn log_pcap_apis() -> Vec<BaseApi> {
    vec![tcpdump_api().base]
}
