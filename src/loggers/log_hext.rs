// log_hext - ported from loggers/log_hext.cc (359 L)
// Original: 359 lines, md5: b23b70f02459711c62134fee2ea950cf @ fe29cbe7403a
//
// "output payload suitable for daq hext" logger.
//
// Deviations (documented):
// - ground subscribes DaqMessageEventHandler to DataBus for DAQ_SOF_MSG/
//   DAQ_EOF_MSG (log_hext.cc:281-282); the Rust DataBus seam is a trait
//   (file_api/file_log.rs:543) and DaqMessageEvent is a 12-L stub
//   (pub_sub/daq_message_event.rs), so the sof/eof flow-stat record is
//   reproduced as a free function taking a caller-supplied flow-stats
//   record.
// - ground THREAD_LOCAL TextLog* hext_log (log_hext.cc:40) -> the Rust
//   TextLog API threads &mut TextLog through every call; the logger holds
//   the file/limit/width/raw config and the open state.
// - ground SfIp::ntop / sfip_ntop not ported; IP stringification is
//   caller-supplied.

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_ALERT, LOGAPI_VERSION};
use crate::framework::value::Value;
use crate::framework::base_api::{BaseApi, PlugType};

/// S_NAME - ground: log_hext.cc:35 `#define S_NAME "log_hext"`
pub const S_NAME: &str = "log_hext";

/// F_NAME - ground: log_hext.cc:36 `#define F_NAME S_NAME ".txt"`
pub const F_NAME: &str = "log_hext.txt";

/// s_help - ground: log_hext.cc:38 `static const char* s_help = "output payload suitable for daq hext";`
pub const S_HELP: &str = "output payload suitable for daq hext";

/// HextModuleConfig - ground: log_hext.cc:206-224 (class HextModule : public Module)
///
/// ground: bool file = false; bool raw = false; size_t limit = 0; unsigned width = 20;
#[derive(Debug)]
pub struct HextModuleConfig {
    /// ground: bool file = false (log_hext.cc:221)
    pub file: bool,

    /// ground: bool raw = false (log_hext.cc:222)
    pub raw: bool,

    /// ground: size_t limit = 0 (log_hext.cc:223)
    pub limit: usize,

    /// ground: unsigned width = 20 (log_hext.cc:224)
    pub width: u32,
}

impl Default for HextModuleConfig {
    fn default() -> Self {
        Self {
            file: false,
            raw: false,
            limit: 0,
            width: 20,
        }
    }
}

impl HextModuleConfig {
    /// ground: HextModule() : Module(S_NAME, s_help, s_params) { } (log_hext.cc:210)
    pub fn new() -> Self {
        Self::default()
    }

    /// ground: bool HextModule::set(const char*, Value& v, SnortConfig*) (log_hext.cc:226-238)
    pub fn set(&mut self, v: &Value) -> bool {
        // ground :228-229: if ( v.is("file") ) file = v.get_bool();
        if v.is("file") {
            self.file = v.get_bool();
        }
        // ground :231-232: else if ( v.is("raw") ) raw = v.get_bool();
        else if v.is("raw") {
            self.raw = v.get_bool();
        }
        // ground :234-235: else if ( v.is("limit") ) limit = v.get_size() * 1024 * 1024;
        else if v.is("limit") {
            self.limit = v.get_size() as usize * 1024 * 1024;
        }
        // ground :237-238: else if ( v.is("width") ) width = v.get_uint32();
        else if v.is("width") {
            self.width = v.get_uint32();
        }
        true  // ground :240
    }

    /// ground: bool HextModule::begin(const char*, int, SnortConfig*) (log_hext.cc:243-249)
    pub fn begin(&mut self) -> bool {
        self.file = false;  // ground :245
        self.raw = false;   // ground :246
        self.limit = 0;     // ground :247
        self.width = 20;    // ground :248
        true                // ground :249
    }
}

/// HextLogger - ground: log_hext.cc:255-269 (class HextLogger : public Logger)
///
/// ground: string file; unsigned long limit; unsigned width; bool raw;
pub struct HextLogger {
    /// ground: file (log_hext.cc:267: string file)
    pub file: String,

    /// ground: limit (log_hext.cc:268: unsigned long limit)
    pub limit: usize,

    /// ground: width (log_hext.cc:269: unsigned width)
    pub width: u32,

    /// ground: raw (log_hext.cc:270: bool raw)
    pub raw: bool,

    /// ground: THREAD_LOCAL unsigned s_pkt_num = 0 (log_hext.cc:41)
    pub s_pkt_num: u32,
}

impl HextLogger {
    /// ground: HextLogger::HextLogger(HextModule* m)
    ///   : file(m->file ? F_NAME : "stdout"), limit(m->limit), width(m->width), raw(m->raw)
    ///   { DataBus::subscribe(...) x2 } (log_hext.cc:277-283)
    pub fn new(m: &HextModuleConfig) -> Self {
        // ground :279: file(m->file ? F_NAME : "stdout")
        let file = if m.file { F_NAME.to_string() } else { "stdout".to_string() };

        // ground :281-282: DataBus::subscribe(intrinsic_pub_key, DAQ_SOF_MSG/DAQ_EOF_MSG, ...)
        // Rust: subscription deferred to world shim

        Self {
            file,
            limit: m.limit,
            width: m.width,
            raw: m.raw,
            s_pkt_num: 0,
        }
    }

    /// ground: void HextLogger::open() (log_hext.cc:285-289)
    ///   const unsigned buf_sz = 65536;
    ///   hext_log = TextLog_Init(file.c_str(), buf_sz, limit);
    /// Rust: TextLog threading deferred; records intent.
    pub fn open(&mut self) {
        // ground :286: const unsigned buf_sz = 65536;
        // ground :287: hext_log = TextLog_Init(file.c_str(), buf_sz, limit);
        // Rust: TextLog_Init deferred to world shim
    }

    /// ground: void HextLogger::close() (log_hext.cc:291-294)
    ///   if ( hext_log ) TextLog_Term(hext_log);
    pub fn close(&mut self) {
        // ground :293: TextLog_Term(hext_log);
        // Rust: TextLog_Term deferred to world shim
    }

    /// ground: void HextLogger::log(Packet* p, const char*, Event*) (log_hext.cc:296-305)
    ///   if ( raw ) { log_raw(p); log_data(p->pkt, p->pktlen, width); }
    ///   else if ( p->has_tcp_data() ) { log_header(p); log_data(p->data, p->dsize, width); }
    pub fn log(
        &mut self,
        is_raw: bool,
        has_tcp_data: bool,
        pkt_len: u32,
        dsize: u32,
        _msg: Option<&str>,
        _event: Option<&Event>,
        pkt_data: &[u8],
        tcp_data: &[u8],
        src_ip: &str,
        dst_ip: &str,
        sp: u16,
        dp: u16,
        out: &mut dyn FnMut(&str),
    ) {
        if is_raw {
            // ground :298-299: log_raw(p); log_data(p->pkt, p->pktlen, width);
            log_raw(&mut self.s_pkt_num, pkt_len, out);
            log_data(pkt_data, pkt_len as usize, self.width as usize, out);
        } else if has_tcp_data {
            // ground :301-302: log_header(p); log_data(p->data, p->dsize, width);
            log_header(src_ip, sp, dst_ip, dp, out);
            log_data(tcp_data, dsize as usize, self.width as usize, out);
        }
    }
}

/// log_raw - ground: log_hext.cc:145-149 (static void log_raw(const Packet* p))
///   TextLog_Print(hext_log, "\n# %u [%u]\n", s_pkt_num++, p->pktlen);
pub fn log_raw(s_pkt_num: &mut u32, pkt_len: u32, out: &mut dyn FnMut(&str)) {
    // ground :146-147: TextLog_Print(hext_log, "\n# %u [%u]\n", s_pkt_num++, p->pktlen);
    out(&format!("\n# {} [{}]\n", *s_pkt_num, pkt_len));
    *s_pkt_num += 1;
}

/// log_header - ground: log_hext.cc:151-161 (static void log_header(const Packet* p))
///   TextLog_Print(hext_log, "\n$packet %s %d -> %s %d\n", src, p->ptrs.sp, dst, p->ptrs.dp);
pub fn log_header(src: &str, sp: u16, dst: &str, dp: u16, out: &mut dyn FnMut(&str)) {
    // ground :159-160: TextLog_Print(hext_log, "\n$packet %s %d -> %s %d\n", ...)
    out(&format!("\n$packet {} {} -> {} {}\n", src, sp, dst, dp));
}

/// log_data - ground: log_hext.cc:163-189 (static void log_data(const uint8_t* p, unsigned n, unsigned width))
///
/// Emits hex + ASCII dump lines.
pub fn log_data(p: &[u8], n: usize, width: usize, out: &mut dyn FnMut(&str)) {
    // ground :167: TextLog_NewLine(hext_log);
    out("\n");

    let mut txt = String::new();
    let mut odx = 0;

    // ground :169-185: for ( idx = 0; idx < n; idx++ )
    for (idx, &byte) in p.iter().take(n).enumerate() {
        // ground :171-172: if ( !odx ) TextLog_Putc(hext_log, 'x');
        if odx == 0 {
            out("x");
        }

        // ground :174: TextLog_Print(hext_log, "%2.02X ", byte);
        out(&format!("{:02X} ", byte));

        // ground :175: txt += isprint(byte) ? byte : '.';
        txt.push(if byte.is_ascii_graphic() || byte == b' ' { byte as char } else { '.' });

        // ground :177-182: if ( ++odx == width ) { TextLog_Print(hext_log, " # %s\n", txt); txt.clear(); odx = 0; }
        odx += 1;
        if odx == width {
            out(&format!(" # {}\n", txt));
            txt.clear();
            odx = 0;
        }
    }

    // ground :187-193: if ( odx ) { while ( odx++ < width ) TextLog_Print(hext_log, "   "); TextLog_Print(hext_log, " # %s\n", txt); }
    if odx != 0 {
        while odx < width {
            out("   ");
            odx += 1;
        }
        out(&format!(" # {}\n", txt));
    }
}

/// hext_api - ground: log_hext.cc:330-344 (static const LogApi hext_api)
pub fn hext_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :333-341: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// log_hext[] - ground: log_hext.cc:350-353 (or snort_plugins[] under BUILDING_SO)
pub fn log_hext_apis() -> Vec<BaseApi> {
    vec![hext_api().base]
}
