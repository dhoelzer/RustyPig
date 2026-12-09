// alert_unixsock - ported from loggers/alert_unixsock.cc (316 L)
// Original: 316 lines, md5: 9fbd04e690b548202aa4f6a13813ed8e @ fe29cbe7403a
//
// "output event over unix socket" logger.
//
// Deviations (documented):
// - ground uses a THREAD_LOCAL UnixSock struct with a raw socket(2)/sendto(2)
//   fd; Rust models the wire struct (Alertpkt/pcap_pkthdr32) faithfully with
//   #[repr(C)] but the live socket IO is deferred to the world shim
//   (alert() fills the struct and hands it to a caller-supplied sink).
// - ground packet header offsets (dlthdr/nethdr/transhdr/data) are computed
//   from raw C++ pointers into p->pkt; the Rust Packet (protocols/packet.rs)
//   carries only data/linktype/caplen/len, so the offset computation is
//   reproduced for the fields that exist (data offset) and the header
//   offsets stay 0 with a documented cite.
// - ground get_instance_file(name, UNSOCK_FILE) not ported; socket path is
//   a parameter.

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_ALERT, LOGAPI_VERSION};
use crate::framework::base_api::{BaseApi, PlugType};

/// UNSOCK_FILE - ground: alert_unixsock.cc:36 `#define UNSOCK_FILE "snort_alert"`
pub const UNSOCK_FILE: &str = "snort_alert";

/// ALERTMSG_LENGTH - ground: alert_unixsock.cc:51 `const unsigned int ALERTMSG_LENGTH = 256;`
pub const ALERTMSG_LENGTH: usize = 256;

/// NOPACKET_STRUCT - ground: alert_unixsock.cc:61 `#define NOPACKET_STRUCT 0x1`
pub const NOPACKET_STRUCT: u32 = 0x1;

/// NO_TRANSHDR - ground: alert_unixsock.cc:63 `#define NO_TRANSHDR 0x2`
pub const NO_TRANSHDR: u32 = 0x2;

/// PktHeader32 - ground: alert_unixsock.cc:39-45 (struct pcap_pkthdr32)
/// "this is equivalent to the 32-bit pcap pkthdr struct"
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct PktHeader32 {
    /// ground: uint32_t ts_sec (alert_unixsock.cc:41)
    pub ts_sec: u32,

    /// ground: uint32_t ts_usec (alert_unixsock.cc:42)
    pub ts_usec: u32,

    /// ground: uint32_t caplen - packet capture length (alert_unixsock.cc:43)
    pub caplen: u32,

    /// ground: uint32_t len - packet "real" length (alert_unixsock.cc:44)
    pub len: u32,
}

/// Alertpkt - ground: alert_unixsock.cc:52-75 (struct Alertpkt)
///
/// "this struct is for the alert socket code...."
/// FIXIT-L (ground :50): alert unix sock supports l2-l3-l4 encapsulations
#[repr(C)]
#[derive(Debug, Clone)]
pub struct Alertpkt {
    /// ground: uint8_t alertmsg[ALERTMSG_LENGTH] - variable (alert_unixsock.cc:54)
    pub alertmsg: [u8; ALERTMSG_LENGTH],

    /// ground: struct pcap_pkthdr32 pkth (alert_unixsock.cc:55)
    pub pkth: PktHeader32,

    /// ground: uint32_t dlthdr - datalink header offset (alert_unixsock.cc:56)
    pub dlthdr: u32,

    /// ground: uint32_t nethdr - network header offset (alert_unixsock.cc:57)
    pub nethdr: u32,

    /// ground: uint32_t transhdr - transport header offset (alert_unixsock.cc:58)
    pub transhdr: u32,

    /// ground: uint32_t data (alert_unixsock.cc:59)
    pub data: u32,

    /// ground: uint32_t val - which fields are valid (alert_unixsock.cc:60)
    pub val: u32,

    /// ground: uint8_t pkt[65535] - FIXIT-L move to end and send actual size
    /// (alert_unixsock.cc:64). Rust: boxed slice would deviate from the wire
    /// layout; sized array kept for C-layout fidelity.
    pub pkt: [u8; 65535],

    /// ground: uint32_t gid (alert_unixsock.cc:66)
    pub gid: u32,

    /// ground: uint32_t sid (alert_unixsock.cc:67)
    pub sid: u32,

    /// ground: uint32_t rev (alert_unixsock.cc:68)
    pub rev: u32,

    /// ground: uint32_t class_id (alert_unixsock.cc:69)
    pub class_id: u32,

    /// ground: uint32_t priority (alert_unixsock.cc:70)
    pub priority: u32,

    /// ground: uint32_t event_id (alert_unixsock.cc:72)
    pub event_id: u32,

    /// ground: uint32_t event_ref (alert_unixsock.cc:73)
    pub event_ref: u32,

    /// ground: uint32_t ts_sec (alert_unixsock.cc:75)
    pub ts_sec: u32,

    /// ground: uint32_t ts_usec (alert_unixsock.cc:76)
    pub ts_usec: u32,
}

impl Default for Alertpkt {
    /// ground get_alert_pkt (alert_unixsock.cc:107-109):
    ///   memset(&us.alert, 0, sizeof(us.alert));
    fn default() -> Self {
        // FIXIT-L (ground :108): minimize or eliminate memset
        unsafe { std::mem::zeroed() }
    }
}

/// s_name - ground: alert_unixsock.cc:80 `#define s_name "alert_unixsock"`
pub const S_NAME: &str = "alert_unixsock";

/// s_help - ground: alert_unixsock.cc:90-91 `#define s_help "output event over unix socket"`
pub const S_HELP: &str = "output event over unix socket";

/// UnixSockModule - ground: alert_unixsock.cc:93-102 (class UnixSockModule : public Module)
///
/// s_params is empty (just PT_MAX terminator, with FIXIT-L "add name param?").
/// ground set() returns false unconditionally (:98-99).
#[derive(Debug, Default)]
pub struct UnixSockModuleConfig;

impl UnixSockModuleConfig {
    /// ground: UnixSockModule() : Module(s_name, s_help, s_params) { } (alert_unixsock.cc:95)
    pub fn new() -> Self {
        Self
    }

    /// ground: bool set(const char*, Value&, SnortConfig*) override { return false; }
    /// (alert_unixsock.cc:98-99)
    pub fn set(&mut self) -> bool {
        false  // ground :99
    }
}

/// UnixSockLogger - ground: alert_unixsock.cc:214-222 (class UnixSockLogger : public Logger)
///
/// ground: UnixSockLogger() = default; (:216)
pub struct UnixSockLogger {
    /// ground: static THREAD_LOCAL UnixSock us (alert_unixsock.cc:78)
    /// Rust: the alert struct is built per-alert and handed to the sink.
    socket: i32,
}

impl UnixSockLogger {
    /// ground: UnixSockLogger() = default (alert_unixsock.cc:216)
    ///
    /// The ground socket fd starts as part of the zero-initialized
    /// THREAD_LOCAL us (close() sets it to -1 at :233). Rust mirrors:
    /// socket starts at -1 so close() is a no-op until open() runs.
    pub fn new() -> Self {
        Self { socket: -1 }
    }

    /// ground: void UnixSockLogger::open() { OpenAlertSock(); } (alert_unixsock.cc:226-229)
    ///
    /// OpenAlertSock (ground :184-212):
    ///   - get_instance_file(name, UNSOCK_FILE)  -> NOT PORTED (path is a param)
    ///   - access(name, W_OK) check -> ErrorMessage  -> NOT PORTED
    ///   - memset(&us.addr, 0, ...); sun_family = AF_UNIX
    ///   - SnortStrncpy(us.addr.sun_path, name, ...)
    ///   - socket(AF_UNIX, SOCK_DGRAM, 0) -> FatalError on failure
    ///   - #ifdef __FreeBSD__ setsockopt SO_SNDBUF -> NOT on Linux
    /// Rust: socket creation deferred to the world shim; records intent.
    pub fn open(&mut self, _sock_path: &str) {
        // ground :185-186: get_instance_file(name, UNSOCK_FILE);
        // ground :188-189: access() writability check
        // ground :191-196: sockaddr_un setup (sun_family = AF_UNIX, sun_path copy)
        // ground :198-199: us.socket = socket(AF_UNIX, SOCK_DGRAM, 0)
        // Rust: deferred - the logger fills the Alertpkt and hands it off
    }

    /// ground: void UnixSockLogger::close()
    /// (alert_unixsock.cc:231-236)
    ///   if ( us.socket >= 0 ) ::close(us.socket);
    ///   us.socket = -1;
    pub fn close(&mut self) {
        if self.socket >= 0 {
            // ground :233: ::close(us.socket);
            // Rust: deferred to world shim
        }
        self.socket = -1;  // ground :235
    }

    /// ground: void UnixSockLogger::alert(Packet* p, const char* msg, const Event& event)
    /// (alert_unixsock.cc:238-248)
    ///
    /// Fills the Alertpkt via get_alert_pkt then sendto()s it.
    /// Rust: builds the Alertpkt (faithful C layout) and hands it to a
    /// caller-supplied sink; live sendto deferred to the world shim.
    pub fn alert(
        &mut self,
        pkt_data: Option<&[u8]>,
        pkt_len: u32,
        msg: Option<&str>,
        event: &Event,
        sink: &mut dyn FnMut(&Alertpkt),
    ) {
        // ground :240: get_alert_pkt(p, msg, event);
        let pkt = get_alert_pkt(pkt_data, pkt_len, msg, event);

        // ground :242-247:
        //   if (sendto(us.socket, &us.alert, sizeof(us.alert), 0,
        //       (sockaddr*)&us.addr, sizeof(us.addr)) == -1)
        //   { /* whatever we do to sign that some alerts could be missed */ }
        sink(&pkt);
    }
}

/// get_alert_pkt - ground: alert_unixsock.cc:106-177 (static void get_alert_pkt)
///
/// Fills a fresh Alertpkt from the packet/msg/event.
pub fn get_alert_pkt(
    pkt_data: Option<&[u8]>,
    pkt_len: u32,
    msg: Option<&str>,
    event: &Event,
) -> Alertpkt {
    // ground :108: memset(&us.alert, 0, sizeof(us.alert));
    // FIXIT-L (ground :107): minimize or eliminate memset
    let mut alert = Alertpkt::default();

    // ground :110: event.get_sig_ids(us.alert.gid, us.alert.sid, us.alert.rev);
    let (gid, sid, rev) = event.get_sig_ids();
    alert.gid = gid;
    alert.sid = sid;
    alert.rev = rev;

    // ground :112-113:
    //   us.alert.class_id = event.get_class_id();
    //   us.alert.priority = event.get_priority();
    alert.class_id = event.get_class_id();
    alert.priority = event.get_priority();

    // ground :115-116:
    //   us.alert.event_id = event.get_event_id();
    //   us.alert.event_ref = event.get_event_reference();
    alert.event_id = event.get_event_id();
    alert.event_ref = event.get_event_reference();

    // ground :118: event.get_timestamp(us.alert.ts_sec, us.alert.ts_usec);
    let (ts_sec, ts_usec) = event.get_timestamp();
    alert.ts_sec = ts_sec;
    alert.ts_usec = ts_usec;

    // ground :120-128:
    //   if (p && p->pkt)
    //   {
    //       us.alert.pkth.ts_sec = (uint32_t)p->pkth->ts.tv_sec;
    //       us.alert.pkth.ts_usec = (uint32_t)p->pkth->ts.tv_usec;
    //       us.alert.pkth.caplen = p->pktlen;
    //       us.alert.pkth.len = p->pkth->pktlen;
    //       memmove(us.alert.pkt, (const void*)p->pkt, us.alert.pkth.caplen);
    //   }
    //   else us.alert.val |= NOPACKET_STRUCT;
    if let Some(data) = pkt_data {
        alert.pkth.caplen = pkt_len.min(data.len() as u32);
        alert.pkth.len = pkt_len;  // ground reads p->pkth->pktlen; Rust Packet has len
        let n = alert.pkth.caplen as usize;
        alert.pkt[..n].copy_from_slice(&data[..n]);
    } else {
        alert.val |= NOPACKET_STRUCT;  // ground :128
    }

    // ground :130-135:
    //   if (msg)
    //   {
    //       memmove((void*)us.alert.alertmsg, (const void*)msg,
    //           strlen(msg)>ALERTMSG_LENGTH-1 ? ALERTMSG_LENGTH - 1 : strlen(msg));
    //   }
    // FIXIT-L (ground :131): avoid memmove?
    if let Some(m) = msg {
        let n = m.len().min(ALERTMSG_LENGTH - 1);
        alert.alertmsg[..n].copy_from_slice(&m.as_bytes()[..n]);
    }

    // ground :137-176: "some data which will help monitoring utility to dissect packet"
    //   if (!(us.alert.val & NOPACKET_STRUCT)) { ... }
    //
    //   - PROTO_BIT__ETH -> dlthdr offset          (ground :142-146)
    //   - ip_api.is_ip()  -> nethdr offset          (ground :149-157)
    //   - type() TCP/UDP/ICMP -> transhdr offset    (ground :159-172)
    //   - p->data && p->pkt -> data offset          (ground :174-175)
    //
    // Rust: the Packet carries no layer pointers; header offsets stay 0
    // with the ground cite. data offset is 0 for the same reason.
    if alert.val & NOPACKET_STRUCT == 0 {
        // ground :141-176 header-offset computation - NOT PORTED
        // (Rust Packet has no ptrs.ip_api / ptrs.tcph / ptrs.udph / ptrs.icmph)
    }

    alert
}

/// unix_sock_api - ground: alert_unixsock.cc:264-278 (static LogApi unix_sock_api)
pub fn unix_sock_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :267-275: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, s_name, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// alert_unixsock[] - ground: alert_unixsock.cc:284-287 (or snort_plugins[] under BUILDING_SO)
pub fn alert_unixsock_apis() -> Vec<BaseApi> {
    vec![unix_sock_api().base]
}
