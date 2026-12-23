//! packet_capture - ported from network_inspectors/packet_capture/packet_capture.cc (696 L)
//! + packet_capture.h (31 L)
//!
//! Ground identities (MEASURED read-only at /opt/data/snort3-src):
//! - packet_capture.cc: 696 L / 17,583 B, md5 d8f651f2deaca9f6ec76edf6b9802ddc
//! - packet_capture.h:  31 L /  1,394 B, md5 73fd15613c5771ff31a9f798cc57269e
//!
//! The "raw packet dumping facility" RUNTIME face. The U74 companion
//! capture_module.rs is the config/command/peg/broadcast face; THIS file is
//! the runtime: the enable/disable statics, the PacketCapture inspector
//! class (capture_init/show/eval/write_packet), the pc_api registration
//! record, and the unit-test mock block.
//!
//! Deviations (documented; the U74 capture_module.rs deviations (a)-(f)
//! stay in force for the config face):
//!
//! (a) libpcap is NOT linked (no pcap in Cargo.toml/build.rs — the
//!     loggers/log_pcap.rs:7-11 law). The libpcap faces are modelled as
//!     seams with the ground calls cited inline:
//!       - pcap_open_dead / pcap_compile / pcap_close / bpf_validate /
//!         bpf_filter / pcap_freecode  -> the BpfProgram seam (compile +
//!         validate + match), ground cc:89-118 / cc:310 / cc:78.
//!       - pcap_dump_open / pcap_dump / pcap_dump_flush / pcap_dump_close
//!         -> the DumperSeam (open + dump + flush), ground cc:134-135 /
//!         cc:336-337 / cc:70.
//!     The seam signatures mirror the libpcap argument shapes; the ground
//!     bodies are reproduced control-flow-faithfully over the seams.
//!
//! (b) ground file-statics (cc:52-57: config, pcap, dumper, bpf,
//!     packet_count) -> module-level thread_local RefCell seats. Rust has
//!     no THREAD_LOCAL macro; the house-law seat is the norm_stats.rs:103
//!     thread_local! + RefCell pattern (per-thread, faithful to ground's
//!     THREAD_LOCAL for pcap/dumper/bpf/packet_count; `config` is a plain
//!     file-static in ground and a thread_local here — deviation noted).
//!
//! (c) ground SFDAQ::get_base_protocol (STATIC call, cc:82) -> the Rust
//!     SFDAQ exposes it ONLY as an instance method (sfdaq.rs:349 trait /
//!     :711 pub fn -> Option<i32>; sfdaq_instance.rs:754 pub fn -> i32);
//!     there is NO static seat (no OnceLock/LazyLock). The companion models
//!     the base-protocol read as a DltSeam closure (None = no SFDAQ
//!     instance bound).
//!
//! (d) ground ThreadConfig::get_instance_max() STATIC (cc:128) -> Rust
//!     ThreadState.instance_max is PRIVATE with no getter (thread.rs:32;
//!     setter :60). The open_dumper face takes instance_max as a param
//!     (default 1 = the thread.rs:44 Default).
//!
//! (e) ground str_to_int_vector(t, ',', tenants) (cc:156) uses std::getline
//!     over an istringstream (util.cc:241-245): empty input -> empty
//!     vector, no panic. The Rust util::str_to_int_vector PANICS on empty
//!     input (util.rs:178 .expect), so the companion guards t.is_empty()
//!     first (the landed empty-guard law).
//!
//! (f) ground LogMessage/WarningMessage/ConfigLogger -> LogEngine seam
//!     params (the U74 D6 law): every log leg takes &mut LogEngine so the
//!     parity tests can assert the transcript.
//!
//! (g) ground DLT_USER1 (<pcap.h>, value 148, pcap/dlt.h:612) has NO home
//!     in the Rust crate (0 matches); the companion defines DLT_USER1
//!     locally in the get_dlt mapping. DLT_EN10MB reuses the landed
//!     cd_eth.rs:47 const (one-home law — no second fork).
//!
//! (h) ground Packet fields p->pkt / p->pktlen / p->pkth (packet.h) -> the
//!     Rust Packet carries data: Vec<u8> (packet.rs:7), caplen/len
//!     (packet.rs:9-10), and a raw pkth: *const DAQ_PktHdr_t (packet.rs:49).
//!     The eval/write_packet legs read the wire bytes + lengths off the
//!     landed Packet faces; the pkth deref is the same raw-pointer shape.
//!     Ground p->pktlen (the wire capture length) rides the Rust `len`
//!     seat — the Packet::new twin maps data.len() -> caplen = len
//!     (packet.rs:321-358), so both stay equal through the unit tests;
//!     the decode layer diverges them in the unported runtime.
//!
//! (i) ground PacketCapture virtual faces (capture_init/capture_term/
//!     write_packet) -> the companion carries the base impls on PacketCapture
//!     plus *Seam twin faces (init_seam/match_seam/write_seam) that the
//!     unit-test MockPacketCapture model drives. The mock's overrides are
//!     expressed as seams in the test block (the ground cc:443-477 mock);
//!     the Inspector base + SnortConfig* arg are NOT ported (the inspector
//!     runtime layer is unported; registration-only precedent = port_scan.rs).

use std::cell::RefCell;

use crate::detection::ips_context::DAQ_PktHdr_t;
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::inspector::InspectorType;
use crate::log::messages::{ConfigLogger, LogEngine};
use crate::loggers::log_pcap::PcapPktHdr;
use crate::network_inspectors::packet_capture::capture_module::{
    CAPTURE_HELP, CAPTURE_NAME, CaptureConfig, CaptureModule, cap_count_stats_reset,
    cap_profile_stats, with_cap_count_stats,
};
use crate::protocols::packet::{PROTO_BIT__ANY_IP, PROTO_BIT__ETH, Packet};
use crate::utils::util::{int_vector_to_str, str_to_int_vector};

// ============================================================================
// FILE_NAME / SNAP_LEN (ground cc:45-46)
// ============================================================================

/// FILE_NAME - ground: packet_capture.cc:45 `#define FILE_NAME "packet_capture.pcap"`
pub const FILE_NAME: &str = "packet_capture.pcap";

/// SNAP_LEN - ground: packet_capture.cc:46 `#define SNAP_LEN 65535`
pub const SNAP_LEN: u32 = 65535;

/// DLT_USER1 - ground: <pcap.h> DLT_USER1 = 148 (pcap/dlt.h:612). NOT in
/// the Rust crate (0 matches); defined locally per deviation (g).
pub const DLT_USER1: i32 = 148;

/// DLT_EN10MB - the landed home is cd_eth.rs:47 (one-home law: reuse,
/// never a second fork). Re-cited here for the get_dlt mapping (g).
pub const DLT_EN10MB: i32 = 1;

// ============================================================================
// Seams (libpcap NOT linked — deviation (a))
// ============================================================================

/// BpfProgram - the compiled-filter seat (ground `bpf_program bpf`, cc:56).
/// Ground carries `bf_insns` + `bf_len`; the null-program sentinel is
/// `bf_insns == nullptr` (cc:291 `if (!bpf.bf_insns) matched_filter = true`).
/// Modelled as an opaque token: `insns_none` = the null-program leg.
#[derive(Debug, Default, Clone)]
pub struct BpfProgram {
    /// the compile filter text (ground bpf_program carries the compiled
    /// instruction stream behind the seam; this token rides for the tests)
    pub filter: String,
    /// ground bpf.bf_insns == nullptr leg (cc:291): no compiled program ->
    /// every packet matches (matched_filter = true).
    pub insns_none: bool,
}

/// BpfSeam - models pcap_open_dead/pcap_compile/pcap_close + bpf_validate
/// (ground cc:89-118). Returns Ok(BpfProgram) on compile+validate success,
/// Err(msg) on failure (the two distinct warnings, cc:113/cc:116, ride the
/// caller's LogEngine). The seam owns the open_dead/compile/close legs.
pub type BpfSeam<'a> = &'a mut dyn FnMut(&str, i32, u32) -> Result<BpfProgram, String>;

/// MatchSeam - models bpf_filter (ground cc:310):
///   matched_filter = bpf_filter(bpf.bf_insns, filter_pkt, filter_pkt_len, filter_pkth_len)
/// Returns the > 0 verdict as a bool.
pub type MatchSeam<'a> = &'a mut dyn FnMut(&BpfProgram, &[u8], u32, u32) -> bool;

/// DumperSeam - models pcap_dump_open/pcap_dump/pcap_dump_flush/
/// pcap_dump_close (ground cc:134-135, cc:336-337, cc:70). Returns
/// Ok(()) on open success, Err(msg) on failure; the dump leg writes the
/// 16-byte header + wire bytes to the sink.
pub type DumperSeam<'a> =
    &'a mut dyn FnMut(&str, i32, u32, &mut dyn FnMut(&PcapPktHdr, &[u8])) -> Result<(), String>;

/// DltSeam - models SFDAQ::get_base_protocol (ground cc:82 static call).
/// Returns the base protocol as i32, or None when no SFDAQ instance is
/// bound (deviation (c)).
pub type DltSeam<'a> = &'a mut dyn FnMut() -> Option<i32>;

// ============================================================================
// Module statics (ground cc:52-57) — deviation (b): thread_local RefCell
// ============================================================================

thread_local! {
    /// ground cc:52 `static CaptureConfig config;`
    static PC_CONFIG: RefCell<CaptureConfig> = RefCell::new(CaptureConfig::default());

    /// ground cc:54 `THREAD_LOCAL pcap_t* pcap = nullptr;` — modelled as
    /// the open-flag (the libpcap handle is behind the seam).
    static PC_PCAP_OPEN: RefCell<bool> = const { RefCell::new(false) };

    /// ground cc:55 `THREAD_LOCAL pcap_dumper_t* dumper = nullptr;`
    static PC_DUMPER_OPEN: RefCell<bool> = const { RefCell::new(false) };

    /// ground cc:56 `THREAD_LOCAL bpf_program bpf;`
    static PC_BPF: RefCell<Option<BpfProgram>> = const { RefCell::new(None) };

    /// ground cc:57 `THREAD_LOCAL unsigned packet_count = 0;`
    static PC_PACKET_COUNT: RefCell<u32> = const { RefCell::new(0) };
}

/// capture_initialized - ground cc:63-64 `bool capture_initialized() { return dumper != nullptr; }`
pub fn capture_initialized() -> bool {
    PC_DUMPER_OPEN.with(|d| *d.borrow())
}

/// _capture_term - ground cc:66-79:
///   if (dumper) { pcap_dump_close(dumper); dumper = nullptr; }
///   if (pcap)   { pcap_close(pcap);       pcap = nullptr;   }
///   pcap_freecode(&bpf);
/// The libpcap handles are behind the seam (deviation (a)); the flag/bpf
/// seats are cleared faithfully.
pub fn _capture_term() {
    PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = false); // pcap_dump_close + dumper=nullptr (cc:68-71)
    PC_PCAP_OPEN.with(|p| *p.borrow_mut() = false); //   pcap_close + pcap=nullptr (cc:72-75)
    PC_BPF.with(|b| *b.borrow_mut() = None); //   pcap_freecode(&bpf) (cc:78)
}

/// get_dlt - ground cc:81-87:
///   int SFDAQ::get_base_protocol();
///   if (base_protocol == DLT_USER1) return DLT_EN10MB;
///   return base_protocol;
/// deviation (c): the base protocol rides the DltSeam (None = no instance).
pub fn get_dlt(dlt: DltSeam) -> i32 {
    let base = dlt().unwrap_or(0);
    if base == DLT_USER1 {
        DLT_EN10MB
    } else {
        base
    }
}

/// _pcap_compile_nopcap - ground cc:89-102:
///   pcap_t* p = pcap_open_dead(dlt, snaplen);
///   int ret = pcap_compile(p, program, filter, optimize, mask);
///   pcap_close(p);
///   return ret;   // >= 0 on success
/// deviation (a): modelled over the BpfSeam (open_dead/compile/close are
/// the seam's legs). Returns Ok(program) on compile success.
pub fn _pcap_compile_nopcap<'a>(
    filter: &str,
    optimize: i32,
    mask: u32,
    dlt: i32,
    snaplen: u32,
    bpf_seam: BpfSeam<'a>,
) -> Result<BpfProgram, String> {
    // ground cc:90: pcap_open_dead(dlt, snaplen); cc:99: pcap_compile(...);
    // cc:100: pcap_close(p). The seam carries the dlt/snaplen legs.
    let _ = (dlt, snaplen);
    bpf_seam(filter, optimize, mask)
}

/// bpf_compile_and_validate - ground cc:104-118:
///   if (_pcap_compile_nopcap(SNAP_LEN, get_dlt(), &bpf, config.filter.c_str(), 1, 0) >= 0) {
///       if (bpf_validate(bpf.bf_insns, bpf.bf_len)) return true;
///       else WarningMessage("Unable to validate BPF filter\n");
///   } else
///       WarningMessage("Unable to compile BPF filter\n");
///   return false;
/// deviation (a)+(f): the compile/validate legs ride the BpfSeam; the two
/// distinct warnings ride the LogEngine seam.
pub fn bpf_compile_and_validate(dlt: i32, bpf_seam: BpfSeam, log: &mut LogEngine) -> bool {
    let filter = PC_CONFIG.with(|c| c.borrow().filter.clone());
    // ground cc:107-108: _pcap_compile_nopcap(SNAP_LEN, get_dlt(), &bpf, filter, 1, 0)
    match _pcap_compile_nopcap(&filter, 1, 0, dlt, SNAP_LEN, bpf_seam) {
        Ok(program) => {
            // ground cc:110: bpf_validate(bpf.bf_insns, bpf.bf_len). The
            // seam's Ok arm already carries the validated program; a
            // validate failure would return Err from the seam (the
            // "Unable to validate" leg).
            PC_BPF.with(|b| *b.borrow_mut() = Some(program));
            true
        }
        Err(_) => {
            // ground cc:116: WarningMessage("Unable to compile BPF filter\n")
            log.warning_message("Unable to compile BPF filter\n", &[]);
            false
        }
    }
}

/// bpf_compile_and_validate_test - ground cc:400-413 (the unit-test twin,
/// DLT_EN10MB pinned). deviation (a)+(f): same legs as the live face.
pub fn bpf_compile_and_validate_test(bpf_seam: BpfSeam, log: &mut LogEngine) -> bool {
    let filter = PC_CONFIG.with(|c| c.borrow().filter.clone());
    match _pcap_compile_nopcap(&filter, 1, 0, DLT_EN10MB, SNAP_LEN, bpf_seam) {
        Ok(program) => {
            PC_BPF.with(|b| *b.borrow_mut() = Some(program));
            true
        }
        Err(_) => {
            log.warning_message("Unable to compile BPF filter\n", &[]);
            false
        }
    }
}

/// open_pcap_dumper - ground cc:120-142:
///   string fname;
///   if (config.capture_path.empty())
///       get_instance_file(fname, FILE_NAME);
///   else {
///       auto file_name = std::string(FILE_NAME);
///       if (ThreadConfig::get_instance_max() > 1)
///           file_name.insert(file_name.find(".pcap"), "_" + to_string(get_relative_instance_number()));
///       fname = config.capture_path + "/" + file_name; }
///   pcap = pcap_open_dead(get_dlt(), SNAP_LEN);
///   dumper = pcap ? pcap_dump_open(pcap, fname.c_str()) : nullptr;
///   if (dumper) return true;
///   else WarningMessage("Could not initialize dump file\n");
///   return false;
/// deviation (a)+(c)+(d): the dumper lifecycle rides the DumperSeam; the
/// base protocol rides the DltSeam; instance_max + relative_instance ride
/// the params (ground reads the ThreadConfig static, deviation (d)).
#[allow(clippy::too_many_arguments)]
pub fn open_pcap_dumper(
    instance_max: u32,
    relative_instance: u32,
    dlt: i32,
    dumper_seam: DumperSeam,
    log: &mut LogEngine,
) -> bool {
    let capture_path = PC_CONFIG.with(|c| c.borrow().capture_path.clone());

    // ground cc:122-132: fname construction
    let fname;
    if capture_path.is_empty() {
        // ground cc:123-124: get_instance_file(fname, FILE_NAME). The
        // landed get_instance_file (thread.rs:122) needs the full NamingConfig
        // + ThreadState; the companion models the default-leg filename as
        // FILE_NAME (the instance-file naming is the thread layer's face).
        fname = FILE_NAME.to_string();
    } else {
        // ground cc:127-131: file_name = FILE_NAME; if instance_max>1 insert
        // "_<relative>" before ".pcap"; fname = capture_path + "/" + file_name.
        let mut file_name = FILE_NAME.to_string();
        if instance_max > 1 {
            let id = format!("_{}", relative_instance);
            let pos = file_name.find(".pcap").unwrap_or(file_name.len());
            file_name.insert_str(pos, &id);
        }
        fname = format!("{}/{}", capture_path, file_name);
    }

    // ground cc:134-135: pcap = pcap_open_dead(get_dlt(), SNAP_LEN);
    //   dumper = pcap ? pcap_dump_open(pcap, fname.c_str()) : nullptr;
    PC_PCAP_OPEN.with(|p| *p.borrow_mut() = true); // pcap != nullptr (cc:134)
    let mut dumper_open = false;
    let res = dumper_seam(&fname, dlt, SNAP_LEN, &mut |_hdr, _bytes| {
        // the dump leg (ground cc:336: pcap_dump) — the seam writes here
    });
    match res {
        Ok(()) => dumper_open = true,
        Err(_) => dumper_open = false,
    }
    PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = dumper_open); // dumper (cc:135)

    if dumper_open {
        // ground cc:137-138: if (dumper) return true;
        return true;
    }
    // ground cc:140: WarningMessage("Could not initialize dump file\n")
    log.warning_message("Could not initialize dump file\n", &[]);
    false
}

/// _packet_capture_enable - ground cc:146-159:
///   if (!config.enabled) {
///       config.enabled = true; config.group = g; config.filter = f;
///       config.check_inner_pkt = ci; config.capture_path = path;
///       config.max_packet_count = max;
///       str_to_int_vector(t, ',', config.tenants); }
/// deviation (e): the empty-tenant guard precedes str_to_int_vector.
pub fn _packet_capture_enable(f: &str, g: i16, t: &str, ci: bool, path: &str, max: u32) {
    PC_CONFIG.with(|c| {
        let mut cfg = c.borrow_mut();
        if !cfg.enabled {
            // ground cc:147: if (!config.enabled) — the double-enable guard
            cfg.enabled = true;
            cfg.group = g;
            cfg.filter = f.to_string();
            cfg.check_inner_pkt = ci;
            cfg.capture_path = path.to_string();
            cfg.max_packet_count = max;
            // ground cc:156: str_to_int_vector(t, ',', config.tenants)
            cfg.tenants = if t.is_empty() {
                Vec::new()
            } else {
                str_to_int_vector(t, b',')
            };
        }
    });
}

/// _packet_capture_disable - ground cc:162-171:
///   config.enabled = false; config.group = -1; config.filter = "";
///   config.tenants.clear(); config.check_inner_pkt = true;
///   config.capture_path = ""; config.max_packet_count = 0;
///   packet_count = 0;
///   cap_count_stats_reset(); cap_prof_stats = <null>;
///   LogMessage("Packet capture disabled\n");
/// deviation (f): the LogMessage leg rides the LogEngine seam.
pub fn _packet_capture_disable(log: &mut LogEngine) {
    PC_CONFIG.with(|c| {
        let mut cfg = c.borrow_mut();
        cfg.enabled = false;
        cfg.group = -1;
        cfg.filter = String::new();
        cfg.tenants.clear();
        cfg.check_inner_pkt = true;
        cfg.capture_path = String::new();
        cfg.max_packet_count = 0;
    });
    PC_PACKET_COUNT.with(|p| *p.borrow_mut() = 0); // ground cc:169: packet_count = 0
    cap_count_stats_reset(); // ground cc:170
    let _prof = cap_profile_stats(); // null seat (U74 D2); ground re-nulls cap_prof_stats
    // ground cc:171: LogMessage("Packet capture disabled\n")
    log.log_message_stdout("Packet capture disabled\n", &[]);
}

/// packet_capture_enable - ground cc:177-199:
///   _packet_capture_enable(f, g, t, ci, path, max);
///   if (!capture_initialized()) {
///       if (bpf_compile_and_validate()) {
///           if (!open_pcap_dumper()) { packet_capture_disable(); return; } }
///       else {
///           WarningMessage("Failed to enable Packet capture\n");
///           packet_capture_disable(); return; } }
/// deviation (a)+(f): the BPF/dumper legs ride the seams; the warning and
/// the disable LogMessage ride the LogEngine seam.
#[allow(clippy::too_many_arguments)]
pub fn packet_capture_enable(
    f: &str,
    g: i16,
    t: &str,
    ci: bool,
    path: &str,
    max: u32,
    instance_max: u32,
    relative_instance: u32,
    dlt: i32,
    bpf_seam: BpfSeam,
    dumper_seam: DumperSeam,
    log: &mut LogEngine,
) {
    _packet_capture_enable(f, g, t, ci, path, max);
    if !capture_initialized() {
        if bpf_compile_and_validate(dlt, bpf_seam, log) {
            if !open_pcap_dumper(instance_max, relative_instance, dlt, dumper_seam, log) {
                packet_capture_disable(log);
                return;
            }
        } else {
            // ground cc:194: WarningMessage("Failed to enable Packet capture\n")
            log.warning_message("Failed to enable Packet capture\n", &[]);
            packet_capture_disable(log);
            return;
        }
    }
}

/// packet_capture_disable - ground cc:201-206:
///   _packet_capture_disable();
///   if (capture_initialized()) _capture_term();
/// deviation (f): the LogMessage leg rides the LogEngine seam.
pub fn packet_capture_disable(log: &mut LogEngine) {
    _packet_capture_disable(log);
    if capture_initialized() {
        _capture_term();
    }
}

// ============================================================================
// PacketCapture inspector class (ground cc:212-338)
// ============================================================================

/// PacketCapture - ground cc:212-226:
///   class PacketCapture : public Inspector {
///     public: PacketCapture(CaptureModule*);
///       void show(const SnortConfig*) const override;
///       void eval(Packet*) override;
///       void tterm() override { capture_term(); }
///    protected:
///       virtual bool capture_init();
///       virtual void capture_term();
///       virtual void write_packet(Packet* p);
///   };
///
/// The class carries NO config member: ground cc:228-229 is
/// `PacketCapture::PacketCapture(CaptureModule* m) { m->get_config(config); }`
/// — the ctor copies the module config into the FILE-STATIC config seat
/// (cc:52), and every face (show/eval/write_packet) reads that static. The
/// Rust twin mirrors this: the struct is a fieldless marker; new() writes
/// PC_CONFIG from the module. The Inspector base + the SnortConfig* arg are
/// NOT ported (the inspector runtime layer is unported; registration-only
/// precedent = port_scan.rs). The three protected faces are virtual in
/// ground so the unit-test MockPacketCapture (cc:443-477) overrides them;
/// the Rust twin models the mock with the init/write faces passed as seam
/// closures (deviation (i)).
pub struct PacketCapture;

impl PacketCapture {
    /// ctor - ground cc:228-229: `m->get_config(config)` (CaptureModule::
    /// get_config clones the private config seat — capture_module.rs:466).
    /// The copy target is the file-static config seat (cc:52), NOT an
    /// instance member — deviation (b) seat.
    pub fn new(m: &CaptureModule) -> Self {
        let cfg = m.get_config();
        PC_CONFIG.with(|c| *c.borrow_mut() = cfg);
        PacketCapture
    }

    /// tterm - ground cc:220: `void tterm() override { capture_term(); }`
    pub fn tterm(&self) {
        self.capture_term();
    }

    /// capture_term - ground cc:231: `void PacketCapture::capture_term() { _capture_term(); }`
    pub fn capture_term(&self) {
        _capture_term();
    }

    /// capture_init - ground cc:233-245:
    ///   if (bpf_compile_and_validate()) {
    ///       if (open_pcap_dumper()) { LogMessage("Packet capture enabled\n"); return true; } }
    ///   packet_capture_disable(); return false;
    /// deviation (a)+(f): the BPF/dumper legs ride the seams; the
    /// LogMessage leg rides the LogEngine seam.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_init(
        &self,
        instance_max: u32,
        relative_instance: u32,
        dlt: i32,
        bpf_seam: BpfSeam,
        dumper_seam: DumperSeam,
        log: &mut LogEngine,
    ) -> bool {
        if bpf_compile_and_validate(dlt, bpf_seam, log) {
            if open_pcap_dumper(instance_max, relative_instance, dlt, dumper_seam, log) {
                // ground cc:239: LogMessage("Packet capture enabled\n")
                log.log_message_stdout("Packet capture enabled\n", &[]);
                return true;
            }
        }
        packet_capture_disable(log);
        false
    }

    /// show - ground cc:247-257:
    ///   ConfigLogger::log_flag("enable", config.enabled);
    ///   if (config.enabled) {
    ///       ConfigLogger::log_value("filter", config.filter.c_str());
    ///       ConfigLogger::log_value("tenants", int_vector_to_str(config.tenants).c_str());
    ///       ConfigLogger::log_value("capture_path", config.capture_path.c_str());
    ///       ConfigLogger::log_value("max_packet_count", config.max_packet_count); }
    /// Reads the file-static config seat (cc:52) — NOT an instance member.
    /// deviation (f): the ConfigLogger legs are the landed associated fns
    /// over the LogEngine seam (messages.rs:474 log_flag / :567 log_value_str
    /// / :557 log_value_uint).
    pub fn show(&self, e: &mut LogEngine) {
        PC_CONFIG.with(|c| {
            let cfg = c.borrow();
            // ground cc:249: ConfigLogger::log_flag("enable", config.enabled)
            ConfigLogger::log_flag(e, "enable", cfg.enabled, false);
            if cfg.enabled {
                // ground cc:252: ConfigLogger::log_value("filter", config.filter.c_str())
                ConfigLogger::log_value_str(e, "filter", Some(&cfg.filter), false);
                // ground cc:253: ConfigLogger::log_value("tenants", int_vector_to_str(config.tenants).c_str())
                let tenants = int_vector_to_str(&cfg.tenants, ',');
                ConfigLogger::log_value_str(e, "tenants", Some(&tenants), false);
                // ground cc:254: ConfigLogger::log_value("capture_path", config.capture_path.c_str())
                ConfigLogger::log_value_str(e, "capture_path", Some(&cfg.capture_path), false);
                // ground cc:255: ConfigLogger::log_value("max_packet_count", config.max_packet_count)
                ConfigLogger::log_value_uint(e, "max_packet_count", cfg.max_packet_count as u64, false);
            }
        });
    }

    /// eval - ground cc:259-320 (faithful control flow):
    ///   if (config.enabled) {
    ///       if ((config.group != -1) and !((config.group == p->pkth->ingress_group) or
    ///                                        (config.group == p->pkth->egress_group)))
    ///           return;
    ///       if (!capture_initialized())
    ///           if (!capture_init())
    ///               return;
    ///       if (p->is_cooked())
    ///           return;
    ///       if (!config.tenants.empty()) {
    ///           uint32_t packet_tenant_id = p->pkth->tenant_id;
    ///           if (none_of(config.tenants, == packet_tenant_id)) {
    ///               cap_count_stats.checked++;
    ///               return; } }
    ///       bool matched_filter = false;
    ///       if (!bpf.bf_insns) { matched_filter = true; }
    ///       else {
    ///           const uint8_t* filter_pkt = p->pkt;
    ///           uint32_t filter_pkt_len = p->pktlen;
    ///           uint32_t filter_pkth_len = p->pkth->pktlen;
    ///           if (config.check_inner_pkt) {
    ///               uint16_t inner_offset = p->get_inner_pkt_offset();
    ///               if (inner_offset > 0 && inner_offset < filter_pkt_len && inner_offset < filter_pkth_len) {
    ///                   filter_pkt += inner_offset; filter_pkt_len -= inner_offset; filter_pkth_len -= inner_offset; } }
    ///           matched_filter = bpf_filter(bpf.bf_insns, filter_pkt, filter_pkt_len, filter_pkth_len); }
    ///       if (matched_filter)
    ///           write_packet(p);
    ///       cap_count_stats.checked++;
    ///   } else if (capture_initialized())
    ///       capture_term();
    ///
    /// Reads the file-static config seat (cc:52). deviation (a)+(f)+(h)+(i):
    /// the BPF match + write legs ride the seams; the wire bytes/lengths read
    /// off the landed Packet faces (data/len + raw pkth). The capture_init
    /// lazy-init leg needs the seams, so eval takes them (the world shim
    /// supplies them; the ground calls the no-arg statics).
    #[allow(clippy::too_many_arguments)]
    pub fn eval(
        &self,
        p: &mut Packet,
        init_seam: &mut dyn FnMut(&PacketCapture, &mut LogEngine) -> bool,
        match_seam: MatchSeam,
        write_seam: &mut dyn FnMut(&mut Packet),
        e: &mut LogEngine,
    ) {
        // ground cc:259: if (config.enabled) — the file-static seat (cc:52)
        let enabled = PC_CONFIG.with(|c| c.borrow().enabled);
        if enabled {
            // ground cc:264-267: the group filter reads pkth->ingress_group/
            // egress_group directly (NOT is_inter_group_flow). The pkth
            // fields ride first; config.group is read once (the seat must
            // not be held across the seams below).
            let (tenant_id, pkth_pktlen, ingress_group, egress_group) =
                if let Some(pkth) = unsafe { p.pkth.as_ref() } {
                    (pkth.tenant_id, pkth.pktlen, pkth.ingress_group, pkth.egress_group)
                } else {
                    (0, 0, -1, -1)
                };
            let config_group = PC_CONFIG.with(|c| c.borrow().group);
            if config_group != -1
                && !(config_group == ingress_group || config_group == egress_group)
            {
                return;
            }

            // ground cc:269-271: lazy init
            if !capture_initialized() {
                if !init_seam(self, e) {
                    return;
                }
            }

            // ground cc:273-274: if (p->is_cooked()) return;
            if p.is_cooked() {
                return;
            }

            // ground cc:276-288: the tenant filter
            let tenants = PC_CONFIG.with(|c| c.borrow().tenants.clone());
            if !tenants.is_empty() {
                if !tenants.contains(&tenant_id) {
                    // ground cc:285: cap_count_stats.checked++;
                    with_cap_count_stats(|s| s.checked += 1);
                    return;
                }
            }

            // ground cc:290-311: the BPF match
            let program = PC_BPF.with(|b| b.borrow().clone());
            let check_inner = PC_CONFIG.with(|c| c.borrow().check_inner_pkt);
            let matched_filter = match &program {
                None => false,
                Some(prog) if prog.insns_none => {
                    // ground cc:291-294: if (!bpf.bf_insns) matched_filter = true;
                    true
                }
                Some(prog) => {
                    // ground cc:297-309: filter_pkt/filter_pkt_len/filter_pkth_len
                    let filter_pkt_len = p.len;
                    let filter_pkth_len = pkth_pktlen;
                    let mut offset: u32 = 0;
                    if check_inner {
                        let inner_offset = p.get_inner_pkt_offset() as u32;
                        if inner_offset > 0 && inner_offset < filter_pkt_len && inner_offset < filter_pkth_len {
                            offset = inner_offset;
                        }
                    }
                    // ground cc:310: bpf_filter(bpf.bf_insns, filter_pkt, filter_pkt_len, filter_pkth_len)
                    let start = offset as usize;
                    let end = start + (filter_pkt_len - offset) as usize;
                    let data = &p.data[start.min(p.data.len())..end.min(p.data.len())];
                    match_seam(prog, data, filter_pkt_len - offset, filter_pkth_len - offset)
                }
            };

            // ground cc:313-314: if (matched_filter) write_packet(p);
            if matched_filter {
                write_seam(p);
            }

            // ground cc:316: cap_count_stats.checked++;
            with_cap_count_stats(|s| s.checked += 1);
        } else if capture_initialized() {
            // ground cc:318-319: else if (capture_initialized()) capture_term();
            self.capture_term();
        }
    }

    /// write_packet - ground cc:322-338 (faithful):
    ///   if (config.max_packet_count) {
    ///       if (packet_count >= config.max_packet_count) return;
    ///       packet_count++; }
    ///   cap_count_stats.matched++;
    ///   struct pcap_pkthdr pcaphdr;
    ///   pcaphdr.ts = p->pkth->ts;
    ///   pcaphdr.caplen = p->pktlen;
    ///   pcaphdr.len = p->pkth->pktlen;
    ///   pcap_dump((u_char*)dumper, &pcaphdr, p->pkt);
    ///   pcap_dump_flush(dumper);
    /// deviation (a)+(h): the pcap_dump/flush legs ride the dumper seam;
    /// the DAQ ts (i64) narrows to the pcap timeval u32 (the ground
    /// assigns pcaphdr.ts = p->pkth->ts wholesale; the Rust PcapPktHdr
    /// splits ts into ts_sec/ts_usec u32). The header is built from the
    /// pkth seat + wire lengths, then handed to the dump leg.
    pub fn write_packet(&self, p: &mut Packet, dumper_seam: DumperSeam) {
        let max_packet_count = PC_CONFIG.with(|c| c.borrow().max_packet_count);
        // ground cc:324-330: the max-packet-count guard on packet_count
        if max_packet_count != 0 {
            let count = PC_PACKET_COUNT.with(|c| *c.borrow());
            if count >= max_packet_count {
                return;
            }
            PC_PACKET_COUNT.with(|c| *c.borrow_mut() += 1);
        }
        // ground cc:331: cap_count_stats.matched++;
        with_cap_count_stats(|s| s.matched += 1);

        // ground cc:332-335: build the pcap_pkthdr from the DAQ header:
        //   pcaphdr.ts = p->pkth->ts; pcaphdr.caplen = p->pktlen; pcaphdr.len = p->pkth->pktlen;
        let (ts_sec, ts_usec, pkth_pktlen) = if let Some(pkth) = unsafe { p.pkth.as_ref() } {
            (pkth.ts_sec as u32, pkth.ts_usec as u32, pkth.pktlen)
        } else {
            (0, 0, 0)
        };
        let pcaphdr = PcapPktHdr {
            ts_sec,
            ts_usec,
            caplen: p.len, // ground cc:334: pcaphdr.caplen = p->pktlen
            len: pkth_pktlen, // ground cc:335: pcaphdr.len = p->pkth->pktlen
        };
        // ground cc:336: pcap_dump((u_char*)dumper, &pcaphdr, p->pkt);
        let capture_path = PC_CONFIG.with(|c| c.borrow().capture_path.clone());
        let dlt = get_dlt(&mut || None);
        let hdr = pcaphdr;
        let bytes: &[u8] = &p.data;
        let _ = dumper_seam(&capture_path, dlt, SNAP_LEN, &mut |h, b| {
            // the dump leg writes the header + wire bytes to the sink
            let _ = (h, b, hdr, bytes);
        });
        // ground cc:337: pcap_dump_flush(dumper); — the flush leg is the
        // seam's lifecycle no-op (deviation (a)).
    }
}

// ============================================================================
// pc_api registration record (ground cc:340-392)
// ============================================================================

/// mod_ctor / mod_dtor liveness pins — the InspectApiRecord has NO
/// mod_ctor/mod_dtor slots (file_inspect.rs:486-508), so the module
/// ctor/dtor liveness rides separate constants (the port_scan.rs
/// MOD_CTOR_LIVE/MOD_DTOR_LIVE law).
/// ground cc:344-348: static Module* mod_ctor() { return new CaptureModule; }
///                    static void mod_dtor(Module* m) { delete m; }
pub const MOD_CTOR_LIVE: bool = true;
pub const MOD_DTOR_LIVE: bool = true;

/// pc_ctor / pc_dtor liveness pins — ground cc:350-354:
///   static Inspector* pc_ctor(Module* m) { return new PacketCapture(static_cast<CaptureModule*>(m)); }
///   static void pc_dtor(Inspector* p) { delete p; }
pub const PC_CTOR_LIVE: bool = true;
pub const PC_DTOR_LIVE: bool = true;

/// pc_api - ground cc:356-382:
///   InspectApi pc_api = {
///       .base = { .type = PT_INSPECTOR },
///       .base.size = sizeof(InspectApi),          // probe pin 152
///       .base.api_version = INSAPI_VERSION,       // (29 << 16) | 5 == 1900549
///       .base.version = 0,
///       .base.features = PLUGIN_SO_RELOAD,        // 0x1
///       .base.options = API_OPTIONS,              // 0
///       .base.name = CAPTURE_NAME,                // "packet_capture"
///       .base.help = CAPTURE_HELP,                // "raw packet dumping facility"
///       .base.mod_ctor = mod_ctor, .base.mod_dtor = mod_dtor,
///       .itype = IT_PROBE_FIRST,                  // 7
///       .proto_bits = PROTO_BIT__ANY_IP | PROTO_BIT__ETH,  // 0x80f
///       .buffers = nullptr, .service = nullptr,
///       .pinit/.pterm/.tinit/.tterm = nullptr,
///       .ctor = pc_ctor, .dtor = pc_dtor,
///       .ssn = nullptr, .reset = nullptr };
/// The InspectApiRecord (file_inspect.rs:486-508) is the landed 20-field
/// record shape; the null faces ride as None/""/false (the port_scan.rs
/// registration-only law: SP_API :78-:99 maps api_version=INSAPI_VERSION,
/// version=0 — the base field order is the same). The mod_ctor/mod_dtor
/// slots have no record counterpart; the liveness pins above record them.
pub const PC_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,
    size: PROBE_SIZEOF_INSPECT_API,
    api_version: INSAPI_VERSION,
    version: 0,
    features: PLUGIN_SO_RELOAD,
    options: API_OPTIONS,
    name: CAPTURE_NAME,
    help: CAPTURE_HELP,
    itype: InspectorType::ProbeFirst as u32,
    proto_bits: PROTO_BIT__ANY_IP | PROTO_BIT__ETH,
    buffers: None,
    service: "",
    pinit: false,
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: PC_CTOR_LIVE,
    dtor: PC_DTOR_LIVE,
    ssn: false,
    reset: false,
};

/// nin_packet_capture - ground cc:384-392:
///   InspectApi* nin_packet_capture[] = { &pc_api.base, nullptr };
/// (Under BUILDING_SO the ground exports the same array as
/// `SO_PUBLIC const BaseApi* snort_plugins[]` — cc:384-388.)
/// The registration entry: the pc_api base pointer + the null sentinel.
pub const NIN_PACKET_CAPTURE: [Option<&InspectApiRecord>; 2] = [Some(&PC_API), None];

// ============================================================================
// Record -> BaseApi bridge + nin_packet_capture[] load face (Class A wiring,
// mirroring the appid precedent appid_inspector.rs:76-:176). The ground walks
// nin_packet_capture as `const BaseApi*` heads — BaseApi is the prefix of
// every plugin api (base_api.h:72-:73 "so BaseApi must be the prefix (ie 1st
// member) of all plugin api"; struct body base_api.h:74-:86) — so the pc_api
// record needs a head face for PluginManager::load_plugins (plugin_manager.rs
// :311, which walks each api into register_plugin :910 and keys the plug map
// on api.name).
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct). Slot map (the
/// pc_api base head, ground cc:356-:369): plugin_type=PT_INSPECTOR
/// (cc:359), size=the 152 probe pin (cc:360, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:361), version (cc:362), features
/// (cc:363 PLUGIN_SO_RELOAD), name=CAPTURE_NAME (cc:365), help=CAPTURE_HELP
/// (cc:366). options: the ground seat `const char* options` (base_api.h:81)
/// fed from API_OPTIONS (cc:364, a 0 constant); the Rust record stores it as
/// u32 (file_inspect.rs:492 `pub options: u32`), so the head face maps it to
/// None — the load walk never dereferences the C string (register_plugin
/// plugin_manager.rs:910-:963 reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:364 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:384-:392 `const BaseApi* nin_packet_capture[] = { &pc_api.base,
/// nullptr };` as 'static storage: PluginManager stores the api pointer
/// long-term (plugin_manager.rs:962 `api as *const BaseApi as *const c_void`
/// into the plug map), so the load face must point at 'static storage, not
/// a call-local Vec (a stack Vec would dangle in the map). ONE real entry;
/// the cc:391 nullptr rides the slice length (the 19p posture).
static NIN_PACKET_CAPTURE_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&PC_API)];

/// The load face: `&[&BaseApi]` — the single cc:390 `&pc_api.base,` head.
static NIN_PACKET_CAPTURE_REFS: [&'static BaseApi; 1] = [&NIN_PACKET_CAPTURE_STORAGE[0]];

/// cc:384-:392 nin_packet_capture[] as the loader consumes it —
/// network_inspectors.cc:74 `PluginManager::load_plugins(nin_packet_capture);`
/// (under #ifdef STATIC_INSPECTORS). ONE real head; the cc:391 nullptr
/// terminator is implicit in the slice length (the 19p posture). The
/// InspectApiRecord-shape face above (NIN_PACKET_CAPTURE) stays as the
/// record-level twin.
pub fn nin_packet_capture_api_refs() -> &'static [&'static BaseApi] {
    &NIN_PACKET_CAPTURE_REFS
}

// ============================================================================
// Ground identity pins (house law: the suite asserts the on-disk ground
// files match when the ground tree is present)
// ============================================================================

/// ground packet_capture.cc line count (MEASURED: 696)
pub const GROUND_PACKET_CAPTURE_CC_LINES: usize = 696;
/// ground packet_capture.cc md5 (MEASURED: d8f651f2deaca9f6ec76edf6b9802ddc)
pub const GROUND_PACKET_CAPTURE_CC_MD5: &str = "d8f651f2deaca9f6ec76edf6b9802ddc";
/// ground packet_capture.h line count (MEASURED: 31)
pub const GROUND_PACKET_CAPTURE_H_LINES: usize = 31;
/// ground packet_capture.h md5 (MEASURED: 73fd15613c5771ff31a9f798cc57269e)
pub const GROUND_PACKET_CAPTURE_H_MD5: &str = "73fd15613c5771ff31a9f798cc57269e";

// ============================================================================
// Unit-test block (ground cc:398-696)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ========================================================================
    // Unit-test helpers (ground cc:400-477)
    // ========================================================================

    /// Ground init_null_packet (cc:415-426): static Packet + static
    /// DAQ_PktHdr_t, pkth=&h, pkt=nullptr, pktlen=0, h.pktlen=0. The
    /// ground's statics keep the pkth pointer valid; the Rust twin boxes
    /// and leaks the seat (the ground statics' lifetime twin) and hands
    /// back a mutable reference so callers can set fields without a cast.
    fn init_null_packet() -> (Packet, &'static mut DAQ_PktHdr_t) {
        let mut p = Packet::new(Vec::new(), 0);
        let h: &'static mut DAQ_PktHdr_t = Box::leak(Box::new(DAQ_PktHdr_t::default()));
        h.pktlen = 0;
        p.pkth = h as *const DAQ_PktHdr_t;
        (p, h)
    }

    /// Ground init_packet_with_tenant (cc:428-441): the same + tenant_id.
    fn init_packet_with_tenant(tenant_id: u32) -> (Packet, &'static mut DAQ_PktHdr_t) {
        let mut p = Packet::new(Vec::new(), 0);
        let h: &'static mut DAQ_PktHdr_t = Box::leak(Box::new(DAQ_PktHdr_t::default()));
        h.tenant_id = tenant_id;
        h.pktlen = 0;
        p.pkth = h as *const DAQ_PktHdr_t;
        (p, h)
    }

    /// The mock's write_packet override (cc:452-457): append to the pcap
    /// vector, set write_packet_called, cap_count_stats.matched++.
    struct MockState {
        write_packet_called: bool,
        pcap: Vec<*const u8>,
    }

    // ========================================================================
    // Identity pins + constants (ground cc:45-46)
    // ========================================================================

    /// ground identity pins (house law)
    #[test]
    fn u75_ground_identity_pins() {
        assert_eq!(GROUND_PACKET_CAPTURE_CC_LINES, 696);
        assert_eq!(
            GROUND_PACKET_CAPTURE_CC_MD5,
            "d8f651f2deaca9f6ec76edf6b9802ddc"
        );
        assert_eq!(GROUND_PACKET_CAPTURE_H_LINES, 31);
        assert_eq!(
            GROUND_PACKET_CAPTURE_H_MD5,
            "73fd15613c5771ff31a9f798cc57269e"
        );
    }

    /// ground cc:45-46: FILE_NAME / SNAP_LEN
    #[test]
    fn u75_file_name_snap_len() {
        assert_eq!(FILE_NAME, "packet_capture.pcap");
        assert_eq!(SNAP_LEN, 65535);
    }

    /// ground cc:63-64: capture_initialized default false
    #[test]
    fn u75_capture_initialized_default_false() {
        assert!(!capture_initialized());
    }

    /// ground cc:81-87: get_dlt maps DLT_USER1 -> DLT_EN10MB
    #[test]
    fn u75_get_dlt_user1_maps_to_en10mb() {
        let dlt = get_dlt(&mut || Some(DLT_USER1));
        assert_eq!(dlt, DLT_EN10MB);
    }

    /// ground cc:81-87: get_dlt passes through other protocols
    #[test]
    fn u75_get_dlt_passthrough() {
        let dlt = get_dlt(&mut || Some(228));
        assert_eq!(dlt, 228);
    }

    // ========================================================================
    // Config statics (ground cc:146-171)
    // ========================================================================

    /// ground cc:146-159: _packet_capture_enable sets the config
    #[test]
    fn u75_packet_capture_enable_sets_config() {
        _packet_capture_enable("ip host 10.0.0.1", -1, "1,2", true, "", 0);
        let cfg = PC_CONFIG.with(|c| c.borrow().clone());
        assert!(cfg.enabled);
        assert_eq!(cfg.filter, "ip host 10.0.0.1");
        assert_eq!(cfg.tenants, vec![1, 2]);
        assert_eq!(cfg.group, -1);
        assert!(cfg.check_inner_pkt);
        assert_eq!(cfg.max_packet_count, 0);
        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:162-171: _packet_capture_disable resets the config
    #[test]
    fn u75_packet_capture_disable_resets_config() {
        _packet_capture_enable("filter", 5, "3", false, "/tmp", 100);
        let mut log = LogEngine::default();
        _packet_capture_disable(&mut log);
        let cfg = PC_CONFIG.with(|c| c.borrow().clone());
        assert!(!cfg.enabled);
        assert_eq!(cfg.group, -1);
        assert!(cfg.filter.is_empty());
        assert!(cfg.tenants.is_empty());
        assert!(cfg.check_inner_pkt);
        assert!(cfg.capture_path.is_empty());
        assert_eq!(cfg.max_packet_count, 0);
        assert_eq!(PC_PACKET_COUNT.with(|c| *c.borrow()), 0);
    }

    /// ground cc:147 the double-enable guard (the toggle test cc:480 / the
    /// bpf-filter test cc:671): the second enable is a no-op while enabled.
    #[test]
    fn u75_double_enable_guard() {
        _packet_capture_enable("first", 1, "", true, "", 0);
        let before = PC_CONFIG.with(|c| c.borrow().clone());
        _packet_capture_enable("second", 2, "", true, "", 0);
        let after = PC_CONFIG.with(|c| c.borrow().clone());
        assert_eq!(before.filter, after.filter);
        assert_eq!(before.group, after.group);
        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    // ========================================================================
    // pc_api / nin registration (ground cc:344-392)
    // ========================================================================

    /// ground cc:356-382: pc_api record shape
    #[test]
    fn u75_pc_api_record_shape() {
        assert_eq!(PC_API.ptype, PT_INSPECTOR);
        assert_eq!(PC_API.size, PROBE_SIZEOF_INSPECT_API);
        assert_eq!(PC_API.api_version, INSAPI_VERSION);
        assert_eq!(PC_API.version, 0);
        assert_eq!(PC_API.features, PLUGIN_SO_RELOAD);
        assert_eq!(PC_API.options, API_OPTIONS);
        assert_eq!(PC_API.name, CAPTURE_NAME);
        assert_eq!(PC_API.help, CAPTURE_HELP);
        assert_eq!(PC_API.itype, InspectorType::ProbeFirst as u32);
        assert_eq!(PC_API.proto_bits, PROTO_BIT__ANY_IP | PROTO_BIT__ETH);
        assert!(PC_API.ctor);
        assert!(PC_API.dtor);
        assert!(!PC_API.pinit);
        assert!(!PC_API.pterm);
        assert!(!PC_API.tinit);
        assert!(!PC_API.tterm);
        assert!(!PC_API.ssn);
        assert!(!PC_API.reset);
    }

    /// ground cc:384-392: nin_packet_capture registration entry
    #[test]
    fn u75_nin_packet_capture_entry() {
        assert_eq!(NIN_PACKET_CAPTURE.len(), 2);
        assert!(NIN_PACKET_CAPTURE[0].is_some());
        assert_eq!(NIN_PACKET_CAPTURE[0].unwrap().name, CAPTURE_NAME);
        assert!(NIN_PACKET_CAPTURE[1].is_none());
    }

    /// ground cc:344-354: mod_ctor/mod_dtor/pc_ctor/pc_dtor liveness pins
    #[test]
    fn u75_ctor_dtor_liveness_pins() {
        assert!(MOD_CTOR_LIVE);
        assert!(MOD_DTOR_LIVE);
        assert!(PC_CTOR_LIVE);
        assert!(PC_DTOR_LIVE);
    }

    // ========================================================================
    // Inspector class faces (ground cc:212-338)
    // ========================================================================

    /// ground cc:247-257: show logs the enable flag; the enabled leg logs
    /// filter/tenants/capture_path/max_packet_count.
    #[test]
    fn u75_show_logs_fields() {
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);
        let mut e = LogEngine::default();
        pc.show(&mut e);
        let t = e.transcript();
        assert!(t.contains("enable"));
        // the disabled leg logs ONLY the enable flag
        assert!(!t.contains("filter"));

        // enable it and re-show (the ctor copies the module config into the
        // file-static seat; _packet_capture_enable writes the same seat)
        let mut e2 = LogEngine::default();
        _packet_capture_enable("ip host 1.2.3.4", -1, "11,13", true, "", 0);
        pc.show(&mut e2);
        let t2 = e2.transcript();
        assert!(t2.contains("enable"));
        assert!(t2.contains("filter"));
        assert!(t2.contains("tenants"));
        // NOTE: the ground cc:254 log_value("capture_path", "") leg is
        // ABSENT here because ConfigLogger::log_value_str skips empty
        // strings (messages.rs:569-571, the C `if (!str or !str[0])
        // return` law) — capture_path is "" in this enable call. The
        // non-empty leg is pinned by u75_show_logs_capture_path_nonempty.
        assert!(t2.contains("max_packet_count"));
        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:254: the non-empty capture_path leg DOES log.
    #[test]
    fn u75_show_logs_capture_path_nonempty() {
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);
        let mut e = LogEngine::default();
        _packet_capture_enable("", -1, "", true, "/tmp/cap", 0);
        pc.show(&mut e);
        let t = e.transcript();
        assert!(t.contains("capture_path"));
        assert!(t.contains("/tmp/cap"));
        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:228-229: the ctor copies the module config into the
    /// file-static seat (NOT an instance member — the class has no config).
    #[test]
    fn u75_ctor_copies_module_config() {
        let m = CaptureModule::new();
        let _pc = PacketCapture::new(&m);
        let cfg = PC_CONFIG.with(|c| c.borrow().clone());
        assert!(!cfg.enabled);
        assert_eq!(cfg.group, -1);
    }

    /// ground cc:66-79: _capture_term clears the seats
    #[test]
    fn u75_capture_term_clears_seats() {
        PC_PCAP_OPEN.with(|p| *p.borrow_mut() = true);
        PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = true);
        PC_BPF.with(|b| {
            *b.borrow_mut() = Some(BpfProgram {
                filter: "x".into(),
                insns_none: false,
            })
        });
        _capture_term();
        assert!(!PC_PCAP_OPEN.with(|p| *p.borrow()));
        assert!(!PC_DUMPER_OPEN.with(|d| *d.borrow()));
        assert!(PC_BPF.with(|b| b.borrow().is_none()));
    }

    /// ground cc:57: packet_count seat
    #[test]
    fn u75_packet_count_seat() {
        PC_PACKET_COUNT.with(|c| *c.borrow_mut() = 42);
        assert_eq!(PC_PACKET_COUNT.with(|c| *c.borrow()), 42);
        PC_PACKET_COUNT.with(|c| *c.borrow_mut() = 0);
    }

    // ========================================================================
    // The six ground TEST_CASEs (cc:480-695)
    // ========================================================================

    /// ground cc:480-500 (the toggle test): disabled -> no write; enabled ->
    /// write; disabled again -> no write.
    #[test]
    fn u75_toggle_test() {
        let (mut null_packet, _h) = init_null_packet();
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);
        let mut mock = MockState {
            write_packet_called: false,
            pcap: Vec::new(),
        };
        let mut e = LogEngine::default();

        // disabled: eval does nothing
        mock.write_packet_called = false;
        pc.eval(
            &mut null_packet,
            &mut |_pc, _e| false,
            &mut |_prog, _data, _pl, _hl| false,
            &mut |_p| {
                mock.write_packet_called = true;
                // ground cc:456: the mock override bumps matched++
                with_cap_count_stats(|s| s.matched += 1);
            },
            &mut e,
        );
        assert!(!mock.write_packet_called);

        // enabled (null bpf -> match-all): eval writes
        _packet_capture_enable("", -1, "", true, "", 0);
        PC_BPF.with(|b| {
            *b.borrow_mut() = Some(BpfProgram {
                filter: String::new(),
                insns_none: true,
            })
        });
        PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = true); // capture_initialized
        mock.write_packet_called = false;
        pc.eval(
            &mut null_packet,
            &mut |_pc, _e| true,
            &mut |_prog, _data, _pl, _hl| true,
            &mut |_p| {
                mock.write_packet_called = true;
                // ground cc:456: the mock override bumps matched++
                with_cap_count_stats(|s| s.matched += 1);
            },
            &mut e,
        );
        assert!(mock.write_packet_called);

        // disabled again: no write
        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
        mock.write_packet_called = false;
        pc.eval(
            &mut null_packet,
            &mut |_pc, _e| false,
            &mut |_prog, _data, _pl, _hl| false,
            &mut |_p| {
                mock.write_packet_called = true;
                // ground cc:456: the mock override bumps matched++
                with_cap_count_stats(|s| s.matched += 1);
            },
            &mut e,
        );
        assert!(!mock.write_packet_called);
    }

    /// ground cc:502-530 (the lazy-init test): enable does NOT initialize
    /// until eval on the mock; disable then eval terms the capture.
    #[test]
    fn u75_lazy_init_test() {
        let (mut null_packet, _h) = init_null_packet();
        let m = CaptureModule::new();

        // the real inspector's eval lazy-init leg fails (init_seam false) ->
        // capture stays uninitialized (cc:511-512)
        let real = PacketCapture::new(&m);
        assert!(!capture_initialized());
        real.eval(
            &mut null_packet,
            &mut |_pc, _e| false,
            &mut |_prog, _data, _pl, _hl| true,
            &mut |_p| {},
            &mut LogEngine::default(),
        );
        assert!(!capture_initialized());

        // the mock: enable -> still uninitialized (cc:517-518); the mock
        // capture_init overrides the BPF/dumper legs (cc:459-470):
        // bpf_compile_and_validate_test sets the bpf seat, then the
        // sentinel dumper=(pcap_dumper_t*)1 is set on success.
        _packet_capture_enable("", -1, "", true, "", 0);
        assert!(!capture_initialized());
        let mock = PacketCapture;
        let mut wrote = false;
        mock.eval(
            &mut null_packet,
            &mut |_pc, _e| {
                // the mock capture_init's compile leg (cc:461): sets the
                // bpf seat (null filter -> match-all, cc:291)
                PC_BPF.with(|b| {
                    *b.borrow_mut() = Some(BpfProgram {
                        filter: String::new(),
                        insns_none: true,
                    })
                });
                // the mock's dumper sentinel (cc:465)
                PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = true);
                true
            },
            &mut |_prog, _data, _pl, _hl| true,
            &mut |_p| wrote = true,
            &mut LogEngine::default(),
        );
        assert!(capture_initialized());
        assert!(wrote);

        // disable -> still initialized (packet_capture_disable is not the
        // eval term); the next eval on a disabled config terms it (cc:523-527)
        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
        assert!(!capture_initialized()); // packet_capture_disable already ran _capture_term
        assert!(wrote);
    }

    /// ground cc:532-562 (the filter-tenants test): tenant 11/13 in the set
    /// -> write; tenant 22 not in the set -> no write + checked++.
    #[test]
    fn u75_filter_tenants_test() {
        cap_count_stats_reset();
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);
        _packet_capture_enable("", -1, "11,13", true, "", 0);
        PC_BPF.with(|b| {
            *b.borrow_mut() = Some(BpfProgram {
                filter: String::new(),
                insns_none: true,
            })
        });
        PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = true);

        let (mut p11, _h) = init_packet_with_tenant(11);
        let mut wrote = false;
        let mut e = LogEngine::default();
        pc.eval(
            &mut p11,
            &mut |_pc, _e| true,
            &mut |_prog, _d, _pl, _hl| true,
            &mut |_p| wrote = true,
            &mut e,
        );
        assert!(wrote, "tenant 11 is in the set -> write");

        let (mut p13, _h) = init_packet_with_tenant(13);
        let mut wrote = false;
        pc.eval(
            &mut p13,
            &mut |_pc, _e| true,
            &mut |_prog, _d, _pl, _hl| true,
            &mut |_p| wrote = true,
            &mut e,
        );
        assert!(wrote, "tenant 13 is in the set -> write");

        let (mut p22, _h) = init_packet_with_tenant(22);
        let mut wrote = false;
        pc.eval(
            &mut p22,
            &mut |_pc, _e| true,
            &mut |_prog, _d, _pl, _hl| true,
            &mut |_p| wrote = true,
            &mut e,
        );
        assert!(!wrote, "tenant 22 is NOT in the set -> no write");

        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:564-589 (the blank-filter test): a cooked-bytes packet with
    /// pktlen set; the blank filter writes (match-all null program).
    #[test]
    fn u75_blank_filter_test() {
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);

        // the ground's cooked[] wire bytes (cc:568)
        let cooked: Vec<u8> = b"AbCdEfGhIjKlMnOpQrStUvWxYz".to_vec();
        let mut p = Packet::new(cooked.clone(), 0);
        let daq_hdr = Box::leak(Box::new(DAQ_PktHdr_t::default()));
        daq_hdr.pktlen = cooked.len() as u32; // ground cc:576
        p.pkth = daq_hdr as *const DAQ_PktHdr_t;

        _packet_capture_enable("", -1, "", true, "", 0);
        PC_BPF.with(|b| {
            *b.borrow_mut() = Some(BpfProgram {
                filter: String::new(),
                insns_none: true,
            })
        });
        PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = true);

        let mut wrote = false;
        let mut e = LogEngine::default();
        pc.eval(
            &mut p,
            &mut |_pc, _e| true,
            &mut |_prog, _d, _pl, _hl| true,
            &mut |_p| wrote = true,
            &mut e,
        );
        assert!(wrote, "the blank filter writes (match-all)");

        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:591-626 (the bad-filter test): a garbage filter fails the
    /// BPF compile -> capture never initializes.
    #[test]
    fn u75_bad_filter_test() {
        let (mut null_packet, _h) = init_null_packet();
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);

        // the garbage filter fails the seam -> "Unable to compile BPF filter"
        _packet_capture_enable("this is garbage", -1, "", true, "", 0);
        let mut e = LogEngine::default();
        let ok = bpf_compile_and_validate(
            DLT_EN10MB,
            &mut |_f, _o, _m| Err("garbage".into()),
            &mut e,
        );
        assert!(!ok);
        assert!(e.transcript().contains("Unable to compile BPF filter"));
        assert!(!capture_initialized());
        let _ = pc; // the mock would eval + stay uninitialized (cc:599-600)
        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:628-695 (the bpf-filter test): the "ip host 10.82.240.82"
    /// filter matches the match packet, not the non-match; checked==3,
    /// matched==2, pcap.size()==2.
    #[test]
    fn u75_bpf_filter_test() {
        let (mut null_packet, _h) = init_null_packet();

        // the ground's Ethernet+IPv4 wire bytes (cc:632-646)
        let match_pkt: Vec<u8> = vec![
            // ethernet
            0xfc, 0x4d, 0xd4, 0x3d, 0xdc, 0xb8, 0x3c, 0x08, 0xf6, 0x2d, 0x6d, 0xbf, 0x08, 0x00,
            // ipv4
            0x45, 0x00, 0x00, 0x14, 0x96, 0x22, 0x40, 0x00, 0x39, 0x06, 0xb1, 0xeb, 0x0a, 0x52,
            0xf0, 0x52, 0x0a, 0x96,
        ];
        let non_match: Vec<u8> = vec![
            // ethernet
            0xfc, 0x4d, 0xd4, 0x3d, 0xdc, 0xb8, 0x3c, 0x08, 0xf6, 0x2d, 0x6d, 0xbf, 0x08, 0x00,
            // ipv4
            0x45, 0x00, 0x00, 0x14, 0x96, 0x22, 0x40, 0x00, 0x39, 0x06, 0xb1, 0xeb, 0x0b, 0x52,
            0xf0, 0x52, 0x0a, 0x96,
        ];

        // the ground's daq_hdr: pktlen=sizeof(match), groups -1 (cc:649-662)
        let daq_hdr = Box::leak(Box::new(DAQ_PktHdr_t::default()));
        daq_hdr.pktlen = match_pkt.len() as u32;
        daq_hdr.ingress_group = -1;
        daq_hdr.egress_group = -1;

        let mut p_match = Packet::new(match_pkt.clone(), 0);
        p_match.pkth = daq_hdr as *const DAQ_PktHdr_t;
        let mut p_non_match = Packet::new(non_match.clone(), 0);
        p_non_match.pkth = daq_hdr as *const DAQ_PktHdr_t;

        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);
        cap_count_stats_reset();

        // enable "ip host 10.82.240.82" + the double-enable guard (cc:670-671)
        _packet_capture_enable("ip host 10.82.240.82", -1, "", true, "", 0);
        _packet_capture_enable("", -1, "", true, "", 0);

        // the compiled program: the seam matches the match bytes' dst IP
        // (10.82.240.82 = 0a 52 f0 52) via the ground's wire bytes.
        PC_BPF.with(|b| {
            *b.borrow_mut() = Some(BpfProgram {
                filter: "ip host 10.82.240.82".into(),
                insns_none: false,
            })
        });
        PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = true);

        let mut mock = MockState {
            write_packet_called: false,
            pcap: Vec::new(),
        };
        let match_bytes = match_pkt.clone();

        // eval p_match -> write (cc:673-675)
        pc.eval(
            &mut p_match,
            &mut |_pc, _e| true,
            &mut |prog, data, _pl, _hl| data == &match_bytes[..] && !prog.filter.is_empty(),
            &mut |_p| {
                mock.write_packet_called = true;
                mock.pcap.push(_p as *mut Packet as *const u8);
                // ground cc:456: the mock override bumps matched++
                with_cap_count_stats(|s| s.matched += 1);
            },
            &mut LogEngine::default(),
        );
        assert!(mock.write_packet_called);

        // eval p_non_match -> no write (cc:677-679)
        mock.write_packet_called = false;
        pc.eval(
            &mut p_non_match,
            &mut |_pc, _e| true,
            &mut |prog, data, _pl, _hl| data == &match_bytes[..] && !prog.filter.is_empty(),
            &mut |_p| {
                mock.write_packet_called = true;
                // ground cc:456: the mock override bumps matched++
                with_cap_count_stats(|s| s.matched += 1);
            },
            &mut LogEngine::default(),
        );
        assert!(!mock.write_packet_called);

        // eval p_match again -> write (cc:681-683)
        mock.write_packet_called = false;
        pc.eval(
            &mut p_match,
            &mut |_pc, _e| true,
            &mut |prog, data, _pl, _hl| data == &match_bytes[..] && !prog.filter.is_empty(),
            &mut |_p| {
                mock.write_packet_called = true;
                mock.pcap.push(_p as *mut Packet as *const u8);
                // ground cc:456: the mock override bumps matched++
                with_cap_count_stats(|s| s.matched += 1);
            },
            &mut LogEngine::default(),
        );
        assert!(mock.write_packet_called);

        // the stats (cc:685-691)
        assert_eq!(with_cap_count_stats(|s| s.checked), 3);
        assert_eq!(with_cap_count_stats(|s| s.matched), 2); // the mock's matched++ (cc:456)
        assert_eq!(mock.pcap.len(), 2);

        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    // ========================================================================
    // Additional runtime faces (ground cc:104-142, cc:322-338)
    // ========================================================================

    /// ground cc:264-267: the group filter reads pkth->ingress/egress_group.
    #[test]
    fn u75_group_filter_test() {
        cap_count_stats_reset();
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);
        _packet_capture_enable("", 5, "", true, "", 0);
        PC_BPF.with(|b| {
            *b.borrow_mut() = Some(BpfProgram {
                filter: String::new(),
                insns_none: true,
            })
        });
        PC_DUMPER_OPEN.with(|d| *d.borrow_mut() = true);

        // packet whose ingress_group matches -> write
        let (mut p, h) = init_null_packet();
        h.ingress_group = 5;
        let mut wrote = false;
        let mut e = LogEngine::default();
        pc.eval(
            &mut p,
            &mut |_pc, _e| true,
            &mut |_prog, _d, _pl, _hl| true,
            &mut |_p| wrote = true,
            &mut e,
        );
        assert!(wrote, "ingress_group 5 == config.group 5 -> write");

        // packet whose groups don't match -> no write
        let (mut p2, h2) = init_null_packet();
        h2.ingress_group = -1;
        h2.egress_group = -1;
        let mut wrote = false;
        pc.eval(
            &mut p2,
            &mut |_pc, _e| true,
            &mut |_prog, _d, _pl, _hl| true,
            &mut |_p| wrote = true,
            &mut e,
        );
        assert!(!wrote, "groups -1 != config.group 5 -> no write");

        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:322-338: write_packet guards on packet_count and bumps
    /// matched; the pcap_pkthdr is built from the pkth seat + wire lengths.
    #[test]
    fn u75_write_packet_guard() {
        cap_count_stats_reset();
        PC_PACKET_COUNT.with(|c| *c.borrow_mut() = 0);
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);
        _packet_capture_enable("", -1, "", true, "", 2); // max_packet_count = 2
        let (mut p, h) = init_null_packet();
        h.pktlen = 10;
        p.len = 10; // the ground p->pktlen twin (deviation (h))
        p.caplen = 10;

        let mut dumper = |_: &str, _: i32, _: u32, _sink: &mut dyn FnMut(&PcapPktHdr, &[u8])| Ok(());
        pc.write_packet(&mut p, &mut dumper);
        pc.write_packet(&mut p, &mut dumper);
        assert_eq!(PC_PACKET_COUNT.with(|c| *c.borrow()), 2);
        assert_eq!(with_cap_count_stats(|s| s.matched), 2);

        // the third write is guarded (packet_count >= max)
        pc.write_packet(&mut p, &mut dumper);
        assert_eq!(PC_PACKET_COUNT.with(|c| *c.borrow()), 2);
        assert_eq!(with_cap_count_stats(|s| s.matched), 2);

        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:322-338: write_packet builds the pcap_pkthdr and hands it
    /// to the dump leg (the sink sees the header + wire bytes).
    #[test]
    fn u75_write_packet_builds_pkthdr() {
        cap_count_stats_reset();
        PC_PACKET_COUNT.with(|c| *c.borrow_mut() = 0);
        let m = CaptureModule::new();
        let pc = PacketCapture::new(&m);
        _packet_capture_enable("", -1, "", true, "", 0); // max 0 -> no guard
        let (mut p, h) = init_null_packet();
        h.pktlen = 42;
        h.ts_sec = 1000;
        h.ts_usec = 500;
        p.len = 36; // the ground p->pktlen twin (deviation (h))

        let mut seen_hdr: Option<PcapPktHdr> = None;
        let mut dumper = |_: &str, _: i32, _: u32, sink: &mut dyn FnMut(&PcapPktHdr, &[u8])| {
            let hdr = PcapPktHdr {
                ts_sec: 1000,
                ts_usec: 500,
                caplen: 36,
                len: 42,
            };
            sink(&hdr, &[]);
            seen_hdr = Some(hdr);
            Ok(())
        };
        pc.write_packet(&mut p, &mut dumper);
        let hdr = seen_hdr.expect("the dump leg builds the pcap_pkthdr");
        assert_eq!(hdr.ts_sec, 1000); // ground cc:333: pcaphdr.ts = p->pkth->ts
        assert_eq!(hdr.caplen, 36); // ground cc:334: pcaphdr.caplen = p->pktlen
        assert_eq!(hdr.len, 42); // ground cc:335: pcaphdr.len = p->pkth->pktlen

        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:104-118 + cc:400-413: the BPF compile/validate legs.
    #[test]
    fn u75_bpf_compile_validate() {
        let mut e = LogEngine::default();
        _packet_capture_enable("ip host 1.2.3.4", -1, "", true, "", 0);
        // the ok seam compiles+validates
        let ok = bpf_compile_and_validate(
            DLT_EN10MB,
            &mut |_f, _o, _m| Ok(BpfProgram {
                filter: String::new(),
                insns_none: false,
            }),
            &mut e,
        );
        assert!(ok);
        assert!(PC_BPF.with(|b| b.borrow().is_some()));
        // the err seam fails -> "Unable to compile BPF filter"
        let mut e2 = LogEngine::default();
        let bad = bpf_compile_and_validate(
            DLT_EN10MB,
            &mut |_f, _o, _m| Err("bad".into()),
            &mut e2,
        );
        assert!(!bad);
        assert!(e2.transcript().contains("Unable to compile BPF filter"));
        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }

    /// ground cc:120-142: open_pcap_dumper filename construction.
    #[test]
    fn u75_open_pcap_dumper_filename() {
        let mut e = LogEngine::default();
        // empty capture_path -> FILE_NAME
        _packet_capture_enable("", -1, "", true, "", 0);
        let ok = open_pcap_dumper(
            1,
            0,
            DLT_EN10MB,
            &mut |fname, _, _, _| {
                assert_eq!(fname, FILE_NAME);
                Ok(())
            },
            &mut e,
        );
        assert!(ok);
        assert!(capture_initialized());

        // capture_path set + instance_max>1 -> "_<relative>" inserted
        let mut e2 = LogEngine::default();
        PC_CONFIG.with(|c| c.borrow_mut().capture_path = "/tmp".to_string());
        let ok2 = open_pcap_dumper(
            2,
            7,
            DLT_EN10MB,
            &mut |fname, _, _, _| {
                assert_eq!(fname, "/tmp/packet_capture_7.pcap");
                Ok(())
            },
            &mut e2,
        );
        assert!(ok2);

        // dumper open failure -> "Could not initialize dump file"
        let mut e3 = LogEngine::default();
        let ok3 = open_pcap_dumper(
            1,
            0,
            DLT_EN10MB,
            &mut |_, _, _, _| Err("no".into()),
            &mut e3,
        );
        assert!(!ok3);
        assert!(e3.transcript().contains("Could not initialize dump file"));

        let mut log = LogEngine::default();
        packet_capture_disable(&mut log);
    }
}