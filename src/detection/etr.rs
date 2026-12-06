//! the row 19o landing — the event-trace owner TU (ground cc 136 L + h 42 L =
//! 178 L @ fe29cbe). THE EIGHTH zero-gate control row of the detection
//! campaign — NO `gate.txt`, NO `gate_main.cc`, NO `witness_row.cc`: this TU
//! walks the ground `EventTrace_Log` / `EventTrace_Init` / `EventTrace_Term` /
//! `EventTrace_IsEnabled` + the private `LogBuffer` face verbatim over the
//! LANDED faces, and CITES the unlanded deps (never invents them). THE-THREAD-LOCAL-SEAT-NUANCE:
//! the cc :40/:41 `static THREAD_LOCAL TextLog* tlog` + `static THREAD_LOCAL
//! unsigned nEvents` DEFINITIONS ride the SHIPPED arm (NOT behind a dialect
//! gate), so this TU owns ONE `thread_local!` sink seat + ONE `thread_local!`
//! event-counter seat (the `RefCell`/`Cell` carriers; the 19n `ProfileStats
//! eventqPerfStats` `B`-face is the class-object seat — this row's seats are a
//! sink-pointer seat + a scalar seat, the 19m scalar shape). The sink is
//! threaded (the ground's `TextLog* tlog` global has NO Rust global holder — the
//! `Option` None face is the `tlog == nullptr` early-return of cc :82-:83 /
//! :126). THE-CITED-SEAMS: `p->context->packet_number`, `p->pkth->pktlen`,
//! `p->ptrs.decode_flags`, `p->alt_dsize`, `Event::get_curr_seq_num` (the
//! nearest landed analog is `fp_next_event_seq`), the global `IpsAction::get_string`
//! / `ActionManager` instance, and `ctime_r`/`time` — ALL are CITED, NEVER
//! invented (the 19n deferral law, dtt.rs :128-:141). THE-DAQ-SWAP: the closure
//! probe needs the real-libdaq trio (`/opt/data/libdaq/api/`) because the donor
//! hull's transitive `detection_options.h` pulls `daq_common.h` whose stub
//! `DAQ_PktHdr_t` lacks `ts` — a CLOSURE REQUIREMENT, NOT a source daq face
//! (the ground cc rides ZERO daq). The mod.rs wiring walks 22 -> 23 (the [19o
//! cascade flip] — the event-trace ow-ner TU wir-ing line rode the cascade). The
//! 19i law re-affirmed: the landed detection module carries ZERO in-module
//! `#[test]`s; the semantics ride the twin.
//!
//! THE GROUND IDENTITY (fe29cbe):
//!   cc  /opt/data/snort3-src/src/detection/event_trace.cc  136 L  4,075 B
//!       md5 075ed1ef (re-measured on disk each turn — NEVER authored from memory)
//!   h   /opt/data/snort3-src/src/detection/event_trace.h    42 L  1,581 B
//!       md5 d2cb8306 (re-measured on disk each turn)
//!   CMake seat detection/CMakeLists.txt :27 (cc) / :28 (h) — ADJACENT, 63 L,
//!       md5 2e4be693735024fe80025f491cb3e0fc.
//!   THE DIALECT FACE IS ZERO: TEST_CASE / TEST( / CATCH / UNIT_TEST / CPPUTEST /
//!   REG_TEST = 0 on BOTH files (the EIGHTH zero-gate control row; the
//!   `#ifdef HAVE_CONFIG_H` cc :22 seat is a config-hood gate, NOT a dialect gate).
//!
//! THE LANDED FACES THIS ROW RE-USES (never re-authored):
//!   packet_flags() / proto_bits() / pkth_ts() / context_num()  -> DotPacketEvalView
//!       (detection_options.rs :879; FpPacketView : DotPacketEvalView at fp_detect.rs :547)
//!   data() / dsize()                                            -> FpPacketView (fp_detect.rs)
//!   SigInfo {gid,sid,rev}                                       -> treenodes.rs :49/:50/:51
//!   event_trace_max                                             -> snort_configp.rs :398
//!   TextLog / text_log_init / text_log_term / print             -> text_log.rs :54/:161/:206/:343
//!   Clock / LogEngine                                           -> text_log.rs :40 / messages.rs :82
//!   Arg {S,I,U,F}                                               -> utils/cfmt.rs :26
//!   get_action_string                                           -> framework/ips_action.rs :75
//!   fp_next_event_seq                                           -> fp_detect.rs :476

use crate::detection::fp_detect::FpPacketView;
use crate::detection::treenodes::OptTreeNode;
use crate::framework::ips_action::ActionType;
use crate::log::messages::LogEngine;
use crate::log::text_log::{text_log_term, Clock, TextLog};
use crate::main::snort_configp::SnortConfig;
use crate::utils::cfmt::Arg;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// cc :38 `#define LOG_CHARS 16` — the hex/text line width of the `LogBuffer`
/// dump (the 16-byte chunk that drives the :63-:69 flush + the :71-:75 tail).
pub const LOG_CHARS: usize = 16;

// the sink + counter seat pair. The ground holds `static THREAD_LOCAL TextLog*
// tlog` (cc :40) + `static THREAD_LOCAL unsigned nEvents` (cc :41); the Rust
// seat holds the sink the caller hands `EventTrace_Init` (there is NO global
// TextLog holder in the Rust tree — the `Option` None face is the `tlog ==
// nullptr` early-return of cc :82-:83 / :126) + the event counter. The
// `RefCell`/`Cell` carriers ride the landed `TextLog` face; the seats are
// `thread_local!` + `const {}` init (the 19n thread-local law).
thread_local! {
    static TLOG: RefCell<Option<Rc<RefCell<TextLog>>>> = const { RefCell::new(None) };
    static NEVENTS: Cell<u32> = const { Cell::new(0) };
    /// the clock + engine legs the landed `TextLog::print` face needs
    /// (text_log.rs :343). The ground's `TextLog_Print` folds them in; the Rust
    /// face threads them through the seat so the print legs ride the SAME sink.
    static CLOCK: RefCell<Option<Clock>> = const { RefCell::new(None) };
    static ENGINE: RefCell<Option<LogEngine>> = const { RefCell::new(None) };
}

/// C-locale `isprint` over a byte: 0x20..=0x7E printable, else '.' (cc :61
/// `isprint(byte) ? byte : '.'`). The landed rule is module-private in
/// file_lib.rs :1741 (`c_isprint`), so this TU carries its OWN local copy of
/// the SAME rule (the 17h json-escape pinned the rule; 0x7f not printable,
/// 0x20 printable). The seat is prose-cited, never a cross-module reach-in.
fn c_isprint(b: u8) -> bool {
    (0x20..=0x7E).contains(&b)
}

/// the sink print leg: the ground's `TextLog_Print(tlog, fmt, ...)` (cc :65/:73/
/// :85/:89/:94/:98/:119/:132/:133). The seat is None => the cc :82-:83 early
/// return. The `cfmt::Arg` carrier rides the landed `TextLog::print` face; the
/// format strings are the GROUND's verbatim (the `%2.02X`/`%-48.48s`/`%lu.%6lu`
/// specifiers are rendered by the landed `cfmt`, the ground text rides byte-faith).
fn print_line(fmt: &str, args: &[Arg<'_>]) {
    TLOG.with(|t| {
        let sink = t.borrow();
        if let Some(sink) = sink.as_ref() {
            let mut sink = sink.borrow_mut();
            CLOCK.with(|c| {
                ENGINE.with(|e| {
                    if let (Some(clock), Some(engine)) = (c.borrow_mut().as_mut(), e.borrow_mut().as_mut()) {
                        let _ = sink.print(fmt, args, clock, engine);
                    }
                });
            });
        }
    });
}

/// cc :43-:76 `static void LogBuffer(const char* s, const uint8_t* p, unsigned n)`.
/// The hex/text dump: for each byte, `sprintf(hex + 3*odx, "%2.02X ", byte)`
/// (cc :60) + `txt[odx++] = isprint(byte) ? byte : '.'` (cc :61); a full
/// LOG_CHARS chunk flushes `TextLog_Print(tlog, "%s[%2u] %s %s\n", s, at, hex,
/// txt)` (cc :63-:69) and resets `at = idx + 1; odx = 0`; a leftover partial
/// chunk flushes `TextLog_Print(tlog, "%s[%2u] %-48.48s %s\n", s, at, hex, txt)`
/// (cc :71-:75). The `n` clamp rides `sc->event_trace_max` (cc :54-:55). THE-SEAM:
/// the ground's `p->data` is a raw byte slice — this face takes the resolved
/// `&[u8]` the caller already holds (the `FpPacketView::data()` analog), the
/// `decode_flags`/`alt_dsize` seam never rides this face.
pub fn log_buffer(s: &str, p: Option<&[u8]>, mut n: usize) {
    // cc :49-:50 `if (!p) return;`
    let p = match p {
        Some(p) => p,
        None => return,
    };
    // cc :52-:55 the event_trace_max clamp.
    if let Some(conf) = SnortConfig::get_conf() {
        let sc = conf.borrow();
        if n > sc.event_trace_max as usize {
            n = sc.event_trace_max as usize;
        }
    }
    let mut hex = String::new();
    let mut txt = String::new();
    let mut odx = 0usize;
    let mut at = 0usize;
    for (idx, byte) in p.iter().take(n).enumerate() {
        // cc :60 `sprintf(hex + 3*odx, "%2.02X ", byte)` — 2-hex upper + space.
        hex.push_str(&format!("{:02X} ", byte));
        // cc :61 `txt[odx++] = isprint(byte) ? byte : '.'`.
        txt.push(if c_isprint(*byte) { *byte as char } else { '.' });
        odx += 1;
        // cc :63-:69 the full-chunk flush.
        if odx == LOG_CHARS {
            print_line("%s[%2u] %s %s\n", &[Arg::S(Some(s.into())), Arg::U(at as u64), Arg::S(Some(hex.clone().into())), Arg::S(Some(txt.clone().into()))]);
            at = idx + 1; // cc :67
            odx = 0; // cc :68
            hex.clear();
            txt.clear();
        }
    }
    // cc :71-:75 the leftover partial-chunk flush (left-justified 48-col).
    if odx > 0 {
        print_line("%s[%2u] %-48.48s %s\n", &[Arg::S(Some(s.into())), Arg::U(at as u64), Arg::S(Some(hex.clone().into())), Arg::S(Some(txt.clone().into()))]);
    }
}

/// the cited-seam scalar bundle: the ground's `EventTrace_Log` reads
/// `p->context->packet_number` (cc :90), `p->pkth->pktlen` (cc :91),
/// `p->ptrs.decode_flags` (cc :96), `p->alt_dsize` (cc :100/:102) — NONE of
/// which are landed `FpPacketView` faces. They ride the CITED seam: the caller
/// resolves them into this bundle (the 19n deferral law — the ground's `Packet`
/// / `ptrs` struct bundle is the shape this seat mirrors, the codebase's
/// `FpContextSeat` pattern). The landed packet faces (`packet_flags`/`proto_bits`/
/// `pkth_ts`/`data`/`dsize`) ride `FpPacketView` directly in `event_trace_log_packet`.
pub struct TracePkt {
    /// cc :90 `p->context->packet_number` (CITED seam — not a FpPacketView face).
    pub packet_number: u64,
    /// cc :91 `p->pkth->pktlen` (CITED seam — not a FpPacketView face).
    pub pktlen: u32,
    /// cc :96 `p->ptrs.decode_flags` (CITED seam — not a FpPacketView face).
    pub decode_flags: u32,
    /// cc :100/:102 `p->alt_dsize` (CITED seam — not a FpPacketView face).
    pub alt_dsize: u16,
    /// cc :105 `Event::get_curr_seq_num` (CITED seam — the nearest landed analog
    /// is `fp_next_event_seq`, fp_detect.rs :476).
    pub seq: u16,
    /// cc :80 `IpsAction::get_string(action)` (CITED seam — no global
    /// ActionManager instance exists in the Rust tree).
    pub action_str: String,
}

/// h :34 `void EventTrace_Log(const snort::Packet*, const struct OptTreeNode*,
/// snort::IpsAction::Type action)` (cc :78-:106). The five print legs:
///   cc :80  `std::string acts = IpsAction::get_string(action);`
///   cc :82-:83 `if (!tlog) return;`
///   cc :85-:87 `\nEvt=%u, Gid=%u, Sid=%u, Rev=%u, Act=%s\n`
///   cc :89-:92 `Pkt=" STDu64 ", Sec=%lu.%6lu, Len=%u, Cap=%u\n`
///   cc :94-:96 `Pkt Bits: Flags=0x" STDx64 ", Proto=0x%X, Err=0x%X\n`
///   cc :98-:100 `Pkt Cnts: Dsz=%u, Alt=%u\n`
///   cc :102-:103 `uint16_t n = p->alt_dsize > 0 ? p->alt_dsize : p->dsize; LogBuffer("Packet", p->data, n);`
///   cc :105 `nEvents++;`
/// THE-SEAM: the cited scalars ride `TracePkt` (above); the landed packet faces
/// ride `&dyn FpPacketView` (the `FpPacketView : DotPacketEvalView` supertrait
/// gives `packet_flags`/`proto_bits`/`pkth_ts`, the own face gives `data`/`dsize`).
pub fn event_trace_log(
    p: &dyn FpPacketView,
    seam: &TracePkt,
    otn: &OptTreeNode,
) {
    // cc :82-:83 `if (!tlog) return;`
    let sink_present = TLOG.with(|t| t.borrow().is_some());
    if !sink_present {
        return;
    }
    // cc :85-:87 the Evt/Gid/Sid/Rev/Act leg. `Event::get_curr_seq_num` is a
    // CITED seam (the nearest landed analog is `fp_next_event_seq`, fp_detect.rs
    // :476) — the ground's seq number rides `seam.seq`.
    let gid = otn.sigInfo.gid;
    let sid = otn.sigInfo.sid;
    let rev = otn.sigInfo.rev;
    let ts = p.pkth_ts();
    print_line("\nEvt=%u, Gid=%u, Sid=%u, Rev=%u, Act=%s\n", &[Arg::U(seam.seq as u64), Arg::U(gid as u64), Arg::U(sid as u64), Arg::U(rev as u64), Arg::S(Some(seam.action_str.as_str().into()))]);
    // cc :89-:92 the Pkt/Sec/Len/Cap leg (packet_number + pktlen are CITED seams).
    print_line("Pkt=%lu, Sec=%lu.%6lu, Len=%u, Cap=%u\n", &[Arg::U(seam.packet_number), Arg::U(ts.tv_sec as u64), Arg::U(ts.tv_usec as u64), Arg::U(seam.pktlen as u64), Arg::U(p.dsize() as u64)]);
    // cc :94-:96 the Flags/Proto/Err leg (decode_flags is a CITED seam).
    print_line("Pkt Bits: Flags=0x%X, Proto=0x%X, Err=0x%X\n", &[Arg::U(p.packet_flags() as u64), Arg::U(p.proto_bits() as u64), Arg::U(seam.decode_flags as u64)]);
    // cc :98-:100 the Dsz/Alt leg (alt_dsize is a CITED seam).
    print_line("Pkt Cnts: Dsz=%u, Alt=%u\n", &[Arg::U(p.dsize() as u64), Arg::U(seam.alt_dsize as u64)]);
    // cc :102-:103 `n = alt_dsize > 0 ? alt_dsize : dsize; LogBuffer("Packet", p->data, n)`.
    let n = if seam.alt_dsize > 0 { seam.alt_dsize } else { p.dsize() } as usize;
    log_buffer("Packet", Some(p.data()), n);
    // cc :105 `nEvents++;`
    NEVENTS.with(|c| c.set(c.get() + 1));
}

/// h :31 `void EventTrace_Init()` (cc :108-:122). The gate `sc->event_trace_max >
/// 0` (cc :112); the `time(nullptr)`/`ctime_r` time_buf is a CITED seam (no
/// landed Rust face); the sink seat is filled by the caller's constructed
/// TextLog (cc :118 `tlog = TextLog_Init("event_trace.txt", 4*1024, 8*1024*1024)`).
/// The `sink`/`clock`/`engine` params ride the caller's constructed legs (the
/// ground's `TextLog_Init` returns the raw pointer; the Rust face takes the
/// constructed seat — the `ThreadState`/`NamingConfig` legs are threaded by the
/// caller, the 19n deferral law).
pub fn event_trace_init(sink: Rc<RefCell<TextLog>>, clock: Clock, engine: LogEngine) {
    let enabled = SnortConfig::get_conf().map(|conf| conf.borrow().event_trace_max > 0).unwrap_or(false);
    if !enabled {
        // cc :112 `if (sc->event_trace_max > 0)` — the False leg is a no-op.
        return;
    }
    // cc :114-:116 the time_buf leg is a CITED seam (ctime_r not landed); the
    // cc :118 seat fill + the cc :119-:120 print legs ride the sink.
    TLOG.with(|t| *t.borrow_mut() = Some(sink));
    CLOCK.with(|c| *c.borrow_mut() = Some(clock));
    ENGINE.with(|e| *e.borrow_mut() = Some(engine));
    // cc :119-:120 the start legs (the time_buf leg is a CITED seam; the
    // max_data leg rides the landed event_trace_max face).
    let max_data = SnortConfig::get_conf().map(|conf| conf.borrow().event_trace_max as u64).unwrap_or(0);
    print_line("\nTrace started at %s", &[Arg::S(Some("".into()))]);
    print_line("Trace max_data is %u bytes\n", &[Arg::U(max_data)]);
}

/// h :32 `void EventTrace_Term()` (cc :124-:136). The `tlog` gate (cc :126
/// `if (tlog)`); the `\nTraced %u events\n` leg (cc :132) + the time_buf leg
/// (a CITED seam); the `TextLog_Term(tlog)` leg (cc :135) rides the seat.
pub fn event_trace_term(now: &mut Clock, engine: &mut LogEngine) {
    let present = TLOG.with(|t| t.borrow().is_some());
    if !present {
        // cc :126 `if (tlog)` — the False leg is a no-op.
        return;
    }
    // cc :132 `\nTraced %u events\n` (nEvents); the cc :133 time_buf leg is a
    // CITED seam; the cc :135 TextLog_Term leg rides the seat.
    let n_events = NEVENTS.with(|c| c.get());
    print_line("\nTraced %u events\n", &[Arg::U(n_events as u64)]);
    print_line("Trace stopped at %s", &[Arg::S(Some("".into()))]);
    TLOG.with(|t| {
        let owned = t.borrow_mut().take();
        // the ground's TextLog_Term(tlog) (cc :135) takes the raw pointer; the
        // Rust face takes Option<&mut TextLog> (text_log_term text_log.rs :206).
        // The Rc<RefCell<TextLog>> seat is borrowed mutably to hand the &mut.
        if let Some(rc) = owned {
            let mut inner = rc.borrow_mut();
            text_log_term(Some(&mut inner), now, engine);
        }
    });
    NEVENTS.with(|c| c.set(0));
}

/// h :36-:39 `inline int EventTrace_IsEnabled(const snort::SnortConfig* sc) {
/// return ( sc->event_trace_max > 0 ); }`. The `Option` None face is the
/// ground's null-`sc` deflection (the ground never passes null; the Rust face
/// is total). The seat rides `SnortConfig::get_conf()` (snort_configp.rs :1130).
pub fn event_trace_is_enabled() -> bool {
    SnortConfig::get_conf().map(|conf| conf.borrow().event_trace_max > 0).unwrap_or(false)
}

/// the `ActionType` carrier is `u8` (ips_action.rs :21) — re-exported so the
/// twin + callers name the ground's `IpsAction::Type` through ONE face.
pub type EtActionType = ActionType;